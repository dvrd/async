package http3

// The HTTP/3 client against a scripted server whose transport parameters are
// invalid: Saba's former http3_conformance cases invalid-server and
// invalid-server-limit (an aioquic server with a faulted parameter list).
// The listener cannot be made to send them and no relay can change them
// (they travel inside the TLS flight), so the server is scripted: it runs the
// library's TLS server handshake and packet protection by hand, answers the
// client's first Initial with a flight whose parameters carry the fault, and
// reads what the client sends back.

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

Parameter_Fault :: enum {
	// ack_delay_exponent 21: values above 20 are invalid (RFC 9000 section
	// 18.2). The client closes with TRANSPORT_PARAMETER_ERROR.
	Ack_Delay_Exponent,
	// A well-formed unknown parameter of 1200 bytes: more than the client
	// keeps of a peer's parameters. It closes with CRYPTO_BUFFER_EXCEEDED.
	Oversized,
}

Script_Server :: struct {
	socket:      net.UDP_Socket,
	client:      net.Endpoint,
	fault:       Parameter_Fault,
	stop:        bool,
	hs:          quic.Handshake,
	owner:       tls.Server_Handshake,
	store:       ^tls.Certificate,
	buffers:     [3][64]u8,
	client_scid: [20]u8,
	client_len:  int,
	answered:    bool,
	flight:      [2][8192]u8,
	flight_n:    [2]int,
	next_pn:     [2]u64,
	closes:      int,
	close_code:  u64,
	failure:     string,
}

SCRIPT_SCID :: "scripted"
SCRIPT_UNKNOWN :: 0x1234
SCRIPT_OVERSIZED :: 1200

// The library's TLS server sends at most SERVER_QUIC_PARAMETERS_CAP (1024)
// bytes of transport parameters, so the scripted server grows its unknown
// parameter from 512 to SCRIPT_OVERSIZED bytes in the EncryptedExtensions
// after TLS wrote them. The client reads the parameters as soon as the four
// messages of the flight are in, before it checks the signature and the
// Finished that no longer match, as it would those of a server that sent
// them so.
script_grow_parameters :: proc(s: ^Script_Server) -> bool {
	f := s.flight[1][:s.flight_n[1]]

	if len(f) < 6 || f[0] != 8 {
		return false
	}

	u16_at :: proc(b: []u8, at: int) -> int {return int(b[at]) << 8 | int(b[at + 1])}
	put_u16 :: proc(b: []u8, at, v: int) {b[at] = u8(v >> 8); b[at + 1] = u8(v)}
	growth := SCRIPT_OVERSIZED - 512
	end := 6 + u16_at(f, 4)
	at := 6

	for at + 4 <= end {
		kind, length := u16_at(f, at), u16_at(f, at + 2)

		if kind != 0x39 {
			at += 4 + length
			continue
		}

		body := at + 4
		i := body

		for i < body + length {
			id, ok := live_read_var(f, &i)
			start := i
			size, good := live_read_var(f, &i)

			if !ok || !good {
				return false
			}

			if id != SCRIPT_UNKNOWN || size != 512 || i - start != 2 {
				i += int(size)
				continue
			}

			value_end := i + 512

			if s.flight_n[1] + growth > len(s.flight[1]) {
				return false
			}

			copy(s.flight[1][value_end + growth:], s.flight[1][value_end:s.flight_n[1]])

			for &b in s.flight[1][value_end:value_end + growth] {
				b = 0
			}

			s.flight_n[1] += growth
			g := s.flight[1][:]
			_, _ = quic.varint_encode(g[start:start + 2], SCRIPT_OVERSIZED, 2)
			put_u16(g, at + 2, length + growth)
			put_u16(g, 4, u16_at(g, 4) + growth)
			total := int(g[1]) << 16 | int(g[2]) << 8 | int(g[3]) + growth
			g[1], g[2], g[3] = u8(total >> 16), u8(total >> 8), u8(total)

			return true
		}

		return false
	}

	return false
}

script_install :: proc(s: ^Script_Server, event: tls.Server_Handshake_Event) -> bool {
	if event.level != .Handshake {
		return true
	}

	if len(event.secret) != 32 {
		return false
	}

	secret: [32]u8
	copy(secret[:], event.secret)
	keys, err := tls.quic_packet_keys_derive(secret, .Handshake)
	defer tls.quic_direction_keys_clear(&keys)

	if err != nil {
		return false
	}

	dest := &s.hs.handshake_write if event.direction == .Write else &s.hs.handshake_read

	if quic.packet_keys_set_aes(dest, keys.key[:], keys.iv[:], keys.hp[:], keys.secret[:], false) != .None {
		return false
	}

	s.hs.have_handshake = true

	return true
}

script_drain :: proc(s: ^Script_Server, odcid: []u8) -> bool {
	for {
		event, err := tls.server_handshake_peek(&s.owner)

		if err != nil {
			s.failure = "tls peek"
			return false
		}

		#partial switch event.kind {
		case .None:
			return true
		case .Peer_Parameters:
			params: [2048]u8
			n := live_transport_parameters(params[:], odcid, transmute([]u8)string(SCRIPT_SCID))

			switch s.fault {
			case .Ack_Delay_Exponent:
				live_put_param_int(params[:], &n, 0x0a, 21)
			case .Oversized:
				// Grown to SCRIPT_OVERSIZED once TLS wrote the flight.
				w, _ := quic.varint_encode(params[n:], SCRIPT_UNKNOWN)
				n += w
				w, _ = quic.varint_encode(params[n:], 512, 2)
				n += w + 512
			}

			if tls.server_handshake_select_parameters(
				   &s.owner,
				   event.id,
				   {mode = .QUIC, next_protos = []string{"h3"}, quic_transport_parameters = params[:n]},
			   ) !=
			   nil {
				s.failure = "select parameters"
				return false
			}

			if tls.server_handshake_start_flight(&s.owner, s.store, time.now()) != nil {
				s.failure = "start flight"
				return false
			}

			continue
		case .Handshake_Bytes:
			i := 0 if event.level == .Initial else 1
			s.flight_n[i] += copy(s.flight[i][s.flight_n[i]:], event.bytes)
		case .Traffic_Secret:
			if !script_install(s, event) {
				s.failure = "install secret"
				return false
			}
		case .Fatal:
			s.failure = "tls fatal"
			return false
		}

		if tls.server_handshake_accept(&s.owner, event.id) != nil {
			s.failure = "accept"
			return false
		}
	}
}

script_seal :: proc(s: ^Script_Server, level: int, plain: []u8, dst: []u8) -> int {
	pn := s.next_pn[level]
	s.next_pn[level] += 1
	protection := quic.Encryption_Level.Initial if level == 0 else .Handshake
	hn, _, he := quic.long_header_encode_v1(
		dst,
		{
			kind = .Initial if level == 0 else .Handshake,
			destination_id = s.client_scid[:s.client_len],
			source_id = transmute([]u8)string(SCRIPT_SCID),
			packet_number = u32(pn),
			packet_number_length = 4,
			ciphertext_length = u64(len(plain) + 16),
			length_width = 2,
			token_length_width = 1 if level == 0 else 0,
		},
	)
	assert(he == .None)
	n, se := quic.handshake_payload_seal(&s.hs, dst[hn:], dst[:hn], plain, protection, pn)
	assert(se == .None)
	assert(quic.handshake_header_protection_apply(&s.hs, dst[:hn + n], protection) == .None)

	return hn + n
}

// Opens one of the client's long-header packets; n is 0 when it cannot.
script_open :: proc(s: ^Script_Server, data: []u8, plain: []u8) -> (n, consumed, level: int) {
	view, used, de := quic.packet_decode_v1(data, len(SCRIPT_SCID))

	if de != .None || used <= 0 || view.kind != .Initial && view.kind != .Handshake {
		return 0, 0, 0
	}

	consumed = used
	level = 0 if view.kind == .Initial else 1
	protection := quic.Encryption_Level.Initial if level == 0 else .Handshake

	if level == 1 && !s.hs.have_handshake {
		return
	}

	packet: [4096]u8
	pn := copy(packet[:], data[:used])

	if quic.handshake_header_protection_remove(&s.hs, packet[:pn], protection) != .None {
		return
	}

	opened, _, oe := quic.packet_decode_v1(packet[:pn], len(SCRIPT_SCID))

	if oe != .None {
		return
	}

	fields, fe := quic.unprotected_fields_decode(opened, packet[:pn])

	if fe != .None {
		return
	}

	hn := opened.packet_number_offset + fields.packet_number_length
	got, pe := quic.handshake_payload_open(&s.hs, plain, packet[:hn], packet[hn:pn], protection, u64(fields.packet_number))

	if pe != .None {
		return
	}

	return got, consumed, level
}

// Answers the client's first Initial with the whole flight.
script_answer :: proc(s: ^Script_Server, data: []u8) {
	view, _, de := quic.packet_decode_v1(data)

	if de != .None || view.kind != .Initial {
		return
	}

	odcid: [20]u8
	on := copy(odcid[:], view.invariant.destination_id)
	s.client_len = copy(s.client_scid[:], view.invariant.source_id)

	if _, e := quic.handshake_install_initial(&s.hs, odcid[:on]); e != .None {
		s.failure = "initial keys"
		return
	}

	plain: [4096]u8
	n, _, _ := script_open(s, data, plain[:])
	hello: [4096]u8
	hello_n := 0
	at := 0

	frames: for at < n {
		kind, ok := live_read_var(plain[:n], &at)

		if !ok {
			break
		}

		switch kind {
		case 0, 1:
		case 6:
			offset, _ := live_read_var(plain[:n], &at)
			length, _ := live_read_var(plain[:n], &at)

			if int(offset + length) > len(hello) || at + int(length) > n {
				break frames
			}

			copy(hello[offset:], plain[at:at + int(length)])
			hello_n = max(hello_n, int(offset + length))
			at += int(length)
		case:
			break frames
		}
	}

	if hello_n == 0 {
		s.failure = "no ClientHello in the first Initial"
		return
	}

	for fed := 0; fed < hello_n; {
		consumed, status, err := tls.server_handshake_feed(&s.owner, .Initial, hello[fed:hello_n])

		if err != nil || status == .Terminal {
			s.failure = "tls feed"
			return
		}

		fed += consumed

		if !script_drain(s, odcid[:on]) {
			return
		}

		if consumed == 0 {
			break
		}
	}

	if s.flight_n[0] == 0 || s.flight_n[1] == 0 {
		s.failure = "no server flight"
		return
	}

	if s.fault == .Oversized && !script_grow_parameters(s) {
		s.failure = "no parameter to grow"
		return
	}

	// The ServerHello, padded to a full datagram, then the Handshake flight.
	frames_buf: [1200]u8
	fn := live_write_crypto(frames_buf[:], 0, s.flight[0][:s.flight_n[0]])
	datagram: [1400]u8
	dn := script_seal(s, 0, frames_buf[:max(fn, 1100)], datagram[:])
	_, _ = net.send_udp(s.socket, datagram[:dn], s.client)

	for sent := 0; sent < s.flight_n[1]; {
		amount := min(1000, s.flight_n[1] - sent)
		fn = live_write_crypto(frames_buf[:], u64(sent), s.flight[1][sent:sent + amount])
		dn = script_seal(s, 1, frames_buf[:fn], datagram[:])
		_, _ = net.send_udp(s.socket, datagram[:dn], s.client)
		sent += amount
	}

	s.answered = true
}

// Records the CONNECTION_CLOSE frames in what the client sends.
script_read :: proc(s: ^Script_Server, data: []u8) {
	at := 0

	for at < len(data) {
		plain: [4096]u8
		n, consumed, _ := script_open(s, data[at:], plain[:])

		if consumed == 0 {
			return
		}

		at += consumed
		i := 0

		frames: for i < n {
			kind, ok := live_read_var(plain[:n], &i)

			if !ok {
				break
			}

			switch kind {
			case 0, 1:
			case 2, 3:
				_, used, valid := handshake_ack_decode(plain[i:n], kind == 3)

				if !valid {
					break frames
				}

				i += used
			case 0x1c:
				code, good := live_read_var(plain[:n], &i)

				if good {
					if sync.atomic_load(&s.closes) == 0 {
						s.close_code = code
					}

					// Counted last: the test thread polls the count, then reads the code.
					sync.atomic_add(&s.closes, 1)
				}

				break frames
			case:
				break frames
			}
		}
	}
}

script_server_run :: proc(s: ^Script_Server) {
	for !sync.atomic_load(&s.stop) {
		data: [4096]u8
		n, from, e := net.recv_udp(s.socket, data[:])

		if e != nil || n <= 0 {
			continue
		}

		if !s.answered && s.failure == "" {
			s.client = from
			script_answer(s, data[:n])
			continue
		}

		if s.answered {
			script_read(s, data[:n])
		}
	}
}

@(test)
h3_client_rejects_invalid_server_transport_parameters :: proc(t: ^testing.T) {

	for fault in Parameter_Fault {
		s := new(Script_Server)
		defer free(s)
		s.fault = fault
		s.store = retry_test_store(t)
		defer tls.certificate_destroy(s.store)
		assert(tls.server_handshake_init(&s.owner, tls.SERVER_HANDSHAKE_DEFAULT_CONFIG, context.allocator) == nil)
		defer tls.server_handshake_destroy(&s.owner)
		assert(
			quic.handshake_init(&s.hs, .Server, []string{"h3"}, s.buffers[0][:], s.buffers[1][:], s.buffers[2][:]) ==
			.None,
		)
		defer quic.handshake_fail(&s.hs)
		socket, se := net.make_unbound_udp_socket(.IP4)
		assert(se == nil)
		assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
		assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)
		s.socket = socket
		endpoint, _ := net.bound_endpoint(socket)
		worker := thread.create_and_start_with_poly_data(s, script_server_run)
		roots: tls.Cert_Pool
		if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool := new(Pool)
		start := time.tick_now()
		result: Client_Result
		pool_exchange_request(
			&result,
			pool,
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), FAULT_CLOSE_WAIT),
		)
		elapsed := time.tick_since(start)
		pool_close(pool)
		free(pool)
		tls.cert_pool_destroy(&roots)
		// The client sent its close before the request returned; the scripted
		// server counts it when its thread next reads (FAULT_CLOSE_WAIT).
		for until := time.tick_now(); sync.atomic_load(&s.closes) == 0 && time.tick_since(until) < FAULT_CLOSE_WAIT; {
			time.sleep(time.Millisecond)
		}

		sync.atomic_store(&s.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		net.close(socket)
		reason := string(result.reason[:result.reason_len])
		want := u64(0x0d) if fault == .Oversized else u64(TRANSPORT_PARAMETER_ERROR)
		testing.expectf(t, s.answered && s.failure == "", "%v: scripted server: answered=%v %s", fault, s.answered, s.failure)
		testing.expectf(
			t,
			result.error == .Protocol && reason == "transport parameters" && !result.sent && result.status == 0,
			"%v: error=%v reason=%s sent=%v status=%d",
			fault,
			result.error,
			reason,
			result.sent,
			result.status,
		)
		testing.expectf(
			t,
			s.closes > 0 && s.close_code == want,
			"%v: closes=%d code=0x%x, want 0x%x",
			fault,
			s.closes,
			s.close_code,
			want,
		)
		// Refused on the parameters, not at the request's deadline.
		testing.expectf(t, result.error != .Deadline, "%v: waited out the deadline (%v)", fault, elapsed)
	}
}
