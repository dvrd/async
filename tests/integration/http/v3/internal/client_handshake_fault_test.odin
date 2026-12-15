package http3

// The HTTP/3 client against a server that breaks the rules of the Initial and
// Handshake packet number spaces. The server is this package's listener behind
// a relay that runs on the listener's own thread: when the server's first
// flight passes, the relay seals one packet of its own with the server's
// genuine keys (read from the listener's connection between two steps, so
// nothing races) and sends it next to, or instead of, the server's flight.
// The relay takes the packet number the server would have used next and moves
// the server past it, so the server never reuses it.
//
// These are the client cases of Saba's former http3_handshake harness (an
// aioquic server with the same faults). A malformed or forbidden payload makes
// the client close with the QUIC error code the case names, before it sends a
// request; a well-formed CONNECTION_CLOSE makes it go silent. The others must
// not hurt the handshake: a forged tag, an Initial from a foreign source
// connection ID, non-ack-eliciting packets (which the client must not
// acknowledge on their own, RFC 9000 section 13.2.1) and a CRYPTO stream split
// into 33 one-byte gaps that the client must still acknowledge.

import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

Handshake_Fault :: enum {
	Empty,
	Nonminimal,
	Appclose,
	Ack_Unsent,
	Ack_Malformed,
	Crypto_Truncated,
	Crypto_Overflow,
	Crypto_Resource,
	Close_Truncated,
	Close_Valid,
	Bad_Tag,
	Invalid_Initial,
	Padding_Only,
	Ack_Only,
	Sparse_Crypto,
	// A byte past the end of the server's Initial CRYPTO stream (after the
	// ServerHello), and past the end of its Handshake stream (after the
	// Finished): RFC 9001 section 4.1.3 makes either a PROTOCOL_VIOLATION.
	Initial_Trailing_Crypto,
	Handshake_Trailing_Crypto,
}

// The handshake survives these.
HANDSHAKE_FAULT_POSITIVE :: bit_set[Handshake_Fault]{.Bad_Tag, .Invalid_Initial, .Padding_Only, .Ack_Only, .Sparse_Crypto}
// Non-ack-eliciting packets. The server's genuine flight is held back for
// FAULT_HOLD, so in that window the client has nothing but the crafted packet
// to acknowledge.
HANDSHAKE_FAULT_CONTROLS :: bit_set[Handshake_Fault]{.Padding_Only, .Ack_Only}
// The rest of the server's flight still reaches the client.
HANDSHAKE_FAULT_FORWARD :: HANDSHAKE_FAULT_POSITIVE + {.Initial_Trailing_Crypto, .Handshake_Trailing_Crypto}
FAULT_HOLD :: 400 * time.Millisecond
// The bytes of the server's Handshake CRYPTO stream the sparse frames copy:
// offsets 1, 3, ..., 65.
FAULT_SPARSE_PREFIX :: 66

// The payload of a fault and the QUIC error code the client closes with (0
// when it closes nothing).
handshake_fault_payload :: proc(fault: Handshake_Fault, dst: []u8) -> (n: int, code: u64) {
	put :: proc(dst: []u8, at: ^int, bytes: ..u8) {
		at^ += copy(dst[at^:], bytes)
	}
	var :: proc(dst: []u8, at: ^int, value: u64) {
		w, e := quic.varint_encode(dst[at^:], value)
		assert(e == .None)
		at^ += w
	}

	switch fault {
	case .Empty:
		code = 0x0a
	case .Nonminimal:
		// PING with a two-byte frame type.
		put(dst, &n, 0x40, 0x01)
		code = 0x07
	case .Appclose:
		// The application CONNECTION_CLOSE is not allowed at this level.
		put(dst, &n, 0x1d, 0x00, 0x00)
		code = 0x0a
	case .Ack_Unsent:
		put(dst, &n, 0x02)
		var(dst, &n, 1 << 30)
		put(dst, &n, 0x00, 0x00, 0x00)
		code = 0x0a
	case .Ack_Malformed:
		put(dst, &n, 0x02, 0x00)
		code = 0x07
	case .Crypto_Truncated:
		put(dst, &n, 0x06, 0x00, 0x05, 'x')
		code = 0x07
	case .Crypto_Overflow:
		put(dst, &n, 0x06)
		var(dst, &n, quic.MAX_VARINT)
		put(dst, &n, 0x01, 'x')
		code = 0x07
	case .Crypto_Resource:
		put(dst, &n, 0x06)
		var(dst, &n, 70000)
		put(dst, &n, 0x01, 'x')
		code = 0x0d
	case .Close_Truncated:
		put(dst, &n, 0x1c, 0x00, 0x00, 0x03, 'x')
		code = 0x07
	case .Close_Valid:
		// A CRYPTO byte, a well-formed CONNECTION_CLOSE (NO_ERROR) and a
		// stray byte after it: the client drains and stays silent.
		put(dst, &n, 0x06, 0x00, 0x01, 0xff, 0x1c, 0x00, 0x00, 0x00, 0x06)
	case .Bad_Tag:
		put(dst, &n, 0x01)
	case .Invalid_Initial:
		put(dst, &n, 0x40, 0x01)
	case .Padding_Only:
		put(dst, &n, 0x00, 0x00, 0x00, 0x00)
	case .Ack_Only:
		// Acknowledges the client's first Initial, which it did send.
		put(dst, &n, 0x02, 0x00, 0x00, 0x00, 0x00)
	case .Sparse_Crypto:
	case .Initial_Trailing_Crypto, .Handshake_Trailing_Crypto:
		// The CRYPTO frame is written where the stream ends.
		code = 0x0a
	}

	return
}

Fault_Peer :: struct {
	listener:       Server,
	probe:          Retry_Probe,
	socket:         net.UDP_Socket,
	server, client: net.Endpoint,
	have_client:    bool,
	stop:           bool,
	fault:          Handshake_Fault,
	injected:       bool,
	injected_at:    time.Tick,
	// The server's datagrams held back, in order. However many the server
	// sends while it waits (its probe timeouts, answers to the client's) are
	// all held: how many that is depends on how long the hold lasts on a
	// loaded host, not on anything the test checks.
	held:           [dynamic]Fault_Held,
	held_n:         int,
	released:       bool,
	// The crafted packet: its level and number, and whether an ACK frame of
	// the client's covered it.
	crafted_level:  int,
	crafted_pn:     u64,
	crafted_acked:  bool,
	// Client packets at the crafted packet's level, while the flight was
	// held, that carry an ACK frame: lone_acks counts those with nothing else
	// but PADDING, acks all of them.
	acks:           int,
	lone_acks:      int,
	// CONNECTION_CLOSE frames the client sent at the Initial or Handshake
	// level after the injection, and the first one's error code.
	closes:         int,
	close_code:     u64,
	failure:        string,
	// Forward the server's datagrams untouched and only read what the client
	// sends: the client fails on its own (an untrusted certificate).
	passthrough:    bool,
	// The worker's steps, for h3_test_wait_read.
	steps:          int,
}

fault_peer_live :: proc(p: ^Fault_Peer) -> ^Live {
	for c in p.listener.peers {
		s := live_of(c)

		if s != nil && s.installed {
			return s
		}
	}

	return nil
}

// A long-header packet of the server's, sealed with its keys at level.
fault_seal :: proc(p: ^Fault_Peer, s: ^Live, level: int, plain: []u8, dst: []u8, source: []u8 = nil) -> int {
	pn := s.next_pn[level]
	s.next_pn[level] += 1
	p.crafted_level = level
	p.crafted_pn = pn
	kind := quic.Packet_Kind.Handshake
	protection := quic.Encryption_Level.Handshake
	width := 0

	if level == 0 {
		kind = .Initial
		protection = .Initial
		width = 1
	}

	id := source

	if id == nil {
		id = s.scid[:]
	}

	hn, _, he := quic.long_header_encode_v1(
		dst,
		{
			kind = kind,
			destination_id = s.client_scid[:s.client_scid_len],
			source_id = id,
			packet_number = u32(pn),
			packet_number_length = 4,
			ciphertext_length = u64(len(plain) + 16),
			length_width = 2,
			token_length_width = width,
		},
	)
	assert(he == .None)
	n, se := quic.handshake_payload_seal(&s.hs, dst[hn:], dst[:hn], plain, protection, pn)
	assert(se == .None)
	assert(quic.handshake_header_protection_apply(&s.hs, dst[:hn + n], protection) == .None)

	return hn + n
}

Fault_Held :: struct {
	data: [1200]u8,
	n:    int,
}

// Holds a datagram of the server's. The relay's thread appends while the
// test's thread allocates, so the array uses the heap allocator, which is
// safe across threads.
fault_hold :: proc(p: ^Fault_Peer, datagram: []u8) {
	if p.held == nil {
		p.held = make([dynamic]Fault_Held, runtime.heap_allocator())
	}

	held: Fault_Held
	held.n = copy(held.data[:], datagram)
	append(&p.held, held)
	p.held_n = len(p.held)
}

fault_send :: proc(p: ^Fault_Peer, datagram: []u8) {
	_, _ = net.send_udp(p.socket, datagram, p.client)
}

fault_from_server :: proc(p: ^Fault_Peer, data: []u8) {
	if !p.have_client {
		return
	}

	if p.passthrough {
		p.injected = true
		fault_send(p, data)
		return
	}

	if p.injected {
		if p.held_n > 0 && !p.released {
			fault_hold(p, data)
			return
		}

		if p.fault in HANDSHAKE_FAULT_FORWARD {
			fault_send(p, data)
		}

		return
	}

	s := fault_peer_live(p)
	initial_fault := p.fault == .Invalid_Initial || p.fault == .Ack_Only
	view, consumed, de := quic.packet_decode_v1(data, CLIENT_CID)

	if s == nil || de != .None || !s.have_handshake && !initial_fault || view.kind != .Initial && view.kind != .Handshake {
		fault_send(p, data)
		return
	}

	// The Initial packets of this datagram, without what is coalesced after.
	initial: []u8

	if view.kind == .Initial {
		initial = data[:consumed]
	}

	plain: [1200]u8
	n, _ := handshake_fault_payload(p.fault, plain[:])
	bad: [1400]u8
	bn := 0
	combined: [4096]u8
	cn := 0

	switch p.fault {
	case .Sparse_Crypto:
		if s.send_n[1] < FAULT_SPARSE_PREFIX {
			p.failure = "the server's Handshake CRYPTO stream is too short"
			fault_send(p, data)
			return
		}

		n = 0

		for offset := 1; offset < FAULT_SPARSE_PREFIX; offset += 2 {
			n += live_write_crypto(plain[n:], u64(offset), s.crypto.send[1][offset:offset + 1])
		}

		bn = fault_seal(p, s, 1, plain[:n], bad[:])
		cn = copy(combined[:], bad[:bn])
		cn += copy(combined[cn:], data)
	case .Padding_Only, .Ack_Only:
		level := 1 if p.fault == .Padding_Only else 0
		bn = fault_seal(p, s, level, plain[:n], bad[:])
		cn = copy(combined[:], bad[:bn])

		// The client needs the ServerHello for the Handshake keys.
		if level == 1 {
			cn += copy(combined[cn:], initial)
		}

		fault_hold(p, data)
	case .Initial_Trailing_Crypto:
		// Ahead of the genuine datagram, a padded Initial whose one CRYPTO
		// byte follows the ServerHello: the client finds it behind the
		// ServerHello once that arrives.
		n = live_write_crypto(plain[:], u64(s.send_n[0]), []u8{0x02})
		n = 1100
		bn = fault_seal(p, s, 0, plain[:n], bad[:])
		p.injected = true
		p.injected_at = time.tick_now()
		fault_send(p, bad[:bn])
		fault_send(p, data)
		return
	case .Handshake_Trailing_Crypto:
		// One CRYPTO byte (a NewSessionTicket's type) after the Finished,
		// ahead of the flight; the whole flight follows.
		n = live_write_crypto(plain[:], u64(s.send_n[1]), []u8{0x04})
		bn = fault_seal(p, s, 1, plain[:n], bad[:])
		cn = copy(combined[:], bad[:bn])
		cn += copy(combined[cn:], data)
	case .Invalid_Initial:
		bn = fault_seal(p, s, 0, plain[:n], bad[:], transmute([]u8)string("badcid!!"))
		cn = copy(combined[:], bad[:bn])
		cn += copy(combined[cn:], data)
	case .Bad_Tag:
		bn = fault_seal(p, s, 1, plain[:n], bad[:])
		bad[bn - 1] ~= 1
		cn = copy(combined[:], bad[:bn])
		cn += copy(combined[cn:], data)
	case .Empty, .Nonminimal, .Appclose, .Ack_Unsent, .Ack_Malformed, .Crypto_Truncated, .Crypto_Overflow, .Crypto_Resource, .Close_Truncated, .Close_Valid:
		// The Handshake packet comes first: the client must keep it until
		// the ServerHello behind it gives the keys, then reject it before it
		// could send its Finished. The rest of the flight never arrives.
		bn = fault_seal(p, s, 1, plain[:n], bad[:])
		cn = copy(combined[:], bad[:bn])
		cn += copy(combined[cn:], initial)
	}

	p.injected = true
	p.injected_at = time.tick_now()
	fault_send(p, combined[:cn])
}

// Reads the client's Initial and Handshake packets with the server's keys,
// without touching the server's state.
fault_from_client :: proc(p: ^Fault_Peer, data: []u8) {
	if !p.injected {
		return
	}

	s := fault_peer_live(p)

	if s == nil {
		return
	}

	at := 0

	for at < len(data) {
		view, consumed, de := quic.packet_decode_v1(data[at:], LIVE_SCID_LEN)

		if de != .None || consumed <= 0 || view.kind != .Initial && view.kind != .Handshake {
			return
		}

		packet: [4096]u8
		pn := copy(packet[:], data[at:at + consumed])
		at += consumed
		level := 0 if view.kind == .Initial else 1
		protection := quic.Encryption_Level.Initial if level == 0 else .Handshake

		if quic.handshake_header_protection_remove(&s.hs, packet[:pn], protection) != .None {
			continue
		}

		opened, _, oe := quic.packet_decode_v1(packet[:pn], LIVE_SCID_LEN)

		if oe != .None {
			continue
		}

		fields, fe := quic.unprotected_fields_decode(opened, packet[:pn])

		if fe != .None {
			continue
		}

		hn := opened.packet_number_offset + fields.packet_number_length
		plain: [4096]u8
		n, pe := quic.handshake_payload_open(&s.hs, plain[:], packet[:hn], packet[hn:pn], protection, u64(fields.packet_number))

		if pe != .None {
			continue
		}

		ack, lone := false, true
		i := 0

		frames: for i < n {
			kind, ok := live_read_var(plain[:n], &i)

			if !ok {
				break
			}

			switch kind {
			case 0:
			case 2, 3:
				frame, used, valid := handshake_ack_decode(plain[i:n], kind == 3)

				if !valid {
					break frames
				}

				i += used
				ack = true

				if level == p.crafted_level && handshake_ack_contains(frame, p.crafted_pn) {
					p.crafted_acked = true
				}
			case 0x1c:
				code, good := live_read_var(plain[:n], &i)

				if good {
					if p.closes == 0 {
						p.close_code = code
					}

					sync.atomic_add(&p.closes, 1)
				}

				lone = false
				break frames
			case:
				lone = false
				break frames
			}
		}

		if ack && level == p.crafted_level && p.held_n > 0 && !p.released {
			p.acks += 1

			if lone {
				p.lone_acks += 1
			}
		}
	}
}

fault_peer_step :: proc(p: ^Fault_Peer) {
	for _ in 0 ..< 32 {
		data: [4096]u8
		n, from, e := net.recv_udp(p.socket, data[:])

		if e != nil || n <= 0 {
			break
		}

		if from == p.server {
			fault_from_server(p, data[:n])
			continue
		}

		p.client = from
		p.have_client = true
		fault_from_client(p, data[:n])
		_, _ = net.send_udp(p.socket, data[:n], p.server)
	}

	if p.held_n > 0 && !p.released && time.tick_since(p.injected_at) >= FAULT_HOLD {
		p.released = true

		for &held in p.held {
			fault_send(p, held.data[:held.n])
		}
	}
}

Fault_Outcome :: struct {
	result:  Client_Result,
	elapsed: time.Duration,
}

// How long handshake_fault_run waits for the relay to read a close the
// client already sent: a hang guard, which only decides how soon a missing
// close is reported. The client sends the close before the request returns,
// and only the delivery to the relay's socket and the relay's thread, which
// a loaded host holds back (up to 0.9 s measured at load 340), stand between
// it and the count.
FAULT_CLOSE_WAIT :: 20 * time.Second

// want_close: the client is expected to have closed; the run returns once the
// relay has read that close, or after FAULT_CLOSE_WAIT.
handshake_fault_run :: proc(
	t: ^testing.T,
	p: ^Fault_Peer,
	want_close: bool,
	roots_pem: []u8 = #load("../../../tests/testdata/credentials/rsa2048-valid.pem"),
) -> Fault_Outcome {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	p.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = retry_test_handler,
		on_request_user = &p.probe,
	}
	port, ok := listener_listen(&p.listener)
	assert(ok)
	defer listener_close(&p.listener)
	p.socket = migration_relay_socket()
	defer net.close(p.socket)
	p.server = {net.IP4_Loopback, port}
	endpoint, _ := net.bound_endpoint(p.socket)
	worker := thread.create_and_start_with_poly_data(p, proc(p: ^Fault_Peer) {
		for !sync.atomic_load(&p.stop) {
			listener_step(&p.listener)
			fault_peer_step(p)
			sync.atomic_add(&p.steps, 1)
			thread.yield()
		}
	})
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, roots_pem); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	start := time.tick_now()
	outcome: Fault_Outcome
	pool_exchange_request(
		&outcome.result,
		pool,
		endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	outcome.elapsed = time.tick_since(start)
	pool_close(pool)

	// The client sent its CONNECTION_CLOSE before the request returned, but
	// the relay counts it only when its thread next runs.
	if want_close {
		until := time.tick_add(time.tick_now(), FAULT_CLOSE_WAIT)

		for sync.atomic_load(&p.closes) == 0 && time.tick_diff(time.tick_now(), until) > 0 {
			time.sleep(time.Millisecond)
		}
	} else {
		// The relay and the server read what the client sent last.
		testing.expect(t, h3_test_wait_read(&p.steps, p.socket, p.listener.socket), "the relay and the server read what the client sent")
	}

	sync.atomic_store(&p.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	delete(p.held)
	p.held = nil

	return outcome
}

handshake_fault_check :: proc(t: ^testing.T, fault: Handshake_Fault) {
	p := new(Fault_Peer)
	defer free(p)
	p.fault = fault
	o := handshake_fault_run(t, p, fault not_in HANDSHAKE_FAULT_POSITIVE && fault != .Close_Valid)
	r := &o.result
	scratch: [64]u8
	_, code := handshake_fault_payload(fault, scratch[:])
	testing.expectf(t, p.injected, "%v: nothing was injected", fault)
	testing.expectf(t, p.failure == "", "%v: %s", fault, p.failure)
	testing.expectf(t, o.elapsed < E2E_PROMPT, "%v: took %v", fault, o.elapsed)

	if fault in HANDSHAKE_FAULT_POSITIVE {
		testing.expectf(
			t,
			r.error == .None && r.status == 200 && string(r.body[:r.body_len]) == "retry-validated",
			"%v: error=%v status=%d reason=%s",
			fault,
			r.error,
			r.status,
			string(r.reason[:r.reason_len]),
		)
		testing.expectf(t, p.probe.calls == 1, "%v: %d requests reached the server", fault, p.probe.calls)
		testing.expectf(t, p.closes == 0, "%v: the client closed with 0x%x", fault, p.close_code)
	} else {
		testing.expectf(
			t,
			r.error == .Protocol && !r.sent && r.status == 0,
			"%v: error=%v sent=%v status=%d reason=%s",
			fault,
			r.error,
			r.sent,
			r.status,
			string(r.reason[:r.reason_len]),
		)
		testing.expectf(t, p.probe.calls == 0, "%v: %d requests reached the server", fault, p.probe.calls)

		if fault == .Close_Valid {
			testing.expectf(t, p.closes == 0, "%v: the client answered a close with 0x%x", fault, p.close_code)
		} else {
			testing.expectf(
				t,
				p.closes > 0 && p.close_code == code,
				"%v: closes=%d code=0x%x, want 0x%x",
				fault,
				p.closes,
				p.close_code,
				code,
			)
		}
	}

	if fault in HANDSHAKE_FAULT_CONTROLS {
		// Nothing the client sent while the flight was held acknowledged the
		// crafted packet, not even next to a PING; once the flight arrived,
		// an acknowledgement sent for it covered the crafted packet too.
		testing.expectf(t, p.released, "%v: the held flight was never released", fault)
		testing.expectf(
			t,
			p.acks == 0,
			"%v: %d packets acknowledged the non-eliciting packet while nothing else was owed (%d with nothing else)",
			fault,
			p.acks,
			p.lone_acks,
		)
	}

	if fault == .Sparse_Crypto || fault == .Padding_Only {
		testing.expectf(t, p.crafted_acked, "%v: packet %d was never acknowledged", fault, p.crafted_pn)
	}
}

// RFC 9000 section 13.2.1: a packet of PADDING, or of ACK frames, is not
// ack-eliciting and is acknowledged only when an ACK is sent for another
// reason.
@(test)
h3_client_does_not_acknowledge_non_eliciting_handshake_packets :: proc(t: ^testing.T) {

	for fault in HANDSHAKE_FAULT_CONTROLS {
		handshake_fault_check(t, fault)
	}
}

// Saba's former server-side http3_handshake cases, where an aioquic server
// carried the fault and Saba's binary was the client.
@(test)
h3_client_handshake_faults :: proc(t: ^testing.T) {

	for fault in Handshake_Fault {
		if fault not_in HANDSHAKE_FAULT_CONTROLS {
			handshake_fault_check(t, fault)
		}
	}
}

// A client that refuses the server's certificate tells the server why:
// CONNECTION_CLOSE with CRYPTO_ERROR, 0x0100 plus the TLS alert (RFC 9001
// section 4.8), in a Handshake packet, before it sends any request.
@(test)
h3_client_refuses_an_untrusted_server_with_crypto_error :: proc(t: ^testing.T) {
	p := new(Fault_Peer)
	defer free(p)
	p.passthrough = true
	o := handshake_fault_run(t, p, true, #load("../../../tests/testdata/mtls/root.pem"))
	testing.expectf(t, o.result.error == .Certificate && !o.result.sent, "error=%v sent=%v reason=%s", o.result.error, o.result.sent, string(o.result.reason[:o.result.reason_len]))
	testing.expect_value(t, p.probe.calls, 0)
	testing.expectf(t, p.closes > 0 && p.close_code == 0x100 + 48, "closes=%d code=0x%x", p.closes, p.close_code)
	testing.expectf(t, o.elapsed < E2E_PROMPT, "took %v", o.elapsed)
}
