package http3

import "base:runtime"
import "core:bytes"
import "core:mem"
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
	Initial_Trailing_Crypto,
	Handshake_Trailing_Crypto,
	Weak_Key_Share,
}

HANDSHAKE_FAULT_POSITIVE :: bit_set[Handshake_Fault]{.Bad_Tag, .Invalid_Initial, .Padding_Only, .Ack_Only, .Sparse_Crypto}
HANDSHAKE_FAULT_CONTROLS :: bit_set[Handshake_Fault]{.Padding_Only, .Ack_Only}
HANDSHAKE_FAULT_FORWARD :: HANDSHAKE_FAULT_POSITIVE + {.Initial_Trailing_Crypto, .Handshake_Trailing_Crypto}
FAULT_HOLD :: 400 * time.Millisecond
FAULT_SPARSE_PREFIX :: 66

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
		put(dst, &n, 0x40, 0x01)
		code = 0x07
	case .Appclose:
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
		put(dst, &n, 0x06, 0x00, 0x01, 0xff, 0x1c, 0x00, 0x00, 0x00, 0x06)
	case .Bad_Tag:
		put(dst, &n, 0x01)
	case .Invalid_Initial:
		put(dst, &n, 0x40, 0x01)
	case .Padding_Only:
		put(dst, &n, 0x00, 0x00, 0x00, 0x00)
	case .Ack_Only:
		put(dst, &n, 0x02, 0x00, 0x00, 0x00, 0x00)
	case .Sparse_Crypto:
	case .Initial_Trailing_Crypto, .Handshake_Trailing_Crypto:
		code = 0x0a
	case .Weak_Key_Share:
		code = 0x100 + 47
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
	held:           [dynamic]Fault_Held,
	held_n:         int,
	released:       bool,
	crafted_level:  int,
	crafted_pn:     u64,
	crafted_acked:  bool,
	acks:           int,
	lone_acks:      int,
	closes:         int,
	close_code:     u64,
	failure:        string,
	passthrough:    bool,
	steps:          int,
	last:           [4096]u8,
	last_n:         int,
	repeated:       bool,
}

fault_peer_live :: proc(p: ^Fault_Peer) -> ^Live {
	for c in p.listener.peers {
		s := live_of(c)

		if s != nil && s.installed && s.handshake != nil {
			return s
		}
	}

	return nil
}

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

		if level == 1 {
			cn += copy(combined[cn:], initial)
		}

		fault_hold(p, data)
	case .Initial_Trailing_Crypto:
		n = live_write_crypto(plain[:], u64(s.send_n[0]), []u8{0x02})
		n = 1100
		bn = fault_seal(p, s, 0, plain[:n], bad[:])
		p.injected = true
		p.injected_at = time.tick_now()
		fault_send(p, bad[:bn])
		fault_send(p, data)
		return
	case .Weak_Key_Share:
		hello := plain[:]
		n = live_write_crypto(hello, 0, s.crypto.send[0][:s.send_n[0]])
		share := bytes.index(hello[:n], []u8{0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20})
		assert(share > 0)
		mem.zero_slice(hello[share + 8:][:32])
		n = 1100
		cn = fault_seal(p, s, 0, plain[:n], combined[:])
	case .Handshake_Trailing_Crypto:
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
		bn = fault_seal(p, s, 1, plain[:n], bad[:])
		cn = copy(combined[:], bad[:bn])
		cn += copy(combined[cn:], initial)
	}

	p.injected = true
	p.injected_at = time.tick_now()
	fault_send(p, combined[:cn])
}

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

fault_keep_last :: proc(p: ^Fault_Peer, data: []u8) {
	view, _, e := quic.packet_decode_v1(data, LIVE_SCID_LEN)

	if e == .None && (view.kind == .Initial || view.kind == .Handshake) {
		p.last_n = copy(p.last[:], data)
	}
}

fault_repeat_last :: proc(p: ^Fault_Peer) {
	if p.repeated || p.last_n == 0 {
		return
	}

	for c in p.listener.peers {
		if s := live_of(c); s != nil && s.adopted && s.handshake == nil {
			p.repeated = true
			fault_from_client(p, p.last[:p.last_n])
			_, _ = net.send_udp(p.socket, p.last[:p.last_n], p.server)
			return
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
		fault_keep_last(p, data[:n])
		_, _ = net.send_udp(p.socket, data[:n], p.server)
	}

	fault_repeat_last(p)

	if p.held_n > 0 && !p.released && time.tick_since(p.injected_at) >= FAULT_HOLD {
		p.released = true

		for &held in p.held {
			fault_send(p, held.data[:held.n])
		}
	}
}

Fault_Outcome :: struct {
	result: Client_Result,
}

FAULT_CLOSE_WAIT :: 20 * time.Second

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
	pool_close(pool)

	if want_close {
		until := time.tick_add(time.tick_now(), FAULT_CLOSE_WAIT)

		for sync.atomic_load(&p.closes) == 0 && time.tick_diff(time.tick_now(), until) > 0 {
			time.sleep(time.Millisecond)
		}
	} else {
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

	if fault in HANDSHAKE_FAULT_POSITIVE {
		testing.expectf(
			t,
			r.error == .None && r.status == .OK && string(r.body[:r.body_len]) == "retry-validated",
			"%v: error=%v status=%d reason=%s",
			fault,
			r.error,
			r.status,
			string(r.reason[:r.reason_len]),
		)
		testing.expectf(t, p.repeated, "%v: no handshake packet came again after the server's handshake", fault)
		testing.expectf(t, p.probe.calls == 1, "%v: %d requests reached the server", fault, p.probe.calls)
		testing.expectf(t, p.closes == 0, "%v: the client closed with 0x%x", fault, p.close_code)
	} else {
		testing.expectf(
			t,
			r.error == .Protocol && !r.sent && r.status == .None,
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

@(test)
h3_client_does_not_acknowledge_non_eliciting_handshake_packets :: proc(t: ^testing.T) {

	for fault in HANDSHAKE_FAULT_CONTROLS {
		handshake_fault_check(t, fault)
	}
}

@(test)
h3_client_handshake_faults :: proc(t: ^testing.T) {

	for fault in Handshake_Fault {
		if fault not_in HANDSHAKE_FAULT_CONTROLS {
			handshake_fault_check(t, fault)
		}
	}
}

@(test)
h3_client_refuses_an_untrusted_server_with_crypto_error :: proc(t: ^testing.T) {
	p := new(Fault_Peer)
	defer free(p)
	p.passthrough = true
	o := handshake_fault_run(t, p, true, #load("../../../tests/testdata/mtls/root.pem"))
	testing.expectf(t, o.result.error == .Certificate && !o.result.sent, "error=%v sent=%v reason=%s", o.result.error, o.result.sent, string(o.result.reason[:o.result.reason_len]))
	testing.expect_value(t, p.probe.calls, 0)
	testing.expectf(t, p.closes > 0 && p.close_code == 0x100 + 48, "closes=%d code=0x%x", p.closes, p.close_code)
}
