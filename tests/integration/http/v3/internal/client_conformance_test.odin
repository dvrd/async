package http3

// The HTTP/3 client against a server whose datagrams are rewritten on the
// way: Saba's former http3_conformance client cases (an aioquic server behind
// a relay). The server is this package's listener; the relay runs on the
// listener's thread between its steps.
//
// vn_ignore: Version Negotiation packets the client must ignore (a foreign
// destination connection ID; a list that names the version it offered)
// arrive before the server's answer, and the handshake completes.
// vn_abort: a valid Version Negotiation without a version the client
// supports ends the attempt with .Protocol "version negotiation" before any
// request is sent; the server never hears of it.
// coalesce: the server's Initial and Handshake packets arrive again in one
// datagram, and again in front of its first 1-RTT packet; the client discards
// the duplicates (and packets of levels it dropped) and completes.

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

Conformance_Case :: enum {
	VN_Ignore,
	VN_Abort,
	Coalesce,
}

Conformance_Relay :: struct {
	listener:       Server,
	probe:          Retry_Probe,
	socket:         net.UDP_Socket,
	server, client: net.Endpoint,
	have_client:    bool,
	stop:           bool,
	mode:           Conformance_Case,
	// The client's first Initial, forwarded after the VN packets.
	first:          [4096]u8,
	first_n:        int,
	first_at:       time.Tick,
	vn_sent:        int,
	forwarded:      int,
	// The server's last Initial and Handshake packets, for coalescing.
	initial:        [1500]u8,
	initial_n:      int,
	handshake:      [1500]u8,
	handshake_n:    int,
	coalesced:      bool,
	prefixed:       bool,
	prefixed_size:  int,
	// The worker's steps, for h3_test_wait_read.
	steps:          int,
}

conformance_server :: proc(r: ^Conformance_Relay, data: []u8) {
	if !r.have_client {
		return
	}

	if r.mode != .Coalesce {
		_, _ = net.send_udp(r.socket, data, r.client)
		return
	}

	have_handshake, have_short := false, false
	at := 0

	for at < len(data) {
		view, consumed, e := quic.packet_decode_v1(data[at:], CLIENT_CID)

		if e != .None || consumed <= 0 {
			break
		}

		packet := data[at:at + consumed]
		at += consumed

		#partial switch view.kind {
		case .Initial:
			r.initial_n = copy(r.initial[:], packet)
		case .Handshake:
			r.handshake_n = copy(r.handshake[:], packet)
			have_handshake = true
		case .One_RTT:
			have_short = true
		}
	}

	if r.initial_n > 0 && r.handshake_n > 0 {
		pair: [3000]u8
		pn := copy(pair[:], r.initial[:r.initial_n])
		pn += copy(pair[pn:], r.handshake[:r.handshake_n])

		if have_handshake && !have_short && !r.coalesced {
			// The Handshake packet goes out behind a duplicate Initial.
			r.coalesced = true
			_, _ = net.send_udp(r.socket, pair[:pn], r.client)
			return
		}

		if have_short && !r.prefixed && pn + len(data) <= 4096 {
			combined: [4096]u8
			cn := copy(combined[:], pair[:pn])
			cn += copy(combined[cn:], data)
			r.prefixed = true
			r.prefixed_size = cn
			_, _ = net.send_udp(r.socket, combined[:cn], r.client)
			return
		}
	}

	_, _ = net.send_udp(r.socket, data, r.client)
}

conformance_client :: proc(r: ^Conformance_Relay, data: []u8) {
	if r.mode == .Coalesce || r.vn_sent > 0 && r.mode == .VN_Ignore && r.first_n == 0 {
		_, _ = net.send_udp(r.socket, data, r.server)
		r.forwarded += 1
		return
	}

	if r.vn_sent > 0 {
		// VN_Abort: nothing reaches the server.
		return
	}

	view, _, e := quic.packet_decode_v1(data)

	if e != .None || view.kind != .Initial {
		return
	}

	dcid := view.invariant.destination_id
	scid := view.invariant.source_id
	packet: [600]u8

	if r.mode == .VN_Ignore {
		wrong: [20]u8
		wn := copy(wrong[:], scid)
		wrong[0] ~= 1
		n, ve := quic.version_negotiation_encode(packet[:], wrong[:wn], dcid, []u32{0x7a7a7a7a})
		assert(ve == .None)
		_, _ = net.send_udp(r.socket, packet[:n], r.client)
		n, ve = quic.version_negotiation_encode(packet[:], scid, dcid, []u32{1, 0x7a7a7a7a})
		assert(ve == .None)
		_, _ = net.send_udp(r.socket, packet[:n], r.client)
		r.vn_sent = 2
		r.first_n = copy(r.first[:], data)
		r.first_at = time.tick_now()
		return
	}

	n, ve := quic.version_negotiation_encode(packet[:], scid, dcid, []u32{0x7a7a7a7a})
	assert(ve == .None)
	_, _ = net.send_udp(r.socket, packet[:n], r.client)
	r.vn_sent = 1
}

conformance_step :: proc(r: ^Conformance_Relay) {
	for _ in 0 ..< 32 {
		data: [4096]u8
		n, from, e := net.recv_udp(r.socket, data[:])

		if e != nil || n <= 0 {
			break
		}

		if from == r.server {
			conformance_server(r, data[:n])
			continue
		}

		r.client = from
		r.have_client = true
		conformance_client(r, data[:n])
	}

	// The client's Initial reaches the server after the VN packets were read.
	if r.first_n > 0 && time.tick_since(r.first_at) >= 20 * time.Millisecond {
		_, _ = net.send_udp(r.socket, r.first[:r.first_n], r.server)
		r.forwarded += 1
		r.first_n = 0
	}
}

conformance_run :: proc(t: ^testing.T, r: ^Conformance_Relay) -> (result: Client_Result, elapsed: time.Duration) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	r.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = retry_test_handler,
		on_request_user = &r.probe,
	}
	port, ok := listener_listen(&r.listener)
	assert(ok)
	defer listener_close(&r.listener)
	r.socket = migration_relay_socket()
	defer net.close(r.socket)
	r.server = {net.IP4_Loopback, port}
	endpoint, _ := net.bound_endpoint(r.socket)
	worker := thread.create_and_start_with_poly_data(r, proc(r: ^Conformance_Relay) {
		for !sync.atomic_load(&r.stop) {
			listener_step(&r.listener)
			conformance_step(r)
			sync.atomic_add(&r.steps, 1)
			thread.yield()
		}
	})
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	start := time.tick_now()
	pool_exchange_request(
		&result,
		pool,
		endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	elapsed = time.tick_since(start)
	pool_close(pool)
	// The relay and the server read what the client sent last.
	testing.expect(t, h3_test_wait_read(&r.steps, r.socket, r.listener.socket), "the relay and the server read what the client sent")
	sync.atomic_store(&r.stop, true)
	thread.join(worker)
	thread.destroy(worker)

	return
}

@(test)
h3_client_conformance_relay :: proc(t: ^testing.T) {

	for mode in Conformance_Case {
		r := new(Conformance_Relay)
		defer free(r)
		r.mode = mode
		result, elapsed := conformance_run(t, r)
		reason := string(result.reason[:result.reason_len])
		testing.expectf(t, elapsed < E2E_PROMPT, "%v: took %v", mode, elapsed)

		switch mode {
		case .VN_Ignore:
			testing.expectf(
				t,
				result.error == .None && result.status == 200 && r.vn_sent == 2 && r.forwarded > 0,
				"%v: error=%v status=%d reason=%s vn=%d",
				mode,
				result.error,
				result.status,
				reason,
				r.vn_sent,
			)
			testing.expect_value(t, r.probe.calls, 1)
		case .VN_Abort:
			testing.expectf(
				t,
				result.error == .Protocol && reason == "version negotiation" && !result.sent && result.status == 0,
				"%v: error=%v reason=%s sent=%v status=%d",
				mode,
				result.error,
				reason,
				result.sent,
				result.status,
			)
			testing.expect_value(t, r.vn_sent, 1)
			testing.expect_value(t, r.listener.admitted, 0)
			testing.expect_value(t, r.probe.calls, 0)
		case .Coalesce:
			testing.expectf(
				t,
				result.error == .None && result.status == 200 && r.coalesced && r.prefixed,
				"%v: error=%v status=%d reason=%s coalesced=%v prefixed=%v",
				mode,
				result.error,
				result.status,
				reason,
				r.coalesced,
				r.prefixed,
			)
			testing.expect_value(t, r.probe.calls, 1)
		}
	}
}
