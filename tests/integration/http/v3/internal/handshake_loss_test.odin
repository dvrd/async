package http3

// One datagram of the server's first flight is lost on the way to the client.
// The handshake recovers by retransmission well inside its deadline, with and
// without Retry, instead of stalling until it expires.

import "shared:async/tls"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Loss_Relay :: struct {
	socket:         net.UDP_Socket,
	server, client: net.Endpoint,
	stop, have:     bool,
	drop_kind:      quic.Packet_Kind,
	dropped:        int,
	seen_initial, seen_handshake: int,
	client_handshake_sent: bool,
	client_initial_after_handshake: int,
}

loss_relay_packet :: proc(r: ^Loss_Relay, packet: []u8, from: net.Endpoint) {
	view, _, e := quic.packet_decode_v1(packet, CLIENT_CID)

	if from == r.server {
		if !r.have {
			return
		}

		if e == .None && view.kind == .Initial {
			r.seen_initial += 1
		}

		if e == .None && view.kind == .Handshake {
			r.seen_handshake += 1
		}

		if e == .None && view.kind == r.drop_kind && r.dropped == 0 {
			r.dropped += 1
			return
		}

		_, _ = net.send_udp(r.socket, packet, r.client)
	} else {
		// The client does not coalesce: the first packet of its datagram is
		// the only one.
		sent, _, sent_error := quic.packet_decode_v1(packet, LIVE_SCID_LEN)

		if sent_error == .None && sent.kind == .Handshake {
			r.client_handshake_sent = true
		}

		if sent_error == .None && sent.kind == .Initial && r.client_handshake_sent {
			r.client_initial_after_handshake += 1
		}

		r.client = from
		r.have = true
		_, _ = net.send_udp(r.socket, packet, r.server)
	}
}

handshake_loss_exchange :: proc(t: ^testing.T, retry: bool, kind: quic.Packet_Kind) -> (Client_Result, Loss_Relay) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	if retry {
		server.listener.config.retry = &tokens
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Retry_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	defer thread.destroy(worker)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	relay: Loss_Relay
	relay.drop_kind = kind
	socket, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)
	relay.socket = socket
	relay.server = {net.IP4_Loopback, port}
	endpoint, _ := net.bound_endpoint(socket)
	relay_worker := thread.create_and_start_with_poly_data(&relay, proc(r: ^Loss_Relay) {
		for !sync.atomic_load(&r.stop) {
			buf: [4096]u8
			n, from, e := net.recv_udp(r.socket, buf[:])

			if e == nil && n > 0 {
				loss_relay_packet(r, buf[:n], from)
			}
		}
	})
	pool := new(Pool)
	defer free(pool)
	result: Client_Result
	pool_exchange_request(
		&result,
		pool,
		endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	pool_close(pool)
	sync.atomic_store(&relay.stop, true)
	thread.join(relay_worker)
	thread.destroy(relay_worker)
	net.close(relay.socket)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)

	return result, relay
}

@(test)
h3_handshake_recovers_a_lost_server_initial :: proc(t: ^testing.T) {
	r, relay := handshake_loss_exchange(t, false, .Initial)
	testing.expect_value(t, r.error, Client_Error.None)
	testing.expect_value(t, r.status, 200)
	testing.expect_value(t, relay.dropped, 1)
	testing.expect_value(t, relay.client_initial_after_handshake, 0)
}

@(test)
h3_handshake_recovers_a_lost_server_initial_after_retry :: proc(t: ^testing.T) {
	r, relay := handshake_loss_exchange(t, true, .Initial)
	testing.expect_value(t, r.error, Client_Error.None)
	testing.expect_value(t, r.status, 200)
	testing.expect_value(t, relay.dropped, 1)
	testing.expect_value(t, relay.client_initial_after_handshake, 0)
}

@(test)
h3_handshake_recovers_a_lost_server_handshake_after_retry :: proc(t: ^testing.T) {
	r, relay := handshake_loss_exchange(t, true, .Handshake)
	testing.expect_value(t, r.error, Client_Error.None)
	testing.expect_value(t, r.status, 200)
	testing.expect_value(t, relay.dropped, 1)
	testing.expect_value(t, relay.client_initial_after_handshake, 0)
}

@(test)
h3_handshake_recovers_a_lost_server_handshake :: proc(t: ^testing.T) {
	r, relay := handshake_loss_exchange(t, false, .Handshake)
	testing.expect_value(t, r.error, Client_Error.None)
	testing.expect_value(t, r.status, 200)
	testing.expect_value(t, relay.dropped, 1)
	testing.expect_value(t, relay.client_initial_after_handshake, 0)
}
