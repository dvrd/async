package async_e2e

import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

@(test)
accept_tls_negotiates_h2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.credential_store_from_pem(CHAIN, KEY, allocator)
	assert(store_error.kind == .None)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		store = store,
		alpn  = ALPN_OFFER,
	}
	peer_accept(server, &r, accepted)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	protocol: [16]u8
	size, echoed := blocking_tls_client(t, client, payload[:], protocol[:])

	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expect_value(t, string(protocol[:size]), "h2")
	testing.expect_value(t, echoed, ECHO_BYTES)
	testing.expect_value(t, peer_protocol(server), "h2")
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	peer_expect_no_error(t, "server", server)
	testing.expect(t, server.quiescent_at_done)
	end_runtime(t, &r)
	testing.expect(t, async.credential_store_destroy(store).kind == .None)
}

@(test)
accept_tcp_echo :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TCP
	peer_accept(server, &r, accepted)

	payload, received: [ECHO_BYTES]u8
	test_payload(payload[:])
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	sent, send_error := net.send_tcp(client, payload[:])
	testing.expect(t, send_error == nil && sent == ECHO_BYTES)
	echoed := 0
	for echoed < ECHO_BYTES {
		n, recv_error := net.recv_tcp(client, received[echoed:])
		if recv_error != nil || n <= 0 {
			testing.expectf(t, false, "client recv: %v", recv_error)
			break
		}
		echoed += n
	}
	testing.expect_value(t, echoed, ECHO_BYTES)
	testing.expect(t, received == payload)
	net.close(client)

	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	testing.expect_value(t, server.protocol_size, 0)
	testing.expect_value(t, server.error.kind, async.Error_Kind.None)
	testing.expect(t, server.quiescent_at_done)
	end_runtime(t, &r)
}

// The client connects and never sends a ClientHello: accept_tls_finish fails
// with .Timeout at handshake_timeout (50-200 ms here, not the ten-second
// default), and the task retires with a quiescent Stream. The client's socket
// stays open, so the server ended the handshake.
@(test)
accept_tls_handshake_times_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.credential_store_from_pem(CHAIN, KEY, allocator)
	assert(store_error.kind == .None)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	defer net.close(client)

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		store             = store,
		alpn              = ALPN_OFFER,
		handshake_timeout = 150 * time.Millisecond,
	}
	start := time.tick_now()
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	elapsed := time.tick_since(start)
	testing.expect_value(t, server.finish_error.kind, async.Error_Kind.Timeout)
	testing.expect_value(t, server.error.kind, async.Error_Kind.Timeout)
	testing.expect_value(t, server.handshakes, 0)
	testing.expectf(t, elapsed >= 120 * time.Millisecond && elapsed < 5 * time.Second, "failed after %v", elapsed)
	testing.expect(t, server.quiescent_at_done)

	end_runtime(t, &r)
	testing.expect(t, async.credential_store_destroy(store).kind == .None)
}

// The client connects and says nothing, so the handshake waits. Cancelling the
// task aborts it: on_cancel keeps driving and retires only once the Stream is
// quiescent, and the socket is closed by then.
@(test)
accept_abort_reaches_quiescence :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.credential_store_from_pem(CHAIN, KEY, allocator)
	assert(store_error.kind == .None)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	defer net.close(client)

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		store = store,
		alpn  = ALPN_OFFER,
	}
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&server.waiting, 5 * time.Second))
	testing.expect_value(t, async.cancel(&r, &server.task).kind, async.Error_Kind.None)
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expect(t, server.cancels >= 1)
	testing.expect(t, server.quiescent_at_done)
	testing.expect_value(t, server.step, Step.Finished)
	testing.expect_value(t, server.handshakes, 0)

	// The server's side is closed: the client reads the end of the stream.
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	buffer: [16]u8
	n, _ := net.recv_tcp(client, buffer[:])
	testing.expect_value(t, n, 0)

	end_runtime(t, &r)
	testing.expect(t, async.credential_store_destroy(store).kind == .None)
}
