package async_e2e

import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

// Serves the certificate get_certificate_user points at, as a host's
// GetCertificate would choose one: a config a helper builds borrows no slice
// that ends with the helper.
e2e_certificate :: proc(hello: ^async.Client_Hello_Info, user: rawptr) -> ^async.Certificate {
	return cast(^async.Certificate)user
}

@(test)
accept_tls_negotiates_h2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		certificates = {store},
		next_protos  = ALPN_OFFER,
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
	testing.expect(t, async.certificate_destroy(store) == nil)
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
	testing.expect_value(t, server.error, nil)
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
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	defer net.close(client)

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		certificates             = {store},
		next_protos              = ALPN_OFFER,
		handshake_timeout = 150 * time.Millisecond,
	}
	start := time.tick_now()
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	elapsed := time.tick_since(start)
	testing.expect_value(t, server.finish_error, .Deadline_Exceeded)
	testing.expect_value(t, server.error, .Deadline_Exceeded)
	testing.expect_value(t, server.handshakes, 0)
	testing.expectf(t, elapsed >= 120 * time.Millisecond && elapsed < 5 * time.Second, "failed after %v", elapsed)
	testing.expect(t, server.quiescent_at_done)

	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

// The handshake_timeout of the test below, and how long its client idles
// after the handshake: past it. The bound is a hang guard: at 100 ms, under
// 12 parallel copies beside the e2e suite and CPU hogs, 8 of 300 handshakes
// failed at 100-193 ms, though the server completed them in 99 ms at most in
// the runs that passed and the client had in 4 of them finished by 31-109 ms.
// The server's task was not scheduled in time: what handshake_timeout bounds
// is the handshake as the server runs it, not the client's part.
ACCEPT_HANDSHAKE_BOUND :: 5 * time.Second
ACCEPT_IDLE_PAST_BOUND :: ACCEPT_HANDSHAKE_BOUND + 500 * time.Millisecond

// handshake_timeout bounds the handshake only: once it completed, the
// connection idles past it and still echoes over TLS.
@(test)
accept_tls_handshake_timeout_ends_with_the_handshake :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		certificates      = {store},
		next_protos       = ALPN_OFFER,
		handshake_timeout = ACCEPT_HANDSHAKE_BOUND,
	}
	peer_accept(server, &r, accepted)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	protocol: [16]u8
	_, echoed := blocking_tls_client(t, client, payload[:], protocol[:], ACCEPT_IDLE_PAST_BOUND)

	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expect_value(t, echoed, ECHO_BYTES)
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	testing.expect_value(t, server.handshakes, 1)
	peer_expect_no_error(t, "server", server)
	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

// The client connects and says nothing, so the handshake waits. Cancelling the
// task aborts it: on_cancel keeps driving and retires only once the Stream is
// quiescent, and the socket is closed by then.
@(test)
accept_abort_reaches_quiescence :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r: async.Runtime
	new_runtime(&r)
	client, accepted := loopback_pair()
	defer net.close(client)

	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		certificates = {store},
		next_protos  = ALPN_OFFER,
	}
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&server.waiting, 5 * time.Second))
	testing.expect_value(t, async.cancel(&r, &server.task), nil)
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
	testing.expect(t, async.certificate_destroy(store) == nil)
}

ACCEPT_LOCALHOST_CERT :: #load("../../testdata/mtls/server.pem")
ACCEPT_LOCALHOST_KEY :: #load("../../testdata/mtls/server-key.pem")
ACCEPT_LOCALHOST_ROOT :: #load("../../testdata/mtls/root.pem")

// One dial of server_name, trusting root, against a server Stream with
// config: the two peers when both have finished.
accept_tls_case :: proc(
	t: ^testing.T,
	config: async.Accept_TLS_Config,
	server_name: string,
	root: []u8,
) -> (
	client, server: ^Peer,
) {
	allocator := runtime.heap_allocator()
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, root, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(roots)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	client = new(Peer, allocator)
	client.client, client.payload = true, payload[:]
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = server_name, root_cas = roots},
	}
	peer_dial(client, &r)
	accepted, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	server = new(Peer, allocator)
	server.role = .Accept_TLS
	server.accept = config
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	end_runtime(t, &r)
	return
}

// Two certificates: each client gets the one whose leaf names the server it
// asked for (SNI), and a client that names none gets the first. Each dial
// trusts only the root of the certificate it must get.
@(test)
accept_tls_serves_the_certificate_that_names_the_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	// localhost and 127.0.0.1, under the mTLS root.
	localhost, localhost_error := async.certificate_from_pem(ACCEPT_LOCALHOST_CERT, ACCEPT_LOCALHOST_KEY, allocator)
	assert(localhost_error == nil)
	// synthetic.invalid, under ROOT.
	synthetic, synthetic_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(synthetic_error == nil)
	certificates := [2]^async.Certificate{localhost, synthetic}
	cases := [?]struct {
		server_name: string,
		root:        []u8,
	} {
		{SERVER_NAME, ROOT},
		{"localhost", ACCEPT_LOCALHOST_ROOT},
		// An address is sent without SNI: the first certificate.
		{"127.0.0.1", ACCEPT_LOCALHOST_ROOT},
	}
	for c in cases {
		client, server := accept_tls_case(t, {certificates = certificates[:]}, c.server_name, c.root)
		peer_expect_no_error(t, c.server_name, client)
		peer_expect_no_error(t, c.server_name, server)
		testing.expectf(t, client.received == ECHO_BYTES, "%s: the echo came back", c.server_name)
		free(client, allocator)
		free(server, allocator)
	}
	testing.expect(t, async.certificate_destroy(localhost) == nil)
	testing.expect(t, async.certificate_destroy(synthetic) == nil)
}

Accept_Chooser :: struct {
	cert:        ^async.Certificate,
	calls:       int,
	server_name: [64]u8,
	name_size:   int,
}

accept_choose :: proc(hello: ^async.Client_Hello_Info, user: rawptr) -> ^async.Certificate {
	chooser := cast(^Accept_Chooser)user
	chooser.calls += 1
	chooser.name_size = copy(chooser.server_name[:], hello.server_name)
	return chooser.cert
}

// get_certificate sees the ClientHello and what it returns is served; nil,
// with no certificates to fall back to, fails the handshake with
// Certificate_Error.No_Certificates.
@(test)
accept_tls_get_certificate_chooses_per_client_hello :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	localhost, localhost_error := async.certificate_from_pem(ACCEPT_LOCALHOST_CERT, ACCEPT_LOCALHOST_KEY, allocator)
	assert(localhost_error == nil)

	chooser := Accept_Chooser {
		cert = localhost,
	}
	config := async.Accept_TLS_Config {
		get_certificate      = accept_choose,
		get_certificate_user = &chooser,
	}
	client, server := accept_tls_case(t, config, "localhost", ACCEPT_LOCALHOST_ROOT)
	peer_expect_no_error(t, "client", client)
	peer_expect_no_error(t, "server", server)
	testing.expect_value(t, chooser.calls, 1)
	testing.expect_value(t, string(chooser.server_name[:chooser.name_size]), "localhost")
	free(client, allocator)
	free(server, allocator)

	chooser = {}
	client, server = accept_tls_case(t, config, "localhost", ACCEPT_LOCALHOST_ROOT)
	testing.expect_value(t, chooser.calls, 1)
	testing.expect(t, client.error != nil, "the client's handshake fails")
	testing.expect(t, server.error != nil, "the server's handshake fails")
	testing.expectf(
		t,
		server.tls_error == async.Certificate_Error.No_Certificates,
		"stream_failure(server): %v",
		server.tls_error,
	)
	free(client, allocator)
	free(server, allocator)
	testing.expect(t, async.certificate_destroy(localhost) == nil)
}
