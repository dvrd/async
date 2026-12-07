package async_e2e

import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

// A task that resolves one name through the facade's Resolve.
Resolver :: struct {
	task:      async.Task,
	r:         ^async.Runtime,
	config:    async.Dial_Config,
	resolve:   async.Resolve,
	begun:     bool,
	addresses: [4]net.Endpoint,
	count:     int,
	error:     async.Error,
	finished:  sync.Sema,
}

resolver_resume :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Resolver)data
	if !p.begun {
		p.begun = true
		if p.config.deadline == {} {
			p.config.deadline = async.deadline_after(p.r, 5 * time.Second)
		}
		if error := async.resolve_begin(&p.resolve, &p.task, p.config); error != nil {
			p.error = error
			return .Done
		}
	}
	addresses, error := async.resolve_finish(&p.resolve)
	if error == .Pending {
		return .Waiting if async.resolve_wait(&p.resolve) == .Pending else .Yield
	}
	p.error = error
	p.count = copy(p.addresses[:], addresses)
	async.resolve_destroy(&p.resolve)

	return .Done
}

resolve_once :: proc(r: ^async.Runtime, config: async.Dial_Config) -> (result: [4]net.Endpoint, count: int, error: async.Error) {
	p := new(Resolver, runtime.heap_allocator())
	p.r, p.config = r, config
	p.task = {
		data    = p,
		resume  = resolver_resume,
		on_done = proc(data: rawptr) {sync.post(&(cast(^Resolver)data).finished)},
	}
	assert(async.spawn(r, &p.task) == nil)
	// A hang guard: past it the resolver task still runs, so p is left to it
	// and the caller sees .Deadline_Exceeded.
	if !sync.sema_wait_with_timeout(&p.finished, 60 * time.Second) {
		return {}, 0, .Deadline_Exceeded
	}
	defer free(p, runtime.heap_allocator())

	return p.addresses, p.count, p.error
}

@(test)
resolve_applies_policy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	new_runtime(&r)

	config := async.Dial_Config {
		host           = "127.0.0.1",
		port           = 8443,
		address_policy = async.address_public_only,
	}
	_, count, error := resolve_once(&r, config)
	testing.expect_value(t, error, .Policy_Refused)
	testing.expect_value(t, count, 0)

	config.address_policy = nil
	addresses: [4]net.Endpoint
	addresses, count, error = resolve_once(&r, config)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 1)
	testing.expect_value(t, addresses[0], net.Endpoint{net.IP4_Loopback, 8443})

	end_runtime(t, &r)
}

// A nameserver that answers the A question among the next two and leaves the
// AAAA one unanswered.
resolve_fake_answers_a_only :: proc(socket: net.UDP_Socket) {
	for _ in 0 ..< 2 {
		packet: [512]u8
		n, from, error := net.recv_udp(socket, packet[:])
		if error != nil || n < 17 {
			return
		}
		at := 12
		for at < n && packet[at] != 0 {
			at += int(packet[at]) + 1
		}
		if at + 5 > n || int(packet[at + 1]) << 8 | int(packet[at + 2]) != 1 {
			continue
		}
		size := at + 5
		packet[2], packet[3], packet[7] = 0x81, 0x80, 1
		answer := [16]u8{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 42}
		copy(packet[size:], answer[:])
		_, _ = net.send_udp(socket, packet[:size + 16], from)
	}
}

// A dial asks A and AAAA at once by default. With A answered and AAAA silent,
// the lookup returns A once Dial_Config.dns_resolution_delay has passed, not
// after AAAA's attempt timeout. A negative delay is invalid.
//
// The result is the same either way, so the time is the claim: the attempt
// timeout is 30 s (the lookup's deadline a minute), and the bound is half of
// it, 75 times the 200 ms delay.
@(test)
resolve_both_families_waits_the_resolution_delay :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	new_runtime(&r)
	nameserver, bound := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(bound == nil)
	defer net.close(nameserver)
	assert(net.set_option(nameserver, .Receive_Timeout, 5 * time.Second) == nil)
	endpoint, named := net.bound_endpoint(nameserver)
	assert(named == nil)
	servers := []net.Endpoint{endpoint}
	worker := thread.create_and_start_with_poly_data(nameserver, resolve_fake_answers_a_only)

	config := async.Dial_Config {
		host                 = "both.test",
		port                 = 443,
		nameservers          = servers,
		dns_rounds           = 1,
		dns_attempt_timeout  = 30 * time.Second,
		dns_resolution_delay = 200 * time.Millisecond,
		deadline             = async.deadline_after(&r, time.Minute),
	}
	began := time.tick_now()
	addresses, count, error := resolve_once(&r, config)
	took := time.tick_since(began)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 1)
	testing.expect_value(t, addresses[0], net.Endpoint{net.IP4_Address{127, 0, 0, 42}, 443})
	testing.expectf(t, took >= 200 * time.Millisecond && took < config.dns_attempt_timeout / 2, "resolved in %v", took)

	config.dns_resolution_delay = -1
	_, _, error = resolve_once(&r, config)
	testing.expect_value(t, error, async.Error(async.General_Error.Invalid_Config))

	end_runtime(t, &r)
}

// A nameserver that answers the next two questions: A with two TEST-NET-1
// addresses (RFC 5737; they drop every SYN) and AAAA with ::1.
dial_fake_answers_silent_a_and_loopback_aaaa :: proc(socket: net.UDP_Socket) {
	for _ in 0 ..< 2 {
		packet: [512]u8
		n, from, error := net.recv_udp(socket, packet[:])
		if error != nil || n < 17 {
			return
		}
		at := 12
		for at < n && packet[at] != 0 {
			at += int(packet[at]) + 1
		}
		if at + 5 > n {
			continue
		}
		type := int(packet[at + 1]) << 8 | int(packet[at + 2])
		size := at + 5
		packet[2], packet[3] = 0x81, 0x80
		if type == 1 {
			packet[7] = 2
			for last in ([]u8{1, 2}) {
				answer := [16]u8{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, last}
				size += copy(packet[size:], answer[:])
			}
		} else {
			packet[7] = 1
			answer := [12]u8{0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16}
			size += copy(packet[size:], answer[:])
			// ::1
			packet[size + 15] = 1
			size += 16
		}
		_, _ = net.send_udp(socket, packet[:size], from)
	}
}

// A name resolves to two silent IPv4 addresses and a listening ::1. The dial
// races them as RFC 8305 asks: the families interleaved, so ::1 is the second
// attempt, started 250 ms after the first while that one is still pending.
// It connects well before the first attempt's share of the deadline would
// have run out. A negative connect_attempt_delay is invalid.
//
// The connection is the same either way, so the time is the claim: the
// deadline is a minute (the first attempt's share 30 s), and the bound is
// half that share, 60 times the 250 ms attempt delay.
@(test)
dial_races_past_a_silent_address :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	new_runtime(&r)
	listener, listen_error := e2e_listen_tcp({net.IP6_Loopback, 0})
	if listen_error != nil {
		testing.fail_now(t, "no IPv6 loopback listener")
	}
	defer net.close(listener)
	live, _ := net.bound_endpoint(listener)
	nameserver, bound := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(bound == nil)
	defer net.close(nameserver)
	assert(net.set_option(nameserver, .Receive_Timeout, 5 * time.Second) == nil)
	endpoint, named := net.bound_endpoint(nameserver)
	assert(named == nil)
	worker := thread.create_and_start_with_poly_data(nameserver, dial_fake_answers_silent_a_and_loopback_aaaa)

	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client = true
	client.dial = {
		host        = "race.test",
		port        = live.port,
		nameservers = []net.Endpoint{endpoint},
		dns_rounds  = 1,
	}
	client.timeout = time.Minute
	start := time.tick_now()
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	elapsed := time.tick_since(start)
	testing.expect_value(t, accept_error, net.Accept_Error.None)
	if accept_error == .None {
		e2e_close_tcp(accepted)
	}
	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, client.timeout))
	peer_expect_no_error(t, "client", client)
	testing.expect_value(t, client.handshakes, 1)
	testing.expectf(t, elapsed < client.timeout / 4, "connected %v after the dial began", elapsed)

	invalid := new(Peer, allocator)
	defer free(invalid, allocator)
	invalid.dial = {
		host                  = "127.0.0.1",
		port                  = live.port,
		connect_attempt_delay = -1,
	}
	peer_dial(invalid, &r)
	testing.expect(t, sync.sema_wait_with_timeout(&invalid.finished, 10 * time.Second))
	testing.expect_value(t, invalid.begin_error, async.Error(async.General_Error.Invalid_Config))

	end_runtime(t, &r)
}

// A client and a server Stream in one runtime: the dial resolves the literal,
// connects, and both ends negotiate h2 before the client's payload echoes back.
@(test)
dial_tls_to_accept :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(roots)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	payload: [ECHO_BYTES]u8
	test_payload(payload[:])
	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client, client.payload = true, payload[:]
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots, next_protos = ALPN_OFFER},
	}
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {
		certificates = {store},
		next_protos  = ALPN_OFFER,
	}
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	peer_expect_no_error(t, "client", client)
	peer_expect_no_error(t, "server", server)
	testing.expect_value(t, peer_protocol(client), "h2")
	testing.expect_value(t, peer_protocol(server), "h2")
	testing.expect_value(t, client.received, ECHO_BYTES)
	testing.expect(t, client.back == payload)
	testing.expect_value(t, server.echoed, ECHO_BYTES)
	testing.expect(t, client.quiescent_at_done && server.quiescent_at_done)

	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

// address_public_only refuses 127.0.0.1 after resolution and before any
// connect: the listener never sees a connection.
@(test)
dial_policy_rejects_loopback :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client = true
	client.dial = {
		host           = "127.0.0.1",
		port           = port,
		address_policy = async.address_public_only,
	}
	peer_dial(client, &r)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect_value(t, client.finish_error, .Policy_Refused)
	testing.expect_value(t, client.handshakes, 0)
	testing.expect(t, client.quiescent_at_done)

	assert(net.set_blocking(listener, false) == nil)
	accepted, _, accept_error := e2e_accept_tcp(listener)
	testing.expect_value(t, accept_error, net.Accept_Error.Would_Block)
	if accept_error == .None {
		net.close(accepted)
	}

	end_runtime(t, &r)
}

// The listener accepts and never answers: the TLS dial fails at its deadline,
// not at the engine's ten-second default.
@(test)
dial_handshake_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(roots)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client = true
	client.timeout = 300 * time.Millisecond
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots},
	}
	start := time.tick_now()
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	defer net.close(accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	elapsed := time.tick_since(start)
	testing.expect_value(t, client.finish_error, .Deadline_Exceeded)
	testing.expectf(t, elapsed >= 250 * time.Millisecond && elapsed < 5 * time.Second, "failed after %v", elapsed)
	testing.expect(t, client.quiescent_at_done)

	end_runtime(t, &r)
}

// A certificate the client's roots do not trust: dial_finish fails with a
// network error, not .Invalid_Config, and stream_failure has the TLS cause.
@(test)
dial_untrusted_certificate_keeps_the_tls_cause :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	// Roots of another CA: the server's chain does not lead to them.
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, H3E_CERT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(roots)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client = true
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots},
	}
	peer_dial(client, &r)
	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	server.accept = {certificates = {store}}
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expectf(t, async.is_network_error(client.finish_error), "dial_finish: %v", client.finish_error)
	testing.expectf(t, client.tls_error != nil, "stream_failure(...).tls: %v", client.tls_error)
	testing.expect(t, client.quiescent_at_done)

	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

// Dial_TLS.roots = nil means the platform's roots, as documented: the dial
// reaches the handshake and fails because the platform does not trust the
// synthetic certificate (an unknown CA), not before the dial with an
// Invalid_Config for the omitted trust. The waits are hang guards: the first
// use in a process loads the platform's roots through Security.framework's
// trust daemon, which every process on the host shares; it took 0.1 to 0.35 s
// alone and 8 to 10 s with 30 test processes loading at once, past the 10 s
// the waits, the dial's deadline and the server's handshake bound were.
@(test)
dial_nil_roots_use_the_platform_roots :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 150 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client = true
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = nil},
	}
	// The dial's own deadline: past the trust store load too.
	client.timeout = 60 * time.Second
	peer_dial(client, &r)
	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	server := new(Peer, allocator)
	defer free(server, allocator)
	server.role = .Accept_TLS
	// The server's handshake bound (10 s by default) is past the trust store
	// load too: a client still loading its roots is not done with its
	// handshake, and the server ended it at 10 s (TLS Internal_Error at the
	// client after some 11.5 s).
	server.accept = {certificates = {store}, handshake_timeout = 60 * time.Second}
	peer_accept(server, &r, accepted)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 60 * time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 60 * time.Second))
	testing.expectf(t, async.is_network_error(client.finish_error), "dial_finish: %v", client.finish_error)
	testing.expectf(
		t,
		client.tls_error == async.TLS_Protocol_Error.Unknown_Ca,
		"stream_failure(...).tls: %v",
		client.tls_error,
	)
	testing.expect(t, client.quiescent_at_done)

	end_runtime(t, &r)
	testing.expect(t, async.certificate_destroy(store) == nil)
}

// A TLS dial to a plaintext HTTP server: the first record type, 'H' (0x48),
// is no TLS content type, so the handshake fails at once with a TLS cause
// (RFC 8446 section 5: an unexpected record type ends the connection), well
// before the dial's deadline.
@(test)
dial_tls_to_a_plaintext_http_server_fails_at_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(roots)
	r: async.Runtime
	new_runtime(&r)
	listener, port := loopback_listener()
	defer net.close(listener)

	client := new(Peer, allocator)
	defer free(client, allocator)
	client.client = true
	client.timeout = 10 * time.Second
	client.dial = {
		host = "127.0.0.1",
		port = port,
		tls = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots},
	}
	start := time.tick_now()
	peer_dial(client, &r)

	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	defer net.close(accepted)
	answer := "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	_, _ = net.send_tcp(accepted, transmute([]u8)answer)

	testing.expect(t, sync.sema_wait_with_timeout(&client.finished, 10 * time.Second))
	elapsed := time.tick_since(start)
	testing.expectf(t, async.is_network_error(client.finish_error), "dial_finish: %v", client.finish_error)
	testing.expectf(t, client.finish_error != .Deadline_Exceeded, "dial_finish: %v", client.finish_error)
	testing.expectf(t, client.tls_error != nil, "stream_failure(...).tls: %v", client.tls_error)
	testing.expectf(t, elapsed < 3 * time.Second, "failed after %v", elapsed)
	testing.expect(t, client.quiescent_at_done)

	end_runtime(t, &r)
}
