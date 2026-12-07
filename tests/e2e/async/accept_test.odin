package async_e2e

import "base:intrinsics"
import "base:runtime"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/tls"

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
	e2e_close_tcp(client)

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
	cache: ^async.Session_Cache = nil,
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
		tls = async.Dial_TLS {
			server_name = server_name,
			root_cas = roots,
			client_session_cache = cache,
			remember_tickets = cache != nil,
		},
	}
	peer_dial(client, &r)
	accepted, _, accept_error := e2e_accept_tcp(listener)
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

// Tickets that allow early data, as a host shares them with HTTP/3, serve
// TCP too: TLS over TCP issues tickets that offer no 0-RTT, and a client
// that offers one is served.
@(test)
accept_tls_serves_tickets_that_allow_early_data :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	keys := new(async.Server_Ticket_Keys, allocator)
	defer free(keys, allocator)
	assert(async.server_ticket_keys_init(keys) == nil)
	replay := new(tls.Anti_Replay, allocator)
	defer free(replay, allocator)
	assert(tls.anti_replay_init(replay, 64, allocator) == nil)
	early := tls.Server_Early_Data_Config {
		replay  = replay,
		max_age = 10 * time.Second,
	}
	tickets := async.Server_Ticket_Config {
		keys         = keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	cache := new(async.Session_Cache, allocator)
	defer free(cache, allocator)
	config := async.Accept_TLS_Config {
		certificates = {store},
		tickets      = &tickets,
	}

	client, server := accept_tls_case(t, config, SERVER_NAME, ROOT, cache)
	peer_expect_no_error(t, "full client", client)
	peer_expect_no_error(t, "full server", server)
	testing.expect(t, client.received == ECHO_BYTES, "the full handshake's echo came back")
	free(client, allocator)
	free(server, allocator)
	session: tls.Session
	testing.expect(t, tls.session_cache_get(cache, SERVER_NAME, time.now(), &session), "a ticket was stored")
	testing.expect(t, !session.saw_early_data, "the ticket offers no early data")

	client, server = accept_tls_case(t, config, SERVER_NAME, ROOT, cache)
	peer_expect_no_error(t, "resumed client", client)
	peer_expect_no_error(t, "resumed server", server)
	testing.expect(t, client.received == ECHO_BYTES, "the resumed handshake's echo came back")
	free(client, allocator)
	free(server, allocator)

	async.server_ticket_keys_destroy(keys)
	tls.anti_replay_close(replay)
	testing.expect(t, async.certificate_destroy(store) == nil)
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

// The handshake_timeout of the stalled-server tests below, and how far past it
// the server's task is held: the client's Finished waits for the test, so
// whether it reached the server's socket before the deadline is the test's
// choice, not the host's scheduling.
// The deadline leaves the handshake time to reach the stall on a loaded host.
STALL_HANDSHAKE_TIMEOUT :: 5 * time.Second
STALL_PAST_DEADLINE :: 300 * time.Millisecond

// A TLS client whose first write after it read the server's flight (its
// Finished) waits until the test releases it.
Held_Client :: struct {
	socket:     net.TCP_Socket,
	inner:      net.Connection,
	transport:  net.TCP_Connection,
	got_server: bool,
	held:       bool,
	// Set (atomically) when the Finished is about to be written.
	holding_now: bool,
	// Posted when the Finished is about to be written; the write waits on
	// release; written is posted once the released write returned (the
	// Finished is in the server's socket).
	holding, release, written: sync.Sema,
	handshake:  tls.Error,
	done:       sync.Sema,
	worker:     ^thread.Thread,
}

held_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	h := cast(^Held_Client)data
	n, error := h.inner.read(h.inner.data, dst)
	if n > 0 {
		h.got_server = true
	}
	return n, error
}

held_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	h := cast(^Held_Client)data
	if h.got_server && !h.held {
		h.held = true
		intrinsics.atomic_store(&h.holding_now, true)
		sync.post(&h.holding)
		_ = sync.sema_wait_with_timeout(&h.release, 20 * time.Second)
		n, error := h.inner.write(h.inner.data, src)
		sync.post(&h.written)
		return n, error
	}
	return h.inner.write(h.inner.data, src)
}

held_client_run :: proc(h: ^Held_Client) {
	defer sync.post(&h.done)
	allocator := runtime.heap_allocator()
	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := tls.cert_pool_parse(roots, ROOT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	h.transport.socket = h.socket
	h.inner = net.tcp_connection(&h.transport)
	held := net.Connection {
		data = h,
		read = held_read,
		write = held_write,
		close = proc(data: rawptr) -> net.Network_Error {
			h := cast(^Held_Client)data
			return h.inner.close(h.inner.data)
		},
		set_read_deadline = proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
			h := cast(^Held_Client)data
			return h.inner.set_read_deadline(h.inner.data, deadline)
		},
		set_write_deadline = proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
			h := cast(^Held_Client)data
			return h.inner.set_write_deadline(h.inner.data, deadline)
		},
	}
	conn := new(tls.Conn, allocator)
	defer free(conn, allocator)
	config := tls.Config {
		server_name = SERVER_NAME,
		root_cas    = roots.roots[:roots.count],
		next_protos = ALPN_OFFER,
	}
	assert(tls.client(conn, held, config, allocator) == nil)
	h.handshake = tls.handshake_until(conn, time.time_add(time.now(), 15 * time.Second))
	// Closes the transport, and with it h.socket.
	_ = tls.abort(conn)
}

// The accepting side: once the client's Finished is ready to go, its task
// lets it go (or not) and stalls past the handshake deadline, then judges
// the handshake.
Stall_Server :: struct {
	task:      async.Task,
	r:         ^async.Runtime,
	socket:    async.Socket,
	stream:    async.Stream,
	config:    async.Accept_TLS_Config,
	client:    ^Held_Client,
	// Whether the client's Finished is sent before the stall, and whether its
	// write returned before the task looked.
	send_finished: bool,
	written:       bool,
	begun:     time.Tick,
	stalled:   bool,
	step:      enum {
		Begin,
		Handshake,
		Quiesce,
		Finished,
	},
	error:     async.Error,
	handshakes: int,
	finished:  sync.Sema,
}

stall_server_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^Stall_Server)data
	for {
		switch s.step {
		case .Begin:
			s.begun = time.tick_now()
			if error := async.accept_tls_begin(&s.stream, &s.task, s.socket, s.config); error != nil {
				s.error = error
				_ = async.close(s.socket)
				s.step = .Finished
				continue
			}
			s.step = .Handshake
		case .Handshake:
			if !s.stalled && intrinsics.atomic_load(&s.client.holding_now) {
				// The server's flight is out and the client's Finished is
				// ready: it goes now (or never), and the task is held past
				// the deadline before it looks.
				s.stalled = true
				if s.send_finished {
					// The Finished goes now, and is in the socket before the
					// task looks: the client's thread may itself be late.
					sync.post(&s.client.release)
					s.written = sync.sema_wait_with_timeout(&s.client.written, 20 * time.Second)
				}
				past := STALL_HANDSHAKE_TIMEOUT + STALL_PAST_DEADLINE - time.tick_since(s.begun)
				if past > 0 {
					time.sleep(past)
				}
			}
			error := async.accept_tls_finish(&s.stream)
			if error == .Pending {
				switch async.accept_tls_wait(&s.stream) {
				case nil:
					return .Yield
				case .Pending:
					return .Waiting
				case:
				}
				error = async.accept_tls_finish(&s.stream)
				if error == .Pending {
					return .Yield
				}
			}
			s.error = error
			if error == nil {
				s.handshakes += 1
			}
			async.stream_abort(&s.stream)
			s.step = .Quiesce
		case .Quiesce:
			_ = async.stream_drive(&s.stream)
			if async.stream_quiescent(&s.stream) {
				async.stream_destroy(&s.stream)
				s.step = .Finished
				continue
			}
			if async.stream_wait(&s.stream, false, false, async.deadline_after(s.r, 50 * time.Millisecond)) == .Pending {
				return .Waiting
			}
			return .Yield
		case .Finished:
			return .Done
		}
	}
}

stall_run :: proc(t: ^testing.T, send_finished: bool) -> (server: ^Stall_Server, client: ^Held_Client) {
	allocator := runtime.heap_allocator()
	store, store_error := async.certificate_from_pem(CHAIN, KEY, allocator)
	assert(store_error == nil)
	r := new(async.Runtime, allocator)
	defer free(r, allocator)
	new_runtime(r)
	native, accepted := loopback_pair()

	client = new(Held_Client, allocator)
	client.socket = native
	client.worker = thread.create_and_start_with_poly_data(client, held_client_run)
	server = new(Stall_Server, allocator)
	server^ = {
		r             = r,
		client        = client,
		send_finished = send_finished,
		config        = {certificates = {store}, next_protos = ALPN_OFFER, handshake_timeout = STALL_HANDSHAKE_TIMEOUT},
	}
	server.task = {
		data      = server,
		resume    = stall_server_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			s := cast(^Stall_Server)data
			if s.step == .Begin || s.step == .Finished {
				return .Done
			}
			async.stream_abort(&s.stream)
			s.step = .Quiesce
			return .Yield
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Stall_Server)data).finished)},
	}
	assert(async.register(r, &server.task) == nil)
	adopted: async.Runtime_Error
	server.socket, adopted = async.adopt(r, &server.task, accepted)
	assert(adopted == nil)
	assert(async.wake(r, &server.task))

	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 20 * time.Second), "the server task finished")
	// A client held back is let go now, to see the server's end.
	sync.post(&client.release)
	testing.expect(t, sync.sema_wait_with_timeout(&client.done, 20 * time.Second), "the client finished")
	thread.join(client.worker)
	thread.destroy(client.worker)
	// The client's tls.abort closed native: closing it again here would close
	// whatever descriptor reused the number meanwhile, another test's.
	end_runtime(t, r)
	testing.expect(t, async.certificate_destroy(store) == nil)
	return
}

// The server never charges the client for its own scheduling: its task is
// held past handshake_timeout while the client's Finished already sits in
// its socket, and the handshake completes from that input when the task
// looks, as I/O is taken in before timers are judged.
@(test)
accept_tls_handshake_takes_queued_input_before_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	server, client := stall_run(t, true)
	defer free(server, runtime.heap_allocator())
	defer free(client, runtime.heap_allocator())
	testing.expectf(t, server.stalled && server.written, "the server's task was held past its deadline with the Finished in its socket")
	testing.expectf(t, server.error == nil && server.handshakes == 1, "the handshake completed from the queued Finished: %v", server.error)
	testing.expectf(t, client.handshake == nil, "client handshake: %v", client.handshake)
}

// A client whose Finished has not arrived when the stalled server looks still
// fails the handshake at its deadline: the bound stays a wall-clock one for a
// peer that is slow.
@(test)
accept_tls_handshake_times_out_without_the_clients_finished :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	server, client := stall_run(t, false)
	defer free(server, runtime.heap_allocator())
	defer free(client, runtime.heap_allocator())
	testing.expectf(t, server.stalled, "the server's task was held past its deadline")
	testing.expectf(t, server.error == .Deadline_Exceeded && server.handshakes == 0, "the handshake timed out: %v", server.error)
}
