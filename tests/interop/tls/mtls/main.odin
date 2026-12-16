package main

// The native side of the mutual-TLS matrix that peer.go drives: the unified
// Server (TCP or HTTP/3) asking for client certificates, and the unified
// Client and a bare async TLS client presenting them. Usage:
//
//	main <mode> <fixtures> <endpoint> <identity> <policy> <pass|fail>
//
// server, server-h3: print READY 127.0.0.1:<port>, serve until stdin closes,
// then check what the handler saw. client, client-h3, async: one request to
// endpoint.

import "core:fmt"
import "core:nbio"
import "core:net"
import "core:os"
import "core:sync"
import "core:time"
import async "shared:async"
import "shared:async/tls"

load_store :: proc(dir, name: string) -> ^async.Certificate {
	cert, e := os.read_entire_file(fmt.tprintf("%s/%s.pem", dir, name), context.allocator)
	assert(e == nil)
	defer delete(cert)
	key, ke := os.read_entire_file(fmt.tprintf("%s/%s-key.pem", dir, name), context.allocator)
	assert(ke == nil)
	defer delete(key)
	owner, se := async.certificate_from_pem(cert, key)
	assert(se == nil)
	return owner
}

fingerprint :: proc(owner: ^async.Certificate) -> [32]u8 {
	sum, fe := async.certificate_fingerprint(owner)
	assert(fe == nil)
	return sum
}

start_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 64, io_capacity = 128}) == nil)
	assert(async.start(r) == nil)
}

stop_runtime :: proc(r: ^async.Runtime) {
	assert(async.wait_idle(r) == nil)
	async.shutdown(r)
	assert(async.join(r) == nil)
	assert(async.destroy(r) == nil)
}

// ---- server, server-h3: the unified Server ----

App :: struct {
	task:              async.Task,
	server:            async.Server,
	config:            async.Server_Config,
	begun:             bool,
	begin_error:       async.Error,
	port, quic_port:   int,
	ready, done:       sync.Sema,
	// What request_peer_identity must say, and what the handler saw.
	identity:          bool,
	expected:          [32]u8,
	requests, matched: int,
}

handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^App)user
	peer := async.request_peer_identity(r)
	sync.atomic_add(&app.requests, 1)
	if peer.authenticated == app.identity && (!app.identity || peer.certificate_sha256 == app.expected) {
		sync.atomic_add(&app.matched, 1)
	}
	_ = async.response_text(w, 200, "OK")
	return .Done
}

server_resume :: proc(data: rawptr) -> async.Resume_Result {
	app := cast(^App)data
	if !app.begun {
		app.begun = true
		app.begin_error = async.server_begin(&app.server, &app.task, app.config, handler, app)
		if app.begin_error != nil {
			sync.post(&app.ready)
			return .Done
		}
		app.port = async.server_port(&app.server)
		app.quic_port = async.server_quic_port(&app.server)
		sync.post(&app.ready)
	}
	return async.server_resume(&app.server)
}

serve :: proc(mode, dir, identity: string, auth: ^async.Client_Auth_Config, expect: bool) {
	r: async.Runtime
	start_runtime(&r)
	server_store := load_store(dir, "server")
	app := new(App)
	app.identity = identity != "none"
	if app.identity {
		client := load_store(dir, identity)
		app.expected = fingerprint(client)
		assert(async.certificate_destroy(client) == nil)
	}
	app.config = {
		endpoint  = {net.IP4_Loopback, 0},
		tls       = async.Accept_TLS_Config{certificates = {server_store}, client_auth = auth},
		protocols = {.HTTP1, .HTTP2},
		// A test server: the pools prefault at startup, so a small explicit
		// limit, not three quarters of the machine.
		memory_limit = 64 * 1024 * 1024,
	}
	if mode == "server-h3" {
		// The HTTP/3 listener takes tls.certificates and tls.client_auth.
		app.config.protocols = {.HTTP1, .HTTP2, .HTTP3}
	}
	app.task = {
		data      = app,
		resume    = server_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^App)data).server)
		},
		on_done   = proc(data: rawptr) {
			app := cast(^App)data
			async.server_destroy(&app.server)
			sync.post(&app.done)
		},
	}
	assert(async.spawn(&r, &app.task) == nil)
	assert(sync.sema_wait_with_timeout(&app.ready, 5 * time.Second))
	fmt.assertf(app.begin_error == nil, "server_begin: %v", app.begin_error)
	fmt.printf("READY 127.0.0.1:%d\n", app.quic_port if mode == "server-h3" else app.port)
	// The peer closes stdin once its client finished.
	buffer: [64]u8
	for {
		n, e := os.read(os.stdin, buffer[:])
		if n <= 0 || e != nil {
			break
		}
	}
	async.server_shutdown(&app.server, async.deadline_after(&r, time.Second))
	assert(sync.sema_wait_with_timeout(&app.done, 10 * time.Second))
	stop_runtime(&r)
	requests, matched := sync.atomic_load(&app.requests), sync.atomic_load(&app.matched)
	fmt.assertf(requests == (1 if expect else 0), "the handler ran %d times", requests)
	fmt.assertf(matched == requests, "request_peer_identity matched in %d of %d requests", matched, requests)
	assert(async.certificate_destroy(server_store) == nil)
	free(app)
}

// ---- client, client-h3: the unified Client ----

Run :: struct {
	r:        ^async.Runtime,
	task:     async.Task,
	client:   async.Client,
	config:   async.Client_Config,
	request:  async.HTTP_Request,
	x:        async.Client_Exchange,
	started:  bool,
	begun:    bool,
	sent:     bool,
	head:     bool,
	finished: bool,
	status:   int,
	protocol: async.Protocol,
	body:     [dynamic]u8,
	error:    async.Error,
	done:     sync.Sema,
}

run_end :: proc(run: ^Run, error: async.Error) {
	run.error = error
	run.finished = true
	run.protocol, _ = async.client_exchange_protocol(&run.x)
	async.client_exchange_destroy(&run.x)
	_ = async.client_shutdown(&run.client, async.deadline_after(run.r, 2 * time.Second))
}

run_step :: proc(run: ^Run) {
	if !run.begun {
		run.begun = true
		deadline := async.deadline_after(run.r, 4 * time.Second)
		if error := async.client_exchange_begin(&run.client, &run.x, &run.request, -1, {deadline = deadline}); error != nil {
			run_end(run, error)
			return
		}
	}
	if !run.sent {
		error := async.client_exchange_finish(&run.x)
		if error == .Pending {
			return
		}
		if error != nil {
			run_end(run, error)
			return
		}
		run.sent = true
	}
	if !run.head {
		head, error := async.client_exchange_head(&run.x)
		if error == .Pending {
			return
		}
		if error != nil {
			run_end(run, error)
			return
		}
		run.head = true
		run.status = head.status
	}
	buffer: [256]u8
	for {
		n, error := async.client_exchange_read(&run.x, buffer[:])
		switch error {
		case nil:
			append(&run.body, ..buffer[:n])
			continue
		case .Pending:
			return
		case .EOF:
			run_end(run, {})
		case:
			run_end(run, error)
		}
		return
	}
}

client_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^Run)data
	if !run.started {
		run.started = true
		if error := async.client_begin(&run.client, &run.task, run.config); error != nil {
			run.error = error
			return .Done
		}
	}
	if !run.finished {
		run_step(run)
	}
	return async.client_resume(&run.client)
}

request :: proc(mode, endpoint: string, roots: ^async.Cert_Pool, owner: ^async.Certificate, expect: bool) {
	address, valid := net.parse_endpoint(endpoint)
	assert(valid)
	r: async.Runtime
	start_runtime(&r)
	pool: async.H3_Pool
	run := new(Run)
	run.r = &r
	run.config = {
		dial = {
			host = "127.0.0.1",
			port = address.port,
			tls  = async.Dial_TLS {
				server_name = "localhost",
				root_cas = roots,
				certificates = []^async.Certificate{owner} if owner != nil else nil,
			},
		},
	}
	if mode == "client-h3" {
		// HTTP/3 alone: no fallback to TCP hides an HTTP/3 refusal.
		assert(async.h3_pool_init(&pool, {}) == nil)
		run.config.protocols = {.HTTP3}
		run.config.h3_pool = &pool
	}
	run.request = {
		method = .GET,
		url    = fmt.tprintf("https://localhost:%d/", address.port),
	}
	run.task = {
		data      = run,
		resume    = client_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.client_cancel(&(cast(^Run)data).client)
		},
		on_done   = proc(data: rawptr) {
			run := cast(^Run)data
			async.client_exchange_destroy(&run.x)
			async.client_destroy(&run.client)
			sync.post(&run.done)
		},
	}
	assert(async.spawn(&r, &run.task) == nil)
	assert(sync.sema_wait_with_timeout(&run.done, 15 * time.Second))
	stop_runtime(&r)
	if mode == "client-h3" {
		assert(async.h3_pool_destroy(&pool) == nil)
	}
	fmt.assertf(run.finished, "the exchange did not end: %v", run.error)
	if expect {
		fmt.assertf(
			run.error == nil && run.status == 200 && string(run.body[:]) == "OK",
			"%v %d %q",
			run.error,
			run.status,
			string(run.body[:]),
		)
	} else {
		fmt.assertf(run.error != nil, "succeeded: %d %q", run.status, string(run.body[:]))
	}
	if mode == "client-h3" {
		fmt.assertf(run.protocol == .HTTP3, "ran over %v", run.protocol)
	}
	delete(run.body)
	free(run)
}

// ---- async: a bare TLS client (shared:async/tls) over core:nbio ----

Client :: struct {
	owner:          tls.Async_Conn,
	tcp:            nbio.TCP_Async_Connection,
	hs:             tls.Async_Handshake_Operation,
	read, close:    net.Async_Operation,
	bytes:          [2]u8,
	n:              int,
	expect, closed: bool,
}

close_done :: proc(op: ^net.Async_Operation) {s := cast(^Client)op.user_data; s.closed = true}

close_client :: proc(s: ^Client) {
	s.close = {
		callback  = close_done,
		user_data = s,
	}
	assert(net.async_close(tls.async_connection(&s.owner), &s.close) == nil)
}

read_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Client)op.user_data
	if !s.expect {
		assert(op.result.err != nil)
		close_client(s)
		return
	}
	assert(op.result.err == nil && op.result.count > 0)
	s.n += op.result.count
	if s.n == 2 {
		assert(string(s.bytes[:]) == "OK")
		close_client(s)
	} else {
		assert(net.async_read(tls.async_connection(&s.owner), &s.read, s.bytes[s.n:]) == nil)
	}
}

hs_done :: proc(op: ^tls.Async_Handshake_Operation) {
	s := cast(^Client)op.user_data
	if op.err != nil {
		assert(!s.expect)
		close_client(s)
		return
	}
	s.read = {
		callback  = read_done,
		user_data = s,
	}
	assert(
		net.async_read(tls.async_connection(&s.owner), &s.read, s.bytes[:], time.tick_add(time.tick_now(), 3 * time.Second)) ==
		nil,
	)
}

bare :: proc(endpoint: string, roots: ^async.Cert_Pool, owner: ^async.Certificate, expect: bool) {
	config := tls.Config {
		root_cas          = roots.roots[:roots.count],
		certificates      = []^tls.Certificate{owner} if owner != nil else nil,
		server_name       = "localhost",
		handshake_timeout = 3 * time.Second,
	}
	assert(nbio.acquire_thread_event_loop() == nil)
	defer nbio.release_thread_event_loop()
	socket, e := net.dial_tcp(endpoint)
	assert(e == nil)
	s := Client {
		expect = expect,
	}
	assert(nbio.tcp_async_connection_init(&s.tcp, socket) == nil)
	assert(tls.async_client(&s.owner, nbio.tcp_async_connection(&s.tcp), nbio.async_executor(), config) == nil)
	s.hs = {
		callback  = hs_done,
		user_data = &s,
	}
	assert(tls.async_handshake(&s.owner, &s.hs) == nil)
	assert(nbio.run() == nil)
	assert(s.closed)
}

main :: proc() {
	assert(len(os.args) == 7)
	mode, dir, endpoint, identity, policy, want :=
		os.args[1], os.args[2], os.args[3], os.args[4], os.args[5], os.args[6]
	expect := want == "pass"
	roots: async.Cert_Pool
	if added, roots_error := async.cert_pool_load_file(&roots, fmt.tprintf("%s/root.pem", dir)); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer async.cert_pool_destroy(&roots)
	auth := async.Client_Auth_Config {
		client_auth  = .Require_And_Verify_Client_Cert,
		client_cas = roots.roots[:roots.count],
	}
	if policy == "request" {
		auth.client_auth = .Verify_Client_Cert_If_Given
	}
	switch mode {
	case "server", "server-h3":
		serve(mode, dir, identity, &auth, expect)
	case "client", "client-h3", "async":
		owner: ^async.Certificate
		if identity != "none" {
			owner = load_store(dir, identity)
		}
		if mode == "async" {
			bare(endpoint, &roots, owner, expect)
		} else {
			request(mode, endpoint, &roots, owner, expect)
		}
		if owner != nil {
			assert(async.certificate_destroy(owner) == nil)
		}
	case:
		fmt.panicf("unknown mode %s", mode)
	}
	fmt.println("PASS", mode, identity, policy, want)
}
