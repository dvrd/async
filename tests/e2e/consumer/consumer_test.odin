package consumer_e2e

// A consumer of the library: a program that imports shared:async and nothing
// else of it (the harness fails the run when a file here imports
// shared:async/... or reaches into src/). It runs the unified server over
// HTTP/1.1, HTTP/2 and HTTP/3 at one port and the unified client against it
// over each protocol, with a GET and a pushed POST body.

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

CERT :: #load("../http/v3/testdata/rsa2048-valid.pem")
KEY :: #load("../http/v3/testdata/rsa2048.pem")
SERVER_NAME :: "synthetic.invalid"
BODY_BYTES :: 30000

// ---- The server side ----

Site :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	server:      async.Server,
	config:      async.Server_Config,
	begun:       bool,
	begin_error: async.Error,
	ready:       sync.Sema,
	done:        sync.Sema,
	// Requests answered and then closed, per protocol.
	closed:      [async.Protocol]int,
}

// One request's state, in request.user.
Answer :: struct {
	x:        async.Exchange_Body,
	body:     [dynamic]u8,
	answered: bool,
	text:     [64]u8,
}

protocol_name :: proc(p: async.Protocol) -> string {
	switch p {
	case .HTTP1:
		return "HTTP/1.1"
	case .H2:
		return "HTTP/2"
	case .H3:
		return "HTTP/3"
	}
	return "?"
}

handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	site := cast(^Site)user
	a := cast(^Answer)r.user
	if async.request_closed(r) {
		if a != nil {
			if a.answered && !async.request_reset(r) {
				intrinsics.atomic_add(&site.closed[async.request_protocol(r)], 1)
			}
			async.exchange_destroy(&a.x)
			delete(a.body)
			free(a, runtime.heap_allocator())
			r.user = nil
		}
		return .Done
	}
	if a == nil {
		a = new(Answer, runtime.heap_allocator())
		a.body = make([dynamic]u8, runtime.heap_allocator())
		r.user = a
	}
	if a.answered {
		return .Waiting
	}
	body: []u8
	switch async.request_path(r) {
	case "/hello":
		body = transmute([]u8)fmt.bprintf(a.text[:], "hello over %s", protocol_name(async.request_protocol(r)))
	case "/echo":
		buffer: [4096]u8
		for {
			n, error := async.request_body_read(r, buffer[:])
			#partial switch error.kind {
			case .None:
				append(&a.body, ..buffer[:n])
				continue
			case .Pending:
				return .Waiting
			case .Peer_Closed:
			case:
				return .Done
			}
			break
		}
		body = a.body[:]
	case:
		return .Done
	}
	assert(async.response_exchange_init(w, &a.x).kind == .None)
	assert(async.exchange_respond(&a.x, {status = 200, content_length = i64(len(body))}).kind == .None)
	chunk, copied := async.owned_copy_bounded(body, len(body))
	assert(copied.kind == .None)
	assert(async.exchange_submit(&a.x, &chunk) == .Accepted)
	assert(async.exchange_finish(&a.x).kind == .None)
	assert(async.response_send(w, &a.x).kind == .None)
	a.answered = true

	return .Waiting
}

site_resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^Site)data
	if !site.begun {
		site.begun = true
		site.begin_error = async.server_begin(&site.server, &site.task, site.config, handler, site)
		sync.post(&site.ready)
		if site.begin_error.kind != .None {
			return .Done
		}
	}

	return async.server_resume(&site.server)
}

// ---- The client side ----

Job :: struct {
	client:   int,
	method:   async.Http_Method,
	path:     string,
	body:     []u8,
	request:  async.Http_Request,
	url:      [96]u8,
	x:        async.Client_Exchange,
	begun:    bool,
	sent:     int,
	finished: bool,
	head:     bool,
	done:     bool,
	status:   int,
	protocol: async.Protocol,
	received: [dynamic]u8,
	error:    async.Error,
}

Runner :: struct {
	r:       ^async.Runtime,
	task:    async.Task,
	port:    int,
	configs: []async.Client_Config,
	clients: [3]async.Client,
	jobs:    []Job,
	begun:   bool,
	closing: bool,
	done:    sync.Sema,
}

runner_resume :: proc(data: rawptr) -> async.Resume_Result {
	run := cast(^Runner)data
	if !run.begun {
		run.begun = true
		for config, i in run.configs {
			assert(async.client_begin(&run.clients[i], &run.task, config).kind == .None)
		}
	}
	all := true
	for &j in run.jobs {
		if !j.done {
			job_step(run, &j)
		}
		all = all && j.done
	}
	if all && !run.closing {
		run.closing = true
		for i in 0 ..< len(run.configs) {
			_ = async.client_close(&run.clients[i], async.deadline_after(run.r, 2 * time.Second))
		}
	}
	result := async.Resume_Result.Waiting
	finished := true
	for i in 0 ..< len(run.configs) {
		step := async.client_resume(&run.clients[i])
		if step == .Yield {
			result = .Yield
		}
		finished = finished && step == .Done
	}

	return .Done if run.closing && finished else result
}

job_step :: proc(run: ^Runner, j: ^Job) {
	c := &run.clients[j.client]
	if !j.begun {
		j.request = {
			method = j.method,
			url    = fmt.bprintf(j.url[:], "https://%s:%d%s", SERVER_NAME, run.port, j.path),
		}
		length := i64(len(j.body)) if j.method == .POST else -1
		error := async.client_request_begin(c, &j.x, &j.request, length, async.deadline_after(run.r, 15 * time.Second))
		if error.kind != .None {
			j.error, j.done = error, true
			return
		}
		j.begun = true
	}
	for j.sent < len(j.body) {
		n, error := async.client_request_write(&j.x, j.body[j.sent:])
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			job_end(j, error)
			return
		}
		j.sent += n
	}
	if !j.finished {
		error := async.client_request_finish(&j.x)
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			job_end(j, error)
			return
		}
		j.finished = true
	}
	if !j.head {
		head, error := async.client_response_head(&j.x)
		if error.kind == .Pending {
			return
		}
		if error.kind != .None {
			job_end(j, error)
			return
		}
		j.head, j.status = true, head.status
	}
	buffer: [4096]u8
	for {
		n, error := async.client_response_read(&j.x, buffer[:])
		#partial switch error.kind {
		case .None:
			append(&j.received, ..buffer[:n])
			continue
		case .Pending:
			return
		case .Peer_Closed:
			job_end(j, {})
		case:
			job_end(j, error)
		}
		return
	}
}

job_end :: proc(j: ^Job, error: async.Error) {
	j.error = error
	j.protocol, _ = async.client_exchange_protocol(&j.x)
	async.client_exchange_destroy(&j.x)
	j.done = true
}

// A port free for both TCP and UDP, so the client reaches HTTP/3 at the TCP
// port, as on 443.
shared_port :: proc() -> int {
	for _ in 0 ..< 32 {
		listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
		assert(listen_error == nil)
		endpoint, _ := net.bound_endpoint(listener)
		udp, error := net.make_bound_udp_socket(net.IP4_Loopback, endpoint.port)
		net.close(listener)
		if error == nil {
			net.close(udp)
			return endpoint.port
		}
	}

	return 0
}

// The server answers each protocol, the client picks each, and every answered
// request saw request_closed: all through shared:async alone.
@(test)
consumer_serves_and_fetches_over_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()

	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 32, io_capacity = 64}).kind == .None)
	assert(async.start(&r).kind == .None)
	store, store_error := async.credential_store_from_pem(CERT, KEY, allocator)
	assert(store_error.kind == .None)
	roots := new(async.Root_Pool, allocator)
	defer free(roots, allocator)
	assert(async.root_pool_parse(roots, CERT, allocator) == nil)
	pool := new(async.H3_Pool, allocator)
	defer free(pool, allocator)
	assert(async.h3_pool_init(pool, {}, allocator).kind == .None)

	port := shared_port()
	site := new(Site, allocator)
	defer free(site, allocator)
	site.r = &r
	site.config = {
		endpoint  = {net.IP4_Loopback, port},
		tls       = async.Accept_TLS_Config{store = store},
		protocols = {.HTTP1, .H2, .H3},
		quic_port = port,
	}
	site.task = {
		data = site,
		resume = site_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^Site)data).server)
		},
		on_done = proc(data: rawptr) {
			site := cast(^Site)data
			async.server_destroy(&site.server)
			sync.post(&site.done)
		},
	}
	assert(async.spawn(&r, &site.task).kind == .None)
	testing.expect(t, sync.sema_wait_with_timeout(&site.ready, 5 * time.Second), "the server began")
	testing.expectf(t, site.begin_error.kind == .None, "server_begin: %v", site.begin_error)

	if site.begin_error.kind == .None {
		dial := async.Dial_Config {
			host = "127.0.0.1",
			port = port,
			tls  = async.Dial_TLS{server_name = SERVER_NAME, roots = roots},
		}
		configs := [3]async.Client_Config {
			{dial = dial, protocols = {.HTTP1}},
			{dial = dial, protocols = {.H2}},
			{dial = dial, protocols = {.H3}, h3_pool = pool},
		}
		expected := [3]async.Protocol{.HTTP1, .H2, .H3}
		body := make([]u8, BODY_BYTES, allocator)
		defer delete(body, allocator)
		for &c, i in body {
			c = u8('a' + (i * 5) % 26)
		}
		jobs: [6]Job
		for i in 0 ..< 3 {
			jobs[2 * i] = {client = i, method = .GET, path = "/hello"}
			jobs[2 * i + 1] = {client = i, method = .POST, path = "/echo", body = body}
		}
		for &j in jobs {
			j.received = make([dynamic]u8, allocator)
		}
		run := new(Runner, allocator)
		defer free(run, allocator)
		run^ = {
			r       = &r,
			port    = port,
			configs = configs[:],
			jobs    = jobs[:],
		}
		run.task = {
			data = run,
			resume = runner_resume,
			on_cancel = proc(data: rawptr) -> async.Resume_Result {
				run := cast(^Runner)data
				done := true
				for i in 0 ..< len(run.configs) {
					done = async.client_cancel(&run.clients[i]) == .Done && done
				}
				return .Done if done else .Yield
			},
			on_done = proc(data: rawptr) {
				run := cast(^Runner)data
				for i in 0 ..< len(run.configs) {
					async.client_destroy(&run.clients[i])
				}
				for &j in run.jobs {
					async.client_exchange_destroy(&j.x)
				}
				sync.post(&run.done)
			},
		}
		assert(async.spawn(&r, &run.task).kind == .None)
		finished := sync.sema_wait_with_timeout(&run.done, 40 * time.Second)
		testing.expect(t, finished, "the client task finished")
		if !finished {
			_ = async.cancel(&r, &run.task)
			_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
		}
		for &j in jobs {
			want := expected[j.client]
			testing.expectf(t, j.error.kind == .None && j.status == 200, "%v %s: %v %d", want, j.path, j.error, j.status)
			testing.expectf(t, j.protocol == want, "%s ran on %v (want %v)", j.path, j.protocol, want)
			if j.method == .GET {
				testing.expectf(t, string(j.received[:]) == fmt.tprintf("hello over %s", protocol_name(want)), "%v: %q", want, string(j.received[:]))
			} else {
				testing.expectf(t, string(j.received[:]) == string(body), "%v echoed %d bytes", want, len(j.received))
			}
			delete(j.received)
		}
	}

	async.server_shutdown(&site.server, async.deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 15 * time.Second), "the server finished")
	for p in async.Protocol {
		testing.expectf(t, intrinsics.atomic_load(&site.closed[p]) == 2, "%v: both requests closed after their answer", p)
	}
	async.h3_pool_close(pool)
	async.root_pool_destroy(roots)
	testing.expect_value(t, async.wait_idle(&r).kind, async.Error_Kind.None)
	async.shutdown(&r)
	testing.expect_value(t, async.join(&r).kind, async.Error_Kind.None)
	testing.expect_value(t, async.destroy(&r).kind, async.Error_Kind.None)
	testing.expect(t, async.credential_store_destroy(store).kind == .None, "store destroyed")
}
