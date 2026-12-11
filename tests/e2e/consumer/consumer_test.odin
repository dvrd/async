package consumer_e2e

// A consumer of the library: a program that imports shared:async and nothing
// else of it (the harness fails the run when a file here imports
// shared:async/... or reaches into src/). It runs the unified server over
// HTTP/1.1, HTTP/2 and HTTP/3 at one port, the unified client against it over
// each protocol with a GET and a pushed POST body, and a websocket echo over
// each protocol (ws_dial_*, ws_connect_h2, ws_connect_h3).

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

CERT :: #load("../../testdata/credentials/rsa2048-valid.pem")
KEY :: #load("../../testdata/credentials/rsa2048.pem")
SERVER_NAME :: "synthetic.invalid"
BODY_BYTES :: 30000
// Each side's wait for the other's Close and end. The default (a second) is
// a judgement on the peer; here it is only a hang guard, so a host that stalls
// a task for longer still sees the exchange complete.
WS_CLOSE_GUARD :: 20 * time.Second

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
	// Websocket sessions that ended cleanly, per protocol.
	ws_closed:   [async.Protocol]int,
}

// One request's state, in request.user.
Answer :: struct {
	x:        async.Exchange_Body,
	body:     [dynamic]u8,
	answered: bool,
	text:     [64]u8,
	session:  async.WS_Session,
	ws:       bool,
}

protocol_name :: proc(p: async.Protocol) -> string {
	switch p {
	case .HTTP1:
		return "HTTP/1.1"
	case .HTTP2:
		return "HTTP/2"
	case .HTTP3:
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
			if a.ws {
				if closing, ended := async.ws_session_closed(&a.session); ended && closing.clean {
					intrinsics.atomic_add(&site.ws_closed[async.request_protocol(r)], 1)
				}
				async.ws_session_destroy(&a.session)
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
	if a.answered || a.ws {
		return .Waiting
	}
	body: []u8
	switch async.request_path(r) {
	case "/ws":
		// An echo session over whichever protocol carried the request.
		config := async.WS_Session_Config {
			close_timeout = WS_CLOSE_GUARD,
			events = {on_message = proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
					_ = async.ws_session_message_send(s, message.kind, message.payload)
				}},
		}
		error := async.ws_accept(r, w, {}, &a.session, config)
		switch error {
		case nil:
			a.ws = true
		case .Pending:
		case:
			return .Done
		}
		return .Waiting
	case "/hello":
		body = transmute([]u8)fmt.bprintf(a.text[:], "hello over %s", protocol_name(async.request_protocol(r)))
	case "/echo":
		buffer: [4096]u8
		for {
			n, error := async.request_body_read(r, buffer[:])
			switch error {
			case nil:
				append(&a.body, ..buffer[:n])
				continue
			case .Pending:
				return .Waiting
			case .EOF:
			case:
				return .Done
			}
			break
		}
		body = a.body[:]
	case:
		return .Done
	}
	assert(async.response_exchange_init(w, &a.x) == nil)
	assert(async.exchange_respond(&a.x, {status = 200, content_length = i64(len(body))}) == nil)
	chunk, copied := async.owned_copy_bounded(body, len(body))
	assert(copied == nil)
	assert(async.exchange_submit(&a.x, &chunk) == .Accepted)
	assert(async.exchange_finish(&a.x) == nil)
	assert(async.response_send(w, &a.x) == nil)
	a.answered = true

	return .Waiting
}

site_resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^Site)data
	if !site.begun {
		site.begun = true
		site.begin_error = async.server_begin(&site.server, &site.task, site.config, handler, site)
		sync.post(&site.ready)
		if site.begin_error != nil {
			return .Done
		}
	}

	return async.server_resume(&site.server)
}

// ---- The client side ----

Job :: struct {
	client:   int,
	method:   async.HTTP_Method,
	path:     string,
	body:     []u8,
	request:  async.HTTP_Request,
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
			assert(async.client_begin(&run.clients[i], &run.task, config) == nil)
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
			_ = async.client_shutdown(&run.clients[i], async.deadline_after(run.r, 2 * time.Second))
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
		error := async.client_exchange_begin(c, &j.x, &j.request, length, {deadline = async.deadline_after(run.r, 15 * time.Second)})
		if error != nil {
			j.error, j.done = error, true
			return
		}
		j.begun = true
	}
	for j.sent < len(j.body) {
		n, error := async.client_exchange_write(&j.x, j.body[j.sent:])
		if error == .Pending {
			return
		}
		if error != nil {
			job_end(j, error)
			return
		}
		j.sent += n
	}
	if !j.finished {
		error := async.client_exchange_finish(&j.x)
		if error == .Pending {
			return
		}
		if error != nil {
			job_end(j, error)
			return
		}
		j.finished = true
	}
	if !j.head {
		head, error := async.client_exchange_head(&j.x)
		if error == .Pending {
			return
		}
		if error != nil {
			job_end(j, error)
			return
		}
		j.head, j.status = true, head.status
	}
	buffer: [4096]u8
	for {
		n, error := async.client_exchange_read(&j.x, buffer[:])
		switch error {
		case nil:
			append(&j.received, ..buffer[:n])
			continue
		case .Pending:
			return
		case .EOF:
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

// A TLS certificate failure is told apart by the Protocol_Error variant of
// TLS_Error, which a type switch names through the root.
@(test)
consumer_names_the_tls_protocol_error :: proc(t: ^testing.T) {
	e: async.TLS_Error = async.TLS_Protocol_Error.Bad_Certificate
	rejected := false
	#partial switch v in e {
	case async.TLS_Protocol_Error:
		rejected = v == .Bad_Certificate
	}
	testing.expect(t, rejected)
}

// The server answers each protocol, the client picks each, and every answered
// request saw request_closed: all through shared:async alone.
@(test)
consumer_serves_and_fetches_over_each_protocol :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	defer free_all(context.temp_allocator)
	allocator := runtime.heap_allocator()

	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 32, io_capacity = 64}) == nil)
	assert(async.start(&r) == nil)
	store, store_error := async.certificate_from_pem(CERT, KEY, allocator)
	assert(store_error == nil)
	// Borrowed by the server until it ends.
	certificates := [1]^async.Certificate{store}
	roots := new(async.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := async.cert_pool_parse(roots, CERT, allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	pool := new(async.H3_Pool, allocator)
	defer free(pool, allocator)
	assert(async.h3_pool_init(pool, {allocator = allocator}) == nil)

	port := shared_port()
	site := new(Site, allocator)
	defer free(site, allocator)
	site.r = &r
	site.config = {
		endpoint  = {net.IP4_Loopback, port},
		tls       = async.Accept_TLS_Config{certificates = certificates[:]},
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		quic_port = port,
		websocket = true,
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
	assert(async.spawn(&r, &site.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&site.ready, 5 * time.Second), "the server began")
	testing.expectf(t, site.begin_error == nil, "server_begin: %v", site.begin_error)

	if site.begin_error == nil {
		dial := async.Dial_Config {
			host = "127.0.0.1",
			port = port,
			tls  = async.Dial_TLS{server_name = SERVER_NAME, root_cas = roots},
		}
		configs := [3]async.Client_Config {
			{dial = dial, protocols = {.HTTP1}},
			{dial = dial, protocols = {.HTTP2}},
			{dial = dial, protocols = {.HTTP3}, h3_pool = pool},
		}
		expected := [3]async.Protocol{.HTTP1, .HTTP2, .HTTP3}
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
		assert(async.spawn(&r, &run.task) == nil)
		finished := sync.sema_wait_with_timeout(&run.done, 40 * time.Second)
		testing.expect(t, finished, "the client task finished")
		if !finished {
			_ = async.cancel(&r, &run.task)
			_ = sync.sema_wait_with_timeout(&run.done, 10 * time.Second)
		}
		for &j in jobs {
			want := expected[j.client]
			testing.expectf(t, j.error == nil && j.status == 200, "%v %s: %v %d", want, j.path, j.error, j.status)
			testing.expectf(t, j.protocol == want, "%s ran on %v (want %v)", j.path, j.protocol, want)
			if j.method == .GET {
				testing.expectf(t, string(j.received[:]) == fmt.tprintf("hello over %s", protocol_name(want)), "%v: %q", want, string(j.received[:]))
			} else {
				testing.expectf(t, string(j.received[:]) == string(body), "%v echoed %d bytes", want, len(j.received))
			}
			delete(j.received)
		}
	}

	if site.begin_error == nil {
		// A websocket echo over each protocol.
		clients := new([3]WS_Client, allocator)
		defer free(clients, allocator)
		for &c, i in clients {
			c.protocol = async.Protocol(i)
			c.port, c.roots, c.pool, c.path = port, roots, pool, "/ws"
			ws_client_start(&c, &r)
		}
		for &c in clients {
			finished := sync.sema_wait_with_timeout(&c.finished, 30 * time.Second)
			testing.expectf(t, finished, "the %v websocket client finished", c.protocol)
			if !finished {
				_ = async.cancel(&r, &c.task)
				_ = sync.sema_wait_with_timeout(&c.finished, 10 * time.Second)
			}
			testing.expectf(t, c.error == nil, "%v websocket: %v", c.protocol, c.error)
			testing.expectf(
				t,
				c.echo_n > 0 && string(c.echo[:c.echo_n]) == string(c.sent[:c.sent_n]),
				"%v websocket echoed %q",
				c.protocol,
				string(c.echo[:c.echo_n]),
			)
			testing.expectf(t, c.closed && c.close.clean, "%v websocket closed cleanly", c.protocol)
		}
	}

	async.server_shutdown(&site.server, async.deadline_after(&r, time.Second))
	testing.expect(t, sync.sema_wait_with_timeout(&site.done, 15 * time.Second), "the server finished")
	for p in async.Protocol {
		testing.expectf(t, intrinsics.atomic_load(&site.closed[p]) == 2, "%v: both requests closed after their answer", p)
		testing.expectf(t, intrinsics.atomic_load(&site.ws_closed[p]) == 1, "%v: the server's websocket session closed cleanly", p)
	}
	// While a lane is open the pool's keeper serves it: the first destroy
	// cancels the keeper and is refused, a later one closes the pool.
	destroyed := async.h3_pool_destroy(pool)
	for tries := 0; destroyed == .Task_Busy && tries < 10000; tries += 1 {
		time.sleep(time.Millisecond)
		destroyed = async.h3_pool_destroy(pool)
	}
	testing.expect_value(t, destroyed, nil)
	async.cert_pool_destroy(roots)
	testing.expect_value(t, async.wait_idle(&r), nil)
	async.shutdown(&r)
	testing.expect_value(t, async.join(&r), nil)
	testing.expect_value(t, async.destroy(&r), nil)
	testing.expect(t, async.certificate_destroy(store) == nil, "store destroyed")
}

// ---- A websocket client ----
// A websocket client over one protocol, on its own task: HTTP/1.1 through
// ws_dial_*, HTTP/2 through ws_connect_h2 on its own H2_Client, HTTP/3
// through ws_connect_h3 on a pool. It sends one text, closes once the echo
// came back, and records what it saw.
WS_Client :: struct {
	r:         ^async.Runtime,
	task:      async.Task,
	protocol:  async.Protocol,
	port:      int,
	path:      string,
	origin:    string,
	roots:     ^async.Cert_Pool,
	pool:      ^async.H3_Pool,
	alpn:      [1]string,
	stream:    async.Stream,
	dial:      async.WS_Dial,
	h2:        async.H2_Client,
	x:         async.H2_Exchange,
	tunnel:    async.H3_Client_Tunnel,
	session:   async.WS_Session,
	started:   bool,
	h2_on:     bool,
	connected: bool,
	ended:     bool,
	failed:    bool,
	// Results.
	status:    int,
	sent:      [32]u8,
	sent_n:    int,
	echo:      [32]u8,
	echo_n:    int,
	close:     async.WS_Close,
	closed:    bool,
	error:     async.Error,
	finished:  sync.Sema,
}

wsc_events :: proc(c: ^WS_Client) -> async.WS_Events {
	return {
		on_message = proc(s: ^async.WS_Session, message: ^async.WS_Message, user: rawptr) {
			c := cast(^WS_Client)user
			c.echo_n = copy(c.echo[:], message.payload)
			_ = async.ws_session_close(s, 1000, "done")
		},
		on_close = proc(s: ^async.WS_Session, close: ^async.WS_Close, user: rawptr) {
			c := cast(^WS_Client)user
			c.close, c.closed = close^, true
		},
		user = c,
	}
}

wsc_dial :: proc(c: ^WS_Client) -> async.Dial_Config {
	return {
		host     = "127.0.0.1",
		port     = c.port,
		deadline = async.deadline_after(c.r, 15 * time.Second),
		tls      = async.Dial_TLS{server_name = SERVER_NAME, root_cas = c.roots, next_protos = c.alpn[:] if c.protocol == .HTTP2 else nil},
	}
}

wsc_options :: proc(c: ^WS_Client) -> async.WS_Client_Options {
	return {authority = SERVER_NAME, path = c.path, origin = c.origin}
}

wsc_send :: proc(c: ^WS_Client) {
	text := fmt.bprintf(c.sent[:], "hello over %s", protocol_name(c.protocol))
	c.sent_n = len(text)
	if error := async.ws_session_message_send(&c.session, .Text, transmute([]u8)text); error != nil {
		c.error = error
	}
}

wsc_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^WS_Client)data
	switch c.protocol {
	case .HTTP1:
		if !c.started {
			c.started = true
			config := async.WS_Dial_Config {
				dial    = wsc_dial(c),
				options = wsc_options(c),
				session = {events = wsc_events(c), close_timeout = WS_CLOSE_GUARD},
			}
			if error := async.ws_dial_begin(&c.dial, &c.task, &c.stream, config); error != nil {
				c.error, c.failed = error, true
				return .Done
			}
		}
		if !c.connected && !c.failed {
			error := async.ws_dial_finish(&c.dial, &c.session)
			if error == .Pending {
				wait := async.ws_dial_wait(&c.dial)
				if wait == .Pending {
					return .Waiting
				}
				if wait == nil {
					return .Yield
				}
				error = wait
			}
			c.status = async.ws_dial_status(&c.dial)
			async.ws_dial_destroy(&c.dial)
			if error != nil {
				c.error, c.failed = error, true
				async.stream_abort(&c.stream)
			} else {
				c.connected = true
				wsc_send(c)
			}
		}
		if c.failed {
			_ = async.stream_drive(&c.stream)
			if async.stream_quiescent(&c.stream) {
				return .Done
			}
			return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
		}
		result := async.ws_session_resume(&c.session)
		if result == .Done {
			async.ws_session_destroy(&c.session)
			c.ended = true
		}
		return result
	case .HTTP2:
		if !c.started {
			c.started = true
			if error := async.dial_begin(&c.stream, &c.task, wsc_dial(c)); error != nil {
				c.error, c.failed = error, true
				return .Done
			}
		}
		if !c.h2_on {
			_ = async.stream_drive(&c.stream)
			error := async.dial_finish(&c.stream)
			if error == .Pending {
				return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
			}
			if error == nil {
				error = async.h2_client_begin(&c.h2, &c.task, &c.stream, {})
			}
			if error != nil {
				c.error, c.failed = error, true
				async.stream_abort(&c.stream)
				return .Done
			}
			c.h2_on = true
		}
		if !c.connected && !c.ended {
			error := async.ws_connect_h2(&c.h2, &c.x, wsc_options(c), &c.session, {events = wsc_events(c), close_timeout = WS_CLOSE_GUARD})
			if error == .Pending {
				return async.h2_client_resume(&c.h2)
			}
			if error != nil {
				c.error, c.ended = error, true
				_ = async.h2_client_shutdown(&c.h2, {})
				return async.h2_client_resume(&c.h2)
			}
			c.connected = true
			wsc_send(c)
		}
		if c.connected && !c.ended {
			result := async.ws_session_resume(&c.session)
			if result != .Done {
				return result
			}
			async.ws_session_destroy(&c.session)
			async.h2_exchange_destroy(&c.x)
			c.ended = true
			_ = async.h2_client_shutdown(&c.h2, {})
		}
		return async.h2_client_resume(&c.h2)
	case .HTTP3:
		if !c.started {
			c.started = true
			error := async.ws_connect_h3(c.pool, &c.tunnel, &c.task, wsc_options(c), wsc_dial(c), &c.session, {events = wsc_events(c), close_timeout = WS_CLOSE_GUARD})
			if error != nil {
				c.error, c.failed = error, true
				return .Done
			}
			c.connected = true
			wsc_send(c)
		}
		result := async.ws_session_resume(&c.session)
		if result == .Done {
			async.ws_session_destroy(&c.session)
			c.ended = true
		}
		return result
	}

	return .Done
}

ws_client_start :: proc(c: ^WS_Client, r: ^async.Runtime) {
	c.r = r
	c.alpn = {async.ALPN_H2}
	c.task = {
		data      = c,
		resume    = wsc_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			c := cast(^WS_Client)data
			if c.connected && !c.ended {
				if result := async.ws_session_cancel(&c.session); result != .Done {
					return result
				}
				async.ws_session_destroy(&c.session)
				if c.protocol == .HTTP2 {
					async.h2_exchange_destroy(&c.x)
				}
				c.ended = true
			}
			if c.h2_on {
				return async.h2_client_cancel(&c.h2)
			}
			if c.protocol != .HTTP3 && c.started {
				async.ws_dial_destroy(&c.dial)
				async.stream_abort(&c.stream)
				_ = async.stream_drive(&c.stream)
				if !async.stream_quiescent(&c.stream) {
					return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
				}
			}
			return .Done
		},
		on_done   = proc(data: rawptr) {
			c := cast(^WS_Client)data
			if c.h2_on {
				async.h2_client_destroy(&c.h2)
			}
			if c.protocol != .HTTP3 && c.started {
				async.stream_destroy(&c.stream)
			}
			sync.post(&c.finished)
		},
	}
	assert(async.spawn(r, &c.task) == nil)
}

