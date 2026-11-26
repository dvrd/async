package async_e2e

// The unified server (src/server.odin) over real loopback sockets: curl over
// HTTP/1.1, HTTP/2 and HTTP/3 against one handler, cleartext HTTP/2 with prior
// knowledge, HTTP/1.1 requests that see request_closed after their response,
// and a shutdown that resets a request still open at its deadline. The
// unified client's tests (client_test.odin) use the same site.

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

US_ECHO_BYTES :: 20000
// /slow answers this long after it arrived, from a Deferred another thread
// completes.
US_SLOW :: 100 * time.Millisecond

US_Route :: enum {
	Missing,
	Hello,
	Echo,
	Slow,
	Hold,
}

// A unified server on its accept task, and what its handler saw.
US_App :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	server:      async.Server,
	config:      async.Server_Config,
	store:       ^async.Credential_Store,
	begun:       bool,
	begin_error: async.Error,
	port:        int,
	quic_port:   int,
	ready:       sync.Sema,
	done:        sync.Sema,
	finished:    bool,
	// Per protocol: requests seen, requests closed after their answer, and
	// requests reset.
	requests:    [async.Protocol]int,
	closed:      [async.Protocol]int,
	resets:      [async.Protocol]int,
	// /hold: the handler is waiting; then it saw the request reset.
	hold_open:   bool,
	hold_reset:  bool,
}

// One request's handler state, in request.user.
US_Req :: struct {
	app:      ^US_App,
	route:    US_Route,
	x:        async.Exchange_Body,
	answered: bool,
	body:     [dynamic]u8,
	started:  time.Tick,
	deferred: bool,
	out:      [160]u8,
}

us_route :: proc(path: string) -> US_Route {
	target := path
	if end := strings.index_byte(target, '?'); end >= 0 {
		target = target[:end]
	}
	switch target {
	case "/hello":
		return .Hello
	case "/echo":
		return .Echo
	case "/slow":
		return .Slow
	case "/hold":
		return .Hold
	}

	return .Missing
}

us_protocol_name :: proc(p: async.Protocol) -> string {
	switch p {
	case .HTTP1:
		return "HTTP1"
	case .H2:
		return "H2"
	case .H3:
		return "H3"
	}
	return "?"
}

// A port free for both TCP and UDP on loopback, so one Client reaches the
// server's TCP listener and its HTTP/3 listener at the same port, as on 443.
us_shared_port :: proc() -> int {
	for _ in 0 ..< 32 {
		listener, port := loopback_listener()
		udp, error := net.make_bound_udp_socket(net.IP4_Loopback, port)
		net.close(listener)
		if error == nil {
			net.close(udp)
			return port
		}
	}

	return 0
}

us_runtime :: proc(r: ^async.Runtime) {
	assert(async.init(r, {workers = 2, task_capacity = 64, io_capacity = 128}).kind == .None)
	assert(async.start(r).kind == .None)
}

// TLS with the HTTP/3 test certificate (synthetic.invalid), for TCP and QUIC.
us_tls :: proc(app: ^US_App) -> async.Accept_TLS_Config {
	if app.store == nil {
		store, error := async.credential_store_from_pem(H3E_CERT, H3E_KEY, runtime.heap_allocator())
		assert(error.kind == .None)
		app.store = store
	}

	return {store = app.store}
}

us_start :: proc(t: ^testing.T, app: ^US_App, r: ^async.Runtime, config: async.Server_Config) -> bool {
	app.r = r
	app.config = config
	if app.config.endpoint.address == nil {
		app.config.endpoint.address = net.IP4_Loopback
	}
	app.task = {
		data      = app,
		resume    = us_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			return async.server_cancel(&(cast(^US_App)data).server)
		},
		on_done   = proc(data: rawptr) {
			app := cast(^US_App)data
			async.server_destroy(&app.server)
			intrinsics.atomic_store(&app.finished, true)
			sync.post(&app.done)
		},
	}
	assert(async.spawn(r, &app.task).kind == .None)
	if !testing.expect(t, sync.sema_wait_with_timeout(&app.ready, 5 * time.Second), "the server began") {
		return false
	}

	return testing.expectf(t, app.begin_error.kind == .None && (app.port > 0 || app.quic_port > 0), "server_begin: %v", app.begin_error)
}

us_resume :: proc(data: rawptr) -> async.Resume_Result {
	app := cast(^US_App)data
	if !app.begun {
		app.begun = true
		app.begin_error = async.server_begin(&app.server, &app.task, app.config, us_handler, app)
		if app.begin_error.kind != .None {
			sync.post(&app.ready)
			return .Done
		}
		app.port = async.server_port(&app.server)
		app.quic_port = async.server_quic_port(&app.server)
		sync.post(&app.ready)
	}

	return async.server_resume(&app.server)
}

// Shuts the server down and waits for its task to retire.
us_stop :: proc(t: ^testing.T, app: ^US_App, grace: time.Duration = time.Second) {
	if !intrinsics.atomic_load(&app.finished) {
		async.server_shutdown(&app.server, async.deadline_after(app.r, grace))
	}
	retired := sync.sema_wait_with_timeout(&app.done, 15 * time.Second)
	testing.expect(t, retired, "the server retired after its shutdown")
	if !retired {
		_ = async.cancel(app.r, &app.task)
		_ = sync.sema_wait_with_timeout(&app.done, 10 * time.Second)
	}
}

us_end :: proc(t: ^testing.T, app: ^US_App) {
	end_runtime(t, app.r)
	if app.store != nil {
		testing.expect(t, async.credential_store_destroy(app.store).kind == .None, "store destroyed")
	}
}

us_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^US_App)user
	q := cast(^US_Req)r.user
	protocol := async.request_protocol(r)
	if async.request_closed(r) {
		if q != nil {
			if async.request_reset(r) {
				intrinsics.atomic_add(&app.resets[protocol], 1)
				if q.route == .Hold {
					intrinsics.atomic_store(&app.hold_reset, true)
				}
			} else if q.answered {
				intrinsics.atomic_add(&app.closed[protocol], 1)
			}
			async.exchange_destroy(&q.x)
			delete(q.body)
			free(q, runtime.heap_allocator())
			r.user = nil
		}
		return .Done
	}
	if q == nil {
		q = new(US_Req, runtime.heap_allocator())
		q.app = app
		q.route = us_route(async.request_path(r))
		q.body = make([dynamic]u8, runtime.heap_allocator())
		q.started = time.tick_now()
		r.user = q
		intrinsics.atomic_add(&app.requests[protocol], 1)
	}
	if q.answered {
		// Wait for request_closed.
		return .Waiting
	}

	switch q.route {
	case .Hello:
		text := fmt.bprintf(q.out[:], "%s %s %s", us_protocol_name(protocol), async.request_method(r), async.request_path(r))
		us_answer(w, q, 200, transmute([]u8)text)
	case .Echo:
		buffer: [4096]u8
		for {
			n, error := async.request_body_read(r, buffer[:])
			#partial switch error.kind {
			case .None:
				append(&q.body, ..buffer[:n])
				continue
			case .Pending:
				return .Waiting
			case .Peer_Closed:
			case:
				return .Done
			}
			break
		}
		us_answer(w, q, 200, q.body[:])
	case .Slow:
		if !q.deferred {
			q.deferred = true
			producer, error := async.request_defer(r)
			assert(error.kind == .None)
			job := new(async.Deferred_Producer, runtime.heap_allocator())
			job^ = producer
			thread.run_with_poly_data(job, proc(job: ^async.Deferred_Producer) {
				time.sleep(US_SLOW)
				async.deferred_complete(job)
				async.deferred_producer_release(job)
				free(job, runtime.heap_allocator())
			})
		}
		if time.tick_since(q.started) < US_SLOW {
			// Woken before the worker finished: not the completion.
			return .Waiting
		}
		text := fmt.bprintf(q.out[:], "slow %s", us_protocol_name(protocol))
		us_answer(w, q, 200, transmute([]u8)text)
	case .Hold:
		intrinsics.atomic_store(&app.hold_open, true)
		return .Waiting
	case .Missing:
		us_answer(w, q, 404, transmute([]u8)string("missing"))
	}

	return .Waiting
}

us_answer :: proc(w: ^async.Server_Response, q: ^US_Req, status: int, body: []u8) {
	assert(async.response_exchange_init(w, &q.x).kind == .None)
	assert(async.exchange_respond(&q.x, {status = status, content_length = i64(len(body))}).kind == .None)
	if len(body) > 0 {
		chunk, copied := async.owned_copy_bounded(body, len(body))
		assert(copied.kind == .None)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
	}
	assert(async.exchange_finish(&q.x).kind == .None)
	sent := async.response_send(w, &q.x)
	assert(sent.kind == .None)
	q.answered = true
}

us_count :: proc(counts: ^[async.Protocol]int, p: async.Protocol) -> int {
	return intrinsics.atomic_load(&counts[p])
}

// curl over HTTP/1.1, HTTP/2 and HTTP/3 against one handler on one server:
// each protocol's request reaches it as that protocol, a POST body is read
// through request_body_read, and every answered request saw request_closed
// without a reset. The test fails, never skips, without a curl that speaks
// HTTP/3.
@(test)
server_serves_each_protocol_with_one_handler :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	curl := h3e_curl()
	exit, version, ran := h3e_execute({curl, "--version"})
	if !testing.expectf(t, ran && exit == 0 && strings.contains(version, "HTTP3"), "%s is a curl with HTTP/3 (set HTTP3_TEST_CURL)", curl) {
		return
	}
	work, made := os.make_directory_temp("", "async-server-curl-*", context.temp_allocator)
	if !testing.expect(t, made == nil, "work directory") {
		return
	}
	defer os.remove_all(work)
	upload := make([]u8, US_ECHO_BYTES, context.temp_allocator)
	for &c, i in upload {
		c = u8('a' + (i * 7) % 26)
	}
	upload_path := strings.concatenate({work, "/upload"}, context.temp_allocator)
	testing.expect(t, os.write_entire_file(upload_path, upload) == nil, "upload file")

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {tls = us_tls(app), protocols = {.HTTP1, .H2, .H3}}) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	testing.expect(t, app.quic_port > 0, "an HTTP/3 port")
	flags := [async.Protocol]string {
		.HTTP1 = "--http1.1",
		.H2    = "--http2",
		.H3    = "--http3-only",
	}
	versions := [async.Protocol]string {
		.HTTP1 = "1.1",
		.H2    = "2",
		.H3    = "3",
	}
	for p in async.Protocol {
		port := app.quic_port if p == .H3 else app.port
		base := fmt.tprintf("https://127.0.0.1:%d", port)
		hello := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "15",
			"-w", " %{http_version}", "-o", "-", fmt.tprintf("%s/hello", base),
		}
		code, output, ok := h3e_execute(hello[:])
		testing.expectf(t, ok && code == 0, "%v GET: %d %s", p, code, output)
		testing.expectf(
			t,
			output == fmt.tprintf("%s GET /hello %s", us_protocol_name(p), versions[p]),
			"%v answered as itself: %q",
			p,
			output,
		)

		echoed_path := strings.concatenate({work, "/echoed"}, context.temp_allocator)
		post := [?]string {
			curl, flags[p], "-k", "-sS", "--max-time", "15",
			"--data-binary", strings.concatenate({"@", upload_path}, context.temp_allocator),
			"-o", echoed_path, fmt.tprintf("%s/echo", base),
		}
		code, output, ok = h3e_execute(post[:])
		testing.expectf(t, ok && code == 0, "%v POST: %d %s", p, code, output)
		echoed, read_error := os.read_entire_file_from_path(echoed_path, context.temp_allocator)
		testing.expectf(t, read_error == nil && string(echoed) == string(upload), "%v echoed the body (%d bytes)", p, len(echoed))
	}
	us_stop(t, app)
	for p in async.Protocol {
		testing.expectf(t, us_count(&app.requests, p) == 2, "%v: two requests (%d)", p, us_count(&app.requests, p))
		testing.expectf(t, us_count(&app.closed, p) == 2, "%v: both saw request_closed (%d)", p, us_count(&app.closed, p))
		testing.expectf(t, us_count(&app.resets, p) == 0, "%v: none reset (%d)", p, us_count(&app.resets, p))
	}
	us_end(t, app)
}

// Cleartext: HTTP/1.1 with keep-alive, where each request sees request_closed
// after its response, and HTTP/2 with prior knowledge when the server speaks
// nothing else.
@(test)
server_cleartext_http1_and_prior_knowledge_http2 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	curl := h3e_curl()

	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if us_start(t, app, &r, {}) {
		base := fmt.tprintf("http://127.0.0.1:%d", app.port)
		// Three requests on one connection.
		command := [?]string {
			curl, "--http1.1", "-sS", "--max-time", "15", "-w", " %{num_connects}\n",
			fmt.tprintf("%s/hello?1", base), fmt.tprintf("%s/hello?2", base), fmt.tprintf("%s/missing", base),
		}
		code, output, ok := h3e_execute(command[:])
		testing.expectf(t, ok && code == 0, "curl: %d %s", code, output)
		testing.expectf(
			t,
			output == "HTTP1 GET /hello?1 1\nHTTP1 GET /hello?2 0\nmissing 0\n",
			"three answers over one connection: %q",
			output,
		)
	}
	us_stop(t, app)
	testing.expect_value(t, us_count(&app.requests, .HTTP1), 3)
	testing.expect_value(t, us_count(&app.closed, .HTTP1), 3)
	testing.expect_value(t, us_count(&app.resets, .HTTP1), 0)
	end_runtime(t, &r)

	r2: async.Runtime
	us_runtime(&r2)
	h2 := new(US_App, runtime.heap_allocator())
	defer free(h2, runtime.heap_allocator())
	if us_start(t, h2, &r2, {protocols = {.H2}}) {
		command := [?]string {
			curl, "--http2-prior-knowledge", "-sS", "--max-time", "15", "-w", " %{http_version}",
			fmt.tprintf("http://127.0.0.1:%d/hello", h2.port),
		}
		code, output, ok := h3e_execute(command[:])
		testing.expectf(t, ok && code == 0, "curl: %d %s", code, output)
		testing.expectf(t, output == "H2 GET /hello 2", "prior knowledge: %q", output)
	}
	us_stop(t, h2)
	testing.expect_value(t, us_count(&h2.closed, .H2), 1)
	end_runtime(t, &r2)
}

// A shutdown lets a request still open at its deadline be reset: its handler
// sees request_closed with request_reset, and the server finishes.
@(test)
server_shutdown_resets_what_is_open_at_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, {}) {
		us_stop(t, app)
		end_runtime(t, &r)
		return
	}
	client, dialed := net.dial_tcp(net.Endpoint{net.IP4_Loopback, app.port})
	assert(dialed == nil)
	request := "GET /hold HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
	_, sent := net.send_tcp(client, transmute([]u8)request)
	testing.expect(t, sent == nil, "the request went out")
	start := time.tick_now()
	for !intrinsics.atomic_load(&app.hold_open) && time.tick_since(start) < 5 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expect(t, intrinsics.atomic_load(&app.hold_open), "the handler holds the request")

	start = time.tick_now()
	us_stop(t, app, 200 * time.Millisecond)
	testing.expect(t, time.tick_since(start) < 5 * time.Second, "the server finished soon after its deadline")
	testing.expect(t, intrinsics.atomic_load(&app.hold_reset), "the held request was reset")
	net.close(client)
	end_runtime(t, &r)
}
