package async

import "base:runtime"
import "core:net"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:testing"
import "core:time"
import "budget"
import "http"
import "http/exchange"
import "owned"

// A server connection on one task over a loopback pair; the test thread is the
// client and speaks raw bytes. The handler answers every request with status,
// length and body (or echoes the request body when echo is set).
@(private = "file")
Fixture :: struct {
	task:        Task,
	r:           ^Runtime,
	socket:      Socket,
	stream:      Stream,
	conn:        H1_Server_Connection,
	config:      H1_Server_Config,
	step:        enum {
		Begin,
		Serve,
		Finished,
	},
	// What the handler answers.
	status:      int,
	length:      i64,
	body:        string,
	headers:     []http.Header,
	echo:        bool,
	read_body:   bool,
	upgrade:     bool,
	// Hold every request (.Waiting) until the connection ends it.
	hold:        bool,
	// Answer after a Deferred completes (h1_request_defer).
	defer_it:    bool,
	// Answer 200 with stream_total body bytes, produced as the exchange has
	// room, and shrink both socket buffers to a few KiB (a stalled reader).
	stream_total: int,
	streamed:    int,
	streaming:   bool,
	// on_cancel returns h1_server_cancel.
	use_cancel:  bool,
	// Per request.
	x:           exchange.Exchange,
	in_request:  bool,
	body_read:   bool,
	received:    [4096]u8,
	received_n:  int,
	read_error:  Error,
	requests:    int,
	methods:     [4]string,
	paths:       [4]string,
	method_text: [4][16]u8,
	path_text:   [4][64]u8,
	// When the connection finished.
	begin_error: Error,
	failure:     http.Error,
	// h1_server_failure's Error: why the connection ended, and the budget's
	// reason when a refusal ended it.
	ended:       Error,
	ended_budget: Budget_Error,
	stats:       H1_Server_Stats,
	upgraded:    bool,
	prefetched:  [64]u8,
	prefetched_n: int,
	holding:     bool,
	closed_seen: bool,
	// How many calls carried request.closed.
	closed_calls: int,
	reset_seen:  bool,
	deferred:    bool,
	defer_error: Error,
	user_kept:   bool,
	cancel_done: bool,
	finished:    sync.Sema,
}

@(private = "file")
fixture_handler :: proc(c: ^H1_Server_Connection, request: ^H1_Request, user: rawptr) -> Resume_Result {
	f := cast(^Fixture)user
	if request.closed {
		// The connection ended the request: the last call.
		f.closed_seen, f.reset_seen = true, request.reset
		f.closed_calls += 1
		f.in_request = false
		return .Done
	}
	if !f.in_request {
		f.in_request = true
		f.body_read, f.received_n, f.read_error = false, 0, {}
		exchange.destroy(&f.x)
		if f.requests < len(f.methods) {
			n := copy(f.method_text[f.requests][:], request.method)
			f.methods[f.requests] = string(f.method_text[f.requests][:n])
			m := copy(f.path_text[f.requests][:], request.path)
			f.paths[f.requests] = string(f.path_text[f.requests][:m])
		}
		f.requests += 1
	}
	if f.hold {
		sync.atomic_store(&f.holding, true)
		return .Waiting
	}
	if f.stream_total > 0 {
		if !f.streaming {
			f.streaming = true
			assert(exchange.init(&f.x, .GET, {max_body_bytes = i64(f.stream_total)}).kind == .None)
			assert(exchange.respond(&f.x, {status = 200, content_length = i64(f.stream_total)}).kind == .None)
			assert(h1_respond(c, &f.x).kind == .None)
		}
		for f.streamed < f.stream_total {
			size := min(16 << 10, f.stream_total - f.streamed)
			chunk, error := owned.allocate(size)
			assert(error.kind == .None)
			#partial switch exchange.submit(&f.x, &chunk) {
			case .Accepted:
				f.streamed += size
				continue
			case .Backpressure:
				owned.destroy(&chunk)
				return .Waiting
			}
			owned.destroy(&chunk)
			f.in_request = false
			return .Done
		}
		assert(exchange.finish(&f.x).kind == .None)
		f.in_request = false
		return .Done
	}
	if f.defer_it && !f.deferred {
		// Completed at once: the wake alone must bring the handler back.
		f.deferred = true
		request.user = f
		producer, error := h1_request_defer(c)
		f.defer_error = error
		if error.kind == .None {
			_ = deferred_producer_complete(&producer)
			deferred_producer_release(&producer)
			return .Waiting
		}
	}
	if f.defer_it {
		f.user_kept = request.user == f
	}
	if (f.read_body || f.echo) && !f.body_read {
		for {
			n, error := h1_request_read(c, f.received[f.received_n:])
			#partial switch error.kind {
			case .None:
				f.received_n += n
				continue
			case .Pending:
				return .Waiting
			case .Peer_Closed:
				f.body_read = true
			case:
				f.read_error = error
				f.in_request = false
				return .Done
			}
			break
		}
	}
	f.in_request = false
	if f.upgrade && request.upgrade != "" {
		_ = h1_respond_upgrade(c, {{"Upgrade", request.upgrade}})
		return .Done
	}

	method := http.Method.HEAD if request.method == "HEAD" else .GET
	body := string(f.received[:f.received_n]) if f.echo else f.body
	length := i64(len(body)) if f.length == -2 else f.length
	assert(exchange.init(&f.x, method).kind == .None)
	assert(exchange.respond(&f.x, {status = f.status, headers = f.headers, content_length = length}).kind == .None)
	if len(body) > 0 && http.response_body_allowed(f.status, request.method) {
		chunk, error := owned.copy_bounded(transmute([]u8)body, len(body))
		assert(error.kind == .None)
		assert(exchange.submit(&f.x, &chunk) == .Accepted)
	}
	assert(exchange.finish(&f.x).kind == .None)
	assert(h1_respond(c, &f.x).kind == .None)

	return .Done
}

@(private = "file")
fixture_resume :: proc(data: rawptr) -> Resume_Result {
	f := cast(^Fixture)data

	switch f.step {
	case .Begin:
		if error := accept_tcp(&f.stream, &f.task, f.socket, {}); error.kind != .None {
			f.begin_error = error
			f.step = .Finished
			return .Done
		}
		if error := h1_server_begin(&f.conn, &f.task, &f.stream, f.config, fixture_handler, f); error.kind != .None {
			f.begin_error = error
			stream_abort(&f.stream)
			stream_destroy(&f.stream)
			f.step = .Finished
			return .Done
		}
		f.step = .Serve
		fallthrough
	case .Serve:
		result := h1_server_resume(&f.conn)
		if result != .Done {
			return result
		}
		ended := h1_server_failure(&f.conn)
		f.failure, f.ended, f.ended_budget = ended.http, ended.error, ended.budget
		f.stats = h1_server_stats(&f.conn)
		if up, ok := h1_server_detach(&f.conn); ok {
			f.upgraded = up.stream == &f.stream
			f.prefetched_n = copy(f.prefetched[:], up.prefetched)
		}
		_ = stream_close(&f.stream, {})
		stream_destroy(&f.stream)
		h1_server_destroy(&f.conn)
		exchange.destroy(&f.x)
		f.step = .Finished
	case .Finished:
	}

	return .Done
}

@(private = "file")
fixture_start :: proc(f: ^Fixture, r: ^Runtime) -> net.TCP_Socket {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	defer net.close(listener)
	endpoint, _ := net.bound_endpoint(listener)
	client, dial_error := net.dial_tcp(net.Endpoint{net.IP4_Loopback, endpoint.port})
	assert(dial_error == nil)
	accepted, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	if f.stream_total > 0 {
		assert(net.set_option(client, .Receive_Buffer_Size, 4096) == .None)
		assert(net.set_option(accepted, .Send_Buffer_Size, 4096) == .None)
	}

	f.r = r
	f.task = {
		data      = f,
		resume    = fixture_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			f := cast(^Fixture)data
			if f.use_cancel {
				if result := h1_server_cancel(&f.conn); result != .Done {
					return result
				}
				f.cancel_done = true
			}
			stream_abort(&f.stream)
			stream_destroy(&f.stream)
			h1_server_destroy(&f.conn)
			exchange.destroy(&f.x)
			return .Done
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Fixture)data).finished)},
	}
	assert(register(r, &f.task).kind == .None)
	adopted: Error
	f.socket, adopted = adopt(r, &f.task, accepted)
	assert(adopted.kind == .None)
	assert(wake(r, &f.task))

	return client
}

@(private = "file")
with_server :: proc(t: ^testing.T, f: ^Fixture, exchange_bytes: proc(t: ^testing.T, client: net.TCP_Socket)) {
	r := new(Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}).kind == .None)
	assert(start(r).kind == .None)
	client := fixture_start(f, r)
	exchange_bytes(t, client)
	net.close(client)
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 10 * time.Second))
	testing.expect_value(t, f.begin_error.kind, Error_Kind.None)
	testing.expect_value(t, wait_idle(r).kind, Error_Kind.None)
	shutdown(r)
	testing.expect_value(t, join(r).kind, Error_Kind.None)
	testing.expect_value(t, destroy(r).kind, Error_Kind.None)
}

@(private = "file")
send_all :: proc(client: net.TCP_Socket, text: string) {
	sent, error := net.send_tcp(client, transmute([]u8)text)
	assert(error == nil && sent == len(text))
}

// Reads exactly len(expected) bytes and compares them.
@(private = "file")
expect_bytes :: proc(t: ^testing.T, client: net.TCP_Socket, expected: string, location := #caller_location) {
	buffer := make([]u8, len(expected), runtime.heap_allocator())
	defer delete(buffer, runtime.heap_allocator())
	got := 0
	for got < len(buffer) {
		n, error := net.recv_tcp(client, buffer[got:])
		if error != nil || n <= 0 {
			break
		}
		got += n
	}
	testing.expectf(t, string(buffer[:got]) == expected, "got %q, want %q", string(buffer[:got]), expected, loc = location)
}

// Reads until the peer closes and returns what arrived.
@(private = "file")
read_to_end :: proc(client: net.TCP_Socket, buffer: []u8) -> string {
	got := 0
	for got < len(buffer) {
		n, error := net.recv_tcp(client, buffer[got:])
		if error != nil || n <= 0 {
			break
		}
		got += n
	}

	return string(buffer[:got])
}

@(test)
h1_server_config_defaults_and_bounds :: proc(t: ^testing.T) {
	resolved, valid := h1_server_config({})
	testing.expect(t, valid)
	testing.expect_value(t, resolved.max_head_bytes, H1_DEFAULT_HEAD_BYTES)
	testing.expect_value(t, resolved.max_headers, http.MAX_HEADERS)
	testing.expect_value(t, resolved.max_request_body_bytes, i64(http.DEFAULT_MAX_BODY_SIZE))
	testing.expect_value(t, resolved.max_requests, H1_DEFAULT_MAX_REQUESTS)
	testing.expect_value(t, resolved.head_timeout, H1_DEFAULT_TIMEOUT)
	testing.expect_value(t, resolved.idle_timeout, H1_DEFAULT_TIMEOUT)
	testing.expect_value(t, resolved.body_timeout, H1_DEFAULT_TIMEOUT)
	testing.expect_value(t, resolved.write_timeout, H1_DEFAULT_TIMEOUT)

	inherited, _ := h1_server_config({head_timeout = 2 * time.Second})
	testing.expect_value(t, inherited.idle_timeout, 2 * time.Second)

	// The minimum-rate rule: zero is the default, a negative rate is off.
	testing.expect_value(t, resolved.min_transfer_rate, H1_DEFAULT_MIN_TRANSFER_RATE)
	off, off_ok := h1_server_config({min_transfer_rate = -1})
	testing.expect(t, off_ok, "a negative min_transfer_rate is accepted")
	testing.expect_value(t, off.min_transfer_rate, -1)

	for config in ([]H1_Server_Config {
			{max_head_bytes = http.MAX_HEADER_SIZE + 1},
			{max_head_bytes = -1},
			{max_headers = http.MAX_HEADERS + 1},
			{max_request_body_bytes = http.MAX_BODY_SIZE + 1},
			{max_requests = -1},
			{body_timeout = -time.Second},
			{write_timeout = 25 * time.Hour},
		}) {
		_, ok := h1_server_config(config)
		testing.expectf(t, !ok, "%v accepted", config)
	}
}

@(test)
h1_server_request_helpers :: proc(t: ^testing.T) {
	testing.expect_value(t, h1_request_target("GET /a?b=c HTTP/1.1\r\nHost: x\r\n\r\n"), "/a?b=c")
	testing.expect_value(t, h1_request_target("\r\nGET http://h/p HTTP/1.1\r\n\r\n"), "http://h/p")

	close_cases := []struct {
		version: string,
		headers: []http.Header,
		close:   bool,
	} {
		{"HTTP/1.1", nil, false},
		{"HTTP/1.0", nil, true},
		{"HTTP/1.1", {{"Connection", "keep-alive"}}, false},
		{"HTTP/1.1", {{"connection", "Keep-Alive, Close"}}, true},
		{"HTTP/1.1", {{"Connection", ""}}, true},
		{"HTTP/1.1", {{"Connection", "upgrade,"}}, true},
		{"HTTP/1.1", {{"Connection", "a b"}}, true},
	}
	for test in close_cases {
		request := H1_Request {
			version = test.version,
			headers = test.headers,
		}
		testing.expectf(t, h1_request_wants_close(&request) == test.close, "%v %v", test.version, test.headers)
	}

	testing.expect_value(t, h1_request_upgrade({{"Upgrade", "websocket"}, {"Connection", "keep-alive, Upgrade"}}), "websocket")
	testing.expect_value(t, h1_request_upgrade({{"Upgrade", "websocket"}}), "")
	testing.expect_value(t, h1_request_upgrade({{"Connection", "upgrade"}}), "")
}

// Content-Length on keep-alive: two pipelined requests in one write get two
// responses on the same connection, and the leftover bytes carry over.
@(test)
h1_server_frames_length_and_keeps_alive :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /one HTTP/1.1\r\nHost: a\r\n\r\nGET /two?x HTTP/1.1\r\nHost: a\r\n\r\n")
		response := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
		expect_bytes(t, client, response)
		expect_bytes(t, client, response)
	})
	testing.expect_value(t, f.requests, 2)
	testing.expect_value(t, f.paths[0], "/one")
	testing.expect_value(t, f.paths[1], "/two?x")
	testing.expect_value(t, f.stats.requests, u64(2))
	testing.expect_value(t, f.failure.kind, http.Error_Kind.None)
}

// Unknown length on HTTP/1.1 is chunked; HEAD and 204 and 304 carry no body.
@(test)
h1_server_frames_chunked_head_204_304 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -1, "hello"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(
			t,
			client,
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		)
		send_all(client, "HEAD / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n")
	})

	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	g.status, g.length = 204, 0
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "DELETE /x HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
	})

	h := new(Fixture, runtime.heap_allocator())
	defer free(h, runtime.heap_allocator())
	h.status, h.length = 304, -1
	with_server(t, h, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\nIf-None-Match: \"a\"\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 304 Not Modified\r\nConnection: keep-alive\r\n\r\n")
	})
}

// HTTP/1.0 with unknown length is close-delimited; Connection: close closes.
@(test)
h1_server_frames_close_delimited :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -1, "legacy"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.0\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expect_value(t, got, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nlegacy")
	})

	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	g.status, g.length, g.body = 200, -2, "ok"
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expect_value(t, got, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
	testing.expect_value(t, g.requests, 1)
}

// Request bodies: Content-Length and chunked, read through h1_request_read.
@(test)
h1_server_reads_length_and_chunked_bodies :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\nabc")
		time.sleep(20 * time.Millisecond)
		send_all(client, "def")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nabcdef")
		send_all(client, "POST /b HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n")
		time.sleep(20 * time.Millisecond)
		send_all(client, "2;ext=1\r\n12\r\n0\r\nX-Trailer: v\r\n\r\nGET /c HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nxyz12")
		// The request after the chunked body was read with it and carried over.
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
	})
	testing.expect_value(t, f.requests, 3)
	testing.expect_value(t, f.paths[2], "/c")
}

// Expect: 100-continue is answered at the first body read; a body the handler
// leaves unread closes the connection after the response.
@(test)
h1_server_continue_and_unread_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "PUT /u HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 100 Continue\r\n\r\n")
		send_all(client, "data")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndata")
	})

	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	g.status, g.length, g.body = 200, -2, "no"
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expect_value(t, got, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno")
	})
}

// Heads and bodies the server refuses: 413 for a declared body over the limit,
// 400 for a malformed head, 431 for a head over the limit, each with close.
@(test)
h1_server_answers_errors :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	cases := []struct {
		request:  string,
		response: string,
		failure:  http.Error_Kind,
	} {
		{
			"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n",
			"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Body_Oversized,
		},
		{
			"GET / HTTP/1.1\r\n\r\n",
			"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Invalid_Header,
		},
		{
			// Exactly max_head_bytes without the end of the head: nothing stays
			// unread when the server closes.
			"GET / HTTP/1.1\r\nHost: a\r\nX-Long: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Header_Oversized,
		},
	}
	for test in cases {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length = 200, 0
		f.config = {max_request_body_bytes = 10, max_head_bytes = 64}
		@(static) current: string
		@(static) expected: string
		current, expected = test.request, test.response
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, current)
			buffer: [512]u8
			testing.expect_value(t, read_to_end(client, buffer[:]), expected)
		})
		testing.expect_value(t, f.requests, 0)
		testing.expect_value(t, f.failure.kind, test.failure)
	}
}

// A malformed chunked body fails the read; the handler gives up without a
// response and the connection answers 400 and closes.
@(test)
h1_server_bad_chunk_answers_400 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
		buffer: [512]u8
		testing.expect_value(
			t,
			read_to_end(client, buffer[:]),
			"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		)
	})
	testing.expect_value(t, f.read_error.kind, Error_Kind.Network_Error)
	testing.expect_value(t, f.failure.kind, http.Error_Kind.Invalid_Chunk)
	// h1_server_failure keeps the Error with its cause, not only the HTTP
	// detail (docs/errors.md, section 2).
	testing.expect_value(t, f.ended, Error{kind = .Network_Error, network_cause = net.Connection_Error.Protocol_Failed})
}

// A 101 hands the Stream back with the bytes that followed the request.
@(test)
h1_server_upgrade_keeps_prefetched :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.upgrade = true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /chat HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: example/1\r\n\r\nframe-bytes")
		expect_bytes(
			t,
			client,
			"HTTP/1.1 101 Switching Protocols\r\nUpgrade: example/1\r\nConnection: Upgrade\r\n\r\n",
		)
	})
	testing.expect(t, f.upgraded)
	testing.expect_value(t, string(f.prefetched[:f.prefetched_n]), "frame-bytes")
	testing.expect_value(t, f.stats.requests, u64(1))
}

// An idle connection closes once shut down, without a response.
@(test)
h1_server_shutdown_closes_idle :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status = 200
	@(static) fixture: ^Fixture
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		for sync.atomic_load(&fixture.step) == .Begin {
			time.sleep(time.Millisecond)
		}
		h1_server_shutdown(&fixture.conn, {})
		buffer: [16]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
	})
	testing.expect_value(t, f.requests, 0)
	testing.expect_value(t, f.stats.requests, u64(0))
}

// h1_server_cancel, as on_cancel, calls a handler that holds a request once
// more with request.closed and request.reset, and aborts the Stream.
@(test)
h1_server_cancel_ends_a_held_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.hold, f.use_cancel = true, true
	@(static) fixture: ^Fixture
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /held HTTP/1.1\r\nHost: a\r\n\r\n")
		for !sync.atomic_load(&fixture.holding) {
			time.sleep(time.Millisecond)
		}
		testing.expect_value(t, cancel(fixture.r, &fixture.task).kind, Error_Kind.None)
		buffer: [16]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect(t, f.closed_seen && f.reset_seen, "the handler ran once more, closed and reset")
	testing.expect_value(t, f.closed_calls, 1)
	testing.expect(t, f.cancel_done, "h1_server_cancel finished")
}

// A request still open at the shutdown deadline is ended as h1_server_cancel
// ends it: the handler runs once more, closed and reset, and the connection
// finishes with Deadline_Failed.
@(test)
h1_server_shutdown_deadline_ends_an_open_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.hold = true
	@(static) fixture: ^Fixture
	@(static) elapsed: time.Duration
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /held HTTP/1.1\r\nHost: a\r\n\r\n")
		for !sync.atomic_load(&fixture.holding) {
			time.sleep(time.Millisecond)
		}
		start := time.tick_now()
		h1_server_shutdown(&fixture.conn, deadline_after(fixture.r, 100 * time.Millisecond))
		// A later call does not move the deadline.
		h1_server_shutdown(&fixture.conn, deadline_after(fixture.r, time.Hour))
		buffer: [16]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
		elapsed = time.tick_since(start)
	})
	testing.expect(t, f.closed_seen && f.reset_seen, "the handler ran once more, closed and reset")
	testing.expect_value(t, f.failure.kind, http.Error_Kind.Deadline_Failed)
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 5 * time.Second, "ended after %v", elapsed)
}

// Waits for the connection task to finish on its own, and returns how long it
// took from start. The client socket stays open meanwhile, so the end is the
// server's doing and not a close by the peer.
@(private = "file")
wait_for_server_end :: proc(f: ^Fixture, start: time.Tick, limit: time.Duration) -> time.Duration {
	for sync.atomic_load(&f.step) != .Finished && time.tick_since(start) < limit {
		time.sleep(time.Millisecond)
	}

	return time.tick_since(start)
}

// A peer that stops inside the head: after head_timeout the connection answers
// 408 and closes, and h1_server_failure says .Timeout (docs/errors.md row 15)
// with .Deadline_Failed as the HTTP detail. The handler never saw a request.
@(test)
h1_server_head_timeout_answers_408 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status = 200
	f.config = {head_timeout = 100 * time.Millisecond}
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		start := time.tick_now()
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, len(got) >= 12 && got[:12] == "HTTP/1.1 408", "got %q", got)
	})
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 2 * time.Second, "answered after %v", elapsed)
	testing.expect_value(t, f.ended.kind, Error_Kind.Timeout)
	testing.expect_value(t, f.failure.kind, http.Error_Kind.Deadline_Failed)
	testing.expect_value(t, f.requests, 0)
}

// A peer that stops inside the body: h1_request_read fails with .Timeout after
// body_timeout, the connection answers 408 and closes.
@(test)
h1_server_body_timeout_fails_the_read :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.read_body = 200, true
	f.config = {body_timeout = 100 * time.Millisecond}
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		start := time.tick_now()
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, len(got) >= 12 && got[:12] == "HTTP/1.1 408", "got %q", got)
	})
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 2 * time.Second, "answered after %v", elapsed)
	testing.expect_value(t, f.read_error.kind, Error_Kind.Timeout)
	testing.expect_value(t, f.received_n, 3)
	testing.expect_value(t, f.ended.kind, Error_Kind.Timeout)
	testing.expect_value(t, f.failure.kind, http.Error_Kind.Deadline_Failed)
}

// A peer that never reads the response: once the socket buffers are full the
// write stalls, and write_timeout ends the connection with .Timeout. The
// client socket stays open, so the server ended it.
@(test)
h1_server_write_timeout_ends_the_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.stream_total = 32 << 20
	f.config = {write_timeout = 200 * time.Millisecond}
	@(static) fixture: ^Fixture
	@(static) elapsed: time.Duration
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		start := time.tick_now()
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		elapsed = wait_for_server_end(fixture, start, 5 * time.Second)
	})
	testing.expectf(t, elapsed >= 150 * time.Millisecond && elapsed < 3 * time.Second, "ended after %v", elapsed)
	testing.expect_value(t, f.ended.kind, Error_Kind.Timeout)
	testing.expect_value(t, f.failure.kind, http.Error_Kind.Deadline_Failed)
}

// A trickling peer that never stalls for body_timeout: one byte every 40 ms
// re-arms the 200 ms window each time, and only min_transfer_rate (the stall
// window plus what the rate allows for the bytes so far) cuts it.
@(test)
h1_server_min_transfer_rate_cuts_a_trickle :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.read_body = 200, true
	f.config = {body_timeout = 200 * time.Millisecond, min_transfer_rate = 100}
	@(static) elapsed: time.Duration
	@(static) sent: int
	sent = 0
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		start := time.tick_now()
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4000\r\n\r\n")
		one := "x"
		for sent < 100 {
			n, error := net.send_tcp(client, transmute([]u8)one)
			if error != nil || n != 1 {
				break
			}
			sent += 1
			time.sleep(40 * time.Millisecond)
		}
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, len(got) >= 12 && got[:12] == "HTTP/1.1 408", "got %q", got)
	})
	testing.expectf(t, sent < 100, "the server never cut the trickle: %d bytes sent", sent)
	testing.expectf(t, elapsed >= 200 * time.Millisecond && elapsed < 3 * time.Second, "cut after %v", elapsed)
	testing.expect_value(t, f.read_error.kind, Error_Kind.Timeout)
	testing.expect_value(t, f.ended.kind, Error_Kind.Timeout)
}

// h1_server_shutdown with a request in flight lets the request finish: the
// response goes out and then the connection closes, without a failure, well
// before the shutdown deadline.
@(test)
h1_server_shutdown_lets_an_open_request_finish :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body, f.hold = 200, -2, "ok", true
	@(static) fixture: ^Fixture
	@(static) elapsed: time.Duration
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /held HTTP/1.1\r\nHost: a\r\n\r\n")
		for !sync.atomic_load(&fixture.holding) {
			time.sleep(time.Millisecond)
		}
		start := time.tick_now()
		h1_server_shutdown(&fixture.conn, deadline_after(fixture.r, 10 * time.Second))
		// The request is not cut while it is open.
		time.sleep(50 * time.Millisecond)
		testing.expect(t, sync.atomic_load(&fixture.step) == .Serve, "the connection ended with its request open")
		sync.atomic_store(&fixture.hold, false)
		testing.expect(t, wake(fixture.r, &fixture.task))
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, len(got) >= 15 && got[:15] == "HTTP/1.1 200 OK", "got %q", got)
		testing.expectf(t, got[len(got) - 2:] == "ok", "got %q", got)
	})
	testing.expect(t, elapsed < 5 * time.Second, "the request waited for the deadline")
	testing.expect_value(t, f.ended.kind, Error_Kind.None)
	testing.expect_value(t, f.failure.kind, http.Error_Kind.None)
	testing.expect_value(t, f.stats.requests, u64(1))
	testing.expect(t, !f.closed_seen, "a request that finished before the shutdown gets no closed call")
}

// h1_request_defer wakes the connection, which calls the handler again; the
// handler's request.user stays set between the calls.
@(test)
h1_request_defer_wakes_the_handler :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body, f.defer_it = 200, -2, "ok", true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
	})
	testing.expect_value(t, f.defer_error.kind, Error_Kind.None)
	testing.expect(t, f.user_kept, "request.user kept between calls")
	testing.expect(t, !f.closed_seen, "a request that ended normally gets no closed call")
	_, refused := h1_request_defer(&f.conn)
	testing.expect_value(t, refused.kind, Error_Kind.Not_Initialized)
}

// A request whose handler returned .Done is finished: the connection closing
// after it (Connection: close) does not call the handler again with
// request.closed (H1_Handler's doc).
@(test)
h1_server_finished_request_gets_no_closed_call :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
		buffer: [256]u8
		_ = read_to_end(client, buffer[:])
	})
	testing.expect(t, !f.closed_seen, "a request that finished gets no closed call")
	testing.expect_value(t, f.requests, 1)
}

// As above, when max_requests ends the connection after its last request.
@(test)
h1_server_last_request_of_max_requests_gets_no_closed_call :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	f.config = {max_requests = 1}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expectf(t, len(got) >= 15 && got[:15] == "HTTP/1.1 200 OK", "got %q", got)
	})
	testing.expect(t, !f.closed_seen, "the last request max_requests allows gets no closed call")
	testing.expect_value(t, f.stats.requests, u64(1))
}

// A managed scope with zero connection and request limits charges the server
// scope itself (docs/configs.md section 2): the request is served, and what
// it allocated was charged to the scope and given back.
@(test)
h1_server_zero_limits_share_the_scope :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	scope, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	defer budget.release_scope(&scope)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	f.config = {scope = scope}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /one HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
	})
	testing.expect_value(t, f.requests, 1)
	view, viewed := budget.snapshot(scope)
	testing.expect_value(t, viewed, budget.Error.None)
	testing.expect_value(t, view.used.bytes, u64(0))
	testing.expect(t, view.peak.bytes > 0, "the connection charged the server scope")
}

// A request scope too small for the head's header table: the make through
// the request's allocator is refused, the request is answered 503, and
// h1_server_failure names the refusal (docs/errors.md, row 8).
@(test)
h1_server_request_budget_refusal_names_its_cause :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	scope, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	defer budget.release_scope(&scope)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	f.config = {scope = scope, request_limits = {bytes = 1}}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /one HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	testing.expect_value(t, f.requests, 0)
	testing.expect_value(t, f.ended.kind, Error_Kind.Capacity)
	testing.expect_value(t, f.ended_budget, Budget_Error.Limit_Exceeded)
}

// The rate rules' balance (rate_debt_*, shared by the HTTP/1.1 transfers and
// the HTTP/2 body and output rules): octets counted in floating point never
// overflow it, and a peer ahead of the rate banks at most one grace period.
@(test)
rate_debt_neither_overflows_nor_banks_more_than_a_grace :: proc(t: ^testing.T) {
	grace := time.Second
	rate := i64(1 << 20)
	// 10 GB at 1 MiB a second: bytes * 1e9 overflows an i64; the balance only
	// reaches its floor.
	debt: time.Duration
	rate_debt_pay(&debt, 10_000_000_000, rate, grace)
	testing.expect_value(t, debt, -grace)
	testing.expect(t, !rate_debt_failed(debt, grace), "a fast transfer is within its rate")
	// Then it stops: cut once it waited two grace periods, not 10 GB / rate.
	rate_debt_add(&debt, grace + grace / 2)
	testing.expect(t, !rate_debt_failed(debt, grace), "one and a half graces of waiting are still allowed")
	rate_debt_add(&debt, grace)
	testing.expect(t, rate_debt_failed(debt, grace), "two and a half graces of waiting fail")

	// A steady transfer just above the rate never fails, however long.
	steady: time.Duration
	for _ in 0 ..< 100_000 {
		rate_debt_add(&steady, time.Second)
		rate_debt_pay(&steady, rate + rate / 10, rate, grace)
	}
	testing.expect(t, !rate_debt_failed(steady, grace), "a steady transfer above the rate")

	// The HTTP/1.1 transfer: what is left after the same 10 GB is the stall
	// window, never negative.
	transfer: H1_Transfer
	h1_transfer_begin(&transfer, grace)
	h1_transfer_progress(&transfer, 10_000_000_000, rate)
	testing.expect_value(t, h1_transfer_left(&transfer, rate), grace)
	testing.expect(t, !h1_transfer_expired(&transfer, rate), "a transfer past 9.2e9 octets is not expired")
}

// h1_server_stats is safe from another thread: it reads the counters the
// task adds to atomically, and h1_server_destroy waits for a read in progress
// before it zeroes them. After the destroy it returns zero.
@(test)
h1_server_stats_from_another_thread :: proc(t: ^testing.T) {
	Probe :: struct {
		c:         H1_Server_Connection,
		destroyed: bool,
	}
	p := new(Probe)
	defer free(p)
	p.c._self = &p.c
	p.c._stats = {requests = 3, bytes_received = 120, bytes_sent = 480}
	testing.expect_value(t, h1_server_stats(&p.c), H1_Server_Stats{requests = 3, bytes_received = 120, bytes_sent = 480})

	// A reader between its gate and its loads.
	testing.expect(t, any_thread_enter(&p.c._gate))
	destroyer := thread.create_and_start_with_poly_data(p, proc(p: ^Probe) {
		h1_server_destroy(&p.c)
		sync.atomic_store(&p.destroyed, true)
	})
	time.sleep(50 * time.Millisecond)
	testing.expect(t, !sync.atomic_load(&p.destroyed), "the destroy waited for the read in progress")
	any_thread_leave(&p.c._gate)
	thread.join(destroyer)
	thread.destroy(destroyer)
	testing.expect(t, sync.atomic_load(&p.destroyed))
	testing.expect_value(t, h1_server_stats(&p.c), H1_Server_Stats{})
}

// Another thread reads h1_server_stats while the begun connection serves
// requests: the counts it sees only grow and end at what the connection
// counted. The counters are atomic, as h2_server_stats' are; it runs clean
// under -sanitize:thread.
@(test)
h1_server_stats_while_serving :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	heap := runtime.heap_allocator()
	f := new(Fixture, heap)
	defer free(f, heap)
	f.status, f.length, f.body = 200, -2, "ok"
	Poll :: struct {
		conn:      ^H1_Server_Connection,
		running:   bool,
		stop:      bool,
		seen:      u64,
		decreased: bool,
	}
	poll := new(Poll, heap)
	defer free(poll, heap)
	poll.conn = &f.conn
	r := new(Runtime, heap)
	defer free(r, heap)
	assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}).kind == .None)
	assert(start(r).kind == .None)
	client := fixture_start(f, r)
	// The first answer shows the connection began: stats is for a begun
	// connection, and its begin writes the whole record.
	request :: "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
	send_all(client, request)
	expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
	reader := thread.create_and_start_with_poly_data(poll, proc(p: ^Poll) {
		for !sync.atomic_load(&p.stop) {
			sync.atomic_store(&p.running, true)
			requests := h1_server_stats(p.conn).requests
			if requests < p.seen && requests != 0 {
				p.decreased = true
			}
			p.seen = max(p.seen, requests)
		}
	})
	for !sync.atomic_load(&poll.running) {
		thread.yield()
	}
	send_all(client, request + "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
	buffer: [1024]u8
	got := read_to_end(client, buffer[:])
	net.close(client)
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 10 * time.Second))
	sync.atomic_store(&poll.stop, true)
	thread.join(reader)
	thread.destroy(reader)
	testing.expect_value(t, strings.count(got, "HTTP/1.1 200 OK"), 2)
	testing.expect_value(t, f.stats.requests, u64(3))
	testing.expect(t, poll.seen <= 3 && !poll.decreased, "the reader saw the count grow to at most 3")
	testing.expect_value(t, wait_idle(r).kind, Error_Kind.None)
	shutdown(r)
	testing.expect_value(t, join(r).kind, Error_Kind.None)
	testing.expect_value(t, destroy(r).kind, Error_Kind.None)
}
