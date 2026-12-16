package async

import "base:sanitizer"
import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:testing"
import "core:time"
import "budget"
import "http"
import "owned"

// A server connection on one task over a loopback pair; the test thread is the
// client and speaks raw bytes. The handler answers every request with status,
// length and body (or echoes the request body when echo is set).
Fixture :: struct {
	task:        Task,
	r:           ^Runtime,
	socket:      Socket,
	stream:      Stream,
	conn:        H1_Server,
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
	// Hold every request (.Waiting) until the connection ends it, or until
	// hold_release is set and the task woken: the handler then answers.
	hold:        bool,
	hold_release: bool,
	// Handler calls made while holding.
	hold_calls:  int,
	// With hold: answer with a chunked head first, then hold.
	head_first:  bool,
	// Above zero: the handler sets h1_response_deadline this far ahead, and
	// what the call returned.
	deadline:    time.Duration,
	deadline_error: Error,
	// Keep the worker this long in the first request's handler.
	slow_first:  time.Duration,
	// Answer after a Deferred completes (h1_request_defer).
	defer_it:    bool,
	// Answer 200 with stream_total body bytes, produced as the exchange has
	// room, and shrink both socket buffers to a few KiB (a stalled reader).
	stream_total: int,
	streamed:    int,
	streaming:   bool,
	// on_cancel returns h1_server_cancel.
	use_cancel:  bool,
	// Answer with length and body, then on the next call end the exchange
	// unfinished: exchange_finish short of its Content-Length, or
	// exchange_cancel.
	cut:         enum {
		None,
		Finish_Short,
		Cancel,
	},
	cut_sent:    bool,
	cut_error:   Error,
	// Submit body even where the status or method forbids one.
	force_body:  bool,
	// Answer a known length with h1_respond_bytes, and with an exchange only
	// when it does not fit; per request, whether it fitted.
	bytes:       bool,
	fitted:      [4]bool,
	// With bytes: hold the request (.Waiting) after its answer fitted, until
	// hold_release is set and the task woken.
	hold_after:  bool,
	// Respond at once with a chunked head, then echo each body read as a
	// chunk until the body ends (full duplex).
	duplex:      bool,
	duplex_on:   bool,
	// Per request: the scheme and the declared content length.
	schemes:     [4]string,
	lengths:     [4]i64,
	// Call h1_respond_upgrade once before the body is read, keeping its error.
	try_early:   bool,
	early_tried: bool,
	early_error: Error,
	// Per request.
	x:           Exchange_Body,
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
	authorities: [4]string,
	authority_text: [4][64]u8,
	// Per request, when its head was decoded: the lengths of the head,
	// staging and response head buffers.
	input_sizes:   [4]int,
	staging_sizes: [4]int,
	out_sizes:     [4]int,
	// Per request: it held a chunk decoder when its head was decoded.
	decoders:      [4]bool,
	// Per request: the head deadline when its head was decoded, zero for a
	// head that never waited.
	head_deadlines: [4]Deadline,
	// When the connection finished.
	begin_error: Error,
	failure:     http.Error,
	// h1_server_failure's Error: why the connection ended, and the budget's
	// reason when a refusal ended it.
	ended:       Error,
	ended_budget: Budget_Scope_Error,
	stats:       H1_Server_Stats,
	upgraded:    bool,
	// The last block the connection held its start buffers in.
	head_block:  [^]u8,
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
	// Per request: 64 bytes the handler took from
	// h1_request_storage_allocator, filled with the request's number, and
	// kept past the request.
	keep_alloc:  bool,
	// Called once per request, first, on the connection's task.
	on_request:  proc(c: ^H1_Server),
	// Calls in which the request had a Binding open for the handler.
	bound:       int,
	kept:        [4][]u8,
	kept_allocator: [4]mem.Allocator,
	cancel_done: bool,
	// The connection task's resumes while serving.
	resumes:     int,

	finished:    sync.Sema,
}

fixture_handler :: proc(c: ^H1_Server, request: ^H1_Request, user: rawptr) -> Resume_Result {
	f := cast(^Fixture)user
	if request.closed {
		// The connection ended the request: the last call.
		f.closed_seen, f.reset_seen = true, request.reset
		f.closed_calls += 1
		f.in_request = false
		return .Done
	}
	if f.hold_after && sync.atomic_load(&f.holding) {
		sync.atomic_add(&f.hold_calls, 1)
		return .Done if sync.atomic_load(&f.hold_release) else .Waiting
	}
	if c._tree.binding._state != nil {
		f.bound += 1
	}

	if !f.in_request {
		f.in_request = true
		if f.on_request != nil {
			f.on_request(c)
		}
		if f.keep_alloc && f.requests < len(f.kept) {
			allocator := h1_request_storage_allocator(c)
			bytes, error := make([]u8, 64, allocator)
			assert(error == nil)
			for &b in bytes do b = u8(f.requests + 1)
			f.kept[f.requests], f.kept_allocator[f.requests] = bytes, allocator
		}
		f.body_read, f.received_n, f.read_error = false, 0, {}
		exchange_destroy(&f.x)
		if f.requests < len(f.methods) {
			n := copy(f.method_text[f.requests][:], request.method)
			f.methods[f.requests] = string(f.method_text[f.requests][:n])
			m := copy(f.path_text[f.requests][:], request.path)
			f.paths[f.requests] = string(f.path_text[f.requests][:m])
			a := copy(f.authority_text[f.requests][:], request.authority)
			f.authorities[f.requests] = string(f.authority_text[f.requests][:a])
			f.schemes[f.requests] = "https" if request.scheme == "https" else "http" if request.scheme == "http" else "?"
			f.lengths[f.requests] = request.content_length
			f.input_sizes[f.requests] = len(c._input)
			f.staging_sizes[f.requests] = len(c._staging)
			f.out_sizes[f.requests] = len(c._out)
			f.decoders[f.requests] = c._chunk != nil
			f.head_deadlines[f.requests] = c._head
		}
		f.requests += 1
	}
	if f.try_early && !f.early_tried && request.upgrade != "" {
		f.early_tried = true
		f.early_error = h1_respond_upgrade(c, {{"Upgrade", request.upgrade}})
	}
	if f.deadline > 0 && !f.holding {
		f.deadline_error = h1_response_deadline(c, deadline_after(c._runtime, f.deadline))
	}
	if f.hold {
		if f.head_first && !f.holding {
			assert(exchange_init(&f.x, .GET) == nil)
			assert(exchange_respond(&f.x, {status = 200, content_length = -1}) == nil)
			assert(h1_respond(c, &f.x) == nil)
		}
		sync.atomic_store(&f.holding, true)
		sync.atomic_add(&f.hold_calls, 1)
		if !sync.atomic_load(&f.hold_release) {
			return .Waiting
		}
	}
	if f.slow_first > 0 && f.requests == 1 {
		time.sleep(f.slow_first)
		f.slow_first = 0
	}
	if f.duplex {
		if !f.duplex_on {
			f.duplex_on = true
			assert(exchange_init(&f.x, .GET) == nil)
			assert(exchange_respond(&f.x, {status = 200, content_length = -1}) == nil)
			assert(h1_respond(c, &f.x) == nil)
		}
		for {
			piece: [256]u8
			n, error := h1_request_read(c, piece[:])
			switch error {
			case nil:
				if n > 0 {
					f.received_n += copy(f.received[f.received_n:], piece[:n])
					chunk, copied := owned.copy_bounded(piece[:n], n)
					assert(copied == nil)
					assert(exchange_submit(&f.x, &chunk) == .Accepted)
				}
				continue
			case .Pending:
				return .Waiting
			case .EOF:
				f.body_read = true
				assert(exchange_finish(&f.x) == nil)
			case:
				f.read_error = error
				exchange_cancel(&f.x)
			}
			f.in_request = false
			return .Done
		}
	}
	if f.cut != .None {
		if !f.cut_sent {
			f.cut_sent = true
			assert(exchange_init(&f.x, .GET) == nil)
			assert(exchange_respond(&f.x, {status = f.status, content_length = f.length}) == nil)
			chunk, error := owned.copy_bounded(transmute([]u8)f.body, len(f.body))
			assert(error == nil)
			assert(exchange_submit(&f.x, &chunk) == .Accepted)
			assert(h1_respond(c, &f.x) == nil)
			return .Yield
		}
		if f.cut == .Finish_Short {
			f.cut_error = exchange_finish(&f.x)
		} else {
			exchange_cancel(&f.x)
		}
		f.in_request = false
		return .Done
	}
	if f.stream_total > 0 {
		if !f.streaming {
			f.streaming = true
			assert(exchange_init(&f.x, .GET, {max_response_body_bytes = i64(f.stream_total)}) == nil)
			assert(exchange_respond(&f.x, {status = 200, content_length = i64(f.stream_total)}) == nil)
			assert(h1_respond(c, &f.x) == nil)
		}
		for f.streamed < f.stream_total {
			size := min(16 << 10, f.stream_total - f.streamed)
			chunk, error := owned.allocate(size)
			assert(error == nil)
			#partial switch exchange_submit(&f.x, &chunk) {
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
		assert(exchange_finish(&f.x) == nil)
		f.in_request = false
		return .Done
	}
	if f.defer_it && !f.deferred {
		// Completed at once: the wake alone must bring the handler back.
		f.deferred = true
		request.user = f
		producer, error := h1_request_defer(c)
		f.defer_error = error
		if error == nil {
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
			switch error {
			case nil:
				f.received_n += n
				continue
			case .Pending:
				return .Waiting
			case .EOF:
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
	if f.bytes && length == i64(len(body)) {
		fitted, error := h1_respond_bytes(c, f.status, f.headers, transmute([]u8)body)
		assert(error == nil)
		if f.requests <= len(f.fitted) {
			f.fitted[f.requests - 1] = fitted
		}
		if fitted && f.hold_after {
			sync.atomic_store(&f.holding, true)
			return .Waiting
		}
		if fitted {
			return .Done
		}
	}
	assert(exchange_init(&f.x, method) == nil)
	assert(exchange_respond(&f.x, {status = f.status, headers = f.headers, content_length = length}) == nil)
	if len(body) > 0 && http.response_body_allowed(f.status, request.method) {
		chunk, error := owned.copy_bounded(transmute([]u8)body, len(body))
		assert(error == nil)
		assert(exchange_submit(&f.x, &chunk) == .Accepted)
	} else if len(body) > 0 && f.force_body {
		chunk, error := owned.copy_bounded(transmute([]u8)body, len(body))
		assert(error == nil)
		if exchange_submit(&f.x, &chunk) != .Accepted {
			owned.destroy(&chunk)
		}
	}
	assert(exchange_finish(&f.x) == nil)
	assert(h1_respond(c, &f.x) == nil)

	return .Done
}

fixture_resume :: proc(data: rawptr) -> Resume_Result {
	f := cast(^Fixture)data

	switch f.step {
	case .Begin:
		if error := accept_tcp(&f.stream, &f.task, f.socket, {}); error != nil {
			f.begin_error = error
			f.step = .Finished
			return .Done
		}
		if error := h1_server_begin(&f.conn, &f.task, &f.stream, f.config, fixture_handler, f); error != nil {
			f.begin_error = error
			stream_abort(&f.stream)
			stream_destroy(&f.stream)
			f.step = .Finished
			return .Done
		}
		f.step = .Serve
		fallthrough
	case .Serve:
		sync.atomic_add(&f.resumes, 1)
		result := h1_server_resume(&f.conn)
		if f.conn._head_block != nil {
			f.head_block = f.conn._head_block
		}
		if result != .Done {
			return result
		}
		f.failure, f.ended, f.ended_budget = f.conn._failure, f.conn._error, f.conn._budget_failure
		f.stats = h1_server_stats(&f.conn)
		if up, ok := h1_server_detach(&f.conn); ok {
			f.upgraded = up.stream == &f.stream
			f.prefetched_n = copy(f.prefetched[:], up.prefetched)
		}
		_ = stream_close(&f.stream, {})
		stream_destroy(&f.stream)
		h1_server_destroy(&f.conn)
		exchange_destroy(&f.x)
		f.step = .Finished
	case .Finished:
	}

	return .Done
}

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
			exchange_destroy(&f.x)
			return .Done
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^Fixture)data).finished)},
	}
	assert(register(r, &f.task) == nil)
	adopted: Runtime_Error
	f.socket, adopted = adopt(r, &f.task, accepted)
	assert(adopted == nil)
	assert(wake(r, &f.task))

	return client
}

with_server :: proc(t: ^testing.T, f: ^Fixture, exchange_bytes: proc(t: ^testing.T, client: net.TCP_Socket)) {
	r := new(Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(r) == nil)
	client := fixture_start(f, r)
	exchange_bytes(t, client)
	net.close(client)
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 10 * time.Second))
	testing.expect_value(t, f.begin_error, nil)
	testing.expect_value(t, wait_idle(r), nil)
	shutdown(r)
	testing.expect_value(t, join(r), nil)
	testing.expect_value(t, destroy(r), nil)
}

send_all :: proc(client: net.TCP_Socket, text: string) {
	sent, error := net.send_tcp(client, transmute([]u8)text)
	assert(error == nil && sent == len(text))
}

// Every final response carries "Date: <IMF-fixdate>\r\n" right after its
// status line (RFC 9110 section 6.6.1). The expected strings leave it out:
// the helpers below read it and drop it, so a missing or misshapen Date line
// fails the comparison instead.
DATE_LINE :: len("Date: ") + http.DATE_LENGTH + len("\r\n")

// The number of final (non-1xx) status lines in expected.
final_heads :: proc(expected: string) -> int {
	count := 0
	for at := 0; at + 10 <= len(expected); at += 1 {
		if expected[at:at + 9] == "HTTP/1.1 " && expected[at + 9] >= '2' && expected[at + 9] <= '5' {
			count += 1
		}
	}

	return count
}

// Removes from buffer[:n] each Date line that follows a final status line,
// in place, and returns the new length.
strip_dates :: proc(buffer: []u8, n: int) -> int {
	n := n
	for at := 0; at + 9 <= n; at += 1 {
		if string(buffer[at:at + 9]) != "HTTP/1.1 " {
			continue
		}
		line := strings.index(string(buffer[at:n]), "\r\n")
		if line < 0 {
			break
		}
		start := at + line + 2
		if n - start >= DATE_LINE &&
		   string(buffer[start:start + 6]) == "Date: " &&
		   string(buffer[start + DATE_LINE - 6:start + DATE_LINE]) == " GMT\r\n" {
			copy(buffer[start:], buffer[start + DATE_LINE:n])
			n -= DATE_LINE
		}
	}

	return n
}

// Reads exactly len(expected) bytes, plus each final response's Date line,
// and compares them without the Date lines.
expect_bytes :: proc(t: ^testing.T, client: net.TCP_Socket, expected: string, location := #caller_location) {
	buffer := make([]u8, len(expected) + DATE_LINE * final_heads(expected), runtime.heap_allocator())
	defer delete(buffer, runtime.heap_allocator())
	got := 0
	for got < len(buffer) {
		n, error := net.recv_tcp(client, buffer[got:])
		if error != nil || n <= 0 {
			break
		}
		got += n
	}
	got = strip_dates(buffer, got)
	testing.expectf(t, string(buffer[:got]) == expected, "got %q, want %q", string(buffer[:got]), expected, loc = location)
}

// Reads until the peer closes and returns what arrived, without the Date
// lines.
read_to_end :: proc(client: net.TCP_Socket, buffer: []u8) -> string {
	got := 0
	for got < len(buffer) {
		n, error := net.recv_tcp(client, buffer[got:])
		if error != nil || n <= 0 {
			break
		}
		got += n
	}

	return string(buffer[:strip_dates(buffer, got)])
}

// Waits for the connection task to finish on its own, and returns how long it
// took from start. The client socket stays open meanwhile, so the end is the
// server's doing and not a close by the peer.
wait_for_server_end :: proc(f: ^Fixture, start: time.Tick, limit: time.Duration) -> time.Duration {
	for sync.atomic_load(&f.step) != .Finished && time.tick_since(start) < limit {
		time.sleep(time.Millisecond)
	}

	return time.tick_since(start)
}

// config with each timeout it leaves at zero an hour away: only the timeouts a
// test sets can end the connection before the test's hang guard, so the test
// names the timeout that ended it instead of bounding the clock.
h1_server_test_far_timeouts :: proc(config: H1_Server_Config) -> H1_Server_Config {
	config := config
	for timeout in ([]^time.Duration{&config.idle_timeout, &config.head_timeout, &config.body_timeout, &config.write_timeout}) {
		if timeout^ == 0 {
			timeout^ = time.Hour
		}
	}

	return config
}

// The fixture's 5 s receive timeout would end a read before the hang guard: a
// read that waits for the server to answer or close waits as long as the guard.
h1_server_test_guard_reads :: proc(client: net.TCP_Socket) {
	assert(net.set_option(client, .Receive_Timeout, 30 * time.Second) == .None)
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
	testing.expect_value(t, f.failure, nil)
	// Heads that arrived whole never waited: head_timeout was not started,
	// and the clock not read for it.
	testing.expect_value(t, f.head_deadlines[0], Deadline{})
	testing.expect_value(t, f.head_deadlines[1], Deadline{})
}

// RFC 9110 section 2.5: an HTTP/1.2 request is served as HTTP/1.1, keep-alive
// included, and the answer says HTTP/1.1.
@(test)
h1_server_serves_a_later_minor_version_as_1_1 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /one HTTP/1.2\r\nHost: a\r\n\r\nGET /two HTTP/1.9\r\nHost: a\r\n\r\n")
		response := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
		expect_bytes(t, client, response)
		expect_bytes(t, client, response)
	})
	testing.expect_value(t, f.requests, 2)
	testing.expect_value(t, f.failure, nil)
}

// Two pipelined requests arrive together and the first handler takes longer
// than head_timeout and idle_timeout. The second request's bytes were
// buffered all along, but its head and idle deadlines start when it is taken
// up, so it is served rather than answered 408: whole, or with the rest of
// its head sent once the first response arrived.
@(test)
h1_server_slow_handler_does_not_time_out_a_buffered_pipelined_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	for partial in ([]bool{false, true}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.body = 200, -2, "hello"
		f.slow_first = 300 * time.Millisecond
		f.config = {idle_timeout = 100 * time.Millisecond, head_timeout = 100 * time.Millisecond}
		run := proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, "GET /one HTTP/1.1\r\nHost: a\r\n\r\nGET /two HTTP/1.1\r\nHost: a\r\n\r\n")
			response := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
			expect_bytes(t, client, response)
			expect_bytes(t, client, response)
		}
		if partial {
			run = proc(t: ^testing.T, client: net.TCP_Socket) {
				send_all(client, "GET /one HTTP/1.1\r\nHost: a\r\n\r\nGET /two HTTP/1.1\r\n")
				response := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
				expect_bytes(t, client, response)
				send_all(client, "Host: a\r\n\r\n")
				expect_bytes(t, client, response)
			}
		}
		with_server(t, f, run)
		testing.expectf(t, f.requests == 2, "partial %v: %d requests", partial, f.requests)
		testing.expect_value(t, f.paths[1], "/two")
		testing.expect_value(t, f.stats.requests, u64(2))
	}
}

// An absolute-form target (RFC 9112 section 3.2.2) reaches the handler as
// HTTP/2's and HTTP/3's :path would: path and query in origin-form, the
// authority apart. A handler that guards "/admin" sees "/admin" here too. The
// "/?x=1" the server builds for a query with no path is freed with its request.
@(test)
h1_server_absolute_form_gives_the_origin_form_path :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	tracking: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracking, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&tracking)
	guarded: mem.Mutex_Allocator
	mem.mutex_allocator_init(&guarded, mem.tracking_allocator(&tracking))
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	f.config.allocator = mem.mutex_allocator(&guarded)
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(
			client,
			"GET http://host/admin?q HTTP/1.1\r\nHost: other\r\n\r\n" +
			"GET HTTP://host:8080?x=1 HTTP/1.1\r\nHost: other\r\n\r\n" +
			"GET https://host HTTP/1.1\r\nHost: other\r\n\r\n",
		)
		response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
		expect_bytes(t, client, response)
		expect_bytes(t, client, response)
		expect_bytes(t, client, response)
	})
	testing.expect_value(t, f.requests, 3)
	testing.expect_value(t, f.paths[0], "/admin?q")
	testing.expect_value(t, f.authorities[0], "host")
	testing.expect_value(t, f.paths[1], "/?x=1")
	testing.expect_value(t, f.authorities[1], "host:8080")
	testing.expect_value(t, f.paths[2], "/")
	testing.expect_value(t, f.authorities[2], "host")
	testing.expect_value(t, f.failure, nil)
	testing.expect_value(t, len(tracking.allocation_map), 0)
}

// h1_respond_bytes writes what h1_respond writes for the same head and body,
// from the response buffer alone: the body after the head, Content-Length
// for HEAD and no body, none on a 204, the handler's fields. A pipelined
// request after each is framed from the next octet. A body that does not fit
// the buffer is answered through an exchange.
@(test)
h1_server_respond_bytes_writes_what_respond_writes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	for bytes in ([]bool{false, true}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.body, f.bytes = 200, -2, "hello", bytes
		f.headers = {{"X-A", "b"}}
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\nHEAD / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
			response := "HTTP/1.1 200 OK\r\nX-A: b\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n"
			expect_bytes(t, client, strings.concatenate({response, "hello"}, context.temp_allocator))
			expect_bytes(t, client, response)
			expect_bytes(t, client, "HTTP/1.1 200 OK\r\nX-A: b\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
		})
		free_all(context.temp_allocator)
		testing.expect_value(t, f.requests, 3)
		testing.expect_value(t, f.fitted, [4]bool{bytes, bytes, bytes, false})
		testing.expect(t, !f.closed_seen, "a finished request gets no closed call")
		testing.expect_value(t, f.failure, nil)

		g := new(Fixture, runtime.heap_allocator())
		defer free(g, runtime.heap_allocator())
		g.status, g.length, g.bytes = 204, -2, bytes
		with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, "DELETE /x HTTP/1.1\r\nHost: a\r\n\r\n")
			expect_bytes(t, client, "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
		})
		testing.expect_value(t, g.fitted[0], bytes)
	}

	// Past the response buffer: an exchange carries it.
	k := new(Fixture, runtime.heap_allocator())
	defer free(k, runtime.heap_allocator())
	k.status, k.length, k.bytes = 200, -2, true
	k.body = strings.repeat("a", H1_OUT_START_BYTES, runtime.heap_allocator())
	defer delete(k.body, runtime.heap_allocator())
	with_server(t, k, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		head := "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: keep-alive\r\n\r\n"
		expect_bytes(t, client, strings.concatenate({head, strings.repeat("a", H1_OUT_START_BYTES, context.temp_allocator)}, context.temp_allocator))
	})
	free_all(context.temp_allocator)
	testing.expect_value(t, k.requests, 1)
	testing.expect(t, !k.fitted[0], "a body past the response buffer fitted")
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

	// HEAD with a known length: the head names it, no body follows, and the
	// request pipelined after it is framed from the next byte.
	k := new(Fixture, runtime.heap_allocator())
	defer free(k, runtime.heap_allocator())
	k.status, k.length, k.body = 200, -2, "hello"
	with_server(t, k, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "HEAD / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
	})
	testing.expect_value(t, k.requests, 2)
	testing.expect_value(t, k.methods[0], "HEAD")
	testing.expect_value(t, k.methods[1], "GET")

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

// HTTP/1.0 with Connection: keep-alive keeps the connection when the
// response's end is known, and says so (RFC 9112 section 9.3, Appendix
// C.2.2); a request without it, or a response of unknown length, closes.
@(test)
h1_server_keeps_http_1_0_alive_on_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
		send_all(client, "GET /b HTTP/1.0\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expect_value(t, got, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
	})
	testing.expect_value(t, f.requests, 2)
	testing.expect_value(t, f.paths[1], "/b")

	// Unknown length: HEAD has no body to end and keeps the connection; a GET
	// is close-delimited, keep-alive or not.
	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	g.status, g.length, g.body = 200, -1, "legacy"
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "HEAD / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n")
		send_all(client, "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expect_value(t, got, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nlegacy")
	})
	testing.expect_value(t, g.requests, 2)

	h := new(Fixture, runtime.heap_allocator())
	defer free(h, runtime.heap_allocator())
	h.status, h.length = 204, 0
	with_server(t, h, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "DELETE /x HTTP/1.0\r\nConnection: keep-alive\r\n\r\nDELETE /y HTTP/1.0\r\nConnection: keep-alive, close\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expect_value(t, got, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	})
	testing.expect_value(t, h.requests, 2)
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
// leaves unread while the client still waits for its 100 Continue is never
// drained (the client may never send it): the connection closes after the
// response.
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

// A small body the handler leaves unread is read and discarded after the
// response, which keeps the connection (max_drain_bytes): one that came with
// the head, one that comes after the response, and a chunked one, each
// followed by a request on the same connection. A body that already sent
// part of itself after Expect: 100-continue is drained too.
@(test)
h1_server_drains_a_small_unread_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
		send_all(client, "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n0123456789")
		expect_bytes(t, client, response)
		// The body comes only once the response was read.
		send_all(client, "POST /b HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n")
		expect_bytes(t, client, response)
		send_all(client, "01234")
		time.sleep(20 * time.Millisecond)
		send_all(client, "56789")
		send_all(client, "POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n")
		expect_bytes(t, client, response)
		send_all(client, "4\r\ndefg\r\n0\r\n\r\nGET /d HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, response)
		send_all(client, "PUT /e HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\nda")
		expect_bytes(t, client, response)
		send_all(client, "taGET /f HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expect_value(t, got, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
	testing.expect_value(t, f.requests, 6)
	testing.expect_value(t, f.paths[3], "/d")
	testing.expect_value(t, f.failure, nil)
}

// A body the drain cannot take closes the connection after the response, as
// before draining: a declared remainder over max_drain_bytes (the response
// says close), a chunked body that does not end within it (the response said
// keep-alive; the close is the server's right), draining turned off
// (H1_DRAIN_OFF), and a client that stops sending (body_timeout). None of
// them is the connection's failure: the response was served.
@(test)
h1_server_closes_on_an_undrainable_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	cases := []struct {
		config:   H1_Server_Config,
		request:  string,
		response: string,
	} {
		{
			{max_drain_bytes = 8},
			"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n0123456789GET / HTTP/1.1\r\nHost: a\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
		},
		{
			{max_drain_bytes = 8},
			"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
		},
		{
			{max_drain_bytes = H1_DRAIN_OFF},
			"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n0123456789GET / HTTP/1.1\r\nHost: a\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
		},
		{
			{body_timeout = 200 * time.Millisecond},
			"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n01234",
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
		},
	}
	for test in cases {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.body = 200, -2, "ok"
		f.config = test.config
		@(static) current: string
		@(static) expected: string
		current, expected = test.request, test.response
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, current)
			buffer: [512]u8
			testing.expect_value(t, read_to_end(client, buffer[:]), expected)
		})
		testing.expect_value(t, f.requests, 1)
		testing.expect_value(t, f.ended, nil)
		testing.expect_value(t, f.failure, nil)
	}
}

// Heads and bodies the server refuses: 413 for a declared body over the limit,
// 400 for a malformed head, 431 for a head over the limit, 414 for a request
// line over it, 501 for CONNECT, each with close.
@(test)
h1_server_answers_errors :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	cases := []struct {
		request:  string,
		response: string,
		failure:  http.Error,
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
		{
			// Octets before the request line that are not empty lines.
			"\x00\x00GET / HTTP/1.1\r\nHost: a\r\n\r\n",
			"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Invalid_Header,
		},
		{
			// Exactly max_head_bytes of a request line that does not end: its target
			// is longer than the server parses (RFC 9112 section 3).
			"GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Header_Oversized,
		},
		{
			// Exactly max_head_bytes of a method with no SP: a method longer
			// than any the server implements is 501 (RFC 9112 section 3).
			"GETGETGETGETGETGETGETGETGETGETGETGETGETGETGETGETGETGETGETGETGETG",
			"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Header_Oversized,
		},
		{
			// RFC 9112 section 6.3 item 4: a final coding other than chunked
			// leaves the length unknown, a 400 and close.
			"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
			"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Invalid_Header,
		},
		{
			"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
			"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Invalid_Header,
		},
		{
			// CONNECT asks for a tunnel the server does not open: 501 (RFC 9110
			// section 15.6.2), before any handler runs.
			"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Invalid_Header,
		},
		{
			// "chunked" compares under ASCII folding only: KELVIN SIGN is no 'k'.
			"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chun\u212Aed\r\n\r\n",
			"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			.Invalid_Header,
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
		testing.expect_value(t, f.failure, test.failure)
	}
}

// A head with more fields than max_headers is refused with 431 and close; the
// handler never sees it, and h1_server_failure says a bound was reached.
@(test)
h1_server_answers_431_past_max_headers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length = 200, 0
	f.config = {max_headers = 4}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n")
		buffer: [256]u8
		testing.expect_value(
			t,
			read_to_end(client, buffer[:]),
			"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		)
	})
	testing.expect_value(t, f.requests, 0)
	testing.expect_value(t, f.ended, .Capacity)
	testing.expect_value(t, f.failure, http.HTTP_Error.Header_Limit)

	// Exactly max_headers fields are served.
	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	g.status, g.length, g.body = 200, -2, "ok"
	g.config = {max_headers = 4}
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
	})
	testing.expect_value(t, g.requests, 1)
}

// D2-29: the head bounds reach 64 KiB and 256 fields when configured; a
// field value over max_header_value_bytes and a trailer section past the
// head's bounds are answered 431.
@(test)
h1_server_head_and_trailer_bounds_follow_the_configuration :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	cookie := strings.repeat("c", 40 * 1024, allocator)
	defer delete(cookie, allocator)
	trailer := strings.repeat("v", 17 * 1024, allocator)
	defer delete(trailer, allocator)
	// CONSISTENCY-8: the default ceiling is 16 KiB, the HTTP/2 and HTTP/3
	// servers' default, so a 12 KiB head is served and one past 16 KiB is 431.
	inside := strings.repeat("c", 12 * 1024, allocator)
	defer delete(inside, allocator)
	past := strings.repeat("c", 16 * 1024, allocator)
	defer delete(past, allocator)
	OK :: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
	TOO_LARGE :: "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	Case :: struct {
		config:   H1_Server_Config,
		request:  string,
		read:     bool,
		response: string,
	}
	cases := []Case {
		{{max_head_bytes = http.MAX_RECEIVED_HEADER_SIZE, max_headers = http.MAX_RECEIVED_HEADERS}, strings.concatenate({"GET / HTTP/1.1\r\nHost: a\r\nCookie: ", cookie, "\r\n\r\n"}, allocator), false, OK},
		{{}, strings.concatenate({"GET / HTTP/1.1\r\nHost: a\r\nCookie: ", cookie, "\r\n\r\n"}, allocator), false, TOO_LARGE},
		{{max_header_value_bytes = 16}, "GET / HTTP/1.1\r\nHost: a\r\nX: 0123456789abcdef\r\n\r\n", false, OK},
		{{max_header_value_bytes = 16}, "GET / HTTP/1.1\r\nHost: a\r\nX: 0123456789abcdefg\r\n\r\n", false, TOO_LARGE},
		{{}, strings.concatenate({"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: ", trailer, "\r\n\r\n"}, allocator), true, TOO_LARGE},
		{{max_head_bytes = 32 * 1024}, strings.concatenate({"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: ", trailer, "\r\n\r\n"}, allocator), true, OK},
		{{}, strings.concatenate({"GET / HTTP/1.1\r\nHost: a\r\nCookie: ", inside, "\r\n\r\n"}, allocator), false, OK},
		{{}, strings.concatenate({"GET / HTTP/1.1\r\nHost: a\r\nCookie: ", past, "\r\n\r\n"}, allocator), false, TOO_LARGE},
	}
	defer for test, i in cases {
		if i != 2 && i != 3 {
			delete(test.request, allocator)
		}
	}
	for test in cases {
		f := new(Fixture, allocator)
		defer free(f, allocator)
		f.status, f.length, f.body, f.read_body, f.config = 200, -2, "ok", test.read, test.config
		@(static) current: string
		@(static) expected: string
		current, expected = test.request, test.response
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, current)
			if expected == "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok" {
				expect_bytes(t, client, expected)
				return
			}
			buffer: [512]u8
			testing.expect_value(t, read_to_end(client, buffer[:]), expected)
		})
		if test.response == TOO_LARGE {
			testing.expect_value(t, f.ended, .Capacity)
		}
	}
}

// The head buffer starts at H1_HEAD_START_BYTES, doubles for a head that
// does not fit and returns to its start size once the request ended; a long
// response head grows the response buffer for its request alone. The bound
// stays max_head_bytes: past it a 431.
@(test)
h1_server_head_buffers_grow_for_a_request_and_shrink_after_it :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	allocator := runtime.heap_allocator()
	f := new(Fixture, allocator)
	defer free(f, allocator)
	big := strings.repeat("v", 3000, allocator)
	defer delete(big, allocator)
	f.status, f.length, f.body = 200, -2, "ok"
	f.headers = {{"X-Big", big}}
	@(static) inside, past: string
	inside = strings.concatenate({"GET /a HTTP/1.1\r\nHost: a\r\nCookie: ", strings.repeat("c", 12 * 1024, context.temp_allocator), "\r\n\r\n"}, allocator)
	defer delete(inside, allocator)
	past = strings.concatenate({"GET /c HTTP/1.1\r\nHost: a\r\nCookie: ", strings.repeat("c", 16 * 1024, context.temp_allocator), "\r\n\r\n"}, allocator)
	defer delete(past, allocator)
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		OK :: "HTTP/1.1 200 OK\r\nX-Big: "
		buffer: [4096]u8
		for request in ([]string{inside, "GET /b HTTP/1.1\r\nHost: a\r\n\r\n"}) {
			send_all(client, request)
			got := 0
			for !strings.has_suffix(string(buffer[:got]), "\r\n\r\nok") {
				n, error := net.recv_tcp(client, buffer[got:])
				if error != nil || n <= 0 {
					break
				}
				got += n
			}
			got = strip_dates(buffer[:], got)
			testing.expectf(t, strings.has_prefix(string(buffer[:got]), OK), "got %q", string(buffer[:min(got, 64)]))
		}
		send_all(client, past)
		testing.expect_value(
			t,
			read_to_end(client, buffer[:]),
			"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		)
	})
	testing.expect_value(t, f.requests, 2)
	testing.expect_value(t, f.input_sizes[0], H1_DEFAULT_HEAD_BYTES)
	testing.expect_value(t, f.out_sizes[0], H1_OUT_START_BYTES)
	// The 12 KiB head and the 3 KiB response head were for the first request.
	testing.expect_value(t, f.input_sizes[1], H1_HEAD_START_BYTES)
	testing.expect_value(t, f.out_sizes[1], H1_OUT_START_BYTES)
	testing.expect_value(t, f.ended, .Capacity)
	testing.expect_value(t, f.failure, http.HTTP_Error.Header_Oversized)
}

// A chunked body's decoder is taken with its request and its staging buffer
// at its first read from the Stream; both are released with the request. The
// request read past the body with it is carried into the head buffer, which
// returns to its start size.
@(test)
h1_server_staging_lives_with_its_chunked_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
		send_all(client, "POST /b HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n")
		time.sleep(20 * time.Millisecond)
		send_all(client, "3\r\nxyz\r\n0\r\n\r\nGET /c HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nxyz")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
	})
	testing.expect_value(t, f.requests, 3)
	testing.expect_value(t, f.paths[2], "/c")
	for i in 0 ..< 3 {
		testing.expectf(t, f.staging_sizes[i] == 0, "request %d began with a staging buffer of %d", i, f.staging_sizes[i])
		testing.expectf(t, f.input_sizes[i] == H1_HEAD_START_BYTES, "request %d began with a head buffer of %d", i, f.input_sizes[i])
		testing.expectf(t, f.decoders[i] == (i == 1), "request %d held a chunk decoder: %v", i, f.decoders[i])
	}
}

// A budget that admits the connection but not the room a longer head needs:
// the request is answered 503 and the connection names the refusal, as a
// request scope's refusal is (docs/errors.md, row 8).
@(test)
h1_server_head_growth_refused_by_the_budget_answers_503 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	scope, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	defer budget.release_scope(&scope)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	// The buffers' Binding charges them as one block; the request arena
	// takes one block. 128 bytes past those leave the Binding's spare short
	// of a longer head's buffer and of a chunked body's decoder.
	input, _ := budget.allocation_cost(H1_HEAD_START_BYTES, mem.DEFAULT_ALIGNMENT)
	output, _ := budget.allocation_cost(H1_OUT_START_BYTES, mem.DEFAULT_ALIGNMENT)
	assert(input + output <= budget.DEFAULT_CHARGE_BLOCK)
	room := budget.DEFAULT_CHARGE_BLOCK + REQUEST_BLOCK_BYTES + 128
	f.config = {scope = scope, connection_limits = {bytes = u64(room), streams = 4, jobs = 4}}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
		long := strings.concatenate({"GET /b HTTP/1.1\r\nHost: a\r\nCookie: ", strings.repeat("c", 3000, context.temp_allocator), "\r\n\r\n"}, context.temp_allocator)
		send_all(client, long)
		expect_bytes(t, client, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect_value(t, f.ended, .Capacity)
	testing.expect_value(t, f.ended_budget, Budget_Scope_Error.Limit_Exceeded)

	// A chunked request's decoder is the request arena's, inside the block
	// the arena already holds: the same budget serves it.
	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	g.status, g.length, g.echo = 200, -2, true
	g.config = f.config
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nxyz")
	})
	testing.expect_value(t, g.requests, 1)
}

// A chunked request whose decoder finds no room in its arena, held to one
// block (request_bytes) that its header table nearly fills, is answered
// 503 and the connection closed: the decoder is refused as any arena
// allocation past request_bytes is.
@(test)
h1_server_chunk_decoder_past_request_bytes_answers_503 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	f.config = {request_bytes = REQUEST_BLOCK_BYTES}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		fields: strings.Builder
		strings.builder_init(&fields, context.temp_allocator)
		for i in 0 ..< 100 {
			fmt.sbprintf(&fields, "X-%d: a\r\n", i)
		}
		head := strings.concatenate({"POST /a HTTP/1.1\r\nHost: a\r\n", strings.to_string(fields), "Transfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n"}, context.temp_allocator)
		send_all(client, head)
		expect_bytes(t, client, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	testing.expect_value(t, f.requests, 0)
	testing.expect_value(t, f.ended, .Capacity)
}

// A client that ends its side inside a request body, declared or chunked: the
// read fails as a truncated message (.Unexpected_EOF), never as the body's end
// (.EOF), and the connection answers 400 and closes.
@(test)
h1_server_peer_close_inside_the_body_fails_the_read :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	for request in ([]string {
			"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc",
			"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
		}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.read_body = 200, 0, true
		@(static) current: string
		current = request
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, current)
			testing.expect_value(t, net.shutdown(client, .Send), nil)
			buffer: [256]u8
			testing.expect_value(
				t,
				read_to_end(client, buffer[:]),
				"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			)
		})
		testing.expectf(t, !f.body_read, "%q: the truncated body read as complete", request)
		testing.expect_value(t, f.received_n, 3)
		testing.expect_value(t, f.read_error, protocol_failed())
		testing.expect_value(t, f.failure, http.HTTP_Error.Unexpected_EOF)
		testing.expect_value(t, f.requests, 1)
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
	testing.expect_value(t, f.read_error, protocol_failed())
	testing.expect_value(t, f.failure, http.HTTP_Error.Invalid_Chunk)
	// h1_server_failure keeps the Error with its cause, not only the HTTP
	// detail (docs/errors.md, section 2).
	testing.expect_value(t, f.ended, net.Connection_Error.Protocol_Failed)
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

// An upgrade request with a chunked body: h1_respond_upgrade before the body
// was read is refused with .Wrong_Phase; once the handler read it to its end
// the 101 goes out, and the bytes after the last chunk are handed over.
@(test)
h1_server_upgrade_after_a_chunked_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.upgrade, f.read_body, f.try_early = true, true, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(
			client,
			"POST /chat HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: example/1\r\n" +
			"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\nframe-bytes",
		)
		expect_bytes(
			t,
			client,
			"HTTP/1.1 101 Switching Protocols\r\nUpgrade: example/1\r\nConnection: Upgrade\r\n\r\n",
		)
	})
	testing.expect(t, f.early_tried, "the handler tried to upgrade before reading")
	testing.expect_value(t, f.early_error, General_Error.Wrong_Phase)
	testing.expect_value(t, string(f.received[:f.received_n]), "abcde")
	testing.expect(t, f.upgraded)
	testing.expect_value(t, string(f.prefetched[:f.prefetched_n]), "frame-bytes")
}

// An HTTP/1.0 request's Upgrade field is ignored (RFC 9110 section 7.8): the
// handler is offered no upgrade and answers as usual, and the connection
// closes after the response instead of switching protocols.
@(test)
h1_server_ignores_upgrade_on_http_1_0 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body, f.upgrade = 200, -2, "ok", true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /chat HTTP/1.0\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: example/1\r\n\r\n")
		buffer: [256]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
	testing.expect(t, !f.upgraded, "an HTTP/1.0 request switched protocols")
	testing.expect_value(t, f.requests, 1)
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
		// Cancelled while the resume that holds still runs, the task ends
		// there (h1_server_resume sees the cancel) and on_cancel never runs:
		// cancel once it waits.
		for {
			state, _ := task_state(fixture.r, &fixture.task)
			if state == .Waiting {
				break
			}
			time.sleep(time.Millisecond)
		}
		testing.expect_value(t, cancel(fixture.r, &fixture.task), nil)
		buffer: [16]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect(t, f.closed_seen && f.reset_seen, "the handler ran once more, closed and reset")
	testing.expect_value(t, f.closed_calls, 1)
	testing.expect(t, f.cancel_done, "h1_server_cancel finished")
}

// A client that resets while the handler holds its request (a long poll)
// ends the request at once, as Cowboy's terminate on tcp_closed does: the
// handler runs once more, closed and reset, and the connection finishes. A
// client that closes without a reset ends its side, which is what a
// half-closed client that still reads looks like: the request goes on until
// the handler answers, and the connection closes after the response, as Go's
// server does (h1_server_answers_a_client_that_half_closed_after_its_request).
@(test)
h1_server_notices_a_client_that_leaves_a_held_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for reset in ([]bool{false, true}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.hold = true
		f.status, f.length, f.body = 200, -2, "ok"
		// No timeout can end the held request before the hang guard: only the
		// client's leaving can.
		f.config = h1_server_test_far_timeouts({})
		@(static) fixture: ^Fixture
		@(static) elapsed: time.Duration
		@(static) resetting: bool
		fixture, resetting = f, reset
		r := new(Runtime, runtime.heap_allocator())
		defer free(r, runtime.heap_allocator())
		assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
		assert(start(r) == nil)
		client := fixture_start(f, r)
		send_all(client, "GET /poll HTTP/1.1\r\nHost: a\r\n\r\n")
		for !sync.atomic_load(&fixture.holding) {
			time.sleep(time.Millisecond)
		}
		start := time.tick_now()
		if resetting {
			_ = net.set_option(client, .Linger, time.Duration(0))
		}
		net.close(client)
		if resetting {
			testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 30 * time.Second), "the server noticed the reset")
		} else {
			// The end of the client's side ends the watch, not the request.
			for sync.atomic_load(&f.hold_calls) < 2 && !sync.atomic_load(&f.closed_seen) {
				time.sleep(time.Millisecond)
			}
			testing.expect(t, !sync.sema_wait_with_timeout(&f.finished, 200 * time.Millisecond), "a close without a reset does not end the request")
			sync.atomic_store(&f.hold_release, true)
			testing.expect(t, wake(r, &f.task))
			testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 30 * time.Second), "the connection ended after the answer")
		}
		elapsed = time.tick_since(start)
		testing.expect_value(t, wait_idle(r), nil)
		shutdown(r)
		testing.expect_value(t, join(r), nil)
		testing.expect_value(t, destroy(r), nil)
		testing.expectf(t, elapsed < 30 * time.Second, "reset %v: noticed after %v", reset, elapsed)
		if reset {
			testing.expect(t, f.closed_seen && f.reset_seen, "the handler ran once more, closed and reset")
			testing.expect_value(t, f.closed_calls, 1)
		} else {
			testing.expect(t, !f.closed_seen, "the request ended with its answer, not a closed call")
			testing.expect_value(t, f.closed_calls, 0)
		}
	}
}

// A response written whole ends the peer watch: a handler that still holds
// its request is not ended by the client resetting once it has its answer.
// The request ends when the handler returns, normally, and the reset ends
// the connection at its next read.
@(test)
h1_server_answered_request_is_not_watched :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	f.bytes, f.hold_after = true, true
	f.config = h1_server_test_far_timeouts({})
	r := new(Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(r) == nil)
	client := fixture_start(f, r)
	send_all(client, "GET /poll HTTP/1.1\r\nHost: a\r\n\r\n")
	expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
	_ = net.set_option(client, .Linger, time.Duration(0))
	net.close(client)
	testing.expect(t, !sync.sema_wait_with_timeout(&f.finished, 200 * time.Millisecond), "the reset ended an answered request")
	sync.atomic_store(&f.hold_release, true)
	testing.expect(t, wake(r, &f.task))
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 30 * time.Second), "the connection ended after the request")
	testing.expect_value(t, wait_idle(r), nil)
	shutdown(r)
	testing.expect_value(t, join(r), nil)
	testing.expect_value(t, destroy(r), nil)
	testing.expect(t, !f.closed_seen, "the request ended with its handler, not a closed call")
	testing.expect_value(t, f.closed_calls, 0)
	testing.expect_value(t, f.requests, 1)
	testing.expect(t, f.fitted[0])
}

// A client that ends its side after a complete request (shutdown of its
// write half) still gets its response: the server stops watching, writes the
// response once the handler answers, with Connection: close, and closes the
// connection after it, as Go's server does. The request ends normally: no
// closed call, no failure recorded. Before, the EOF aborted the exchange and
// the response was lost (.EOF, Unexpected_EOF).
@(test)
h1_server_answers_a_client_that_half_closed_after_its_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body, f.hold = 200, -2, "ok", true
	r := new(Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(r) == nil)
	client := fixture_start(f, r)
	send_all(client, "GET /poll HTTP/1.1\r\nHost: a\r\n\r\n")
	for !sync.atomic_load(&f.holding) {
		time.sleep(time.Millisecond)
	}
	testing.expect_value(t, net.shutdown(client, .Send), nil)
	// The server sees the end of the client's side while the handler holds
	// the request: the handler runs again (or, before, once more closed).
	for sync.atomic_load(&f.hold_calls) < 2 && !sync.atomic_load(&f.closed_seen) {
		time.sleep(time.Millisecond)
	}
	sync.atomic_store(&f.hold_release, true)
	testing.expect(t, wake(r, &f.task))
	expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	buffer: [64]u8
	testing.expect_value(t, read_to_end(client, buffer[:]), "")
	net.close(client)
	testing.expect(t, sync.sema_wait_with_timeout(&f.finished, 10 * time.Second), "the connection ended")
	testing.expect_value(t, wait_idle(r), nil)
	shutdown(r)
	testing.expect_value(t, join(r), nil)
	testing.expect_value(t, destroy(r), nil)
	testing.expect(t, !f.closed_seen, "the request ended with its response, not a closed call")
	testing.expect_value(t, f.ended, nil)
	testing.expect_value(t, f.failure, nil)
	testing.expect_value(t, f.requests, 1)
}

// h1_response_deadline: a request its handler has not answered by then gets
// 503 and the connection closes; one whose response began is cut off. The
// handler runs once more, closed and reset, either way.
@(test)
h1_server_response_deadline_answers_503_or_cuts :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for head_first in ([]bool{false, true}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.hold, f.head_first, f.deadline = true, head_first, 100 * time.Millisecond
		// Only the response deadline can end the request before the hang guard.
		f.config = h1_server_test_far_timeouts({})
		@(static) answered: bool
		@(static) elapsed: time.Duration
		answered = head_first
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			h1_server_test_guard_reads(client)
			start := time.tick_now()
			send_all(client, "GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")
			buffer: [512]u8
			got := read_to_end(client, buffer[:])
			elapsed = time.tick_since(start)
			if answered {
				testing.expectf(t, strings.has_prefix(got, "HTTP/1.1 200 OK\r\n") && !strings.has_suffix(got, "0\r\n\r\n"), "got %q", got)
			} else {
				testing.expect_value(t, got, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}
		})
		testing.expect_value(t, f.deadline_error, nil)
		testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 30 * time.Second, "head first %v: ended after %v", head_first, elapsed)
		testing.expect(t, f.closed_seen && f.reset_seen, "the handler ran once more, closed and reset")
		testing.expect_value(t, f.closed_calls, 1)
		testing.expect_value(t, f.ended, Error(.Deadline_Exceeded))
		testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
	}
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
	// Only the shutdown deadline can end the request before the hang guard.
	f.config = h1_server_test_far_timeouts({})
	@(static) fixture: ^Fixture
	@(static) elapsed: time.Duration
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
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
	testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 30 * time.Second, "ended after %v", elapsed)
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
	f.config = h1_server_test_far_timeouts({head_timeout = 100 * time.Millisecond})
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		start := time.tick_now()
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, len(got) >= 12 && got[:12] == "HTTP/1.1 408", "got %q", got)
	})
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 30 * time.Second, "answered after %v", elapsed)
	testing.expect_value(t, f.ended, .Deadline_Exceeded)
	testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
	testing.expect_value(t, f.requests, 0)
}

// D2-60: a request line cut off before its CRLF is also answered 408 at
// head_timeout (Cowboy closes in silence, Go does not answer); kept.
@(test)
h1_server_head_timeout_answers_408_inside_the_request_line :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status = 200
	f.config = {head_timeout = 100 * time.Millisecond}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /par")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		testing.expectf(t, len(got) >= 12 && got[:12] == "HTTP/1.1 408", "got %q", got)
	})
	testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
	testing.expect_value(t, f.requests, 0)
}

// A line that ends in a bare LF is answered 400 as soon as it arrives (RFC 9112
// section 2.2 lets a server reject it), not after head_timeout: an LF-only head
// would otherwise never end. That holds for an empty line before the request
// line too, which must be a CRLF.
@(test)
h1_server_answers_bare_lf_at_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for request in ([]string {
			"GET / HTTP/1.1\nHost: a\n\n",
			"GET / HTTP/1.1\r\nHost: a\n\r\n",
			"GET / HTTP/1.1\r\nHost: a\r\nX: b\nc\r\n\r\n",
			// Cut before any blank line: the LF alone ends the head.
			"GET / HTTP/1.1\r\nHost: a\n",
			"\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
			"\r\n\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
		}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length = 200, 0
		// Answered at head_timeout instead, the request would wait an hour.
		f.config = h1_server_test_far_timeouts({})
		@(static) current: string
		@(static) elapsed: time.Duration
		current = request
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			h1_server_test_guard_reads(client)
			start := time.tick_now()
			send_all(client, current)
			buffer: [256]u8
			testing.expectf(
				t,
				read_to_end(client, buffer[:]) == "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
				"%q: not a 400",
				current,
			)
			elapsed = time.tick_since(start)
		})
		testing.expectf(t, elapsed < 30 * time.Second, "%q: answered after %v", request, elapsed)
		testing.expect_value(t, f.requests, 0)
		testing.expect_value(t, f.ended, protocol_failed())
		testing.expect_value(t, f.failure, http.HTTP_Error.Invalid_Header)
	}
}

// A request line that cannot be served is answered as soon as its CRLF
// arrives, before any field or blank line (RFC 9112 section 2.2): a peer that
// sends one bad line and stays silent gets its answer at once, not at
// head_timeout.
@(test)
h1_server_answers_a_bad_request_line_at_its_crlf :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for item in ([]struct {
			request, response: string,
		} {
			{"GARBAGE\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
			{"\r\nGET /a\\b HTTP/1.1\r\nHost: a", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
			{"GET / HTTP/2.0\r\n", "HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
			{"CONNECT a:443 HTTP/1.1\r\n", "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length = 200, 0
		// Answered at head_timeout instead, the request would wait an hour.
		f.config = h1_server_test_far_timeouts({})
		@(static) current: struct {
			request, response: string,
		}
		@(static) elapsed: time.Duration
		current = item
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			h1_server_test_guard_reads(client)
			start := time.tick_now()
			send_all(client, current.request)
			buffer: [256]u8
			got := read_to_end(client, buffer[:])
			testing.expectf(t, got == current.response, "%q: got %q", current.request, got)
			elapsed = time.tick_since(start)
		})
		testing.expectf(t, elapsed < 30 * time.Second, "%q: answered after %v", item.request, elapsed)
		testing.expect_value(t, f.requests, 0)
		testing.expect_value(t, f.failure, http.HTTP_Error.Invalid_Header)
	}
}

// Methods are case-sensitive (RFC 9110 section 9.1): the handler sees a
// lowercase or extension method as sent, and "head" is not HEAD, so its
// response keeps its body.
@(test)
h1_server_passes_methods_verbatim :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		ok :: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
		for method in ([]string{"get", "PURGE", "PROPFIND", "head"}) {
			send_all(client, strings.concatenate({method, " / HTTP/1.1\r\nHost: a\r\n\r\n"}, context.temp_allocator))
			expect_bytes(t, client, ok)
		}
	})
	testing.expect_value(t, f.requests, 4)
	testing.expect_value(t, f.methods, [4]string{"get", "PURGE", "PROPFIND", "head"})
	free_all(context.temp_allocator)
}

// Between keep-alive requests the connection waits idle_timeout for the next
// head's first byte, then closes without an answer: there is no request to
// answer.
@(test)
h1_server_idle_timeout_closes_silently :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	// Every other timeout the connection could meet is far: only the idle
	// timeout can close it before the hang guard, and an idle close ends it
	// without a failure (f.ended) or an answer.
	f.config = {idle_timeout = 100 * time.Millisecond, head_timeout = time.Hour, body_timeout = time.Hour, write_timeout = time.Hour}
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
		// The fixture's 5 s receive timeout would end the read with the same
		// empty answer as the close: the read waits as long as the guard.
		assert(net.set_option(client, .Receive_Timeout, 30 * time.Second) == .None)
		start := time.tick_now()
		buffer: [256]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
		elapsed = time.tick_since(start)
	})
	testing.expectf(t, elapsed >= 80 * time.Millisecond && elapsed < 30 * time.Second, "closed after %v", elapsed)
	testing.expect_value(t, f.requests, 1)
	testing.expect_value(t, f.failure, nil)
	testing.expect_value(t, f.ended, nil)
}

// Once the next head's first byte came, head_timeout bounds the head, not the
// longer idle_timeout: a head left incomplete is answered 408.
@(test)
h1_server_head_timeout_follows_the_idle_wait :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	f.config = {idle_timeout = time.Hour, head_timeout = 100 * time.Millisecond}
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
		start := time.tick_now()
		send_all(client, "GET /next HTTP/1.1\r\n")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, strings.has_prefix(got, "HTTP/1.1 408"), "got %q", got)
	})
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 30 * time.Second, "answered after %v", elapsed)
	testing.expect_value(t, f.requests, 1)
	testing.expect_value(t, f.ended, .Deadline_Exceeded)
	testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
}

// A slowloris head: one octet every 20 ms keeps the socket busy, but
// head_timeout runs from the head's first octet and is not re-armed by each
// one, so the head is answered 408 once it has run out.
@(test)
h1_server_head_timeout_cuts_a_trickled_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status = 200
	f.config = h1_server_test_far_timeouts({head_timeout = 100 * time.Millisecond})
	@(static) elapsed: time.Duration
	@(static) sent, length: int
	sent = 0
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		assert(net.set_option(client, .Receive_Timeout, 20 * time.Millisecond) == .None)
		start := time.tick_now()
		// A thousand octets of trickle last at least 20 s: a head timer re-armed
		// by each octet would let it run to its end, and a slow host cannot
		// stretch the 100 ms timer that far.
		head := strings.concatenate({"GET / HTTP/1.1\r\nHost: a\r\nX-Slow: ", strings.repeat("a", 1000, context.temp_allocator)}, context.temp_allocator)
		length = len(head)
		buffer: [256]u8
		got := 0
		// Each wait for the answer is the trickle's pause.
		for sent < len(head) && got == 0 {
			n, error := net.send_tcp(client, transmute([]u8)head[sent:sent + 1])
			if error != nil || n != 1 {
				break
			}
			sent += 1
			received, _ := net.recv_tcp(client, buffer[:])
			got = max(received, 0)
		}
		elapsed = time.tick_since(start)
		// The server may already have closed the connection with a trickled
		// octet unread, which resets it; macOS then refuses the option, and
		// the read below ends at once with whatever arrived.
		_ = net.set_option(client, .Receive_Timeout, 30 * time.Second)
		answer := string(buffer[:got]) if got > 0 else read_to_end(client, buffer[:])
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 408"), "got %q", answer)
	})
	free_all(context.temp_allocator)
	testing.expectf(t, sent < length, "the head was never cut: %d of %d octets sent", sent, length)
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 30 * time.Second, "answered after %v", elapsed)
	testing.expect_value(t, f.requests, 0)
	testing.expect_value(t, f.ended, .Deadline_Exceeded)
}

// A pipelined flood from a client that never reads: the server serves what it
// can write, then its writes stall and write_timeout ends the connection. It
// reads no further ahead than the request it serves, so its memory stays
// bounded however many requests wait in the socket.
@(test)
h1_server_pipelined_flood_ends_by_write_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	scope, created := budget.create_root({bytes = 64 << 20, streams = 64, jobs = 64})
	assert(created == .None)
	defer budget.release_scope(&scope)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length = 200, -2
	f.body = strings.repeat("x", 1024, runtime.heap_allocator())
	defer delete(f.body, runtime.heap_allocator())
	f.config = h1_server_test_far_timeouts({scope = scope, write_timeout = 200 * time.Millisecond, max_requests = 20_000})
	@(static) fixture: ^Fixture
	@(static) elapsed: time.Duration
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		assert(net.set_option(client, .Send_Timeout, 30 * time.Second) == .None)
		request := "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
		flood := strings.repeat(request, 10_000, runtime.heap_allocator())
		defer delete(flood, runtime.heap_allocator())
		start := time.tick_now()
		// The send may stall once both buffers are full; the server's end
		// unblocks it.
		_, _ = net.send_tcp(client, transmute([]u8)flood)
		elapsed = wait_for_server_end(fixture, start, 30 * time.Second)
	})
	testing.expectf(t, elapsed >= 150 * time.Millisecond && elapsed < 30 * time.Second, "ended after %v", elapsed)
	testing.expect_value(t, f.ended, .Deadline_Exceeded)
	testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
	testing.expectf(t, f.stats.requests < 10_000, "served all %d requests to a client that never read", f.stats.requests)
	view, viewed := budget.snapshot(scope)
	testing.expect_value(t, viewed, budget.Scope_Error.None)
	testing.expect_value(t, view.used.bytes, u64(0))
	testing.expectf(t, view.peak.bytes < 256 << 10, "the connection's peak was %d bytes", view.peak.bytes)
}

// A peer that stops inside the body: h1_request_read fails with .Timeout after
// body_timeout, the connection answers 408 and closes.
@(test)
h1_server_body_timeout_fails_the_read :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.read_body = 200, true
	f.config = h1_server_test_far_timeouts({body_timeout = 100 * time.Millisecond})
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		start := time.tick_now()
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, len(got) >= 12 && got[:12] == "HTTP/1.1 408", "got %q", got)
	})
	testing.expectf(t, elapsed >= 90 * time.Millisecond && elapsed < 30 * time.Second, "answered after %v", elapsed)
	testing.expect_value(t, f.read_error, .Deadline_Exceeded)
	testing.expect_value(t, f.received_n, 3)
	testing.expect_value(t, f.ended, .Deadline_Exceeded)
	testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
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
	f.config = h1_server_test_far_timeouts({write_timeout = 200 * time.Millisecond})
	@(static) fixture: ^Fixture
	@(static) elapsed: time.Duration
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		start := time.tick_now()
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		elapsed = wait_for_server_end(fixture, start, 30 * time.Second)
	})
	testing.expectf(t, elapsed >= 150 * time.Millisecond && elapsed < 30 * time.Second, "ended after %v", elapsed)
	testing.expect_value(t, f.ended, .Deadline_Exceeded)
	testing.expect_value(t, f.failure, http.HTTP_Error.Deadline_Failed)
}

// A trickling peer that never stalls for body_timeout: one byte every 40 ms
// re-arms the 200 ms window each time, and only min_transfer_rate (the stall
// window plus what the rate allows for the bytes so far) cuts it.
@(test)
h1_server_min_transfer_rate_cuts_a_trickle :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.read_body = 200, true
	f.config = h1_server_test_far_timeouts({body_timeout = 200 * time.Millisecond, min_transfer_rate = 100})
	@(static) elapsed: time.Duration
	@(static) sent: int
	sent = 0
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		start := time.tick_now()
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4000\r\n\r\n")
		// The rate cuts the trickle after about 270 ms. Without the rate rule,
		// it runs its 500 bytes (at least 20 s) and body_timeout ends it after:
		// a slow host cannot stretch the cut that far.
		one := "x"
		for sent < 500 {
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
	testing.expectf(t, sent < 500, "the server never cut the trickle: %d bytes sent", sent)
	testing.expectf(t, elapsed >= 200 * time.Millisecond && elapsed < 30 * time.Second, "cut after %v", elapsed)
	testing.expect_value(t, f.read_error, .Deadline_Exceeded)
	testing.expect_value(t, f.ended, .Deadline_Exceeded)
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
		// Waiting for the deadline would take an hour.
		h1_server_shutdown(&fixture.conn, deadline_after(fixture.r, time.Hour))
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
	testing.expect(t, elapsed < 30 * time.Second, "the request waited for the deadline")
	testing.expect_value(t, f.ended, nil)
	testing.expect_value(t, f.failure, nil)
	testing.expect_value(t, f.stats.requests, u64(1))
	testing.expect(t, !f.closed_seen, "a request that finished before the shutdown gets no closed call")
}

// A served request whose body the handler left unread drains it after the
// response. A shutdown whose deadline has already passed then ends the drain
// and closes the connection, as a shutdown does for any drain: the request
// was served, so neither h1_server_failure nor the stream carries a failure,
// and the socket is closed, not reset under the response. Before, the
// deadline check at the start of the resume aborted the connection and
// recorded .Deadline_Exceeded for a request that was done.
@(test)
h1_server_shutdown_deadline_spares_a_served_request_draining :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	@(static) fixture: ^Fixture
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		// 3 of 100 body octets: the handler answers without reading them.
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nabc")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
		past := deadline_after(fixture.r, 0)
		time.sleep(2 * time.Millisecond)
		h1_server_shutdown(&fixture.conn, past)
		buffer: [16]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect_value(t, f.failure, nil)
	testing.expect_value(t, f.ended, nil)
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
	testing.expect_value(t, f.defer_error, nil)
	testing.expect(t, f.user_kept, "request.user kept between calls")
	testing.expect(t, !f.closed_seen, "a request that ended normally gets no closed call")
	_, refused := h1_request_defer(&f.conn)
	testing.expect_value(t, refused, .Not_Initialized)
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
	testing.expect_value(t, viewed, budget.Scope_Error.None)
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
	testing.expect_value(t, f.ended, .Capacity)
	testing.expect_value(t, f.ended_budget, Budget_Scope_Error.Limit_Exceeded)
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
		conn:      ^H1_Server,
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
	assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(r) == nil)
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
	testing.expect_value(t, wait_idle(r), nil)
	shutdown(r)
	testing.expect_value(t, join(r), nil)
	testing.expect_value(t, destroy(r), nil)
}

// A malformed chunk or trailer section leaves the body's end unknown, so the
// bytes after it are never read as a request (RFC 9112 section 7.1): the
// request pipelined behind it is not served, whether the handler reads the
// body (400 and close) or answers without reading it (the drain fails and
// the connection closes after the response).
@(test)
h1_server_serves_nothing_after_a_bad_chunk_or_trailer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	Case :: struct {
		request:  string,
		read:     bool,
		response: string,
	}
	NEXT :: "GET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n"
	for test in ([]Case {
			{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + NEXT, true, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
			{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nNo colon\r\n\r\n" + NEXT, true, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
			{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + NEXT, false, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"},
			{"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nNo colon\r\n\r\n" + NEXT, false, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"},
		}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.body, f.read_body = 200, -2, "ok", test.read
		@(static) current: string
		@(static) expected: string
		current, expected = test.request, test.response
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, current)
			buffer: [512]u8
			testing.expect_value(t, read_to_end(client, buffer[:]), expected)
		})
		testing.expectf(t, f.requests == 1, "%q (read %v): %d requests served", test.request, test.read, f.requests)
		testing.expect_value(t, f.paths[0], "/")
	}
}

// RFC 9112 section 9.6: after a request with "Connection: close" the server
// MUST NOT process further requests on the connection; the same holds past
// max_requests, whose last response says "Connection: close".
@(test)
h1_server_serves_nothing_after_a_close_decision :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n")
		buffer: [512]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect_value(t, f.paths[0], "/a")

	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	g.status, g.length, g.body = 200, -2, "ok"
	g.config = {max_requests = 2}
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\nGET /c HTTP/1.1\r\nHost: a\r\n\r\n")
		buffer: [512]u8
		testing.expect_value(
			t,
			read_to_end(client, buffer[:]),
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok" +
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
		)
	})
	testing.expect_value(t, g.requests, 2)
	testing.expect_value(t, g.paths[1], "/b")
}

// A response that finishes after h1_server_shutdown says "Connection: close"
// (RFC 9112 section 9.6: the server SHOULD send close in its final response).
@(test)
h1_server_response_under_shutdown_says_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body, f.hold = 200, -2, "ok", true
	@(static) fixture: ^Fixture
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /held HTTP/1.1\r\nHost: a\r\n\r\n")
		for !sync.atomic_load(&fixture.holding) {
			time.sleep(time.Millisecond)
		}
		h1_server_shutdown(&fixture.conn, deadline_after(fixture.r, 10 * time.Second))
		sync.atomic_store(&fixture.hold, false)
		testing.expect(t, wake(fixture.r, &fixture.task))
		buffer: [256]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
	testing.expect_value(t, f.requests, 1)
}

// A connection that never sends a request closes at max_connection_duration
// although idle_timeout is far off, with no response.
@(test)
h1_server_unused_connection_ends_at_max_connection_duration :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.config = h1_server_test_far_timeouts({max_connection_duration = 150 * time.Millisecond})
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		start := time.tick_now()
		buffer: [64]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
		elapsed = time.tick_since(start)
	})
	testing.expectf(t, elapsed >= 100 * time.Millisecond && elapsed < 30 * time.Second, "closed after %v", elapsed)
	testing.expect_value(t, f.requests, 0)
}

// A chunked body has no declared length, so max_request_body_bytes is
// enforced as its chunks arrive: the read past the bound fails and the
// connection answers 413 and closes (RFC 9110 section 15.5.14).
@(test)
h1_server_chunked_body_past_the_limit_answers_413 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	f.config = {max_request_body_bytes = 8}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n5\r\nfghij\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")
		buffer: [512]u8
		testing.expect_value(
			t,
			read_to_end(client, buffer[:]),
			"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		)
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect(t, !f.body_read, "a body over the bound read as complete")
	testing.expect_value(t, f.failure, http.HTTP_Error.Body_Oversized)
}

// After 100 Continue the server waits body_timeout for the body; a client
// that never sends it gets 408 and the connection closes.
@(test)
h1_server_body_that_never_follows_100_continue_answers_408 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	f.config = h1_server_test_far_timeouts({body_timeout = 150 * time.Millisecond})
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		send_all(client, "PUT /u HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 100 Continue\r\n\r\n")
		start := time.tick_now()
		buffer: [256]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expect_value(t, got, "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	testing.expectf(t, elapsed >= 100 * time.Millisecond && elapsed < 30 * time.Second, "answered after %v", elapsed)
	testing.expect_value(t, f.requests, 1)
	testing.expect_value(t, f.read_error, Error(.Deadline_Exceeded))
}

// A fresh connection that never sends a byte closes silently at idle_timeout:
// head_timeout starts with the head's first octet, not with the connection.
@(test)
h1_server_fresh_silent_connection_closes_at_idle_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	// A head_timeout run from the connection would close it an hour later,
	// with a 408 and a failure.
	f.config = h1_server_test_far_timeouts({idle_timeout = 150 * time.Millisecond})
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		start := time.tick_now()
		buffer: [64]u8
		testing.expect_value(t, read_to_end(client, buffer[:]), "")
		elapsed = time.tick_since(start)
	})
	testing.expectf(t, elapsed >= 100 * time.Millisecond && elapsed < 30 * time.Second, "closed after %v", elapsed)
	testing.expect_value(t, f.requests, 0)
	testing.expect_value(t, f.failure, nil)
	testing.expect_value(t, f.ended, nil)
}

// idle_timeout and head_timeout bound the wait for a head; neither runs while
// a handler holds a request, so a request held past both is still answered.
@(test)
h1_server_idle_and_head_timers_pause_during_a_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body, f.hold = 200, -2, "ok", true
	f.config = {idle_timeout = 100 * time.Millisecond, head_timeout = 100 * time.Millisecond}
	@(static) fixture: ^Fixture
	fixture = f
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /held HTTP/1.1\r\nHost: a\r\n\r\n")
		for !sync.atomic_load(&fixture.holding) {
			time.sleep(time.Millisecond)
		}
		time.sleep(400 * time.Millisecond)
		testing.expect(t, sync.atomic_load(&fixture.step) == .Serve, "a timer ended the connection under a held request")
		sync.atomic_store(&fixture.hold, false)
		testing.expect(t, wake(fixture.r, &fixture.task))
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect_value(t, f.failure, nil)
}

// RFC 9112 section 2.2: a server SHOULD ignore at least one empty line before
// a request line. A stray CRLF, on a fresh connection or after a response,
// leaves the connection waiting idle: it closes silently at idle_timeout
// instead of answering an unrequested 408 at head_timeout, and a request
// that follows the CRLF is served.
@(test)
h1_server_stray_crlf_keeps_the_idle_wait :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for after_request in ([]bool{false, true}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.body = 200, -2, "ok"
		// The 200 ms gap after the stray CRLF must outlast head_timeout and not
		// idle_timeout: three seconds leave a slow host room.
		f.config = h1_server_test_far_timeouts({idle_timeout = 3 * time.Second, head_timeout = 100 * time.Millisecond})
		@(static) elapsed: time.Duration
		@(static) after: bool
		after = after_request
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			h1_server_test_guard_reads(client)
			response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
			// From before the request: the idle wait starts after the response,
			// so the close cannot come sooner than idle_timeout after start.
			start: time.Tick
			if after {
				start = time.tick_now()
				send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n\r\n")
			} else {
				send_all(client, "\r\n")
				time.sleep(200 * time.Millisecond)
				start = time.tick_now()
				send_all(client, "\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n\r")
			}
			expect_bytes(t, client, response)
			buffer: [256]u8
			testing.expect_value(t, read_to_end(client, buffer[:]), "")
			elapsed = time.tick_since(start)
		})
		testing.expectf(t, elapsed >= 2900 * time.Millisecond && elapsed < 30 * time.Second, "after request %v: closed after %v", after_request, elapsed)
		testing.expect_value(t, f.requests, 1)
		testing.expect_value(t, f.failure, nil)
		testing.expect_value(t, f.ended, nil)
	}
}

// A response the handler ends short of its framing is cut, never completed:
// a body shorter than its Content-Length, or a chunked body without its last
// chunk, is followed by the close alone (RFC 9112 sections 6.3 and 7.1), so
// the client sees the message as incomplete, and the request pipelined behind
// it is not served on the desynchronised connection.
@(test)
h1_server_cuts_a_response_the_handler_leaves_unfinished :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	Case :: struct {
		length:   i64,
		cut:      type_of(Fixture{}.cut),
		response: string,
	}
	for test in ([]Case {
			{10, .Finish_Short, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\nabc"},
			{10, .Cancel, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\nabc"},
			{-1, .Cancel, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n3\r\nabc\r\n"},
		}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.body, f.cut = 200, test.length, "abc", test.cut
		@(static) expected: string
		expected = test.response
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n")
			buffer: [512]u8
			testing.expect_value(t, read_to_end(client, buffer[:]), expected)
		})
		testing.expect_value(t, f.requests, 1)
		testing.expect_value(t, f.ended, Error(.Host_Cancelled))
		if test.cut == .Finish_Short {
			testing.expect_value(t, f.cut_error, Error(http.HTTP_Error.Invalid_Content_Length))
			testing.expect_value(t, f.failure, http.HTTP_Error.Invalid_Content_Length)
		}
	}
}

// RFC 9110 section 6.6.1: an origin server with a clock MUST send Date in
// every non-1xx response, the server's own error answers included; a 100
// Continue and a 101 carry none. The other tests drop the Date line through
// their helpers; this one reads the bytes as sent.
@(test)
h1_server_sends_date_on_final_responses :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	check :: proc(t: ^testing.T, got: string, status: string, location := #caller_location) {
		head := strings.concatenate({"HTTP/1.1 ", status, "\r\nDate: "}, context.temp_allocator)
		testing.expectf(t, strings.has_prefix(got, head), "got %q", got, loc = location)
		if len(got) >= len(head) + http.DATE_LENGTH + 2 {
			date := got[len(head):len(head) + http.DATE_LENGTH]
			testing.expectf(t, date[3:5] == ", " && date[25:] == " GMT", "date %q", date, loc = location)
			testing.expectf(t, got[len(head) + http.DATE_LENGTH:][:2] == "\r\n", "got %q", got, loc = location)
		}
	}
	read_raw :: proc(client: net.TCP_Socket, buffer: []u8) -> string {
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
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	@(static) checker: type_of(check)
	@(static) reader: type_of(read_raw)
	checker, reader = check, read_raw
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "PUT /u HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
		CONTINUE :: "HTTP/1.1 100 Continue\r\n\r\n"
		continue_line: [len(CONTINUE)]u8
		testing.expect_value(t, reader(client, continue_line[:]), CONTINUE)
		send_all(client, "ok")
		buffer: [512]u8
		checker(t, reader(client, buffer[:]), "200 OK")
	})
	g := new(Fixture, runtime.heap_allocator())
	defer free(g, runtime.heap_allocator())
	with_server(t, g, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\n\r\n")
		buffer: [512]u8
		checker(t, reader(client, buffer[:]), "400 Bad Request")
	})
	h := new(Fixture, runtime.heap_allocator())
	defer free(h, runtime.heap_allocator())
	h.upgrade = true
	with_server(t, h, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /chat HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: example/1\r\n\r\n")
		want :: "HTTP/1.1 101 Switching Protocols\r\nUpgrade: example/1\r\nConnection: Upgrade\r\n\r\n"
		buffer: [len(want)]u8
		testing.expect_value(t, reader(client, buffer[:]), want)
	})
	free_all(context.temp_allocator)
}

// Request metadata over a real connection: the scheme is "http" over TCP,
// whatever an absolute-form target names (RFC 9112 section 3.3), and the
// content length is 0 with no body or Content-Length: 0, the declared
// length, and -1 for a chunked body. A request with neither field has no
// body (RFC 9112 section 6.3 item 7): the next request starts at once.
@(test)
h1_server_reports_scheme_and_content_length :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(
			client,
			"POST /a HTTP/1.1\r\nHost: a\r\n\r\n" +
			"GET https://a/b HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n" +
			"POST /c HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc" +
			"POST /d HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nde\r\n0\r\n\r\n",
		)
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nabc")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nde")
	})
	testing.expect_value(t, f.requests, 4)
	testing.expect_value(t, f.paths[0], "/a")
	testing.expect_value(t, f.paths[1], "/b")
	for scheme in f.schemes {
		testing.expect_value(t, scheme, "http")
	}
	testing.expect_value(t, f.lengths, [4]i64{0, 0, 3, -1})
}

// The server never reads TE: a request's "TE: chunked" leaves the response's
// framing as the handler's length chooses (RFC 9110 section 10.1.4).
@(test)
h1_server_ignores_te_in_requests :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\nTE: chunked\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\nTE: chunked;q=0\r\n\r\n")
		response := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
		expect_bytes(t, client, response)
		expect_bytes(t, client, response)
	})
	testing.expect_value(t, f.requests, 2)
}

// A 204 or 304 carries no content (RFC 9110 sections 15.3.5 and 15.4.5):
// body bytes a handler queues anyway are dropped, and the request pipelined
// behind is framed from the next byte.
@(test)
h1_server_drops_body_bytes_on_204_and_304 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	for status in ([]int{204, 304}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status, f.length, f.body, f.force_body = status, -1, "x", true
		@(static) expected: string
		expected = "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n" if status == 204 else "HTTP/1.1 304 Not Modified\r\nConnection: keep-alive\r\n\r\n"
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
			buffer: [512]u8
			got := read_to_end(client, buffer[:])
			last, _ := strings.replace_all(expected, "keep-alive", "close", context.temp_allocator)
			want := strings.concatenate({expected, last}, context.temp_allocator)
			testing.expect_value(t, got, want)
		})
		testing.expect_value(t, f.requests, 2)
		free_all(context.temp_allocator)
	}
}

// Set-Cookie cannot be combined into one line (RFC 9110 section 5.3): two
// fields go out as two field lines.
@(test)
h1_server_writes_each_set_cookie_on_its_own_line :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	f.headers = {{"Set-Cookie", "a=1; Path=/"}, {"Set-Cookie", "b=2, c=3"}}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2, c=3\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
	})
}

// RFC 9112 section 3 RECOMMENDS request lines of at least 8000 octets: one
// that long is served at the default max_head_bytes.
@(test)
h1_server_serves_an_8000_octet_request_line :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		target := strings.concatenate({"/", strings.repeat("a", 8000 - len("GET / HTTP/1.1"), context.temp_allocator)}, context.temp_allocator)
		line := strings.concatenate({"GET ", target, " HTTP/1.1"}, context.temp_allocator)
		testing.expect_value(t, len(line), 8000)
		send_all(client, strings.concatenate({line, "\r\nHost: a\r\n\r\n"}, context.temp_allocator))
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
		free_all(context.temp_allocator)
	})
	testing.expect_value(t, f.requests, 1)
}

// A client that ends its side inside a head, or before sending anything, gets
// no response: there is no request to answer. The cut head is recorded as
// invalid peer data (.Header_Incomplete); a silent half-close as nothing.
@(test)
h1_server_peer_close_inside_or_before_a_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	for sent in ([]string{"GET / HTTP/1.1\r\nHo", ""}) {
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		f.status = 200
		@(static) current: string
		current = sent
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			if current != "" {
				send_all(client, current)
			}
			testing.expect_value(t, net.shutdown(client, .Send), nil)
			buffer: [256]u8
			testing.expect_value(t, read_to_end(client, buffer[:]), "")
		})
		testing.expect_value(t, f.requests, 0)
		if sent != "" {
			testing.expect_value(t, f.failure, http.HTTP_Error.Header_Incomplete)
		} else {
			testing.expect_value(t, f.failure, nil)
		}
	}
}

// RFC 9110 section 10.1.1: a server MAY omit the 100 Continue when it already
// has the content, and has nothing to continue when the request has none.
// Both get the final response alone.
@(test)
h1_server_sends_no_100_when_nothing_is_awaited :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "PUT /u HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\ndata")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndata")
		send_all(client, "PUT /v HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
	})
	testing.expect_value(t, f.requests, 2)
}

// Full duplex: a handler may answer before the body has arrived and go on
// reading it (RFC 9112 does not forbid it), each echo going out before the
// client sends more.
@(test)
h1_server_answers_while_the_body_arrives :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.duplex = true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n3\r\nabc\r\n")
		send_all(client, "def")
		expect_bytes(t, client, "3\r\ndef\r\n")
		send_all(client, "ghi")
		expect_bytes(t, client, "3\r\nghi\r\n0\r\n\r\n")
	})
	testing.expect(t, f.body_read, "the body was read to its end")
	testing.expect_value(t, string(f.received[:f.received_n]), "abcdefghi")
}

// A handler that answered without a 100 Continue and then reads waits at
// most body_timeout for a body the client may never send; it never hangs.
@(test)
h1_server_read_after_answering_without_100_is_bounded :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.duplex = true
	f.config = h1_server_test_far_timeouts({body_timeout = 150 * time.Millisecond})
	@(static) elapsed: time.Duration
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		start := time.tick_now()
		send_all(client, "PUT /u HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
		buffer: [512]u8
		got := read_to_end(client, buffer[:])
		elapsed = time.tick_since(start)
		testing.expectf(t, strings.has_prefix(got, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"), "got %q", got)
		testing.expectf(t, !strings.contains(got, "100 Continue") && !strings.has_suffix(got, "0\r\n\r\n"), "got %q", got)
	})
	testing.expectf(t, elapsed >= 100 * time.Millisecond && elapsed < 30 * time.Second, "ended after %v", elapsed)
	testing.expect_value(t, f.read_error, Error(.Deadline_Exceeded))
}

// An idle gap longer than head_timeout but within idle_timeout is no head:
// the request that follows it is served.
@(test)
h1_server_serves_after_an_idle_gap_past_head_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "ok"
	// The gap must outlast head_timeout and nothing else: a slow host only
	// lengthens it.
	f.config = h1_server_test_far_timeouts({head_timeout = 100 * time.Millisecond})
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, response)
		time.sleep(300 * time.Millisecond)
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, response)
	})
	testing.expect_value(t, f.requests, 2)
}

// Framing does not depend on the method: a GET with a Content-Length body
// and a HEAD with a chunked body are read like any other.
@(test)
h1_server_reads_bodies_of_get_and_head :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.echo = 200, -2, true
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcHEAD / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nxy\r\n0\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nabc")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n")
	})
	testing.expect_value(t, f.requests, 2)
	testing.expect_value(t, f.methods[1], "HEAD")
}

// An upgrade is served with max_requests = 1: the limit counts requests, and
// a 101 hands the connection over instead of keeping it alive.
@(test)
h1_server_upgrades_under_max_requests_1 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.upgrade = true
	f.config = {max_requests = 1}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /chat HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: example/1\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: example/1\r\nConnection: Upgrade\r\n\r\n")
	})
	testing.expect(t, f.upgraded)
}

// A client that resets while the server writes a large response: the write
// fails, the handler holding the request is told once with request.closed,
// and the connection ends with an I/O failure, not a fault.
@(test)
h1_server_client_reset_during_the_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.stream_total = 1 << 20
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /big HTTP/1.1\r\nHost: a\r\n\r\n")
		first: [10]u8
		got := 0
		for got < len(first) {
			n, error := net.recv_tcp(client, first[got:])
			if error != nil || n <= 0 {
				break
			}
			got += n
		}
		testing.expect_value(t, string(first[:got]), "HTTP/1.1 2")
		linger := net.set_option(client, .Linger, time.Duration(0))
		testing.expect_value(t, linger, nil)
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect(t, f.streamed < f.stream_total, "the whole response went out")
	testing.expect_value(t, f.closed_calls, 1)
	testing.expect(t, f.ended != nil, "the connection ended without an error")
}

// Counts the allocations made through it, from any thread.
Counting :: struct {
	allocations: int,
}

counting_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	counting := cast(^Counting)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed {
		sync.atomic_add(&counting.allocations, 1)
	}

	heap := runtime.heap_allocator()
	return heap.procedure(heap.data, mode, size, alignment, old_memory, old_size, location)
}

// A kept-alive connection takes its requests' heads from its worker's pool
// of blocks and opens no Binding for a request that never asks for
// h1_request_storage_allocator: no allocation per request, managed or not.
@(test)
h1_server_requests_allocate_nothing_in_the_steady_state :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	for managed in ([2]bool{false, true}) {
		@(static) counting: Counting
		counting = {}
		scope: budget.Scope
		if managed {
			root, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
			assert(created == .None)
			scope = root
		}

		f := new(Fixture, runtime.heap_allocator())
		f.status, f.length, f.body = 200, -2, "hello"
		// A worker's pool, as the unified Server passes: a fixed pool over
		// its region, whose blocks serve the requests. (A connection without
		// one frees its block per request.)
		region, reserved := mem.alloc_bytes(
			16 * REQUEST_BLOCK_BYTES,
			budget.BLOCK_ALIGNMENT,
			runtime.heap_allocator(),
		)
		assert(reserved == nil)
		defer mem.free_bytes(region, runtime.heap_allocator())
		blocks: budget.Block_Pool
		fixed := budget.block_pool_init_fixed(&blocks, region, REQUEST_BLOCK_BYTES, 16, nil)
		assert(fixed == .None)
		defer budget.block_pool_destroy(&blocks)
		f.config = {scope = scope, allocator = {counting_proc, &counting}, blocks = &blocks}
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			request := "GET /a?q=1 HTTP/1.1\r\nHost: a\r\nAccept: */*\r\nUser-Agent: test\r\n\r\n"
			answer := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
			send_all(client, request)
			expect_bytes(t, client, answer)
			before := sync.atomic_load(&counting.allocations)
			for _ in 0 ..< 50 {
				send_all(client, request)
				expect_bytes(t, client, answer)
			}
			testing.expect_value(t, sync.atomic_load(&counting.allocations), before)
		})
		testing.expect_value(t, f.requests, 51)
		// A Binding's state would come from the metadata heap, which the
		// counting allocator does not see: none was opened.
		testing.expect_value(t, f.bound, 0)
		free(f, runtime.heap_allocator())
		if managed {
			view, _ := budget.snapshot(scope)
			testing.expect_value(t, view.used.bytes, u64(0))
			budget.release_scope(&scope)
		}
	}
}

// Memory taken from h1_request_storage_allocator stays valid until the
// handler frees it, from any thread, after its request ended and while
// later requests of the connection run: it is the request's Binding, or the
// backing when unmanaged, never storage the connection reuses.
@(test)
h1_request_storage_allocator_memory_outlives_the_request_until_freed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	for managed in ([2]bool{false, true}) {
		scope: budget.Scope
		if managed {
			root, created := budget.create_root({bytes = 1 << 20, streams = 64, jobs = 64})
			assert(created == .None)
			scope = root
		}

		f := new(Fixture, runtime.heap_allocator())
		f.status, f.length, f.body, f.keep_alloc = 200, -2, "hello", true
		f.config = {scope = scope}
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			answer := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
			for _ in 0 ..< 4 {
				send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n")
				expect_bytes(t, client, answer)
			}
		})
		testing.expect_value(t, f.requests, 4)
		for bytes, i in f.kept {
			testing.expect(t, !budget.is_arena_allocator(f.kept_allocator[i]))
			for b in bytes do testing.expect_value(t, b, u8(i + 1))
			// Freed on this thread, after the connection ended.
			testing.expect_value(t, mem.free_bytes(bytes, f.kept_allocator[i]), nil)
		}

		free(f, runtime.heap_allocator())
		if managed {
			view, _ := budget.snapshot(scope)
			testing.expect_value(t, view.used.bytes, u64(0))
			budget.release_scope(&scope)
		}
	}
}

// A connection idle between requests holds no arena block, even after a
// request whose 128 field lines needed a large one.
@(test)
h1_server_idle_connection_holds_no_request_block :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	@(static) fixture: ^Fixture
	fixture = new(Fixture, runtime.heap_allocator())
	defer free(fixture, runtime.heap_allocator())
	fixture.status, fixture.length, fixture.body = 200, -2, "hello"
	with_server(t, fixture, proc(t: ^testing.T, client: net.TCP_Socket) {
		head := strings.builder_make(context.temp_allocator)
		strings.write_string(&head, "GET /a HTTP/1.1\r\nHost: a\r\n")
		for i in 0 ..< 127 do strings.write_string(&head, fmt.tprintf("X-%d: v\r\n", i))
		strings.write_string(&head, "\r\n")
		send_all(client, strings.to_string(head))
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
		arena := &fixture.conn._arena
		for _ in 0 ..< 200 {
			if sync.atomic_load(&arena.stats.blocks) == 0 do break
			time.sleep(10 * time.Millisecond)
		}
		testing.expect_value(t, sync.atomic_load(&arena.stats.blocks), 0)
		testing.expect_value(t, sync.atomic_load(&arena.stats.held_bytes), u64(0))
	})
	testing.expect_value(t, fixture.requests, 1)
}

// A connection begun without H1_Server_Config.blocks keeps a pool of its own,
// which no scope or gauge counts. It keeps one spare, so the start buffers'
// block, given back each time the connection waits for a request, costs no
// allocation of its own: over three requests with pauses between them the
// pool takes from its backing one block a request (the arena's, as before
// the start buffers came from it) and one more, and an idle connection holds
// no block out of it.
@(test)
h1_server_standalone_pool_keeps_one_spare :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	@(static) fixture: ^Fixture
	fixture = new(Fixture, runtime.heap_allocator())
	defer free(fixture, runtime.heap_allocator())
	fixture.status, fixture.length, fixture.body = 200, -2, "hello"
	with_server(t, fixture, proc(t: ^testing.T, client: net.TCP_Socket) {
		for _ in 0 ..< 3 {
			send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n")
			expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
			time.sleep(20 * time.Millisecond)
		}
		pool := &fixture.conn._own_blocks
		for _ in 0 ..< 200 {
			if block_pool_out_for_test(pool) == 0 do break
			time.sleep(10 * time.Millisecond)
		}
		testing.expect(t, fixture.conn._blocks == pool)
		testing.expect_value(t, block_pool_out_for_test(pool), 0)
		testing.expect(t, sync.atomic_load(&pool.spares) <= 1, "one spare at most")
		fresh := sync.atomic_load(&pool.stats.fresh)
		testing.expectf(t, fresh <= 3 + 1, "%d blocks from the backing", fresh)
		testing.expect_value(t, sync.atomic_load(&fixture.conn._arena.stats.blocks), 0)
	})
	testing.expect_value(t, fixture.requests, 3)
}

block_pool_out_for_test :: proc(pool: ^budget.Block_Pool) -> int {
	return budget.block_pool_out(pool)
}

// A kept-alive connection whose client pauses between requests waits on its
// socket's readiness: it is not resumed while the client sends nothing, and
// the next request wakes it. A burst of pipelined requests is served whole.
@(test)
h1_server_waits_on_readiness_between_requests_and_serves_a_burst :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	@(static) fixture: ^Fixture
	fixture = new(Fixture, runtime.heap_allocator())
	defer free(fixture, runtime.heap_allocator())
	fixture.status, fixture.length, fixture.body = 200, -2, "hello"
	with_server(t, fixture, proc(t: ^testing.T, client: net.TCP_Socket) {
		request := "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
		answer := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
		send_all(client, request)
		expect_bytes(t, client, answer)
		time.sleep(50 * time.Millisecond)
		before := sync.atomic_load(&fixture.resumes)
		time.sleep(300 * time.Millisecond)
		// Asleep on readiness: no resume while the client says nothing.
		testing.expect_value(t, sync.atomic_load(&fixture.resumes), before)
		send_all(client, request)
		expect_bytes(t, client, answer)
		// A burst of pipelined requests in one write.
		burst := strings.repeat(request, 3, context.temp_allocator)
		send_all(client, burst)
		for _ in 0 ..< 3 do expect_bytes(t, client, answer)
	})
	testing.expect_value(t, fixture.requests, 5)
}

// A burst of pipelined requests that arrives in one write is served in one
// resume: each step's progress (the response written, the next head
// buffered) goes on in the same resume instead of yielding the task. A
// regression guard: plain TCP writes complete in the call and a passed
// deadline is an error there, so TCP never yielded per step; the change is
// pinned over TLS (h1_over_tls_serves_a_pipelined_burst_in_about_one_resume).
@(test)
h1_server_serves_a_pipelined_burst_in_one_resume :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	@(static) fixture: ^Fixture
	fixture = new(Fixture, runtime.heap_allocator())
	defer free(fixture, runtime.heap_allocator())
	fixture.status, fixture.length, fixture.body = 200, -2, "hello"
	with_server(t, fixture, proc(t: ^testing.T, client: net.TCP_Socket) {
		request := "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
		answer := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
		send_all(client, request)
		expect_bytes(t, client, answer)
		time.sleep(50 * time.Millisecond)
		before := sync.atomic_load(&fixture.resumes)
		send_all(client, strings.repeat(request, 8, context.temp_allocator))
		for _ in 0 ..< 8 do expect_bytes(t, client, answer)
		time.sleep(50 * time.Millisecond)
		// The readiness of the burst wakes the task once; at most one more
		// resume when the socket reports its write side.
		testing.expectf(t, sync.atomic_load(&fixture.resumes) - before <= 2, "%d resumes", sync.atomic_load(&fixture.resumes) - before)
	})
	testing.expect_value(t, fixture.requests, 9)
}

// A cancelled connection task with a held request finishes promptly: its
// cancel ends the request, and no resume spins on a sleep the cancel ended.
// A regression guard: a cancel goes through on_cancel (h1_server_cancel),
// which steps no request, so it held before stepping on as well; the burn
// of a wait without progress is pinned over TLS
// (h1_over_tls_past_the_shutdown_deadline_calls_the_handler_at_most_once_more).
@(test)
h1_server_cancelled_with_a_held_request_finishes_without_spinning :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	@(static) fixture: ^Fixture
	@(static) resumes_at_cancel: int
	fixture = new(Fixture, runtime.heap_allocator())
	defer free(fixture, runtime.heap_allocator())
	fixture.hold, fixture.use_cancel = true, true
	fixture.config = h1_server_test_far_timeouts({})
	with_server(t, fixture, proc(t: ^testing.T, client: net.TCP_Socket) {
		h1_server_test_guard_reads(client)
		send_all(client, "GET /held HTTP/1.1\r\nHost: a\r\n\r\n")
		for !sync.atomic_load(&fixture.holding) {
			time.sleep(time.Millisecond)
		}
		resumes_at_cancel = sync.atomic_load(&fixture.resumes)
		assert(cancel(fixture.r, &fixture.task) == nil)
		buffer: [16]u8
		_ = read_to_end(client, buffer[:])
	})
	testing.expect(t, fixture.closed_seen)
	testing.expectf(t, fixture.resumes - resumes_at_cancel <= 4, "%d resumes after the cancel", fixture.resumes - resumes_at_cancel)
	testing.expect(t, fixture.hold_calls <= 3)
}

// However the connection ends, the block its start buffers came from goes
// back to the pool zeroed: after a closing response, a head cut short by
// the peer, a held request the peer abandoned and a 101 upgrade. Each case
// carries a credential in its head; past the pool's link word nothing of it
// may remain in the start buffers' regions.
@(test)
h1_server_end_gives_its_head_block_back_zeroed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	Case :: struct {
		name:              string,
		hold, upgrade:     bool,
		send:              string,
		answer:            string,
	}
	cases := []Case {
		{name = "closing", send = "GET /a HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer s3cr3t\r\nConnection: close\r\n\r\n", answer = "HTTP/1.1 200 OK\r\n"},
		{name = "cut short", send = "GET /a HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer s3cr3t\r\n"},
		{name = "abandoned", hold = true, send = "GET /a HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer s3cr3t\r\n\r\n"},
		{name = "upgrade", upgrade = true, send = "GET /chat HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer s3cr3t\r\nConnection: Upgrade\r\nUpgrade: example/1\r\n\r\nframe", answer = "HTTP/1.1 101 Switching Protocols\r\n"},
	}
	for test in cases {
		pool := new(budget.Block_Pool, runtime.heap_allocator())
		defer free(pool, runtime.heap_allocator())
		assert(budget.block_pool_init(pool, {block_bytes = REQUEST_BLOCK_BYTES, keep = 16, backing = runtime.heap_allocator()}) == .None)
		@(static) current: Case
		@(static) current_fixture: ^Fixture
		current = test
		f := new(Fixture, runtime.heap_allocator())
		defer free(f, runtime.heap_allocator())
		current_fixture = f
		f.status, f.length, f.body = 200, -2, "hello"
		f.hold, f.upgrade = test.hold, test.upgrade
		f.config.blocks = pool
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, current.send)
			if current.hold {
				// Wait until the request is held, then reset: the peer
				// abandons it.
				for i := 0; i < 5000 && !sync.atomic_load(&current_fixture.holding); i += 1 {
					time.sleep(time.Millisecond)
				}
				_ = net.set_option(client, .Linger, time.Duration(0))
			} else if current.answer != "" {
				buffer: [256]u8
				n, _ := net.recv_tcp(client, buffer[:])
				testing.expectf(t, n >= len(current.answer) && string(buffer[:len(current.answer)]) == current.answer, "%s: answered", current.name)
			} else {
				time.sleep(100 * time.Millisecond)
			}
		})
		block := f.head_block
		if testing.expectf(t, block != nil, "%s: a head block was taken", test.name) {
			testing.expectf(t, budget.block_pool_out(pool) == 0, "%s: every block back", test.name)
			// The start buffers' regions; the rest of a block from the
			// backing holds whatever the heap left there, never written here.
			// The pool poisons a block given back; the test reads what it left.
			sanitizer.address_unpoison(block[:REQUEST_BLOCK_BYTES])
			left := 0
			for i in size_of(budget.Block_Link) ..< H1_HEAD_START_BYTES + H1_OUT_START_BYTES {
				left += int(block[i] != 0)
			}
			testing.expectf(t, left == 0, "%s: %d octets left in the start buffers", test.name, left)
		}
		budget.block_pool_destroy(pool)
	}
}

// A request's arena holds at most request_bytes (plan 148, 4.5): a head
// whose header table needs a block past it is answered 503 and the
// connection closed. Over a fixed pool with no large pool beside it, a
// block larger than a request block is .Exhausted, answered the same way.
// Both are refusals, as a scope's limit is.
@(test)
h1_server_answers_503_past_the_request_arena_cap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	region, reserved := mem.alloc_bytes(
		4 * REQUEST_BLOCK_BYTES,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(reserved == nil)
	defer mem.free_bytes(region, runtime.heap_allocator())
	Case :: struct {
		request_bytes: int,
	}
	// One request block: the cap refuses the table's large block. The
	// default cap: the pool has no large slot for it.
	for test in ([]Case{{REQUEST_BLOCK_BYTES}, {0}}) {
		blocks: budget.Block_Pool
		fixed := budget.block_pool_init_fixed(&blocks, region, REQUEST_BLOCK_BYTES, 4, nil)
		assert(fixed == .None)
		f := new(Fixture, runtime.heap_allocator())
		f.status, f.length, f.body = 200, -2, "hello"
		f.config = {blocks = &blocks, request_bytes = test.request_bytes}
		with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
			send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
			expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
			// 140 field lines: a table of HTTP_MAX_HEADERS entries, 4 KiB,
			// which with its block header passes one request block.
			fields := strings.repeat("X-F: v\r\n", 140, context.temp_allocator)
			long := strings.concatenate({"GET /b HTTP/1.1\r\nHost: a\r\n", fields, "\r\n"}, context.temp_allocator)
			send_all(client, long)
			expect_bytes(t, client, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		})
		testing.expect_value(t, f.requests, 1)
		testing.expect_value(t, f.ended, .Capacity)
		testing.expect_value(t, f.ended_budget, Budget_Scope_Error.Limit_Exceeded)
		budget.block_pool_destroy(&blocks)
		free(f, runtime.heap_allocator())
	}
}

// A connection whose fixed request pool has fewer than its head block and
// its arena's first block reads nothing and answers nothing (plan 148, 4.4:
// backpressure, never a 503 once the head is read): it waits in the pool's
// FIFO, woken by each block that comes back. One block wakes it and is not
// enough: it waits on, in the same wait. The second serves the request.
@(test)
h1_server_waits_for_its_request_blocks :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	Starving :: struct {
		overflow: budget.Block_Overflow,
		pool:     budget.Block_Pool,
		region:   []u8,
		f:        ^Fixture,
	}
	@(static) starving: Starving
	starving = {}
	assert(budget.block_overflow_init(&starving.overflow, nil, REQUEST_BLOCK_BYTES) == .None)
	empty := budget.block_pool_init_fixed(&starving.pool, nil, REQUEST_BLOCK_BYTES, 0, &starving.overflow)
	assert(empty == .None)
	starving.overflow.pools = ([^]budget.Block_Pool)(&starving.pool)[:1]
	region, reserved := mem.alloc_bytes(
		2 * REQUEST_BLOCK_BYTES,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(reserved == nil)
	defer {
		sanitizer.address_unpoison(region)
		mem.free_bytes(region, runtime.heap_allocator())
	}
	starving.region = region
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	starving.f = f
	f.status, f.length, f.body = 200, -2, "hello"
	f.config = {blocks = &starving.pool}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
		for _ in 0 ..< 1000 {
			if h1_server_stats(&starving.f.conn).starved >= 1 {
				break
			}
			time.sleep(5 * time.Millisecond)
		}
		testing.expect_value(t, h1_server_stats(&starving.f.conn).starved, u64(1))
		first, count := budget.block_slots_thread(starving.region, REQUEST_BLOCK_BYTES)
		testing.expect_value(t, count, 2)
		second := first.next
		// One block: woken, too few, waiting on; no head was read.
		budget.block_overflow_give(&starving.overflow, first)
		time.sleep(50 * time.Millisecond)
		stats := h1_server_stats(&starving.f.conn)
		testing.expect_value(t, stats.requests, u64(0))
		testing.expect_value(t, stats.starved, u64(1))
		budget.block_overflow_give(&starving.overflow, second)
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
		testing.expect_value(t, h1_server_stats(&starving.f.conn).starved, u64(1))
	})
	testing.expect_value(t, f.requests, 1)
	testing.expect(t, starving.pool.stats.exhausted >= 2, "the pool counted its short looks")
	budget.block_pool_drain(&starving.pool)
	testing.expect_value(t, starving.pool.spares + starving.overflow.spares, 2)
	budget.block_pool_destroy(&starving.pool)
}

// The handler's request_allocator is the request's arena (plan 148, 4.5):
// what it gives comes from the request pools and stays valid until the
// request ends; past request_bytes it is refused (.Out_Of_Memory).
Arena_Handler :: struct {
	small_ok, large_refused: bool,
	in_arena:                bool,
}

@(test)
h1_request_allocator_is_the_requests_arena :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	@(static) seen: Arena_Handler
	seen = {}
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	f.config = {request_bytes = 2 * REQUEST_BLOCK_BYTES}
	f.on_request = proc(c: ^H1_Server) {
		allocator := h1_request_allocator(c)
		small, error := make([]u8, 1000, allocator)
		seen.small_ok = error == nil && len(small) == 1000
		block := c._arena.current
		seen.in_arena = block != nil && uintptr(raw_data(small)) >= uintptr(block) && uintptr(raw_data(small)) < uintptr(block) + REQUEST_BLOCK_BYTES
		_, refused := make([]u8, 3 * REQUEST_BLOCK_BYTES, allocator)
		seen.large_refused = refused == .Out_Of_Memory
	}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		send_all(client, "GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
		expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
	})
	testing.expect(t, seen.small_ok, "a small allocation served")
	testing.expect(t, seen.in_arena, "from the arena's block")
	testing.expect(t, seen.large_refused, "past request_bytes refused")
}

// An allocator a handler kept from one request refuses in the next, and
// free_all on the current one is refused, so neither reaches another
// request's storage nor the head's (S2, S3).
Arena_Stale :: struct {
	kept:           mem.Allocator,
	stale_refused:  bool,
	free_all_error: mem.Allocator_Error,
	path_after:     [16]u8,
	path_n:         int,
}

@(test)
h1_request_allocator_kept_past_its_request_is_refused :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	@(static) seen: Arena_Stale
	seen = {}
	f := new(Fixture, runtime.heap_allocator())
	defer free(f, runtime.heap_allocator())
	f.status, f.length, f.body = 200, -2, "hello"
	f.config = {request_limits = {}}
	f.on_request = proc(c: ^H1_Server) {
		if seen.kept.procedure == nil {
			seen.kept = h1_request_allocator(c)
			return
		}
		_, error := mem.alloc_bytes(64, allocator = seen.kept)
		seen.stale_refused = error == .Out_Of_Memory
		seen.free_all_error = mem.free_all(h1_request_allocator(c))
		seen.path_n = copy(seen.path_after[:], c._request.path)
	}
	with_server(t, f, proc(t: ^testing.T, client: net.TCP_Socket) {
		for path in ([]string{"/first", "/second"}) {
			send_all(client, fmt.tprintf("GET %s HTTP/1.1\r\nHost: a\r\n\r\n", path))
			expect_bytes(t, client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello")
		}
	})
	testing.expect(t, seen.stale_refused, "the last request's allocator refused")
	testing.expect_value(t, seen.free_all_error, mem.Allocator_Error.Mode_Not_Implemented)
	testing.expect_value(t, string(seen.path_after[:seen.path_n]), "/second")
}
