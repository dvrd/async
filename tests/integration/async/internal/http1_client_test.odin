package async

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import "budget"
import "http"
import v1 "http/v1"

// One exchange on a task over a loopback pair; the test thread is the server
// and speaks raw bytes.
H1_Client :: struct {
	task:           Task,
	r:              ^Runtime,
	socket:         Socket,
	stream:         Stream,
	x:              H1_Exchange,
	step:           enum {
		Begin,
		Write,
		Finish,
		Head,
		Body,
		Done,
	},
	request:        http.Request,
	content_length: i64,
	body:           []u8,
	body_sent:      int,
	config:         H1_Exchange_Config,
	// Cancel the exchange once its head arrived, then try to read the body.
	cancel_at_head: bool,
	// Writes at most chunk bytes per h1_exchange_write (zero: all that is
	// left). With signal set, the second write waits for it, then for the
	// socket to be readable: loopback delivers the server's answer
	// asynchronously.
	chunk:          int,
	signal:         ^sync.Sema,
	signalled:      bool,
	readable:       bool,
	writes:         int,
	// With sizes set, write i pushes sizes[i] bytes (zero: an empty write),
	// and the writes after the last size push what is left.
	sizes:          []int,
	piece:          int,
	piece_sent:     int,
	// Passed to h1_exchange_finish.
	trailers:       []http.Header,
	// After pushing body (less than content_length, or a chunked body), ask
	// for the head without finishing; the first .Wrong_Phase posts held.
	hold:           bool,
	held:           ^sync.Sema,
	wrong_phase:    int,
	// What a write after the head returned, while holding.
	late_write:     Error,
	// Resumes, when the exchange began and when it ended, and whether its
	// response was read to its end (it then closes gracefully).
	resumes:        int,
	// Above zero: the exchange's deadline, from its begin.
	timeout:        time.Duration,
	began:          time.Tick,
	ended:          time.Tick,
	complete:       bool,
	// What the second h1_exchange_write returned.
	second_n:       int,
	second_error:   Error,
	// Results.
	error:          Error,
	early:          bool,
	status:         int,
	length:         i64,
	coding:         Coding,
	// Content-Encoding fields in the response head's headers.
	encodings:      int,
	decode_failure: Coding_Decode_Error,
	received:       [8192]u8,
	received_n:     int,
	reusable:       bool,
	failure:        http.Error,
	// h1_exchange_failure(x).error after a failed begin.
	begun_failure:  Error,
	begun_budget:   Budget_Scope_Error,
	on_wire:        bool,
	started:        bool,
	prefetched:     [64]u8,
	prefetched_n:   int,
	finished:       sync.Sema,
}

client_record :: proc(c: ^H1_Client, error: Error) {
	if c.error == nil {
		c.error = error
	}
	if c.ended == {} {
		c.ended = time.tick_now()
	}
	c.step = .Done
}

h1_client_resume :: proc(data: rawptr) -> Resume_Result {
	c := cast(^H1_Client)data
	c.resumes += 1
	if c.step != .Begin {
		if error := stream_drive(&c.stream); error != nil {
			client_record(c, error)
		}
	}

	for {
		error: Error
		switch c.step {
		case .Begin:
			if c.timeout > 0 {
				c.config.deadline = deadline_after(c.r, c.timeout)
			}
			if error = accept_tcp(&c.stream, &c.task, c.socket, {}); error == nil {
				error = h1_exchange_begin(&c.x, &c.task, &c.stream, &c.request, c.content_length, c.config)
			}
			if error != nil {
				c.begun_failure = c.x._error
				c.begun_budget = c.x._budget_failure
				c.failure = c.x._failure
				client_record(c, error)
				continue
			}
			c.began = time.tick_now()
			c.step = .Write
		case .Write:
			if c.body_sent == len(c.body) && c.piece >= len(c.sizes) {
				c.step = .Head if c.hold else .Finish
				continue
			}
			data := c.body[c.body_sent:]
			if c.chunk > 0 && len(data) > c.chunk {
				data = data[:c.chunk]
			}
			if c.piece < len(c.sizes) {
				data = data[:c.sizes[c.piece] - c.piece_sent]
				if len(data) == 0 {
					// An empty write sends nothing.
					n, empty := h1_exchange_write(&c.x, data)
					if n != 0 || empty != nil {
						client_record(c, empty if empty != nil else General_Error.Invalid_Config)
						continue
					}
					c.piece += 1
					continue
				}
			}
			if c.signal != nil && c.writes == 1 && !c.readable {
				if !c.signalled {
					c.signalled = true
					if !sync.sema_wait_with_timeout(c.signal, 10 * time.Second) {
						client_record(c, .Deadline_Exceeded)
						continue
					}
				}
				readable := wait_stream(c.socket, true, false)
				if readable == .Pending {
					return .Waiting
				}
				if readable != nil {
					client_record(c, error_from_runtime(readable))
					continue
				}
				c.readable = true
			}
			n: int
			n, error = h1_exchange_write(&c.x, data)
			c.writes += 1
			if c.writes == 2 {
				c.second_n, c.second_error = n, error
			}
			switch error {
			case nil:
				c.body_sent += n
				if c.piece < len(c.sizes) {
					c.piece_sent += n
					if c.piece_sent == c.sizes[c.piece] {
						c.piece, c.piece_sent = c.piece + 1, 0
					}
				}
				continue
			case .Pending:
			case .EOF:
				c.early = true
				c.step = .Head
				continue
			case:
				client_record(c, error)
				continue
			}
		case .Finish:
			error = h1_exchange_finish(&c.x, c.trailers)
			if error == .EOF {
				c.early = true
				error = {}
			}
			if error == nil {
				c.step = .Head
				continue
			}
			if error != .Pending {
				client_record(c, error)
				continue
			}
		case .Head:
			response: H1_Response
			response, error = h1_exchange_head(&c.x)
			if error == nil {
				c.status, c.length, c.coding = response.status, response.content_length, response.coding
				for header in response.headers {
					if strings.equal_fold(header.name, "Content-Encoding") {
						c.encodings += 1
					}
				}
				c.step = .Body
				if c.cancel_at_head {
					h1_exchange_cancel(&c.x)
				}
				if c.hold {
					late := [1]u8{'x'}
					_, written := h1_exchange_write(&c.x, late[:])
					c.late_write = written
				}
				continue
			}
			if error == .Wrong_Phase && c.hold {
				// No early answer yet: h1_exchange_wait waits for one.
				c.wrong_phase += 1
				if c.wrong_phase == 1 && c.held != nil {
					sync.post(c.held)
				}
			} else if error != .Pending {
				client_record(c, error)
				continue
			}
		case .Body:
			n: int
			n, error = h1_exchange_read(&c.x, c.received[c.received_n:])
			switch error {
			case nil:
				c.received_n += n
				continue
			case .Pending:
			case .EOF:
				c.step = .Done
				continue
			case:
				client_record(c, error)
				continue
			}
		case .Done:
			c.reusable = h1_exchange_reusable(&c.x)
			c.complete = h1_exchange_response_complete(&c.x)
			c.failure, c.decode_failure = c.x._failure, c.x._decode_failure
			c.on_wire, c.started = h1_exchange_sent(&c.x)
			up, _ := h1_exchange_detach(&c.x)
			c.prefetched_n = copy(c.prefetched[:], up.prefetched)
			_ = stream_close(&c.stream, {})
			stream_destroy(&c.stream)
			h1_exchange_destroy(&c.x)
			return .Done
		}

		wait := h1_exchange_wait(&c.x)
		switch wait {
		case .Pending:
			return .Waiting
		case nil:
			return .Yield
		}
		client_record(c, wait)
	}
}

Server_Script :: struct {
	// The response, written once the request head (and request_body bytes of
	// body) arrived. close: the server closes after it; otherwise it waits for
	// the client to close first.
	response:     string,
	request_body: int,
	close:        bool,
	// Posted once the response was sent.
	signal:       ^sync.Sema,
	// After the response, the server keeps reading until the client closes.
	drain:        bool,
	// Waited for before the response is written.
	go:           ^sync.Sema,
	// With close: the close resets the connection (SO_LINGER 0).
	reset:        bool,
	// The request body is chunked: the server reads until it ended, and keeps
	// it de-chunked in body.
	chunked:      bool,
	body:         [1024]u8,
	body_n:       int,
	// What the server read.
	request:      [8192]u8,
	request_n:    int,
}

// True once request[start:] holds a whole chunked body, de-chunked into
// script.body.
script_chunked_done :: proc(script: ^Server_Script, start: int) -> bool {
	decoder: v1.Chunk_Decoder
	_ = v1.chunk_decoder_init(&decoder, u64(len(script.body)))
	consumed, written, done, failure := v1.chunk_decoder_feed(&decoder, script.request[start:script.request_n], script.body[:])
	_ = consumed
	script.body_n = written

	return done || failure != nil
}

// Runs c against a raw server on the test thread that follows script.
run_client :: proc(t: ^testing.T, c: ^H1_Client, script: ^Server_Script) {
	r := new(Runtime, runtime.heap_allocator())
	defer free(r, runtime.heap_allocator())
	assert(init(r, {workers = 2, task_capacity = 4, io_capacity = 8}) == nil)
	assert(start(r) == nil)

	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, _ := net.bound_endpoint(listener)
	client, dial_error := net.dial_tcp(net.Endpoint{net.IP4_Loopback, endpoint.port})
	assert(dial_error == nil)
	server, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)
	assert(net.set_option(server, .Receive_Timeout, 5 * time.Second) == .None)

	c.r = r
	c.task = {
		data      = c,
		resume    = h1_client_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			c := cast(^H1_Client)data
			stream_abort(&c.stream)
			stream_destroy(&c.stream)
			h1_exchange_destroy(&c.x)
			return .Done
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^H1_Client)data).finished)},
	}
	assert(register(r, &c.task) == nil)
	adopted: Runtime_Error
	c.socket, adopted = adopt(r, &c.task, client)
	assert(adopted == nil)
	assert(wake(r, &c.task))

	// Read the head and the expected part of the body, then answer.
	for {
		n, error := net.recv_tcp(server, script.request[script.request_n:])
		if error != nil || n <= 0 {
			break
		}
		script.request_n += n
		head := strings.index(string(script.request[:script.request_n]), "\r\n\r\n")
		if head >= 0 && script.chunked {
			if script_chunked_done(script, head + 4) {
				break
			}
			continue
		}
		if head >= 0 && script.request_n >= head + 4 + script.request_body {
			break
		}
	}
	if script.go != nil {
		testing.expect(t, sync.sema_wait_with_timeout(script.go, 10 * time.Second), "the client asked for the head first")
	}
	if script.response != "" {
		_, _ = net.send_tcp(server, transmute([]u8)script.response)
	}
	if script.signal != nil {
		sync.post(script.signal)
	}
	for script.drain {
		scratch: [16 * 1024]u8
		n, error := net.recv_tcp(server, scratch[:])
		if error != nil || n <= 0 {
			break
		}
	}
	if script.close {
		if script.reset {
			_ = net.set_option(server, .Linger, time.Duration(0))
		}
		net.close(server)
	}
	testing.expect(t, sync.sema_wait_with_timeout(&c.finished, 10 * time.Second))
	if !script.close {
		net.close(server)
	}
	testing.expect_value(t, wait_idle(r), nil)
	shutdown(r)
	testing.expect_value(t, join(r), nil)
	testing.expect_value(t, destroy(r), nil)
}

Framing_Case :: struct {
	name:      string,
	method:    http.Method,
	headers:   []http.Header,
	response:  string,
	close:     bool,
	status:    int,
	length:    i64,
	body:      string,
	reusable:  bool,
	error:     Error,
	failure:   http.Error,
	prefetch:  string,
}

// The response framing decisions: length, chunked, close-delimited, HEAD, 204,
// 304, 1xx, and the responses that end reuse or fail the exchange.
@(test)
h1_client_framing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	cases := []Framing_Case {
		{name = "length", response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", status = 200, length = 5, body = "hello", reusable = true},
		{name = "chunked", response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", status = 200, length = -1, body = "abcde", reusable = true},
		{name = "close-delimited", response = "HTTP/1.1 200 OK\r\n\r\nuntil the end", close = true, status = 200, length = -1, body = "until the end"},
		{name = "head", method = .HEAD, response = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", status = 200, length = 0, reusable = true},
		{name = "204", response = "HTTP/1.1 204 No Content\r\n\r\n", status = 204, length = 0, reusable = true},
		{name = "304", response = "HTTP/1.1 304 Not Modified\r\nContent-Length: 7\r\n\r\n", status = 304, length = 0, reusable = true},
		{name = "1xx skipped", response = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", status = 200, length = 2, body = "ok", reusable = true},
		// A Connection member that is not a token: the response stands and
		// the connection closes after it (RFC 9110 section 5.6.1).
		{name = "bad connection member", response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive, @invalid\r\n\r\nok", status = 200, length = 2, body = "ok"},
		{name = "close asked", response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", status = 200, length = 2, body = "ok"},
		{name = "http/1.0", response = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", status = 200, length = 2, body = "ok"},
		// RFC 9110 section 2.5: a later HTTP/1.x is read as HTTP/1.1.
		{name = "http/1.2", response = "HTTP/1.2 200 OK\r\nContent-Length: 2\r\n\r\nok", status = 200, length = 2, body = "ok", reusable = true},
		{name = "surplus", response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", status = 200, length = 2, body = "ok", prefetch = "EXTRA"},
		// D2-29: a response head may take 64 KiB by default (real sites send
		// Set-Cookie and CSP heads past 16 KiB); one past that is a bound.
		{name = "40 KiB head", response = strings.concatenate({"HTTP/1.1 200 OK\r\nSet-Cookie: ", strings.repeat("c", 40 * 1024, context.temp_allocator), "\r\nContent-Length: 2\r\n\r\nok"}, context.temp_allocator), status = 200, length = 2, body = "ok", reusable = true},
		{name = "head past 64 KiB", response = strings.concatenate({"HTTP/1.1 200 OK\r\nSet-Cookie: ", strings.repeat("c", 64 * 1024, context.temp_allocator), "\r\nContent-Length: 2\r\n\r\nok"}, context.temp_allocator), close = true, error = .Capacity, failure = .Header_Oversized},
		{name = "too many 1xx", response = strings.repeat("HTTP/1.1 102 Processing\r\n\r\n", 8, context.temp_allocator), error = .Capacity, failure = .Too_Many_Informational},
		// Transfer-Encoding overrides Content-Length (RFC 9112 section 6.3); the connection closes after it.
		{name = "chunked and length", response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", status = 200, length = -1, body = "abc", reusable = false},
		{name = "duplicate length", response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok", error = protocol_failed(), failure = .Conflicting_Framing},
		{name = "bad status", response = "HTTP/1.1 2000 OK\r\n\r\n", error = protocol_failed(), failure = .Invalid_Status},
		// RFC 9110 section 15: 600-999 is processed as a 5xx, its code handed
		// over as sent; 000-099 is no status.
		{name = "status 600", response = "HTTP/1.1 600 Odd\r\nContent-Length: 2\r\n\r\nok", status = 600, length = 2, body = "ok", reusable = true},
		{name = "status 099", response = "HTTP/1.1 099 Low\r\nContent-Length: 2\r\n\r\nok", error = protocol_failed(), failure = .Invalid_Status},
		{name = "bad chunk", response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", status = 200, length = -1, error = protocol_failed(), failure = .Invalid_Chunk},
		{name = "truncated", response = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort", close = true, status = 200, length = 9, body = "short", error = protocol_failed(), failure = .Unexpected_EOF},
		{name = "101 unasked", response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n", error = protocol_failed(), failure = .Invalid_Status},
		{name = "coding not offered", response = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\nx", status = 200, length = 1, body = "x", reusable = true},
		{name = "upgrade", headers = {{"Upgrade", "x"}}, response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\nframes", status = 101, length = 0, prefetch = "frames"},
		// A 101 MUST carry Upgrade and list "upgrade" in Connection (RFC 9110
		// section 7.8): without either it switches to nothing.
		{name = "upgrade without Upgrade", headers = {{"Upgrade", "x"}}, response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n", error = protocol_failed(), failure = .Invalid_Header},
		{name = "upgrade without Connection", headers = {{"Upgrade", "x"}}, response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n", error = protocol_failed(), failure = .Invalid_Header},
		// A 204 or 304 ends at its head whatever framing it names (RFC 9112
		// section 6.3 items 1 and 2): what follows is not its body, and bytes
		// the server had no right to send end reuse.
		{name = "204 with length and bytes", response = "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nhello", status = 204, length = 0, prefetch = "hello"},
		{name = "204 chunked with bytes", response = "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", status = 204, length = 0, prefetch = "0\r\n\r\n"},
		{name = "304 with length and bytes", response = "HTTP/1.1 304 Not Modified\r\nContent-Length: 3\r\n\r\nabc", status = 304, length = 0, prefetch = "abc"},
		// A 1xx has no body either: the field is ignored and the final
		// response follows its head.
		{name = "1xx with length", response = "HTTP/1.1 103 Early Hints\r\nContent-Length: 4\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", status = 200, length = 2, body = "ok", reusable = true},
		{name = "1xx chunked", response = "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", status = 200, length = 2, body = "ok", reusable = true},
		// Trailers end a chunked body (RFC 9112 section 7.1.2); the client
		// reads them off the wire, so the connection is clean for reuse.
		// A HEAD answer ends at its head whatever framing it names, and an
		// empty chunked body ends at its last chunk (RFC 9112 section 6.3):
		// both leave the connection clean.
		{name = "head chunked", method = .HEAD, response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", status = 200, length = 0, reusable = true},
		{name = "empty chunked", response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", status = 200, length = -1, body = "", reusable = true},
		{name = "204 with length 0", response = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", status = 204, length = 0, reusable = true},
		// A 1xx and then the close: the final response never came.
		{name = "1xx then close", response = "HTTP/1.1 100 Continue\r\n\r\n", close = true, error = protocol_failed(), failure = .Unexpected_EOF},
		// Only a 101 switches protocols (RFC 9110 section 7.8): a 200 that
		// names Upgrade is an ordinary response, read by its own framing,
		// asked for an upgrade or not.
		{name = "200 with Upgrade", response = "HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: h2\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nHello World\r\n0\r\n\r\n", status = 200, length = -1, body = "Hello World", reusable = true},
		{name = "upgrade answered 200", headers = {{"Upgrade", "x"}}, response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n12345abcd", status = 200, length = 5, body = "12345", prefetch = "abcd"},
		// A user agent MUST unfold an obs-fold before it reads the value
		// (RFC 9112 section 5.2): the folded Content-Length frames the body.
		{name = "obs-fold", response = "HTTP/1.1 200 OK\r\nContent-Length:\r\n 2\r\nX: a\r\n\tb\r\n\r\nok", status = 200, length = 2, body = "ok", reusable = true},
		{name = "whitespace after the status line", response = "HTTP/1.1 200 OK\r\n X: a\r\nContent-Length: 2\r\n\r\nok", error = protocol_failed(), failure = .Invalid_Header},
		{name = "chunked trailers", response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T, X-U\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\nX-U: two\r\n\r\n", status = 200, length = -1, body = "abc", reusable = true},
	}
	for test in cases {
		c := new(H1_Client, runtime.heap_allocator())
		defer free(c, runtime.heap_allocator())
		c.request = {
			method  = test.method,
			url     = "http://example.test/path?q",
			headers = test.headers,
		}
		script := Server_Script {
			response = test.response,
			close    = test.close,
		}
		run_client(t, c, &script)
		testing.expectf(t, c.error == test.error, "%s: error %v", test.name, c.error)
		testing.expectf(t, c.failure == test.failure, "%s: failure %v", test.name, c.failure)
		if test.error == nil || test.status != 0 {
			testing.expectf(t, c.status == test.status, "%s: status %d", test.name, c.status)
			testing.expectf(t, c.length == test.length, "%s: length %d", test.name, c.length)
			testing.expectf(t, string(c.received[:c.received_n]) == test.body, "%s: body %q", test.name, string(c.received[:c.received_n]))
		}
		testing.expectf(t, c.reusable == test.reusable, "%s: reusable %v", test.name, c.reusable)
		testing.expectf(t, string(c.prefetched[:c.prefetched_n]) == test.prefetch, "%s: prefetched %q", test.name, string(c.prefetched[:c.prefetched_n]))
		testing.expectf(t, c.started, "%s: response not started", test.name)
	}
}

// The head goes out as encoded: keep-alive, identity, the target and Host.
@(test)
h1_client_writes_head_and_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	c := new(H1_Client, runtime.heap_allocator())
	defer free(c, runtime.heap_allocator())
	c.request = {
		method  = .PUT,
		url     = "http://example.test:8080/up?x=1",
		headers = {{"X-Test", "1"}},
	}
	c.body = transmute([]u8)string("payload")
	c.content_length = 7
	c.config = {decode = {.Gzip, .Brotli}}
	script := Server_Script {
		response     = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n",
		request_body = 7,
	}
	run_client(t, c, &script)
	head :=
		"PUT /up?x=1 HTTP/1.1\r\nHost: example.test:8080\r\nConnection: keep-alive\r\n" +
		"Accept-Encoding: gzip, br, identity\r\nContent-Length: 7\r\nX-Test: 1\r\n\r\npayload"
	testing.expect_value(t, string(script.request[:script.request_n]), head)
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.status, 201)
	testing.expect(t, c.reusable)
	testing.expect(t, c.on_wire, "the request is on the wire")
}

// content_length -1 is a chunked upload: the head carries Transfer-Encoding:
// chunked and no Content-Length, each write is one chunk, an empty write sends
// nothing, and h1_exchange_finish sends the last chunk. The exchange is
// reusable after it.
@(test)
h1_client_chunked_upload :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	c := new(H1_Client, runtime.heap_allocator())
	defer free(c, runtime.heap_allocator())
	c.request = {
		method  = .POST,
		url     = "http://example.test/up",
		headers = {{"X-Test", "1"}},
	}
	c.body = transmute([]u8)string("hello, chunked world")
	c.sizes = {5, 0, 2, 13}
	c.content_length = -1
	script := Server_Script {
		response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
		chunked  = true,
	}
	run_client(t, c, &script)
	wire :=
		"POST /up HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nAccept-Encoding: identity\r\n" +
		"Transfer-Encoding: chunked\r\nX-Test: 1\r\n\r\n" +
		"5\r\nhello\r\n2\r\n, \r\nd\r\nchunked world\r\n0\r\n\r\n"
	testing.expect_value(t, string(script.request[:script.request_n]), wire)
	testing.expect_value(t, string(script.body[:script.body_n]), "hello, chunked world")
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.status, 200)
	testing.expect_value(t, string(c.received[:c.received_n]), "ok")
	testing.expect(t, c.reusable, "a chunked upload finished cleanly is reusable")
}

// h1_exchange_finish(trailers) on a chunked upload sends them after the last
// chunk (RFC 9112 section 7.1.2), and the exchange stays reusable.
@(test)
h1_client_chunked_upload_with_trailers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	c := new(H1_Client, runtime.heap_allocator())
	defer free(c, runtime.heap_allocator())
	c.request = {
		method = .POST,
		url    = "http://example.test/",
	}
	c.body = transmute([]u8)string("data")
	c.content_length = -1
	c.trailers = {{"X-Checksum", "abc"}, {"X-Count", "1"}}
	script := Server_Script {
		response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		chunked  = true,
	}
	run_client(t, c, &script)
	request := string(script.request[:script.request_n])
	testing.expect(t, strings.has_suffix(request, "\r\n\r\n4\r\ndata\r\n0\r\nX-Checksum: abc\r\nX-Count: 1\r\n\r\n"), request)
	testing.expect_value(t, string(script.body[:script.body_n]), "data")
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.status, 200)
	testing.expect(t, c.reusable)
}

// Trailers h1_exchange_finish refuses: an invalid field or one that frames,
// routes or authenticates the message is .Invalid_Config and leaves the
// exchange unfailed; trailers on a Content-Length upload are .Unsupported_Operation.
@(test)
h1_client_refuses_trailers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	cases := []struct {
		name:           string,
		content_length: i64,
		trailers:       []http.Header,
		error:          Error,
	} {
		{"invalid name", -1, {{"Bad Name", "x"}}, General_Error.Invalid_Config},
		{"invalid value", -1, {{"X-A", "a\r\nb"}}, General_Error.Invalid_Config},
		{"content-length", -1, {{"Content-Length", "1"}}, General_Error.Invalid_Config},
		{"transfer-encoding", -1, {{"Transfer-Encoding", "chunked"}}, General_Error.Invalid_Config},
		{"host", -1, {{"host", "example.test"}}, General_Error.Invalid_Config},
		{"fixed length", 1, {{"X-Checksum", "abc"}}, .Unsupported_Operation},
	}
	for test in cases {
		c := new(H1_Client, runtime.heap_allocator())
		defer free(c, runtime.heap_allocator())
		c.request = {
			method = .POST,
			url    = "http://example.test/",
		}
		c.body = transmute([]u8)string("x")
		c.content_length = test.content_length
		c.trailers = test.trailers
		script: Server_Script
		run_client(t, c, &script)
		testing.expectf(t, c.error == test.error, "%s: error %v", test.name, c.error)
		testing.expectf(t, c.failure == nil, "%s: the exchange failed with %v", test.name, c.failure)
		testing.expect(t, !c.reusable)
	}
}

// An empty chunked upload is the head and the last chunk alone.
@(test)
h1_client_chunked_upload_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	c := new(H1_Client, runtime.heap_allocator())
	defer free(c, runtime.heap_allocator())
	c.request = {
		method = .PUT,
		url    = "http://example.test/",
	}
	c.content_length = -1
	script := Server_Script {
		response = "HTTP/1.1 204 No Content\r\n\r\n",
		chunked  = true,
	}
	run_client(t, c, &script)
	request := string(script.request[:script.request_n])
	testing.expect(t, strings.has_suffix(request, "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"), request)
	testing.expect(t, !strings.contains(request, "Content-Length"), request)
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.status, 204)
	testing.expect(t, c.reusable)
}

// A final response that arrives during a chunked upload stops it as it stops
// a fixed-length one: the next write reports .Peer_Closed.
@(test)
h1_client_early_response_stops_chunked_upload :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	allocator := runtime.heap_allocator()
	c := new(H1_Client, allocator)
	defer free(c, allocator)
	body := make([]u8, 1024 * 1024, allocator)
	defer delete(body, allocator)
	answered: sync.Sema
	c.request = {
		method = .POST,
		url    = "http://example.test/upload",
	}
	c.body = body
	c.content_length = -1
	c.chunk = 16 * 1024
	c.signal = &answered
	// The server answers once the first chunk's bytes arrived, so the first
	// write is always taken: answering on the head alone races it, since the
	// head goes out before the first write (h1_exchange_wait flushes it).
	script := Server_Script {
		response     = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		request_body = c.chunk,
		signal       = &answered,
		drain        = true,
	}
	run_client(t, c, &script)
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.second_error, .EOF)
	testing.expect_value(t, c.second_n, 0)
	testing.expect(t, c.early)
	testing.expect_value(t, c.body_sent, c.chunk)
	testing.expect_value(t, c.status, 413)
	testing.expect(t, !c.reusable)
}

// An upload whose caller pushes nothing more (none of a 32 MiB body, part of
// it, or nothing of a chunked one): h1_exchange_head sends the request head
// and says .Wrong_Phase while no answer arrived; h1_exchange_wait then waits
// for an early final response, which h1_exchange_head returns. The upload
// stops: a write after it is .Peer_Closed.
@(test)
h1_client_early_response_before_the_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	cases := []struct {
		name:           string,
		content_length: i64,
		pushed:         int,
	} {
		{"nothing pushed", 32 * 1024 * 1024, 0},
		{"part pushed", 32 * 1024 * 1024, 4096},
		{"chunked, nothing pushed", -1, 0},
	}
	allocator := runtime.heap_allocator()
	for test in cases {
		c := new(H1_Client, allocator)
		defer free(c, allocator)
		body := make([]u8, test.pushed, allocator)
		defer delete(body, allocator)
		held: sync.Sema
		c.request = {
			method = .POST,
			url    = "http://example.test/upload",
		}
		c.body = body
		c.content_length = test.content_length
		c.hold = true
		c.held = &held
		script := Server_Script {
			response = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nno!",
			go       = &held,
			drain    = true,
		}
		run_client(t, c, &script)
		testing.expectf(t, c.error == nil, "%s: error %v", test.name, c.error)
		testing.expectf(t, c.wrong_phase >= 1, "%s: no .Wrong_Phase before the answer", test.name)
		testing.expectf(t, c.status == 413, "%s: status %d", test.name, c.status)
		testing.expectf(t, string(c.received[:c.received_n]) == "no!", "%s: body %q", test.name, string(c.received[:c.received_n]))
		testing.expectf(t, c.late_write == .EOF, "%s: a write after the answer: %v", test.name, c.late_write)
		testing.expectf(t, c.body_sent == test.pushed, "%s: %d bytes pushed", test.name, c.body_sent)
		testing.expectf(t, !c.reusable, "%s: reusable after an early answer", test.name)
		request := string(script.request[:script.request_n])
		testing.expectf(t, strings.has_prefix(request, "POST /upload HTTP/1.1\r\n"), "%s: the server read %q", test.name, request)
	}
}

// The same uploads, but the server closes without answering, with an end or
// a reset. The caller writes no more, so h1_exchange_wait's wake for read
// fails the exchange at once instead of at its deadline; h1_exchange_head
// returns the failure, the task does not spin, and the response was not read
// to its end, so the Stream is aborted, not closed gracefully.
@(test)
h1_client_idle_upload_fails_when_the_server_closes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	cases := []struct {
		name:           string,
		content_length: i64,
		pushed:         int,
		reset:          bool,
	} {
		{"end, nothing pushed", 32 * 1024 * 1024, 0, false},
		{"end, part pushed", 32 * 1024 * 1024, 4096, false},
		{"end, chunked, nothing pushed", -1, 0, false},
		{"reset, nothing pushed", 32 * 1024 * 1024, 0, true},
		{"reset, part pushed", 32 * 1024 * 1024, 4096, true},
	}
	allocator := runtime.heap_allocator()
	for test in cases {
		c := new(H1_Client, allocator)
		defer free(c, allocator)
		body := make([]u8, test.pushed, allocator)
		defer delete(body, allocator)
		held: sync.Sema
		c.request = {
			method = .POST,
			url    = "http://example.test/upload",
		}
		c.body = body
		c.content_length = test.content_length
		c.hold = true
		c.held = &held
		// A minute: failing at the deadline is the wrong behaviour, and the
		// error below tells the two apart.
		c.timeout = time.Minute
		script := Server_Script {
			go    = &held,
			close = true,
			reset = test.reset,
		}
		run_client(t, c, &script)
		took := time.tick_diff(c.began, c.ended)
		testing.expectf(t, c.error != nil && c.error != .Deadline_Exceeded, "%s: error %v (%v)", test.name, c.error, c.failure)
		testing.expectf(t, took < 30 * time.Second, "%s: failed after %v", test.name, took)
		testing.expectf(t, c.wrong_phase >= 1 && c.wrong_phase < 10, "%s: %d .Wrong_Phase", test.name, c.wrong_phase)
		testing.expectf(t, c.resumes < 20, "%s: %d resumes", test.name, c.resumes)
		testing.expectf(t, c.status == 0 && !c.complete && !c.reusable, "%s: status %d, complete %v", test.name, c.status, c.complete)
		testing.expectf(t, c.body_sent == test.pushed, "%s: %d bytes pushed", test.name, c.body_sent)
		fmt.printfln("%s: %v (%v) after %v, %d .Wrong_Phase, %d resumes", test.name, c.error, c.failure, took, c.wrong_phase, c.resumes)
	}
}

// A server that does not take chunked (an HTTP/1.0 server, or one that wants
// a length) answers as it likes; the exchange reads that answer and is not
// reused. The client cannot know the server's version before its first
// response, so it does not avoid chunked on a fresh connection.
@(test)
h1_client_chunked_upload_refused_by_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	c := new(H1_Client, runtime.heap_allocator())
	defer free(c, runtime.heap_allocator())
	c.request = {
		method = .POST,
		url    = "http://example.test/",
	}
	c.body = transmute([]u8)string("data")
	c.content_length = -1
	script := Server_Script {
		response = "HTTP/1.0 411 Length Required\r\nContent-Length: 0\r\n\r\n",
		chunked  = true,
		drain    = true,
	}
	run_client(t, c, &script)
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.status, 411)
	testing.expect(t, !c.reusable, "an HTTP/1.0 answer ends the connection")
}

// h1_exchange_cancel abandons the exchange: the body read after it fails
// .Cancelled, and the exchange is not reusable although its response was fine.
@(test)
h1_client_cancel_abandons_the_exchange :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	c := new(H1_Client, runtime.heap_allocator())
	defer free(c, runtime.heap_allocator())
	c.request = {url = "http://example.test/"}
	c.cancel_at_head = true
	script := Server_Script {
		response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
	}
	run_client(t, c, &script)
	testing.expect_value(t, c.status, 200)
	testing.expect_value(t, c.error, .Host_Cancelled)
	testing.expect_value(t, c.received_n, 0)
	testing.expect(t, !c.reusable, "a cancelled exchange is not reused")
}

// A final response that arrives while the upload is blocked stops it: the
// write reports .Peer_Closed, the response is read, and the Stream is not
// reused.
@(test)
h1_client_early_response_stops_upload :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	allocator := runtime.heap_allocator()
	c := new(H1_Client, allocator)
	defer free(c, allocator)
	body := make([]u8, 32 * 1024 * 1024, allocator)
	defer delete(body, allocator)
	c.request = {
		method = .POST,
		url    = "http://example.test/big",
	}
	c.body = body
	c.content_length = i64(len(body))
	script := Server_Script {
		response = "HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope",
	}
	run_client(t, c, &script)
	testing.expect_value(t, c.error, nil)
	testing.expect(t, c.early)
	testing.expect(t, c.body_sent < len(body))
	testing.expect_value(t, c.status, 413)
	testing.expect_value(t, string(c.received[:c.received_n]), "nope")
	testing.expect(t, !c.reusable)
}

// A final response that arrived while the socket still takes the body stops
// the upload at the next write, not after the whole body: the server reads
// the head and the first write, answers 413 and keeps reading, and the write
// after its answer reports .Peer_Closed.
@(test)
h1_client_early_response_seen_before_next_write :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	allocator := runtime.heap_allocator()
	c := new(H1_Client, allocator)
	defer free(c, allocator)
	body := make([]u8, 1024 * 1024, allocator)
	defer delete(body, allocator)
	answered: sync.Sema
	c.request = {
		method = .POST,
		url    = "http://example.test/upload",
	}
	c.body = body
	c.content_length = i64(len(body))
	c.chunk = 16 * 1024
	c.signal = &answered
	// The server answers once the first write's bytes arrived (see the
	// chunked test): the head goes out before the first write.
	script := Server_Script {
		response     = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		request_body = c.chunk,
		signal       = &answered,
		drain        = true,
	}
	run_client(t, c, &script)
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.second_error, .EOF)
	testing.expect_value(t, c.second_n, 0)
	testing.expect(t, c.early)
	testing.expect_value(t, c.body_sent, c.chunk)
	testing.expect_value(t, c.status, 413)
	testing.expect(t, !c.reusable)
}

// A budget too small for the exchange's buffers refuses it with .Capacity, not
// mem.Allocator_Error.Out_Of_Memory (docs/errors.md, row 8); the failure
// keeps the Error and the scope's reason after the failed begin.
@(test)
h1_client_budget_refusal_is_capacity :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	scope, created := budget.create_root({bytes = 64})
	testing.expect_value(t, created, budget.Scope_Error.None)
	defer budget.release_scope(&scope)
	c := new(H1_Client, runtime.heap_allocator())
	defer free(c, runtime.heap_allocator())
	c.request = {
		method = .GET,
		url    = "http://example.test/",
	}
	c.config = {
		scope = scope,
	}
	script: Server_Script
	run_client(t, c, &script)
	testing.expect_value(t, c.error, .Capacity)
	testing.expect_value(t, c.begun_failure, .Capacity)
	testing.expect_value(t, c.begun_budget, Budget_Scope_Error.Limit_Exceeded)
}

// Requests the facade does not send: a chunked GET, a body in the request,
// a field the encoder refuses, fewer or more body bytes than declared, a ws
// or wss URL.
@(test)
h1_client_refuses_requests :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	cases := []struct {
		name:           string,
		request:        http.Request,
		content_length: i64,
		body:           string,
		error:          Error,
		failure:        http.Error,
	} {
		{"chunked GET", {method = .GET, url = "http://example.test/"}, -1, "", General_Error.Invalid_Config, .Invalid_Method},
		{"buffered body", {method = .POST, url = "http://example.test/", body = {1}}, 1, "", General_Error.Invalid_Config, nil},
		{"reserved field", {url = "http://example.test/", headers = {{"Connection", "x"}}}, 0, "", General_Error.Invalid_Config, .Reserved_Header},
		{"short body", {method = .POST, url = "http://example.test/"}, 3, "ab", .Wrong_Phase, nil},
		// Octets past the declared Content-Length would reach the server as
		// the start of another request (RFC 9112 section 6.3): refused,
		// nothing of the write sent.
		{"long body", {method = .POST, url = "http://example.test/"}, 2, "abc", General_Error.Invalid_Config, nil},
		// A WebSocket URL parses, but it is no plain request (http.url_is_websocket).
		{"ws URL", {url = "ws://example.test/"}, 0, "", General_Error.Invalid_Config, .Invalid_URL},
		{"wss URL", {url = "WSS://example.test/chat"}, 0, "", General_Error.Invalid_Config, .Invalid_URL},
	}
	for test in cases {
		c := new(H1_Client, runtime.heap_allocator())
		defer free(c, runtime.heap_allocator())
		c.request = test.request
		c.content_length = test.content_length
		c.body = transmute([]u8)test.body
		script: Server_Script
		run_client(t, c, &script)
		testing.expectf(t, c.error == test.error, "%s: error %v", test.name, c.error)
		testing.expectf(t, c.failure == test.failure, "%s: failure %v", test.name, c.failure)
		testing.expect(t, !c.reusable)
	}

	// Calls on an exchange that never began refuse.
	x: H1_Exchange
	_, error := h1_exchange_write(&x, {1})
	testing.expect_value(t, error, .Not_Initialized)
	testing.expect_value(t, h1_exchange_finish(&x), .Not_Initialized)
	testing.expect_value(t, h1_exchange_finish(&x, {{"A", "b"}}), .Not_Initialized)
	testing.expect(t, !h1_exchange_reusable(&x))
	detached, done := h1_exchange_detach(&x)
	testing.expect(t, !done && detached.stream == nil && detached.prefetched == nil)
	on_wire, started := h1_exchange_sent(&x)
	testing.expect(t, !on_wire && !started)
	h1_exchange_cancel(&x)
	h1_exchange_destroy(&x)
}

// Coded bodies are decoded through a Body_Decoder: gzip with Content-Length,
// brotli in chunks, a corrupt gzip body, and one past max_decoded_bytes. A
// coding outside decode, an unknown one, or two Content-Encoding fields pass
// through as sent, with coding .Identity, as on HTTP/2 and HTTP/3.
@(test)
h1_client_decodes_bodies :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	plain := strings.builder_make(allocator)
	defer strings.builder_destroy(&plain)
	for i in 0 ..< 150 {
		fmt.sbprintf(&plain, "line %d of a body worth compressing\n", i)
	}
	text := strings.to_string(plain)
	gzip, gzip_error := coding_encode_smaller(.Gzip, transmute([]u8)text, allocator)
	testing.expect_value(t, gzip_error, nil)
	defer delete(gzip, allocator)
	brotli, brotli_error := coding_encode_smaller(.Brotli, transmute([]u8)text, allocator)
	testing.expect_value(t, brotli_error, nil)
	defer delete(brotli, allocator)
	if !testing.expect(t, len(gzip) > 0 && len(brotli) > 0) {
		return
	}
	corrupt := make([]u8, len(gzip), allocator)
	defer delete(corrupt, allocator)
	copy(corrupt, gzip)
	for i in 20 ..< 40 {
		corrupt[i] ~= 0x5a
	}
	half := len(brotli) / 2
	length_form :: "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s"
	// A response may declare the largest Brotli window, 24 bits, which
	// Body_Decoder refuses at its default: the client takes it
	// (BODY_DECODER_MAX_BROTLI_WINDOW).
	wide_text := #load("../tests/testdata/compress/brotli/text.bin", string)
	wide := #load("../tests/testdata/compress/brotli/text.q5.w24.br", string)

	cases := []struct {
		name:           string,
		response:       string,
		headers:        []http.Header,
		decode:         bit_set[Coding],
		max_decoded:    i64,
		coding:         Coding,
		body:           string,
		reusable:       bool,
		failure:        http.Error,
		decode_failure: bool,
	} {
		{
			name     = "gzip length",
			response = fmt.aprintf(length_form, len(gzip), string(gzip), allocator = allocator),
			decode   = {.Gzip},
			coding   = .Gzip,
			body     = text,
			reusable = true,
		},
		{
			name     = "brotli chunked",
			response = fmt.aprintf(
				"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n",
				half,
				string(brotli[:half]),
				len(brotli) - half,
				string(brotli[half:]),
				allocator = allocator,
			),
			decode   = {.Gzip, .Brotli},
			coding   = .Brotli,
			body     = text,
			reusable = true,
		},
		{
			name     = "brotli lgwin 24",
			response = fmt.aprintf("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: %d\r\n\r\n%s", len(wide), wide, allocator = allocator),
			decode   = {.Brotli},
			coding   = .Brotli,
			body     = wide_text,
			reusable = true,
		},
		{
			name     = "gzip not asked",
			response = fmt.aprintf(length_form, len(gzip), string(gzip), allocator = allocator),
			coding   = .Identity,
			body     = string(gzip),
			reusable = true,
		},
		// D2-11: a 206 carries a range of the coded representation, which
		// cannot be decoded on its own: it passes through.
		{
			name     = "gzip 206",
			response = fmt.aprintf("HTTP/1.1 206 Partial Content\r\nContent-Encoding: gzip\r\nContent-Range: bytes 0-9/%d\r\nContent-Length: 10\r\n\r\n%s", len(gzip), string(gzip[:10]), allocator = allocator),
			decode   = {.Gzip},
			coding   = .Identity,
			body     = string(gzip[:10]),
			reusable = true,
		},
		// D2-42: a caller's own Accept-Encoding turns decoding off for the
		// request, as in Go: the body arrives as sent.
		{
			name     = "caller accept-encoding",
			response = fmt.aprintf(length_form, len(gzip), string(gzip), allocator = allocator),
			headers  = {{"Accept-Encoding", "gzip"}},
			decode   = {.Gzip},
			coding   = .Identity,
			body     = string(gzip),
			reusable = true,
		},
		{
			name     = "unknown coding",
			response = strings.clone("HTTP/1.1 200 OK\r\nContent-Encoding: x-custom\r\nContent-Length: 5\r\n\r\nraw!!", allocator),
			decode   = {.Gzip, .Brotli},
			coding   = .Identity,
			body     = "raw!!",
			reusable = true,
		},
		{
			name     = "two fields",
			response = fmt.aprintf(
				"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s",
				len(gzip),
				string(gzip),
				allocator = allocator,
			),
			decode   = {.Gzip},
			coding   = .Identity,
			body     = string(gzip),
			reusable = true,
		},
		{
			name           = "corrupt gzip",
			response       = fmt.aprintf(length_form, len(corrupt), string(corrupt), allocator = allocator),
			decode         = {.Gzip},
			coding         = .Gzip,
			failure        = .Content_Decoding_Failed,
			decode_failure = true,
		},
		// D2-10: Content-Encoding on a body with no octets (CDNs send it) is
		// an empty body, in every framing, as Go reads it.
		{
			name     = "gzip empty length",
			response = strings.clone("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n", allocator),
			decode   = {.Gzip},
			coding   = .Gzip,
			reusable = true,
		},
		{
			name     = "br empty chunked",
			response = strings.clone("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", allocator),
			decode   = {.Brotli},
			coding   = .Brotli,
			reusable = true,
		},
		{
			name     = "gzip empty close-delimited",
			response = strings.clone("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n", allocator),
			decode   = {.Gzip},
			coding   = .Gzip,
		},
		{
			name           = "decoded limit",
			response       = fmt.aprintf(length_form, len(gzip), string(gzip), allocator = allocator),
			decode         = {.Gzip},
			max_decoded    = 100,
			coding         = .Gzip,
			failure        = .Content_Decoding_Failed,
			decode_failure = true,
		},
	}
	for test in cases {
		defer delete(test.response, allocator)
		c := new(H1_Client, allocator)
		defer free(c, allocator)
		c.request = {
			method  = .GET,
			url     = "http://example.test/coded",
			headers = test.headers,
		}
		c.config = {
			decode            = test.decode,
			max_decoded_bytes = test.max_decoded,
		}
		script := Server_Script {
			response = test.response,
			close    = test.name == "gzip empty close-delimited",
		}
		run_client(t, c, &script)
		if test.headers != nil {
			// The caller's field goes out as given, and the client adds none.
			sent := string(script.request[:script.request_n])
			testing.expectf(t, strings.count(sent, "ccept-Encoding") == 1 && strings.contains(sent, "\r\nAccept-Encoding: gzip\r\n"), "%s: sent %q", test.name, sent)
		}
		testing.expectf(t, c.coding == test.coding, "%s: coding %v", test.name, c.coding)
		encodings := 2 if test.name == "two fields" else 1
		testing.expectf(t, c.encodings == encodings, "%s: %d Content-Encoding fields", test.name, c.encodings)
		testing.expectf(t, c.failure == test.failure, "%s: failure %v (%v)", test.name, c.failure, c.decode_failure)
		testing.expectf(t, (c.decode_failure != .None) == test.decode_failure, "%s: decode failure %v", test.name, c.decode_failure)
		testing.expectf(t, c.reusable == test.reusable, "%s: reusable %v", test.name, c.reusable)
		if test.failure == nil {
			testing.expectf(t, c.error == nil, "%s: error %v", test.name, c.error)
			testing.expectf(t, string(c.received[:c.received_n]) == test.body, "%s: body of %d bytes", test.name, c.received_n)
		} else {
			// A body over max_decoded_bytes is a bound reached; a corrupt one
			// is invalid peer data.
			want := Error(.Capacity) if test.name == "decoded limit" else protocol_failed()
			testing.expectf(t, c.error == want, "%s: error %v", test.name, c.error)
		}
	}
}

// A response head with more field lines than http.MAX_HEADERS fails the
// exchange with .Header_Limit, and the connection is not reused; one with
// exactly http.MAX_HEADERS is read. (Whether the bound reads as a capacity or
// a protocol failure is left unpinned.)
@(test)
h1_client_response_field_count_bound :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	for count in ([]int{http.MAX_HEADERS, http.MAX_HEADERS + 1}) {
		builder := strings.builder_make(context.temp_allocator)
		strings.write_string(&builder, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n")
		for _ in 1 ..< count {
			strings.write_string(&builder, "X: y\r\n")
		}
		strings.write_string(&builder, "\r\nok")
		c := new(H1_Client, runtime.heap_allocator())
		defer free(c, runtime.heap_allocator())
		c.request = {method = .GET, url = "http://example.test/"}
		script := Server_Script {
			response = strings.to_string(builder),
		}
		run_client(t, c, &script)
		if count <= http.MAX_HEADERS {
			testing.expectf(t, c.error == nil && c.status == 200, "%d fields: %v %v", count, c.error, c.failure)
			testing.expect_value(t, string(c.received[:c.received_n]), "ok")
		} else {
			testing.expectf(t, c.failure == http.HTTP_Error.Header_Limit, "%d fields: %v %v", count, c.error, c.failure)
			testing.expect(t, !c.reusable)
		}
	}
	free_all(context.temp_allocator)
}
