package async_e2e

// The HTTP/1.1 facades over the public interface: the server facade against
// curl, the client facade against the server facade, and the client facade
// against a raw TCP peer that sends malformed responses.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/http"
import "shared:async/owned"

H1_MAX_CONNECTIONS :: 16
H1_UPLOAD_BYTES :: 300000
H1_CHUNKED_PARTS :: [3]string{"chunked ", "response ", "body"}

// The upload checksum both sides compute.
h1_checksum :: proc(sum: u32, data: []u8) -> u32 {
	result := sum
	for b in data {
		result = result * 31 + u32(b)
	}
	return result
}

h1_upload_payload :: proc(size: int, allocator: runtime.Allocator) -> []u8 {
	data := make([]u8, size, allocator)
	for &b, i in data {
		b = u8((i * 7) % 251)
	}
	return data
}

// A server site: a listener task that serves every connection it accepts with
// the HTTP/1.1 server facade.
H1_Site :: struct {
	r:           ^async.Runtime,
	task:        async.Task,
	listener:    async.Socket,
	port:        int,
	conns:       [H1_MAX_CONNECTIONS]^H1_Site_Conn,
	accepted:    int,
	continues:   int,
	upgrades:    int,
	// Resumes of a /deferred handler that found its answer not ready yet.
	deferred_waits: int,
	// The thread that answered a /deferred request is not the connection's.
	answered_elsewhere: bool,
	// /deferred-slow: the connection's resumes while its handler waited.
	slow_resumes: int,
	// Handlers called once more because their connection ended the request.
	closed_calls: int,
	// Every connection's settings, and a send buffer size its socket asks
	// for (zero: the system's).
	config:      async.H1_Server_Config,
	send_buffer: int,
	ready:       sync.Sema,
	stopped:     sync.Sema,
	error:       async.Error,
}

H1_Site_Conn :: struct {
	site:       ^H1_Site,
	task:       async.Task,
	socket:     async.Socket,
	stream:     async.Stream,
	conn:       async.H1_Server,
	step:       enum {
		Begin,
		Serve,
		Tunnel,
		Close,
		Quiesce,
		Finished,
	},
	x:          async.Exchange_Body,
	in_request: bool,
	received:   int,
	sum:        u32,
	body:       [4096]u8,
	reply:      [64]u8,
	// After a 101: the bytes of "ping" seen so far, and "pong" written.
	tunnel:     [4]u8,
	tunnel_in:  int,
	tunnel_out: int,
	// /deferred: the answer another thread computes, and the Deferred that
	// wakes this task when it is ready.
	deferred:   async.Deferred,
	waiting:    bool,
	answer:     [64]u8,
	answer_n:   int,
	// Resumes of the connection task; their count when a wait began.
	resumes:    int,
	resumes_at: int,
	// http1_rate_test.odin's routes: /late-upload waited, /stream's octets.
	late:       bool,
	streamed:   int,
	finished:   sync.Sema,
}

h1_site_start :: proc(t: ^testing.T, site: ^H1_Site, r: ^async.Runtime) -> bool {
	site.r = r
	site.task = {
		data      = site,
		resume    = h1_site_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			site := cast(^H1_Site)data
			_ = async.close(site.listener)
			sync.post(&site.stopped)
			return .Done
		},
	}
	if !testing.expect(t, async.register(r, &site.task) == nil) {
		return false
	}
	listener, error := async.listen(r, &site.task, {net.IP4_Loopback, 0})
	if !testing.expectf(t, error == nil, "listen: %v", error) {
		return false
	}
	site.listener = listener
	endpoint, _ := async.bound_endpoint(listener)
	site.port = endpoint.port
	async.wake(r, &site.task)

	return true
}

h1_site_stop :: proc(t: ^testing.T, site: ^H1_Site) {
	testing.expect_value(t, async.cancel(site.r, &site.task), nil)
	testing.expect(t, sync.sema_wait_with_timeout(&site.stopped, 10 * time.Second))
	for i in 0 ..< sync.atomic_load(&site.accepted) {
		c := site.conns[i]
		testing.expectf(t, sync.sema_wait_with_timeout(&c.finished, 10 * time.Second), "connection %d did not finish", i)
	}
}

h1_site_free :: proc(site: ^H1_Site) {
	for i in 0 ..< site.accepted {
		free(site.conns[i], runtime.heap_allocator())
	}
}

h1_site_resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^H1_Site)data

	for {
		socket, error := async.accept(site.listener)
		if error == .Pending {
			return .Waiting
		}
		if error != nil {
			site.error = async.error_from_runtime(error)
			return .Waiting
		}
		index := sync.atomic_load(&site.accepted)
		if index == H1_MAX_CONNECTIONS {
			net.close(socket)
			continue
		}
		if site.send_buffer > 0 {
			_ = net.set_option(socket, .Send_Buffer_Size, site.send_buffer)
		}
		c := new(H1_Site_Conn, runtime.heap_allocator())
		c.site = site
		c.task = {
			data      = c,
			resume    = h1_site_conn_resume,
			on_cancel = h1_site_conn_cancel,
			on_done   = proc(data: rawptr) {sync.post(&(cast(^H1_Site_Conn)data).finished)},
		}
		site.conns[index] = c
		sync.atomic_store(&site.accepted, index + 1)
		assert(async.register(site.r, &c.task) == nil)
		adopted: async.Runtime_Error
		c.socket, adopted = async.adopt(site.r, &c.task, socket)
		assert(adopted == nil)
		async.wake(site.r, &c.task)
	}
}

h1_site_conn_cancel :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H1_Site_Conn)data
	if c.step == .Begin {
		_ = async.close(c.socket)
		return .Done
	}
	async.stream_abort(&c.stream)
	_ = async.stream_drive(&c.stream)
	if !async.stream_quiescent(&c.stream) {
		c.step = .Quiesce
		return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
	}
	h1_site_conn_release(c)
	return .Done
}

h1_site_conn_release :: proc(c: ^H1_Site_Conn) {
	async.deferred_destroy(&c.deferred)
	async.stream_destroy(&c.stream)
	async.h1_server_destroy(&c.conn)
	async.exchange_destroy(&c.x)
	c.step = .Finished
}

h1_site_conn_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H1_Site_Conn)data
	c.resumes += 1

	for {
		switch c.step {
		case .Begin:
			if error := async.accept_tcp(&c.stream, &c.task, c.socket, {}); error != nil {
				_ = async.close(c.socket)
				c.step = .Finished
				return .Done
			}
			if error := async.h1_server_begin(&c.conn, &c.task, &c.stream, c.site.config, h1_site_handler, c); error != nil {
				c.step = .Close
				continue
			}
			c.step = .Serve
		case .Serve:
			result := async.h1_server_resume(&c.conn)
			if result != .Done {
				return result
			}
			if up, upgraded := async.h1_server_detach(&c.conn); upgraded {
				// Bytes the client sent behind the request start the tunnel.
				c.tunnel_in = copy(c.tunnel[:], up.prefetched)
				sync.atomic_add(&c.site.upgrades, 1)
				c.step = .Tunnel
				continue
			}
			c.step = .Close
		case .Tunnel:
			if error := async.stream_drive(&c.stream); error != nil {
				c.step = .Close
				continue
			}
			result, done := h1_site_tunnel(c)
			if !done {
				return result
			}
			c.step = .Close
		case .Close:
			error := async.stream_close(&c.stream, {})
			if error == .Pending {
				return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
			}
			c.step = .Quiesce
		case .Quiesce:
			_ = async.stream_drive(&c.stream)
			if !async.stream_quiescent(&c.stream) {
				return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
			}
			h1_site_conn_release(c)
			return .Done
		case .Finished:
			return .Done
		}
	}
}

// After a 101: read "ping" (prefetched bytes first), answer "pong".
h1_site_tunnel :: proc(c: ^H1_Site_Conn) -> (async.Resume_Result, bool) {
	for c.tunnel_in < len(c.tunnel) {
		n, error := async.stream_read(&c.stream, c.tunnel[c.tunnel_in:], {})
		if error == .Pending {
			return .Waiting if async.stream_wait(&c.stream, true, false, {}) == .Pending else .Yield, false
		}
		if error != nil {
			return .Yield, true
		}
		c.tunnel_in += n
	}
	pong := "pong"
	for c.tunnel_out < len(pong) {
		n, error := async.stream_write(&c.stream, transmute([]u8)pong[c.tunnel_out:], {})
		if error == .Pending {
			return .Waiting if async.stream_wait(&c.stream, false, true, {}) == .Pending else .Yield, false
		}
		if error != nil {
			return .Yield, true
		}
		c.tunnel_out += n
	}
	return .Yield, true
}

// Routes: /upload reads the body and answers "<bytes> <checksum>"; /chunked
// answers in three chunks of unknown length; /tunnel upgrades; any other path
// answers with itself.
h1_site_handler :: proc(conn: ^async.H1_Server, request: ^async.H1_Request, user: rawptr) -> async.Resume_Result {
	c := cast(^H1_Site_Conn)user
	if request.closed {
		// The connection ended while the request was held: the last call.
		c.in_request = false
		sync.atomic_add(&c.site.closed_calls, 1)
		return .Done
	}
	if !c.in_request {
		c.in_request = true
		c.received, c.sum = 0, 0
		c.late, c.streamed = false, 0
		async.exchange_destroy(&c.x)
		if request.expects_continue {
			sync.atomic_add(&c.site.continues, 1)
		}
	}
	path := request.path
	if end := strings.index_byte(path, '?'); end >= 0 {
		path = path[:end]
	}

	if path == "/tunnel" && request.upgrade != "" {
		c.in_request = false
		_ = async.h1_respond_upgrade(conn, {{"Upgrade", request.upgrade}})
		return .Done
	}
	if result, handled := h1r_route(conn, c, request, path); handled {
		return result
	}
	if path == "/upload" {
		for {
			n, error := async.h1_request_read(conn, c.body[:])
			switch error {
			case nil:
				c.received += n
				c.sum = h1_checksum(c.sum, c.body[:n])
				continue
			case .Pending:
				return .Waiting
			case .EOF:
			case:
				c.in_request = false
				return .Done
			}
			break
		}
		reply := fmt.bprintf(c.reply[:], "%d %d", c.received, c.sum)
		h1_site_respond(conn, c, request, {reply}, i64(len(reply)))
		return .Done
	}
	if path == "/chunked" {
		parts := H1_CHUNKED_PARTS
		h1_site_respond(conn, c, request, parts[:], -1)
		return .Done
	}
	if path == "/gzip" {
		encoded, _ := async.coding_encode_smaller(.Gzip, transmute([]u8)string(H1_GZIP_TEXT), runtime.heap_allocator())
		defer delete(encoded, runtime.heap_allocator())
		assert(len(encoded) > 0)
		h1_site_respond(conn, c, request, {string(encoded)}, i64(len(encoded)), {{"Content-Encoding", "gzip"}})
		return .Done
	}
	if strings.has_prefix(path, "/gzip-") {
		h1_site_gzip(conn, c, request, path)
		return .Done
	}
	if path == "/early" {
		h1_site_early(conn, c)
		return .Done
	}
	if path == "/deferred" {
		return h1_site_deferred(conn, c, request)
	}
	if path == "/deferred-slow" {
		return h1_site_deferred(conn, c, request, 200 * time.Millisecond)
	}
	h1_site_respond(conn, c, request, {path}, i64(len(path)))

	return .Done
}

// The /gzip- routes, each H1_GZIP_TEXT gzip-coded with Content-Encoding:
// gzip: -chunked in two chunks; -twice coded twice under one coding (the
// client decodes once and reads the inner gzip); -short without its last
// four octets (ISIZE), within its Content-Length; -corrupt with a CRC32
// octet flipped.
h1_site_gzip :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn, request: ^async.H1_Request, path: string) {
	allocator := runtime.heap_allocator()
	encoded := h1_gzip(transmute([]u8)string(H1_GZIP_TEXT))
	defer delete(encoded, allocator)
	headers := []http.Header{{"Content-Encoding", "gzip"}}
	switch path {
	case "/gzip-chunked":
		half := len(encoded) / 2
		h1_site_respond(conn, c, request, {string(encoded[:half]), string(encoded[half:])}, -1, headers)
	case "/gzip-twice":
		twice := h1_gzip(encoded)
		defer delete(twice, allocator)
		h1_site_respond(conn, c, request, {string(twice)}, i64(len(twice)), headers)
	case "/gzip-short":
		short := encoded[:len(encoded) - 4]
		h1_site_respond(conn, c, request, {string(short)}, i64(len(short)), headers)
	case "/gzip-corrupt":
		encoded[len(encoded) - 8] ~= 0xff
		h1_site_respond(conn, c, request, {string(encoded)}, i64(len(encoded)), headers)
	case:
		h1_site_respond(conn, c, request, {path}, i64(len(path)))
	}
}

// input gzip-coded by a Body_Encoder, smaller or not, on the process heap.
h1_gzip :: proc(input: []u8) -> []u8 {
	output := make([dynamic]u8, runtime.heap_allocator())
	e: async.Body_Encoder
	assert(async.body_encoder_init(&e, {coding = .Gzip}) == nil)
	defer async.body_encoder_destroy(&e)
	assert(async.body_encoder_write(&e, input) == len(input))
	buffer: [256]u8
	for _ in 0 ..< 10_000 {
		finished := async.body_encoder_finish(&e) == nil
		count := async.body_encoder_pull(&e, buffer[:])
		append(&output, ..buffer[:count])
		if finished && async.body_encoder_pending(&e) == 0 {
			break
		}
	}
	assert(async.body_encoder_finished(&e))
	return output[:]
}

H1_GZIP_TEXT :: "a gzip body, decoded by the client facade; " + "a gzip body, decoded by the client facade; " + "a gzip body, decoded by the client facade; " + "a gzip body, decoded by the client facade."
H1_DEFERRED_ANSWER :: "answered from another thread"

// What the other thread of a /deferred request holds.
H1_Deferred_Job :: struct {
	producer: async.Deferred_Producer,
	conn:     ^H1_Site_Conn,
	task:     ^async.Task,
	pause:    time.Duration,
}

// /deferred: the answer is computed on another thread. The handler begins a
// Deferred on the connection's task (h1_server_task) and returns .Waiting
// until the thread completes it; the completion wakes the task, the
// connection resumes the handler, and the handler answers.
h1_site_deferred :: proc(
	conn: ^async.H1_Server,
	c: ^H1_Site_Conn,
	request: ^async.H1_Request,
	pause := 20 * time.Millisecond,
) -> async.Resume_Result {
	if !c.waiting {
		c.waiting = true
		c.answer_n = 0
		c.resumes_at = c.resumes
		assert(async.deferred_begin(&c.deferred, c.site.r, async.h1_server_task(conn)) == nil)
		producer, produced := async.deferred_producer(&c.deferred)
		assert(produced == nil)
		job := new(H1_Deferred_Job, runtime.heap_allocator())
		job^ = {producer, c, async.h1_server_task(conn), pause}
		thread.run_with_poly_data(job, proc(job: ^H1_Deferred_Job) {
			time.sleep(job.pause)
			c := job.conn
			if !async.is_current_task(job.task) {
				sync.atomic_store(&c.site.answered_elsewhere, true)
			}
			c.answer_n = copy(c.answer[:], H1_DEFERRED_ANSWER)
			async.deferred_producer_complete(&job.producer)
			async.deferred_producer_release(&job.producer)
			free(job, runtime.heap_allocator())
		})
		sync.atomic_add(&c.site.deferred_waits, 1)
		return .Waiting
	}
	if !async.deferred_poll(&c.deferred) {
		// A spurious resume: the answer is not ready yet.
		sync.atomic_add(&c.site.deferred_waits, 1)
		return .Waiting
	}
	async.deferred_destroy(&c.deferred)
	c.waiting = false
	if pause > 20 * time.Millisecond {
		sync.atomic_store(&c.site.slow_resumes, c.resumes - c.resumes_at)
	}
	h1_site_respond(conn, c, request, {string(c.answer[:c.answer_n])}, i64(c.answer_n))

	return .Done
}

h1_site_respond :: proc(
	conn: ^async.H1_Server,
	c: ^H1_Site_Conn,
	request: ^async.H1_Request,
	parts: []string,
	length: i64,
	headers: []http.Header = nil,
) {
	c.in_request = false
	method := http.Method.HEAD if request.method == "HEAD" else .GET
	assert(async.exchange_init(&c.x, method) == nil)
	assert(async.exchange_respond(&c.x, {status = 200, headers = headers, content_length = length}) == nil)
	if method != .HEAD {
		for part in parts {
			chunk, error := owned.copy_bounded(transmute([]u8)part, len(part))
			assert(error == nil)
			assert(async.exchange_submit(&c.x, &chunk) == .Accepted)
		}
	}
	assert(async.exchange_finish(&c.x) == nil)
	assert(async.h1_respond(conn, &c.x) == nil)
}

// /early: a 413 with an H1_EARLY_PAGE body, answered before a byte of the
// request body was read, so the connection closes after it.
h1_site_early :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn) {
	c.in_request = false
	allocator := runtime.heap_allocator()
	assert(async.exchange_init(&c.x, .POST, {max_retained_bytes = 2 * H1_EARLY_PAGE}) == nil)
	assert(async.exchange_respond(&c.x, {status = 413, content_length = H1_EARLY_PAGE}) == nil)
	page := make([]u8, H1_EARLY_PAGE, allocator)
	defer delete(page, allocator)
	for &b in page {
		b = 'e'
	}
	chunk, error := owned.copy_bounded(page, len(page))
	assert(error == nil)
	assert(async.exchange_submit(&c.x, &chunk) == .Accepted)
	assert(async.exchange_finish(&c.x) == nil)
	assert(async.h1_respond(conn, &c.x) == nil)
}

// The body of an /early answer: more than loopback takes in at once from a
// server whose client does not read yet.
H1_EARLY_PAGE :: 256 * 1024

// What an early-answer client saw: the whole answer, then the end (clean),
// the whole answer, then a failed read (reset), or less than the answer
// (lost).
Early_Outcome :: enum {
	Clean,
	Reset,
	Lost,
}

// One client of an early answer over plain TCP: it sends head, then up to 17
// blocks of 16 KiB of a body the server never reads (a send that fails ends
// that), then reads until the end. The answer must be status with a body of
// expected.
early_tcp_round :: proc(endpoint: net.Endpoint, head: string, status: string, expected: string) -> (Early_Outcome, int, net.Network_Error) {
	client, dialed := e2e_dial_tcp(endpoint)
	if dialed != nil {
		return .Lost, 0, dialed
	}
	defer e2e_close_tcp(client)
	_ = net.set_option(client, .Receive_Timeout, 10 * time.Second)
	_ = net.set_option(client, .Send_Timeout, 10 * time.Second)
	body: [16 * 1024]u8
	for &b in body {
		b = 'x'
	}
	if _, sent := net.send_tcp(client, transmute([]u8)head); sent != nil {
		return .Lost, 0, sent
	}
	for _ in 0 ..< 17 {
		// The server may already have answered and closed.
		if _, more := net.send_tcp(client, body[:]); more != nil {
			break
		}
	}
	answer: [dynamic]u8
	answer.allocator = runtime.heap_allocator()
	defer delete(answer)
	failure: net.Network_Error
	for {
		buffer: [16384]u8
		n, error := net.recv_tcp(client, buffer[:])
		if error != nil {
			failure = error
			break
		}
		if n == 0 {
			break
		}
		append(&answer, ..buffer[:n])
	}

	return early_outcome(string(answer[:]), status, expected, failure != nil), len(answer), failure
}

early_outcome :: proc(text: string, status: string, expected: string, failed: bool) -> Early_Outcome {
	split := strings.index(text, "\r\n\r\n")
	if !strings.has_prefix(text, status) || split < 0 || text[split + 4:] != expected {
		return .Lost
	}

	return .Reset if failed else .Clean
}

// A standalone H1_Server answers 413 while its client still
// uploads (RFC 9112 section 9.6) and closes the Stream itself with
// stream_close: the close reads out what the client still sends, so every
// client reads the whole 413 and then the end. Closed with that input unread,
// the socket would answer with a reset, which can cost the client the part of
// the answer it had not read yet.
@(test)
h1_server_early_answer_reaches_an_uploading_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r := h1_new_runtime()
	site := new(H1_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !h1_site_start(t, site, r) {
		return
	}
	endpoint := net.Endpoint{net.IP4_Loopback, site.port}
	expected := strings.repeat("e", H1_EARLY_PAGE, runtime.heap_allocator())
	defer delete(expected, runtime.heap_allocator())
	head := "POST /early HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 1048576\r\n\r\n"
	counts: [Early_Outcome]int
	for round in 0 ..< H1_MAX_CONNECTIONS {
		outcome, got, failure := early_tcp_round(endpoint, head, "HTTP/1.1 413", expected)
		counts[outcome] += 1
		if outcome != .Clean {
			log.infof("/early round %d: %v, %d bytes, then %v", round, outcome, got, failure)
		}
	}
	log.infof("early 413 from a standalone HTTP/1.1 connection: %v", counts)
	testing.expectf(t, counts[.Clean] == H1_MAX_CONNECTIONS, "every client read the 413 and the end: %v", counts)
	h1_site_stop(t, site)
	h1_site_free(site)
	h1_end_runtime(t, r)
}

h1_execute :: proc(command: []string) -> (exit: int, stdout, stderr: string, ok: bool) {
	state, out, err, error := os.process_exec({command = command}, context.temp_allocator)
	if error != nil || !state.exited {
		return -1, string(out), string(err), false
	}
	return state.exit_code, string(out), string(err), true
}

h1_new_runtime :: proc() -> ^async.Runtime {
	r := new(async.Runtime, runtime.heap_allocator())
	assert(async.init(r, {workers = 2, task_capacity = 24, io_capacity = 48}) == nil)
	assert(async.start(r) == nil)
	return r
}

h1_end_runtime :: proc(t: ^testing.T, r: ^async.Runtime) {
	end_runtime(t, r)
	free(r, runtime.heap_allocator())
}

// A handler that waits 200 ms on a Deferred over plain TCP: the connection
// sleeps until the completion wakes it, rather than yielding all along.
@(test)
h1_server_sleeps_while_a_handler_waits :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r := h1_new_runtime()
	site := new(H1_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	site.slow_resumes = -1
	if !h1_site_start(t, site, r) {
		return
	}
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, site.port})
	if testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		request := "GET /deferred-slow HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
		sent, send_error := net.send_tcp(socket, transmute([]u8)request)
		testing.expect(t, send_error == nil && sent == len(request), "request sent")
		buffer: [1024]u8
		total := 0
		for total < len(buffer) {
			n, error := net.recv_tcp(socket, buffer[total:])
			if error != nil || n == 0 {
				break
			}
			total += n
		}
		answer := string(buffer[:total])
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200") && strings.has_suffix(answer, H1_DEFERRED_ANSWER), "answer: %q", answer)
		e2e_close_tcp(socket)
	}
	h1_site_stop(t, site)
	h1_site_free(site)
	h1_end_runtime(t, r)
	resumes := sync.atomic_load(&site.slow_resumes)
	log.infof("an HTTP/1.1 handler waiting 200 ms over TCP: %d connection resumes", resumes)
	testing.expectf(t, resumes >= 0 && resumes < 20, "%d connection resumes while the handler waited", resumes)
}

// curl fetches three URLs in one call over one kept-alive connection.
@(test)
h1_server_keeps_alive_for_curl :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r := h1_new_runtime()
	site := new(H1_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !h1_site_start(t, site, r) {
		return
	}
	base := fmt.tprintf("http://127.0.0.1:%d", site.port)
	exit, stdout, stderr, ran := h1_execute(
		{
			"curl",
			"--http1.1",
			"-sS",
			"--max-time",
			"20",
			"-w",
			"%{num_connects} ",
			fmt.tprintf("%s/a", base),
			fmt.tprintf("%s/b", base),
			fmt.tprintf("%s/c", base),
		},
	)
	testing.expectf(t, ran && exit == 0, "curl: %d %s", exit, stderr)
	testing.expect_value(t, stdout, "/a1 /b0 /c0 ")
	connects := 0
	for field in strings.fields(stdout, context.temp_allocator) {
		count, _ := strconv.parse_int(field[2:])
		connects += count
	}
	testing.expect_value(t, connects, 1)
	h1_site_stop(t, site)
	testing.expect_value(t, site.accepted, 1)
	h1_site_free(site)
	h1_end_runtime(t, r)
}

// One raw client of a site over plain TCP: sends request, then reads until the
// server closes.
h1_raw_round :: proc(t: ^testing.T, port: int, request: string, location := #caller_location) -> string {
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed, loc = location) {
		return ""
	}
	defer e2e_close_tcp(socket)
	assert(net.set_option(socket, .Receive_Timeout, 5 * time.Second) == .None)
	sent, send_error := net.send_tcp(socket, transmute([]u8)request)
	testing.expect(t, send_error == nil && sent == len(request), "request sent", loc = location)
	buffer := make([]u8, 4096, context.temp_allocator)
	total := 0
	for total < len(buffer) {
		n, error := net.recv_tcp(socket, buffer[total:])
		if error != nil || n <= 0 {
			break
		}
		total += n
	}

	return string(buffer[:h1_strip_dates(buffer, total)])
}

// Removes from buffer[:n], in place, the "Date: <IMF-fixdate>\r\n" line that
// follows each status line (every final response carries one, RFC 9110
// section 6.6.1), so a test can compare the rest byte for byte; a Date line
// of another shape stays and fails the comparison. Returns the new length.
h1_strip_dates :: proc(buffer: []u8, n: int) -> int {
	DATE_LINE :: len("Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n")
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

// An h2c upgrade request (Upgrade: h2c with HTTP2-Settings) is served as plain
// HTTP/1.1: the server never switches on its own, the handler answers it as
// any request, and the connection serves the next request too.
@(test)
h1_server_serves_an_h2c_upgrade_request_as_http_1_1 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r := h1_new_runtime()
	site := new(H1_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !h1_site_start(t, site, r) {
		return
	}
	got := h1_raw_round(
		t,
		site.port,
		"GET /h2c HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n" +
		"HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n" +
		"GET /second HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
	)
	testing.expect_value(
		t,
		got,
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\n/h2c" +
		"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n/second",
	)
	h1_site_stop(t, site)
	testing.expect_value(t, site.accepted, 1)
	h1_site_free(site)
	h1_end_runtime(t, r)
}

// Garbage ahead of a request line is answered 400 and closes that connection
// alone: the listener goes on serving the next one.
@(test)
h1_server_survives_garbage_before_a_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r := h1_new_runtime()
	site := new(H1_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !h1_site_start(t, site, r) {
		return
	}
	testing.expect_value(
		t,
		h1_raw_round(t, site.port, "\x00\x00GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
		"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
	)
	testing.expect_value(
		t,
		h1_raw_round(t, site.port, "GET /b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n/b",
	)
	h1_site_stop(t, site)
	testing.expect_value(t, site.accepted, 2)
	h1_site_free(site)
	h1_end_runtime(t, r)
}

// curl uploads a chunked body, then one behind Expect: 100-continue, which the
// server releases with a 100 at its first body read.
@(test)
h1_server_reads_curl_uploads :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	allocator := runtime.heap_allocator()
	work, made := os.make_directory_temp("", "async-h1-*", context.temp_allocator)
	if !testing.expectf(t, made == nil, "temp directory: %v", made) {
		return
	}
	defer os.remove_all(work)
	payload := h1_upload_payload(H1_UPLOAD_BYTES, allocator)
	defer delete(payload, allocator)
	file := fmt.tprintf("%s/upload.bin", work)
	testing.expect(t, os.write_entire_file(file, payload) == nil)
	expected := fmt.tprintf("%d %d", len(payload), h1_checksum(0, payload))

	r := h1_new_runtime()
	site := new(H1_Site, allocator)
	defer free(site, allocator)
	if !h1_site_start(t, site, r) {
		return
	}
	url := fmt.tprintf("http://127.0.0.1:%d/upload", site.port)
	data := fmt.tprintf("@%s", file)

	exit, stdout, stderr, ran := h1_execute(
		// An empty Expect stops curl from asking for a 100 itself.
		{"curl", "--http1.1", "-sS", "--max-time", "30", "-H", "Transfer-Encoding: chunked", "-H", "Expect:", "--data-binary", data, url},
	)
	testing.expectf(t, ran && exit == 0, "chunked upload: %d %s", exit, stderr)
	testing.expect_value(t, stdout, expected)

	// A long expect100-timeout: without the server's 100 curl would stall.
	exit, stdout, stderr, ran = h1_execute(
		{
			"curl",
			"--http1.1",
			"-sS",
			"-v",
			"--max-time",
			"30",
			"--expect100-timeout",
			"25",
			"-H",
			"Expect: 100-continue",
			"--data-binary",
			data,
			url,
		},
	)
	testing.expectf(t, ran && exit == 0, "expect upload: %d %s", exit, stderr)
	testing.expect_value(t, stdout, expected)
	testing.expectf(t, strings.contains(stderr, "HTTP/1.1 100 Continue"), "no 100 Continue in: %s", stderr)

	h1_site_stop(t, site)
	testing.expect_value(t, site.continues, 1)
	h1_site_free(site)
	h1_end_runtime(t, r)
}

// One exchange of the client script.
H1_Spec :: struct {
	method:  http.Method,
	path:    string,
	headers: []http.Header,
	upload:  int,
	decode:  bit_set[async.Coding],
}

H1_Result :: struct {
	status:   int,
	length:   i64,
	coding:   async.Coding,
	body:     [512]u8,
	body_n:   int,
	reusable: bool,
	error:    async.Error,
	// h1_exchange_failure.
	failure:  async.Error,
}

// A client task: dials, runs specs one after another on one Stream while it
// stays reusable, and after a 101 sends "ping" and reads "pong".
H1_Client :: struct {
	task:       async.Task,
	r:          ^async.Runtime,
	port:       int,
	stream:     async.Stream,
	x:          async.H1_Exchange,
	specs:      []H1_Spec,
	index:      int,
	step:       enum {
		Dial,
		Begin,
		Write,
		Finish,
		Head,
		Body,
		Next,
		Tunnel,
		Close,
		Quiesce,
		Finished,
	},
	upload:     []u8,
	sent:       int,
	url:        [128]u8,
	results:    [8]H1_Result,
	dials:      int,
	tunnel:     [4]u8,
	tunnel_in:  int,
	ping_sent:  int,
	prefetched: int,
	error:      async.Error,
	finished:   sync.Sema,
}

h1_client_wait_stream :: proc(c: ^H1_Client, read, write: bool) -> async.Resume_Result {
	error := async.stream_wait(&c.stream, read, write, {})
	switch error {
	case .Pending:
		return .Waiting
	case nil:
		return .Yield
	}
	c.error = error
	c.step = .Close
	return .Yield
}

h1_client_resume :: proc(data: rawptr) -> async.Resume_Result {
	c := cast(^H1_Client)data
	if c.step != .Dial {
		if error := async.stream_drive(&c.stream); error != nil && c.step != .Quiesce {
			c.error = error
			async.stream_abort(&c.stream)
			c.step = .Quiesce
		}
	}

	for {
		result := &c.results[c.index]
		error: async.Error

		switch c.step {
		case .Dial:
			if c.dials == 0 {
				c.dials = 1
				config := async.Dial_Config {
					host     = "127.0.0.1",
					port     = c.port,
					deadline = async.deadline_after(c.r, 10 * time.Second),
				}
				if error = async.dial_begin(&c.stream, &c.task, config); error != nil {
					c.error = error
					c.step = .Finished
					continue
				}
			}
			error = async.dial_finish(&c.stream)
			if error == .Pending {
				return h1_client_wait_stream(c, false, false)
			}
			if error != nil {
				c.error = error
				c.step = .Quiesce
				async.stream_abort(&c.stream)
				continue
			}
			c.step = .Begin
			continue
		case .Begin:
			if c.index == len(c.specs) {
				c.step = .Close
				continue
			}
			spec := c.specs[c.index]
			url := fmt.bprintf(c.url[:], "http://127.0.0.1:%d%s", c.port, spec.path)
			request := http.Request {
				method  = spec.method,
				url     = url,
				headers = spec.headers,
			}
			c.sent = 0
			if error = async.h1_exchange_begin(&c.x, &c.task, &c.stream, &request, i64(spec.upload), {decode = spec.decode}); error != nil {
				result.error = error
				result.failure = async.h1_exchange_failure(&c.x)
				c.step = .Close
				continue
			}
			c.step = .Write
			continue
		case .Write:
			spec := c.specs[c.index]
			if c.sent == spec.upload {
				c.step = .Finish
				continue
			}
			n: int
			n, error = async.h1_exchange_write(&c.x, c.upload[c.sent:spec.upload])
			if error == nil {
				c.sent += n
				continue
			}
		case .Finish:
			if error = async.h1_exchange_finish(&c.x); error == nil {
				c.step = .Head
				continue
			}
		case .Head:
			response: async.H1_Response
			if response, error = async.h1_exchange_head(&c.x); error == nil {
				result.status, result.length, result.coding = response.status, response.content_length, response.coding
				c.step = .Body
				continue
			}
		case .Body:
			n: int
			n, error = async.h1_exchange_read(&c.x, result.body[result.body_n:])
			if error == nil {
				result.body_n += n
				continue
			}
			if error == .EOF {
				c.step = .Next
				continue
			}
		case .Next:
			result.reusable = async.h1_exchange_reusable(&c.x)
			result.failure = async.h1_exchange_failure(&c.x)
			if result.status == 101 {
				up, _ := async.h1_exchange_detach(&c.x)
				c.prefetched = copy(c.tunnel[:], up.prefetched)
				c.tunnel_in = c.prefetched
				async.h1_exchange_destroy(&c.x)
				c.index += 1
				c.step = .Tunnel
				continue
			}
			async.h1_exchange_destroy(&c.x)
			c.index += 1
			c.step = .Begin if result.reusable else .Close
			continue
		case .Tunnel:
			ping := "ping"
			for c.ping_sent < len(ping) {
				n, written := async.stream_write(&c.stream, transmute([]u8)ping[c.ping_sent:], {})
				if written == .Pending {
					return h1_client_wait_stream(c, false, true)
				}
				if written != nil {
					c.error = written
					c.step = .Close
					break
				}
				c.ping_sent += n
			}
			if c.step != .Tunnel {
				continue
			}
			for c.tunnel_in < len(c.tunnel) {
				n, read := async.stream_read(&c.stream, c.tunnel[c.tunnel_in:], {})
				if read == .Pending {
					return h1_client_wait_stream(c, true, false)
				}
				if read != nil {
					c.error = read
					break
				}
				c.tunnel_in += n
			}
			c.step = .Close
			continue
		case .Close:
			async.h1_exchange_destroy(&c.x)
			if async.stream_close(&c.stream, {}) == .Pending {
				return h1_client_wait_stream(c, false, false)
			}
			c.step = .Quiesce
			continue
		case .Quiesce:
			if !async.stream_quiescent(&c.stream) {
				return h1_client_wait_stream(c, false, false)
			}
			async.stream_destroy(&c.stream)
			c.step = .Finished
			continue
		case .Finished:
			return .Done
		}

		// An exchange call returned error.
		if error == .Pending {
			wait := async.h1_exchange_wait(&c.x)
			switch wait {
			case .Pending:
				return .Waiting
			case nil:
				return .Yield
			}
			error = wait
		}
		result.error = error
		result.failure = async.h1_exchange_failure(&c.x)
		c.step = .Close
	}
}

h1_client_run :: proc(t: ^testing.T, c: ^H1_Client, r: ^async.Runtime) {
	c.r = r
	c.task = {
		data      = c,
		resume    = h1_client_resume,
		on_cancel = proc(data: rawptr) -> async.Resume_Result {
			c := cast(^H1_Client)data
			async.h1_exchange_destroy(&c.x)
			async.stream_abort(&c.stream)
			_ = async.stream_drive(&c.stream)
			if async.stream_quiescent(&c.stream) {
				async.stream_destroy(&c.stream)
				return .Done
			}
			return .Waiting if async.stream_wait(&c.stream, false, false, {}) == .Pending else .Yield
		},
		on_done   = proc(data: rawptr) {sync.post(&(cast(^H1_Client)data).finished)},
	}
	assert(async.spawn(r, &c.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&c.finished, 30 * time.Second))
}

// The client's gzip paths on the wire. A HEAD of a coded resource reads no
// body (RFC 9110 section 9.3.2); a body coded twice under one Content-Encoding
// is decoded once; a chunked coded body decodes and leaves the connection
// reusable for the next request. A body cut short of its trailer fails
// .Truncated and a CRC32 that does not match fails .Checksum_Mismatch (RFC
// 1952 section 2.3.1), each as Content_Decoding_Failed with the connection
// not reused.
@(test)
h1_client_gzip_bodies :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r := h1_new_runtime()
	site := new(H1_Site, allocator)
	defer free(site, allocator)
	if !h1_site_start(t, site, r) {
		return
	}
	inner := h1_gzip(transmute([]u8)string(H1_GZIP_TEXT))
	defer delete(inner, allocator)
	decode := bit_set[async.Coding]{.Gzip}
	good := []H1_Spec {
		{method = .HEAD, path = "/gzip", decode = decode},
		{method = .GET, path = "/gzip-twice", decode = decode},
		{method = .GET, path = "/gzip-chunked", decode = decode},
		{method = .GET, path = "/a", decode = decode},
	}
	c := new(H1_Client, allocator)
	defer free(c, allocator)
	c.port, c.specs = site.port, good
	h1_client_run(t, c, r)
	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.index, len(good))
	expected := []struct {
		length:   i64,
		coding:   async.Coding,
		body:     string,
	} {
		{0, .Identity, ""},
		{-1, .Gzip, string(inner)},
		{-1, .Gzip, H1_GZIP_TEXT},
		{2, .Identity, "/a"},
	}
	for want, i in expected {
		got := &c.results[i]
		testing.expectf(t, got.error == nil && got.status == 200, "%s: %v %v, status %d", good[i].path, got.error, got.failure, got.status)
		testing.expectf(t, got.length == want.length && got.coding == want.coding, "%s: length %d, coding %v", good[i].path, got.length, got.coding)
		testing.expectf(t, string(got.body[:got.body_n]) == want.body, "%s: body %q", good[i].path, string(got.body[:got.body_n]))
		testing.expectf(t, got.reusable, "%s: the connection is reusable", good[i].path)
	}

	bad := []struct {
		path:  string,
		cause: async.Coding_Decode_Error,
	} {
		{"/gzip-short", .Truncated},
		{"/gzip-corrupt", .Checksum_Mismatch},
	}
	for row in bad {
		failing := new(H1_Client, allocator)
		defer free(failing, allocator)
		specs := []H1_Spec{{method = .GET, path = row.path, decode = decode}}
		failing.port, failing.specs = site.port, specs
		h1_client_run(t, failing, r)
		got := &failing.results[0]
		testing.expectf(t, got.status == 200 && got.coding == .Gzip, "%s: status %d, coding %v", row.path, got.status, got.coding)
		testing.expectf(t, got.error != nil, "%s: the read failed", row.path)
		testing.expectf(t, got.failure == row.cause, "%s: failure %v", row.path, got.failure)
		testing.expectf(t, !got.reusable, "%s: the connection is not reused", row.path)
	}

	h1_site_stop(t, site)
	testing.expect_value(t, site.accepted, 3)
	h1_site_free(site)
	h1_end_runtime(t, r)
}

// The client facade against the server facade: a length response, a chunked
// one and a pushed upload reuse one connection; an upgrade then hands both
// sides the Stream, and bytes flow both ways after the 101.
@(test)
h1_client_against_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	r := h1_new_runtime()
	site := new(H1_Site, allocator)
	defer free(site, allocator)
	if !h1_site_start(t, site, r) {
		return
	}
	payload := h1_upload_payload(100000, allocator)
	defer delete(payload, allocator)
	specs := []H1_Spec {
		{method = .GET, path = "/a"},
		{method = .GET, path = "/chunked"},
		{method = .PUT, path = "/upload", upload = len(payload)},
		{method = .GET, path = "/gzip", decode = {.Gzip, .Brotli}},
		{method = .GET, path = "/deferred"},
		{method = .GET, path = "/tunnel", headers = {{"Upgrade", "example/1"}}},
	}
	c := new(H1_Client, allocator)
	defer free(c, allocator)
	c.port, c.specs, c.upload = site.port, specs, payload
	h1_client_run(t, c, r)

	testing.expect_value(t, c.error, nil)
	testing.expect_value(t, c.index, len(specs))
	upload_answer := fmt.tprintf("%d %d", len(payload), h1_checksum(0, payload))
	expected := []struct {
		status:   int,
		length:   i64,
		body:     string,
		reusable: bool,
		coding:   async.Coding,
	} {
		{200, 2, "/a", true, .Identity},
		{200, -1, "chunked response body", true, .Identity},
		{200, i64(len(upload_answer)), upload_answer, true, .Identity},
		// Content-Length counts the gzip octets: a decoded body's length is
		// unknown, as over HTTP/2 and HTTP/3.
		{200, -1, H1_GZIP_TEXT, true, .Gzip},
		{200, i64(len(H1_DEFERRED_ANSWER)), H1_DEFERRED_ANSWER, true, .Identity},
		{101, 0, "", false, .Identity},
	}
	for want, i in expected {
		got := &c.results[i]
		testing.expectf(t, got.error == nil, "exchange %d: %v %v", i, got.error, got.failure)
		testing.expectf(t, got.status == want.status, "exchange %d: status %d", i, got.status)
		testing.expectf(t, string(got.body[:got.body_n]) == want.body, "exchange %d: body %q", i, string(got.body[:got.body_n]))
		testing.expectf(t, got.reusable == want.reusable, "exchange %d: reusable %v", i, got.reusable)
		testing.expectf(t, got.length == want.length, "exchange %d: length %d", i, got.length)
		testing.expectf(t, got.coding == want.coding, "exchange %d: coding %v", i, got.coding)
	}
	testing.expect_value(t, string(c.tunnel[:c.tunnel_in]), "pong")

	h1_site_stop(t, site)
	testing.expect_value(t, site.accepted, 1)
	testing.expect_value(t, site.upgrades, 1)
	testing.expect(t, site.deferred_waits >= 1)
	testing.expect(t, site.answered_elsewhere)
	if site.accepted == 1 {
		conn := site.conns[0]
		testing.expect_value(t, string(conn.tunnel[:conn.tunnel_in]), "ping")
	}
	h1_site_free(site)
	h1_end_runtime(t, r)
}

// Malformed responses from a raw TCP peer fail the exchange with
// Protocol_Failed and the reason, and are never reusable.
@(test)
h1_client_rejects_malformed_responses :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	allocator := runtime.heap_allocator()
	cases := []struct {
		response: string,
		failure:  async.HTTP_Error,
	} {
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", .Unsupported_Transfer_Encoding},
		// Transfer-Encoding overrides Content-Length (RFC 9112 section 6.3):
		// the body is read as chunked, and this one never ends.
		{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", .Unexpected_EOF},
		// An obs-fold is unfolded (RFC 9112 section 5.2), but whitespace
		// right after the status line folds into no field.
		{"HTTP/1.1 200 OK\r\n folded\r\nX: a\r\n\r\n", .Invalid_Header},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc", .Unexpected_EOF},
		{"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n", .Body_Oversized},
		{"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n", .Invalid_Status},
		{"HTTP/9.9 200 OK\r\n\r\n", .Invalid_Status},
	}
	for test in cases {
		listener, port := loopback_listener()
		r := h1_new_runtime()
		c := new(H1_Client, allocator)
		c.port, c.specs = port, []H1_Spec{{method = .GET, path = "/"}}
		c.r = r
		c.task = {
			data      = c,
			resume    = h1_client_resume,
			on_done   = proc(data: rawptr) {sync.post(&(cast(^H1_Client)data).finished)},
		}
		assert(async.spawn(r, &c.task) == nil)
		peer, _, accept_error := e2e_accept_tcp(listener)
		testing.expect_value(t, accept_error, net.Accept_Error.None)
		assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == .None)
		head: [512]u8
		have := 0
		for !strings.contains(string(head[:have]), "\r\n\r\n") {
			n, error := net.recv_tcp(peer, head[have:])
			if error != nil || n <= 0 {
				break
			}
			have += n
		}
		_, _ = net.send_tcp(peer, transmute([]u8)test.response)
		e2e_close_tcp(peer)
		testing.expect(t, sync.sema_wait_with_timeout(&c.finished, 10 * time.Second))
		got := &c.results[0]
		// A body over its limit is a bound reached (docs/errors.md, row 7); the
		// rest is invalid peer data (row 19).
		want := async.Error(.Capacity) if test.failure == .Body_Oversized else async.Error(net.Connection_Error.Protocol_Failed)
		testing.expectf(t, got.error == want, "%q: error %v", test.response, got.error)
		testing.expectf(t, got.failure == test.failure, "%q: failure %v", test.response, got.failure)
		testing.expect(t, !got.reusable)
		net.close(listener)
		h1_end_runtime(t, r)
		free(c, allocator)
	}
}
