package async_e2e

// The minimum-rate rule of the HTTP/1.1 server facade (plan 082, audit 080
// finding F2): at the defaults a request body or a response must average
// H1_DEFAULT_MIN_TRANSFER_RATE once it was measured for its stall window, and
// only time the connection waits on the peer is measured: while it reads the
// body for the handler, or while the Stream takes none of a response the
// handler has queued.

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/owned"

// Sends head, then one octet of a 100-octet body every interval for d or
// until the server answered or closed. What came back, if anything, and when.
h1r_trickle :: proc(port: int, head: string, interval, d: time.Duration) -> (answer: string, closed: bool, after: time.Duration, octets: int) {
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	defer e2e_close_tcp(socket)
	_ = net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond)
	_, _ = net.send_tcp(socket, transmute([]u8)head)
	began := time.tick_now()
	last := began
	buffer: [512]u8
	for time.tick_since(began) < d {
		n, e := net.recv_tcp(socket, buffer[:])
		if e == nil && n > 0 {
			answer = strings.clone(string(buffer[:n]), context.temp_allocator)
			for {
				// The rest, up to the close.
				m, more := net.recv_tcp(socket, buffer[:])
				if more == nil && m == 0 || more != nil && more != .Would_Block && more != .Timeout && more != .Interrupted {
					closed = true
					break
				}
				if time.tick_since(began) > d + time.Second {
					break
				}
			}
			return answer, closed, time.tick_since(began), octets
		}
		if e == nil && n == 0 || e != nil && e != .Would_Block && e != .Timeout && e != .Interrupted {
			return "", true, time.tick_since(began), octets
		}
		if time.tick_since(last) >= interval {
			last = time.tick_now()
			if _, sent := net.send_tcp(socket, transmute([]u8)string("a")); sent == nil {
				octets += 1
			}
		}
	}
	return "", false, time.tick_since(began), octets
}

// Probe D of audit 080: at the defaults (h1_server_begin with a zero
// configuration) a declared 100-octet body sent one octet a second re-armed
// the 5 s body_timeout with every octet and kept the connection for as long
// as it liked. Now the body must average 500 octets a second once measured
// for its 5 s window: the request is answered 408 and the connection closes.
// The 408 within the trickle is the rule's: an octet a second keeps
// body_timeout from firing. The trickle lasts 50 s, ten times the rule's
// window and short of the body's 100 s: the hang guard.
@(test)
h1_server_ends_a_trickled_body_at_the_defaults :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r := h1_new_runtime()
	site := new(H1_Site, runtime.heap_allocator())
	defer free(site, runtime.heap_allocator())
	if !h1_site_start(t, site, r) {
		return
	}
	head := "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n"
	answer, closed, after, octets := h1r_trickle(site.port, head, time.Second, 50 * time.Second)
	log.infof("a body trickled at one octet a second: %q, closed %v, after %v, %d octets", answer, closed, after, octets)
	testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 408"), "the trickled body was answered 408: %q", answer)
	testing.expectf(t, closed, "the connection closed after the 408 (%v)", after)
	h1_site_stop(t, site)
	h1_site_free(site)
	h1_end_runtime(t, r)
}

// /stream's body, in chunks of H1R_CHUNK.
H1R_STREAM_BYTES :: 4 * 1024 * 1024
H1R_CHUNK :: 16384

// The H1 site's routes of this file (h1_site_handler asks first): /upload
// with ?free turns the rule off for its body and goes on as /upload;
// /late-upload reads its body only 1.5 s after it arrived; /stream answers
// H1R_STREAM_BYTES as fast as the exchange takes them, with ?free turning the
// rule off for the response.
h1r_route :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn, request: ^async.H1_Request, path: string) -> (async.Resume_Result, bool) {
	free := strings.contains(request.path, "free")
	switch path {
	case "/upload":
		if free {
			assert(async.h1_request_body_min_rate(conn, -1) == nil)
		}
	case "/late-upload":
		return h1r_late_upload(conn, c, request), true
	case "/stream":
		return h1r_stream(conn, c, request, free), true
	case "/sleepy-upload":
		return h1r_sleepy_upload(conn, c, request), true
	case "/sleepy-stream":
		return h1r_sleepy_stream(conn, c, request), true
	}
	return .Waiting, false
}

// /sleepy-upload: a read finds nothing, then the handler works 2 s in the
// same call (the body arrives meanwhile), then reads again (?again) or
// returns and reads at its next call.
h1r_sleepy_upload :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn, request: ^async.H1_Request) -> async.Resume_Result {
	for {
		n, error := async.h1_request_read(conn, c.body[:])
		switch error {
		case nil:
			c.received += n
			continue
		case .Pending:
			if !c.late {
				c.late = true
				time.sleep(2 * time.Second)
				if strings.contains(request.path, "again") {
					continue
				}
			}
			return .Waiting
		case .EOF:
		case:
			c.in_request = false
			return .Done
		}
		break
	}
	reply := fmt.bprintf(c.reply[:], "%d", c.received)
	h1_site_respond(conn, c, request, {reply}, i64(len(reply)))
	return .Done
}

// /sleepy-stream: /stream, whose handler works 1.5 s in the call, three
// times, whenever its exchange is full past the first MiB (the Stream having
// refused a write just before).
h1r_sleeps: int
h1r_sleepy_stream :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn, request: ^async.H1_Request) -> async.Resume_Result {
	if c.streamed == 0 && !c.late {
		c.late = true
		h1r_sleeps = 0
		assert(async.exchange_init(&c.x, .GET) == nil)
		assert(async.exchange_respond(&c.x, {status = 200, content_length = H1R_STREAM_BYTES}) == nil)
		assert(async.h1_respond(conn, &c.x) == nil)
	}
	for c.streamed < H1R_STREAM_BYTES {
		chunk, error := owned.allocate(H1R_CHUNK, runtime.heap_allocator())
		assert(error == nil)
		for &b in chunk.data {
			b = 's'
		}
		if async.exchange_submit(&c.x, &chunk) != .Accepted {
			owned.destroy(&chunk)
			if c.streamed >= 1024 * 1024 && h1r_sleeps < 3 {
				h1r_sleeps += 1
				time.sleep(1500 * time.Millisecond)
			}
			return .Waiting
		}
		c.streamed += H1R_CHUNK
	}
	_ = async.exchange_finish(&c.x)
	c.in_request = false
	return .Done
}

// Sends head, then the 10-octet body 300 ms later: the answer.
h1r_send_late :: proc(port: int, head: string) -> string {
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	defer e2e_close_tcp(socket)
	_ = net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond)
	_, _ = net.send_tcp(socket, transmute([]u8)head)
	time.sleep(300 * time.Millisecond)
	_, _ = net.send_tcp(socket, transmute([]u8)string("0123456789"))
	began := time.tick_now()
	buffer: [512]u8
	for time.tick_since(began) < 10 * time.Second {
		n, e := net.recv_tcp(socket, buffer[:])
		if e == nil && n > 0 {
			return strings.clone(string(buffer[:n]), context.temp_allocator)
		}
		if e == nil && n == 0 {
			return "closed"
		}
	}
	return "nothing"
}

h1r_late_upload :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn, request: ^async.H1_Request) -> async.Resume_Result {
	if !c.late {
		if !c.waiting {
			c.waiting = true
			assert(async.deferred_begin(&c.deferred, c.site.r, async.h1_server_task(conn)) == nil)
			producer, produced := async.deferred_producer(&c.deferred)
			assert(produced == nil)
			job := new(async.Deferred_Producer, runtime.heap_allocator())
			job^ = producer
			thread.run_with_poly_data(job, proc(job: ^async.Deferred_Producer) {
				time.sleep(1500 * time.Millisecond)
				async.deferred_producer_complete(job)
				async.deferred_producer_release(job)
				free(job, runtime.heap_allocator())
			})
			return .Waiting
		}
		if !async.deferred_poll(&c.deferred) {
			return .Waiting
		}
		async.deferred_destroy(&c.deferred)
		c.waiting = false
		c.late = true
	}
	for {
		n, error := async.h1_request_read(conn, c.body[:])
		switch error {
		case nil:
			c.received += n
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
	reply := fmt.bprintf(c.reply[:], "%d", c.received)
	h1_site_respond(conn, c, request, {reply}, i64(len(reply)))
	return .Done
}

h1r_stream :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn, request: ^async.H1_Request, free: bool) -> async.Resume_Result {
	if c.streamed == 0 {
		assert(async.exchange_init(&c.x, .GET) == nil)
		assert(async.exchange_respond(&c.x, {status = 200, content_length = H1R_STREAM_BYTES}) == nil)
		assert(async.h1_respond(conn, &c.x) == nil)
		if free {
			assert(async.h1_response_min_rate(conn, -1) == nil)
		}
	}
	for c.streamed < H1R_STREAM_BYTES {
		chunk, error := owned.allocate(H1R_CHUNK, runtime.heap_allocator())
		assert(error == nil)
		for &b in chunk.data {
			b = 's'
		}
		if async.exchange_submit(&c.x, &chunk) != .Accepted {
			owned.destroy(&chunk)
			assert(c.streamed > 0)
			return .Waiting
		}
		c.streamed += H1R_CHUNK
	}
	_ = async.exchange_finish(&c.x)
	c.in_request = false
	return .Done
}

// GETs path and reads piece octets every interval, by the clock: a pass of
// this thread that runs late reads what it owes, so the client keeps its rate
// however it is scheduled. The octets received after the head and whether
// the server closed before they were all there. The receive buffer is the
// system's: shrunk after the connection advertised its window, it sometimes
// stalled the connection's TCP for seconds on a loaded host.
h1r_slow_read :: proc(port: int, path: string, piece: int, interval: time.Duration) -> (body: int, cut: bool, after: time.Duration) {
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	defer e2e_close_tcp(socket)
	_ = net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond)
	head := fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path)
	_, _ = net.send_tcp(socket, transmute([]u8)head)
	began := time.tick_now()
	buffer: [16384]u8
	total := 0
	head_end := -1
	window: [4]u8
	// A hang guard, long past the slowest reader's response.
	for time.tick_since(began) < 90 * time.Second {
		owed := (int(time.tick_since(began) / interval) + 1) * piece
		for total < owed {
			n, e := net.recv_tcp(socket, buffer[:min(len(buffer), owed - total)])
			if e == nil && n == 0 || e != nil && e != .Would_Block && e != .Timeout && e != .Interrupted {
				return max(0, total - head_end), true, time.tick_since(began)
			}
			if e != nil {
				break
			}
			for b in buffer[:n] {
				total += 1
				window[0], window[1], window[2], window[3] = window[1], window[2], window[3], b
				if head_end < 0 && string(window[:]) == "\r\n\r\n" {
					head_end = total
				}
			}
			if head_end >= 0 && total - head_end >= H1R_STREAM_BYTES {
				return total - head_end, false, time.tick_since(began)
			}
		}
		time.sleep(10 * time.Millisecond)
	}
	return max(0, total - head_end), false, time.tick_since(began)
}

// Sends head, then body in pieces of piece octets every interval: the answer
// and when it came.
h1r_upload :: proc(port: int, head: string, size, piece: int, interval: time.Duration) -> (answer: string, after: time.Duration) {
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	defer e2e_close_tcp(socket)
	_ = net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond)
	_, _ = net.send_tcp(socket, transmute([]u8)head)
	body := make([]u8, size, context.temp_allocator)
	for &b in body {
		b = 'u'
	}
	began := time.tick_now()
	last: time.Tick
	sent := 0
	buffer: [512]u8
	for time.tick_since(began) < 15 * time.Second {
		if sent < size && (last == {} || time.tick_since(last) >= interval) {
			last = time.tick_now()
			amount := min(piece, size - sent)
			if _, failed := net.send_tcp(socket, body[sent:sent + amount]); failed == nil {
				sent += amount
			}
		}
		n, e := net.recv_tcp(socket, buffer[:])
		if e == nil && n > 0 {
			after = time.tick_since(began)
			// The rest of the answer, until nothing more comes for 200 ms.
			have := n
			quiet := time.tick_now()
			for have < len(buffer) && time.tick_since(quiet) < 200 * time.Millisecond {
				m, more := net.recv_tcp(socket, buffer[have:])
				if more != nil || m == 0 {
					if more == nil || more != .Would_Block && more != .Timeout && more != .Interrupted {
						break
					}
					continue
				}
				have += m
				quiet = time.tick_now()
			}
			return strings.clone(string(buffer[:have]), context.temp_allocator), after
		}
		if e == nil && n == 0 || e != nil && e != .Would_Block && e != .Timeout && e != .Interrupted {
			return "", time.tick_since(began)
		}
	}
	return "", time.tick_since(began)
}

// Reads one answer from socket: its head and then the Content-Length octets
// of its body, which may come in a later segment than the head. Whatever
// arrived when the server closed, a read failed, or 5 s passed.
h1r_read_answer :: proc(socket: net.TCP_Socket) -> string {
	buffer: [1024]u8
	have := 0
	began := time.tick_now()
	for have < len(buffer) && time.tick_since(began) < 5 * time.Second {
		n, e := net.recv_tcp(socket, buffer[have:])
		if e == nil && n == 0 || e != nil && e != .Would_Block && e != .Timeout && e != .Interrupted {
			break
		}
		have += max(n, 0)
		text := string(buffer[:have])
		head_end := strings.index(text, "\r\n\r\n")
		if head_end < 0 {
			continue
		}
		length := 0
		for line in strings.split_lines(text[:head_end], context.temp_allocator) {
			if colon := strings.index_byte(line, ':'); colon > 0 && strings.equal_fold(line[:colon], "Content-Length") {
				length, _ = strconv.parse_int(strings.trim_space(line[colon + 1:]), 10)
			}
		}
		if have - (head_end + 4) >= length {
			break
		}
	}
	return strings.clone(string(buffer[:have]), context.temp_allocator)
}

h1r_site :: proc(t: ^testing.T, config: async.H1_Server_Config) -> (^async.Runtime, ^H1_Site, bool) {
	r := h1_new_runtime()
	site := new(H1_Site, runtime.heap_allocator())
	site.config = config
	// Small socket buffers on both ends: the server learns the client reads
	// slowly once they are full, not after the megabytes a system may buffer.
	site.send_buffer = 32 * 1024
	if !h1_site_start(t, site, r) {
		return r, site, false
	}
	return r, site, true
}

h1r_site_end :: proc(t: ^testing.T, r: ^async.Runtime, site: ^H1_Site) {
	h1_site_stop(t, site)
	h1_site_free(site)
	h1_end_runtime(t, r)
	free(site, runtime.heap_allocator())
}

// A body sent at twice the minimum rate completes; with the rule turned off
// for the request (h1_request_body_min_rate) a trickle below the rate
// completes after 3 s; the same trickle with the rule on is answered 408 once
// it fell its 1 s stall window behind.
@(test)
h1_server_rate_measures_the_request_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	// Uploads that must complete run under a 10 s body window (the rate's
	// grace too): with 1 s, an upload thread the loaded host did not run for
	// a second was a client below the rate, and the server rightly answered
	// 408.
	r, site, ok := h1r_site(t, {body_timeout = 10 * time.Second, min_transfer_rate = 2000})
	if ok {
		steady := "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 8000\r\n\r\n"
		answer, after := h1r_upload(site.port, steady, 8000, 100, 25 * time.Millisecond)
		log.infof("8000 octets at 4000 a second: %q after %v", answer, after)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200") && strings.contains(answer, "\r\n\r\n8000 "), "a steady upload above the rate completed: %q", answer)

		free := "POST /upload?free HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"
		answer, after = h1r_upload(site.port, free, 10, 1, 300 * time.Millisecond)
		log.infof("the same trickle with the rule off: %q after %v", answer, after)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200") && after > 2500 * time.Millisecond, "the trickle with the rule off completed: %q after %v", answer, after)
	}
	h1r_site_end(t, r, site)

	// The trickle is answered 408 once it fell its 1 s window behind the
	// rate; how soon after is not measured.
	r, site, ok = h1r_site(t, {body_timeout = time.Second, min_transfer_rate = 2000})
	if ok {
		trickle := "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"
		answer, after := h1r_upload(site.port, trickle, 10, 1, 300 * time.Millisecond)
		log.infof("a trickle below the rate: %q after %v", answer, after)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 408"), "the trickle was answered 408: %q after %v", answer, after)
	}
	h1r_site_end(t, r, site)
}

// A handler that is the slow side is not the client's fault: a body that
// arrived at once and is read 1.5 s later, past a 1 s body_timeout, is read
// whole. Only time the connection waits for the client's octets counts.
@(test)
h1_server_rate_ignores_a_handler_that_reads_late :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r, site, ok := h1r_site(t, {body_timeout = time.Second})
	if ok {
		head := "POST /late-upload HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n"
		answer, after := h1r_upload(site.port, head, 100, 100, 0)
		log.infof("a body read 1.5 s after it arrived: %q after %v", answer, after)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200") && strings.has_suffix(answer, "\r\n\r\n100"), "the late read got the whole body: %q", answer)
	}
	h1r_site_end(t, r, site)
}

// The unified server's /stream (us_handler): H1R_STREAM_BYTES through the
// root API, with ?free turning the rule off for the response
// (response_min_rate).
us_stream :: proc(r: ^async.Server_Request, w: ^async.Server_Response, q: ^US_Req) -> async.Resume_Result {
	if !q.streaming {
		assert(async.response_exchange_init(w, &q.x) == nil)
		assert(async.exchange_respond(&q.x, {status = 200, content_length = H1R_STREAM_BYTES}) == nil)
		assert(async.response_send(w, &q.x) == nil)
		if strings.contains(async.request_path(r), "free") {
			assert(async.response_min_rate(w, -1) == nil)
		}
		q.streaming = true
	}
	piece: [H1R_CHUNK]u8
	for &b in piece {
		b = 's'
	}
	for q.streamed < H1R_STREAM_BYTES {
		chunk, error := async.owned_copy_bounded(piece[:], H1R_CHUNK)
		assert(error == nil)
		if async.exchange_submit(&q.x, &chunk) != .Accepted {
			async.owned_destroy(&chunk)
			return .Waiting
		}
		q.streamed += H1R_CHUNK
	}
	_ = async.exchange_finish(&q.x)
	q.answered = true
	return .Waiting
}

// The unified server wires both opt-outs to HTTP/1.1: request_body_min_rate
// lets a trickled body through that the rule otherwise answers 408, and
// response_min_rate lets a slow reader have the whole of a response the rule
// otherwise cuts.
@(test)
server_h1_rate_opt_outs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	app: US_App
	config := async.Server_Config {
		protocols = {.HTTP1},
		// write_timeout is the stall window. The accepted socket's send buffer
		// is capped, so the gap between writable reports is the time to drain
		// about a third of that cap.
		http1     = {body_timeout = time.Second, write_timeout = 3 * time.Second, min_transfer_rate = 4 << 20},
	}
	if us_start(t, &app, &r, config) {
		trickle := "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"
		answer, after := h1r_upload(app.port, trickle, 10, 1, 300 * time.Millisecond)
		log.infof("a trickled body: %q after %v", answer, after)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 408"), "the trickled body was answered 408: %q", answer)
		free := "POST /echo?free HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"
		answer, after = h1r_upload(app.port, free, 10, 1, 300 * time.Millisecond)
		log.infof("a trickled body with the rule off: %q after %v", answer, after)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200") && strings.has_suffix(answer, "uuuuuuuuuu"), "the trickled body with the rule off was echoed: %q", answer)

		// 32 KiB every half second: the whole response would take 64 s. At
		// 128 KiB, the rule that fired after 16 s under the address
		// sanitizer on a loaded host found the response read whole.
		body, cut, read_for := h1r_slow_read(app.port, "/stream", 32 * 1024, 500 * time.Millisecond)
		log.infof("a slow reader: %d octets, cut %v, after %v", body, cut, read_for)
		testing.expectf(t, cut && body < H1R_STREAM_BYTES, "the slow reader was cut (%d octets)", body)
		body, cut, read_for = h1r_slow_read(app.port, "/stream?free", 512 * 1024, 500 * time.Millisecond)
		log.infof("a slow reader with the rule off: %d octets, cut %v, after %v", body, cut, read_for)
		testing.expectf(t, !cut && body == H1R_STREAM_BYTES, "the slow reader with the rule off got the whole response (%d octets)", body)
		us_stop(t, &app)
	}
	us_end(t, &app)
}

// The response side: a client that reads 32 KiB every half second from a
// server whose rate is 4 MiB a second is cut once the response fell its 10 s
// stall window behind the rate, though no stall window passes without an
// octet; the same response with the rule turned off (h1_response_min_rate),
// as server-sent events need, reaches a client reading 512 KiB every half
// second whole; and a server whose rate that client keeps (100 KiB a second)
// sends it whole too. Only the time the Stream takes nothing of what the
// handler queued is measured. The stall window is 10 s: with 1 s, a test
// thread the loaded host did not run for a second was a client that stopped
// reading, and the server rightly cut it.
@(test)
h1_server_rate_measures_the_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r, site, ok := h1r_site(t, {write_timeout = 10 * time.Second, min_transfer_rate = 4 << 20})
	if ok {
		// A 64th of the rate: a loaded host that runs the server slowly still
		// fills the socket faster than this client empties it.
		body, cut, after := h1r_slow_read(site.port, "/stream", 32 * 1024, 500 * time.Millisecond)
		log.infof("a slow reader: %d octets, cut %v, after %v", body, cut, after)
		testing.expectf(t, cut && body < H1R_STREAM_BYTES, "the slow reader was cut (%d octets after %v)", body, after)

		body, cut, after = h1r_slow_read(site.port, "/stream?free", 512 * 1024, 500 * time.Millisecond)
		log.infof("a slow reader of a response with the rule off: %d octets, cut %v, after %v", body, cut, after)
		testing.expectf(t, !cut && body == H1R_STREAM_BYTES && after > 3 * time.Second, "the response with the rule off arrived whole (%d octets after %v)", body, after)
	}
	h1r_site_end(t, r, site)

	r, site, ok = h1r_site(t, {write_timeout = 10 * time.Second, min_transfer_rate = 100 * 1024})
	if ok {
		body, cut, after := h1r_slow_read(site.port, "/stream", 512 * 1024, 500 * time.Millisecond)
		log.infof("a steady reader above the rate: %d octets, cut %v, after %v", body, cut, after)
		testing.expectf(t, !cut && body == H1R_STREAM_BYTES, "the steady reader got the whole response (%d octets after %v)", body, after)
	}
	h1r_site_end(t, r, site)
}

// The server holds the client's response back by not running, not the client
// by not reading (Kestrel's starvation rule, http.Rate_Account): a client that
// reads 512 KiB a second by the clock, at a min_transfer_rate of 256 KiB a
// second and a 2 s write_timeout, gets the whole response though the
// server's one worker, which also polls its sockets, is held for 5 s in the
// middle of it. The hold is charged one tick (1 s) to the stall window and
// the rate; charged whole, 5 s, it passed both.
@(test)
h1_server_rate_spares_a_reader_while_the_server_is_held :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r := new(async.Runtime, runtime.heap_allocator())
	assert(async.init(r, {workers = 1, task_capacity = 24, io_capacity = 48}) == nil)
	assert(async.start(r) == nil)
	site := new(H1_Site, runtime.heap_allocator())
	site.config = {write_timeout = 2 * time.Second, min_transfer_rate = 256 * 1024}
	site.send_buffer = 32 * 1024
	if h1_site_start(t, site, r) {
		hog := H2O_Hog{hold = 5 * time.Second}
		hog.task = {data = &hog, resume = h2o_hog_resume}
		holder := thread.create_and_start_with_poly_data3(r, &hog, site, proc(r: ^async.Runtime, hog: ^H2O_Hog, site: ^H1_Site) {
			// The response is flowing by now: the server has written a
			// megabyte of it, and its output is held to the reader's pace by
			// the sockets. 30 s is the hang guard.
			began := time.tick_now()
			for time.tick_since(began) < 30 * time.Second {
				if sync.atomic_load(&site.accepted) > 0 && async.h1_server_stats(&site.conns[0].conn).bytes_sent >= 1024 * 1024 {
					break
				}
				time.sleep(time.Millisecond)
			}
			assert(async.spawn(r, &hog.task) == nil)
		})
		body, cut, after := h1r_slow_read(site.port, "/stream", 64 * 1024, 125 * time.Millisecond)
		thread.join(holder)
		thread.destroy(holder)
		log.infof("a reader at twice the rate, the server held 5 s: %d octets, cut %v, after %v", body, cut, after)
		testing.expectf(t, !cut && body == H1R_STREAM_BYTES, "the reader got the whole response (%d octets after %v)", body, after)
	}
	h1r_site_end(t, r, site)
}

// Review of plan 082: time the handler spends after a read found nothing is
// not the client's. The handler reads, finds nothing, works 2 s past a 1 s
// body_timeout while the body arrives (300 ms in), then returns or reads
// again: the body is read whole, never answered 408.
@(test)
h1_server_rate_ignores_handler_work_after_a_pending_read :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r, site, ok := h1r_site(t, {body_timeout = time.Second})
	if ok {
		a := h1r_send_late(site.port, "POST /sleepy-upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
		log.infof("the handler returned after its work: %q", a)
		testing.expectf(t, strings.has_prefix(a, "HTTP/1.1 200"), "returned after the work: %q", a)
		b := h1r_send_late(site.port, "POST /sleepy-upload?again HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
		log.infof("the handler read again after its work: %q", b)
		testing.expectf(t, strings.has_prefix(b, "HTTP/1.1 200"), "read again after the work: %q", b)
	}
	h1r_site_end(t, r, site)
}

// Review of plan 082: time the handler spends after the Stream refused a write
// is not the client's. A client that reads as fast as it can gets the whole
// response though the handler works 1.5 s three times, past a 1 s
// write_timeout, each time just after a refused write.
@(test)
h1_server_rate_ignores_handler_work_while_a_write_is_refused :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r, site, ok := h1r_site(t, {write_timeout = time.Second})
	if ok {
		body, cut, after := h1r_slow_read(site.port, "/sleepy-stream", 1 << 20, time.Millisecond)
		log.infof("a fast reader while the handler worked %d times: %d octets, cut %v, after %v", h1r_sleeps, body, cut, after)
		testing.expectf(t, !cut && body == H1R_STREAM_BYTES, "the fast reader got the whole response: %d octets", body)
	}
	h1r_site_end(t, r, site)
}

// A body behind Expect: 100-continue, and a chunked body sent in chunks with
// gaps shorter than the stall window but above the rate on average, both
// complete under the rule (1 s window, 2000 octets a second).
@(test)
h1_server_rate_keeps_continue_and_chunked_uploads :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	defer free_all(context.temp_allocator)
	r, site, ok := h1r_site(t, {body_timeout = time.Second, min_transfer_rate = 2000})
	if ok {
		socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, site.port})
		assert(error == nil)
		_ = net.set_option(socket, .Receive_Timeout, 3 * time.Second)
		head := "POST /upload HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 4000\r\n\r\n"
		_, _ = net.send_tcp(socket, transmute([]u8)head)
		buffer: [512]u8
		n, _ := net.recv_tcp(socket, buffer[:])
		interim := strings.clone(string(buffer[:max(n, 0)]), context.temp_allocator)
		body: [1000]u8
		for &b in body {
			b = 'u'
		}
		for _ in 0 ..< 4 {
			_, _ = net.send_tcp(socket, body[:])
			time.sleep(300 * time.Millisecond)
		}
		answer := h1r_read_answer(socket)
		e2e_close_tcp(socket)
		log.infof("100-continue: %q, then %q", interim, answer)
		testing.expectf(t, strings.has_prefix(interim, "HTTP/1.1 100"), "the client was told to continue: %q", interim)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200") && strings.contains(answer, "\r\n\r\n4000 "), "the continued upload completed: %q", answer)

		socket, error = e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, site.port})
		assert(error == nil)
		_ = net.set_option(socket, .Receive_Timeout, 3 * time.Second)
		chunked := "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
		_, _ = net.send_tcp(socket, transmute([]u8)chunked)
		for _ in 0 ..< 5 {
			_, _ = net.send_tcp(socket, transmute([]u8)string("3e8\r\n"))
			_, _ = net.send_tcp(socket, body[:])
			_, _ = net.send_tcp(socket, transmute([]u8)string("\r\n"))
			time.sleep(300 * time.Millisecond)
		}
		_, _ = net.send_tcp(socket, transmute([]u8)string("0\r\n\r\n"))
		answer = h1r_read_answer(socket)
		e2e_close_tcp(socket)
		log.infof("chunked with gaps: %q", answer)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 200") && strings.contains(answer, "\r\n\r\n5000 "), "the chunked upload completed: %q", answer)
	}
	h1r_site_end(t, r, site)
}
