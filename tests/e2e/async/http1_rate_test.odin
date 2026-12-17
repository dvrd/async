package async_e2e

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

H1R_STREAM_BYTES :: 4 * 1024 * 1024
H1R_CHUNK :: 16384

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

h1r_sleeps: int
h1r_sleepy_stream :: proc(conn: ^async.H1_Server, c: ^H1_Site_Conn, request: ^async.H1_Request) -> async.Resume_Result {
	if c.streamed == 0 && !c.late {
		c.late = true
		h1r_sleeps = 0
		assert(async.exchange_init(&c.x, .GET) == nil)
		assert(async.exchange_respond(&c.x, {status = .OK, content_length = H1R_STREAM_BYTES}) == nil)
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
			e2e_detach(job, proc(job: ^async.Deferred_Producer) {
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
		assert(async.exchange_respond(&c.x, {status = .OK, content_length = H1R_STREAM_BYTES}) == nil)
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

@(test)
h1_server_rate_measures_the_request_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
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

	r, site, ok = h1r_site(t, {body_timeout = time.Second, min_transfer_rate = 2000})
	if ok {
		trickle := "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"
		answer, after := h1r_upload(site.port, trickle, 10, 1, 300 * time.Millisecond)
		log.infof("a trickle below the rate: %q after %v", answer, after)
		testing.expectf(t, strings.has_prefix(answer, "HTTP/1.1 408"), "the trickle was answered 408: %q after %v", answer, after)
	}
	h1r_site_end(t, r, site)
}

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

us_stream :: proc(r: ^async.Server_Request, w: ^async.Server_Response, q: ^US_Req) -> async.Resume_Result {
	if !q.streaming {
		assert(async.response_exchange_init(w, &q.x) == nil)
		assert(async.exchange_respond(&q.x, {status = .OK, content_length = H1R_STREAM_BYTES}) == nil)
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

@(test)
server_h1_rate_opt_outs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	us_runtime(&r)
	app: US_App
	config := async.Server_Config {
		protocols = {.HTTP1},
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

@(test)
h1_server_rate_measures_the_response :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	defer free_all(context.temp_allocator)
	r, site, ok := h1r_site(t, {write_timeout = 10 * time.Second, min_transfer_rate = 4 << 20})
	if ok {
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
