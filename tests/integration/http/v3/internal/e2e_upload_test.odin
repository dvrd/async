package http3

import "core:fmt"
import "shared:async/quic"
import "core:strconv"
import "core:sync"
import "core:testing"
import "core:time"

E2E_Upload :: struct {
	total, at: int,
	fail_at:   int, // returns false once this many bytes were produced; <0 never
	short_at:  int, // returns 0, true (early EOF) at this offset; <0 never
	chunk:     int, // largest read; 0 = whatever is asked
	reads:     int,
	delay:     time.Duration, // slept before every read
}
e2e_upload_read :: proc(data: rawptr, dst: []u8) -> (int, bool) {
	u := cast(^E2E_Upload)data
	u.reads += 1

	if u.delay > 0 {
		// Spun, not slept: the scheduler's sleep is too coarse for a budget test.
		for started := time.tick_now(); time.tick_since(started) < u.delay; {
		}
	}

	if u.fail_at >= 0 && u.at >= u.fail_at {
		return 0, false
	}

	if u.short_at >= 0 && u.at >= u.short_at {
		return 0, true
	}

	count := min(len(dst), u.total - u.at)

	if u.chunk > 0 {
		count = min(count, u.chunk)
	}

	if u.fail_at >= 0 {
		count = min(count, u.fail_at - u.at)
	}

	if u.short_at >= 0 {
		count = min(count, u.short_at - u.at)
	}

	e2e_fill(dst[:count], u.at, 9)
	u.at += count

	return count, true
}

e2e_upload_next :: proc(data: rawptr, dst: []u8) -> (int, Upload_Status) {
	u := cast(^E2E_Upload)data

	if u.at >= u.total {
		return 0, .End
	}

	count := min(len(dst), u.total - u.at)
	e2e_fill(dst[:count], u.at, 9)
	u.at += count

	return count, .Data
}

e2e_upload_check :: proc(t: ^testing.T, result: ^Client_Result, what: string, size: int, want_sum: u64) -> bool {
	ok := testing.expectf(t, result.error == .None && result.status == 200, "%s %d: %v %q status %d", what, size, result.error, e2e_reason(result), result.status)

	if !ok {
		return false
	}

	length, _ := e2e_header(result, "x-len")
	sum, _ := e2e_header(result, "x-sum")
	seen, _ := strconv.parse_int(length, 10)
	seen_sum, _ := strconv.parse_u64_of_base(sum, 16)
	ok &= testing.expectf(t, seen == size, "%s %d: server saw %d bytes", what, size, seen)
	ok &= testing.expectf(t, seen_sum == want_sum, "%s %d: server saw other bytes", what, size)
	ok &= testing.expectf(t, string(result.body[:result.body_len]) == "root", "%s %d: body %q", what, size, string(result.body[:result.body_len]))

	return ok
}

// Scenario 2a: uploads at every boundary through `body` and through `upload`,
// up to the configured request body limit, then one octet over it.
@(test)
e2e_uploads_at_size_boundaries_by_body_and_by_source :: proc(t: ^testing.T) {
	LIMIT :: 300000
	f := new(E2E)
	defer free(f)

	// The request budget is not under test: a blocking lane reads its upload
	// source once a turn and waits up to its receive timeout (40 ms) for an
	// ACK between turns, so the 7-octet source moved only 6200-8176 of its
	// 8191 octets in the default 30 s at load 430-614 and the server rightly
	// reset the request. E2E_EXCHANGE_WAIT bounds the exchange instead.
	if !e2e_start(t, f, {max_request_body = LIMIT, request_timeout = 10 * E2E_EXCHANGE_WAIT}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	data := make([]u8, LIMIT + 1)
	defer delete(data)
	e2e_fill(data, 0, 9)
	sizes := [?]int{0, 1, 255, 256, 257, 1023, 1024, 1025, 8191, 8192, 8193, 65535, 65536, 65537, LIMIT - 1, LIMIT}
	handshakes := 0
	count := 0
	trailers := [?]Field{{"x-check", "done", false}}

	for pass in 0 ..< 2 {
		for size in sizes {
			sum := e2e_sum(data[:size])
			e2e_exchange(f, pool, {method = "POST", target = "/sum", body = data[:size]}, result = result)
			e2e_upload_check(t, result, "body", size, sum)
			handshakes = max(handshakes, result.handshakes)

			for chunk in ([?]int{0, 1000, 7}) {
				if chunk == 7 && size > 9000 {
					continue
				}

				source := E2E_Upload {
					total    = size,
					fail_at  = -1,
					short_at = -1,
					chunk    = chunk,
				}
				upload := Upload_Source {
					data           = &source,
					read           = e2e_upload_read,
					content_length = i64(size),
				}
				request := Client_Request {
					method = "PUT",
					target = "/sum",
					upload = &upload,
				}

				if pass == 1 {
					request.trailers = trailers[:]
				}

				e2e_exchange(f, pool, request, result = result)
				e2e_upload_check(t, result, "upload", size, sum)
				testing.expectf(t, source.at == size, "upload %d: source produced %d", size, source.at)
				handshakes = max(handshakes, result.handshakes)
				count += 1

				if pass == 1 {
					sync.lock(&f.lock)
					seen := f.last_trailers
					sync.unlock(&f.lock)
					testing.expectf(t, seen == 1, "upload %d: server saw %d request trailers", size, seen)
				}
			}

			count += 1
		}
	}

	testing.expect_value(t, handshakes, 1)
	e2e_expect_idle(t, f, pool, "after uploads")
	testing.expect_value(t, f.calls, count)

	// One octet over the limit: the request is answered 413 without its
	// handler, by a declared length (modes 0 and 1) and by the DATA it sends
	// (mode 2), and the connection stays usable.
	for mode in 0 ..< 3 {
		source := E2E_Upload {
			total    = LIMIT + 1,
			fail_at  = -1,
			short_at = -1,
		}
		upload := Upload_Source {
			data           = &source,
			read           = e2e_upload_read,
			content_length = LIMIT + 1,
		}
		request := Client_Request {
			method = "POST",
			target = "/sum",
		}

		if mode == 0 {
			request.body = data[:LIMIT + 1]
		} else {
			if mode == 2 {
				upload.read = nil
				upload.next = e2e_upload_next
				upload.content_length = -1
			}

			request.upload = &upload
		}

		e2e_exchange(f, pool, request, result = result)
		testing.expectf(t, result.error == .None && result.status == 413, "over the limit (mode %d): error %v status %d", mode, result.error, result.status)
		testing.expectf(t, result.error != .Deadline, "over the limit (mode %d): waited for the deadline, %q", mode, e2e_reason(result))
		fmt.printf("over-limit mode %d: error %v %q status %d handshakes %d\n", mode, result.error, e2e_reason(result), result.status, result.handshakes)
		e2e_exchange(f, pool, {method = "POST", target = "/sum", body = data[:100]}, result = result)
		e2e_upload_check(t, result, "after over-limit", 100, e2e_sum(data[:100]))
		testing.expectf(t, result.handshakes == 1, "over the limit (mode %d) cost the connection: handshakes %d", mode, result.handshakes)
	}

	e2e_expect_idle(t, f, pool, "after over-limit uploads")
	testing.expect_value(t, f.calls, count + 3)
	testing.expect_value(t, f.listener.admitted, u64(1))
}

// One mebibyte each way on one connection, which both ends adopted with the
// flow-control windows they advertise.
@(test)
e2e_mebibyte_upload_and_download_use_the_advertised_windows :: proc(t: ^testing.T) {
	SIZE :: 1 << 20
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = SIZE}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	data := make([]u8, SIZE)
	defer delete(data)
	e2e_fill(data, 0)

	// Upload: the server echoes the body, so every returned byte is checked
	// against what was sent.
	echo := e2e_sink()
	echo_sink := Body_Sink {
		data  = &echo,
		write = e2e_sink_write,
	}
	e2e_exchange(f, pool, {method = "POST", target = "/echo", body = data, body_sink = &echo_sink, max_response_bytes = 2 * SIZE}, result = result)
	testing.expectf(t, result.error == .None && result.status == 200, "upload: %v %q status %d", result.error, e2e_reason(result), result.status)
	length, _ := e2e_header(result, "x-len")
	sum, _ := e2e_header(result, "x-sum")
	seen, _ := strconv.parse_int(length, 10)
	seen_sum, _ := strconv.parse_u64_of_base(sum, 16)
	testing.expectf(t, seen == SIZE, "upload: server saw %d bytes", seen)
	testing.expectf(t, seen_sum == e2e_sum(data), "upload: server saw other bytes")
	testing.expectf(t, echo.bytes == SIZE && echo.bad_at < 0, "upload: echoed %d bytes, first bad at %d", echo.bytes, echo.bad_at)

	// Download.
	sink := e2e_sink()
	download_sink := Body_Sink {
		data  = &sink,
		write = e2e_sink_write,
	}
	e2e_exchange(f, pool, {method = "GET", target = fmt.tprintf("/fix/%d", SIZE), body_sink = &download_sink, max_response_bytes = 2 * SIZE}, result = result)
	testing.expectf(t, result.error == .None && result.status == 200, "download: %v %q status %d", result.error, e2e_reason(result), result.status)
	testing.expectf(t, sink.bytes == SIZE && sink.bad_at < 0, "download: %d bytes, first bad at %d", sink.bytes, sink.bad_at)
	testing.expect_value(t, result.handshakes, 1)

	// Both ends adopted the connection with the windows they advertise.
	client_windows := 0

	for &slot in pool.slots {
		if slot.client != nil && slot.client.adopted {
			send, recv := quic.stream_windows(&slot.client.transport)
			testing.expect_value(t, send, SEND_STREAM_WINDOW)
			testing.expect_value(t, recv, RECEIVE_STREAM_WINDOW)
			client_windows += 1
		}
	}

	testing.expect_value(t, client_windows, 1)
	server_windows := 0
	sync.lock(&f.lock)

	for peer in f.listener.peers {
		if peer != nil && !peer.dead {
			send, recv := quic.stream_windows(&peer.transport)
			testing.expect_value(t, send, SEND_STREAM_WINDOW)
			testing.expect_value(t, recv, RECEIVE_STREAM_WINDOW)
			server_windows += 1
		}
	}

	sync.unlock(&f.lock)
	testing.expect_value(t, server_windows, 1)
}

e2e_follow :: proc(t: ^testing.T, f: ^E2E, pool: ^Pool, result: ^Client_Result, data: []u8, after: string) {

	e2e_exchange(f, pool, {method = "POST", target = "/sum", body = data[:333]}, result = result)
	e2e_upload_check(t, result, after, 333, e2e_sum(data[:333]))
	testing.expectf(t, result.handshakes == 1, "%s: lane was replaced (handshakes %d)", after, result.handshakes)
	testing.expectf(t, result.trailer_count == 0 && result.altsvc_len == 0, "%s: stale metadata", after)
}

// Scenario 2b: failing sources, pending and failing handlers, a failing
// producer, each followed by an ordinary exchange on the same lane.
@(test)
e2e_failed_upload_source_stays_on_its_stream :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = 400000}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	data := make([]u8, 200000)
	defer delete(data)
	e2e_fill(data, 0, 9)
	follow :: e2e_follow
	calls := 0

	// Source failure and early EOF at several offsets.
	for size in ([?]int{1, 1024, 1025, 70000, 200000}) {
		for at in ([?]int{0, 1, 1024, 60000}) {
			if at >= size {
				continue
			}

			for early_eof in ([?]bool{false, true}) {
				source := E2E_Upload {
					total    = size,
					fail_at  = -1,
					short_at = -1,
				}

				if early_eof {
					source.short_at = at
				} else {
					source.fail_at = at
				}

				upload := Upload_Source {
					data           = &source,
					read           = e2e_upload_read,
					content_length = i64(size),
				}
				before := f.calls
				e2e_exchange(f, pool, {method = "POST", target = "/sum", upload = &upload}, result = result)
				testing.expectf(t, result.error == .Source, "source failing at %d of %d (eof %v): %v %q status %d", at, size, early_eof, result.error, e2e_reason(result), result.status)
				follow(t, f, pool, result, data, "after a failed source")
				calls += 1
				testing.expectf(t, f.calls <= before + 1, "source failing at %d of %d: handler ran for the truncated upload", at, size)
			}
		}
	}

	e2e_expect_idle(t, f, pool, "after failed sources")
	testing.expect_value(t, f.calls, calls)
	testing.expect_value(t, f.listener.admitted, u64(1))
	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
}

// Scenario 2b: pending and failing handlers and a failing producer, each
// followed by an ordinary exchange on the same lane.
@(test)
e2e_handler_and_producer_failures_stay_on_their_stream :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = 400000}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	data := make([]u8, 200000)
	defer delete(data)
	e2e_fill(data, 0, 9)
	calls := 0
	follow :: e2e_follow

	// A handler that answers later, with and without an upload.
	for size in ([?]int{0, 5000, 200000}) {
		for target in ([?]string{"/pend/1", "/pend/200", "/wait/150"}) {
			e2e_exchange(f, pool, {method = "POST", target = target, body = data[:size]}, result = result)
			testing.expectf(t, result.error == .None && result.status == 200 && string(result.body[:result.body_len]) == "late", "%s with %d: %v %q status %d body %q", target, size, result.error, e2e_reason(result), result.status, string(result.body[:result.body_len]))
			length, _ := e2e_header(result, "x-len")
			buf: [24]u8
			testing.expectf(t, length == fmt.bprintf(buf[:], "%d", size), "%s with %d: x-len %q", target, size, length)
			calls += 1
		}
	}

	// A handler that fails.
	for size in ([?]int{0, 5000, 200000}) {
		e2e_exchange(f, pool, {method = "POST", target = "/fail", body = data[:size]}, result = result)
		testing.expectf(t, result.error == .Peer_Reset && result.status == 0, "failed handler with %d: %v %q status %d", size, result.error, e2e_reason(result), result.status)
		testing.expectf(t, result.header_count == 0 && result.body_len == 0, "failed handler with %d: reported headers %d body %d", size, result.header_count, result.body_len)
		follow(t, f, pool, result, data, "after a failed handler")
		calls += 2
	}

	// A producer that fails part-way.
	for at in ([?]int{0, 1, 1024, 1025, 8192, 70000}) {
		target_buf: [64]u8
		sink_state := e2e_sink()
		sink := Body_Sink {
			data  = &sink_state,
			write = e2e_sink_write,
		}
		e2e_exchange(f, pool, {method = "GET", target = fmt.bprintf(target_buf[:], "/pfail/%d", at), body_sink = &sink, max_response_bytes = 1 << 20}, result = result)
		testing.expectf(t, result.error == .Peer_Reset, "producer failing at %d: %v %q status %d", at, result.error, e2e_reason(result), result.status)
		testing.expectf(t, sink_state.bytes <= at && sink_state.bad_at < 0, "producer failing at %d: delivered %d bytes (bad at %d)", at, sink_state.bytes, sink_state.bad_at)
		testing.expectf(t, sink_state.finals == 0, "producer failing at %d: the sink was told the body was complete", at)
		follow(t, f, pool, result, data, "after a failed producer")
		calls += 2
	}

	e2e_expect_idle(t, f, pool, "after handler failures")
	testing.expect_value(t, f.calls, calls)
	testing.expect_value(t, f.releases, calls)
	testing.expect_value(t, f.drops, 6)
	testing.expect_value(t, f.listener.admitted, u64(1))
	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
}

// A response stream the server resets (a failing handler or producer) is the
// peer's reset, not a malformed response (RFC 9114 sections 4.1.1 and 8.1):
// the exchange fails .Peer_Reset and client_result's reset_code keeps the
// reset's code, which the transport forgets once the stream is reaped. An
// exchange that ends normally carries no code.
@(test)
e2e_response_reset_keeps_the_peer_code :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	for target in ([?]string{"/fail", "/pfail/0", "/pfail/3000"}) {
		e2e_exchange(f, pool, {method = "GET", target = target, max_response_bytes = 1 << 20}, result = result)
		testing.expectf(t, result.error == .Peer_Reset, "%s: %v %q", target, result.error, e2e_reason(result))
		code, reset := result.reset_code.?
		testing.expectf(t, reset && code == u64(Error_Code.H3_Internal_Error), "%s: reset code %v (%q)", target, result.reset_code, e2e_reason(result))
		e2e_exchange(f, pool, {method = "GET", target = "/fix/10"}, result = result)
		testing.expectf(t, result.error == .None && result.reset_code == nil, "%s: the next exchange: %v reset code %v", target, result.error, result.reset_code)
	}

}

// The server resets only its response (RESET_STREAM with H3_INTERNAL_ERROR,
// no STOP_SENDING) while the request body is still being sent, as the hook
// below does to every request stream it has received octets on.
response_reset_hook :: proc(f: ^E2E) {
	for peer in f.listener.peers {
		if peer == nil || !peer.adopted {
			continue
		}

		for buffer in peer.transport.bufs {
			if buffer.used && buffer.id & 3 == 0 && !buffer.reset && buffer.recv_base + u64(buffer.recv_n) > 0 {
				_ = quic.reset_stream_with_error(&peer.transport, buffer.id, u64(Error_Code.H3_Internal_Error))
			}
		}
	}
}

// The client answers a server's reset of the response, while its upload is
// still being sent, by cancelling the request (RFC 9114 section 4.1.1:
// RESET_STREAM with H3_REQUEST_CANCELLED), never with H3_MESSAGE_ERROR as if
// the response were malformed, and sends no STOP_SENDING for the direction
// the server already reset (RFC 9000 section 3.5).
@(test)
e2e_response_reset_mid_upload_cancels_the_request :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)
	f.hook = response_reset_hook

	if !e2e_start(t, f, {max_request_body = 2 << 20}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	source := E2E_Upload {
		total    = 1 << 20,
		fail_at  = -1,
		short_at = -1,
		chunk    = 4096,
		delay    = time.Millisecond,
	}
	upload := Upload_Source {
		data           = &source,
		read           = e2e_upload_read,
		content_length = 1 << 20,
	}
	e2e_exchange(f, pool, {method = "POST", target = "/wait/5000", upload = &upload}, result = result)
	testing.expectf(t, result.error == .Peer_Reset, "%v %q", result.error, e2e_reason(result))
	code, reset := result.reset_code.?
	testing.expectf(t, reset && code == u64(Error_Code.H3_Internal_Error), "reset code %v", result.reset_code)
	testing.expectf(t, source.at < source.total, "the upload was whole (%d bytes) before the reset", source.at)

	// The client is not pumped between exchanges: its record of the request
	// stream still holds what it sent.
	seen := false

	for &slot in pool.slots {
		if slot.client == nil || !slot.client.adopted {
			continue
		}

		for buffer in slot.client.transport.bufs {
			if !buffer.used || buffer.id != 0 {
				continue
			}

			seen = true
			testing.expectf(t, buffer.reset && buffer.reset_error == u64(Error_Code.H3_Request_Cancelled), "the client's reset: %v with %x", buffer.reset, buffer.reset_error)
			testing.expectf(t, !buffer.want_stop, "the client asked the server to stop (code %x)", buffer.stop_error)
		}
	}

	testing.expect(t, seen, "the client's record of the request stream")
}

// Scenario 2c: a request the server answers before reading its upload (431
// for the field section): the response arrives and the lane goes on.
@(test)
e2e_early_response_to_an_upload_is_delivered :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = 2 << 20, max_request_field_bytes = 1024}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	data := make([]u8, 1 << 20)
	defer delete(data)
	e2e_fill(data, 0, 9)
	value := make([]u8, 2000)
	defer delete(value)

	for &v in value {
		v = 'q'
	}

	headers := [?]Field{{"x-large", string(value), false}}
	e2e_exchange(f, pool, {method = "GET", target = "/sum"}, result = result)
	testing.expect(t, result.error == .None && result.status == 200)

	for size in ([?]int{0, 1, 5000, 70000, 1 << 20}) {
		for mode in 0 ..< 2 {
			source := E2E_Upload {
				total    = size,
				fail_at  = -1,
				short_at = -1,
			}
			upload := Upload_Source {
				data           = &source,
				read           = e2e_upload_read,
				content_length = i64(size),
			}
			request := Client_Request {
				method  = "POST",
				target  = "/sum",
				headers = headers[:],
			}

			if mode == 0 {
				request.body = data[:size]
			} else {
				request.upload = &upload
			}

			started := time.now()
			e2e_exchange(f, pool, request, result = result)
			testing.expectf(t, result.error == .None && result.status == 431, "refused upload of %d (mode %d): %v %q status %d after %v", size, mode, result.error, e2e_reason(result), result.status, time.since(started))
			e2e_exchange(f, pool, {method = "POST", target = "/sum", body = data[:100]}, result = result)
			e2e_upload_check(t, result, "after a refused upload", 100, e2e_sum(data[:100]))
			testing.expectf(t, result.handshakes == 1, "refused upload of %d (mode %d) cost the connection: handshakes %d", size, mode, result.handshakes)
		}
	}

	e2e_expect_idle(t, f, pool, "after refused uploads")
	testing.expect_value(t, f.calls, 11)
	testing.expect_value(t, f.listener.admitted, u64(1))
}

// A blocking lane whose read source has the next chunk at once, and the
// stream credit to send it, goes on pulling instead of waiting out its 40 ms
// receive timeout between chunks: a source of 7-octet chunks moved about
// 7 KB in 30 s that way on a loaded host, and the server's request budget
// reset it. The server is held still (no ACK comes) until the client read
// the whole source, so every receive the lane makes meanwhile would time
// out; counted (Client.upload_ready_waits), not timed.
E2E_Pull_Pause :: struct {
	source: ^E2E_Upload,
	armed:  bool,
	waited: bool,
}

e2e_pull_pause_hook :: proc(f: ^E2E) {
	pause := cast(^E2E_Pull_Pause)f.hook_data
	if !sync.atomic_load(&pause.armed) || pause.waited {
		return
	}
	pause.waited = true
	// A hang guard only: the client reads the whole source while the server
	// says nothing.
	for started := time.tick_now(); time.tick_since(started) < 30 * time.Second; {
		if sync.atomic_load(&pause.source.at) >= pause.source.total {
			break
		}
		time.sleep(time.Millisecond)
	}
}

@(test)
e2e_blocking_lane_pulls_a_ready_source_without_waiting_in_receive :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	CHUNKS :: 100
	CHUNK :: 7
	f := new(E2E)
	defer free(f)
	source := E2E_Upload {
		total    = CHUNKS * CHUNK,
		chunk    = CHUNK,
		fail_at  = -1,
		short_at = -1,
	}
	pause := E2E_Pull_Pause {
		source = &source,
	}
	f.hook, f.hook_data = e2e_pull_pause_hook, &pause

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	// The handshake first, on a server that is not held.
	e2e_exchange(f, pool, {method = "GET", target = "/fix/10"}, result = result)
	testing.expectf(t, result.error == .None && result.status == 200, "warm-up: %v %d", result.error, result.status)
	lane: ^Client
	for &slot in pool.slots {
		if slot.client != nil {
			lane = slot.client
		}
	}
	if !testing.expect(t, lane != nil, "the warm-up left a lane") {
		return
	}

	upload := Upload_Source {
		data           = &source,
		read           = e2e_upload_read,
		content_length = CHUNKS * CHUNK,
	}
	data := make([]u8, CHUNKS * CHUNK)
	defer delete(data)
	e2e_fill(data, 0, 9)
	sync.atomic_store(&pause.armed, true)
	e2e_exchange(f, pool, {method = "POST", target = "/sum", upload = &upload}, budget = 60 * time.Second, result = result)
	e2e_upload_check(t, result, "chunked source", CHUNKS * CHUNK, e2e_sum(data))
	testing.expect(t, pause.waited, "the server was held while the client read")
	testing.expect_value(t, source.reads, CHUNKS)
	testing.expectf(t, lane.upload_ready_waits == 0, "the lane waited out its receive timeout %d times with a chunk ready to read", lane.upload_ready_waits)
}

// The server of e2e_blocking_lane_waits_once_the_peer_closed_under_an_upload:
// once the request stream opened it writes the first octets of a HEADERS frame on
// the request stream, and once the client acknowledged them it closes the
// connection with H3_NO_ERROR, so the client holds a response it can never
// complete while its read source still has octets to give.
E2E_Close_Under_Upload :: struct {
	step:   int,
	closed: bool,
	// Turns the client lane ran after the close (its cancel callback, which
	// client_pump calls on every turn).
	turns:  int,
}

e2e_close_under_upload_hook :: proc(f: ^E2E) {
	s := cast(^E2E_Close_Under_Upload)f.hook_data
	if s.step == 2 {
		return
	}
	live: ^Live
	for p in f.listener.peers {
		if p != nil && p.adopted && !p.dead {
			live = live_of(p)
		}
	}
	if live == nil {
		return
	}
	// The handler runs only once the whole body arrived: the connection's
	// stream slot tells that the request began.
	began := false
	for slot_at in 0 ..< LIVE_STREAMS {
		slot := live_slot_at(live, slot_at) or_continue
		began ||= slot.used && slot.id == 0
	}
	if !began {
		return
	}
	switch s.step {
	case 0:
		// HEADERS, a length of 32, and 3 of those octets.
		partial := []u8{0x01, 32, 0x00, 0x00, 0xc0 | 25}
		wrote, e := bounded_stream_write(&live.transport, 0, partial, false)
		assert(wrote == len(partial) && e == .None)
		s.step = 1
	case 1:
		if acknowledged, _ := quic.send_acknowledged(&live.transport, 0); acknowledged {
			live_close_notify(live, .H3_No_Error)
			live.reason = "test close"
			live.dead = true
			s.step = 2
			sync.atomic_store(&s.closed, true)
		}
	}
}

// Turns a lane may take after the close: one receive timeout (40 ms) each,
// over the exchange's budget below, is some 125; a lane that spins without
// waiting takes thousands even on a loaded host.
E2E_CLOSED_TURNS_MAX :: 1000

// A blocking lane whose read source has octets left, when the server closes
// cleanly with a response it can never complete in the lane's buffer: the
// drive has nothing to send on a draining connection, and a lane that went
// on taking its socket without waiting, because its source looked ready to
// read, spun through the rest of the request's deadline. The lane waits in
// receive between turns; counted (the request's cancel callback runs once a
// turn), not timed.
@(test)
e2e_blocking_lane_waits_once_the_peer_closed_under_an_upload :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	f := new(E2E)
	defer free(f)
	server := E2E_Close_Under_Upload{}
	f.hook, f.hook_data = e2e_close_under_upload_hook, &server

	if !e2e_start(t, f, {max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	source := E2E_Upload {
		total    = 1 << 20,
		chunk    = 7,
		delay    = time.Millisecond,
		fail_at  = -1,
		short_at = -1,
	}
	upload := Upload_Source {
		data           = &source,
		read           = e2e_upload_read,
		content_length = 1 << 20,
	}
	request := Client_Request {
		method      = "POST",
		target      = "/sum",
		upload      = &upload,
		cancel_data = &server,
		cancel      = proc(data: rawptr) -> bool {
			s := cast(^E2E_Close_Under_Upload)data
			if sync.atomic_load(&s.closed) {
				s.turns += 1
			}
			return false
		},
	}
	e2e_exchange(f, pool, request, budget = 5 * time.Second, result = result)
	fmt.eprintfln("closed under an upload: %d turns after the close, %v", server.turns, result.error)
	testing.expect(t, sync.atomic_load(&server.closed), "the server closed under the upload")
	testing.expectf(t, result.error != .None, "the exchange ended without its response: %v %q status %d", result.error, e2e_reason(result), result.status)
	testing.expectf(t, server.turns < E2E_CLOSED_TURNS_MAX, "the lane took %d turns after the close without waiting in receive", server.turns)
}
