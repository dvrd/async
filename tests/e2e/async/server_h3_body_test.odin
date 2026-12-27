package async_e2e

import "base:intrinsics"
import "core:fmt"
import "core:net"
import "core:testing"
import "core:time"
import async "shared:async"
import http3 "shared:async/http/v3"

H3B_PART :: 500
H3B_PARTS :: 8
H3B_LARGE :: 200_000
H3B_PARKED :: 8 * 1024
H3B_SETTLE :: 100 * time.Millisecond
H3B_REST :: 300 * time.Millisecond

H3B_App :: struct {
	using us:   US_App,
	pool:       ^http3.Pool,
	roots:      async.Cert_Pool,
	calls:      int,
	taken:      int,
	early:      int,
	trailers:   int,
	checksum:   bool,
	full:       bool,
	read_error: async.Error,
	send_error: async.Error,
}

H3B_Req :: struct {
	x:        async.Exchange_Body,
	answered: bool,
	ended:    bool,
}

h3b_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	app := cast(^H3B_App)user
	q := cast(^H3B_Req)r.user

	if async.request_closed(r) {
		if async.request_reset(r) {
			us_record_failure(app, r, .HTTP3)
		}

		if q != nil {
			async.exchange_destroy(&q.x)
			free(q)
			r.user = nil
		}

		return .Done
	}

	if async.request_path(r) == "/hello" {
		assert(async.response_text(w, .OK, "hello") == nil)
		return .Done
	}

	intrinsics.atomic_add(&app.calls, 1)

	if q == nil {
		q = new(H3B_Req)
		r.user = q
	}

	turns := async.request_path(r) == "/turns"

	if async.request_path(r) != "/parts" && !q.answered {
		q.answered = true
		assert(async.response_exchange_init(w, &q.x) == nil)
		assert(async.exchange_respond(&q.x, {status = .OK, content_length = -1}) == nil)
		chunk, copied := async.owned_copy_bounded(transmute([]u8)string("part"), 4)
		assert(copied == nil)
		assert(async.exchange_submit(&q.x, &chunk) == .Accepted)
		assert(async.response_send(w, &q.x) == nil)

		if turns {
			return .Waiting
		}
	}

	buffer: [4096]u8
	room := buffer[:]

	if intrinsics.atomic_load(&app.full) {
		room = nil
	}

	for !q.ended {
		n, error := async.request_body_read(r, room)

		if error == nil {
			intrinsics.atomic_add(&app.taken, n)

			if turns || n == 0 {
				return .Waiting
			}

			continue
		}

		if error == .Pending {
			app.early += len(async.request_trailers(r))
			return .Waiting
		}

		q.ended = true
		app.read_error = error

		for field in async.request_trailers(r) {
			app.trailers += 1
			app.checksum ||= field == async.HTTP_Header{"x-checksum", "abc"}
		}

		if !q.answered {
			app.send_error = async.response_text(w, .OK, "read")
		} else if error == .EOF {
			app.send_error = async.exchange_finish(&q.x)
		}
	}

	return .Waiting
}

h3b_start :: proc(t: ^testing.T, app: ^H3B_App, r: ^async.Runtime, limit: i64) -> bool {
	us_runtime(r)
	app.handler = h3b_handler
	config := async.Server_Config {
		tls       = us_tls(app),
		protocols = {.HTTP3},
		http3     = {max_request_body_bytes = limit},
	}

	if !us_start(t, app, r, config) {
		us_end(t, app)
		return false
	}

	if added, roots_error := async.cert_pool_parse(&app.roots, H3E_CERT); !added || roots_error != nil {
		panic("the trust roots did not load")
	}

	app.pool = new(http3.Pool)
	assert(http3.pool_init(app.pool, {max_lanes = 1}, context.allocator) == .None)

	return true
}

h3b_stop :: proc(t: ^testing.T, app: ^H3B_App) {
	http3.pool_close(app.pool)
	free(app.pool)
	async.cert_pool_destroy(&app.roots)
	us_stop(t, app)
	us_end(t, app)
}

h3b_request :: proc(app: ^H3B_App, request: http3.Client_Request) -> (result: http3.Client_Result) {
	sent := request
	sent.authority = "synthetic.invalid"
	http3.pool_exchange_request(
		&result,
		app.pool,
		{net.IP4_Loopback, app.quic_port},
		"synthetic.invalid",
		sent,
		app.roots.roots[:app.roots.count],
		time.time_add(time.now(), 60 * time.Second),
	)

	return
}

H3B_Source :: struct {
	app:     ^H3B_App,
	paced:   bool,
	large:   bool,
	rested:  bool,
	rests:   time.Tick,
	settled: int,
	runs:    int,
	sent:    int,
	fields:  [1]http3.Field,
}

h3b_source_rests :: proc(source: ^H3B_Source) -> bool {
	if !source.large || source.rested || source.sent < H3B_PARKED {
		return false
	}

	if source.rests == {} {
		source.rests = time.tick_now()
	}

	calls := intrinsics.atomic_load(&source.app.calls)
	rested := time.tick_since(source.rests)

	if rested < H3B_SETTLE {
		source.settled = calls
	}

	if rested < H3B_REST {
		return true
	}

	source.rested = true
	source.runs = calls - source.settled
	intrinsics.atomic_store(&source.app.full, false)

	return false
}

h3b_source_next :: proc(data: rawptr, destination: []u8) -> (int, http3.Upload_Status) {
	source := cast(^H3B_Source)data

	if source.paced && intrinsics.atomic_load(&source.app.taken) < source.sent {
		return 0, .Pending
	}

	if h3b_source_rests(source) {
		return 0, .Pending
	}

	size := H3B_LARGE if source.large else H3B_PARTS * H3B_PART

	if source.sent == size {
		return 0, .End
	}

	n := min(len(destination), size - source.sent)

	if !source.large {
		n = min(n, H3B_PART)
	}

	source.sent += n

	return n, .Data
}

h3b_source_trailers :: proc(data: rawptr) -> []http3.Field {
	source := cast(^H3B_Source)data
	source.fields[0] = {"x-checksum", "abc", false}

	return source.fields[:]
}

h3b_upload :: proc(source: ^H3B_Source) -> http3.Upload_Source {
	return {
		data           = source,
		next           = h3b_source_next,
		trailers       = h3b_source_trailers,
		content_length = -1,
	}
}

@(test)
server_h3_handler_wakes_for_each_part_of_a_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	app := new(H3B_App)
	defer free(app)

	if !h3b_start(t, app, &r, 0) {
		return
	}

	source := H3B_Source {
		app   = app,
		paced = true,
	}
	upload := h3b_upload(&source)
	result := h3b_request(app, {method = "POST", target = "/parts", upload = &upload})
	testing.expectf(t, result.error == .None && result.status == .OK, "%v %d", result.error, result.status)
	h3b_stop(t, app)
	testing.expect_value(t, app.taken, H3B_PARTS * H3B_PART)
	testing.expect_value(t, app.read_error, async.Error(.EOF))
	testing.expect_value(t, app.send_error, nil)
	testing.expectf(t, app.calls >= H3B_PARTS && app.calls <= 2 * H3B_PARTS + 4, "%d handler calls for %d parts", app.calls, H3B_PARTS)
	testing.expect_value(t, app.early, 0)
	testing.expect(t, app.trailers == 1 && app.checksum, "the trailers came with the end of the body")
}

@(test)
server_h3_handler_that_answered_is_run_for_each_part_of_a_body :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	app := new(H3B_App)
	defer free(app)

	if !h3b_start(t, app, &r, 0) {
		return
	}

	source := H3B_Source {
		app   = app,
		paced = true,
	}
	upload := h3b_upload(&source)
	result := h3b_request(app, {method = "POST", target = "/turns", upload = &upload})
	testing.expectf(t, result.error == .None && result.status == .OK, "%v %d", result.error, result.status)
	h3b_stop(t, app)
	testing.expect_value(t, app.taken, H3B_PARTS * H3B_PART)
	testing.expect_value(t, app.read_error, async.Error(.EOF))
	testing.expect_value(t, app.send_error, nil)
	testing.expectf(t, app.calls >= H3B_PARTS && app.calls <= 3 * H3B_PARTS + 6, "%d handler calls for %d parts", app.calls, H3B_PARTS)
}

@(test)
server_h3_handler_without_room_is_left_alone_until_more_arrives :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	app := new(H3B_App)
	defer free(app)
	app.full = true

	if !h3b_start(t, app, &r, 0) {
		return
	}

	source := H3B_Source {
		app   = app,
		large = true,
	}
	upload := h3b_upload(&source)
	result := h3b_request(app, {method = "POST", target = "/full", upload = &upload})
	testing.expectf(t, result.error == .None && result.status == .OK, "%v %d", result.error, result.status)
	h3b_stop(t, app)
	testing.expect_value(t, app.taken, H3B_LARGE)
	testing.expect_value(t, app.read_error, async.Error(.EOF))
	testing.expect(t, source.rested && source.settled > 0, "the handler never waited with octets unread")
	testing.expectf(t, source.runs <= 2, "the handler ran %d times while nothing arrived", source.runs)
}

@(test)
server_h3_handler_is_told_of_a_body_past_its_limit :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)

	for path in ([]string{"/parts", "/answered"}) {
		r: async.Runtime
		app := new(H3B_App)
		defer free(app)

		if !h3b_start(t, app, &r, 3 * H3B_PART) {
			return
		}

		source := H3B_Source {
			app   = app,
			paced = path == "/answered",
		}
		upload := h3b_upload(&source)
		result := h3b_request(app, {method = "POST", target = path, upload = &upload})

		if path == "/parts" {
			testing.expectf(t, result.error == .None && result.status == .Content_Too_Large, "%s: %v %d", path, result.error, result.status)
			testing.expect_value(t, app.send_error, async.Error(.Capacity))
		} else {
			testing.expectf(t, result.error == .Peer_Reset, "%s: %v %d", path, result.error, result.status)
		}

		testing.expect_value(t, app.read_error, async.Error(.Capacity))
		testing.expectf(t, app.taken <= 3 * H3B_PART, "%s: the handler was given %d octets", path, app.taken)

		if us_wait_failure(t, app, .HTTP3) {
			testing.expect_value(t, app.failure[.HTTP3], async.Error(.Capacity))
		}

		handshakes := result.handshakes
		result = h3b_request(app, {method = "GET", target = "/hello"})
		testing.expectf(t, result.error == .None && result.status == .OK && result.handshakes == handshakes, "after %s: %v %d", path, result.error, result.status)
		h3b_stop(t, app)
	}
}
