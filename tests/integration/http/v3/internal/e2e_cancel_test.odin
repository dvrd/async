package http3

import "core:fmt"
import "core:sync"
import "core:testing"
import "core:time"

E2E_Cancel_Point :: enum {
	Before_Send,
	Mid_Upload,
	Mid_Response,
	Handler_Pending,
}
E2E_Cancel :: struct {
	point:   E2E_Cancel_Point,
	upload:  ^E2E_Upload,
	sink:    ^E2E_Sink,
	started: time.Time,
	fired:   bool,
	polls:   int,
}
e2e_cancel_poll :: proc(data: rawptr) -> bool {
	c := cast(^E2E_Cancel)data
	c.polls += 1

	switch c.point {
	case .Before_Send:
		c.fired = true
	case .Mid_Upload:
		c.fired = c.upload.at >= 200000
	case .Mid_Response:
		c.fired = c.sink.bytes >= 100000
	case .Handler_Pending:
		c.fired = time.since(c.started) > 150 * time.Millisecond
	}

	return c.fired
}
// A source slow enough for a deadline to land inside the upload.
e2e_slow_upload_read :: proc(data: rawptr, dst: []u8) -> (int, bool) {
	time.sleep(time.Millisecond)
	return e2e_upload_read(data, dst)
}

E2E_After :: struct {
	handshakes: int,
	ok:         bool,
}
// The exchange after an abandoned one: it must be whole and carry nothing of
// its predecessor.
e2e_after_abandon :: proc(t: ^testing.T, f: ^E2E, pool: ^Pool, result: ^Client_Result, what: string) -> E2E_After {
	started := time.now()
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
	ok := testing.expectf(t, result.error == .None && result.status == 200, "after %s: %v %q status %d (%v)", what, result.error, e2e_reason(result), result.status, time.since(started))

	if ok {
		ok &= testing.expectf(t, result.body_len == 300, "after %s: body of %d", what, result.body_len)
		bad := -1

		for v, i in result.body[:result.body_len] {
			if v != e2e_byte(i) && bad < 0 {
				bad = i
			}
		}

		ok &= testing.expectf(t, bad < 0, "after %s: body differs at %d", what, bad)
		// Four of the handler's and the date every final response carries.
		ok &= testing.expectf(t, result.header_count == 5, "after %s: %d headers, want 5", what, result.header_count)
		ok &= testing.expectf(t, result.trailer_count == 0, "after %s: %d stale trailers", what, result.trailer_count)
		ok &= testing.expectf(t, result.altsvc_len == 0, "after %s: stale alt-svc %q", what, string(result.altsvc[:result.altsvc_len]))
		ok &= testing.expectf(t, int(result.received_bytes) == 300, "after %s: received_bytes %d", what, result.received_bytes)
	}

	return {result.handshakes, ok}
}

e2e_abandon_request :: proc(point: E2E_Cancel_Point, source: ^E2E_Upload, upload: ^Upload_Source, sink: ^Body_Sink, slow: bool) -> Client_Request {
	request: Client_Request

	switch point {
	case .Before_Send:
		request = {
			method = "GET",
			target = "/fix/5000/200/ta",
		}
	case .Mid_Upload:
		source^ = {
			total    = 1 << 20,
			fail_at  = -1,
			short_at = -1,
		}
		upload^ = {
			data           = source,
			read           = e2e_slow_upload_read if slow else e2e_upload_read,
			content_length = 1 << 20,
		}
		request = {
			method = "POST",
			target = "/fix/5000/200/ta",
			upload = upload,
		}
	case .Mid_Response:
		request = {
			method             = "GET",
			target             = "/slow/400000/2" if slow else "/fix/600000/200/ta",
			body_sink          = sink,
			max_response_bytes = 1 << 20,
		}
	case .Handler_Pending:
		request = {
			method = "GET",
			target = "/wait/3000",
		}
	}

	return request
}

// Scenario 4a: the caller's cancel callback fires before the request is sent,
// inside the upload, inside the response and while the handler is pending.
@(test)
e2e_cancelled_exchange_leaves_the_pool_serving :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = 2 << 20}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	for round in 0 ..< 2 {
		for point in E2E_Cancel_Point {
			// round 0: the abandoned exchange opens the connection. round 1: the lane is warm.
			if round == 1 {
				e2e_after_abandon(t, f, pool, result, "warm-up")
			}

			warm := result.handshakes
			source: E2E_Upload
			upload: Upload_Source
			sink_state := e2e_sink()
			sink := Body_Sink {
				data  = &sink_state,
				write = e2e_sink_write,
			}
			cancel := E2E_Cancel {
				point   = point,
				upload  = &source,
				sink    = &sink_state,
				started = time.now(),
			}
			request := e2e_abandon_request(point, &source, &upload, &sink, false)
			request.cancel = e2e_cancel_poll
			request.cancel_data = &cancel
			sync.lock(&f.lock)
			admitted := f.listener.admitted
			sync.unlock(&f.lock)
			started := time.now()
			e2e_exchange(f, pool, request, result = result)
			testing.expectf(t, result.error == .Cancelled, "cancel %v (round %d): %v %q status %d after %v", point, round, result.error, e2e_reason(result), result.status, time.since(started))
			testing.expectf(t, cancel.fired, "cancel %v: the callback never fired (%d polls)", point, cancel.polls)

			if point == .Before_Send {
				testing.expectf(t, !result.sent, "cancel before send: sent")
			}

			if point == .Mid_Response {
				testing.expectf(t, sink_state.bad_at < 0 && sink_state.finals == 0, "cancel mid-response: sink bad at %d finals %d", sink_state.bad_at, sink_state.finals)
			}

			next := e2e_after_abandon(t, f, pool, result, fmt.tprintf("cancel %v round %d", point, round))
			sync.lock(&f.lock)
			now_admitted := f.listener.admitted
			sync.unlock(&f.lock)
			idle := e2e_cancel_settle(f, pool)
			sync.lock(&f.lock)
			live := f.live
			sync.unlock(&f.lock)
			fmt.eprintfln("cancel %v round %d: connections opened by cancel+next %d, server peers %d (dead %d), handler calls unreleased %d, server request slots %d", point, round, now_admitted - admitted, idle.server_peers, idle.server_dead, live, idle.server_bidi)
			testing.expectf(t, live == 0, "cancel %v round %d: %d handler calls still unreleased on the server", point, round, live)
			testing.expectf(t, idle.server_peers <= 1, "cancel %v round %d: the server still holds %d connections", point, round, idle.server_peers)
			_ = warm
			_ = next
		}
	}

	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
}

// e2e_settle, then pumps until the server holds at most one connection: a
// lane the client gave up closes, and the server lets it go when its thread
// next reads, which a loaded host delays (E2E_EXCHANGE_WAIT as the hang
// guard).
e2e_cancel_settle :: proc(f: ^E2E, pool: ^Pool) -> E2E_Idle {
	idle := e2e_settle(f, pool)
	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for idle.server_peers > 1 && time.diff(time.now(), until) > 0 {
		e2e_pump(pool)
		time.sleep(2 * time.Millisecond)
		idle = e2e_snapshot(f, pool)
	}

	return idle
}

// Scenario 4b: the deadline expires at the same four points.
@(test)
e2e_expired_deadline_leaves_the_pool_serving :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {max_request_body = 2 << 20}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	for round in 0 ..< 2 {
		for point in E2E_Cancel_Point {
			if round == 1 {
				e2e_after_abandon(t, f, pool, result, "warm-up")
			}

			source: E2E_Upload
			upload: Upload_Source
			sink_state := e2e_sink()
			sink := Body_Sink {
				data  = &sink_state,
				write = e2e_sink_write,
			}
			request := e2e_abandon_request(point, &source, &upload, &sink, true)
			budget := 300 * time.Millisecond

			if point == .Before_Send {
				budget = -time.Millisecond
			}

			sync.lock(&f.lock)
			admitted := f.listener.admitted
			sync.unlock(&f.lock)
			started := time.now()
			e2e_exchange(f, pool, request, budget = budget, result = result)
			took := time.since(started)
			testing.expectf(t, result.error == .Deadline, "deadline %v (round %d): %v %q status %d after %v", point, round, result.error, e2e_reason(result), result.status, took)
			testing.expectf(t, took < budget + E2E_PROMPT, "deadline %v (round %d): returned after %v with a budget of %v", point, round, took, budget)

			// Likewise the upload: the deadline can fall before its first read.
			if point == .Mid_Upload && source.at == 0 {
				fmt.eprintfln("deadline mid-upload round %d: the deadline fell before the upload began", round)
			} else if point == .Mid_Upload {
				testing.expectf(t, source.at < source.total, "deadline mid-upload: source at %d", source.at)
			}

			// The 300 ms deadline is meant to fall while the response is
			// read; a loaded host can take longer than that to start it, and
			// the deadline then falls before it (checked above all the same).
			if point == .Mid_Response && sink_state.bytes == 0 {
				fmt.eprintfln("deadline mid-response round %d: the deadline fell before the response began", round)
			} else if point == .Mid_Response {
				testing.expectf(t, sink_state.bytes < 400000 && sink_state.bad_at < 0 && sink_state.finals == 0, "deadline mid-response: sink %d bytes bad at %d finals %d", sink_state.bytes, sink_state.bad_at, sink_state.finals)
			}

			e2e_after_abandon(t, f, pool, result, fmt.tprintf("deadline %v round %d", point, round))
			sync.lock(&f.lock)
			now_admitted := f.listener.admitted
			sync.unlock(&f.lock)
			idle := e2e_cancel_settle(f, pool)
			sync.lock(&f.lock)
			live := f.live
			sync.unlock(&f.lock)
			fmt.eprintfln("deadline %v round %d: connections opened by deadline+next %d, server peers %d (dead %d), handler calls unreleased %d, server request slots %d", point, round, now_admitted - admitted, idle.server_peers, idle.server_dead, live, idle.server_bidi)
			testing.expectf(t, live == 0, "deadline %v round %d: %d handler calls still unreleased on the server", point, round, live)
			testing.expectf(t, idle.server_peers <= 1, "deadline %v round %d: the server still holds %d connections", point, round, idle.server_peers)
		}
	}

	// A deadline that expires before a new lane's handshake finished gives
	// the connection up with H3_REQUEST_CANCELLED (client_deadline_close): a
	// loaded host can take longer than the 300 ms budget to set a lane up.
	// That close is the client's, which the server records as "peer close
	// 268"; any other end is the server's own.
	server_ended := 0

	for death in f.deaths[:f.death_count] {
		if death != "peer close 268" {
			server_ended += 1
		}
	}

	testing.expectf(t, server_ended == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
}
