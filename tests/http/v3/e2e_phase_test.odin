package http3

import "core:fmt"
import "core:sync"
import "core:testing"
import "core:time"

// The request in its body phase as the server holds it, looked at after every
// listener step: when it was first seen there, the deadline the server gave
// it, and when it left. Only the server can time its reset. The test's upload
// source spins on the client's thread, and the client reads it between the
// datagrams it takes in one at a time, so the server's reset reaches the client
// behind the ACKs already queued in its socket: up to 600 ms after the server
// sent it on time, long enough for the whole upload to have been read.
E2E_Phase_Watch :: struct {
	armed, seen, left:   bool,
	id:                  u64,
	began, until, ended: i64,
}
e2e_phase_watch :: proc(f: ^E2E) {
	w := cast(^E2E_Phase_Watch)f.hook_data

	if w == nil || !w.armed || w.left {
		return
	}

	now := transport_now()

	for peer in f.listener.peers {
		if peer == nil {
			continue
		}

		for &slot in peer.in_streams {
			if !slot.used || slot.released || slot.phase != .Body {
				continue
			}

			if !w.seen {
				w.seen = true
				w.id = slot.id
				w.began = now
				w.until = slot.phase_until
			}

			if slot.id == w.id {
				return
			}
		}
	}

	if w.seen {
		w.left = true
		w.ended = now
	}
}

// Scenario 5: request phases with short budgets. A stream that outlives its
// phase is reset with H3_REQUEST_CANCELLED; the connection, a tunnel on it
// and the next request are untouched.
@(test)
e2e_request_phase_expiry_resets_only_its_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	f := new(E2E)
	defer free(f)
	config := Live_Config {
		max_request_body        = 2 << 20,
		enable_connect_protocol = true,
		request_timeout         = 400 * time.Millisecond,
		request_phases          = {
			enabled              = true,
			header               = 300 * time.Millisecond,
			body                 = 300 * time.Millisecond,
			large_body           = 2500 * time.Millisecond,
			response             = 400 * time.Millisecond,
			connect_accept       = time.Second,
			connect_close        = time.Second,
			large_body_threshold = 20000,
		},
	}

	if !e2e_start(t, f, config) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	result := new(Client_Result)
	defer free(result)
	tunnel := new(Client_Connect)
	defer free(tunnel)
	defer client_connect_abort(tunnel)

	if !testing.expect_value(t, e2e_tunnel_open(f, pool, "/tunnel/echo", tunnel), Client_Error.None) {
		return
	}

	position := 0
	sibling :: proc(t: ^testing.T, f: ^E2E, pool: ^Pool, result: ^Client_Result, tunnel: ^Client_Connect, position: ^int, what: string) {
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, budget = 3 * time.Second, result = result)
		testing.expectf(t, result.error == .None && result.status == 200 && result.body_len == 300, "after %s: %v %q status %d body %d", what, result.error, e2e_reason(result), result.status, result.body_len)
		testing.expectf(t, result.handshakes == 1, "after %s: lane replaced (handshakes %d)", what, result.handshakes)
		echoed := e2e_tunnel_run(tunnel, 3000, 3000, false, false, 3 * time.Second, position^, position^)
		testing.expectf(t, echoed.error == .None && echoed.received == 3000 && echoed.bad_at < 0, "after %s: tunnel echo %v received %d bad at %d (cancelled %v failed %v)", what, echoed.error, echoed.received, echoed.bad_at, tunnel.stream.cancelled, tunnel.stream.failed)
		position^ += 3000
	}
	sibling(t, f, pool, result, tunnel, &position, "open")

	// Uploads: body budget 300 ms up to 20000 octets, 2500 ms above.
	Upload_Case :: struct {
		size:   int,
		delay:  time.Duration,
		expire: bool,
	}

	watch: E2E_Phase_Watch
	sync.lock(&f.lock)
	f.hook = e2e_phase_watch
	f.hook_data = &watch
	sync.unlock(&f.lock)
	defer {
		sync.lock(&f.lock)
		f.hook = nil
		f.hook_data = nil
		sync.unlock(&f.lock)
	}

	for c in ([?]Upload_Case{{10000, 0, false}, {10000, 40 * time.Millisecond, true}, {100000, 0, false}, {100000, 30 * time.Millisecond, true}}) {
		source := E2E_Upload {
			total    = c.size,
			fail_at  = -1,
			short_at = -1,
			delay    = c.delay,
		}
		upload := Upload_Source {
			data           = &source,
			read           = e2e_upload_read,
			content_length = i64(c.size),
		}
		sync.lock(&f.lock)
		before := f.calls
		watch = {armed = true}
		sync.unlock(&f.lock)
		started := time.now()
		e2e_exchange(f, pool, {method = "POST", target = "/sum", upload = &upload}, budget = 6 * time.Second, result = result)
		took := time.since(started)
		sync.lock(&f.lock)
		seen := watch
		watch.armed = false
		sync.unlock(&f.lock)
		what := fmt.tprintf("upload of %d at %v per KiB", c.size, c.delay)

		if c.expire {
			testing.expectf(t, result.error == .Peer_Reset && result.status == 0, "%s: %v %q status %d after %v, want a reset", what, result.error, e2e_reason(result), result.status, took)
			budget := 300 * time.Millisecond if c.size <= 20000 else 2500 * time.Millisecond
			budget_ms := i64(budget / time.Millisecond)
			// The client sees the reset no earlier than the budget; how much later
			// depends on its own socket backlog (see E2E_Phase_Watch).
			testing.expectf(t, took >= budget - 20 * time.Millisecond, "%s: ended after %v, budget %v", what, took, budget)
			// The deadline is the body budget the request's length chose (the
			// phase began within the step before the watch saw it), and the
			// server ends the phase at it.
			testing.expectf(t, seen.seen && seen.left, "%s: body phase seen %v, left %v", what, seen.seen, seen.left)
			testing.expectf(t, seen.until - seen.began > budget_ms / 2 && seen.until - seen.began <= budget_ms, "%s: body phase deadline %d ms after the server saw it, budget %v", what, seen.until - seen.began, budget)
			testing.expectf(t, seen.ended >= seen.until && seen.ended < seen.until + 400, "%s: body phase left %d ms after its deadline", what, seen.ended - seen.until)
			sync.lock(&f.lock)
			testing.expectf(t, f.calls == before, "%s: the handler ran", what)
			sync.unlock(&f.lock)
		} else {
			testing.expectf(t, result.error == .None && result.status == 200, "%s: %v %q status %d after %v", what, result.error, e2e_reason(result), result.status, took)
		}

		sibling(t, f, pool, result, tunnel, &position, what)
	}

	// Handler: request_timeout of 400 ms from the complete request.
	for wait in ([?]int{100, 1500}) {
		started := time.now()
		e2e_exchange(f, pool, {method = "GET", target = fmt.tprintf("/wait/%d", wait)}, budget = 6 * time.Second, result = result)
		took := time.since(started)
		what := fmt.tprintf("handler of %d ms", wait)

		if wait > 400 {
			testing.expectf(t, result.error == .Peer_Reset && result.status == 0, "%s: %v %q status %d after %v, want a reset", what, result.error, e2e_reason(result), result.status, took)
			// The reset must come from the 400 ms budget, not from the handler's 1500 ms wait.
			testing.expectf(t, took >= 380 * time.Millisecond && took < 1500 * time.Millisecond, "%s: ended after %v, budget 400ms", what, took)
		} else {
			testing.expectf(t, result.error == .None && result.status == 200, "%s: %v %q status %d after %v", what, result.error, e2e_reason(result), result.status, took)
		}

		sibling(t, f, pool, result, tunnel, &position, what)
	}

	// Response: 400 ms in total, slow producer and slow reader.
	for mode in 0 ..< 3 {
		sink_state := e2e_sink()
		sink := Body_Sink {
			data  = &sink_state,
			write = e2e_sink_write,
		}
		// Small enough to fit the response budget with the whole suite running
		// beside it: loopback throughput here is a few hundred KiB a second.
		target := "/slow/6000/5"
		what := "quick producer"
		expire := false

		switch mode {
		case 1:
			target = "/slow/30000/60"
			what = "slow producer"
			expire = true
		case 2:
			target = "/fix/900000"
			what = "slow reader"
			expire = true
			sink_state.stall_until = time.time_add(time.now(), 1200 * time.Millisecond)
		}

		sync.lock(&f.lock)
		drops := f.drops
		sync.unlock(&f.lock)
		started := time.now()
		e2e_exchange(f, pool, {method = "GET", target = target, body_sink = &sink, max_response_bytes = 1 << 20}, budget = 6 * time.Second, result = result)
		took := time.since(started)

		if expire {
			testing.expectf(t, result.error == .Peer_Reset, "%s: %v %q status %d after %v (%d bytes), want a reset", what, result.error, e2e_reason(result), result.status, took, sink_state.bytes)
			testing.expectf(t, sink_state.finals == 0 && sink_state.bad_at < 0, "%s: sink finals %d bad at %d", what, sink_state.finals, sink_state.bad_at)
		} else {
			testing.expectf(t, result.error == .None && sink_state.bytes == 6000 && sink_state.bad_at < 0, "%s: %v %q %d bytes after %v", what, result.error, e2e_reason(result), sink_state.bytes, took)
		}

		sibling(t, f, pool, result, tunnel, &position, what)

		if mode < 2 {
			sync.lock(&f.lock)
			testing.expectf(t, f.drops == drops + 1, "%s: producer dropped %d times", what, f.drops - drops)
			sync.unlock(&f.lock)
		}
	}

	testing.expect(t, !tunnel.stream.cancelled && !tunnel.stream.failed && tunnel.owner != nil)
	finished := e2e_tunnel_run(tunnel, 0, 0, true, true, 3 * time.Second)
	testing.expectf(t, finished.error == .None && finished.ended, "tunnel close: %v ended %v", finished.error, finished.ended)
	client_connect_detach(tunnel)
	e2e_expect_idle(t, f, pool, "after phases")
	testing.expect_value(t, f.listener.admitted, u64(1))
	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
	testing.expect_value(t, f.tunnel_drops, 1)
}
