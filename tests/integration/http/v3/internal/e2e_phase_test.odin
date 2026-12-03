package http3

import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

// The request in its body phase as the server holds it, looked at after every
// listener step: when it was first seen there, the deadline the server gave
// it, and when it left. Only the server can time its reset. The test's upload
// source spins on the client's thread, and the client reads it between turns
// that take in what its socket holds, so the client sees the reset a turn or
// so after the server sent it on time, later under load.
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

	for c in f.listener.peers {
		peer := live_of(c)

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

// A budget no request of this file comes near unless nothing progresses: the
// phases a request is not meant to outlive get it, so how fast a loaded host
// runs the client, the handler or the listener is never what is tested.
@(private = "file")
E2E_PHASE_GUARD :: 30 * time.Second
// How long an exchange or tunnel step may take before the test calls it hung.
// Nothing here is meant to come near it; it is no bound on latency.
@(private = "file")
E2E_HANG :: 20 * time.Second
// The short budgets, each given to the one request meant to outlive it.
@(private = "file")
E2E_PHASE_SHORT :: Request_Phase_Policy {
	enabled              = true,
	header               = 300 * time.Millisecond,
	body                 = 300 * time.Millisecond,
	large_body           = 2500 * time.Millisecond,
	response             = 400 * time.Millisecond,
	connect_accept       = time.Second,
	connect_close        = time.Second,
	large_body_threshold = 20000,
}
@(private = "file")
E2E_HANDLER_SHORT :: 400 * time.Millisecond

// The budgets of the listener's connections from their next request on.
// Each phase reads its budget from the connection's config when it begins.
@(private = "file")
e2e_phase_budgets :: proc(f: ^E2E, phases: Request_Phase_Policy, request_timeout: time.Duration) {
	sync.lock(&f.lock)
	defer sync.unlock(&f.lock)

	for c in f.listener.peers {
		if peer := live_of(c); peer != nil {
			peer.config.request_phases = phases
			peer.config.request_timeout = request_timeout
		}
	}
}

@(private = "file")
e2e_phase_guard :: proc() -> Request_Phase_Policy {
	return {
		enabled              = true,
		header               = E2E_PHASE_GUARD,
		body                 = E2E_PHASE_GUARD,
		large_body           = E2E_PHASE_GUARD,
		response             = E2E_PHASE_GUARD,
		connect_accept       = E2E_PHASE_GUARD,
		connect_close        = E2E_PHASE_GUARD,
		large_body_threshold = 20000,
	}
}

// Scenario 5: request phases with short budgets. A stream that outlives its
// phase is reset with H3_REQUEST_CANCELLED; the connection, a tunnel on it
// and the next request are untouched. Only the request meant to outlive a
// budget runs under the short one: a request meant to fit it runs under
// E2E_PHASE_GUARD, since a fixed small budget proves nothing about a peer
// that keeps making progress and loses to scheduling on a loaded host.
@(test)
e2e_request_phase_expiry_resets_only_its_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	f := new(E2E)
	defer free(f)
	config := Live_Config {
		max_request_body        = 2 << 20,
		enable_connect_protocol = true,
		request_timeout         = E2E_PHASE_GUARD,
		request_phases          = e2e_phase_guard(),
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

	if !testing.expect_value(t, e2e_tunnel_open(f, pool, "/tunnel/echo", tunnel, E2E_HANG), Client_Error.None) {
		return
	}

	position := 0
	sibling :: proc(t: ^testing.T, f: ^E2E, pool: ^Pool, result: ^Client_Result, tunnel: ^Client_Connect, position: ^int, what: string) {
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, budget = E2E_HANG, result = result)
		testing.expectf(t, result.error == .None && result.status == 200 && result.body_len == 300, "after %s: %v %q status %d body %d", what, result.error, e2e_reason(result), result.status, result.body_len)
		testing.expectf(t, result.handshakes == 1, "after %s: lane replaced (handshakes %d)", what, result.handshakes)
		echoed := e2e_tunnel_run(tunnel, 3000, 3000, false, false, E2E_HANG, position^, position^)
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
		if c.expire {
			e2e_phase_budgets(f, E2E_PHASE_SHORT, E2E_PHASE_GUARD)
		}

		sync.lock(&f.lock)
		before := f.calls
		watch = {armed = true}
		sync.unlock(&f.lock)
		started := time.now()
		e2e_exchange(f, pool, {method = "POST", target = "/sum", upload = &upload}, budget = E2E_HANG, result = result)
		took := time.since(started)
		sync.lock(&f.lock)
		seen := watch
		watch.armed = false
		sync.unlock(&f.lock)
		e2e_phase_budgets(f, e2e_phase_guard(), E2E_PHASE_GUARD)
		what := fmt.tprintf("upload of %d at %v per KiB", c.size, c.delay)

		if c.expire {
			testing.expectf(t, result.error == .Peer_Reset && result.status == 0, "%s: %v %q status %d after %v, want a reset", what, result.error, e2e_reason(result), result.status, took)
			budget := 300 * time.Millisecond if c.size <= 20000 else 2500 * time.Millisecond
			budget_ms := i64(budget / time.Millisecond)
			// The client sees the reset no earlier than the budget; how much later
			// depends on its own socket backlog (see E2E_Phase_Watch).
			testing.expectf(t, took >= budget - 20 * time.Millisecond, "%s: ended after %v, budget %v", what, took, budget)
			// The deadline is the body budget the request's length chose: the
			// phase began within the step before the watch saw it, so no later
			// than the budget, and for a long body later than the short budget
			// would end. The server ends the phase at it, never before.
			short_ms := i64(E2E_PHASE_SHORT.body / time.Millisecond)
			testing.expectf(t, seen.seen && seen.left, "%s: body phase seen %v, left %v", what, seen.seen, seen.left)
			testing.expectf(t, seen.until - seen.began <= budget_ms && (c.size <= 20000 || seen.until - seen.began > short_ms), "%s: body phase deadline %d ms after the server saw it, budget %v", what, seen.until - seen.began, budget)
			testing.expectf(t, seen.ended >= seen.until, "%s: body phase left %d ms before its deadline", what, seen.until - seen.ended)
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
		if wait > 400 {
			e2e_phase_budgets(f, e2e_phase_guard(), E2E_HANDLER_SHORT)
		}

		started := time.now()
		e2e_exchange(f, pool, {method = "GET", target = fmt.tprintf("/wait/%d", wait)}, budget = E2E_HANG, result = result)
		took := time.since(started)
		e2e_phase_budgets(f, e2e_phase_guard(), E2E_PHASE_GUARD)
		what := fmt.tprintf("handler of %d ms", wait)

		if wait > 400 {
			// A reset, not the handler's answer after its 1500 ms wait: the
			// 400 ms budget ended it, and not before it ran out.
			testing.expectf(t, result.error == .Peer_Reset && result.status == 0, "%s: %v %q status %d after %v, want a reset", what, result.error, e2e_reason(result), result.status, took)
			testing.expectf(t, took >= 380 * time.Millisecond, "%s: ended after %v, budget 400ms", what, took)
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
		// The quick producer runs under E2E_PHASE_GUARD; the slow producer and
		// the slow reader each under the 400 ms response budget.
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

		if expire {
			e2e_phase_budgets(f, E2E_PHASE_SHORT, E2E_PHASE_GUARD)
		}

		sync.lock(&f.lock)
		drops := f.drops
		sync.unlock(&f.lock)
		started := time.now()
		e2e_exchange(f, pool, {method = "GET", target = target, body_sink = &sink, max_response_bytes = 1 << 20}, budget = E2E_HANG, result = result)
		took := time.since(started)
		e2e_phase_budgets(f, e2e_phase_guard(), E2E_PHASE_GUARD)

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
	finished := e2e_tunnel_run(tunnel, 0, 0, true, true, E2E_HANG)
	testing.expectf(t, finished.error == .None && finished.ended, "tunnel close: %v ended %v", finished.error, finished.ended)
	client_connect_detach(tunnel)
	e2e_expect_idle(t, f, pool, "after phases")
	testing.expect_value(t, f.listener.admitted, u64(1))
	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
	testing.expect_value(t, f.tunnel_drops, 1)
}

// An upload source that fills the lane's socket on its first read: datagrams
// the lane must take in, and drop, before it reaches whatever the server sends
// after them. Its later reads are counted once the server left the body phase.
@(private = "file")
E2E_Backlog_Upload :: struct {
	upload:              E2E_Upload,
	f:                   ^E2E,
	watch:               ^E2E_Phase_Watch,
	lane:                net.Endpoint,
	junk:                int,
	sent:                bool,
	reads_after_reset:   int,
}
@(private = "file")
e2e_backlog_upload_read :: proc(data: rawptr, dst: []u8) -> (int, bool) {
	b := cast(^E2E_Backlog_Upload)data

	if !b.sent {
		b.sent = true
		sender, sender_error := net.make_unbound_udp_socket(.IP4)
		assert(sender_error == nil)
		defer net.close(sender)
		// A short-header packet for a connection ID the lane never issued.
		datagram: [64]u8
		datagram[0] = 0x40

		for _ in 0 ..< b.junk {
			_, send_error := net.send_udp(sender, datagram[:], b.lane)
			assert(send_error == nil)
		}
	}

	sync.lock(&b.f.lock)
	if b.watch.left {
		b.reads_after_reset += 1
	}
	sync.unlock(&b.f.lock)

	return e2e_upload_read(&b.upload, dst)
}

// A lane whose upload source blocks on every read takes in every datagram
// queued in its socket on each turn, not one: with one per turn, datagrams
// that arrive faster than the source gives chunks (the server's ACKs, under
// load) pile up, and the server's reset waits behind them while the upload
// goes on, until the request's own deadline.
@(test)
e2e_phase_reset_reaches_a_lane_behind_queued_datagrams :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)
	config := Live_Config {
		max_request_body = 2 << 20,
		// Only the body budget is short: the request is meant to outlive it.
		request_timeout  = E2E_PHASE_GUARD,
		request_phases   = {
			enabled              = true,
			header               = E2E_PHASE_GUARD,
			body                 = 300 * time.Millisecond,
			large_body           = 300 * time.Millisecond,
			response             = E2E_PHASE_GUARD,
			connect_accept       = E2E_PHASE_GUARD,
			connect_close        = E2E_PHASE_GUARD,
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
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, budget = E2E_HANG, result = result)

	if !testing.expectf(t, result.error == .None && result.status == 200, "warm-up: %v %q", result.error, e2e_reason(result)) {
		return
	}

	lane: ^Client

	for &slot in pool.slots {
		if slot.client != nil && !slot.client.dead {
			lane = slot.client
		}
	}

	if !testing.expect(t, lane != nil, "no lane after the warm-up") {
		return
	}

	local, endpoint_error := net.bound_endpoint(lane.socket)
	assert(endpoint_error == nil)
	local.address = net.IP4_Loopback
	watch: E2E_Phase_Watch
	sync.lock(&f.lock)
	f.hook = e2e_phase_watch
	f.hook_data = &watch
	watch = {armed = true}
	before := f.calls
	sync.unlock(&f.lock)
	defer {
		sync.lock(&f.lock)
		f.hook = nil
		f.hook_data = nil
		sync.unlock(&f.lock)
	}

	// 1 MiB at 20 ms a read is far longer than the 300 ms body budget. A lane
	// that takes one datagram a turn reads the source at least once a turn,
	// so at least once for each of the 600 queued datagrams before it reaches
	// a reset queued behind them; a lane that takes in what its socket holds
	// on every turn drains them in about 20 turns, long before the reset. The
	// test counts reads, not time: the deadline is a hang guard only.
	source := new(E2E_Backlog_Upload)
	defer free(source)
	source^ = {
		upload = {total = 1 << 20, fail_at = -1, short_at = -1, delay = 20 * time.Millisecond},
		f      = f,
		watch  = &watch,
		lane   = local,
		junk   = 600,
	}
	upload := Upload_Source {
		data           = source,
		read           = e2e_backlog_upload_read,
		content_length = 1 << 20,
	}
	started := time.now()
	e2e_exchange(f, pool, {method = "POST", target = "/sum", upload = &upload}, budget = E2E_HANG, result = result)
	took := time.since(started)
	sync.lock(&f.lock)
	seen := watch
	watch.armed = false
	calls := f.calls
	sync.unlock(&f.lock)
	// A few turns at most once the reset was sent; a lane that took one
	// datagram a turn read the source once or more for each of the hundreds
	// of junk datagrams still queued ahead of it.
	testing.expectf(t, source.reads_after_reset < 100, "the source was read %d times after the server reset the stream (%v)", source.reads_after_reset, took)

	testing.expectf(t, result.error == .Peer_Reset && result.status == 0, "%v %q status %d after %v (%d read, %d reads after the reset), want a reset", result.error, e2e_reason(result), result.status, took, source.upload.at, source.reads_after_reset)
	testing.expectf(t, seen.seen && seen.left, "body phase seen %v, left %v", seen.seen, seen.left)
	testing.expect(t, calls == before, "the handler ran")
}

// Stalls the listener's thread once, as a loaded host does, as soon as a
// request is in its body phase, until the client has sent all of it
// (delivered, set on the client's thread) and the phase's deadline has
// passed: the request's datagrams wait in the listener's socket meanwhile.
@(private = "file")
E2E_Phase_Stall :: struct {
	armed, stalled: bool,
	// atomic: the listener is stalling, and the client sent all of its request.
	stalling:       bool,
	delivered:      bool,
	upload:         E2E_Upload,
	lane:           ^Client,
	phase:          Request_Phase,
	late:           i64,
}
// The upload: its first chunk goes out with the request's head, and the rest
// only once the listener took them in and stalls in the body phase, so the
// rest waits in the listener's socket whatever the host's scheduling.
@(private = "file")
e2e_phase_stall_read :: proc(data: rawptr, dst: []u8) -> (int, bool) {
	w := cast(^E2E_Phase_Stall)data

	if w.upload.at > 0 {
		guard := time.tick_add(time.tick_now(), 10 * time.Second)

		for !sync.atomic_load(&w.stalling) && time.tick_diff(time.tick_now(), guard) > 0 {
			time.sleep(time.Millisecond)
		}
	}

	return e2e_upload_read(&w.upload, dst)
}

// The client's cancel hook, run on its thread every turn: the request's FIN
// went into a packet and no datagram waits to be sent, so on loopback every
// octet of the request is in the listener's socket.
@(private = "file")
e2e_phase_stall_delivered :: proc(data: rawptr) -> bool {
	w := cast(^E2E_Phase_Stall)data
	c := w.lane

	for buffer in c.transport.bufs {
		if buffer.used && buffer.id == c.want_id && buffer.fin_sent && c.pending_output.n == 0 {
			sync.atomic_store(&w.delivered, true)
		}
	}

	return false
}
@(private = "file")
e2e_phase_stall :: proc(f: ^E2E) {
	w := cast(^E2E_Phase_Stall)f.hook_data

	if w == nil || !w.armed || w.stalled {
		return
	}

	for c in f.listener.peers {
		peer := live_of(c)

		if peer == nil {
			continue
		}

		for &slot in peer.in_streams {
			if slot.used && !slot.released && slot.phase == .Body {
				w.stalled = true
				w.phase = slot.phase
				sync.atomic_store(&w.stalling, true)
				// A hang guard: the client is not waited for past it.
				guard := time.tick_add(time.tick_now(), 10 * time.Second)

				for !sync.atomic_load(&w.delivered) || transport_now() <= slot.phase_until {
					if time.tick_diff(time.tick_now(), guard) <= 0 {
						break
					}

					time.sleep(2 * time.Millisecond)
				}

				w.late = transport_now() - slot.phase_until
				return
			}
		}
	}
}

// A phase budget bounds the peer, not the server: a request whose octets were
// all in the listener's socket is served, even when the listener's thread was
// not scheduled to take them in until after its phase's deadline.
@(test)
e2e_phase_budget_does_not_charge_the_servers_own_stall :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)
	config := Live_Config {
		max_request_body = 2 << 20,
		// Only the body budget is short: the stall outlasts it.
		request_timeout  = E2E_PHASE_GUARD,
		request_phases   = {
			enabled              = true,
			header               = E2E_PHASE_GUARD,
			body                 = 300 * time.Millisecond,
			large_body           = 300 * time.Millisecond,
			response             = E2E_PHASE_GUARD,
			connect_accept       = E2E_PHASE_GUARD,
			connect_close        = E2E_PHASE_GUARD,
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
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, budget = E2E_HANG, result = result)

	if !testing.expectf(t, result.error == .None && result.status == 200, "warm-up: %v %q", result.error, e2e_reason(result)) {
		return
	}

	lane: ^Client

	for &slot in pool.slots {
		if slot.client != nil && !slot.client.dead {
			lane = slot.client
		}
	}

	if !testing.expect(t, lane != nil, "no lane after the warm-up") {
		return
	}

	stall := new(E2E_Phase_Stall)
	defer free(stall)
	stall^ = {
		armed  = true,
		lane   = lane,
		upload = {total = 4000, fail_at = -1, short_at = -1, chunk = 1000},
	}
	sync.lock(&f.lock)
	f.hook = e2e_phase_stall
	f.hook_data = stall
	sync.unlock(&f.lock)
	defer {
		sync.lock(&f.lock)
		f.hook = nil
		f.hook_data = nil
		sync.unlock(&f.lock)
	}

	// Small enough to go out whole in the first congestion window: with the
	// listener stalled no ACK comes back, and a larger upload waits for one.
	upload := Upload_Source {
		data           = stall,
		read           = e2e_phase_stall_read,
		content_length = 4000,
	}
	e2e_exchange(f, pool, {method = "POST", target = "/sum", upload = &upload, cancel = e2e_phase_stall_delivered, cancel_data = stall}, budget = E2E_HANG, result = result)
	sync.lock(&f.lock)
	stalled, phase, late := stall.stalled, stall.phase, stall.late
	sync.unlock(&f.lock)

	testing.expectf(t, stalled && sync.atomic_load(&stall.delivered) && late > 0, "the listener never stalled past its deadline with the request delivered (stalled %v, delivered %v, %d ms past)", stalled, sync.atomic_load(&stall.delivered), late)
	testing.expectf(t, result.error == .None && result.status == 200, "upload delivered before a listener stall %d ms past its %v deadline: %v %q status %d (%d read)", late, phase, result.error, e2e_reason(result), result.status, stall.upload.at)
}
