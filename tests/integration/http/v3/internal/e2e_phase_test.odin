package http3

import "core:fmt"
import "shared:async/quic"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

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

		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(peer, slot_at) or_continue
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

E2E_PHASE_GUARD :: 30 * time.Second
E2E_HANG :: 20 * time.Second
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
E2E_HANDLER_SHORT :: 400 * time.Millisecond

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
		testing.expectf(t, result.error == .None && result.status == .OK && result.body_len == 300, "after %s: %v %q status %d body %d", what, result.error, e2e_reason(result), result.status, result.body_len)
		testing.expectf(t, result.handshakes == 1, "after %s: lane replaced (handshakes %d)", what, result.handshakes)
		echoed := e2e_tunnel_run(tunnel, 3000, 3000, false, false, E2E_HANG, position^, position^)
		testing.expectf(t, echoed.error == .None && echoed.received == 3000 && echoed.bad_at < 0, "after %s: tunnel echo %v received %d bad at %d (cancelled %v failed %v)", what, echoed.error, echoed.received, echoed.bad_at, tunnel.stream.cancelled, tunnel.stream.failed)
		position^ += 3000
	}
	sibling(t, f, pool, result, tunnel, &position, "open")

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
			testing.expectf(t, result.error == .Peer_Reset && result.status == .None, "%s: %v %q status %d after %v, want a reset", what, result.error, e2e_reason(result), result.status, took)
			budget := 300 * time.Millisecond if c.size <= 20000 else 2500 * time.Millisecond
			budget_ms := i64(budget / time.Millisecond)
			testing.expectf(t, took >= budget - 20 * time.Millisecond, "%s: ended after %v, budget %v", what, took, budget)
			short_ms := i64(E2E_PHASE_SHORT.body / time.Millisecond)
			testing.expectf(t, seen.seen && seen.left, "%s: body phase seen %v, left %v", what, seen.seen, seen.left)
			testing.expectf(t, seen.until - seen.began <= budget_ms && (c.size <= 20000 || seen.until - seen.began > short_ms), "%s: body phase deadline %d ms after the server saw it, budget %v", what, seen.until - seen.began, budget)
			testing.expectf(t, seen.ended >= seen.until, "%s: body phase left %d ms before its deadline", what, seen.until - seen.ended)
			sync.lock(&f.lock)
			testing.expectf(t, f.calls == before, "%s: the handler ran", what)
			sync.unlock(&f.lock)
		} else {
			testing.expectf(t, result.error == .None && result.status == .OK, "%s: %v %q status %d after %v", what, result.error, e2e_reason(result), result.status, took)
		}

		sibling(t, f, pool, result, tunnel, &position, what)
	}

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
			testing.expectf(t, result.error == .Peer_Reset && result.status == .None, "%s: %v %q status %d after %v, want a reset", what, result.error, e2e_reason(result), result.status, took)
			testing.expectf(t, took >= 380 * time.Millisecond, "%s: ended after %v, budget 400ms", what, took)
		} else {
			testing.expectf(t, result.error == .None && result.status == .OK, "%s: %v %q status %d after %v", what, result.error, e2e_reason(result), result.status, took)
		}

		sibling(t, f, pool, result, tunnel, &position, what)
	}

	for mode in 0 ..< 3 {
		sink_state := e2e_sink()
		sink := Body_Sink {
			data  = &sink_state,
			write = e2e_sink_write,
		}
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

E2E_Backlog_Upload :: struct {
	upload:              E2E_Upload,
	f:                   ^E2E,
	watch:               ^E2E_Phase_Watch,
	lane:                net.Endpoint,
	junk:                int,
	sent:                bool,
	reads_after_reset:   int,
}
e2e_backlog_upload_read :: proc(data: rawptr, dst: []u8) -> (int, bool) {
	b := cast(^E2E_Backlog_Upload)data

	if !b.sent {
		b.sent = true
		sender, sender_error := net.make_unbound_udp_socket(.IP4)
		assert(sender_error == nil)
		defer net.close(sender)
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

@(test)
e2e_phase_reset_reaches_a_lane_behind_queued_datagrams :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)
	config := Live_Config {
		max_request_body = 2 << 20,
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

	if !testing.expectf(t, result.error == .None && result.status == .OK, "warm-up: %v %q", result.error, e2e_reason(result)) {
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
	testing.expectf(t, source.reads_after_reset < 100, "the source was read %d times after the server reset the stream (%v)", source.reads_after_reset, took)

	testing.expectf(t, result.error == .Peer_Reset && result.status == .None, "%v %q status %d after %v (%d read, %d reads after the reset), want a reset", result.error, e2e_reason(result), result.status, took, source.upload.at, source.reads_after_reset)
	testing.expectf(t, seen.seen && seen.left, "body phase seen %v, left %v", seen.seen, seen.left)
	testing.expect(t, calls == before, "the handler ran")
}

E2E_Phase_Stall :: struct {
	armed, stalled: bool,
	stalling:       bool,
	delivered:      bool,
	upload:         E2E_Upload,
	lane:           ^Client,
	phase:          Request_Phase,
	late:           i64,
}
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

e2e_phase_stall_delivered :: proc(data: rawptr) -> bool {
	w := cast(^E2E_Phase_Stall)data
	c := w.lane

	for record in 0 ..< quic.buf_slots(&c.transport) {
		buffer := quic.buf_at(&c.transport, record)^
		if buffer.used && buffer.id == c.want_id && buffer.fin_sent && c.pending_output.n == 0 {
			sync.atomic_store(&w.delivered, true)
		}
	}

	return false
}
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

		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(peer, slot_at) or_continue
			if slot.used && !slot.released && slot.phase == .Body {
				w.stalled = true
				w.phase = slot.phase
				sync.atomic_store(&w.stalling, true)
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

@(test)
e2e_phase_budget_does_not_charge_the_servers_own_stall :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)
	config := Live_Config {
		max_request_body = 2 << 20,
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

	if !testing.expectf(t, result.error == .None && result.status == .OK, "warm-up: %v %q", result.error, e2e_reason(result)) {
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
	testing.expectf(t, result.error == .None && result.status == .OK, "upload delivered before a listener stall %d ms past its %v deadline: %v %q status %d (%d read)", late, phase, result.error, e2e_reason(result), result.status, stall.upload.at)
}
