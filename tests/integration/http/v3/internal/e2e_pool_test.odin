package http3

import "shared:async/tls"
import "shared:async/quic"
import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:time"

// Scenario 7a: more origins than lanes. Every request is served; a lane is
// given up for the new origin with a graceful close the server sees.
@(test)
e2e_more_origins_than_lanes :: proc(t: ^testing.T) {
	servers: [5]^E2E

	for &f in servers {
		f = new(E2E)

		if !e2e_start(t, f) {
			return
		}
	}

	defer for f in servers {
		e2e_stop(f)
		free(f)
	}

	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 2}, context.allocator) == .None)
	result := new(Client_Result)
	defer free(result)
	slowest: time.Duration
	// Round-robin, then pairs (a lane should be reused within a pair), then random-ish.
	order := [?]int{0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 0, 2, 0, 2, 0, 2, 4, 1, 4, 1, 3, 3, 0, 4, 2, 1}
	requests: [5]int

	for index, step in order {
		f := servers[index]
		started := time.now()
		e2e_exchange(f, pool, {method = "GET", target = fmt.tprintf("/fix/%d", 300 + index)}, result = result)
		took := time.since(started)
		slowest = max(slowest, took)
		requests[index] += 1

		if !testing.expectf(t, result.error == .None && result.status == 200 && result.body_len == 300 + index, "step %d origin %d: %v %q status %d body %d after %v", step, index, result.error, e2e_reason(result), result.status, result.body_len, took) {
			break
		}

		used, _ := e2e_lanes(pool)
		testing.expectf(t, used <= 2, "step %d: %d lanes in use with max_lanes 2", step, used)
	}

	fmt.eprintfln("more origins than lanes: slowest exchange %v", slowest)
	// An origin without a lane takes one from an idle origin at once; it
	// does not wait for the servers' idle timeout (30 s by default) to free
	// one. Half that timeout tells the two apart on any host: under load an
	// exchange here took up to about a second.
	testing.expectf(t, slowest < 15 * time.Second, "an exchange waited %v for a lane", slowest)
	// Repeats of one origin reuse its lane.
	testing.expectf(t, servers[0].listener.admitted < u64(requests[0]), "origin 0: %d connections for %d requests", servers[0].listener.admitted, requests[0])
	// The lanes given up close gracefully; the servers see it when their
	// threads next read, which a loaded host delays.
	settle_until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for time.diff(time.now(), settle_until) > 0 {
		settled_held, settled := 0, true

		for f in servers {
			sync.lock(&f.lock)

			for peer in f.listener.peers {
				if peer != nil && !peer.dead && peer.transport.phase != .Draining && peer.transport.phase != .Closed {
					settled_held += 1
				}
			}

			settled &= f.live == 0 && f.graceful_closes > 0
			sync.unlock(&f.lock)
		}

		if settled && settled_held <= 2 {
			break
		}

		time.sleep(5 * time.Millisecond)
	}

	held := 0

	for f, index in servers {
		sync.lock(&f.lock)
		open := 0

		for peer in f.listener.peers {
			if peer != nil && !peer.dead && peer.transport.phase != .Draining && peer.transport.phase != .Closed {
				open += 1
			}
		}

		held += open
		testing.expectf(t, f.calls == requests[index], "origin %d: %d handler calls for %d requests", index, f.calls, requests[index])
		testing.expectf(t, f.live == 0, "origin %d: %d handler calls unreleased", index, f.live)
		testing.expectf(t, f.death_count == 0, "origin %d ended a connection: %v", index, f.deaths[:f.death_count])
		testing.expectf(t, f.graceful_closes > 0, "origin %d never saw a lane given up gracefully", index)
		sync.unlock(&f.lock)
	}

	testing.expectf(t, held <= 2, "the servers still hold %d open connections for a pool of 2 lanes", held)
}

// pool_maintain does not wait on a blocking pool's idle lanes: it serves them
// only while they drain. A pump that waited out the 40 ms receive timeout on
// every idle lane made each pass of a waiting admission that much slower, and
// the lane a new origin waits for closed later than its server's own close.
@(test)
pool_maintain_does_not_wait_on_an_idle_blocking_lane :: proc(t: ^testing.T) {
	servers: [2]^E2E

	for &f in servers {
		f = new(E2E)

		if !e2e_start(t, f) {
			return
		}
	}

	defer for f in servers {
		e2e_stop(f)
		free(f)
	}

	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 2}, context.allocator) == .None)
	testing.expect(t, !pool.config.nonblocking, "the pool blocks")
	result := new(Client_Result)
	defer free(result)

	for f, index in servers {
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
		testing.expectf(t, result.error == .None && result.body_len == 300, "origin %d: %v %q", index, result.error, e2e_reason(result))
	}

	used, _ := e2e_lanes(pool)
	testing.expect_value(t, used, 2)
	passes :: 10
	started := time.tick_now()

	for _ in 0 ..< passes {
		testing.expect_value(t, pool_maintain(pool, time.time_add(time.now(), time.Second)), Client_Error.None)
	}

	took := time.tick_since(started)
	// Two lanes waiting out 40 ms each would take 800 ms over ten passes.
	testing.expectf(t, took < 200 * time.Millisecond, "%d passes over two idle lanes took %v", passes, took)
	testing.expect(t, e2e_live_lane(pool) != nil, "the lanes stayed open")
}

// Scenario 7b: the server closed the pooled connection on its idle timeout.
@(test)
e2e_lane_is_replaced_after_the_server_idle_timeout :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {idle = {timeout = 400 * time.Millisecond}}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	// Connections the server admitted: two a round, and one more for each
	// round whose second request could not be served within the idle timeout.
	want_admitted := u64(0)

	for round in 0 ..< 7 {
		first_began := time.now()
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
		testing.expectf(t, result.error == .None && result.body_len == 300, "round %d first: %v %q", round, result.error, e2e_reason(result))
		// Within the timeout the lane is reused, unless the pool counts it as
		// stale: quiet for the negotiated timeout less a PTO
		// (client_idle_stale), which an RTT estimate inflated by a loaded
		// host can bring under 100 ms. Reuse is required only when the
		// second exchange ended inside that window as it stood before the
		// request, counted from the first exchange's start: a loaded host
		// can take longer between the check and the pool's own choice. A
		// lane reused after the server let it go loses no request: the pool
		// sends it again on a new lane.
		time.sleep(100 * time.Millisecond)
		lane := e2e_live_lane(pool)
		window := time.Duration(0)

		if lane != nil && !client_idle_stale(lane, transport_now()) {
			pto_ms := quic.recovery_base_pto(&lane.transport.model) / quic.MICROS
			window = time.Duration(400 - pto_ms) * time.Millisecond
		}

		e2e_exchange(f, pool, {method = "GET", target = "/fix/301"}, result = result)
		testing.expectf(t, result.error == .None && result.body_len == 301, "round %d second: %v %q", round, result.error, e2e_reason(result))
		gap := time.since(first_began)

		if gap < window && !result.retried {
			testing.expectf(t, result.requests == 2, "round %d reuse within the idle timeout (%v after the first began, window %v): requests %d", round, gap, window, result.requests)
		} else if result.requests != 2 {
			fmt.eprintfln("round %d: the second request went to a new lane (%v after the first began, window %v, retried %v)", round, gap, window, result.retried)
		}

		want_admitted += 2 if result.requests == 2 else 3
		// The server's idle period stretches with its RTT estimate (RFC 9000
		// 10.1: max(negotiated, 3 x PTO)), so wait the negotiated timeout out
		// first, then poll until the server lets go.
		time.sleep(900 * time.Millisecond)
		waited := time.now()
		occupied := 0

		for {
			sync.lock(&f.lock)
			occupied = listener_occupied(&f.listener)
			sync.unlock(&f.lock)

			if occupied == 0 || time.since(waited) >= E2E_EXCHANGE_WAIT {
				break
			}

			time.sleep(25 * time.Millisecond)
		}

		fmt.eprintfln("round %d: the server let go %v after the minimum wait", round, time.since(waited))
		testing.expectf(t, occupied == 0, "round %d: the server still holds %d connections %v after its idle timeout", round, occupied, E2E_EXCHANGE_WAIT)
		// How the client saw its lane when it chose one for the next request.
		timing := e2e_lane_timing(pool)
		fmt.eprintfln("round %d before the request: %s", round, lane)
		started := time.now()
		e2e_exchange(f, pool, {method = "GET", target = "/fix/302"}, result = result)
		testing.expectf(t, result.error == .None && result.body_len == 302, "round %d after the idle timeout: %v %q after %v; %s", round, result.error, e2e_reason(result), time.since(started), lane)
		testing.expectf(t, result.requests == 1, "round %d after the idle timeout: served as request %d of its lane; %s", round, result.requests, lane)
		time.sleep(900 * time.Millisecond)
		used, alive := e2e_lanes(pool)
		fmt.eprintfln("round %d: pool slots used %d, clients not dead %d", round, used, alive)
	}

	testing.expect_value(t, f.listener.admitted, want_admitted)
	// A lane the server let go stays in the pool until the client's own idle
	// period, max(negotiated, 3 x PTO), runs out: with an RTT estimate that a
	// loaded host inflated, that is well after the server's (1500 ms against
	// 400 ms measured). It goes then. A dead lane's slot stays marked used
	// until a request takes it, so the live lanes are counted.
	alive := 0
	lanes_until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for {
		_ = pool_maintain(pool, time.time_add(time.now(), 50 * time.Millisecond))
		_, alive = e2e_lanes(pool)

		if alive <= 1 || time.diff(time.now(), lanes_until) <= 0 {
			break
		}

		time.sleep(25 * time.Millisecond)
	}

	testing.expectf(t, alive <= 1, "%d live lanes for one origin", alive)
}

// The pool's first live lane, or nil.
e2e_live_lane :: proc(pool: ^Pool) -> ^Client {
	for slot in pool.slots {
		if slot.used && slot.client != nil && !slot.client.dead {
			return slot.client
		}
	}

	return nil
}

// The pool's first live lane as the client sees its idle lifetime: the base
// PTO and RTT estimate behind it, the idle period they give (RFC 9000 10.1:
// max(negotiated, 3 x PTO)), the negotiated and peer timeouts, and how long
// the lane has been quiet.
e2e_lane_timing :: proc(pool: ^Pool) -> string {
	for slot in pool.slots {
		c := slot.client

		if !slot.used || c == nil || c.dead || !c.adopted {
			continue
		}

		now := transport_now_us()
		timing := quic.timing_stats(&c.transport, now)
		model := &c.transport.model

		return fmt.tprintf(
			"lane: base PTO %d ms (smoothed_rtt %d us, rttvar %d us, max_ack_delay %d us), idle period %d ms, negotiated %d ms, peer idle %d ms, quiet for %d ms",
			timing.base_pto_ms,
			model.smoothed_rtt,
			model.rttvar,
			model.max_ack_delay,
			timing.effective_timeout_ms,
			timing.negotiated_timeout_ms,
			c.peer_idle_ms,
			(now - c.transport.idle.last_activity) / quic.MICROS,
		)
	}

	return "no live lane"
}

// Scenario 7c: the server restarts on the same port. The pooled lane is
// stale; the pool must come back without the caller closing it.
@(test)
e2e_lane_is_replaced_after_a_server_restart :: proc(t: ^testing.T) {
	f := new(E2E)

	if !e2e_start(t, f) {
		free(f)
		return
	}

	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
	testing.expect(t, result.error == .None && result.body_len == 300)
	port := f.port
	e2e_stop(f)
	free(f)
	f = new(E2E)
	defer free(f)

	// The restart reuses the released port, which is the point: a stale lane
	// to the same endpoint. Another process may take it between the stop and
	// the start: that is the host's doing, so the test skips, and fails
	// under CI like a missing interop tool.
	taken, probe_error := net.make_bound_udp_socket(net.IP4_Loopback, port)
	if probe_error != nil {
		if interop_strict() {
			testing.expectf(t, false, "the released port %d was taken: %v", port, probe_error)
		} else {
			log.warnf("Skipping: the released port was taken: %d, %v", port, probe_error)
		}

		return
	}
	net.close(taken)

	if !e2e_start(t, f, {endpoint = {port = port}}) {
		return
	}

	defer e2e_stop(f)
	testing.expect_value(t, f.port, port)
	attempts := 0
	started := time.now()

	for attempts < 20 {
		attempts += 1
		attempt := time.now()
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
		fmt.eprintfln("after restart, attempt %d: %v %q after %v", attempts, result.error, e2e_reason(result), time.since(attempt))

		if result.error == .None {
			break
		}
	}

	testing.expectf(t, result.error == .None && result.body_len == 300, "after a restart: %v %q", result.error, e2e_reason(result))
	testing.expectf(t, attempts <= 2, "the pool needed %d attempts (%v) to leave a stale lane", attempts, time.since(started))
}

e2e_early_policy :: proc(data: rawptr, request: ^Server_Request) -> bool {
	return request.method == "GET"
}

// How long one exchange of the resumption scenario, or the wait for its
// ticket, may take: a hang guard. A loaded host delays both ends enough that
// a handshake flight goes unacknowledged past its probe timeout; the
// spurious PTO is answered and the exchange goes on. At load 215-300, 36 of
// 100 runs of the 30000-byte early POST took such a PTO and the slowest
// exchange took 0.94 s; a full `task test` at load 165, with the host far
// slower still, saw one exceed the former 4 s.
E2E_RESUMPTION_WAIT :: 30 * time.Second

// Scenario 7d: resumption through the session cache on a second connection,
// with the request sent as early data.
@(test)
e2e_resumption_and_early_data_across_two_connections :: proc(t: ^testing.T) {
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	assert(tls.anti_replay_init(&replay) == nil)
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		replay  = &replay,
		max_age = 10 * time.Second,
	}
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {tickets = &tickets, early_request_policy = e2e_early_policy, max_request_body = 1 << 20}) {
		return
	}

	defer e2e_stop(f)
	cache: tls.Session_Cache
	defer tls.session_cache_clear(&cache)
	result := new(Client_Result)
	defer free(result)
	first := new(Pool)
	defer free(first)
	e2e_exchange(f, first, {method = "GET", target = "/fix/300", session_cache = &cache, early_data = true}, budget = E2E_RESUMPTION_WAIT, result = result)
	testing.expectf(t, result.error == .None && result.body_len == 300, "first connection: %v %q", result.error, e2e_reason(result))
	testing.expect(t, !result.resumed && !result.early_sent && !result.early_accepted, "the first connection claims resumption")
	// The ticket follows the handshake.
	until := time.time_add(time.now(), E2E_RESUMPTION_WAIT)

	for tls.session_cache_lookup(&cache, "synthetic.invalid", time.now()) == nil && time.diff(time.now(), until) > 0 {
		e2e_pump(first)
		time.sleep(2 * time.Millisecond)
	}

	session := tls.session_cache_lookup(&cache, "synthetic.invalid", time.now())

	if !testing.expect(t, session != nil, "no session reached the cache") {
		pool_close(first)
		return
	}

	fmt.eprintfln("session: usable %v quic %v saw_early_data %v", session.usable, session.is_quic, session.saw_early_data)
	pool_close(first)
	data := make([]u8, 30000)
	defer delete(data)
	e2e_fill(data, 0, 9)

	Case :: struct {
		method:     string,
		size:       int,
		early:      bool,
		want_early: bool,
	}

	for c, index in ([?]Case{{"GET", 0, true, true}, {"GET", 0, false, false}, {"POST", 30000, true, false}, {"GET", 0, true, true}}) {
		pool := new(Pool)
		sync.lock(&f.lock)
		early_before := f.early_calls
		sync.unlock(&f.lock)
		request := Client_Request {
			method        = c.method,
			target        = "/fix/5000/200/t" if c.method == "GET" else "/sum",
			session_cache = &cache,
			early_data    = c.early,
			body          = data[:c.size],
		}
		e2e_exchange(f, pool, request, budget = E2E_RESUMPTION_WAIT, result = result)
		what := fmt.tprintf("resumed connection %d (%s, early %v)", index, c.method, c.early)
		ok := testing.expectf(t, result.error == .None && result.status == 200, "%s: %v %q status %d", what, result.error, e2e_reason(result), result.status)

		if ok && c.method == "GET" {
			bad := -1

			for v, i in result.body[:result.body_len] {
				if v != e2e_byte(i) && bad < 0 {
					bad = i
				}
			}

			testing.expectf(t, result.body_len == 5000 && bad < 0 && result.trailer_count == 2, "%s: body %d bad at %d trailers %d", what, result.body_len, bad, result.trailer_count)
		} else if ok {
			e2e_upload_check(t, result, what, c.size, e2e_sum(data[:c.size]))
		}

		testing.expectf(t, result.resumed, "%s: not resumed", what)
		sync.lock(&f.lock)
		early_calls := f.early_calls - early_before
		sync.unlock(&f.lock)
		fmt.eprintfln("%s: resumed %v early_sent %v early_accepted %v, handler saw early %d", what, result.resumed, result.early_sent, result.early_accepted, early_calls)

		if c.want_early {
			testing.expectf(t, result.early_sent && result.early_accepted, "%s: early_sent %v early_accepted %v", what, result.early_sent, result.early_accepted)
		}

		if !c.early {
			testing.expectf(t, !result.early_sent, "%s: sent as early data without being asked", what)
		}

		// The lane carries on after its early request.
		e2e_exchange(f, pool, {method = "POST", target = "/sum", body = data[:2000], session_cache = &cache}, budget = E2E_RESUMPTION_WAIT, result = result)
		e2e_upload_check(t, result, what, 2000, e2e_sum(data[:2000]))
		testing.expectf(t, result.requests == 2 && result.handshakes == 1, "%s: follow-up was request %d, handshakes %d", what, result.requests, result.handshakes)
		e2e_expect_idle(t, f, pool, what)

		// A newer ticket may arrive; let it.
		for _ in 0 ..< 20 {
			e2e_pump(pool)
			time.sleep(2 * time.Millisecond)
		}

		pool_close(pool)
		free(pool)
	}

	testing.expectf(t, f.death_count == 0, "the server ended a connection: %v", f.deaths[:f.death_count])
}

// What the thread of pool_exchange_request_fits_a_small_thread_stack runs.
Small_Stack_Run :: struct {
	ctx:    runtime.Context,
	f:      ^E2E,
	pool:   ^Pool,
	result: ^Client_Result,
}

// A thread stack of 1 MiB, twice macOS's default for a secondary thread.
// An exchange needs some 720 KiB at the default optimisation level: the
// caller's copy of the result and pool_exchange_request's own (about 210 KiB
// each, the result is returned by value) and some 300 KiB for the QUIC and
// TLS frames below client_exchange.
SMALL_STACK_BYTES :: 1024 * 1024

// pool_exchange_request runs on a thread with a 1 MiB stack, a new lane and
// then a reused one, at the default optimisation level. A Client_Result is
// some 210 KiB: when client_exchange returned one by value, each call site
// left a copy in its caller's frame below -o:speed, and pool_exchange_request
// with client_exchange and client_result took about 1.25 MiB of stack before
// any QUIC frame, so the thread overflowed its stack. The address sanitizer
// grows every frame, so the test does not run under it.
@(test)
pool_exchange_request_fits_a_small_thread_stack :: proc(t: ^testing.T) {
	when .Address in ODIN_SANITIZER_FLAGS {
		return
	}

	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {}, context.allocator) == .None)
	result := new(Client_Result)
	defer free(result)
	run := Small_Stack_Run {
		ctx    = context,
		f      = f,
		pool   = pool,
		result = result,
	}
	attributes: posix.pthread_attr_t
	assert(posix.pthread_attr_init(&attributes) == .NONE)
	defer posix.pthread_attr_destroy(&attributes)
	assert(posix.pthread_attr_setstacksize(&attributes, SMALL_STACK_BYTES) == .NONE)

	for step in 0 ..< 2 {
		thread: posix.pthread_t
		created := posix.pthread_create(&thread, &attributes, proc "c" (data: rawptr) -> rawptr {
			run := cast(^Small_Stack_Run)data
			context = run.ctx
			e2e_exchange(run.f, run.pool, {method = "GET", target = "/fix/300"}, result = run.result)
			return nil
		}, &run)
		assert(created == .NONE)
		assert(posix.pthread_join(thread, nil) == .NONE)
		testing.expectf(t, result.error == .None && result.status == 200 && result.body_len == 300, "step %d: %v %q status %d body %d", step, result.error, e2e_reason(result), result.status, result.body_len)
	}

	testing.expectf(t, result.requests == 2, "the second exchange reused the lane: %d requests on it", result.requests)
}

// A listener holding quiet connections visits only those that a datagram, a
// mark or a due timer touched: exchanges on one of eight connections visit
// that one, not all eight, on each service pass. Before, every pass walked
// every connection (the ready set, Server.ready).
@(test)
listener_services_only_the_connections_touched :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f) {
		return
	}

	defer e2e_stop(f)
	pools: [8]^Pool
	result := new(Client_Result)
	defer free(result)

	for &pool in pools {
		pool = new(Pool)
		e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)
		testing.expectf(t, result.error == .None && result.body_len == 300, "%v %q", result.error, e2e_reason(result))
	}

	defer for pool in pools {
		pool_close(pool)
		free(pool)
	}

	// The connections settle: their acknowledgments are exchanged and every
	// one is quiet.
	time.sleep(300 * time.Millisecond)
	sync.lock(&f.lock)
	passes, visits := f.listener.passes, f.listener.visits
	sync.unlock(&f.lock)

	for _ in 0 ..< 5 {
		e2e_exchange(f, pools[0], {method = "GET", target = "/fix/300"}, result = result)
		testing.expectf(t, result.error == .None && result.body_len == 300, "%v %q", result.error, e2e_reason(result))
	}

	sync.lock(&f.lock)
	passes = f.listener.passes - passes
	visits = f.listener.visits - visits
	sync.unlock(&f.lock)
	// A pass visits the busy connection, and now and then one whose timer
	// came due; walking all eight would make it 8.
	testing.expectf(t, passes > 0 && visits < 3 * passes, "%d visits in %d passes over 8 connections", visits, passes)
}

// Fails every allocation and resize once refuse is set.
Ready_Gate :: struct {
	backing: mem.Allocator,
	refuse:  bool,
	refused: int,
}

ready_gate_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	gate := cast(^Ready_Gate)data

	if gate.refuse && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
		gate.refused += 1
		return nil, .Out_Of_Memory
	}

	return gate.backing.procedure(gate.backing.data, mode, size, alignment, old_memory, old_size, location)
}

// A listener's schedule (the ready queue, the due heap and the serial map)
// grows with its table, never at listen for its capacity: a listener that
// may hold 1 << 20 connections holds about what one of 32 does. Before, all
// three were sized for every slot at listen, some 100 MiB for 1 << 20. Once
// the table grew, they take a connection in every slot and the due heap any
// number of pushes with every allocation refused: a refused growth would
// lose a connection's entry for good.
@(test)
listener_schedule_grows_with_the_table :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	held: [2]i64

	for capacity, i in ([2]int{32, MAX_LISTENER_CONNECTIONS}) {
		tracker: mem.Tracking_Allocator
		mem.tracking_allocator_init(&tracker, context.allocator)
		defer mem.tracking_allocator_destroy(&tracker)
		s := new(Server)
		defer free(s)
		s.config = listener_config_default()
		s.config.endpoint = {net.IP4_Loopback, 0}
		s.config.max_connections = capacity
		s.config.get_certificate = h3_test_get_certificate
		s.config.get_certificate_user = store
		_, listening := listener_listen_with(s, mem.tracking_allocator(&tracker))
		assert(listening)
		held[i] = tracker.current_memory_allocated
		listener_close(s)
	}

	testing.expectf(t, held[1] - held[0] < 64 * 1024, "listening for 1 << 20 holds %d bytes more than for 32", held[1] - held[0])

	gate := Ready_Gate{ backing = context.allocator }
	s := new(Server)
	defer free(s)
	s.config = listener_config_default()
	s.config.endpoint = {net.IP4_Loopback, 0}
	s.config.max_connections = 1000
	s.config.get_certificate = h3_test_get_certificate
	s.config.get_certificate_user = store
	s.config.on_request = e2e_handler
	_, listening := listener_listen_with(s, mem.Allocator{ ready_gate_proc, &gate })
	if !testing.expect(t, listening, "the listener began") {
		return
	}

	lives: [40]^Live
	{
		context.allocator = mem.Allocator{ ready_gate_proc, &gate }

		for &p in lives {
			p = new(Live)
			p.conn.user = p
			p.conn.scid[0] = u8(len(s.peers) + 1)
			listener_place(s, p)
		}
	}

	defer for p in lives {
		free(p)
	}

	gate.refuse = true

	for i in 0 ..< s.ln.table_size {
		_, error := map_insert(&s.by_serial, u64(1000 + i), i)
		testing.expectf(t, error == nil, "slot %d: %v", i, error)
	}

	// Every connection out of the ready set and back, again and again: each
	// keeps one entry, at its place.
	for round in 0 ..< 3 * server_due_bound(s.ln.table_size) {
		p := lives[round % len(lives)]
		p.next_due_us = i64((round * 7919) % 1000)

		if p.due_at != 0 {
			server_ready_enter(p)
		}

		server_due_push(s, p)

		if !testing.expectf(t, s.due[p.due_at - 1].index == p.conn.index, "push %d kept its entry", round) {
			break
		}
	}

	for q in lives {
		server_ready_enter(q)
	}

	testing.expect_value(t, len(s.due), 0)

	testing.expect_value(t, gate.refused, 0)
	gate.refuse = false

	for q in lives {
		quic.listener_slot_leave(&s.ln, q.conn.index)
	}

	listener_close(s)
}

// listener_listen on context.allocator set to allocator.
listener_listen_with :: proc(s: ^Server, allocator: mem.Allocator) -> (int, bool) {
	context.allocator = allocator
	return listener_listen(s)
}
