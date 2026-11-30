package http3

import "shared:async/quic/conn"
import "shared:async/tls"
import "core:testing"
import "core:time"

// A full pool where one lane is already draining because its server sent
// GOAWAY: a request for a new origin waits for that lane and leaves the
// healthy one alone.
@(test)
probe_pool_waits_for_a_server_drained_lane :: proc(t: ^testing.T) {
	pool := new(Pool)
	defer free(pool)
	pool.config.max_lanes = 2
	a := new(Client)
	defer free(a)
	b := new(Client)
	defer free(b)

	for c, i in ([]^Client{a, b}) {
		slot := &pool.slots[i]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], "a.example" if i == 0 else "b.example")
		slot.client = c
	}

	// What client_goaway_frame does when the server's GOAWAY arrives.
	client_begin_shutdown(a)
	testing.expect(t, a.shutdown.local_draining)
	index, reuse := pool_pick(pool, "c.example", 443)
	testing.expect(t, index == -1 && !reuse)
	testing.expect(t, !b.shutdown.local_draining, "the healthy lane was drained while another was already draining")
}

// RFC 9000 10.1: the idle period is max(negotiated, 3 x PTO). A client whose
// RTT estimate is inflated (a loaded machine delays its reads) holds a lane
// alive for 3 x its PTO while the server, with its own smaller PTO, discards
// the connection at the negotiated timeout. A request sent on that lane goes
// to a connection the server no longer has and waits out its budget. A new
// request is not given a lane quiet for the negotiated timeout.
@(test)
probe_pool_does_not_reuse_a_lane_idle_past_the_negotiated_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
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
	request := Client_Request {
		method    = "GET",
		target    = "/fix/300",
		authority = "synthetic.invalid",
	}
	roots := f.roots.roots[:f.roots.count]
	port := e2e_endpoint(f).port

	e2e_exchange(f, pool, request, budget = 3 * time.Second, result = result)

	if !testing.expectf(t, result.error == .None && result.body_len == 300, "first exchange: %v %q", result.error, e2e_reason(result)) {
		return
	}

	testing.expect(t, pool_lookup(pool, "synthetic.invalid", port, request, roots), "a lane just used is found")
	lane: ^Client

	for slot in pool.slots {
		if slot.used && slot.client != nil && !slot.client.dead {
			lane = slot.client
		}
	}

	if !testing.expect(t, lane != nil && lane.adopted, "no adopted lane after the exchange") {
		return
	}

	// An RTT estimate of 300 ms gives a base PTO above 300 ms, so 3 x PTO
	// outlasts the 400 ms the two ends negotiated. The lane has been quiet
	// for 500 ms: past the negotiated timeout, within the PTO floor.
	lane.transport.model.smoothed_rtt = 300
	lane.transport.model.rttvar = 0
	now := transport_now()
	lane.transport.idle.last_activity = now - 500
	timing := conn.timing_stats(&lane.transport, now)

	testing.expectf(t, timing.negotiated_timeout_ms == 400 && timing.effective_timeout_ms > 500 && !timing.expired, "precondition: %v", timing)
	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", port, request, roots), "pool_lookup finds a lane idle past the negotiated timeout")

	index, reuse := pool_pick(pool, "synthetic.invalid", port, roots_identity = tls.quic_roots_identity(roots))

	testing.expectf(t, index >= 0 && !reuse, "pool_pick gave a lane idle past the negotiated timeout: index %d reuse %v (%s)", index, reuse, e2e_lane_timing(pool))

	// The next request opens a fresh lane and is served as its first.
	e2e_exchange(f, pool, request, budget = 3 * time.Second, result = result)
	testing.expectf(t, result.error == .None && result.body_len == 300 && result.requests == 1, "after the stale lane: %v %q request %d", result.error, e2e_reason(result), result.requests)
	testing.expect_value(t, f.listener.admitted, u64(2))
}
