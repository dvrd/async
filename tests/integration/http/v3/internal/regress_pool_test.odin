package http3

import "shared:async/quic"
import "shared:async/tls"
import "core:testing"
import "core:time"

@(test)
probe_pool_does_not_reuse_a_lane_idle_past_the_negotiated_timeout :: proc(t: ^testing.T) {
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

	e2e_exchange(f, pool, request, result = result)

	if !testing.expectf(t, result.error == .None && result.body_len == 300, "first exchange: %v %q", result.error, e2e_reason(result)) {
		return
	}

	lane: ^Client

	for slot in pool.slots {
		if slot.used && slot.client != nil && !slot.client.dead {
			lane = slot.client
		}
	}

	if !testing.expect(t, lane != nil && lane.adopted, "no adopted lane after the exchange") {
		return
	}

	lane.transport.model.smoothed_rtt = 1 * quic.MICROS
	lane.transport.model.rttvar = 0
	testing.expect(t, pool_lookup(pool, "synthetic.invalid", port, request, roots), "a lane just used is found")

	lane.transport.model.smoothed_rtt = 300 * quic.MICROS
	lane.transport.model.rttvar = 0
	now := transport_now_us()
	lane.transport.idle.last_activity = now - 500 * quic.MICROS
	timing := quic.timing_stats(&lane.transport, now)

	testing.expectf(t, timing.negotiated_timeout_ms == 400 && timing.effective_timeout_ms > 500 && !timing.expired, "precondition: %v", timing)
	testing.expect(t, !pool_lookup(pool, "synthetic.invalid", port, request, roots), "pool_lookup finds a lane idle past the negotiated timeout")

	index, reuse := pool_pick(pool, "synthetic.invalid", port, roots_identity = tls.quic_roots_identity(roots))

	testing.expectf(t, index >= 0 && !reuse, "pool_pick gave a lane idle past the negotiated timeout: index %d reuse %v (%s)", index, reuse, e2e_lane_timing(pool))

	e2e_exchange(f, pool, request, result = result)
	testing.expectf(t, result.error == .None && result.body_len == 300 && result.requests == 1, "after the stale lane: %v %q request %d", result.error, e2e_reason(result), result.requests)
	testing.expect_value(t, f.listener.admitted, u64(2))
}
