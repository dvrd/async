package http3

import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:time"

E2E_IDLE_REUSE_TIMEOUT :: 30 * time.Second

e2e_idle_server_forget :: proc(t: ^testing.T, f: ^E2E) -> bool {
	sync.lock(&f.lock)
	for c in f.listener.peers {
		peer := live_of(c)
		if peer != nil && !peer.dead {
			peer.transport.idle.last_activity = transport_now_us() - 120_000 * quic.MICROS
			peer.idle.last_activity = transport_now() - 120_000
			if peer.adopted {
				peer.transport.idle_hold = false
				expired := quic.idle_tick(&peer.transport, transport_now_us())
				assert(expired)
			}

			server_ready_enter(peer)
		}
	}
	sync.unlock(&f.lock)

	until := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	occupied := 1

	for occupied > 0 && time.diff(time.now(), until) > 0 {
		sync.lock(&f.lock)
		occupied = listener_occupied(&f.listener)
		sync.unlock(&f.lock)
		time.sleep(time.Millisecond)
	}

	return testing.expectf(t, occupied == 0, "the server still holds %d connections", occupied)
}

e2e_idle_lane_fresh :: proc(lane: ^Client) {
	lane.transport.idle.last_activity = transport_now_us()
	lane.transport.model.smoothed_rtt = 1 * quic.MICROS
	lane.transport.model.rttvar = 0
}

e2e_idle_lane_expire :: proc(lane: ^Client) {
	lane.transport.idle.last_activity = transport_now_us() - 120_000 * quic.MICROS
}

e2e_idle_reuse_calls :: proc(f: ^E2E) -> int {
	sync.lock(&f.lock)
	defer sync.unlock(&f.lock)

	return f.calls
}

e2e_idle_busy_lane :: proc(pool: ^Pool) -> ^Client {
	for slot in pool.slots {
		c := slot.client

		if slot.used && c != nil && !c.dead && c.request_queued {
			return c
		}
	}

	return nil
}

E2E_Idle_Poll :: struct {
	f:         ^E2E,
	pool:      ^Pool,
	t:         ^testing.T,
	processed: bool,
	expired:   bool,
}

e2e_idle_poll :: proc(data: rawptr) -> bool {
	p := cast(^E2E_Idle_Poll)data
	lane := e2e_idle_busy_lane(p.pool)

	if p.expired || lane == nil || !lane.request_on_wire {
		return false
	}

	if p.processed {
		if e2e_idle_reuse_calls(p.f) < 2 {
			return false
		}

		acknowledged, _ := quic.send_acknowledged(&lane.transport, lane.want_id)

		if !acknowledged {
			return false
		}

		_ = e2e_idle_server_forget(p.t, p.f)
	}

	p.expired = true
	e2e_idle_lane_expire(lane)

	return false
}

E2E_IDLE_REUSE_CONFIG :: Live_Config {
	idle            = {timeout = E2E_IDLE_REUSE_TIMEOUT},
	request_timeout = E2E_EXCHANGE_WAIT,
}

e2e_idle_reuse_first :: proc(t: ^testing.T, f: ^E2E, pool: ^Pool, result: ^Client_Result) -> bool {
	e2e_exchange(f, pool, {method = "GET", target = "/fix/300"}, result = result)

	return testing.expectf(t, result.error == .None && result.body_len == 300, "first: %v %q", result.error, e2e_reason(result))
}

@(test)
e2e_pool_retries_a_request_its_lost_lane_never_delivered :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, E2E_IDLE_REUSE_CONFIG) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	if !e2e_idle_reuse_first(t, f, pool, result) || !e2e_idle_server_forget(t, f) {
		return
	}

	poll := E2E_Idle_Poll {
		f    = f,
		pool = pool,
		t    = t,
	}
	request := Client_Request {
		method      = "GET",
		target      = "/fix/301",
		cancel      = e2e_idle_poll,
		cancel_data = &poll,
	}
	e2e_idle_lane_fresh(pool.slots[0].client)
	e2e_exchange(f, pool, request, result = result)
	testing.expect(t, poll.expired, "the lane never carried the request")
	testing.expectf(t, result.error == .None && result.body_len == 301, "on the lost lane: %v %q", result.error, e2e_reason(result))
	testing.expect(t, result.retried, "the request was not sent again")
	testing.expect_value(t, result.requests, 1)
	testing.expect_value(t, e2e_idle_reuse_calls(f), 2)
	testing.expect_value(t, f.listener.admitted, u64(2))
}

@(test)
e2e_pool_does_not_reuse_a_lane_near_its_idle_timeout :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, E2E_IDLE_REUSE_CONFIG) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	if !e2e_idle_reuse_first(t, f, pool, result) || !e2e_idle_server_forget(t, f) {
		return
	}

	lane := pool.slots[0].client
	timeout_ms := i64(E2E_IDLE_REUSE_TIMEOUT / time.Millisecond)
	lane.transport.idle.last_activity = transport_now_us() - (timeout_ms - 325 + 75) * quic.MICROS
	lane.transport.model.smoothed_rtt = 100 * quic.MICROS
	lane.transport.model.rttvar = 50 * quic.MICROS
	e2e_exchange(f, pool, {method = "GET", target = "/fix/301"}, result = result)
	testing.expectf(t, result.error == .None && result.body_len == 301, "after the quiet: %v %q", result.error, e2e_reason(result))
	testing.expect(t, !result.retried, "the request went to the stale lane first")
	testing.expect_value(t, result.requests, 1)
	testing.expect_value(t, f.listener.admitted, u64(2))
}

@(test)
e2e_pool_does_not_retry_a_request_its_server_processed :: proc(t: ^testing.T) {
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, E2E_IDLE_REUSE_CONFIG) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)

	if !e2e_idle_reuse_first(t, f, pool, result) {
		return
	}

	poll := E2E_Idle_Poll {
		f         = f,
		pool      = pool,
		t         = t,
		processed = true,
	}
	request := Client_Request {
		method      = "GET",
		target      = "/wait/60000",
		cancel      = e2e_idle_poll,
		cancel_data = &poll,
	}
	e2e_idle_lane_fresh(pool.slots[0].client)
	e2e_exchange(f, pool, request, result = result)
	testing.expect(t, poll.expired, "the lane never expired")
	testing.expectf(t, result.error == .Deadline, "on the lost lane: %v %q, want the lane's idle timeout", result.error, e2e_reason(result))
	testing.expect(t, !result.retried, "a request the server processed was sent again")
	testing.expect_value(t, e2e_idle_reuse_calls(f), 2)
}
