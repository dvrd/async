package http3

import "core:fmt"
import "core:sync"
import "core:testing"
import "core:time"

// A request that runs out of time on an established lane is cancelled at the
// server when the exchange returns, not when the lane is next used.
@(test)
probe_deadline_cancellation_reaches_the_server :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	f := new(E2E)
	defer free(f)

	if !e2e_start(t, f, {}) {
		return
	}

	defer e2e_stop(f)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	result := new(Client_Result)
	defer free(result)
	e2e_exchange(f, pool, {method = "GET", target = "/fix/10"}, budget = 5 * time.Second, result = result)
	testing.expect_value(t, result.error, Client_Error.None)

	for case_ in ([]string{"deadline", "cancel"}) {
		sync.lock(&f.lock)
		base := f.releases
		sync.unlock(&f.lock)
		request := Client_Request{method = "GET", target = "/wait/8000"}
		started := time.tick_now()

		if case_ == "cancel" {
			request.cancel = proc(data: rawptr) -> bool {
				return time.tick_since((^time.Tick)(data)^) > 300 * time.Millisecond
			}
			request.cancel_data = &started
			e2e_exchange(f, pool, request, budget = 5 * time.Second, result = result)
		} else {
			e2e_exchange(f, pool, request, budget = 300 * time.Millisecond, result = result)
		}

		fmt.printfln("PROBE %s: error=%v dead=%v", case_, result.error, pool.slots[0].client.dead)
		time.sleep(1000 * time.Millisecond)
		sync.lock(&f.lock)
		after := f.releases - base
		sync.unlock(&f.lock)
		fmt.printfln("PROBE %s: releases 1s after the exchange returned: %d", case_, after)
		testing.expectf(t, after == 1, "%s: the server still runs the handler 1s after the client gave up", case_)

		for _ in 0 ..< 5 {
			e2e_pump(pool)
		}

		time.sleep(200 * time.Millisecond)
		sync.lock(&f.lock)
		after = f.releases - base
		sync.unlock(&f.lock)
		fmt.printfln("PROBE %s: releases after the lane was pumped: %d", case_, after)
	}
}
