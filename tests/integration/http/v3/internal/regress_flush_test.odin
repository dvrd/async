package http3

import "core:fmt"
import "core:sync"
import "core:testing"
import "core:time"

@(test)
probe_deadline_cancellation_reaches_the_server :: proc(t: ^testing.T) {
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
	e2e_exchange(f, pool, {method = "GET", target = "/fix/10"}, result = result)
	testing.expect_value(t, result.error, Client_Error.None)

	Holding :: struct {
		f:     ^E2E,
		calls: int,
	}

	for case_ in ([]string{"deadline", "cancel"}) {
		sync.lock(&f.lock)
		base := f.releases
		holding := Holding{f, f.calls}
		sync.unlock(&f.lock)
		request := Client_Request{method = "GET", target = "/wait/120000"}

		if case_ == "cancel" {
			request.cancel = proc(data: rawptr) -> bool {
				h := (^Holding)(data)

				return sync.atomic_load(&h.f.calls) > h.calls
			}
			request.cancel_data = &holding
			e2e_exchange(f, pool, request, result = result)
		} else {
			e2e_exchange(f, pool, request, budget = 10 * time.Second, result = result)
		}

		fmt.printfln("PROBE %s: error=%v dead=%v", case_, result.error, pool.slots[0].client.dead)
		sync.lock(&f.lock)
		called := f.calls - holding.calls
		sync.unlock(&f.lock)
		testing.expectf(t, called == 1, "%s: the handler held the request when the client gave up: %d calls", case_, called)
		after := 0
		gave_up := time.now()

		for time.since(gave_up) < E2E_PROMPT {
			sync.lock(&f.lock)
			after = f.releases - base
			sync.unlock(&f.lock)

			if after == 1 {
				break
			}

			time.sleep(5 * time.Millisecond)
		}

		fmt.printfln("PROBE %s: releases %v after the exchange returned: %d", case_, time.since(gave_up), after)
		testing.expectf(t, after == 1, "%s: the server still runs the handler %v after the client gave up", case_, time.since(gave_up))

		for _ in 0 ..< 5 {
			e2e_pump(pool)
		}

		testing.expectf(t, e2e_wait_read(f), "%s: the server read what the pumps sent", case_)
		sync.lock(&f.lock)
		after = f.releases - base
		sync.unlock(&f.lock)
		fmt.printfln("PROBE %s: releases after the lane was pumped: %d", case_, after)
	}
}
