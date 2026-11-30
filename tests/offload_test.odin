package async

import "core:testing"
import "core:time"

@(test)
expired_ignores_absent_deadlines_and_compares_monotonic_ticks :: proc(t: ^testing.T) {
	now := time.tick_now()
	testing.expect(t, !offload_expired({}))
	testing.expect(t, offload_expired(now))
	testing.expect(t, offload_expired(time.tick_add(now, -time.Second)))
	testing.expect(t, !offload_expired(time.tick_add(now, time.Hour)))
}

@(test)
lookup_accepts_only_the_live_leased_generation_of_its_pool_epoch :: proc(t: ^testing.T) {
	slots := [2]Offload_Slot{{}, {generation = 7, live = true, leased = true}}
	p := Offload_Pool {
		_epoch = 3,
		_slots = slots[:],
	}

	handle := Offload_Handle {
		_pool       = &p,
		_epoch      = 3,
		_generation = 7,
		_index      = 1,
	}

	slot, found := offload_lookup_locked(handle)
	testing.expect(t, found)
	testing.expect_value(t, slot, &slots[1])

	stale := handle
	stale._epoch = 2
	slot, found = offload_lookup_locked(stale)
	testing.expect(t, !found)
	testing.expect_value(t, slot, nil)

	stale = handle
	stale._generation = 0
	_, found = offload_lookup_locked(stale)
	testing.expect(t, !found)

	for index in ([]int{-1, 2}) {
		stale = handle
		stale._index = index
		slot, found = offload_lookup_locked(stale)
		testing.expect(t, !found)
		testing.expect_value(t, slot, nil)
	}

	stale = handle
	stale._generation = 6
	_, found = offload_lookup_locked(stale)
	testing.expect(t, !found)

	slots[1].leased = false
	_, found = offload_lookup_locked(handle)
	testing.expect(t, !found)

	slots[1].leased = true
	slots[1].live = false
	_, found = offload_lookup_locked(handle)
	testing.expect(t, !found)
}

@(test)
storage_matches_the_configured_workers_and_capacity :: proc(t: ^testing.T) {
	p := Offload_Pool {
		_allocator = context.allocator,
	}

	testing.expect_value(t, offload_allocate_storage(&p, {workers = 2, capacity = 3}), Offload_Error.None)
	testing.expect_value(t, len(p._threads), 2)
	testing.expect_value(t, len(p._slots), 3)
	testing.expect_value(t, len(p._ready), 3)
	testing.expect_value(t, len(p._free), 3)
	offload_free_storage(&p)
}

@(test)
blocking_is_allowed_outside_runtime_and_pool_threads :: proc(t: ^testing.T) {
	testing.expect(t, !offload_blocking_forbidden())
}
