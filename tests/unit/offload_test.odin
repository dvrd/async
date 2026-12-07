package async

import "core:mem"
import "core:sync"
import "core:testing"
import "core:time"

import "shared:async/budget"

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

	testing.expect_value(t, offload_allocate_storage(&p, {workers = 2, capacity = 3}), nil)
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

Binding_Counters :: struct {
	ran, dropped: int,
}

// A job whose charged allocator (budget.Binding) cannot be created is
// refused at submission with the cause, Allocation_Failed here, and never
// enters the queue: its lease is given back, the work stays the caller's
// and drop never runs. Before, the pool queued it, skipped its function and
// reported Failed as if the function had run. With an allocator the binding
// is created at submission and waits in the slot for the worker.
@(test)
submit_refuses_a_job_whose_binding_cannot_be_created :: proc(t: ^testing.T) {
	scope, se := budget.create_root({bytes = 1 << 20, jobs = 2})
	assert(se == .None)
	defer budget.release_scope(&scope)
	// A pool as offload_init_scoped leaves it, without its threads.
	p := Offload_Pool {
		_allocator = context.allocator,
		_epoch     = 1,
	}
	p._self = &p
	assert(offload_allocate_storage(&p, {workers = 1, capacity = 2}) == nil)
	defer offload_free_storage(&p)
	for i in 0 ..< len(p._slots) {
		p._free[i] = len(p._slots) - 1 - i
	}
	p._free_count = len(p._slots)
	counters: Binding_Counters
	work := Offload_Work {
		data = &counters,
		run = proc(data: rawptr, ctx: Offload_Work_Context) -> bool {
			(cast(^Binding_Counters)data).ran += 1
			return true
		},
		drop = proc(data: rawptr) {(cast(^Binding_Counters)data).dropped += 1},
	}

	p._allocator = mem.nil_allocator()
	handle, error := offload_submit_scoped(&p, &work, nil, {}, scope)
	p._allocator = context.allocator
	testing.expect_value(t, error, Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect_value(t, handle, Offload_Handle{})
	testing.expect(t, work.run != nil && work.data == &counters, "the work stays the caller's")
	testing.expect(t, counters.ran == 0 && counters.dropped == 0)
	stats := offload_stats(&p)
	testing.expect(t, stats.queued == 0 && stats.retained == 0 && stats.accepted == 0, "the job never entered the queue")
	testing.expect_value(t, p._free_count, 2)
	usage, _ := budget.snapshot(scope)
	testing.expect(t, usage.used.jobs == 0 && usage.used.queued == 0, "the lease was given back")

	handle, error = offload_submit_scoped(&p, &work, nil, {}, scope)
	testing.expect_value(t, error, nil)
	testing.expect(t, work.run == nil, "the work is the pool's")
	slot := &p._slots[handle._index]
	testing.expect(t, budget.allocator(slot.binding).procedure != nil, "the binding waits in the slot")
	usage, _ = budget.snapshot(scope)
	testing.expect_value(t, usage.used.jobs, u64(1))

	// Give the handle back and take the job as a worker would.
	testing.expect_value(t, offload_release(&handle), nil)
	sync.lock(&p._mu)
	index := p._ready[p._head]
	p._head = (p._head + 1) % len(p._ready)
	p._count -= 1
	p._running += 1
	generation := slot.generation
	offload_resource_phase(slot, .Running)
	binding := slot.binding
	slot.binding = {}
	sync.unlock(&p._mu)
	budget.binding_release(&binding)
	offload_finish_work(&p, index, generation, false)
	testing.expect(t, counters.ran == 0 && counters.dropped == 1)
	usage, _ = budget.snapshot(scope)
	testing.expect_value(t, usage.used, budget.Usage{})
	testing.expect_value(t, p._free_count, 2)
}

offload_idle_run :: proc(_: rawptr, _: Offload_Work_Context) -> bool {
	return true
}

offload_blocked_run :: proc(data: rawptr, _: Offload_Work_Context) -> bool {
	gate := cast(^sync.Sema)data
	sync.wait(gate)
	return true
}

@(test)
offload_submit_after_deadline_is_a_timeout :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	work := Offload_Work {
		run = offload_idle_run,
	}

	_, error := offload_submit(&p, &work, nil, time.tick_now())
	testing.expect_value(t, error, Error(.Deadline_Exceeded))
	testing.expect(t, is_timeout(error))
	offload_shutdown(&p)
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_submit_when_full_is_capacity :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	gate: sync.Sema
	holding := Offload_Work {
		data = &gate,
		run  = offload_blocked_run,
		drop = proc(_: rawptr) {},
	}

	handle, error := offload_submit(&p, &holding)
	testing.expect_value(t, error, nil)

	second := Offload_Work {
		run = offload_idle_run,
	}

	_, error = offload_submit(&p, &second)
	testing.expect_value(t, error, Error(.Capacity))
	testing.expect(t, second.run != nil, "the refused work stays the caller's")
	sync.post(&gate)
	testing.expect_value(t, offload_release(&handle), nil)
	offload_shutdown(&p)
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_calls_on_a_stale_handle_are_not_initialized :: proc(t: ^testing.T) {
	zero: Offload_Handle
	_, polled := offload_poll({})
	testing.expect_value(t, polled, Error(.Not_Initialized))
	testing.expect_value(t, offload_cancel({}), Error(.Not_Initialized))
	testing.expect_value(t, offload_release(&zero), Error(.Not_Initialized))
}

@(test)
offload_join_and_destroy_out_of_order_are_wrong_phase :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	testing.expect_value(t, offload_join(&p), Error(.Wrong_Phase))
	offload_shutdown(&p)
	testing.expect_value(t, offload_destroy(&p), Error(.Wrong_Phase))
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_submit_after_shutdown_is_handle_closed :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	offload_shutdown(&p)
	work := Offload_Work {
		run = offload_idle_run,
	}

	_, error := offload_submit(&p, &work)
	testing.expect_value(t, error, Error(.Handle_Closed))
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}

@(test)
offload_init_refuses_a_live_pool_and_a_nil_pool :: proc(t: ^testing.T) {
	p: Offload_Pool
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), nil)
	testing.expect_value(t, offload_init(&p, {workers = 1, capacity = 1}), Error(General_Error.Already_Initialized))
	testing.expect_value(t, offload_init(nil, {workers = 1, capacity = 1}), Error(General_Error.Invalid_Config))
	offload_shutdown(&p)
	testing.expect_value(t, offload_join(&p), nil)
	testing.expect_value(t, offload_destroy(&p), nil)
}
