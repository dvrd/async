#+build darwin, linux, freebsd, openbsd, netbsd
package async_test

import async ".."
import "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:time"
import "core:thread"

Growth_Allocator :: struct {
	backing:              mem.Allocator,
	calls, fail_on, live: int,
}

growth_allocator_proc :: proc(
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
	state := cast(^Growth_Allocator)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1
		if state.calls == state.fail_on do return nil, .Out_Of_Memory
	}
	result, err := state.backing.procedure(
		state.backing.data,
		mode,
		size,
		alignment,
		old_memory,
		old_size,
		location,
	)
	if err == nil {
		if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && len(result) > 0 {
			state.live += 1
		}
		if mode == .Free && old_memory != nil do state.live -= 1
	}
	return result, err
}

@(test)
growth_allocation_failures_leave_both_capacities_and_queue_intact :: proc(t: ^testing.T) {
	for fail_on in 1 ..= 3 {
		allocator := Growth_Allocator {
			backing = runtime.heap_allocator(),
		}
		r: async.Runtime
		config := async.Config {
			workers       = 1,
			task_capacity = 2,
			io_capacity   = 2,
			allocator     = {growth_allocator_proc, &allocator},
		}
		assert(async.init(&r, config).kind == .None)
		calls := 0
		task := async.Task {
			data = &calls,
			resume = proc(p: rawptr) -> async.Resume_Result {
				(cast(^int)p)^ += 1
				return .Done
			},
		}
		assert(async.spawn(&r, &task).kind == .None)
		allocator.calls = 0
		allocator.fail_on = fail_on
		before := allocator.live
		testing.expect_value(t, async.reserve(&r, {8, 8}).kind, .Allocation_Failed)
		testing.expect_value(t, async.capacity(&r), async.Capacity{2, 2})
		testing.expect_value(t, allocator.live, before)
		allocator.fail_on = 0
		assert(async.reserve(&r, {8, 8}).kind == .None)
		testing.expect_value(t, async.capacity(&r), async.Capacity{8, 8})
		assert(async.reserve(&r, {1, 1}).kind == .None)
		testing.expect_value(t, async.capacity(&r), async.Capacity{8, 8})
		assert(async.start(&r).kind == .None)
		assert(async.wait_idle(&r).kind == .None)
		testing.expect_value(t, calls, 1)
		async.shutdown(&r)
		testing.expect_value(t, async.reserve(&r, {16, 16}).kind, .Stopping)
		assert(async.destroy(&r).kind == .None)
		testing.expect_value(t, allocator.live, 0)
	}
}

Growth_Order :: struct {
	entered, release: sync.Sema,
	order:            [6]int,
	count:            int,
}
Growth_Item :: struct {
	shared: ^Growth_Order,
	id:     int,
}

growth_order_resume :: proc(p: rawptr) -> async.Resume_Result {
	item := cast(^Growth_Item)p
	state := item.shared
	if item.id == 2 {
		sync.post(&state.entered)
		assert(sync.sema_wait_with_timeout(&state.release, 2 * time.Second))
	}
	state.order[state.count] = item.id
	state.count += 1
	return .Done
}

@(test)
growth_preserves_wrapped_queue_order_while_callback_runs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 4}).kind == .None)
	defer async.destroy(&r)
	state: Growth_Order
	items: [6]Growth_Item
	tasks: [6]async.Task
	for &task, i in tasks {
		items[i] = {&state, i}
		task = {
			data   = &items[i],
			resume = growth_order_resume,
		}
	}
	assert(async.start(&r).kind == .None)
	for i in 0 ..< 2 do assert(async.spawn(&r, &tasks[i]).kind == .None)
	assert(async.wait_idle(&r).kind == .None)
	for i in 0 ..< 2 do assert(async.unregister(&r, &tasks[i]).kind == .None)
	assert(async.spawn(&r, &tasks[2]).kind == .None)
	assert(sync.sema_wait_with_timeout(&state.entered, 2 * time.Second))
	// Head now lies near the end of the ring; these three entries wrap it.
	for i in 3 ..< 6 do assert(async.spawn(&r, &tasks[i]).kind == .None)
	testing.expect_value(t, async.reserve(&r, {16, 0}).kind, .None)
	sync.post(&state.release)
	assert(async.wait_idle(&r).kind == .None)
	testing.expect_value(t, state.order, [6]int{0, 1, 2, 3, 4, 5})
}

Growth_Stop :: struct {
    runtime: ^async.Runtime,
    gate: sync.Sema,
}

growth_stop_producer :: proc(state: ^Growth_Stop) {
    assert(sync.sema_wait_with_timeout(&state.gate, 2*time.Second))
    for i in 1 ..= 32 {
        err := async.reserve(state.runtime, {8+i*8, 8+i*8})
        assert(err.kind == .None || err.kind == .Stopping)
    }
}

@(test)
growth_and_shutdown_from_concurrent_producers_complete :: proc(t: ^testing.T) {
    testing.set_fail_timeout(t, 5*time.Second)
    r: async.Runtime
    assert(async.init(&r, {workers=2, task_capacity=8, io_capacity=8}).kind == .None)
    defer async.destroy(&r)
    assert(async.start(&r).kind == .None)
    state := Growth_Stop{runtime=&r}
    producers: [2]^thread.Thread
    for &producer in producers {
        producer = thread.create_and_start_with_poly_data(&state, growth_stop_producer)
        assert(producer != nil)
    }
    stopper := thread.create_and_start_with_poly_data(&state, proc(state: ^Growth_Stop) {
        assert(sync.sema_wait_with_timeout(&state.gate, 2*time.Second))
        async.shutdown(state.runtime)
    })
    assert(stopper != nil)
    for _ in 0 ..< 3 do sync.post(&state.gate)
    for producer in producers do thread.destroy(producer)
    thread.destroy(stopper)
    testing.expect_value(t, async.join(&r).kind, .None)
    testing.expect_value(t, async.reserve(&r, {512,512}).kind, .Stopping)
}
