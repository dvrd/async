package async_runtime

import "base:intrinsics"
import "core:bytes"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import rt "base:runtime"

@(test)
measured_reserve_reports_actual_copies_and_coherent_occupancy :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 4, io_capacity = 4}) == nil)
	tasks: [2]Task

	for &task in tasks {
		task.resume = proc(_: rawptr) -> Resume_Result {return .Done}
		assert(register(&r, &task) == nil)
	}

	assert(wake(&r, &tasks[0]) && wake(&r, &tasks[1]))
	before, error := runtime_snapshot(&r)
	testing.expect(
		t,
		error == nil &&
		before.task_capacity == 4 &&
		before.io_capacity == 4 &&
		before.registered_tasks == 2 &&
		before.ready_tasks == 2 &&
		before.running_callbacks == 0 &&
		before.retiring_tasks == 0 &&
		before.io_reserved == 0 &&
		before.workers_configured == 2,
	)
	failure, metrics := reserve_measured(&r, {tasks = 8, io = 8})
	testing.expect(
		t,
		failure == nil &&
		metrics.changed &&
		metrics.before == Capacity{4, 4} &&
		metrics.after == Capacity{8, 8},
	)
	testing.expect_value(t, metrics.copied_ready_bytes, u64(2 * size_of(^Task)))
	testing.expect_value(t, metrics.copied_io_bytes, u64(4 * size_of(Waiter)))
	testing.expect_value(t, metrics.copied_free_index_bytes, u64(4 * size_of(int)))
	testing.expect(t, metrics.initialized_io_slots == 4 && metrics.initialized_free_indices == 4)
	testing.expect(t, metrics.both_locked_ns >= metrics.allocation_ns + metrics.copy_commit_ns + metrics.free_ns)
	testing.expect(t, metrics.total_ns >= metrics.reactor_wait_ns + metrics.scheduler_wait_ns + metrics.both_locked_ns)
	after, _ := runtime_snapshot(&r)
	testing.expect(
		t,
		after.registered_tasks == 2 &&
		after.ready_tasks == 2 &&
		after.io_capacity == 8 &&
		after.bookkeeping_storage_bytes > before.bookkeeping_storage_bytes,
	)
	// One task on each worker, still queued there after the move.
	testing.expect(t, r.scheduler.workers[0].ready[0] == &tasks[0] && r.scheduler.workers[1].ready[0] == &tasks[1])
	no_growth_error, no_growth := reserve_measured(&r, {tasks = 8, io = 8})
	testing.expect(
		t,
		no_growth_error == nil &&
		!no_growth.changed &&
		no_growth.copied_ready_bytes == 0 &&
		no_growth.copied_io_bytes == 0 &&
		no_growth.copied_free_index_bytes == 0 &&
		no_growth.initialized_io_slots == 0 &&
		no_growth.initialized_free_indices == 0,
	)
	assert(destroy(&r) == nil)
}

@(test)
reserve_grows_the_timer_heap_so_every_task_can_sleep :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
	defer destroy(&r)
	tasks: [8]Task
	base := reactor_now(&r.reactors[0]) + i64(time.Hour)
	offsets := [?]i64{8, 1, 5, 2, 7, 3, 6, 4}

	for &task, i in tasks[:2] {
		task.io_head = -1
		assert(reactor_sleep(&r.reactors[0], &task, base + offsets[i]) == .Pending)
	}
	assert(reserve(&r, {tasks = 8, io = 1}) == nil)
	testing.expect_value(t, len(r.reactors[0].timer_heap), 8)

	for &task, i in tasks[2:] {
		task.io_head = -1
		assert(reactor_sleep(&r.reactors[0], &task, base + offsets[i + 2]) == .Pending)
	}
	testing.expect_value(t, r.reactors[0].timer_count, 8)

	for offset in i64(1) ..= 8 {
		sync.lock(&r.reactors[0].mu)
		soonest := r.reactors[0].timer_heap[0]
		remove_timer_locked(&r.reactors[0], soonest)
		sync.unlock(&r.reactors[0].mu)
		testing.expect_value(t, soonest.timer_deadline, base + offset)
	}
}

Metrics_Test_Allocator :: struct {
	backing:                       mem.Allocator,
	runtime:                       ^Runtime,
	armed:                         bool,
	calls, fail_at, locked_checks: int,
	locks_held:                    bool,
}
metrics_test_allocate :: proc(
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
	p := cast(^Metrics_Test_Allocator)data
	if p.armed && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Free && old_memory != nil) {
		reactor_free := sync.try_lock(&p.runtime.reactors[0].mu)

		if reactor_free {
			sync.unlock(&p.runtime.reactors[0].mu)
		}

		scheduler_free := sync.try_lock(&p.runtime.scheduler.mu)

		if scheduler_free {
			sync.unlock(&p.runtime.scheduler.mu)
		}

		p.locked_checks += 1
		p.locks_held = p.locks_held && !reactor_free && !scheduler_free

		if mode == .Alloc || mode == .Alloc_Non_Zeroed {
			p.calls += 1

			if p.calls == p.fail_at {
				return nil, .Out_Of_Memory
			}
		}

		time.sleep(time.Millisecond)
	}
	return p.backing.procedure(p.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
measured_growth_includes_locked_allocator_and_free_work_and_atomic_failure :: proc(t: ^testing.T) {
	for fail_at in 0 ..= 4 {
		r: Runtime
		p := Metrics_Test_Allocator {
			backing    = context.allocator,
			runtime    = &r,
			fail_at    = fail_at,
			locks_held = true,
		}

		assert(
			init(&r, {workers = 1, task_capacity = 4, io_capacity = 4, allocator = {metrics_test_allocate, &p}}) ==
			nil,
		)
		p.armed = true
		error, metrics := reserve_measured(&r, {tasks = 8, io = 8})
		p.armed = false
		testing.expect(t, p.locked_checks > 0 && p.locks_held)

		if fail_at == 0 {
			testing.expect(t, error == nil && metrics.changed)
			testing.expect(
				t,
				metrics.allocation_ns >= 4 * i64(time.Millisecond) && metrics.free_ns >= 4 * i64(time.Millisecond),
			)
		} else {
			testing.expect(t, error == .Out_Of_Memory && !metrics.changed && metrics.before == metrics.after)
			testing.expect(
				t,
				capacity(&r) == Capacity{4, 4} && metrics.copied_io_bytes == 0 && metrics.copied_ready_bytes == 0,
			)
		}

		assert(destroy(&r) == nil)
	}
}

@(test)
reserve_measurement_invalid_and_uninitialized_inputs_do_not_publish_fake_growth :: proc(t: ^testing.T) {
	r: Runtime
	_, snapshot_error := runtime_snapshot(nil)
	testing.expect_value(t, snapshot_error, .Invalid_Config)
	_, snapshot_error = runtime_snapshot(&r)
	testing.expect_value(t, snapshot_error, .Not_Initialized)
	error, metrics := reserve_measured(&r, {tasks = 4, io = 4})
	testing.expect(t, error == .Not_Initialized && !metrics.changed && metrics.before == metrics.after)
	error, metrics = reserve_measured(&r, {tasks = -1, io = 4})
	testing.expect(t, error == .Invalid_Config && !metrics.changed && metrics.copied_io_bytes == 0)
}

Group_Allocator :: struct {
	backing:              mem.Allocator,
	allocations, fail_at: int,
	forbid:               bool,
}
group_allocator :: proc(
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
	a := cast(^Group_Allocator)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed {
		assert(!a.forbid, "task-group metadata operation allocated")
		a.allocations += 1

		if a.allocations == a.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return a.backing.procedure(a.backing.data, mode, size, alignment, old_memory, old_size, location)
}
Group_Node :: struct {
	task:                    Task,
	runs, cancels, done, id: int,
	order:                   ^Group_Order,
}
Group_Order :: struct {
	items: [8]int,
	count: int,
}
group_resume :: proc(data: rawptr) -> Resume_Result {
	node := cast(^Group_Node)data
	intrinsics.atomic_add(&node.runs, 1)

	if node.order != nil {
		node.order.items[node.order.count] = node.id
		node.order.count += 1
	}

	return .Done
}
group_cancel :: proc(data: rawptr) -> Resume_Result {
	intrinsics.atomic_add(&(cast(^Group_Node)data).cancels, 1)

	return .Done
}
group_done :: proc(data: rawptr) {
	intrinsics.atomic_add(&(cast(^Group_Node)data).done, 1)
}
group_node :: proc(node: ^Group_Node) {
	node.task = {
		resume    = group_resume,
		on_cancel = group_cancel,
		on_done   = group_done,
		data      = node,
	}
}
group_task_bytes :: proc(task: ^Task) -> [size_of(Task)]u8 {
	result: [size_of(Task)]u8
	copy(result[:], (cast(^[size_of(Task)]u8)task)[:])

	return result
}

@(test)
group_registration_rejections_are_atomic_and_allocate_nothing :: proc(t: ^testing.T) {
	for mode in 0 ..< 9 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		backing := mem.tracking_allocator(&track)
		guard := Group_Allocator {
			backing = backing,
		}

		allocator := mem.Allocator {
			procedure = group_allocator,
			data      = &guard,
		}

		runtime, other: Runtime
		assert(init(&runtime, {workers = 1, task_capacity = 3, io_capacity = 0, allocator = allocator}) == nil)
		assert(init(&other, {workers = 1, task_capacity = 1, io_capacity = 0, allocator = backing}) == nil)
		nodes: [4]Group_Node

		for &node in nodes {
			group_node(&node)
		}

		external: Group_Node
		group_node(&external)
		assert(register(&other, &external.task) == nil)
		members: []^Task
		pointers := [4]^Task{&nodes[0].task, &nodes[1].task, &nodes[2].task, &nodes[3].task}
		want := General_Error.Invalid_Task

		switch mode {
		case 0:
			members = nil
		case 1:
			pointers[1] = nil; members = pointers[:2]
		case 2:
			nodes[1].task.resume = nil; members = pointers[:2]
		case 3:
			pointers[1] = pointers[0]; members = pointers[:2]
		case 4:
			members = pointers[:]; want = .Capacity
		case 5:
			pointers[1] = &external.task; members = pointers[:2]; want = .Already_Registered
		case 6:
			assert(register(&runtime, &nodes[2].task) == nil); members = pointers[:3]
			pointers[2] = &nodes[3].task; want = .Capacity
		case 7:
			assert(register(&runtime, &nodes[0].task) == nil); members = pointers[:2]
			want = .Already_Registered
		case 8:
			shutdown(&runtime); members = pointers[:2]; want = .Stopping
		}

		before: [4][size_of(Task)]u8

		for &node, i in nodes {
			before[i] = group_task_bytes(&node.task)
		}

		external_before := group_task_bytes(&external.task)
		registered, head, count, first :=
			runtime.scheduler.registered, runtime.scheduler.workers[0].head, runtime.scheduler.workers[0].count, runtime.scheduler.tasks
		old_allocations := guard.allocations
		guard.forbid = true
		failure := register_group(&runtime, members)
		guard.forbid = false
		testing.expect_value(t, failure, want)
		testing.expect_value(t, guard.allocations, old_allocations)

		for &node, i in nodes {
			after := group_task_bytes(&node.task)
			testing.expect(t, bytes.equal(before[i][:], after[:]))
		}

		external_after := group_task_bytes(&external.task)
		testing.expect(t, bytes.equal(external_before[:], external_after[:]))
		testing.expect_value(t, runtime.scheduler.registered, registered)
		testing.expect_value(t, runtime.scheduler.workers[0].head, head)
		testing.expect_value(t, runtime.scheduler.workers[0].count, count)
		testing.expect_value(t, runtime.scheduler.tasks, first)
		assert(destroy(&runtime) == nil && destroy(&other) == nil)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}

	fmt.println("TASK_GROUP atomic_registration_rejections=9 noalloc=true")
}

@(test)
group_prestart_retirement_preserves_unrelated_fifo_and_has_no_callbacks :: proc(t: ^testing.T) {
	for ring_head in ([3]int{0, 1, 6}) {
		runtime: Runtime
		guard := Group_Allocator {
			backing = context.allocator,
		}

		assert(
			init(&runtime, {workers = 1, task_capacity = 7, io_capacity = 0, allocator = {group_allocator, &guard}}) ==
			nil,
		)
		// Local empty-ring index boundary injection; public wake/register and actual
		// worker execution below validate compaction. This is not a claimed start.
		runtime.scheduler.workers[0].head = ring_head
		nodes: [5]Group_Node
		order: Group_Order

		for &node, i in nodes {
			group_node(&node)
			node.id = i
			node.order = &order
		}

		all := [5]^Task{&nodes[0].task, &nodes[1].task, &nodes[2].task, &nodes[3].task, &nodes[4].task}
		guard.forbid = true
		assert(register_group(&runtime, all[:]) == nil)
		guard.forbid = false

		for node in all {
			assert(wake(&runtime, node))
		}

		removed := [2]^Task{all[1], all[3]}
		allocations := guard.allocations
		guard.forbid = true
		assert(retire_group_unstarted(&runtime, removed[:]) == nil)
		guard.forbid = false
		testing.expect_value(t, guard.allocations, allocations)
		testing.expect_value(t, runtime.scheduler.registered, 3)
		testing.expect_value(t, runtime.scheduler.workers[0].count, 3)

		for index in ([2]int{1, 3}) {
			testing.expect_value(t, nodes[index].task.state, .Done)
			testing.expect(t, nodes[index].task.owner == nil && nodes[index].done == 0 && nodes[index].runs == 0)
		}

		expected := [3]int{0, 2, 4}

		for index, i in expected {
			testing.expect_value(t, runtime.scheduler.workers[0].ready[(ring_head + i) % 7], all[index])
		}

		assert(start(&runtime) == nil && wait_idle(&runtime) == nil)
		testing.expect_value(t, order.count, 3)

		for index, i in expected {
			testing.expect_value(t, order.items[i], index)
			testing.expect_value(t, nodes[index].done, 1)
		}

		assert(destroy(&runtime) == nil)

		for index in ([2]int{1, 3}) {
			testing.expect_value(t, nodes[index].done, 0)
		}
	}
}

@(test)
group_retirement_rejections_preserve_the_entire_owned_group :: proc(t: ^testing.T) {
	runtime, other: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 3, io_capacity = 0}) == nil)
	assert(init(&other, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	nodes: [3]Group_Node

	for &node in nodes {
		group_node(&node)
	}

	members := [2]^Task{&nodes[0].task, &nodes[1].task}
	assert(register_group(&runtime, members[:]) == nil)
	assert(register(&other, &nodes[2].task) == nil)
	assert(wake(&runtime, members[0]))

	for mode in 0 ..< 4 {
		list := [2]^Task{members[0], members[1]}
		want := General_Error.Invalid_Task

		if mode == 1 {
			list[1] = nil
			want = .Not_Registered
		}

		if mode == 2 {
			list[1] = &nodes[2].task
			want = .Not_Registered
		}

		if mode == 0 {
			list[1] = list[0]
		}

		if mode == 3 {
			runtime.scheduler.starting = true
			want = .Already_Started
		}

		before := [2][size_of(Task)]u8{group_task_bytes(members[0]), group_task_bytes(members[1])}
		count, registered := runtime.scheduler.workers[0].count, runtime.scheduler.registered
		testing.expect_value(t, retire_group_unstarted(&runtime, list[:]), want)

		if mode == 3 {
			runtime.scheduler.starting = false
		}

		for pointer, i in members {
			after := group_task_bytes(pointer)
			testing.expect(t, bytes.equal(before[i][:], after[:]))
		}

		testing.expect_value(t, runtime.scheduler.workers[0].count, count)
		testing.expect_value(t, runtime.scheduler.registered, registered)
	}

	assert(retire_group_unstarted(&runtime, members[:]) == nil)
	assert(destroy(&runtime) == nil && destroy(&other) == nil)
	testing.expect(t, nodes[0].done == 0 && nodes[1].done == 0 && nodes[2].done == 1)
}

Group_Race :: struct {
	runtime: ^Runtime,
	members: []^Task,
	barrier: ^sync.Sema,
	result:  Error,
}
group_race_register :: proc(r: ^Group_Race) {
	sync.wait(r.barrier)
	r.result = register_group(r.runtime, r.members)
}
group_race_shutdown :: proc(r: ^Group_Race) {
	sync.wait(r.barrier)
	shutdown(r.runtime)
}
@(test)
group_running_publication_and_shutdown_are_all_or_none :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for _ in 0 ..< 48 {
		runtime: Runtime
		assert(init(&runtime, {workers = 2, task_capacity = 4, io_capacity = 0}) == nil)
		assert(start(&runtime) == nil)
		nodes: [4]Group_Node
		members: [4]^Task

		for &node, i in nodes {
			group_node(&node)
			members[i] = &node.task
		}

		gate: sync.Sema
		race := Group_Race {
			runtime = &runtime,
			members = members[:],
			barrier = &gate,
		}

		publisher := thread.create_and_start_with_poly_data(&race, group_race_register)
		stopper := thread.create_and_start_with_poly_data(&race, group_race_shutdown)
		assert(publisher != nil && stopper != nil)
		sync.post(&gate)
		sync.post(&gate)
		thread.join(publisher)
		thread.join(stopper)
		thread.destroy(publisher)
		thread.destroy(stopper)
		assert(join(&runtime) == nil)
		testing.expect(t, race.result == nil || race.result == .Stopping)
		accepted := race.result == nil

		for node in nodes {
			testing.expect_value(t, node.runs, 0)
			testing.expect_value(t, node.done, 1 if accepted else 0)
			testing.expect_value(t, node.cancels, 1 if accepted else 0)
		}

		assert(destroy(&runtime) == nil)
	}

	fmt.println("TASK_GROUP running_register_shutdown_races=48")
}

@(test)
group_failed_runtime_start_can_return_group_without_callbacks :: proc(t: ^testing.T) {
	for worker_failure in 1 ..= 2 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		guard := Group_Allocator {
			backing = mem.tracking_allocator(&track),
		}

		runtime: Runtime
		assert(
			init(&runtime, {workers = 2, task_capacity = 2, io_capacity = 0, allocator = {group_allocator, &guard}}) ==
			nil,
		)
		nodes: [2]Group_Node

		for &node in nodes {
			group_node(&node)
		}

		members := [2]^Task{&nodes[0].task, &nodes[1].task}
		assert(register_group(&runtime, members[:]) == nil)

		for member in members {
			assert(wake(&runtime, member))
		}

		guard.fail_at = guard.allocations + worker_failure
		testing.expect_value(t, start(&runtime), .Thread_Creation_Failed)
		testing.expect(t, !runtime.scheduler.started && !runtime.scheduler.starting)
		testing.expect_value(t, retire_group_unstarted(&runtime, members[:]), nil)

		for node in nodes {
			testing.expect(t, node.done == 0 && node.runs == 0 && node.cancels == 0)
		}

		assert(destroy(&runtime) == nil)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
group_unstarted_destroy_uses_on_done_but_explicit_retire_does_not :: proc(t: ^testing.T) {
	for explicit_return in ([2]bool{false, true}) {
		runtime: Runtime
		assert(init(&runtime, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
		nodes: [2]Group_Node

		for &node in nodes {
			group_node(&node)
		}

		members := [2]^Task{&nodes[0].task, &nodes[1].task}
		assert(register_group(&runtime, members[:]) == nil)
		shutdown(&runtime)

		if explicit_return {
			assert(retire_group_unstarted(&runtime, members[:]) == nil)
		}

		assert(destroy(&runtime) == nil)

		for node in nodes {
			testing.expect_value(t, node.runs, 0)
			testing.expect_value(t, node.cancels, 0)
			testing.expect_value(t, node.done, 0 if explicit_return else 1)
		}
	}
}

@(test)
group_registers_on_running_runtime_and_refuses_prestart_retirement :: proc(t: ^testing.T) {
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 3, io_capacity = 0}) == nil)
	assert(start(&runtime) == nil)
	nodes: [3]Group_Node
	members: [3]^Task

	for &node, i in nodes {
		group_node(&node)
		members[i] = &node.task
	}

	assert(register_group(&runtime, members[:]) == nil)
	before := [3][size_of(Task)]u8 {
		group_task_bytes(members[0]),
		group_task_bytes(members[1]),
		group_task_bytes(members[2]),
	}

	testing.expect_value(t, retire_group_unstarted(&runtime, members[:]), .Already_Started)

	for pointer, i in members {
		after := group_task_bytes(pointer)
		testing.expect(t, bytes.equal(before[i][:], after[:]))
	}

	for member in members {
		assert(wake(&runtime, member))
	}

	assert(wait_idle(&runtime) == nil)

	for node in nodes {
		testing.expect(t, node.runs == 1 && node.done == 1 && node.cancels == 0)
	}

	assert(destroy(&runtime) == nil)
}

Group_Held_Cleanup :: struct {
	entered, release: sync.Sema,
	done:             int,
}
group_held_cleanup :: proc(data: rawptr) {
	state := cast(^Group_Held_Cleanup)data
	sync.post(&state.entered)
	sync.wait(&state.release)
	intrinsics.atomic_add(&state.done, 1)
}
@(test)
group_capacity_counts_registration_retiring_inside_on_done :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	state: Group_Held_Cleanup
	first := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
		on_done = group_held_cleanup,
		data = &state,
	}

	assert(spawn(&runtime, &first) == nil)
	assert(start(&runtime) == nil)
	assert(sync.sema_wait_with_timeout(&state.entered, time.Second))
	replacement: Group_Node
	group_node(&replacement)
	members := [1]^Task{&replacement.task}
	before := group_task_bytes(members[0])
	failure := register_group(&runtime, members[:])
	after := group_task_bytes(members[0])
	testing.expect_value(t, failure, .Capacity)
	testing.expect(t, bytes.equal(before[:], after[:]))
	sync.post(&state.release)
	assert(wait_idle(&runtime) == nil)
	testing.expect_value(t, state.done, 1)
	assert(register_group(&runtime, members[:]) == nil)
	assert(wake(&runtime, members[0]))
	assert(wait_idle(&runtime) == nil)
	testing.expect(t, replacement.runs == 1 && replacement.done == 1)
	assert(destroy(&runtime) == nil)
}

@(test)
affinity_retains_existing_hot_task_offsets_and_adds_one_pointer :: proc(t: ^testing.T) {
	when size_of(rawptr) == 8 {
		// The timer's heap key (timer_key) came last: 120 bytes before it.
		testing.expect_value(t, size_of(Task), 128)
		testing.expect_value(t, offset_of(Task, state), uintptr(24))
		testing.expect_value(t, offset_of(Task, affinity_worker), uintptr(36))
		testing.expect_value(t, offset_of(Task, cancel_requested), uintptr(56))
		testing.expect_value(t, offset_of(Task, on_cancel), uintptr(112))
	}
}

// task_caller tells a call from the task itself, from no task (the host's
// thread, on_done) and from another task apart: the facades let the first two
// tear a handle down and refuse the third.
@(test)
task_caller_names_owner_none_and_other :: proc(t: ^testing.T) {
	owner, other: Task
	previous := _current_task
	defer _current_task = previous

	_current_task = nil
	testing.expect_value(t, task_caller(&owner), Task_Caller.None)
	_current_task = &owner
	testing.expect_value(t, task_caller(&owner), Task_Caller.Owner)
	_current_task = &other
	testing.expect_value(t, task_caller(&owner), Task_Caller.Other)
	testing.expect_value(t, task_caller(nil), Task_Caller.Other)
}

@(test)
wait_idle_reports_not_started_before_start :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 0}) == nil)
	defer destroy(&r)
	testing.expect_value(t, wait_idle(&r), General_Error.Not_Started)
}

// In a callback a socket operation's deadline is judged by the callback's last
// clock read; elsewhere, and before the callback read the clock, by a new one.
@(test)
operation_now_reuses_the_callbacks_clock_read :: proc(t: ^testing.T) {
	previous_task, previous_runtime, previous_clock := _current_task, _worker_runtime, _worker_clock
	defer {
		_current_task, _worker_runtime, _worker_clock = previous_task, previous_runtime, previous_clock
	}

	r: Runtime
	r.started = clock_tick()
	task: Task
	_current_task, _worker_runtime = &task, &r
	_worker_clock = {}
	first := operation_now(&r)
	testing.expect(t, _worker_clock != {}, "the first read is a new one")
	read := _worker_clock
	time.sleep(time.Millisecond)
	testing.expect_value(t, operation_now(&r), first)
	testing.expect_value(t, _worker_clock, read)
	// Outside a callback every call reads the clock.
	_current_task = nil
	testing.expect(t, operation_now(&r) > first)
}

// register_on puts a task on the worker it names, whatever the emptiest is,
// refuses a number no worker has and a worker that holds its share of the
// task capacity.
@(test)
register_on_places_a_task_on_the_worker_named :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 4, io_capacity = 0}) == nil)
	defer destroy(&r)
	testing.expect_value(t, worker_count(&r), 2)
	tasks: [4]Task

	for &task in tasks {
		task.resume = proc(_: rawptr) -> Resume_Result {return .Done}
	}

	testing.expect_value(t, register_on(&r, &tasks[0], 2), Error(nil))
	testing.expect_value(t, register_on(&r, &tasks[1], 2), Error(nil))
	testing.expect_value(t, tasks[0].affinity_worker, u32(2))
	testing.expect_value(t, tasks[1].affinity_worker, u32(2))
	testing.expect_value(t, register_on(&r, &tasks[2], 2), Error(General_Error.Capacity))
	testing.expect_value(t, register_on(&r, &tasks[2], 3), Error(General_Error.Invalid_Task))
	testing.expect_value(t, register_on(&r, &tasks[2], -1), Error(General_Error.Invalid_Task))
	testing.expect(t, tasks[2].owner == nil)
	testing.expect_value(t, register(&r, &tasks[2]), Error(nil))
	testing.expect_value(t, tasks[2].affinity_worker, u32(1))

	for &task in tasks[:3] {
		assert(unregister(&r, &task) == nil)
	}
}

// current_worker is the worker this thread runs, 0 on a thread that runs none.
@(test)
current_worker_is_zero_off_a_worker :: proc(t: ^testing.T) {
	testing.expect_value(t, current_worker(), u32(0))
	saved := _worker_number
	defer _worker_number = saved
	_worker_number = 2
	testing.expect_value(t, current_worker(), u32(2))
}

// In a callback, operation_clock is the callback's one clock read: the
// runtime's time and the tick of the same instant. Its age makes a deadline
// judged by it late, never early: a deadline that passed after the read is
// not expired by it, and is once the clock is read again. Converting a
// deadline through the pair gives the same tick as a fresh pair would.
@(test)
operation_clock_is_one_read_that_judges_late_never_early :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer destroy(&r)
	task := Task {
		owner           = &r.scheduler,
		affinity_worker = 1,
		io_head         = -1,
	}
	previous_task, previous_runtime := _current_task, _worker_runtime
	_current_task, _worker_runtime = &task, &r
	_worker_clock = {}
	defer {
		_current_task, _worker_runtime = previous_task, previous_runtime
		_worker_clock = {}
	}

	at, tick := operation_clock(&r)
	testing.expect_value(t, _worker_clock, tick)
	testing.expect_value(t, at, i64(time.tick_diff(r.started, tick)))
	soon := Deadline{ at = at + i64(time.Millisecond), epoch = r.epoch }
	time.sleep(5 * time.Millisecond)
	again, again_tick := operation_clock(&r)
	testing.expect_value(t, again, at)
	testing.expect_value(t, again_tick, tick)
	testing.expect_value(t, operation_now(&r), at)
	testing.expect(t, operation_now(&r) < soon.at, "the cached read judges the passed deadline late")

	// A fresh read moves the callback's clock: the deadline has passed.
	fresh := runtime_now(&r)
	testing.expect(t, fresh >= soon.at, "a fresh read sees the deadline passed")
	testing.expect_value(t, operation_now(&r), fresh)

	// The pair converts exactly: the tick of a deadline is the same from the
	// old pair as from the new one.
	later := Deadline{ at = fresh + i64(time.Second), epoch = r.epoch }
	from_old := i128(tick._nsec) + i128(later.at) - i128(at)
	now_at, now_tick := operation_clock(&r)
	from_new := i128(now_tick._nsec) + i128(later.at) - i128(now_at)
	testing.expect_value(t, from_old, from_new)
}

// In a callback sleep_until judges its deadline by the callback's clock read,
// as a socket operation does: a deadline that read saw pass returns nil at
// once; one that passed only since is judged late, never early, and arms the
// timer for that deadline, which the reactor's next poll fires (its read is
// fresh). A fresh read in the callback moves the judgment with it.
@(test)
sleep_until_judges_by_the_callbacks_clock_read_late_never_early :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	task := Task {
		owner           = &r.scheduler,
		affinity_worker = 1,
		io_head         = -1,
	}
	previous_task, previous_runtime := _current_task, _worker_runtime
	_current_task, _worker_runtime = &task, &r
	_worker_clock = {}
	rx := &r.reactors[0]
	defer {
		sync.lock(&rx.mu)
		if task.timer_heap_index != 0 {
			remove_timer_locked(rx, &task)
		}
		sync.unlock(&rx.mu)
		_current_task, _worker_runtime = previous_task, previous_runtime
		_worker_clock = {}
	}

	at := operation_now(&r)
	testing.expect_value(t, sleep_until(&r, { at = at, epoch = r.epoch }), nil)
	testing.expect(t, !task.timer_active, "a deadline the read saw pass arms no timer")

	soon := Deadline{ at = at + i64(time.Millisecond), epoch = r.epoch }
	time.sleep(5 * time.Millisecond)
	testing.expect_value(t, sleep_until(&r, soon), General_Error.Pending)
	testing.expect(t, task.timer_active, "the deadline that passed since the read arms the timer")
	testing.expect_value(t, task.timer_deadline, soon.at)
	testing.expect_value(t, operation_now(&r), at)

	// The poll's own read sees the deadline passed, so the timer is due.
	fresh := runtime_now(&r)
	testing.expect(t, fresh >= soon.at, "a fresh read sees the deadline passed")
	testing.expect_value(t, sleep_until(&r, soon), nil)
}

// operation_clock's first read in a callback pairs the time with the tick of
// that same read, though runtime_now polls the worker's reactor first when it
// is overdue (worker_catch_up) and the poll reads the clock again.
@(test)
operation_clock_pairs_its_own_read_when_a_catch_up_poll_reads_again :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	task := Task {
		owner           = &r.scheduler,
		affinity_worker = 1,
		io_head         = -1,
	}
	previous_task, previous_runtime := _current_task, _worker_runtime
	previous_polling, previous_polled := _worker_polling, _worker_polled
	_current_task, _worker_runtime = &task, &r
	_worker_polling, _worker_polled = &r.scheduler.workers[0], {}
	_worker_clock = {}
	defer {
		_current_task, _worker_runtime = previous_task, previous_runtime
		_worker_polling, _worker_polled = previous_polling, previous_polled
		_worker_clock = {}
	}

	at, tick := operation_clock(&r)
	testing.expect(t, _worker_polled != {}, "the read polled the overdue worker first")
	testing.expect_value(t, tick, time.tick_add(r.started, time.Duration(at)))
	testing.expect_value(t, i64(time.tick_diff(r.started, tick)), at)
}

// is_error is err == value for a General_Error value, without comparing the
// whole union: another variant, nil and another member are not it.
@(test)
is_error_matches_one_general_error :: proc(t: ^testing.T) {
	testing.expect(t, is_error(General_Error.Pending, .Pending))
	testing.expect(t, !is_error(General_Error.EOF, .Pending))
	testing.expect(t, !is_error(nil, .Pending))
	testing.expect(t, !is_error(net.TCP_Recv_Error.Timeout, .Pending))
	// The zero member is the nil Error (#shared_nil), which no member is.
	testing.expect(t, !is_error(nil, .None))
	for value in General_Error {
		if value == .None {
			continue
		}
		err: Error = value
		testing.expect_value(t, is_error(err, value), err == value)
	}
}
