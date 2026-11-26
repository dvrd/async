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
	assert(init(&r, {workers = 2, task_capacity = 4, io_capacity = 4}).kind == .None)
	tasks: [2]Task

	for &task in tasks {
		task.resume = proc(_: rawptr) -> Resume_Result {return .Done}
		assert(register(&r, &task).kind == .None)
	}

	assert(wake(&r, &tasks[0]) && wake(&r, &tasks[1]))
	before, error := runtime_snapshot(&r)
	testing.expect(
		t,
		error.kind == .None &&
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
		failure.kind == .None &&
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
	testing.expect(t, r.scheduler.ready[0] == &tasks[0] && r.scheduler.ready[1] == &tasks[1])
	no_growth_error, no_growth := reserve_measured(&r, {tasks = 8, io = 8})
	testing.expect(
		t,
		no_growth_error.kind == .None &&
		!no_growth.changed &&
		no_growth.copied_ready_bytes == 0 &&
		no_growth.copied_io_bytes == 0 &&
		no_growth.copied_free_index_bytes == 0 &&
		no_growth.initialized_io_slots == 0 &&
		no_growth.initialized_free_indices == 0,
	)
	assert(destroy(&r).kind == .None)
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
		reactor_free := sync.try_lock(&p.runtime.reactor.mu)

		if reactor_free {
			sync.unlock(&p.runtime.reactor.mu)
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
	for fail_at in 0 ..= 3 {
		r: Runtime
		p := Metrics_Test_Allocator {
			backing    = context.allocator,
			runtime    = &r,
			fail_at    = fail_at,
			locks_held = true,
		}

		assert(
			init(&r, {workers = 1, task_capacity = 4, io_capacity = 4, allocator = {metrics_test_allocate, &p}}).kind ==
			.None,
		)
		p.armed = true
		error, metrics := reserve_measured(&r, {tasks = 8, io = 8})
		p.armed = false
		testing.expect(t, p.locked_checks > 0 && p.locks_held)

		if fail_at == 0 {
			testing.expect(t, error.kind == .None && metrics.changed)
			testing.expect(
				t,
				metrics.allocation_ns >= 3 * i64(time.Millisecond) && metrics.free_ns >= 3 * i64(time.Millisecond),
			)
		} else {
			testing.expect(t, error.kind == .Allocation_Failed && !metrics.changed && metrics.before == metrics.after)
			testing.expect(
				t,
				capacity(&r) == Capacity{4, 4} && metrics.copied_io_bytes == 0 && metrics.copied_ready_bytes == 0,
			)
		}

		assert(destroy(&r).kind == .None)
	}
}

@(test)
reserve_measurement_invalid_and_uninitialized_inputs_do_not_publish_fake_growth :: proc(t: ^testing.T) {
	r: Runtime
	_, snapshot_error := runtime_snapshot(nil)
	testing.expect_value(t, snapshot_error.kind, .Invalid_Config)
	_, snapshot_error = runtime_snapshot(&r)
	testing.expect_value(t, snapshot_error.kind, .Not_Initialized)
	error, metrics := reserve_measured(&r, {tasks = 4, io = 4})
	testing.expect(t, error.kind == .Not_Initialized && !metrics.changed && metrics.before == metrics.after)
	error, metrics = reserve_measured(&r, {tasks = -1, io = 4})
	testing.expect(t, error.kind == .Invalid_Config && !metrics.changed && metrics.copied_io_bytes == 0)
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
		assert(init(&runtime, {workers = 1, task_capacity = 3, io_capacity = 0, allocator = allocator}).kind == .None)
		assert(init(&other, {workers = 1, task_capacity = 1, io_capacity = 0, allocator = backing}).kind == .None)
		nodes: [4]Group_Node

		for &node in nodes {
			group_node(&node)
		}

		external: Group_Node
		group_node(&external)
		assert(register(&other, &external.task).kind == .None)
		members: []^Task
		pointers := [4]^Task{&nodes[0].task, &nodes[1].task, &nodes[2].task, &nodes[3].task}
		want := Error_Kind.Invalid_Task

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
			assert(register(&runtime, &nodes[2].task).kind == .None); members = pointers[:3]
			pointers[2] = &nodes[3].task; want = .Capacity
		case 7:
			assert(register(&runtime, &nodes[0].task).kind == .None); members = pointers[:2]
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
			runtime.scheduler.registered, runtime.scheduler.head, runtime.scheduler.count, runtime.scheduler.tasks
		old_allocations := guard.allocations
		guard.forbid = true
		failure := register_group(&runtime, members)
		guard.forbid = false
		testing.expect_value(t, failure.kind, want)
		testing.expect_value(t, guard.allocations, old_allocations)

		for &node, i in nodes {
			after := group_task_bytes(&node.task)
			testing.expect(t, bytes.equal(before[i][:], after[:]))
		}

		external_after := group_task_bytes(&external.task)
		testing.expect(t, bytes.equal(external_before[:], external_after[:]))
		testing.expect_value(t, runtime.scheduler.registered, registered)
		testing.expect_value(t, runtime.scheduler.head, head)
		testing.expect_value(t, runtime.scheduler.count, count)
		testing.expect_value(t, runtime.scheduler.tasks, first)
		assert(destroy(&runtime).kind == .None && destroy(&other).kind == .None)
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
			init(&runtime, {workers = 1, task_capacity = 7, io_capacity = 0, allocator = {group_allocator, &guard}}).kind ==
			.None,
		)
		// Local empty-ring index boundary injection; public wake/register and actual
		// worker execution below validate compaction. This is not a claimed start.
		runtime.scheduler.head = ring_head
		nodes: [5]Group_Node
		order: Group_Order

		for &node, i in nodes {
			group_node(&node)
			node.id = i
			node.order = &order
		}

		all := [5]^Task{&nodes[0].task, &nodes[1].task, &nodes[2].task, &nodes[3].task, &nodes[4].task}
		guard.forbid = true
		assert(register_group(&runtime, all[:]).kind == .None)
		guard.forbid = false

		for node in all {
			assert(wake(&runtime, node))
		}

		removed := [2]^Task{all[1], all[3]}
		allocations := guard.allocations
		guard.forbid = true
		assert(retire_group_unstarted(&runtime, removed[:]).kind == .None)
		guard.forbid = false
		testing.expect_value(t, guard.allocations, allocations)
		testing.expect_value(t, runtime.scheduler.registered, 3)
		testing.expect_value(t, runtime.scheduler.count, 3)

		for index in ([2]int{1, 3}) {
			testing.expect_value(t, nodes[index].task.state, .Done)
			testing.expect(t, nodes[index].task.owner == nil && nodes[index].done == 0 && nodes[index].runs == 0)
		}

		expected := [3]int{0, 2, 4}

		for index, i in expected {
			testing.expect_value(t, runtime.scheduler.ready[(ring_head + i) % 7], all[index])
		}

		assert(start(&runtime).kind == .None && wait_idle(&runtime).kind == .None)
		testing.expect_value(t, order.count, 3)

		for index, i in expected {
			testing.expect_value(t, order.items[i], index)
			testing.expect_value(t, nodes[index].done, 1)
		}

		assert(destroy(&runtime).kind == .None)

		for index in ([2]int{1, 3}) {
			testing.expect_value(t, nodes[index].done, 0)
		}
	}
}

@(test)
group_retirement_rejections_preserve_the_entire_owned_group :: proc(t: ^testing.T) {
	runtime, other: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 3, io_capacity = 0}).kind == .None)
	assert(init(&other, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	nodes: [3]Group_Node

	for &node in nodes {
		group_node(&node)
	}

	members := [2]^Task{&nodes[0].task, &nodes[1].task}
	assert(register_group(&runtime, members[:]).kind == .None)
	assert(register(&other, &nodes[2].task).kind == .None)
	assert(wake(&runtime, members[0]))

	for mode in 0 ..< 4 {
		list := [2]^Task{members[0], members[1]}
		want := Error_Kind.Invalid_Task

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
		count, registered := runtime.scheduler.count, runtime.scheduler.registered
		testing.expect_value(t, retire_group_unstarted(&runtime, list[:]).kind, want)

		if mode == 3 {
			runtime.scheduler.starting = false
		}

		for pointer, i in members {
			after := group_task_bytes(pointer)
			testing.expect(t, bytes.equal(before[i][:], after[:]))
		}

		testing.expect_value(t, runtime.scheduler.count, count)
		testing.expect_value(t, runtime.scheduler.registered, registered)
	}

	assert(retire_group_unstarted(&runtime, members[:]).kind == .None)
	assert(destroy(&runtime).kind == .None && destroy(&other).kind == .None)
	testing.expect(t, nodes[0].done == 0 && nodes[1].done == 0 && nodes[2].done == 1)
}

group_pair :: proc() -> (client, peer: net.TCP_Socket) {
	listener, cause := net.listen_tcp({net.IP4_Loopback, 0})
	assert(cause == nil)
	endpoint, error := net.bound_endpoint(listener)
	assert(error == nil)
	client, cause = net.dial_tcp(endpoint)
	assert(cause == nil)
	peer, _, cause = net.accept_tcp(listener)
	assert(cause == nil)
	net.close(listener)

	return
}
@(test)
group_prestart_retirement_closes_attached_socket_and_timer_without_callback :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	node: Group_Node
	group_node(&node)
	members := [1]^Task{&node.task}
	assert(register_group(&runtime, members[:]).kind == .None)
	client, peer := group_pair()
	socket, error := adopt(&runtime, &node.task, peer)
	assert(error.kind == .None)
	// Existing internal timer primitive creates the same valid task timer entry;
	// public sleep_until itself requires an executing task and cannot run prestart.
	assert(reactor_sleep(&runtime.reactor, &node.task, deadline_after(&runtime, time.Second).at).kind == .Pending)
	assert(wake(&runtime, &node.task))
	assert(retire_group_unstarted(&runtime, members[:]).kind == .None)
	testing.expect(t, node.task.owner == nil && node.task.state == .Done && !node.task.timer_active)
	testing.expect(t, runtime.reactor.timers == nil && runtime.reactor.free_count == 1)
	testing.expect_value(t, close(socket).kind, .Closed)
	buffer: [1]u8
	n, cause := net.recv_tcp(client, buffer[:])
	testing.expect(t, cause == nil && n == 0)
	net.close(client)
	assert(destroy(&runtime).kind == .None)
	testing.expect(t, node.runs == 0 && node.done == 0)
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
		assert(init(&runtime, {workers = 2, task_capacity = 4, io_capacity = 0}).kind == .None)
		assert(start(&runtime).kind == .None)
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
		assert(join(&runtime).kind == .None)
		testing.expect(t, race.result.kind == .None || race.result.kind == .Stopping)
		accepted := race.result.kind == .None

		for node in nodes {
			testing.expect_value(t, node.runs, 0)
			testing.expect_value(t, node.done, 1 if accepted else 0)
			testing.expect_value(t, node.cancels, 1 if accepted else 0)
		}

		assert(destroy(&runtime).kind == .None)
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
			init(&runtime, {workers = 2, task_capacity = 2, io_capacity = 0, allocator = {group_allocator, &guard}}).kind ==
			.None,
		)
		nodes: [2]Group_Node

		for &node in nodes {
			group_node(&node)
		}

		members := [2]^Task{&nodes[0].task, &nodes[1].task}
		assert(register_group(&runtime, members[:]).kind == .None)

		for member in members {
			assert(wake(&runtime, member))
		}

		guard.fail_at = guard.allocations + worker_failure
		testing.expect_value(t, start(&runtime).kind, .Thread_Creation_Failed)
		testing.expect(t, !runtime.scheduler.started && !runtime.scheduler.starting)
		testing.expect_value(t, retire_group_unstarted(&runtime, members[:]).kind, .None)

		for node in nodes {
			testing.expect(t, node.done == 0 && node.runs == 0 && node.cancels == 0)
		}

		assert(destroy(&runtime).kind == .None)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
group_unstarted_destroy_uses_on_done_but_explicit_retire_does_not :: proc(t: ^testing.T) {
	for explicit_return in ([2]bool{false, true}) {
		runtime: Runtime
		assert(init(&runtime, {workers = 1, task_capacity = 2, io_capacity = 0}).kind == .None)
		nodes: [2]Group_Node

		for &node in nodes {
			group_node(&node)
		}

		members := [2]^Task{&nodes[0].task, &nodes[1].task}
		assert(register_group(&runtime, members[:]).kind == .None)
		shutdown(&runtime)

		if explicit_return {
			assert(retire_group_unstarted(&runtime, members[:]).kind == .None)
		}

		assert(destroy(&runtime).kind == .None)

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
	assert(init(&runtime, {workers = 1, task_capacity = 3, io_capacity = 0}).kind == .None)
	assert(start(&runtime).kind == .None)
	nodes: [3]Group_Node
	members: [3]^Task

	for &node, i in nodes {
		group_node(&node)
		members[i] = &node.task
	}

	assert(register_group(&runtime, members[:]).kind == .None)
	before := [3][size_of(Task)]u8 {
		group_task_bytes(members[0]),
		group_task_bytes(members[1]),
		group_task_bytes(members[2]),
	}

	testing.expect_value(t, retire_group_unstarted(&runtime, members[:]).kind, .Already_Started)

	for pointer, i in members {
		after := group_task_bytes(pointer)
		testing.expect(t, bytes.equal(before[i][:], after[:]))
	}

	for member in members {
		assert(wake(&runtime, member))
	}

	assert(wait_idle(&runtime).kind == .None)

	for node in nodes {
		testing.expect(t, node.runs == 1 && node.done == 1 && node.cancels == 0)
	}

	assert(destroy(&runtime).kind == .None)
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
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	state: Group_Held_Cleanup
	first := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
		on_done = group_held_cleanup,
		data = &state,
	}

	assert(spawn(&runtime, &first).kind == .None)
	assert(start(&runtime).kind == .None)
	assert(sync.sema_wait_with_timeout(&state.entered, time.Second))
	replacement: Group_Node
	group_node(&replacement)
	members := [1]^Task{&replacement.task}
	before := group_task_bytes(members[0])
	failure := register_group(&runtime, members[:])
	after := group_task_bytes(members[0])
	testing.expect_value(t, failure.kind, .Capacity)
	testing.expect(t, bytes.equal(before[:], after[:]))
	sync.post(&state.release)
	assert(wait_idle(&runtime).kind == .None)
	testing.expect_value(t, state.done, 1)
	assert(register_group(&runtime, members[:]).kind == .None)
	assert(wake(&runtime, members[0]))
	assert(wait_idle(&runtime).kind == .None)
	testing.expect(t, replacement.runs == 1 && replacement.done == 1)
	assert(destroy(&runtime).kind == .None)
}

@(test)
affinity_retains_existing_hot_task_offsets_and_adds_one_pointer :: proc(t: ^testing.T) {
	when size_of(rawptr) == 8 {
		testing.expect_value(t, size_of(Task), 128)
		testing.expect_value(t, offset_of(Task, state), uintptr(24))
		testing.expect_value(t, offset_of(Task, affinity_worker), uintptr(36))
		testing.expect_value(t, offset_of(Task, cancel_requested), uintptr(56))
		testing.expect_value(t, offset_of(Task, on_cancel), uintptr(120))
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
