package async

import "base:intrinsics"
import rt "base:runtime"
import "core:bytes"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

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
