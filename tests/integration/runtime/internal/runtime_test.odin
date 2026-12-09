package async_runtime

import "base:intrinsics"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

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
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	node: Group_Node
	group_node(&node)
	members := [1]^Task{&node.task}
	assert(register_group(&runtime, members[:]) == nil)
	client, peer := group_pair()
	socket, error := adopt(&runtime, &node.task, peer)
	assert(error == nil)
	// Existing internal timer primitive creates the same valid task timer entry;
	// public sleep_until itself requires an executing task and cannot run prestart.
	assert(reactor_sleep(&runtime.reactors[0], &node.task, deadline_after(&runtime, time.Second).at) == .Pending)
	assert(wake(&runtime, &node.task))
	assert(retire_group_unstarted(&runtime, members[:]) == nil)
	testing.expect(t, node.task.owner == nil && node.task.state == .Done && !node.task.timer_active)
	testing.expect(t, runtime.reactors[0].timer_count == 0 && runtime.reactors[0].free_count == 1)
	testing.expect_value(t, close(socket), .Handle_Closed)
	buffer: [1]u8
	n, cause := net.recv_tcp(client, buffer[:])
	testing.expect(t, cause == nil && n == 0)
	net.close(client)
	assert(destroy(&runtime) == nil)
	testing.expect(t, node.runs == 0 && node.done == 0)
}

Stop_Node :: struct {
	task:       Task,
	runtime:    ^Runtime,
	cancels:    int,
	done:       int,
	cancelling: sync.Sema,
}

// Stop queues each waiting task and marks every worker stopping in one step:
// a worker that ran a task's on_cancel between the two, and saw it arm a wait
// while not yet stopping, would leave with the task still waiting and never
// run its on_done. The test holds worker 1's lock so that a stop which takes
// the workers one at a time pauses between the two steps; worker 2 owns the
// task.
@(test)
stop_queues_and_marks_every_worker_at_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 2, io_capacity = 2}) == nil)
	n := Stop_Node{runtime = &r}
	n.task = {
		data = &n,
		resume = proc(data: rawptr) -> Resume_Result {return .Waiting},
		on_cancel = proc(data: rawptr) -> Resume_Result {
			n := cast(^Stop_Node)data
			n.cancels += 1
			sync.post(&n.cancelling)
			if n.cancels > 1 {
				return .Done
			}

			assert(sleep_until(n.runtime, deadline_after(n.runtime, 20 * time.Millisecond)) == .Pending)
			return .Waiting
		},
		on_done = proc(data: rawptr) {
			intrinsics.atomic_add(&(cast(^Stop_Node)data).done, 1)
		},
	}

	// Placement takes worker 1 first; the task goes to worker 2.
	other := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Waiting},
	}
	assert(register(&r, &other) == nil)
	assert(register(&r, &n.task) == nil)
	assert(unregister(&r, &other) == nil)
	testing.expect_value(t, n.task.affinity_worker, u32(2))
	assert(wake(&r, &n.task) && start(&r) == nil)
	assert(wait_idle(&r) == nil)

	sync.lock(&r.scheduler.workers[0].mu)
	stopper := thread.create_and_start_with_poly_data(&r, proc(r: ^Runtime) {
		shutdown(r)
	})
	// A stop that pauses at worker 1 has already queued the task on worker 2,
	// whose on_cancel then runs, arms its sleep and returns. One that takes
	// every worker first lets nothing run until worker 1 is free.
	if sync.sema_wait_with_timeout(&n.cancelling, 200 * time.Millisecond) {
		w := &r.scheduler.workers[1]
		for {
			sync.lock(&w.mu)
			state := n.task.state
			sync.unlock(&w.mu)
			if state != .Running && state != .Queued {
				break
			}

			thread.yield()
		}
	}

	sync.unlock(&r.scheduler.workers[0].mu)
	thread.join(stopper)
	thread.destroy(stopper)
	testing.expect_value(t, join(&r), nil)
	testing.expect_value(t, intrinsics.atomic_load(&n.done), 1)
	if intrinsics.atomic_load(&n.done) == 1 {
		testing.expect_value(t, destroy(&r), nil)
	}
}

Done_Node :: struct {
	task:                 Task,
	running, go, returned: sync.Sema,
	done:                 int,
}

// A task is seen Done only once it is unregistered: in between, a host's
// unregister would succeed on it and might free it under the worker. The
// test holds the registry lock, which unregistering takes, after the task's
// callback returned .Done; the task must stay Running until it is released.
@(test)
a_finished_task_is_seen_done_only_once_unregistered :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n: Done_Node
	n.task = {
		data = &n,
		resume = proc(data: rawptr) -> Resume_Result {
			n := cast(^Done_Node)data
			sync.post(&n.running)
			assert(sync.sema_wait_with_timeout(&n.go, 5 * time.Second))
			sync.post(&n.returned)
			return .Done
		},
		on_done = proc(data: rawptr) {
			intrinsics.atomic_add(&(cast(^Done_Node)data).done, 1)
		},
	}

	assert(register(&r, &n.task) == nil)
	assert(wake(&r, &n.task) && start(&r) == nil)
	// The worker is past its start gate, which takes the registry lock.
	assert(sync.sema_wait_with_timeout(&n.running, 5 * time.Second))
	w := &r.scheduler.workers[0]
	sync.lock(&r.scheduler.mu)
	sync.post(&n.go)
	assert(sync.sema_wait_with_timeout(&n.returned, 5 * time.Second))
	seen_done := false
	start := time.tick_now()

	for !seen_done && time.tick_since(start) < 200 * time.Millisecond {
		sync.lock(&w.mu)
		seen_done = n.task.state == .Done
		sync.unlock(&w.mu)
		thread.yield()
	}

	sync.unlock(&r.scheduler.mu)
	testing.expect(t, !seen_done, "the task was Done while still registered")
	assert(wait_idle(&r) == nil)
	testing.expect_value(t, intrinsics.atomic_load(&n.done), 1)
	shutdown(&r)
	testing.expect_value(t, join(&r), nil)
}
