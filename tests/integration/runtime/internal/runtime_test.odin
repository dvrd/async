package async_runtime

import "base:intrinsics"
import "core:net"
import "core:testing"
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
