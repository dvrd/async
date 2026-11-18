#+build darwin, linux, freebsd, openbsd, netbsd
package async_test

import async "shared:async"
import "base:intrinsics"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

pair :: proc() -> (client, peer: net.TCP_Socket) {
	listener, err := net.listen_tcp({net.IP4_Loopback, 0})
	assert(err == nil)
	defer net.close(listener)
	ep, ep_err := net.bound_endpoint(listener)
	assert(ep_err == .None)
	client, err = net.dial_tcp(ep)
	assert(err == nil)
	var_err: net.Accept_Error
	peer, _, var_err = net.accept_tcp(listener)
	assert(var_err == .None)

	return
}

@(test)
tcp_read_pending_resumes_and_done_closes_owned_socket :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	testing.expect_value(t, async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind, .None)
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		socket:   async.Socket,
		received: [1]byte,
		done:     int,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			n, err := async.read(v.socket, v.received[:])
			if err.kind == .Pending {
				return .Waiting
			}
			assert(err.kind == .None && n == 1)
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	async.register(&r, &task)
	socket, err := async.adopt(&r, &task, peer)
	assert(err.kind == .None)
	v.socket = socket
	// Registration is explicit so initialization precedes wake.
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.reserve(&r, {8, 8}).kind, .None)
	net.send_tcp(client, []byte{42})
	deadline := time.tick_now()
	for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(deadline) < 2 * time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, v.received[0], byte(42))
	buf: [1]byte
	n, recv_err := net.recv_tcp(client, buf[:])
	testing.expect_value(t, recv_err, nil)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, async.close(socket).kind, .Closed)
}

@(test)
shutdown_cancels_suspended_io_and_closes_it_before_cleanup :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		socket:                async.Socket,
		calls, done:           int,
		closed_before_cleanup: bool,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			intrinsics.atomic_add(&v.calls, 1)
			buf: [1]byte
			_, err := async.read(v.socket, buf[:])
			assert(err.kind == .Pending)
			return .Waiting
		},
		on_done = proc(p: rawptr) {
			v := cast(^State)p
			v.closed_before_cleanup = async.close(v.socket).kind == .Closed
			intrinsics.atomic_store(&v.done, 1)
		},
	}

	async.register(&r, &task)
	v.socket, _ = async.adopt(&r, &task, peer)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.reserve(&r, {8, 8}).kind, .None)
	async.shutdown(&r)
	testing.expect_value(t, async.join(&r).kind, .None)
	testing.expect_value(t, v.calls, 1)
	testing.expect_value(t, v.done, 1)
	testing.expect(t, v.closed_before_cleanup)
}

@(test)
read_deadline_wakes_a_parked_worker :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		r:        ^async.Runtime,
		socket:   async.Socket,
		deadline: async.Deadline,
		result:   async.Error_Kind,
	}

	v := State {
		r = &r,
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			buf: [1]byte
			_, err := async.read(v.socket, buf[:], v.deadline)
			if err.kind == .Pending {
				return .Waiting
			}
			v.result = err.kind
			async.shutdown(v.r)
			return .Done
		},
	}

	async.register(&r, &task)
	v.socket, _ = async.adopt(&r, &task, peer)
	v.deadline = async.deadline_after(&r, 20 * time.Millisecond)
	async.wake(&r, &task)
	testing.expect_value(t, async.run(&r).kind, .None)
	testing.expect_value(t, v.result, .Timeout)
}

@(test)
timer_and_external_wake_cannot_lose_suspension :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	State :: struct {
		r:        ^async.Runtime,
		deadline: async.Deadline,
		done:     int,
		calls:    int,
	}

	v := State {
		r        = &r,
		deadline = async.deadline_after(&r, 30 * time.Millisecond),
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			intrinsics.atomic_add(&v.calls, 1)
			if async.sleep_until(v.r, v.deadline).kind == .Pending {
				return .Waiting
			}
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	async.spawn(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.reserve(&r, {8, 8}).kind, .None)

	for _ in 0 ..< 20 {
		async.wake(&r, &task)
		async.wait_idle(&r)
	}

	deadline := time.tick_now()
	for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(deadline) < 2 * time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, v.done, 1)
}

@(test)
stale_socket_handle_cannot_close_reused_slot_or_reinitialized_runtime :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	async.register(&r, &task)
	client, peer := pair()
	defer net.close(client)
	old, err := async.adopt(&r, &task, peer)
	assert(err.kind == .None)
	testing.expect_value(t, async.close(old).kind, .None)
	testing.expect_value(t, async.reserve(&r, {8, 8}).kind, .None)
	client2, peer2 := pair()
	defer net.close(client2)
	fresh: async.Socket
	fresh, err = async.adopt(&r, &task, peer2)
	assert(err.kind == .None)
	testing.expect_value(t, async.close(old).kind, .Closed)
	_, err = async.bound_endpoint(fresh)
	testing.expect_value(t, err.kind, .None)
	async.destroy(&r)
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	async.register(&r, &task)
	client3, peer3 := pair()
	defer net.close(client3)
	new_epoch, _ := async.adopt(&r, &task, peer3)
	testing.expect_value(t, async.close(fresh).kind, .Closed)
	_, err = async.bound_endpoint(new_epoch)
	testing.expect_value(t, err.kind, .None)
}

@(test)
capacity_failure_closes_consumed_descriptor_without_harming_existing_socket :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	async.register(&r, &task)
	client, peer := pair()
	defer net.close(client)
	first, err := async.adopt(&r, &task, peer)
	assert(err.kind == .None)
	client2, peer2 := pair()
	defer net.close(client2)
	_, err = async.adopt(&r, &task, peer2)
	testing.expect_value(t, err.kind, .Capacity)
	buf: [1]byte
	n, recv_err := net.recv_tcp(client2, buf[:])
	testing.expect_value(t, recv_err, nil)
	testing.expect_value(t, n, 0)
	_, err = async.bound_endpoint(first)
	testing.expect_value(t, err.kind, .None)
}

@(test)
unregister_quiescent_task_removes_pending_io_before_storage_can_be_reused :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	socket: async.Socket
	task := async.Task {
		data = &socket,
		resume = proc(p: rawptr) -> async.Resume_Result {
			socket := (cast(^async.Socket)p)^
			buf: [1]byte
			_, err := async.read(socket, buf[:])
			assert(err.kind == .Pending)
			return .Waiting
		},
	}

	async.register(&r, &task)
	socket, _ = async.adopt(&r, &task, peer)
	buf: [1]byte
	_, err := async.read(socket, buf[:])
	testing.expect_value(t, err.kind, .Wrong_Task)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.unregister(&r, &task).kind, .None)
	testing.expect(t, !async.wake(&r, &task))
	n, recv_err := net.recv_tcp(client, buf[:])
	testing.expect_value(t, recv_err, nil)
	testing.expect_value(t, n, 0)
}

@(test)
external_close_wakes_a_suspended_read_with_closed :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		socket: async.Socket,
		result: async.Error_Kind,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			buf: [1]byte
			_, err := async.read(v.socket, buf[:])
			if err.kind == .Pending {
				return .Waiting
			}
			v.result = err.kind
			return .Done
		},
	}

	async.register(&r, &task)
	v.socket, _ = async.adopt(&r, &task, peer)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.close(v.socket).kind, .None)
	async.wait_idle(&r)
	testing.expect_value(t, v.result, .Closed)
}

@(test)
listen_failure_is_returned_without_disrupting_a_live_listener :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 2})
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	async.register(&r, &task)
	first, err := async.listen(&r, &task, {net.IP4_Loopback, 0})
	assert(err.kind == .None)
	ep: net.Endpoint
	ep, err = async.bound_endpoint(first)
	assert(err.kind == .None)
	_, err = async.listen(&r, &task, ep)
	testing.expect_value(t, err.kind, .Network_Error)
	_, err = async.bound_endpoint(first)
	testing.expect_value(t, err.kind, .None)
}
