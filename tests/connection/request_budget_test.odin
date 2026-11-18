package connection_test

import adapter "shared:async/connection"
import async "shared:async"
import "base:intrinsics"
import "core:mem"
import "core:bytes"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

Lease_Probe :: struct {
	r:                                    async.Runtime,
	task, other_task:                     async.Task,
	loop:                                 adapter.Executor,
	transport:                            adapter.Transport,
	socket:                               async.Socket,
	read, write, close:                   net.Async_Operation,
	cap, wait:                            async.Deadline,
	rx, marker:                           [1]u8,
	tx:                                   []u8,
	phase, mode, callbacks, closes, jobs: int,
	done, foreign_done:                   int,
}

lease_set :: proc(s: ^Lease_Probe, cap: async.Deadline, want: async.Error_Kind) {
	before: [size_of(adapter.Executor)]u8
	data := (cast(^[size_of(adapter.Executor)]u8)&s.loop)[:]
	copy(before[:], data)
	result := adapter.set_request_budget(&s.loop, cap)
	assert(result.kind == want)
	if want != .None {
		assert(bytes.equal(before[:], data))
	}
}
// Other tests open and close descriptors on their own threads, so only the
// sockets joining this test's two endpoints are counted.
lease_fd_count :: proc(client, peer: net.Endpoint) -> int {
	n := 0

	for fd in 0 ..< 1024 {
		bound, bound_error := net.bound_endpoint(net.TCP_Socket(fd))
		if bound_error != .None {
			continue
		}

		remote, remote_error := net.peer_endpoint(net.TCP_Socket(fd))
		if remote_error != .None {
			continue
		}

		if (bound == client && remote == peer) || (bound == peer && remote == client) {
			n += 1
		}
	}

	return n
}

lease_io :: proc(op: ^net.Async_Operation) {
	s := cast(^Lease_Probe)op.user_data
	lease_set(s, {}, .Task_Busy)

	if op.kind == .Read {
		if s.mode == 2 || s.phase == 6 {
			assert(op.result.err.kind == .Timeout)
		}
		if s.mode != 2 && s.phase != 6 {
			assert(op.result.err.kind == .None && op.result.count == 1 && s.rx[0] == 'B')
		}
	}

	if s.mode == 2 && op.kind == .Write {
		assert(op.result.err.kind == .Timeout && op.result.count > 0 && op.result.count < len(s.tx))
	}

	s.callbacks += 1
	assert(async.wake(&s.r, &s.task))
}
lease_close :: proc(op: ^net.Async_Operation) {
	s := cast(^Lease_Probe)op.user_data
	assert(op.result.err.kind == .None)
	s.closes += 1
	assert(async.wake(&s.r, &s.task))
}
lease_foreign :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Lease_Probe)p
	lease_set(s, {}, .Wrong_Task)
	intrinsics.atomic_store(&s.foreign_done, 1)
	assert(async.wake(&s.r, &s.task))

	return .Done
}
lease_cancel :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Lease_Probe)p
	lease_set(s, {}, .Cancelled)
	adapter.abort(&s.loop)

	if s.phase != 9 {
		assert(net.async_close(adapter.stream(&s.transport), &s.close).kind == .None)
		s.phase = 9
	}

	result := adapter.drive(&s.loop)

	if s.closes == 1 {
		assert(adapter.quiescent(&s.loop))
		return .Done
	}

	return result
}
lease_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Lease_Probe)p
	previous := context
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	defer {
		context = previous
	}

	if s.phase == 0 {
		lifetime := async.Deadline{}
		if s.mode == 1 {
			lifetime = async.deadline_after(&s.r, 10 * time.Millisecond)
		}
		assert(adapter.init_executor(&s.loop, &s.r, &s.task, lifetime).kind == .None)
		// Request lease can start before socket binding, so DNS/TLS shares its cap.
		lifetime_wall := adapter.wall_budget(&s.loop)
		s.cap = async.deadline_after(&s.r, 60 * time.Millisecond if s.mode == 2 else 6 * time.Millisecond)
		lease_set(s, s.cap, .None)
		assert(adapter.wall_budget(&s.loop) != (time.Time{}))

		if s.mode == 1 {
			lease_set(s, async.deadline_after(&s.r, time.Second), .None)
			assert(adapter.wall_budget(&s.loop) == lifetime_wall)
			lease_set(s, {}, .None)
			assert(adapter.wall_budget(&s.loop) == lifetime_wall)
			lease_set(s, s.cap, .None)
		}

		assert(adapter.init_transport(&s.transport, &s.loop, s.socket).kind == .None)
		s.read = {
			callback  = lease_io,
			user_data = s,
		}

		s.write = {
			callback  = lease_io,
			user_data = s,
		}

		s.close = {
			callback  = lease_close,
			user_data = s,
		}

		bad := s.cap
		bad.epoch += 1
		lease_set(s, bad, .Invalid_Config)
		lease_set(s, {at = 1}, .Invalid_Config)
		bad = s.cap
		bad.at = 0
		lease_set(s, bad, .Invalid_Config)
		bad = s.cap
		bad.at = 1
		lease_set(s, bad, .Timeout)
		assert(adapter.budget_error(&s.loop).kind == .None)
		assert(async.wake(&s.r, &s.other_task))
		s.wait = async.deadline_after(&s.r, 20 * time.Millisecond)

		if s.mode == 2 {
			assert(net.async_read(adapter.stream(&s.transport), &s.read, s.rx[:]).kind == .None)
			assert(net.async_write(adapter.stream(&s.transport), &s.write, s.tx).kind == .None)
			lease_set(s, async.deadline_after(&s.r, time.Second), .Task_Busy)
			s.phase = 2
			return adapter.drive(&s.loop)
		}

		s.phase = 1
	}

	if s.phase == 1 {
		if async.deadline_after(&s.r, 0).at < s.wait.at {
			e := async.sleep_until(&s.r, s.wait)
			if e.kind == .Pending {
				return .Waiting
			}
			return .Yield
		}

		assert(adapter.budget_error(&s.loop).kind == .Timeout)

		if s.mode == 1 {
			lease_set(s, {}, .Timeout)
			lease_set(s, async.deadline_after(&s.r, time.Second), .Timeout)
			s.phase = 8
		} else {
			// This same socket/task survives requestA's expired cap.
			s.cap = async.deadline_after(&s.r, 60 * time.Millisecond)
			lease_set(s, s.cap, .None)
			assert(adapter.budget_error(&s.loop).kind == .None)
			assert(net.async_read(adapter.stream(&s.transport), &s.read, s.rx[:]).kind == .None)
			assert(net.async_write(adapter.stream(&s.transport), &s.write, s.marker[:]).kind == .None)
			lease_set(s, {}, .Task_Busy)
			s.phase = 3
			return adapter.drive(&s.loop)
		}
	}

	if s.phase == 2 {
		if s.callbacks != 2 {
			lease_set(s, {}, .Task_Busy)
			return adapter.drive(&s.loop)
		}

		// Completed timed-out A cannot extend its accepted cutoff via a new lease.
		assert(adapter.budget_error(&s.loop).kind == .Timeout)
		lease_set(s, async.deadline_after(&s.r, time.Second), .None)
		s.phase = 4
	}

	if s.phase == 3 {
		if s.callbacks != 2 {
			lease_set(s, {}, .Task_Busy)
			return adapter.drive(&s.loop)
		}

		assert(net.async_read(adapter.stream(&s.transport), &s.read, s.rx[:]).kind == .None)
		s.phase = 6
		return adapter.drive(&s.loop)
	}

	if s.phase == 6 {
		if s.callbacks != 3 {
			return adapter.drive(&s.loop)
		}
		assert(adapter.budget_error(&s.loop).kind == .Timeout)
		lease_set(s, {}, .None)
		assert(adapter.wall_budget(&s.loop) == (time.Time{}))
		s.phase = 4
	}

	if s.phase == 4 {
		e := adapter.executor(&s.loop)
		e.schedule(e.data, proc(p: rawptr) {
				s := cast(^Lease_Probe)p
				lease_set(s, {}, .Task_Busy)
				s.jobs += 1
				assert(async.wake(&s.r, &s.task))
			}, s)
		lease_set(s, {}, .Task_Busy)
		s.phase = 5
		return adapter.drive(&s.loop)
	}

	if s.phase == 5 {
		if s.jobs != 1 {
			return adapter.drive(&s.loop)
		}
		lease_set(s, {}, .None)

		if s.mode == 3 {
			assert(async.cancel(&s.r, &s.task).kind == .None)
			lease_set(s, {}, .Cancelled)
			return .Yield
		}

		s.phase = 8
	}

	if s.phase == 8 {
		if intrinsics.atomic_load(&s.foreign_done) == 0 {
			return .Waiting
		}
		assert(net.async_close(adapter.stream(&s.transport), &s.close).kind == .None)
		lease_set(s, {}, .Closed)
		s.phase = 9
	}

	result := adapter.drive(&s.loop)

	if s.closes == 1 {
		assert(adapter.quiescent(&s.loop))
		lease_set(s, {}, .Closed)
		return .Done
	}

	return result
}

@(test)
request_leases_preserve_session_and_pending_operation_deadlines :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for mode in 0 ..< 4 {
		s := new(Lease_Probe)
		s.mode = mode
		assert(async.init(&s.r, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
		client, peer := pair()
		client_endpoint, client_error := net.bound_endpoint(client)
		assert(client_error == .None)
		peer_endpoint, peer_error := net.bound_endpoint(peer)
		assert(peer_error == .None)
		assert(lease_fd_count(client_endpoint, peer_endpoint) == 2)
		s.marker[0] = 'Q'

		if mode == 0 || mode == 3 {
			n, cause := net.send_tcp(peer, []u8{'B'})
			assert(cause == nil && n == 1)
		}

		if mode == 2 {
			s.tx = make([]u8, 32 << 20)
			assert(net.set_option(client, .Send_Buffer_Size, 4096) == .None)
			assert(net.set_option(peer, .Receive_Buffer_Size, 4096) == .None)
		}

		s.task = {
			data = s,
			resume = lease_resume,
			on_cancel = lease_cancel,
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^Lease_Probe)p).done, 1)},
		}

		s.other_task = {
			data   = s,
			resume = lease_foreign,
		}

		assert(async.register(&s.r, &s.task).kind == .None)
		assert(async.register(&s.r, &s.other_task).kind == .None)
		cause: async.Error
		s.socket, cause = async.adopt(&s.r, &s.task, client)
		assert(cause.kind == .None)
		assert(async.wake(&s.r, &s.task))
		assert(async.start(&s.r).kind == .None)
		start := time.tick_now()

		for intrinsics.atomic_load(&s.done) == 0 {
			assert(time.tick_since(start) < 5 * time.Second)
			thread.yield()
		}

		assert(async.wait_idle(&s.r).kind == .None)
		testing.expect_value(t, s.closes, 1)
		testing.expect_value(t, intrinsics.atomic_load(&s.foreign_done), 1)
		if mode != 1 {
			testing.expect_value(t, s.jobs, 1)
		}
		async.destroy(&s.r)

		if mode == 0 || mode == 3 {
			buffer: [1]u8
			n, cause := net.recv_tcp(peer, buffer[:])
			assert(cause == nil && n == 1 && buffer[0] == 'Q')
		}

		net.close(peer)
		if s.tx != nil {
			delete(s.tx)
		}
		free(s)
		testing.expect_value(t, lease_fd_count(client_endpoint, peer_endpoint), 0)
	}
}
