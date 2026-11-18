#+build darwin,linux
package async_test

import async "shared:async"
import "base:intrinsics"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

connect_listener :: proc(address: net.Address) -> (net.TCP_Socket, net.Endpoint) {
	socket, error := net.listen_tcp({address, 0})
	assert(error == nil)
	endpoint, cause := net.bound_endpoint(socket)
	assert(cause == .None)

	return socket, endpoint
}

@(test)
connect_transitions_to_stream_for_numeric_ipv4_ipv6_on_fixed_workers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for address in ([]net.Address{net.IP4_Loopback, net.IP6_Loopback}) {
		for workers in ([?]int{1, 4}) {
			listener, endpoint := connect_listener(address)
			r: async.Runtime
			assert(async.init(&r, {workers = workers, task_capacity = 1, io_capacity = 1}).kind == .None)
			State :: struct {
				r:          ^async.Runtime,
				connecting: async.Connecting_Socket,
				stream:     async.Socket,
				done:       int,
				phase:      int,
				byte:       [1]u8,
			}

			state := State {
				r = &r,
			}

			task := async.Task {
				data = &state,
				resume = proc(p: rawptr) -> async.Resume_Result {
					v := cast(^State)p

					if v.phase == 0 {
						stream, error := async.finish_connect(v.connecting)

						if error.kind == .Pending {
							return .Waiting
						}

						assert(error.kind == .None)
						v.stream = stream
						v.phase = 1
						// Consumed connecting handles cannot close/misinterpret the established FD.
						assert(async.close_connect(v.connecting).kind == .Invalid_Socket)
						_, again := async.finish_connect(v.connecting, async.deadline_after(v.r, 0))
						assert(again.kind == .Invalid_Socket)
					}

					n, error := async.read(v.stream, v.byte[:])

					if error.kind == .Pending {
						return .Waiting
					}

					assert(error.kind == .None && n == 1 && v.byte[0] == 42)
					n, error = async.write(v.stream, v.byte[:])
					assert(error.kind == .None && n == 1)
					return .Done
				},
				on_done = proc(p: rawptr) {
					v := cast(^State)p
					assert(async.close(v.stream).kind == .Closed)
					intrinsics.atomic_store(&v.done, 1)
				},
			}

			assert(async.register(&r, &task).kind == .None)
			connecting, error := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, time.Second))
			assert(error.kind == .None)
			state.connecting = connecting
			local, be := async.connect_bound_endpoint(connecting)
			assert(be.kind == .None && local.port != 0)
			// Wrong-task and all operation-kind guards preserve the connecting owner.
			_, wrong := async.finish_connect(connecting, async.deadline_after(&r, 0))
			assert(wrong.kind == .Wrong_Task)
			b: [1]u8
			_, wrong = async.read(connecting._socket, b[:])
			assert(wrong.kind == .Invalid_Socket)
			_, wrong = async.write(connecting._socket, b[:])
			assert(wrong.kind == .Invalid_Socket)
			_, wrong = async.accept(connecting._socket)
			assert(wrong.kind == .Invalid_Socket)
			// Grow before the connection owner first executes, preserving its token/kind.
			assert(async.reserve(&r, {8, 8}).kind == .None)
			peer, _, ae := net.accept_tcp(listener)
			assert(ae == .None)
			_, send_error := net.send_tcp(peer, []u8{42})
			assert(send_error == nil)
			async.wake(&r, &task)
			async.start(&r)
			reply: [1]u8
			n, re := net.recv_tcp(peer, reply[:])
			assert(re == nil && n == 1 && reply[0] == 42)
			started := time.tick_now()
			for intrinsics.atomic_load(&state.done) ==
			    0 {assert(time.tick_since(started) < time.Second); thread.yield()}
			async.wait_idle(&r)
			assert(async.close_connect(connecting).kind == .Closed)
			net.close(peer)
			net.close(listener)
			async.destroy(&r)
		}
	}
}

@(test)
connect_deadline_shortening_epoch_validation_and_self_cancellation_close_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for mode in 0 ..< 3 {
		listener, endpoint := connect_listener(net.IP4_Loopback)
		r: async.Runtime
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
		State :: struct {
			r:          ^async.Runtime,
			task:       ^async.Task,
			connecting: async.Connecting_Socket,
			mode:       int,
			done:       int,
			result:     async.Error_Kind,
		}

		state := State {
			r    = &r,
			mode = mode,
		}

		task := async.Task {
			data = &state,
			resume = proc(p: rawptr) -> async.Resume_Result {
				v := cast(^State)p

				if v.mode == 2 {
					async.cancel(v.r, v.task)
				}

				deadline := async.deadline_after(v.r, time.Second)

				if v.mode == 1 {
					deadline = async.deadline_after(v.r, 0)
				}

				_, error := async.finish_connect(v.connecting, deadline)
				v.result = error.kind
				assert(async.close_connect(v.connecting).kind == .Closed)
				return .Done
			},
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
		}

		state.task = &task
		assert(async.register(&r, &task).kind == .None)
		deadline := async.deadline_after(&r, time.Second)

		if mode == 0 {
			deadline = async.deadline_after(&r, 5 * time.Millisecond)
		}

		connecting, error := async.begin_connect(&r, &task, endpoint, deadline)
		assert(error.kind == .None)
		state.connecting = connecting
		// Invalid epoch/shape arguments never retire a valid existing owner.
		_, error = async.finish_connect(connecting, {epoch = r.epoch + 1, at = 1})
		assert(error.kind == .Invalid_Config)
		_, error = async.finish_connect(connecting, {at = 1})
		assert(error.kind == .Invalid_Config)
		_, be := async.connect_bound_endpoint(connecting)
		assert(be.kind == .None)

		if mode == 0 {
			time.sleep(10 * time.Millisecond)
		}

		async.wake(&r, &task)
		async.start(&r)
		started := time.tick_now()
		for intrinsics.atomic_load(&state.done) == 0 {assert(time.tick_since(started) < time.Second); thread.yield()}
		async.wait_idle(&r)
		expected := async.Error_Kind.Timeout

		if mode == 2 {
			expected = .Cancelled
		}

		testing.expect_value(t, state.result, expected)
		net.close(listener)
		async.destroy(&r)
	}
}

@(test)
connect_refusal_capacity_and_stale_handles_preserve_live_owner :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	listener, endpoint := connect_listener(net.IP4_Loopback)
	net.close(listener)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
	State :: struct {
		connecting: async.Connecting_Socket,
		done:       int,
		error:      async.Error_Kind,
	}

	state: State
	task := async.Task {
		data = &state,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			_, error := async.finish_connect(v.connecting)

			if error.kind == .Pending {
				return .Waiting
			}

			assert(error.kind == .Network_Error)
			assert(async.close_connect(v.connecting).kind == .Closed)
			v.error = error.kind
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task).kind == .None)
	connecting, error := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, time.Second))

	if error.kind == .None {
		state.connecting = connecting
		async.wake(&r, &task)
		async.start(&r)
		started := time.tick_now()
		for intrinsics.atomic_load(&state.done) == 0 {assert(time.tick_since(started) < time.Second); thread.yield()}
		async.wait_idle(&r)
		testing.expect_value(t, state.error, .Network_Error)
	} else {
		testing.expect_value(t, error.kind, .Network_Error)
	}

	async.destroy(&r)
	// Stale handle must not close a reused slot or an unrelated new stream.
	listener, endpoint = connect_listener(net.IP4_Loopback)
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	task = {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task).kind == .None)
	first, fe := async.begin_connect(&r, &task, endpoint)
	assert(fe.kind == .None)
	_, capacity := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, capacity.kind, .Capacity)
	assert(async.close_connect(first).kind == .None)
	second, se := async.begin_connect(&r, &task, endpoint)
	assert(se.kind == .None)
	testing.expect_value(t, async.close_connect(first).kind, .Closed)
	_, still_open := async.connect_bound_endpoint(second)
	testing.expect_value(t, still_open.kind, .None)
	testing.expect_value(t, async.close_connect(second).kind, .None)
	net.close(listener)
	async.destroy(&r)
}

@(test)
connect_expired_begin_and_cancelled_parked_owner_have_no_retained_socket :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	done: int
	task := async.Task {
		data = &done,
		resume = proc(_: rawptr) -> async.Resume_Result {panic("cancelled owner resumed")},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(cast(^int)p, 1)},
	}

	assert(async.register(&r, &task).kind == .None)
	_, early := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, 0))
	testing.expect_value(t, early.kind, .Timeout)
	_, shape := async.begin_connect(&r, &task, endpoint, {at = 1})
	testing.expect_value(t, shape.kind, .Invalid_Config)
	connecting, error := async.begin_connect(&r, &task, endpoint)
	assert(error.kind == .None)
	async.cancel(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, intrinsics.atomic_load(&done), 1)
	testing.expect_value(t, async.close_connect(connecting).kind, .Closed)
}

@(test)
connect_can_begin_inside_its_running_owner_then_park_for_stream_readiness :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	State :: struct {
		r:                    ^async.Runtime,
		owner:                ^async.Task,
		endpoint:             net.Endpoint,
		connecting:           async.Connecting_Socket,
		stream:               async.Socket,
		phase, done, pending: int,
	}

	state := State {
		r        = &r,
		endpoint = endpoint,
	}

	task := async.Task {
		data = &state,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p

			if v.phase == 0 {
				handle, error := async.begin_connect(v.r, v.owner, v.endpoint, async.deadline_after(v.r, time.Second))
				assert(error.kind == .None)
				v.connecting = handle
				v.phase = 1
			}

			if v.phase == 1 {
				stream, error := async.finish_connect(v.connecting)

				if error.kind == .Pending {
					v.pending += 1
					return .Waiting
				}

				assert(error.kind == .None)
				v.stream = stream
				v.phase = 2
			}

			// Stack storage may die on Pending: neither connection setup nor stream API
			// retains it; only readiness interest persists across the continuation.
			buffer: [1]u8
			n, error := async.read(v.stream, buffer[:])

			if error.kind == .Pending {
				return .Waiting
			}

			assert(error.kind == .None && n == 1 && buffer[0] == 17)
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	state.owner = &task
	assert(async.register(&r, &task).kind == .None)
	async.wake(&r, &task)
	async.start(&r)
	peer, _, ae := net.accept_tcp(listener)
	assert(ae == .None)
	defer net.close(peer)
	async.wait_idle(&r)
	assert(async.reserve(&r, {8, 8}).kind == .None)
	_, se := net.send_tcp(peer, []u8{17})
	assert(se == nil)
	started := time.tick_now()
	for intrinsics.atomic_load(&state.done) == 0 {assert(time.tick_since(started) < time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, state.phase, 2)
}

@(test)
connect_known_invalid_admission_does_not_attempt_native_io :: proc(t: ^testing.T) {
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	assert(net.set_blocking(listener, false) == nil)
	assert_empty := proc(listener: net.TCP_Socket) {
		peer, _, cause := net.accept_tcp(listener)

		if cause == .None {
			net.close(peer)
		}

		assert(cause == .Would_Block, "invalid admission attempted a native connection")
	}

	cpu: async.Runtime
	assert(async.init(&cpu, {workers = 1, task_capacity = 1, io_capacity = 0}).kind == .None)
	_, unsupported := async.begin_connect(&cpu, nil, endpoint)
	testing.expect_value(t, unsupported.kind, .Unsupported)
	assert_empty(listener)
	async.destroy(&cpu)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	_, unregistered := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, unregistered.kind, .Not_Registered)
	assert_empty(listener)
	assert(async.register(&r, &task).kind == .None)
	occupied, error := async.listen(&r, &task, {net.IP4_Loopback, 0})
	assert(error.kind == .None)
	_, capacity := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, capacity.kind, .Capacity)
	assert_empty(listener)
	assert(async.close(occupied).kind == .None)
	async.wake(&r, &task)
	_, busy := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, busy.kind, .Task_Busy)
	assert_empty(listener)
}

@(test)
connect_old_epoch_handle_cannot_touch_reinitialized_runtime :: proc(t: ^testing.T) {
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task).kind == .None)
	old, error := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, time.Second))
	assert(error.kind == .None)
	async.destroy(&r)
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	task = {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task).kind == .None)
	fresh, fe := async.listen(&r, &task, {net.IP4_Loopback, 0})
	assert(fe.kind == .None)
	_, stale := async.finish_connect(old)
	testing.expect_value(t, stale.kind, .Closed)
	testing.expect_value(t, async.close_connect(old).kind, .Closed)
	_, live := async.bound_endpoint(fresh)
	testing.expect_value(t, live.kind, .None)
}
