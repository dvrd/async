#+build darwin, linux
package async_test

import "base:intrinsics"
import "core:mem"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import rt "shared:async/runtime"

connect_listener :: proc(address: net.Address) -> (net.TCP_Socket, net.Endpoint) {
	socket, error := net.listen_tcp({address, 0})
	assert(error == nil)
	endpoint, cause := net.bound_endpoint(socket)
	assert(cause == .None)

	return socket, endpoint
}

@(test)
connect_transitions_to_stream_for_numeric_ipv4_ipv6_on_fixed_workers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)

	for address in ([]net.Address{net.IP4_Loopback, net.IP6_Loopback}) {
		for workers in ([?]int{1, 4}) {
			listener, endpoint := connect_listener(address)
			r: async.Runtime
			assert(async.init(&r, {workers = workers, task_capacity = 1, io_capacity = 1}) == nil)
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

						if error == .Pending {
							return .Waiting
						}

						assert(error == nil)
						v.stream = stream
						v.phase = 1
						// Consumed connecting handles cannot close/misinterpret the established FD.
						assert(async.close_connect(v.connecting) == .Bad_Socket)
						_, again := async.finish_connect(v.connecting, async.deadline_after(v.r, 0))
						assert(again == .Bad_Socket)
					}

					n, error := async.read(v.stream, v.byte[:])

					if error == .Pending {
						return .Waiting
					}

					assert(error == nil && n == 1 && v.byte[0] == 42)
					n, error = async.write(v.stream, v.byte[:])
					assert(error == nil && n == 1)
					return .Done
				},
				on_done = proc(p: rawptr) {
					v := cast(^State)p
					assert(async.close(v.stream) == .Handle_Closed)
					intrinsics.atomic_store(&v.done, 1)
				},
			}

			assert(async.register(&r, &task) == nil)
			connecting, error := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, time.Second))
			assert(error == nil)
			state.connecting = connecting
			local, be := async.connect_bound_endpoint(connecting)
			assert(be == nil && local.port != 0)
			// Wrong-task and all operation-kind guards preserve the connecting owner.
			_, wrong := async.finish_connect(connecting, async.deadline_after(&r, 0))
			assert(wrong == .Wrong_Task)
			b: [1]u8
			_, wrong = async.read(connecting._socket, b[:])
			assert(wrong == .Bad_Socket)
			_, wrong = async.write(connecting._socket, b[:])
			assert(wrong == .Bad_Socket)
			_, wrong = async.accept(connecting._socket)
			assert(wrong == .Bad_Socket)
			// Grow before the connection owner first executes, preserving its token/kind.
			assert(async.reserve(&r, {8, 8}) == nil)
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
			    0 {assert(time.tick_since(started) < 30 * time.Second); thread.yield()}
			async.wait_idle(&r)
			assert(async.close_connect(connecting) == .Handle_Closed)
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
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
		State :: struct {
			r:          ^async.Runtime,
			task:       ^async.Task,
			connecting: async.Connecting_Socket,
			mode:       int,
			done:       int,
			result:     async.Runtime_Error,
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
				v.result = error
				assert(async.close_connect(v.connecting) == .Handle_Closed)
				return .Done
			},
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
		}

		state.task = &task
		assert(async.register(&r, &task) == nil)
		deadline := async.deadline_after(&r, time.Second)

		if mode == 0 {
			deadline = async.deadline_after(&r, 5 * time.Millisecond)
		}

		connecting, error := async.begin_connect(&r, &task, endpoint, deadline)
		assert(error == nil)
		state.connecting = connecting
		// Invalid epoch/shape arguments never retire a valid existing owner.
		_, error = async.finish_connect(connecting, {epoch = r.epoch + 1, at = 1})
		assert(error == .Invalid_Config)
		_, error = async.finish_connect(connecting, {at = 1})
		assert(error == .Invalid_Config)
		_, be := async.connect_bound_endpoint(connecting)
		assert(be == nil)

		if mode == 0 {
			time.sleep(10 * time.Millisecond)
		}

		async.wake(&r, &task)
		async.start(&r)
		started := time.tick_now()
		for intrinsics.atomic_load(&state.done) == 0 {assert(time.tick_since(started) < time.Second); thread.yield()}
		async.wait_idle(&r)
		expected := async.General_Error.Deadline_Exceeded

		if mode == 2 {
			expected = async.General_Error.Host_Cancelled
		}

		testing.expect_value(t, state.result, expected)
		net.close(listener)
		async.destroy(&r)
	}
}

@(test)
connect_refusal_capacity_and_stale_handles_preserve_live_owner :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 3 * time.Minute)
	// Only ephemeral ports are handed out to the programs around this one, so
	// none of them can be listening on port 1 when it is dialed.
	endpoint := net.Endpoint{net.IP4_Loopback, 1}
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
	State :: struct {
		connecting: async.Connecting_Socket,
		done:       int,
		error:      async.Runtime_Error,
		closed:     async.Runtime_Error,
	}

	state: State
	task := async.Task {
		data = &state,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			_, error := async.finish_connect(v.connecting)

			if error == .Pending {
				return .Waiting
			}

			v.error = error
			v.closed = async.close_connect(v.connecting)
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task) == nil)
	connecting, error := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, time.Hour))

	if error == nil {
		state.connecting = connecting
		async.wake(&r, &task)
		async.start(&r)
		started := time.tick_now()
		for intrinsics.atomic_load(&state.done) == 0 {assert(time.tick_since(started) < time.Minute); thread.yield()}
		async.wait_idle(&r)
		testing.expectf(t, async.is_network_error(async.error_from_runtime(state.error)), "a network error: %v", state.error)
		testing.expectf(t, state.closed == .Handle_Closed, "the handle closed: %v", state.closed)
	} else {
		testing.expectf(t, async.is_network_error(async.error_from_runtime(error)), "a network error: %v", error)
	}

	async.destroy(&r)
	// Stale handle must not close a reused slot or an unrelated new stream.
	listener: net.TCP_Socket
	listener, endpoint = connect_listener(net.IP4_Loopback)
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	task = {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task) == nil)
	first, fe := async.begin_connect(&r, &task, endpoint)
	assert(fe == nil)
	_, capacity := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, capacity, .Capacity)
	assert(async.close_connect(first) == nil)
	second, se := async.begin_connect(&r, &task, endpoint)
	assert(se == nil)
	testing.expect_value(t, async.close_connect(first), .Handle_Closed)
	_, still_open := async.connect_bound_endpoint(second)
	testing.expect_value(t, still_open, nil)
	testing.expect_value(t, async.close_connect(second), nil)
	net.close(listener)
	async.destroy(&r)
}

@(test)
connect_expired_begin_and_cancelled_parked_owner_have_no_retained_socket :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	done: int
	task := async.Task {
		data = &done,
		resume = proc(_: rawptr) -> async.Resume_Result {panic("cancelled owner resumed")},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(cast(^int)p, 1)},
	}

	assert(async.register(&r, &task) == nil)
	_, early := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, 0))
	testing.expect_value(t, early, .Deadline_Exceeded)
	_, shape := async.begin_connect(&r, &task, endpoint, {at = 1})
	testing.expect_value(t, shape, .Invalid_Config)
	connecting, error := async.begin_connect(&r, &task, endpoint)
	assert(error == nil)
	async.cancel(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, intrinsics.atomic_load(&done), 1)
	testing.expect_value(t, async.close_connect(connecting), .Handle_Closed)
}

@(test)
connect_can_begin_inside_its_running_owner_then_park_for_stream_readiness :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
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
				assert(error == nil)
				v.connecting = handle
				v.phase = 1
			}

			if v.phase == 1 {
				stream, error := async.finish_connect(v.connecting)

				if error == .Pending {
					v.pending += 1
					return .Waiting
				}

				assert(error == nil)
				v.stream = stream
				v.phase = 2
			}

			// Stack storage may die on Pending: neither connection setup nor stream API
			// retains it; only readiness interest persists across the continuation.
			buffer: [1]u8
			n, error := async.read(v.stream, buffer[:])

			if error == .Pending {
				return .Waiting
			}

			assert(error == nil && n == 1 && buffer[0] == 17)
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	state.owner = &task
	assert(async.register(&r, &task) == nil)
	async.wake(&r, &task)
	async.start(&r)
	peer, _, ae := net.accept_tcp(listener)
	assert(ae == .None)
	defer net.close(peer)
	async.wait_idle(&r)
	assert(async.reserve(&r, {8, 8}) == nil)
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
	assert(async.init(&cpu, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	_, unsupported := async.begin_connect(&cpu, nil, endpoint)
	testing.expect_value(t, unsupported, .Unsupported_Operation)
	assert_empty(listener)
	async.destroy(&cpu)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	_, unregistered := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, unregistered, .Not_Registered)
	assert_empty(listener)
	assert(async.register(&r, &task) == nil)
	occupied, error := async.listen(&r, &task, {net.IP4_Loopback, 0})
	assert(error == nil)
	_, capacity := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, capacity, .Capacity)
	assert_empty(listener)
	assert(async.close(occupied) == nil)
	async.wake(&r, &task)
	_, busy := async.begin_connect(&r, &task, endpoint)
	testing.expect_value(t, busy, .Task_Busy)
	assert_empty(listener)
}

@(test)
connect_old_epoch_handle_cannot_touch_reinitialized_runtime :: proc(t: ^testing.T) {
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task) == nil)
	old, error := async.begin_connect(&r, &task, endpoint, async.deadline_after(&r, time.Second))
	assert(error == nil)
	async.destroy(&r)
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	task = {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task) == nil)
	fresh, fe := async.listen(&r, &task, {net.IP4_Loopback, 0})
	assert(fe == nil)
	_, stale := async.finish_connect(old)
	testing.expect_value(t, stale, .Handle_Closed)
	testing.expect_value(t, async.close_connect(old), .Handle_Closed)
	_, live := async.bound_endpoint(fresh)
	testing.expect_value(t, live, nil)
}

@(test)
udp_cannot_be_used_through_tcp_operations :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	State :: struct {
		socket: async.Datagram_Socket,
		done:   int,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			buffer: [1]u8
			_, error := async.read(v.socket._socket, buffer[:])
			assert(error == .Bad_Socket)
			_, error = async.write(v.socket._socket, buffer[:])
			assert(error == .Bad_Socket)
			_, error = async.accept(v.socket._socket)
			assert(error == .Bad_Socket)
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task) == nil)
	v.socket, _ = rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, intrinsics.atomic_load(&v.done), 1)
}

@(test)
udp_ipv6_roundtrip_empty_and_truncation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	peer, cause := net.make_unbound_udp_socket(.IP6)
	assert(cause == nil)
	defer net.close(peer)
	assert(net.bind(peer, {net.IP6_Loopback, 0}) == .None)
	assert(net.set_option(peer, .Receive_Timeout, time.Second) == nil)
	source, se := net.bound_endpoint(peer)
	assert(se == .None)
	State :: struct {
		socket:            async.Datagram_Socket,
		source:            net.Endpoint,
		buffer:            [4]u8,
		size, count, done: int,
		writing:           bool,
	}

	v := State {
		source = source,
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p

			if !v.writing {
				n, source, error := rt.receive_udp(v.socket, v.buffer[:])

				if error == .Pending {
					return .Waiting
				}

				assert(source == v.source)

				if v.count == 1 {
					assert(error == .Datagram_Truncated && n == 4)
				} else {
					assert(error == nil)
				}

				v.size = n
				v.writing = true
			}

			n, error := rt.send_udp(v.socket, v.source, v.buffer[:v.size])

			if error == .Pending {
				return .Waiting
			}

			assert(error == nil && n == v.size)
			v.count += 1
			v.writing = false
			return .Done if v.count == 3 else .Yield
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task) == nil)
	v.socket, _ = rt.bind_udp(&r, &task, {net.IP6_Loopback, 0})
	target, ee := rt.udp_bound_endpoint(v.socket)
	assert(ee == nil)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)

	for payload in ([?][]u8{[]u8{7}, []u8{1, 2, 3, 4, 5, 6, 7, 8}, nil}) {
		_, error := net.send_udp(peer, payload, target)
		assert(error == nil)
		buffer: [8]u8
		n, from, re := net.recv_udp(peer, buffer[:])
		assert(re == nil && from == target && n == min(len(payload), 4))

		for value, i in buffer[:n] {
			assert(value == payload[i])
		}
	}

	start := time.tick_now()
	for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(start) < time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, v.count, 3)
}

udp_peer :: proc() -> (net.UDP_Socket, net.Endpoint) {
	socket, error := net.make_unbound_udp_socket(.IP4)
	assert(error == nil)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, time.Second) == nil)
	endpoint, cause := net.bound_endpoint(socket)
	assert(cause == .None)

	return socket, endpoint
}

@(test)
udp_preserves_messages_sources_truncation_and_empty_payloads :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	a, ap := udp_peer()
	defer net.close(a)
	b, bp := udp_peer()
	defer net.close(b)
	State :: struct {
		socket:      async.Datagram_Socket,
		peers:       [4]net.Endpoint,
		buffer:      [8]u8,
		reply:       [2]u8,
		count, size: int,
		writing:     bool,
		peer:        net.Endpoint,
		done:        int,
	}

	v := State {
		peers = {ap, bp, ap, bp},
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p

			if !v.writing {
				n, peer, error := rt.receive_udp(v.socket, v.buffer[:])

				if error == .Pending {
					return .Waiting
				}

				assert(peer == v.peers[v.count])

				switch v.count {
				case 0:
					assert(error == nil && n == 2 && v.buffer[0] == 1 && v.buffer[1] == 2)
				case 1:
					assert(error == .Datagram_Truncated && n == 8 && v.buffer[0] == 9)
				case 2:
					assert(error == nil && n == 0) // Empty UDP is not EOF.
				case 3:
					assert(error == nil && n == 1 && v.buffer[0] == 42) // No truncated suffix.
				}

				v.size = n
				v.peer = peer
				v.reply = {u8(v.count), u8(n)}
				v.writing = true
			}

			data := v.reply[:]

			if v.count == 2 {
				data = nil
			}

			n, error := rt.send_udp(v.socket, v.peer, data)

			if error == .Pending {
				return .Waiting
			}

			assert(error == nil && n == len(data))
			v.count += 1
			v.writing = false
			return .Done if v.count == 4 else .Yield
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task) == nil)
	socket, error := rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(error == nil)
	v.socket = socket
	ep, ee := rt.udp_bound_endpoint(socket)
	assert(ee == nil)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	assert(async.reserve(&r, {8, 8}) == nil) // Grow while UDP readiness is armed.
	_, e := net.send_udp(a, []u8{1, 2}, ep)
	assert(e == nil)
	large: [20]u8

	for &x in large {
		x = 9
	}

	_, e = net.send_udp(b, large[:], ep)
	assert(e == nil)
	_, e = net.send_udp(a, nil, ep)
	assert(e == nil)
	_, e = net.send_udp(b, []u8{42}, ep)
	assert(e == nil)
	buffer: [8]u8

	for i in 0 ..< 4 {
		peer := a if i % 2 == 0 else b
		n, source, ce := net.recv_udp(peer, buffer[:])
		assert(ce == nil && source == ep)

		if i == 2 {
			assert(n == 0)
		} else {
			assert(n == 2 && buffer[0] == u8(i))
		}
	}

	start := time.tick_now()
	for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(start) < time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, v.count, 4)
	testing.expect_value(t, async.close(socket), .Handle_Closed)
}

@(test)
udp_deadline_cancel_and_shutdown_close_owned_socket :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)

	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
		State :: struct {
			r:        ^async.Runtime,
			socket:   async.Datagram_Socket,
			deadline: async.Deadline,
			result:   async.Runtime_Error,
			calls:    int,
			done:     int,
			closed:   bool,
		}

		v := State {
			r = &r,
		}

		task := async.Task {
			data = &v,
			resume = proc(p: rawptr) -> async.Resume_Result {
				v := cast(^State)p
				v.calls += 1
				buffer: [8]u8
				_, _, error := rt.receive_udp(v.socket, buffer[:], v.deadline)

				if error == .Pending {
					return .Waiting
				}

				v.result = error
				return .Done
			},
			on_done = proc(p: rawptr) {
				v := cast(^State)p
				v.closed = async.close(v.socket) == .Handle_Closed
				intrinsics.atomic_store(&v.done, 1)
			},
		}

		assert(async.register(&r, &task) == nil)
		v.socket, _ = rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})

		if mode == 0 {
			v.deadline = async.deadline_after(&r, 30 * time.Millisecond)
		}

		async.wake(&r, &task)
		async.start(&r)
		async.wait_idle(&r)

		if mode == 1 {
			async.cancel(&r, &task)
		}

		if mode == 2 {
			async.shutdown(&r)
		}

		start := time.tick_now()
		for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(start) < time.Second); thread.yield()}

		if mode != 2 {
			async.shutdown(&r)
		}

		assert(async.join(&r) == nil)
		testing.expect(t, v.closed)

		if mode == 0 {
			testing.expect_value(t, v.result, .Deadline_Exceeded)
		}

		if mode == 1 {
			// Cancellation retires a parked task without another resume call.
			testing.expect_value(t, v.result, nil)
			testing.expect_value(t, v.calls, 1)
		}

		async.destroy(&r)
	}
}

@(test)
udp_rejected_adoption_closes_descriptor_and_bad_arguments_do_no_io :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task) == nil)
	socket, error := rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(error == nil)
	defer async.close(socket)
	rejected, rejected_endpoint := udp_peer()
	_, error = async.adopt_udp(&r, &task, rejected)
	testing.expect_value(t, error, .Capacity)
	// Another test may already hold the descriptor number: only the socket bound here must be gone.
	reused, cause := net.bound_endpoint(rejected)
	testing.expect(t, cause != .None || reused != rejected_endpoint)
	_, _, error = rt.receive_udp(socket, nil)
	testing.expect_value(t, error, .Invalid_Config)
	too_large: [rt.MAX_DATAGRAM_PAYLOAD + 1]u8
	_, error = rt.send_udp(socket, {net.IP4_Loopback, 1}, too_large[:])
	testing.expect_value(t, error, .Invalid_Config)
	_, error = rt.send_udp(socket, {net.IP4_Loopback, 0}, nil)
	testing.expect_value(t, error, .Invalid_Config)
}

@(test)
udp_wrong_owner_capacity_and_stale_handles :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task) == nil)
	socket, error := rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(error == nil)
	_, error = rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, error, .Capacity)
	buffer: [8]u8
	_, _, error = rt.receive_udp(socket, buffer[:])
	testing.expect_value(t, error, .Wrong_Task)
	peer, ep := udp_peer()
	defer net.close(peer)
	_, error = rt.send_udp(socket, ep, buffer[:])
	testing.expect_value(t, error, .Wrong_Task)
	testing.expect_value(t, async.close(socket), nil)
	replacement, re := rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(re == nil)
	testing.expect_value(t, async.close(socket), .Handle_Closed)
	testing.expect_value(t, async.close(replacement), nil)
}

@(test)
udp_burst_readiness_before_and_after_parking :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)

	for workers in ([?]int{1, 4}) {
		r: async.Runtime
		assert(async.init(&r, {workers = workers, task_capacity = 1, io_capacity = 1}) == nil)
		State :: struct {
			socket:      async.Datagram_Socket,
			count, done: int,
		}

		v: State
		task := async.Task {
			data = &v,
			resume = proc(p: rawptr) -> async.Resume_Result {
				v := cast(^State)p
				buffer: [8]u8
				n, _, error := rt.receive_udp(v.socket, buffer[:])

				if error == .Pending {
					return .Waiting
				}

				assert(error == nil && n == 1 && buffer[0] == u8(v.count))
				v.count += 1
				return .Done if v.count == 64 else .Yield
			},
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
		}

		assert(async.register(&r, &task) == nil)
		v.socket, _ = rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})
		ep, error := rt.udp_bound_endpoint(v.socket)
		assert(error == nil)
		peer, _ := udp_peer()

		for i in 0 ..< 32 {
			_, cause := net.send_udp(peer, []u8{u8(i)}, ep)
			assert(cause == nil)
		}

		async.wake(&r, &task)
		async.start(&r)
		async.wait_idle(&r)

		for i in 32 ..< 64 {
			_, cause := net.send_udp(peer, []u8{u8(i)}, ep)
			assert(cause == nil)
		}

		start := time.tick_now()
		for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(start) < time.Second); thread.yield()}
		async.wait_idle(&r)
		testing.expect_value(t, v.count, 64)
		net.close(peer)
		async.destroy(&r)
	}
}

@(test)
udp_metadata_ipv6_roundtrip_empty_and_truncation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	peer, cause := net.make_unbound_udp_socket(.IP6)
	assert(cause == nil)
	defer net.close(peer)
	assert(net.bind(peer, {net.IP6_Loopback, 0}) == .None)
	assert(net.set_option(peer, .Receive_Timeout, time.Second) == nil)
	assert(net.udp_enable_ecn(peer, .IP6))
	source, se := net.bound_endpoint(peer)
	assert(se == .None)
	State :: struct {
		socket:            async.Datagram_Socket,
		source:            net.Endpoint,
		buffer:            [4]u8,
		size, count, done: int,
		writing:           bool,
	}

	v := State {
		source = source,
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p

			if !v.writing {
				n, source, metadata, error := rt.receive_udp_metadata(v.socket, v.buffer[:])

				if error == .Pending {
					return .Waiting
				}

				assert(source == v.source && metadata.ecn_valid && metadata.ecn == .CE)

				if v.count == 1 {
					assert(error == .Datagram_Truncated && n == 4)
				} else {
					assert(error == nil)
				}

				v.size = n
				v.writing = true
			}

			n, error := rt.send_udp_ecn(v.socket, v.source, v.buffer[:v.size], .ECT_0)

			if error == .Pending {
				return .Waiting
			}

			assert(error == nil && n == v.size)
			v.count += 1
			v.writing = false
			return .Done if v.count == 3 else .Yield
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task) == nil)
	v.socket, _ = rt.bind_udp(&r, &task, {net.IP6_Loopback, 0})
	enabled, enable_error := rt.udp_enable_ecn(v.socket, .IP6)
	assert(enabled && enable_error == nil)
	target, ee := rt.udp_bound_endpoint(v.socket)
	assert(ee == nil)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)

	for payload in ([?][]u8{[]u8{7}, []u8{1, 2, 3, 4, 5, 6, 7, 8}, nil}) {
		_, error := net.send_udp_ecn(peer, payload, target, .CE)
		assert(error == nil)
		buffer: [8]u8
		n, from, metadata, re := net.recv_udp_metadata(peer, buffer[:])
		assert(metadata.ecn_valid && metadata.ecn == .ECT_0)
		assert(re == nil && from == target && n == min(len(payload), 4))

		for value, i in buffer[:n] {
			assert(value == payload[i])
		}
	}

	start := time.tick_now()
	for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(start) < time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, v.count, 3)
}

@(test)
udp_metadata_deadline_cancel_and_shutdown :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)

	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
		State :: struct {
			r:        ^async.Runtime,
			socket:   async.Datagram_Socket,
			deadline: async.Deadline,
			result:   async.Runtime_Error,
			calls:    int,
			done:     int,
			closed:   bool,
		}

		v := State {
			r = &r,
		}

		task := async.Task {
			data = &v,
			resume = proc(p: rawptr) -> async.Resume_Result {
				v := cast(^State)p
				v.calls += 1
				buffer: [8]u8
				_, _, _, error := rt.receive_udp_metadata(v.socket, buffer[:], v.deadline)

				if error == .Pending {
					return .Waiting
				}

				v.result = error
				return .Done
			},
			on_done = proc(p: rawptr) {
				v := cast(^State)p
				v.closed = async.close(v.socket) == .Handle_Closed
				intrinsics.atomic_store(&v.done, 1)
			},
		}

		assert(async.register(&r, &task) == nil)
		v.socket, _ = rt.bind_udp(&r, &task, {net.IP4_Loopback, 0})

		if mode == 0 {
			v.deadline = async.deadline_after(&r, 30 * time.Millisecond)
		}

		async.wake(&r, &task)
		async.start(&r)
		async.wait_idle(&r)

		if mode == 1 {
			async.cancel(&r, &task)
		}

		if mode == 2 {
			async.shutdown(&r)
		}

		start := time.tick_now()
		for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(start) < time.Second); thread.yield()}

		if mode != 2 {
			async.shutdown(&r)
		}

		assert(async.join(&r) == nil)
		testing.expect(t, v.closed)

		if mode == 0 {
			testing.expect_value(t, v.result, .Deadline_Exceeded)
		}

		if mode == 1 {
			// Cancellation retires a parked task without another resume call.
			testing.expect_value(t, v.result, nil)
			testing.expect_value(t, v.calls, 1)
		}

		async.destroy(&r)
	}
}

DNS_State :: struct {
	query:       async.DNS_Query,
	task:        async.Task,
	tx:          [512]u8,
	rx:          [512]u8,
	aliases:     [9]async.DNS_Name,
	results:     [4]net.Endpoint,
	ids:         [8]u16,
	count, done: int,
	status:      async.DNS_Status,
	calls:       int,
}

dns_setup :: proc(s: ^DNS_State, r: ^async.Runtime) {
	s.ids = {1, 2, 3, 4, 5, 6, 7, 8}
	s.task = async.Task {
		data = s,
		resume = proc(p: rawptr) -> async.Resume_Result {
			s := cast(^DNS_State)p
			s.calls += 1
			original := context
			defer context = original
			context.allocator = mem.panic_allocator()
			context.temp_allocator = mem.panic_allocator()
			state, error := async.finish_dns(&s.query)

			if state == .Done {
				s.status = error.status
				s.count = len(async.dns_results(&s.query))
			}

			return state
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^DNS_State)p).done, 1)},
	}

	assert(async.register(r, &s.task) == nil)
}
dns_work :: proc(s: ^DNS_State) -> async.DNS_Workspace {
	return {s.tx[:], s.rx[:], s.aliases[:], s.results[:]}
}
dns_config :: proc(
	s: ^DNS_State,
	servers: []net.Endpoint,
	attempt_timeout: time.Duration = time.Second,
) -> async.DNS_Config {
	return {
		nameservers = servers,
		ids = s.ids[:],
		max_queries = 8,
		rounds = 1,
		attempt_timeout = attempt_timeout,
		max_messages = 16,
	}
}
dns_wait :: proc(s: ^DNS_State) {
	start := time.tick_now()
	for intrinsics.atomic_load(&s.done) == 0 {assert(time.tick_since(start) < time.Minute); thread.yield()}
}
DNS_Answer_Error :: struct {
	kind:    enum {
		None,
		Receive,
		Short_Packet,
		Send,
	},
	receive: net.UDP_Recv_Error,
	send:    net.UDP_Send_Error,
	count:   int,
}

// Return fixture failures instead of trapping while Runtime workers still own
// the test's stack. The caller joins them before reporting an expectation.
dns_answer :: proc(peer: net.UDP_Socket, mode: int = 0) -> DNS_Answer_Error {
	packet: [1024]u8
	n, from, error := net.recv_udp(peer, packet[:])
	if error != nil {
		return {kind = .Receive, receive = error, count = n}
	}
	if n < 17 {
		return {kind = .Short_Packet, count = n}
	}
	packet[2] = 0x81
	packet[3] = 0x80
	packet[6] = 0
	packet[7] = 1

	if mode == 1 {
		packet[2] = 0x83
	} // TC
	if mode == 2 {
		packet[0] = 99
	} // wrong ID; caller sends a valid response next
	if mode == 3 {
		packet[13] = 'x'
	} // wrong question
	at := n
	packet[at] = 0xc0
	packet[at + 1] = 12
	packet[at + 2] = 0
	packet[at + 3] = 1
	packet[at + 4] = 0
	packet[at + 5] = 1
	packet[at + 6] = 0
	packet[at + 7] = 0
	packet[at + 8] = 0
	packet[at + 9] = 0
	packet[at + 10] = 0
	packet[at + 11] = 4
	packet[at + 12] = 127
	packet[at + 13] = 0
	packet[at + 14] = 0
	packet[at + 15] = 42

	if mode == 5 {
		spoof, _ := udp_peer()
		_, se := net.send_udp(spoof, packet[:at + 16], from)
		net.close(spoof)
		if se != nil {
			return {kind = .Send, send = se}
		}
	}

	size := at + 16

	if mode == 4 {
		size = 700
	}

	_, se := net.send_udp(peer, packet[:size], from)
	if se != nil {
		return {kind = .Send, send = se}
	}

	if mode == 2 || mode == 3 {
		packet[0] = 1
		packet[1] = 0 // restore little test ID below
		packet[0] = 0
		packet[1] = 1
		packet[13] = 't'
		_, se = net.send_udp(peer, packet[:at + 16], from)
		if se != nil {
			return {kind = .Send, send = se}
		}
	}

	return {}
}

// A TCP listener on the UDP peer's address and port: where a query asks again
// after a truncated answer (RFC 7766 section 5). Non-blocking, so that
// dns_answer_tcp gives up instead of hanging when no connection comes.
dns_tcp_peer :: proc(ep: net.Endpoint) -> (net.TCP_Socket, bool) {
	socket, error := net.listen_tcp(ep)
	if error != nil {
		return {}, false
	}
	if net.set_blocking(socket, false) != nil {
		net.close(socket)
		return {}, false
	}

	return socket, true
}

// Accepts the query's TCP connection, reads its question (a 2-byte length,
// then the message) and answers it in full with one A record, 127.0.0.53,
// which no UDP answer here carries. The answer's length goes out one byte at a
// time and the message after it, so the query reads both in parts.
dns_answer_tcp :: proc(listener: net.TCP_Socket) -> DNS_Answer_Error {
	client: net.TCP_Socket
	start := time.tick_now()
	for {
		accepted, _, error := net.accept_tcp(listener)
		if error == nil {
			client = accepted
			break
		}
		if error != .Would_Block || time.tick_since(start) > time.Minute {
			return {kind = .Receive}
		}
		time.sleep(time.Millisecond)
	}
	defer net.close(client)
	if net.set_blocking(client, true) != nil || net.set_option(client, .Receive_Timeout, time.Minute) != nil {
		return {kind = .Receive}
	}
	packet: [1024]u8
	have := 0
	for have < 2 || have < 2 + (int(packet[0]) << 8 | int(packet[1])) {
		n, error := net.recv_tcp(client, packet[have:])
		if error != nil || n == 0 {
			return {kind = .Receive, count = have}
		}
		have += n
	}
	n := have - 2
	if n < 17 || n != int(packet[0]) << 8 | int(packet[1]) {
		return {kind = .Short_Packet, count = n}
	}
	message := packet[2:]
	message[2] = 0x81
	message[3] = 0x80
	message[6] = 0
	message[7] = 1
	answer := [16]u8{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 53}
	copy(message[n:], answer[:])
	size := n + len(answer)
	packet[0], packet[1] = u8(size >> 8), u8(size)
	for part in ([][]u8{packet[0:1], packet[1:2], packet[2:2 + size]}) {
		if _, error := net.send_tcp(client, part); error != nil {
			return {kind = .Send}
		}
		time.sleep(20 * time.Millisecond)
	}

	return {}
}

dns_answer_or_cleanup :: proc(t: ^testing.T, runtime: ^async.Runtime, peer: net.UDP_Socket, mode: int = 0) -> bool {
	return dns_peer_result(t, runtime, dns_answer(peer, mode))
}

dns_peer_result :: proc(t: ^testing.T, runtime: ^async.Runtime, error: DNS_Answer_Error) -> bool {
	if error.kind == .None {
		return true
	}
	// Fatal assertions bypass Odin defers. Join first so the next test cannot
	// reuse stack storage still referenced by a scheduler or reactor worker.
	cleanup := async.destroy(runtime)
	testing.expect_value(t, cleanup, nil)
	testing.expectf(
		t,
		false,
		"DNS peer failure: kind=%v receive=%v send=%v count=%d",
		error.kind,
		error.receive,
		error.send,
		error.count,
	)

	return false
}

@(test)
dns_numeric_path_capacity_and_overlap :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	defer async.destroy(&r)
	s: DNS_State
	dns_setup(&s, &r)
	deadline := async.deadline_after(&r, time.Second)
	e := async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 443, .A_Only, {}, dns_work(&s), deadline)
	testing.expect_value(t, e.status, .Success)
	testing.expect_value(t, len(async.dns_results(&s.query)), 1)
	// Result storage remains valid after query completion.
	testing.expect_value(t, s.results[0], net.Endpoint{net.IP4_Loopback, 443})
	e = async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"test.invalid",
		443,
		.A_Only,
		dns_config(&s, []net.Endpoint{{net.IP4_Loopback, 53}}),
		dns_work(&s),
		deadline,
	)
	testing.expect_value(t, e.status, .Network)
	testing.expect_value(t, e.cause, .Capacity)
	work := dns_work(&s)
	work.rx = work.tx
	e = async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 443, .A_Only, {}, work, deadline)
	testing.expect_value(t, e.status, .Invalid_Config)
	e = async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 65536, .A_Only, {}, dns_work(&s), deadline)
	testing.expect_value(t, e.status, .Invalid_Config)
}

// begin_dns refuses a configuration out of its bounds with Invalid_Config
// before it opens a socket: 0 or 9 nameservers, a nameserver without an
// address or with port 0 or 65536, rounds 0 or 5, a non-positive attempt
// timeout, a negative Resolution Delay, more queries than IDs.
@(test)
dns_config_out_of_bounds_is_refused_before_any_socket :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	defer async.destroy(&r)
	s: DNS_State
	dns_setup(&s, &r)
	deadline := async.deadline_after(&r, time.Second)
	server := []net.Endpoint{{net.IP4_Loopback, 53}}
	nine: [9]net.Endpoint
	for &e in nine {
		e = {net.IP4_Loopback, 53}
	}
	Case :: struct {
		name:   string,
		change: proc(c: ^async.DNS_Config, nine: []net.Endpoint),
	}
	cases := []Case {
		{"no nameserver", proc(c: ^async.DNS_Config, _: []net.Endpoint) {c.nameservers = nil}},
		{"nine nameservers", proc(c: ^async.DNS_Config, nine: []net.Endpoint) {c.nameservers = nine}},
		{"a nil address", proc(c: ^async.DNS_Config, nine: []net.Endpoint) {nine[0] = {nil, 53}; c.nameservers = nine[:1]}},
		{"port 0", proc(c: ^async.DNS_Config, nine: []net.Endpoint) {nine[0] = {net.IP4_Loopback, 0}; c.nameservers = nine[:1]}},
		{"port 65536", proc(c: ^async.DNS_Config, nine: []net.Endpoint) {nine[0] = {net.IP4_Loopback, 65536}; c.nameservers = nine[:1]}},
		{"rounds 0", proc(c: ^async.DNS_Config, _: []net.Endpoint) {c.rounds = 0}},
		{"rounds 5", proc(c: ^async.DNS_Config, _: []net.Endpoint) {c.rounds = 5}},
		{"attempt timeout 0", proc(c: ^async.DNS_Config, _: []net.Endpoint) {c.attempt_timeout = 0}},
		{"negative attempt timeout", proc(c: ^async.DNS_Config, _: []net.Endpoint) {c.attempt_timeout = -time.Second}},
		{"negative resolution delay", proc(c: ^async.DNS_Config, _: []net.Endpoint) {c.resolution_delay = -time.Millisecond}},
		{"more queries than ids", proc(c: ^async.DNS_Config, _: []net.Endpoint) {c.max_queries = len(c.ids) + 1}},
	}
	for c in cases {
		config := dns_config(&s, server)
		c.change(&config, nine[:])
		e := async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(&s), deadline)
		testing.expectf(t, e.status == .Invalid_Config, "%s: %v", c.name, e.status)
		testing.expect_value(t, r.reactors[0].free_count, 2)
	}

	// The same configuration within its bounds opens the query.
	e := async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, dns_config(&s, server), dns_work(&s), deadline)
	testing.expect_value(t, e.status, async.DNS_Status.Success)
	testing.expect_value(t, async.close_dns(&s.query).status, async.DNS_Status.Cancelled)
}

// A literal of the other family than the one asked is No_Data at once: no
// question, no socket, and no nameserver needed.
@(test)
dns_literal_of_the_other_family_is_no_data :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	s: DNS_State
	dns_setup(&s, &r)
	deadline := async.deadline_after(&r, time.Second)
	Case :: struct {
		host:   string,
		family: async.DNS_Family,
	}
	for c in ([]Case{{"127.0.0.1", .AAAA_Only}, {"::1", .A_Only}, {"2001:db8::1", .A_Only}}) {
		e := async.begin_dns(&r, &s.task, &s.query, c.host, 443, c.family, {}, dns_work(&s), deadline)
		testing.expectf(t, e.status == .No_Data, "%s %v: %v", c.host, c.family, e.status)
		testing.expect_value(t, len(async.dns_results(&s.query)), 0)
		testing.expect_value(t, r.reactors[0].free_count, 1)
	}
	// Both families take either literal.
	for host in ([]string{"127.0.0.1", "::1"}) {
		for family in ([]async.DNS_Family{.Both_A_First, .Both_AAAA_First}) {
			e := async.begin_dns(&r, &s.task, &s.query, host, 443, family, {}, dns_work(&s), deadline)
			testing.expectf(t, e.status == .Success, "%s %v: %v", host, family, e.status)
			testing.expect_value(t, len(async.dns_results(&s.query)), 1)
		}
	}
}

@(test)
dns_loopback_success_tc_wrong_id_question_and_whole_query_visibility :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 3 * time.Minute)

	for mode in 0 ..< 7 {
		r: async.Runtime
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
		defer if r.epoch != 0 {
			async.destroy(&r)
		}
		peer, ep := udp_peer()
		// A truncated answer (TC, 1, or too large for rx, 4) is asked again over
		// TCP on the same address and port; in mode 6 nothing listens there.
		tcp: net.TCP_Socket
		tcp_open := false
		for mode == 1 || mode == 4 {
			tcp, tcp_open = dns_tcp_peer(ep)
			if tcp_open {
				break
			}
			net.close(peer)
			peer, ep = udp_peer()
		}
		defer net.close(peer)
		defer if tcp_open {
			net.close(tcp)
		}
		assert(net.set_option(peer, .Receive_Timeout, time.Minute) == nil)
		s: DNS_State
		dns_setup(&s, &r)
		config := dns_config(&s, []net.Endpoint{ep}, time.Minute)
		e := async.begin_dns(
			&r,
			&s.task,
			&s.query,
			"test.invalid",
			443,
			.A_Only,
			config,
			dns_work(&s),
			async.deadline_after(&r, time.Hour),
		)
		assert(e.status == .Success)
		assert(len(async.dns_results(&s.query)) == 0)
		async.wake(&r, &s.task)
		async.start(&r)
		if !dns_answer_or_cleanup(t, &r, peer, 1 if mode == 6 else mode) {
			return
		}
		if tcp_open && !dns_peer_result(t, &r, dns_answer_tcp(tcp)) {
			return
		}
		dns_wait(&s)
		async.wait_idle(&r)

		if mode == 6 {
			// The truncated answer's server refuses TCP, and no other is left.
			testing.expect_value(t, s.status, .Network)
			testing.expect_value(t, s.count, 0)
		} else {
			testing.expect_value(t, s.status, .Success)
			testing.expect_value(t, s.count, 1)
		}
		if mode == 1 || mode == 4 {
			// The TCP answer is the one taken, and it answered the same
			// question: no new query ID.
			testing.expect_value(t, s.results[0], net.Endpoint{net.IP4_Address{127, 0, 0, 53}, 443})
			testing.expect_value(t, s.query._sent, 1)
		}

		testing.expect_value(t, async.close_dns(&s.query).status, s.status)
		async.destroy(&r)
	}
}

@(test)
dns_silence_deadline_cancel_capacity_and_stale_copy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
		peer, ep := udp_peer()
		s, other: DNS_State
		dns_setup(&s, &r)
		dns_setup(&other, &r)
		wait := 40 * time.Millisecond if mode == 0 else time.Hour
		deadline := async.deadline_after(&r, wait)
		config := dns_config(&s, []net.Endpoint{ep}, wait / 2)
		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(&s), deadline).status ==
			.Success,
		)
		copy_query := s.query
		testing.expect_value(t, async.close_dns(&copy_query).status, .Invalid_Config)
		e := async.begin_dns(
			&r,
			&other.task,
			&other.query,
			"test.invalid",
			443,
			.A_Only,
			dns_config(&other, []net.Endpoint{ep}, 20 * time.Millisecond),
			dns_work(&other),
			deadline,
		)
		testing.expect_value(t, e.cause, .Capacity)
		async.wake(&r, &s.task)
		async.start(&r)
		async.wait_idle(&r)

		if mode == 1 {
			async.cancel(&r, &s.task)
		}

		if mode == 2 {
			testing.expect_value(t, async.close_dns(&s.query).status, .Cancelled)
		}

		dns_wait(&s)
		async.wait_idle(&r)

		if mode == 0 {
			testing.expect_value(t, s.status, .Timeout)
		}

		testing.expect_value(t, len(async.dns_results(&s.query)), 0)
		// The one slot is reclaimed even when scheduler cancellation omitted resume.
		other.query = {}
		e = async.begin_dns(
			&r,
			&other.task,
			&other.query,
			"test.invalid",
			443,
			.A_Only,
			dns_config(&other, []net.Endpoint{ep}, 20 * time.Millisecond),
			dns_work(&other),
			async.deadline_after(&r, time.Second),
		)
		testing.expect_value(t, e.status, .Success)
		async.close_dns(&other.query)
		net.close(peer)
		async.destroy(&r)
	}
}

@(test)
dns_two_queries_have_independent_owned_workspaces :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 2, io_capacity = 2}) == nil)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	a, ap := udp_peer()
	defer net.close(a)
	b, bp := udp_peer()
	defer net.close(b)
	assert(net.set_option(a, .Receive_Timeout, 5 * time.Second) == nil)
	assert(net.set_option(b, .Receive_Timeout, 5 * time.Second) == nil)
	x, y: DNS_State
	dns_setup(&x, &r)
	dns_setup(&y, &r)

	for s, i in ([2]^DNS_State{&x, &y}) {
		ep := ap if i == 0 else bp
		config := dns_config(s, []net.Endpoint{ep})
		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(s), async.deadline_after(&r, 5 * time.Second)).status ==
			.Success,
		)
		async.wake(&r, &s.task)
	}

	async.start(&r)
	if !dns_answer_or_cleanup(t, &r, b) {
		return
	}
	if !dns_answer_or_cleanup(t, &r, a) {
		return
	}
	dns_wait(&x)
	dns_wait(&y)
	async.wait_idle(&r)
	testing.expect_value(t, x.status, .Success)
	testing.expect_value(t, y.status, .Success)
	x.results[0].port = 123
	testing.expect_value(t, y.results[0].port, 443)
}

// One reactor slot: the families are asked in turn. A's addresses stand when
// AAAA's answer is truncated, as one family's failure no longer fails a query
// whose other family has addresses.
@(test)
dns_both_families_in_one_slot_keep_a_when_aaaa_is_truncated :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	peer, ep := udp_peer()
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
	s: DNS_State
	dns_setup(&s, &r)
	config := dns_config(&s, []net.Endpoint{ep})
	config.attempt_timeout = time.Second
	assert(
		async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .Both_A_First, config, dns_work(&s), async.deadline_after(&r, 5 * time.Second)).status ==
		.Success,
	)
	async.wake(&r, &s.task)
	async.start(&r)
	if !dns_answer_or_cleanup(t, &r, peer) {
		return
	}
	if !dns_answer_or_cleanup(t, &r, peer, 1) {
		return
	}
	dns_wait(&s)
	async.wait_idle(&r)
	testing.expect_value(t, s.status, .Success)
	testing.expect_value(t, s.count, 1)
	testing.expect_value(t, s.results[0], net.Endpoint{net.IP4_Address{127, 0, 0, 42}, 443})
	testing.expect_value(t, r.reactors[0].free_count, 1)
}

@(test)
dns_connect_numeric_same_deadline_and_no_application_writes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	listener, endpoint := connect_listener(net.IP4_Loopback)
	defer net.close(listener)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	State :: struct {
		dns:    DNS_State,
		dial:   async.DNS_Connect,
		stream: async.Socket,
		done:   int,
		error:  async.DNS_Error,
	}

	s: State
	dns_setup(&s.dns, &r)
	s.dns.task.data = &s
	s.dns.task.resume = proc(p: rawptr) -> async.Resume_Result {
		s := cast(^State)p
		original := context
		defer context = original
		context.allocator = mem.panic_allocator()
		context.temp_allocator = mem.panic_allocator()
		stream, result, error := async.finish_dns_connect(&s.dial)

		if result == .Done {
			s.stream = stream
			s.error = error
		}

		return result
	}

	s.dns.task.on_done = proc(p: rawptr) {
		intrinsics.atomic_store(&(cast(^State)p).done, 1)
	}

	assert(
		async.begin_dns(&r, &s.dns.task, &s.dns.query, "127.0.0.1", endpoint.port, .A_Only, {}, dns_work(&s.dns), async.deadline_after(&r, time.Second)).status ==
		.Success,
	)
	assert(async.begin_dns_connect(&s.dial, &s.dns.query).status == .Success)
	async.wake(&r, &s.dns.task)
	async.start(&r)
	peer, _, error := net.accept_tcp(listener)
	assert(error == nil)
	defer net.close(peer)
	start := time.tick_now()

	for intrinsics.atomic_load(&s.done) == 0 {
		assert(time.tick_since(start) < 30 * time.Second)
		thread.yield()
	}

	async.wait_idle(&r)
	testing.expect_value(t, s.error.status, .Success)
	assert(net.set_option(peer, .Receive_Timeout, time.Second) == nil)
	bytes: [1]u8
	n, cause := net.recv_tcp(peer, bytes[:])
	testing.expect_value(t, n, 0)
	testing.expect(t, cause == nil)
}

// The message cap counts answers to the query's questions (here a truncated
// one) and fails a query without partial results. The query cap ends
// only the family it leaves without an ID: with one query for both families,
// A is asked and answers, and AAAA ends with Limit.
@(test)
dns_explicit_query_and_message_caps :: proc(t: ^testing.T) {
	for mode in 0 ..< 2 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
		defer if r.epoch != 0 {
			async.destroy(&r)
		}
		peer, ep := udp_peer()
		tcp: net.TCP_Socket
		tcp_open := false
		// The message cap is read once the truncated answer's question is on
		// TCP: the listener holds the connection, and no answer comes.
		for mode == 1 {
			tcp, tcp_open = dns_tcp_peer(ep)
			if tcp_open {
				break
			}
			net.close(peer)
			peer, ep = udp_peer()
		}
		defer net.close(peer)
		defer if tcp_open {
			net.close(tcp)
		}
		assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
		s: DNS_State
		dns_setup(&s, &r)
		config := dns_config(&s, []net.Endpoint{ep})
		family := async.DNS_Family.A_Only

		if mode == 0 {
			config.max_queries = 1
			family = .Both_A_First
		} else {
			config.max_messages = 1
		}

		assert(
			async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, family, config, dns_work(&s), async.deadline_after(&r, 5 * time.Second)).status ==
			.Success,
		)
		async.wake(&r, &s.task)
		async.start(&r)
		if !dns_answer_or_cleanup(t, &r, peer, 0 if mode == 0 else 1) {
			return
		}
		dns_wait(&s)
		async.wait_idle(&r)
		if mode == 0 {
			testing.expect_value(t, s.status, .Success)
			testing.expect_value(t, len(async.dns_results(&s.query)), 1)
			testing.expect_value(t, s.query._lanes[1]._error.status, .Limit)
		} else {
			testing.expect_value(t, s.status, .Limit)
			testing.expect_value(t, len(async.dns_results(&s.query)), 0)
		}
		async.destroy(&r)
	}
}

@(test)
dns_connect_fallback_absolute_budget_and_parked_abandonment :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 3 * time.Minute)

	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
		defer if r.epoch != 0 {
			async.destroy(&r)
		}
		reserved, reserve_error := net.create_socket(.IP4, .TCP)
		assert(reserve_error == nil)
		assert(net.bind(reserved, {net.IP4_Loopback, 0}) == nil)
		reserved_closed := false
		defer if !reserved_closed {
			net.close(reserved)
		}
		reserved_endpoint, bound_error := net.bound_endpoint(reserved)
		assert(bound_error == nil)
		listener, listen_error := net.listen_tcp({net.IP6_Loopback, reserved_endpoint.port})
		assert(listen_error == nil)
		defer net.close(listener)
		endpoint := net.Endpoint{net.IP6_Loopback, reserved_endpoint.port}
		peer, ep := udp_peer()
		defer net.close(peer)

		if mode == 0 {
			assert(net.set_option(peer, .Receive_Timeout, time.Minute) == nil)
		}

		State :: struct {
			dns:   DNS_State,
			dial:  async.DNS_Connect,
			done:  int,
			error: async.DNS_Error,
		}

		s: State
		dns_setup(&s.dns, &r)
		s.dns.task.data = &s
		s.dns.task.resume = proc(p: rawptr) -> async.Resume_Result {
			s := cast(^State)p
			original := context
			defer context = original
			context.allocator = mem.panic_allocator()
			context.temp_allocator = mem.panic_allocator()
			_, result, error := async.finish_dns_connect(&s.dial)

			if result == .Done {
				s.error = error
			}

			return result
		}

		s.dns.task.on_done = proc(p: rawptr) {
			intrinsics.atomic_store(&(cast(^State)p).done, 1)
		}

		config := dns_config(&s.dns, []net.Endpoint{ep})
		config.attempt_timeout = time.Minute
		config.resolution_delay = time.Minute
		host := "test.invalid" if mode == 0 || mode == 2 else "127.0.0.1"
		duration := time.Millisecond if mode == 1 else time.Hour
		deadline := async.deadline_after(&r, duration)
		family := async.DNS_Family.Both_A_First if mode == 0 else .A_Only
		assert(
			async.begin_dns(&r, &s.dns.task, &s.dns.query, host, endpoint.port, family, config, dns_work(&s.dns), deadline).status ==
			.Success,
		)
		assert(async.begin_dns_connect(&s.dial, &s.dns.query).status == .Success)

		if mode == 1 {
			time.sleep(3 * time.Millisecond)
		}

		async.wake(&r, &s.dns.task)
		async.start(&r)

		if mode == 0 {
			for family_index in 0 ..< 2 {
				packet: [512]u8
				n, from, error := net.recv_udp(peer, packet[:])

				if error != nil || n < 17 {
					if !dns_peer_result(t, &r, {kind = .Receive, receive = error, count = n}) {
						return
					}
				}

				if family_index == 1 {
					net.close(reserved)
					reserved_closed = true
				}

				packet[2] = 0x81
				packet[3] = 0x80
				packet[6] = 0
				packet[7] = 1
				at := n
				packet[at] = 0xc0
				packet[at + 1] = 12
				packet[at + 2] = 0
				packet[at + 3] = packet[n - 3]
				packet[at + 4] = 0
				packet[at + 5] = 1

				for i in at + 6 ..< at + 11 {
					packet[i] = 0
				}

				size := 4 if packet[n - 3] == 1 else 16
				packet[at + 11] = u8(size)

				if size == 4 {
					packet[at + 12] = 127
					packet[at + 15] = 1
				} else {
					packet[at + 27] = 1
				}

				_, send_error := net.send_udp(peer, packet[:at + 12 + size], from)

				if send_error != nil {
					if !dns_peer_result(t, &r, {kind = .Send, send = send_error}) {
						return
					}
				}
			}
		}

		if mode == 2 {
			async.wait_idle(&r)
			testing.expect_value(t, async.close_dns_connect(&s.dial).status, .Cancelled)
		}

		start := time.tick_now()
		for intrinsics.atomic_load(&s.done) == 0 {assert(time.tick_since(start) < time.Minute); thread.yield()}
		async.wait_idle(&r)
		expected := async.DNS_Status.Success if mode == 0 else .Timeout if mode == 1 else .Cancelled
		testing.expect_value(t, s.error.status, expected)

		if mode == 0 && s.error.status == .Success {
			accepted, _, error := net.accept_tcp(listener)
			assert(error == nil)
			net.close(accepted)
		}

		async.destroy(&r)
	}
}

@(test)
dns_cname_followup_consumes_fresh_id_and_copies_nameservers :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	peer, ep := udp_peer()
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
	s: DNS_State
	dns_setup(&s, &r)
	servers := [1]net.Endpoint{ep}
	config := dns_config(&s, servers[:])
	config.attempt_timeout = time.Second
	assert(
		async.begin_dns(&r, &s.task, &s.query, "test.invalid", 443, .A_Only, config, dns_work(&s), async.deadline_after(&r, 5 * time.Second)).status ==
		.Success,
	)
	servers[0] = {}
	async.wake(&r, &s.task)
	async.start(&r)
	packet: [512]u8
	n, from, error := net.recv_udp(peer, packet[:])

	if error != nil || n < 17 {
		if !dns_peer_result(t, &r, {kind = .Receive, receive = error, count = n}) {
			return
		}
	}

	packet[2] = 0x81
	packet[3] = 0x80
	packet[6] = 0
	packet[7] = 1
	packet[n] = 0xc0
	packet[n + 1] = 12
	packet[n + 2] = 0
	packet[n + 3] = 5
	packet[n + 4] = 0
	packet[n + 5] = 1

	for i in n + 6 ..< n + 11 {
		packet[i] = 0
	}

	packet[n + 11] = 7
	packet[n + 12] = 5
	alias := "alias"
	copy(packet[n + 13:n + 18], transmute([]u8)alias)
	packet[n + 18] = 0
	_, send_error := net.send_udp(peer, packet[:n + 19], from)

	if send_error != nil {
		if !dns_peer_result(t, &r, {kind = .Send, send = send_error}) {
			return
		}
	}

	if !dns_answer_or_cleanup(t, &r, peer) {
		return
	}
	dns_wait(&s)
	async.wait_idle(&r)
	testing.expect_value(t, s.status, .Success)
	testing.expect_value(t, s.query._sent, 2)
	testing.expect_value(t, s.query._lanes[0]._id, u16(2))
	testing.expect_value(t, s.count, 1)
}

// A broadcast address cannot be sent to from a socket without SO_BROADCAST:
// the kernel refuses the datagram at once with EACCES. On Linux that holds for
// 127.255.255.255, the broadcast route the kernel adds to the local table for
// lo's 127.0.0.1/8. Linux resolves 255.255.255.255 through the default route
// and reuses the entry that route caches per CPU: once anything in the network
// namespace has connected or sent through the gateway (another suite's dial to
// 192.0.2.1), the datagram leaves and each attempt waits out its timeout. macOS refuses 255.255.255.255 every time and treats
// 127.255.255.255 as a loopback address.
when ODIN_OS == .Linux {
	DNS_UNREACHABLE :: net.Endpoint{net.IP4_Address{127, 255, 255, 255}, 53}
} else {
	DNS_UNREACHABLE :: net.Endpoint{net.IP4_Address{255, 255, 255, 255}, 53}
}

@(test)
dns_unreachable_nameserver_fails_over_to_the_next_one :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	peer, ep := udp_peer()
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 5 * time.Second) == nil)
	s: DNS_State
	dns_setup(&s, &r)
	config := dns_config(&s, []net.Endpoint{DNS_UNREACHABLE, ep})
	e := async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"test.invalid",
		443,
		.A_Only,
		config,
		dns_work(&s),
		async.deadline_after(&r, 5 * time.Second),
	)
	assert(e.status == .Success)
	async.wake(&r, &s.task)
	async.start(&r)
	if !dns_answer_or_cleanup(t, &r, peer) {
		return
	}
	dns_wait(&s)
	async.wait_idle(&r)
	testing.expect_value(t, s.status, async.DNS_Status.Success)
	testing.expect_value(t, s.count, 1)
	async.destroy(&r)
}

// The first nameserver gets the question and never answers: after one attempt
// timeout the query asks the second, whose answer it takes, well before the
// query's own deadline.
@(test)
dns_silent_nameserver_gives_way_to_the_next_after_one_attempt :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	silent, silent_ep := udp_peer()
	defer net.close(silent)
	assert(net.set_option(silent, .Receive_Timeout, 30 * time.Second) == nil)
	peer, ep := udp_peer()
	defer net.close(peer)
	assert(net.set_option(peer, .Receive_Timeout, 30 * time.Second) == nil)
	s: DNS_State
	dns_setup(&s, &r)
	attempt := 300 * time.Millisecond
	config := dns_config(&s, []net.Endpoint{silent_ep, ep}, attempt)
	e := async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"test.invalid",
		443,
		.A_Only,
		config,
		dns_work(&s),
		// A query that never gave way would wait out this deadline and fail:
		// Success from the second nameserver names the cause.
		async.deadline_after(&r, time.Minute),
	)
	assert(e.status == .Success)
	started := time.tick_now()
	async.wake(&r, &s.task)
	async.start(&r)
	question: [512]u8
	_, _, silent_error := net.recv_udp(silent, question[:])
	if !dns_answer_or_cleanup(t, &r, peer) {
		return
	}
	dns_wait(&s)
	elapsed := time.tick_since(started)
	async.wait_idle(&r)
	testing.expect_value(t, silent_error, nil)
	testing.expect_value(t, s.status, async.DNS_Status.Success)
	testing.expect_value(t, s.count, 1)
	testing.expect_value(t, s.query._sent, 2)
	testing.expectf(t, elapsed >= attempt && elapsed < 30 * time.Second, "answered %v after the first question", elapsed)
	async.destroy(&r)
}

@(test)
dns_reports_the_network_failure_when_every_nameserver_is_unreachable :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer if r.epoch != 0 {
		async.destroy(&r)
	}
	s: DNS_State
	dns_setup(&s, &r)
	config := dns_config(&s, []net.Endpoint{DNS_UNREACHABLE, DNS_UNREACHABLE})
	config.rounds = 2
	e := async.begin_dns(
		&r,
		&s.task,
		&s.query,
		"test.invalid",
		443,
		.A_Only,
		config,
		dns_work(&s),
		async.deadline_after(&r, 5 * time.Second),
	)
	assert(e.status == .Success)
	async.wake(&r, &s.task)
	async.start(&r)
	dns_wait(&s)
	async.wait_idle(&r)

	// Two servers, two rounds: each was tried before the lookup gave up.
	testing.expect_value(t, s.status, async.DNS_Status.Network)
	testing.expect_value(t, s.count, 0)
	testing.expect_value(t, s.query._sent, 4)
	async.destroy(&r)
}

@(test)
dns_host_with_a_port_or_a_short_numeric_form_is_not_an_address :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer async.destroy(&r)
	s: DNS_State
	dns_setup(&s, &r)

	// Without nameservers only a literal can succeed; nothing here may be
	// taken for 127.0.0.1:443 or 100.0.0.100:443.
	for host in ([]string{"127.0.0.1:9999", "[::1]:9999", "100.100", "10.10.10", "1.2.3.4."}) {
		e := async.begin_dns(&r, &s.task, &s.query, host, 443, .Both_A_First, {}, dns_work(&s), async.deadline_after(&r, time.Second))
		testing.expectf(t, e.status == .Invalid_Config, "%q: %v", host, e.status)
		testing.expect_value(t, len(async.dns_results(&s.query)), 0)
	}

	e := async.begin_dns(&r, &s.task, &s.query, "127.0.0.1", 443, .Both_A_First, {}, dns_work(&s), async.deadline_after(&r, time.Second))
	testing.expect_value(t, e.status, async.DNS_Status.Success)
	testing.expect_value(t, len(async.dns_results(&s.query)), 1)
}
