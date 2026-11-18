#+build darwin, linux
package async_test

import async "shared:async"
import "base:intrinsics"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
udp_cannot_be_used_through_tcp_operations :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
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
			assert(error.kind == .Invalid_Socket)
			_, error = async.write(v.socket._socket, buffer[:])
			assert(error.kind == .Invalid_Socket)
			_, error = async.accept(v.socket._socket)
			assert(error.kind == .Invalid_Socket)
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task).kind == .None)
	v.socket, _ = async.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, intrinsics.atomic_load(&v.done), 1)
}

@(test)
udp_ipv6_roundtrip_empty_and_truncation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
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
				n, source, error := async.receive_udp(v.socket, v.buffer[:])

				if error.kind == .Pending {
					return .Waiting
				}

				assert(source == v.source)

				if v.count == 1 {
					assert(error.kind == .Datagram_Truncated && n == 4)
				} else {
					assert(error.kind == .None)
				}

				v.size = n
				v.writing = true
			}

			n, error := async.send_udp(v.socket, v.source, v.buffer[:v.size])

			if error.kind == .Pending {
				return .Waiting
			}

			assert(error.kind == .None && n == v.size)
			v.count += 1
			v.writing = false
			return .Done if v.count == 3 else .Yield
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task).kind == .None)
	v.socket, _ = async.bind_udp(&r, &task, {net.IP6_Loopback, 0})
	target, ee := async.udp_bound_endpoint(v.socket)
	assert(ee.kind == .None)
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
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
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
				n, peer, error := async.receive_udp(v.socket, v.buffer[:])

				if error.kind == .Pending {
					return .Waiting
				}

				assert(peer == v.peers[v.count])

				switch v.count {
				case 0:
					assert(error.kind == .None && n == 2 && v.buffer[0] == 1 && v.buffer[1] == 2)
				case 1:
					assert(error.kind == .Datagram_Truncated && n == 8 && v.buffer[0] == 9)
				case 2:
					assert(error.kind == .None && n == 0) // Empty UDP is not EOF.
				case 3:
					assert(error.kind == .None && n == 1 && v.buffer[0] == 42) // No truncated suffix.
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

			n, error := async.send_udp(v.socket, v.peer, data)

			if error.kind == .Pending {
				return .Waiting
			}

			assert(error.kind == .None && n == len(data))
			v.count += 1
			v.writing = false
			return .Done if v.count == 4 else .Yield
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	assert(async.register(&r, &task).kind == .None)
	socket, error := async.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(error.kind == .None)
	v.socket = socket
	ep, ee := async.udp_bound_endpoint(socket)
	assert(ee.kind == .None)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	assert(async.reserve(&r, {8, 8}).kind == .None) // Grow while UDP readiness is armed.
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
	testing.expect_value(t, async.close(socket).kind, .Closed)
}

@(test)
udp_deadline_cancel_and_shutdown_close_owned_socket :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)

	for mode in 0 ..< 3 {
		r: async.Runtime
		assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
		State :: struct {
			r:        ^async.Runtime,
			socket:   async.Datagram_Socket,
			deadline: async.Deadline,
			result:   async.Error_Kind,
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
				_, _, error := async.receive_udp(v.socket, buffer[:], v.deadline)

				if error.kind == .Pending {
					return .Waiting
				}

				v.result = error.kind
				return .Done
			},
			on_done = proc(p: rawptr) {
				v := cast(^State)p
				v.closed = async.close(v.socket).kind == .Closed
				intrinsics.atomic_store(&v.done, 1)
			},
		}

		assert(async.register(&r, &task).kind == .None)
		v.socket, _ = async.bind_udp(&r, &task, {net.IP4_Loopback, 0})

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

		assert(async.join(&r).kind == .None)
		testing.expect(t, v.closed)

		if mode == 0 {
			testing.expect_value(t, v.result, .Timeout)
		}

		if mode == 1 {
			// Cancellation retires a parked task without another resume call.
			testing.expect_value(t, v.result, .None)
			testing.expect_value(t, v.calls, 1)
		}

		async.destroy(&r)
	}
}

@(test)
udp_rejected_adoption_closes_descriptor_and_bad_arguments_do_no_io :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task).kind == .None)
	socket, error := async.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(error.kind == .None)
	defer async.close(socket)
	rejected, rejected_endpoint := udp_peer()
	_, error = async.adopt_udp(&r, &task, rejected)
	testing.expect_value(t, error.kind, .Capacity)
	// Another test may already hold the descriptor number: only the socket bound here must be gone.
	reused, cause := net.bound_endpoint(rejected)
	testing.expect(t, cause != .None || reused != rejected_endpoint)
	_, _, error = async.receive_udp(socket, nil)
	testing.expect_value(t, error.kind, .Invalid_Config)
	too_large: [async.MAX_DATAGRAM_PAYLOAD + 1]u8
	_, error = async.send_udp(socket, {net.IP4_Loopback, 1}, too_large[:])
	testing.expect_value(t, error.kind, .Invalid_Config)
	_, error = async.send_udp(socket, {net.IP4_Loopback, 0}, nil)
	testing.expect_value(t, error.kind, .Invalid_Config)
}

@(test)
udp_wrong_owner_capacity_and_stale_handles :: proc(t: ^testing.T) {
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	assert(async.register(&r, &task).kind == .None)
	socket, error := async.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(error.kind == .None)
	_, error = async.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, error.kind, .Capacity)
	buffer: [8]u8
	_, _, error = async.receive_udp(socket, buffer[:])
	testing.expect_value(t, error.kind, .Wrong_Task)
	peer, ep := udp_peer()
	defer net.close(peer)
	_, error = async.send_udp(socket, ep, buffer[:])
	testing.expect_value(t, error.kind, .Wrong_Task)
	testing.expect_value(t, async.close(socket).kind, .None)
	replacement, re := async.bind_udp(&r, &task, {net.IP4_Loopback, 0})
	assert(re.kind == .None)
	testing.expect_value(t, async.close(socket).kind, .Closed)
	testing.expect_value(t, async.close(replacement).kind, .None)
}

@(test)
udp_burst_readiness_before_and_after_parking :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)

	for workers in ([?]int{1, 4}) {
		r: async.Runtime
		assert(async.init(&r, {workers = workers, task_capacity = 1, io_capacity = 1}).kind == .None)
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
				n, _, error := async.receive_udp(v.socket, buffer[:])

				if error.kind == .Pending {
					return .Waiting
				}

				assert(error.kind == .None && n == 1 && buffer[0] == u8(v.count))
				v.count += 1
				return .Done if v.count == 64 else .Yield
			},
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
		}

		assert(async.register(&r, &task).kind == .None)
		v.socket, _ = async.bind_udp(&r, &task, {net.IP4_Loopback, 0})
		ep, error := async.udp_bound_endpoint(v.socket)
		assert(error.kind == .None)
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
