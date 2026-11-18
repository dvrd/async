#+build darwin, linux
package async_test

import async "shared:async"
import "base:intrinsics"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
udp_metadata_ipv6_roundtrip_empty_and_truncation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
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
				n, source, metadata, error := async.receive_udp_metadata(v.socket, v.buffer[:])

				if error.kind == .Pending {
					return .Waiting
				}

				assert(source == v.source && metadata.ecn_valid && metadata.ecn == .CE)

				if v.count == 1 {
					assert(error.kind == .Datagram_Truncated && n == 4)
				} else {
					assert(error.kind == .None)
				}

				v.size = n
				v.writing = true
			}

			n, error := async.send_udp_ecn(v.socket, v.source, v.buffer[:v.size], .ECT_0)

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
	enabled, enable_error := async.udp_enable_ecn(v.socket, .IP6)
	assert(enabled && enable_error.kind == .None)
	target, ee := async.udp_bound_endpoint(v.socket)
	assert(ee.kind == .None)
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
				_, _, _, error := async.receive_udp_metadata(v.socket, buffer[:], v.deadline)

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
