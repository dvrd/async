package connection_test

import adapter "shared:async/connection"
import async "shared:async"
import "base:intrinsics"
import "core:bytes"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

Transport_Probe :: struct {
	runtime:                                                                              async.Runtime,
	task, foreign_task:                                                                   async.Task,
	loop:                                                                                 adapter.Executor,
	transport:                                                                            adapter.Transport,
	socket:                                                                               async.Socket,
	read_op, close_op:                                                                    net.Async_Operation,
	ready:                                                                                sync.Sema,
	phase, length, offset, read_submissions, read_calls, close_calls, done, foreign_done: int,
	rx:                                                                                   [8]u8,
}
transport_probe_observe :: proc(p: ^Transport_Probe, want: async.Stream_Probe, kind: async.Error_Kind = .None) {
	before: [size_of(adapter.Transport)]u8
	loop: [size_of(adapter.Executor)]u8
	copy(before[:], (cast(^[size_of(adapter.Transport)]u8)&p.transport)[:])
	copy(loop[:], (cast(^[size_of(adapter.Executor)]u8)&p.loop)[:])
	previous := context
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	observed, error := adapter.probe_stream(&p.transport)
	context = previous
	assert(observed == want && error.kind == kind)
	assert(bytes.equal(before[:], (cast(^[size_of(adapter.Transport)]u8)&p.transport)[:]))
	assert(bytes.equal(loop[:], (cast(^[size_of(adapter.Executor)]u8)&p.loop)[:]))
}
transport_probe_callback :: proc(op: ^net.Async_Operation) {
	p := cast(^Transport_Probe)op.user_data
	assert(async.is_current_task(&p.task))
	assert(op.result.err.kind == .None)

	switch op.kind {
	case .Read:
		assert(op.result.count > 0 && op.result.count <= p.length - p.offset); p.offset += op.result.count
		p.read_calls += 1
	case .Close:
		assert(p.offset == p.length && p.read_calls == p.read_submissions); p.close_calls += 1
	case .Write:
		panic("unexpected write")
	}
}
transport_probe_resume :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Transport_Probe)data
	previous := context
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	defer context = previous

	if p.phase == 0 {
		assert(adapter.init_executor(&p.loop, &p.runtime, &p.task).kind == .None)
		assert(adapter.init_transport(&p.transport, &p.loop, p.socket).kind == .None)

		for _ in 0 ..< 32 {
			transport_probe_observe(p, .Empty)
		}

		p.phase = 1
		assert(async.wait_stream(p.socket, true, false).kind == .Pending)
		sync.post(&p.ready)
		return .Waiting
	}

	if p.phase == 1 {
		// Readiness may be spurious; the raw point-in-time observation decides.
		value, error := adapter.probe_stream(&p.transport)
		assert(error.kind == .None)

		if value == .Empty {
			assert(async.wait_stream(p.socket, true, false).kind == .Pending)
			return .Waiting
		}

		assert(value == .Data)

		for _ in 0 ..< 32 {
			transport_probe_observe(p, .Data)
		}

		p.read_op = {
			callback  = transport_probe_callback,
			user_data = p,
		}

		p.close_op = {
			callback  = transport_probe_callback,
			user_data = p,
		}

		assert(net.async_read(adapter.stream(&p.transport), &p.read_op, p.rx[:p.length]).kind == .None)
		assert(p.read_calls == 0)
		p.read_submissions += 1
		p.phase = 2
	}

	result := adapter.drive(&p.loop)

	if p.phase == 2 && p.offset < p.length && p.read_calls == p.read_submissions {
		assert(net.async_read(adapter.stream(&p.transport), &p.read_op, p.rx[p.offset:p.length]).kind == .None)
		p.read_submissions += 1
		return .Yield
	}

	if p.phase == 2 && p.offset == p.length {
		transport_probe_observe(p, .Empty)
		assert(net.async_close(adapter.stream(&p.transport), &p.close_op).kind == .None)
		transport_probe_observe(p, .Invalid, .Closed)
		p.phase = 3
		return .Yield
	}

	if p.close_calls == 1 {
		transport_probe_observe(p, .Invalid, .Closed)
		assert(adapter.quiescent(&p.loop))
		return .Done
	}

	return result
}
transport_probe_cancel :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Transport_Probe)data
	adapter.abort(&p.loop)

	return adapter.drive(&p.loop)
}
transport_probe_foreign :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Transport_Probe)data
	transport_probe_observe(p, .Invalid, .Wrong_Task)

	return .Done
}

@(test)
transport_probe_preserves_live_owner_bytes_then_real_accepted_read_and_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	payload := [8]u8{23, 3, 3, 0, 3, 'a', 'b', 'c'}

	for length in ([3]int{1, 3, 8}) {
		p := new(Transport_Probe)
		p.length = length
		assert(async.init(&p.runtime, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
		p.task = {
			resume = transport_probe_resume,
			on_cancel = transport_probe_cancel,
			data = p,
			on_done = proc(data: rawptr) {intrinsics.atomic_add(&(cast(^Transport_Probe)data).done, 1)},
		}

		p.foreign_task = {
			resume = transport_probe_foreign,
			data = p,
			on_done = proc(data: rawptr) {intrinsics.atomic_add(&(cast(^Transport_Probe)data).foreign_done, 1)},
		}

		assert(
			async.register(&p.runtime, &p.task).kind == .None &&
			async.register(&p.runtime, &p.foreign_task).kind == .None,
		)
		client, peer := pair()
		socket, error := async.adopt(&p.runtime, &p.task, client)
		assert(error.kind == .None)
		p.socket = socket
		assert(async.wake(&p.runtime, &p.task) && async.start(&p.runtime).kind == .None)
		sync.wait(&p.ready)
		transport_probe_observe(p, .Invalid, .Wrong_Task)
		assert(async.wake(&p.runtime, &p.foreign_task))

		for intrinsics.atomic_load(&p.foreign_done) == 0 {
			time.sleep(time.Millisecond)
		}

		count, cause := net.send_tcp(peer, payload[:length])
		assert(cause == nil && count == length)
		// Idle also includes legitimately suspended I/O; observe actual on_done.
		for intrinsics.atomic_load(&p.done) == 0 {
			time.sleep(time.Millisecond)
		}

		assert(async.wait_idle(&p.runtime).kind == .None)
		testing.expect_value(t, p.done, 1)
		testing.expect_value(t, p.foreign_done, 1)
		testing.expect(t, p.read_calls >= 1 && p.read_calls == p.read_submissions)
		testing.expect_value(t, p.close_calls, 1)
		testing.expect(t, bytes.equal(payload[:length], p.rx[:length]))
		assert(async.destroy(&p.runtime).kind == .None)
		net.close(peer)
		free(p)
	}

	fmt.println(
		"TRANSPORT_PROBE profiles=3 owner_empty_data=true accepted_read_nonconsuming=true whole_adapter_unchanged=true closed_quiescent=true",
	)
}

@(test)
transport_probe_rejects_nil_zero_and_moved_headers_without_mutation :: proc(t: ^testing.T) {
	observed, error := adapter.probe_stream(nil)
	testing.expect_value(t, observed, .Invalid)
	testing.expect_value(t, error.kind, .Invalid_Config)
	transport: adapter.Transport
	before: [size_of(adapter.Transport)]u8
	copy(before[:], (cast(^[size_of(adapter.Transport)]u8)&transport)[:])
	observed, error = adapter.probe_stream(&transport)
	testing.expect_value(t, observed, .Invalid)
	testing.expect_value(t, error.kind, .Invalid_Config)
	testing.expect(t, bytes.equal(before[:], (cast(^[size_of(adapter.Transport)]u8)&transport)[:]))
	// A self-address guard cannot be acquired by a value copy.
	transport._self = &transport
	moved := transport
	observed, error = adapter.probe_stream(&moved)
	testing.expect_value(t, observed, .Invalid)
	testing.expect_value(t, error.kind, .Invalid_Config)
}
