package async_e2e

import "base:intrinsics"
import "base:runtime"
import "core:bytes"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sys/posix"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

Connection_Probe :: struct {
	r:                                                                async.Runtime,
	task:                                                             async.Task,
	loop:                                                             async.Connection_Executor,
	backend:                                                          async.Connection_Transport,
	socket:                                                           async.Socket,
	read_op, write_op, close_op:                                      net.Async_Operation,
	rx:                                                               [3]u8,
	tx:                                                               [40000]u8,
	payload:                                                          []u8,
	peer_begin:                                                       sync.Sema,
	read_before_write:                                                bool,
	// Mode 6: what the peer drained, and how its drain ended when it ended
	// short: the receive's error and count, or a mismatch.
	drained:                                                          int,
	drain_error:                                                      net.Network_Error,
	drain_count:                                                      int,
	drain_mismatch, drain_began:                                      bool,
	read_at, write_at, peer_at:                                       time.Tick,
	mode, resumes, read_calls, write_calls, close_calls, done, owner: int,
	initialized, submitting, close_submitted:                         bool,
	read_result, write_result:                                        net.Async_Result,
}

probe_complete :: proc(op: ^net.Async_Operation) {
	s := cast(^Connection_Probe)op.user_data
	assert(!s.submitting && async.is_current_task(&s.task))

	switch op.kind {
	case .Read:
		if s.mode == 6 {
			s.read_before_write = s.write_op.pending && s.write_calls == 0
			s.read_at = time.tick_now()
		}

		s.read_calls += 1
		s.read_result = op.result
	case .Write:
		s.write_calls += 1
		s.write_result = op.result
		s.write_at = time.tick_now()
	case .Close:
		assert(s.read_calls == 1 && s.write_calls == 1)
		assert(op.result.err == nil)
		s.close_calls += 1
	}
}

probe_start :: proc(s: ^Connection_Probe) {
	// The executor's budget is only a hang guard: mode 6 moves 32 MiB through
	// 4 KiB buffers, which took more than the 5 s it had on a loaded host.
	budget := async.deadline_after(&s.r, PROBE_HANG_GUARD)
	assert(async.connection_init_executor(&s.loop, &s.r, &s.task, budget) == nil)
	assert(async.connection_init_transport(&s.backend, &s.loop, s.socket) == nil)
	s.owner = sync.current_thread_id()
	s.initialized = true
	s.read_op = {
		callback  = probe_complete,
		user_data = s,
	}

	s.write_op = {
		callback  = probe_complete,
		user_data = s,
	}

	s.close_op = {
		callback  = probe_complete,
		user_data = s,
	}

	stream := async.connection_stream(&s.backend)
	s.submitting = true
	defer {
		s.submitting = false
	}

	rx := s.rx[:]
	tx := s.tx[:]
	if s.mode == 1 {
		rx = rx[:0]
	}
	if s.mode != 0 && s.mode != 4 {
		tx = tx[:0]
	}
	if s.mode == 6 {
		tx = s.payload
	}
	deadline := time.Tick{}
	if s.mode == 3 {
		deadline = time.tick_add(time.tick_now(), -time.Second)
	}
	if s.mode == 6 {
		deadline = time.tick_add(time.tick_now(), 5 * time.Millisecond)
	}
	assert(net.async_read(stream, &s.read_op, rx, deadline) == nil)
	assert(net.async_write(stream, &s.write_op, tx) == nil)
	assert(s.read_calls == 0 && s.write_calls == 0)
	if s.mode == 6 {
		sync.post(&s.peer_begin)
	}
	if s.mode == 2 {
		assert(net.async_cancel(stream, &s.read_op) == nil)
	}

	if s.mode == 4 {
		assert(net.async_close(stream, &s.close_op) == nil)
		s.close_submitted = true
	}
}

connection_probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Connection_Probe)p
	previous := context
	defer {
		context = previous
	}

	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	s.resumes += 1
	if !s.initialized {
		probe_start(s)
	}
	result := async.connection_drive(&s.loop)

	if s.read_calls == 1 && s.write_calls == 1 && !s.close_submitted {
		assert(net.async_close(async.connection_stream(&s.backend), &s.close_op) == nil)
		s.close_submitted = true
		return .Yield
	}

	if s.close_calls == 1 {
		assert(async.connection_quiescent(&s.loop))
		return .Done
	}

	return result
}

probe_cancel :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Connection_Probe)p
	if !s.initialized {
		return .Done
	}
	async.connection_abort(&s.loop)

	if !s.close_submitted {
		assert(net.async_close(async.connection_stream(&s.backend), &s.close_op) == nil)
		s.close_submitted = true
	}

	result := async.connection_drive(&s.loop)

	if s.close_calls == 1 {
		assert(async.connection_quiescent(&s.loop))
		return .Done
	}

	return result
}

// How long a probe may take before the test calls it hung: only a guard.
PROBE_HANG_GUARD :: 60 * time.Second

pair :: proc() -> (client, peer: net.TCP_Socket) {
	listener, error := e2e_listen_tcp({net.IP4_Loopback, 0})
	assert(error == nil)
	defer net.close(listener)
	endpoint, cause := net.bound_endpoint(listener)
	assert(cause == .None)
	client, error = e2e_dial_tcp(endpoint)
	assert(error == nil)
	accept_error: net.Accept_Error
	peer, _, accept_error = e2e_accept_tcp(listener)
	assert(accept_error == .None)

	return client, peer
}

peer_exchange :: proc(peer: net.TCP_Socket) {
	n, error := net.send_tcp(peer, []u8{'a', 'b', 'c'})
	assert(error == nil && n == 3)
	buffer: [4096]u8
	used := 0

	for used < 40000 {
		received, cause := net.recv_tcp(peer, buffer[:min(40000 - used, len(buffer))])
		assert(cause == nil && received > 0)
		for c, i in buffer[:received] {
			assert(c == u8((used + i) % 251))
		}
		used += received
	}
}

run_probe :: proc(t: ^testing.T, mode: int) {
	// Set when the probe outlived its hang guard: then nothing is freed or
	// closed under the task that may still run.
	hung := false
	s := new(Connection_Probe)
	defer if !hung {
		free(s)
	}
	s.mode = mode
	assert(async.init(&s.r, {workers = 4, task_capacity = 1, io_capacity = 1}) == nil)
	defer if !hung {
		async.destroy(&s.r)
	}
	client, peer := pair()
	defer if !hung {
		net.close(peer)
	}

	if mode == 6 {
		s.payload = make([]u8, 32 << 20)
		// Small buffers force partial writes. Linux keeps its defaults: on
		// loopback (MSS about 64 KiB) a 16 KiB receive buffer stays below one
		// segment, so the receiver holds back window updates and the sender
		// waits on its 200 ms persist timer, and a 4 KiB send buffer keeps one
		// small segment in flight that the receiver acknowledges only on its
		// 40 ms delayed-ACK timer. Either way 32 MiB cannot cross within the
		// budget, and 32 MiB is far more than Linux's default buffers hold, so
		// the writes are partial there anyway.
		when ODIN_OS != .Linux {
			assert(net.set_option(client, .Send_Buffer_Size, 4096) == .None)
			assert(net.set_option(peer, .Receive_Buffer_Size, 16384) == .None)
		}
		for &c, i in s.payload {
			c = u8(i % 251)
		}
	}

	defer if s.payload != nil && !hung {
		delete(s.payload)
	}
	s.task = {
		data = s,
		resume = connection_probe_resume,
		on_cancel = probe_cancel,
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^Connection_Probe)p).done, 1)},
	}

	assert(async.register(&s.r, &s.task) == nil)
	s.socket, _ = async.adopt(&s.r, &s.task, client)
	for &c, i in s.tx {
		c = u8(i % 251)
	}
	peer_thread: ^thread.Thread

	if mode == 0 {
		peer_thread = thread.create_and_start_with_poly_data(peer, peer_exchange)
		assert(peer_thread != nil)
	}

	if mode == 6 {
		peer_thread = thread.create_and_start_with_poly_data2(s, peer, delayed_drain)
		assert(peer_thread != nil)
	}

	defer if peer_thread != nil && !hung {
		thread.destroy(peer_thread)
	}
	assert(async.wake(&s.r, &s.task))
	assert(async.start(&s.r) == nil)

	if mode == 5 {
		assert(async.wait_idle(&s.r) == nil)
		assert(async.cancel(&s.r, &s.task) == nil)
	}

	start := time.tick_now()

	for intrinsics.atomic_load(&s.done) == 0 && time.tick_since(start) < PROBE_HANG_GUARD {
		thread.yield()
	}
	if !testing.expectf(t, intrinsics.atomic_load(&s.done) == 1, "mode %d: the probe finished", mode) {
		hung = true
		return
	}

	assert(async.wait_idle(&s.r) == nil)
	if peer_thread != nil {
		thread.join(peer_thread)
	}
	check_probe(t, s)
}

check_probe :: proc(t: ^testing.T, s: ^Connection_Probe) {
	testing.expect_value(t, s.read_calls, 1)
	testing.expect_value(t, s.write_calls, 1)
	testing.expect_value(t, s.close_calls, 1)
	testing.expect_value(t, s.loop.callbacks, u64(3))
	testing.expect(t, s.resumes >= 2)

	switch s.mode {
	case 0:
		testing.expect_value(t, s.read_result.count, 3)
		testing.expect_value(t, s.rx, [3]u8{'a', 'b', 'c'})
		testing.expect_value(t, s.write_result.count, 40000)
		testing.expect_value(t, s.read_result.err, nil)
	case 1:
		testing.expect_value(t, s.read_result.err, nil)
	case 2, 5:
		testing.expect(t, s.read_result.err == net.Connection_Error.Cancelled)
	case 3:
		testing.expect(t, s.read_result.err == net.TCP_Recv_Error.Timeout)
	case 6:
		fmt.eprintf(
			"deadline overlap read=%v write=%v pending=%d read-before-write=%v " + "read-peer=%v write-peer=%v\n",
			s.read_result,
			s.write_result,
			s.loop.write_waits,
			s.read_before_write,
			time.tick_diff(s.peer_at, s.read_at),
			time.tick_diff(s.peer_at, s.write_at),
		)
		testing.expectf(t, s.drain_began && s.drained == 32 << 20 && !s.drain_mismatch, "the peer drained %d of %d octets (began %v, mismatch %v); its receive ended with %v, %d", s.drained, 32 << 20, s.drain_began, s.drain_mismatch, s.drain_error, s.drain_count)
		testing.expect(t, s.read_before_write)
		testing.expect(t, s.read_result.err == net.TCP_Recv_Error.Timeout)
		testing.expect_value(t, s.write_result.err, nil)
		testing.expect_value(t, s.write_result.count, 32 << 20)
		testing.expect(t, s.loop.write_waits > 0)
		testing.expect(t, s.loop.partial_writes > 0)
	case 4:
		testing.expect(t, s.read_result.err == net.Connection_Error.Closed)
		testing.expect(t, s.write_result.err == net.Connection_Error.Closed)
	}
}

@(test)
transport_deferred_overlap_empty_cancel_deadline_close_and_runtime_cancel :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	for mode in 0 ..< 7 {
		run_probe(t, mode)
	}
}

// Force a real Pending write while the unrelated read's earlier budget expires.
// What it got is recorded for check_probe: a failed receive on this thread
// must not bring the whole suite down.
delayed_drain :: proc(s: ^Connection_Probe, peer: net.TCP_Socket) {
	if !sync.sema_wait_with_timeout(&s.peer_begin, PROBE_HANG_GUARD) {
		return
	}
	s.drain_began = true
	time.sleep(50 * time.Millisecond)
	s.peer_at = time.tick_now()
	buffer: [4096]u8

	for s.drained < 32 << 20 {
		n, error := net.recv_tcp(peer, buffer[:])
		if error != nil || n <= 0 {
			s.drain_error, s.drain_count = error, n
			return
		}
		for c, i in buffer[:n] {
			if c != u8((s.drained + i) % 251) {
				s.drain_mismatch = true
				return
			}
		}
		s.drained += n
	}
}

Release_Probe :: struct {
	r:                      async.Runtime,
	task:                   async.Task,
	socket:                 async.Socket,
	backend:                ^async.Connection_Transport,
	loop:                   async.Connection_Executor,
	final_jobs:             int,
	old_jobs, io_callbacks: int,
	read, write:            net.Async_Operation,
	close:                  net.Async_Operation,
	allocator:              mem.Allocator,
	track:                  mem.Tracking_Allocator,
	initialized:            bool,
	closed, done:           int,
}

release_transport :: proc(op: ^net.Async_Operation) {
	s := cast(^Release_Probe)op.user_data
	assert(op.result.err == nil)
	assert(s.old_jobs == 32 && s.io_callbacks == 2)
	owner := s.backend
	s.backend = nil
	free(owner, s.allocator) // Core async connection contract permits this here.
	s.closed += 1
	e := async.connection_executor(&s.loop)
	e.schedule(e.data, proc(p: rawptr) {(cast(^Release_Probe)p).final_jobs += 1}, s)
}

release_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Release_Probe)p

	if !s.initialized {
		assert(async.connection_init_executor(&s.loop, &s.r, &s.task) == nil)
		assert(async.connection_init_transport(s.backend, &s.loop, s.socket) == nil)
		stream := async.connection_stream(s.backend)
		s.read = {
			callback  = release_io,
			user_data = s,
		}

		s.write = {
			callback  = release_io,
			user_data = s,
		}

		assert(net.async_read(stream, &s.read, nil) == nil)
		assert(net.async_write(stream, &s.write, nil) == nil)
		e := async.connection_executor(&s.loop)

		for _ in 0 ..< 32 {
			e.schedule(e.data, proc(p: rawptr) {(cast(^Release_Probe)p).old_jobs += 1}, s)
		}

		s.close = {
			callback  = release_transport,
			user_data = s,
		}

		assert(net.async_close(async.connection_stream(s.backend), &s.close) == nil)
		s.initialized = true
	}

	result := async.connection_drive(&s.loop)

	if s.closed == 1 && s.final_jobs == 1 {
		assert(async.connection_quiescent(&s.loop))
		return .Done
	}

	return result
}

@(test)
raw_close_callback_may_free_transport_while_task_data_survives :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * PROBE_HANG_GUARD)
	// Set when the probe outlived its hang guard: nothing is freed under it.
	hung := false
	s := new(Release_Probe)
	defer if !hung {
		free(s)
	}
	mem.tracking_allocator_init(&s.track, runtime.heap_allocator(), runtime.heap_allocator())
	defer if !hung {
		mem.tracking_allocator_destroy(&s.track)
	}
	s.allocator = mem.tracking_allocator(&s.track)
	s.backend = new(async.Connection_Transport, s.allocator)
	assert(async.init(&s.r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
	defer if !hung {
		async.destroy(&s.r)
	}
	client, peer := pair()
	defer if !hung {
		net.close(peer)
	}
	s.task = {
		data = s,
		resume = release_resume,
		on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^Release_Probe)p).done, 1)},
	}

	assert(async.register(&s.r, &s.task) == nil)
	s.socket, _ = async.adopt(&s.r, &s.task, client)
	assert(async.wake(&s.r, &s.task))
	assert(async.start(&s.r) == nil)
	start := time.tick_now()

	for intrinsics.atomic_load(&s.done) == 0 && time.tick_since(start) < PROBE_HANG_GUARD {
		thread.yield()
	}
	if !testing.expect(t, intrinsics.atomic_load(&s.done) == 1, "the probe finished") {
		hung = true
		return
	}

	assert(async.wait_idle(&s.r) == nil)
	testing.expect_value(t, s.closed, 1)
	testing.expect_value(t, s.final_jobs, 1)
	testing.expect_value(t, s.backend, nil)
	testing.expect_value(t, s.track.current_memory_allocated, i64(0))
}

release_io :: proc(op: ^net.Async_Operation) {
	s := cast(^Release_Probe)op.user_data
	assert(op.result.err == net.Connection_Error.Closed && s.closed == 0)
	s.io_callbacks += 1
}

Transport_Probe :: struct {
	runtime:                                                                              async.Runtime,
	task, foreign_task:                                                                   async.Task,
	loop:                                                                                 async.Connection_Executor,
	transport:                                                                            async.Connection_Transport,
	socket:                                                                               async.Socket,
	read_op, close_op:                                                                    net.Async_Operation,
	ready:                                                                                sync.Sema,
	phase, length, offset, read_submissions, read_calls, close_calls, done, foreign_done: int,
	rx:                                                                                   [8]u8,
}
transport_probe_observe :: proc(p: ^Transport_Probe, want: async.Stream_Probe, kind: async.General_Error = nil) {
	before: [size_of(async.Connection_Transport)]u8
	loop: [size_of(async.Connection_Executor)]u8
	copy(before[:], (cast(^[size_of(async.Connection_Transport)]u8)&p.transport)[:])
	copy(loop[:], (cast(^[size_of(async.Connection_Executor)]u8)&p.loop)[:])
	previous := context
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	observed, error := async.connection_probe_stream(&p.transport)
	context = previous
	assert(observed == want && error == kind)
	assert(bytes.equal(before[:], (cast(^[size_of(async.Connection_Transport)]u8)&p.transport)[:]))
	assert(bytes.equal(loop[:], (cast(^[size_of(async.Connection_Executor)]u8)&p.loop)[:]))
}
transport_probe_callback :: proc(op: ^net.Async_Operation) {
	p := cast(^Transport_Probe)op.user_data
	assert(async.is_current_task(&p.task))
	assert(op.result.err == nil)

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
		assert(async.connection_init_executor(&p.loop, &p.runtime, &p.task) == nil)
		assert(async.connection_init_transport(&p.transport, &p.loop, p.socket) == nil)

		for _ in 0 ..< 32 {
			transport_probe_observe(p, .Empty)
		}

		p.phase = 1
		assert(async.wait_stream(p.socket, true, false) == .Pending)
		sync.post(&p.ready)
		return .Waiting
	}

	if p.phase == 1 {
		// Readiness may be spurious; the raw point-in-time observation decides.
		value, error := async.connection_probe_stream(&p.transport)
		assert(error == nil)

		if value == .Empty {
			assert(async.wait_stream(p.socket, true, false) == .Pending)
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

		assert(net.async_read(async.connection_stream(&p.transport), &p.read_op, p.rx[:p.length]) == nil)
		assert(p.read_calls == 0)
		p.read_submissions += 1
		p.phase = 2
	}

	result := async.connection_drive(&p.loop)

	if p.phase == 2 && p.offset < p.length && p.read_calls == p.read_submissions {
		assert(net.async_read(async.connection_stream(&p.transport), &p.read_op, p.rx[p.offset:p.length]) == nil)
		p.read_submissions += 1
		return .Yield
	}

	if p.phase == 2 && p.offset == p.length {
		transport_probe_observe(p, .Empty)
		assert(net.async_close(async.connection_stream(&p.transport), &p.close_op) == nil)
		transport_probe_observe(p, .Invalid, .Handle_Closed)
		p.phase = 3
		return .Yield
	}

	if p.close_calls == 1 {
		transport_probe_observe(p, .Invalid, .Handle_Closed)
		assert(async.connection_quiescent(&p.loop))
		return .Done
	}

	return result
}
transport_probe_cancel :: proc(data: rawptr) -> async.Resume_Result {
	p := cast(^Transport_Probe)data
	async.connection_abort(&p.loop)

	return async.connection_drive(&p.loop)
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
		assert(async.init(&p.runtime, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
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
			async.register(&p.runtime, &p.task) == nil &&
			async.register(&p.runtime, &p.foreign_task) == nil,
		)
		client, peer := pair()
		socket, error := async.adopt(&p.runtime, &p.task, client)
		assert(error == nil)
		p.socket = socket
		assert(async.wake(&p.runtime, &p.task) && async.start(&p.runtime) == nil)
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

		assert(async.wait_idle(&p.runtime) == nil)
		testing.expect_value(t, p.done, 1)
		testing.expect_value(t, p.foreign_done, 1)
		testing.expect(t, p.read_calls >= 1 && p.read_calls == p.read_submissions)
		testing.expect_value(t, p.close_calls, 1)
		testing.expect(t, bytes.equal(payload[:length], p.rx[:length]))
		assert(async.destroy(&p.runtime) == nil)
		net.close(peer)
		free(p)
	}

	fmt.println(
		"TRANSPORT_PROBE profiles=3 owner_empty_data=true accepted_read_nonconsuming=true whole_adapter_unchanged=true closed_quiescent=true",
	)
}

@(test)
transport_probe_rejects_nil_zero_and_moved_headers_without_mutation :: proc(t: ^testing.T) {
	observed, error := async.connection_probe_stream(nil)
	testing.expect_value(t, observed, .Invalid)
	testing.expect_value(t, error, .Invalid_Config)
	transport: async.Connection_Transport
	before: [size_of(async.Connection_Transport)]u8
	copy(before[:], (cast(^[size_of(async.Connection_Transport)]u8)&transport)[:])
	observed, error = async.connection_probe_stream(&transport)
	testing.expect_value(t, observed, .Invalid)
	testing.expect_value(t, error, .Invalid_Config)
	testing.expect(t, bytes.equal(before[:], (cast(^[size_of(async.Connection_Transport)]u8)&transport)[:]))
	// A self-address guard cannot be acquired by a value copy.
	transport._self = &transport
	moved := transport
	observed, error = async.connection_probe_stream(&moved)
	testing.expect_value(t, observed, .Invalid)
	testing.expect_value(t, error, .Invalid_Config)
}

Lease_Probe :: struct {
	r:                                    async.Runtime,
	task, other_task:                     async.Task,
	loop:                                 async.Connection_Executor,
	transport:                            async.Connection_Transport,
	socket:                               async.Socket,
	read, write, close:                   net.Async_Operation,
	cap, wait:                            async.Deadline,
	rx, marker:                           [1]u8,
	tx:                                   []u8,
	phase, mode, callbacks, closes, jobs: int,
	done, foreign_done:                   int,
	// The first check that failed on the task (lease_expect): reported by
	// the test, never asserted, so a failure ends this test and no other.
	failure:                              string,
	failure_line:                         i32,
}

// The request cap the probe sets, and mode 1's connection lifetime above it:
// spans the synchronous checks after them never outlast on a loaded host,
// where 6 ms and 10 ms did. The probe waits past both (LEASE_WAIT) to see
// them expire.
LEASE_CAP :: 600 * time.Millisecond
LEASE_LIFETIME :: time.Second
LEASE_WAIT :: LEASE_LIFETIME + 100 * time.Millisecond

lease_expect :: proc(s: ^Lease_Probe, ok: bool, what: string, loc := #caller_location) {
	if !ok && s.failure == "" {
		s.failure, s.failure_line = what, loc.line
	}
}

lease_set :: proc(s: ^Lease_Probe, cap: async.Deadline, want: async.General_Error) {
	before: [size_of(async.Connection_Executor)]u8
	data := (cast(^[size_of(async.Connection_Executor)]u8)&s.loop)[:]
	copy(before[:], data)
	result := async.connection_set_request_budget(&s.loop, cap)
	lease_expect(s, result == want, "connection_set_request_budget returned what it should")
	if want != nil {
		lease_expect(s, bytes.equal(before[:], data), "a refused budget left the executor unchanged")
	}
}
// Other tests open and close descriptors on their own threads, so only the
// sockets joining this test's two endpoints are counted.
lease_fd_count :: proc(client, peer: net.Endpoint) -> int {
	n := 0

	for fd in 0 ..< 1024 {
		// Only IP sockets: core:net panics on another family, and the suite's
		// other tests open Unix-domain sockets (a child process's stdio) as
		// this scans.
		storage: posix.sockaddr_storage
		size := posix.socklen_t(size_of(storage))
		if posix.getsockname(posix.FD(fd), cast(^posix.sockaddr)&storage, &size) != .OK {
			continue
		}
		if storage.ss_family != .INET && storage.ss_family != .INET6 {
			continue
		}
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
			lease_expect(s, op.result.err == net.TCP_Recv_Error.Timeout, "the read timed out at the cap")
		}
		if s.mode != 2 && s.phase != 6 {
			lease_expect(s, op.result.err == nil && op.result.count == 1 && s.rx[0] == 'B', "the read took the peer's B")
		}
	}

	if s.mode == 2 && op.kind == .Write {
		lease_expect(s, op.result.err == net.TCP_Send_Error.Timeout && op.result.count > 0 && op.result.count < len(s.tx), "the write timed out part way at the cap")
	}

	s.callbacks += 1
	assert(async.wake(&s.r, &s.task))
}
lease_close :: proc(op: ^net.Async_Operation) {
	s := cast(^Lease_Probe)op.user_data
	assert(op.result.err == nil)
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
	lease_set(s, {}, .Host_Cancelled)
	async.connection_abort(&s.loop)

	if s.phase != 9 {
		assert(net.async_close(async.connection_stream(&s.transport), &s.close) == nil)
		s.phase = 9
	}

	result := async.connection_drive(&s.loop)

	if s.closes == 1 {
		assert(async.connection_quiescent(&s.loop))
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
			lifetime = async.deadline_after(&s.r, LEASE_LIFETIME)
		}
		assert(async.connection_init_executor(&s.loop, &s.r, &s.task, lifetime) == nil)
		// Request lease can start before socket binding, so DNS/TLS shares its cap.
		lifetime_wall := async.connection_wall_budget(&s.loop)
		s.cap = async.deadline_after(&s.r, LEASE_CAP)
		lease_set(s, s.cap, nil)
		assert(async.connection_wall_budget(&s.loop) != (time.Time{}))

		// The tick form of the budget is the same distance ahead as the wall
		// form: they differ by no more than the time between the two reads.
		read_from := time.tick_now()
		ahead := time.tick_diff(time.tick_now(), async.connection_tick_budget(&s.loop))
		wall_ahead := time.diff(time.now(), async.connection_wall_budget(&s.loop))
		between := time.tick_since(read_from)
		lease_expect(s, ahead > 0 && abs(ahead - wall_ahead) <= between + time.Millisecond, "the tick budget is as far ahead as the wall budget")

		if s.mode == 1 {
			lease_set(s, async.deadline_after(&s.r, time.Second), nil)
			assert(async.connection_wall_budget(&s.loop) == lifetime_wall)
			lease_set(s, {}, nil)
			assert(async.connection_wall_budget(&s.loop) == lifetime_wall)
			lease_set(s, s.cap, nil)
		}

		assert(async.connection_init_transport(&s.transport, &s.loop, s.socket) == nil)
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
		lease_set(s, bad, async.General_Error.Invalid_Config)
		lease_set(s, {at = 1}, async.General_Error.Invalid_Config)
		bad = s.cap
		bad.at = 0
		lease_set(s, bad, async.General_Error.Invalid_Config)
		bad = s.cap
		bad.at = 1
		lease_set(s, bad, .Deadline_Exceeded)
		lease_expect(s, async.connection_budget_error(&s.loop) == nil, "the cap has not passed yet")
		assert(async.wake(&s.r, &s.other_task))
		s.wait = async.deadline_after(&s.r, LEASE_WAIT)

		if s.mode == 2 {
			assert(net.async_read(async.connection_stream(&s.transport), &s.read, s.rx[:]) == nil)
			assert(net.async_write(async.connection_stream(&s.transport), &s.write, s.tx) == nil)
			lease_set(s, async.deadline_after(&s.r, time.Second), .Task_Busy)
			s.phase = 2
			return async.connection_drive(&s.loop)
		}

		s.phase = 1
	}

	if s.phase == 1 {
		if async.deadline_after(&s.r, 0).at < s.wait.at {
			e := async.sleep_until(&s.r, s.wait)
			if e == .Pending {
				return .Waiting
			}
			return .Yield
		}

		lease_expect(s, async.connection_budget_error(&s.loop) == net.TCP_Recv_Error.Timeout, "the cap passed")

		if s.mode == 1 {
			lease_set(s, {}, .Deadline_Exceeded)
			lease_set(s, async.deadline_after(&s.r, time.Second), .Deadline_Exceeded)
			s.phase = 8
		} else {
			// This same socket/task survives requestA's expired cap.
			s.cap = async.deadline_after(&s.r, LEASE_CAP)
			lease_set(s, s.cap, nil)
			lease_expect(s, async.connection_budget_error(&s.loop) == nil, "the new cap has not passed yet")
			assert(net.async_read(async.connection_stream(&s.transport), &s.read, s.rx[:]) == nil)
			assert(net.async_write(async.connection_stream(&s.transport), &s.write, s.marker[:]) == nil)
			lease_set(s, {}, .Task_Busy)
			s.phase = 3
			return async.connection_drive(&s.loop)
		}
	}

	if s.phase == 2 {
		if s.callbacks != 2 {
			lease_set(s, {}, .Task_Busy)
			return async.connection_drive(&s.loop)
		}

		// Completed timed-out A cannot extend its accepted cutoff via a new lease.
		lease_expect(s, async.connection_budget_error(&s.loop) == net.TCP_Recv_Error.Timeout, "the timed-out cap stays passed")
		lease_set(s, async.deadline_after(&s.r, time.Second), nil)
		s.phase = 4
	}

	if s.phase == 3 {
		if s.callbacks != 2 {
			lease_set(s, {}, .Task_Busy)
			return async.connection_drive(&s.loop)
		}

		assert(net.async_read(async.connection_stream(&s.transport), &s.read, s.rx[:]) == nil)
		s.phase = 6
		return async.connection_drive(&s.loop)
	}

	if s.phase == 6 {
		if s.callbacks != 3 {
			return async.connection_drive(&s.loop)
		}
		lease_expect(s, async.connection_budget_error(&s.loop) == net.TCP_Recv_Error.Timeout, "the second cap passed")
		lease_set(s, {}, nil)
		assert(async.connection_wall_budget(&s.loop) == (time.Time{}))
		assert(async.connection_tick_budget(&s.loop) == (time.Tick{}))
		s.phase = 4
	}

	if s.phase == 4 {
		e := async.connection_executor(&s.loop)
		e.schedule(e.data, proc(p: rawptr) {
				s := cast(^Lease_Probe)p
				lease_set(s, {}, .Task_Busy)
				s.jobs += 1
				assert(async.wake(&s.r, &s.task))
			}, s)
		lease_set(s, {}, .Task_Busy)
		s.phase = 5
		return async.connection_drive(&s.loop)
	}

	if s.phase == 5 {
		if s.jobs != 1 {
			return async.connection_drive(&s.loop)
		}
		lease_set(s, {}, nil)

		if s.mode == 3 {
			assert(async.cancel(&s.r, &s.task) == nil)
			lease_set(s, {}, .Host_Cancelled)
			return .Yield
		}

		s.phase = 8
	}

	if s.phase == 8 {
		if intrinsics.atomic_load(&s.foreign_done) == 0 {
			return .Waiting
		}
		assert(net.async_close(async.connection_stream(&s.transport), &s.close) == nil)
		lease_set(s, {}, .Handle_Closed)
		s.phase = 9
	}

	result := async.connection_drive(&s.loop)

	if s.closes == 1 {
		assert(async.connection_quiescent(&s.loop))
		lease_set(s, {}, .Handle_Closed)
		return .Done
	}

	return result
}

@(test)
request_leases_preserve_session_and_pending_operation_deadlines :: proc(t: ^testing.T) {
	// Each mode waits LEASE_WAIT, then a cap at most.
	testing.set_fail_timeout(t, 120 * time.Second)

	for mode in 0 ..< 4 {
		s := new(Lease_Probe)
		s.mode = mode
		assert(async.init(&s.r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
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

		assert(async.register(&s.r, &s.task) == nil)
		assert(async.register(&s.r, &s.other_task) == nil)
		cause: async.Runtime_Error
		s.socket, cause = async.adopt(&s.r, &s.task, client)
		assert(cause == nil)
		assert(async.wake(&s.r, &s.task))
		assert(async.start(&s.r) == nil)
		start := time.tick_now()

		for intrinsics.atomic_load(&s.done) == 0 && time.tick_since(start) < PROBE_HANG_GUARD {
			thread.yield()
		}
		if !testing.expectf(t, intrinsics.atomic_load(&s.done) == 1, "mode %d: the probe finished (failed check: %q at line %d)", mode, s.failure, s.failure_line) {
			// Hung: the probe is left as it is rather than freed under its task.
			return
		}

		assert(async.wait_idle(&s.r) == nil)
		testing.expectf(t, s.failure == "", "mode %d: %s (line %d)", mode, s.failure, s.failure_line)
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
