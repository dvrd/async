package connection_test

import adapter "shared:async/connection"
import async "shared:async"
import "base:intrinsics"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Probe :: struct {
	r:                                                                async.Runtime,
	task:                                                             async.Task,
	loop:                                                             adapter.Executor,
	backend:                                                          adapter.Transport,
	socket:                                                           async.Socket,
	read_op, write_op, close_op:                                      net.Async_Operation,
	rx:                                                               [3]u8,
	tx:                                                               [40000]u8,
	payload:                                                          []u8,
	peer_begin:                                                       sync.Sema,
	read_before_write:                                                bool,
	read_at, write_at, peer_at:                                       time.Tick,
	mode, resumes, read_calls, write_calls, close_calls, done, owner: int,
	initialized, submitting, close_submitted:                         bool,
	read_result, write_result:                                        net.Async_Result,
}

probe_complete :: proc(op: ^net.Async_Operation) {
	s := cast(^Probe)op.user_data
	assert(!s.submitting && s.owner == sync.current_thread_id())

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
		assert(op.result.err.kind == .None)
		s.close_calls += 1
	}
}

probe_start :: proc(s: ^Probe) {
	budget := async.deadline_after(&s.r, 5 * time.Second if s.mode == 6 else time.Second)
	assert(adapter.init_executor(&s.loop, &s.r, &s.task, budget).kind == .None)
	assert(adapter.init_transport(&s.backend, &s.loop, s.socket).kind == .None)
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

	stream := adapter.stream(&s.backend)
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
	deadline := time.Time{}
	if s.mode == 3 {
		deadline = time.time_add(time.now(), -time.Second)
	}
	if s.mode == 6 {
		deadline = time.time_add(time.now(), 5 * time.Millisecond)
	}
	assert(net.async_read(stream, &s.read_op, rx, deadline).kind == .None)
	assert(net.async_write(stream, &s.write_op, tx).kind == .None)
	assert(s.read_calls == 0 && s.write_calls == 0)
	if s.mode == 6 {
		sync.post(&s.peer_begin)
	}
	if s.mode == 2 {
		assert(net.async_cancel(stream, &s.read_op).kind == .None)
	}

	if s.mode == 4 {
		assert(net.async_close(stream, &s.close_op).kind == .None)
		s.close_submitted = true
	}
}

probe_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Probe)p
	previous := context
	defer {
		context = previous
	}

	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	s.resumes += 1
	if !s.initialized {
		probe_start(s)
	}
	result := adapter.drive(&s.loop)

	if s.read_calls == 1 && s.write_calls == 1 && !s.close_submitted {
		assert(net.async_close(adapter.stream(&s.backend), &s.close_op).kind == .None)
		s.close_submitted = true
		return .Yield
	}

	if s.close_calls == 1 {
		assert(adapter.quiescent(&s.loop))
		return .Done
	}

	return result
}

probe_cancel :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Probe)p
	if !s.initialized {
		return .Done
	}
	adapter.abort(&s.loop)

	if !s.close_submitted {
		assert(net.async_close(adapter.stream(&s.backend), &s.close_op).kind == .None)
		s.close_submitted = true
	}

	result := adapter.drive(&s.loop)

	if s.close_calls == 1 {
		assert(adapter.quiescent(&s.loop))
		return .Done
	}

	return result
}

pair :: proc() -> (client, peer: net.TCP_Socket) {
	listener, error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(error == nil)
	defer net.close(listener)
	endpoint, cause := net.bound_endpoint(listener)
	assert(cause == .None)
	client, error = net.dial_tcp(endpoint)
	assert(error == nil)
	accept_error: net.Accept_Error
	peer, _, accept_error = net.accept_tcp(listener)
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
	s := new(Probe)
	defer free(s)
	s.mode = mode
	assert(async.init(&s.r, {workers = 4, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&s.r)
	client, peer := pair()
	defer net.close(peer)

	if mode == 6 {
		s.payload = make([]u8, 32 << 20)
		assert(net.set_option(client, .Send_Buffer_Size, 4096) == .None)
		assert(net.set_option(peer, .Receive_Buffer_Size, 16384) == .None)
		for &c, i in s.payload {
			c = u8(i % 251)
		}
	}

	defer if s.payload != nil {
		delete(s.payload)
	}
	s.task = {
		data = s,
		resume = probe_resume,
		on_cancel = probe_cancel,
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^Probe)p).done, 1)},
	}

	assert(async.register(&s.r, &s.task).kind == .None)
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

	defer if peer_thread != nil {
		thread.destroy(peer_thread)
	}
	assert(async.wake(&s.r, &s.task))
	assert(async.start(&s.r).kind == .None)

	if mode == 5 {
		assert(async.wait_idle(&s.r).kind == .None)
		assert(async.cancel(&s.r, &s.task).kind == .None)
	}

	start := time.tick_now()

	for intrinsics.atomic_load(&s.done) == 0 {
		assert(time.tick_since(start) < 10 * time.Second)
		thread.yield()
	}

	assert(async.wait_idle(&s.r).kind == .None)
	if peer_thread != nil {
		thread.join(peer_thread)
	}
	check_probe(t, s)
}

check_probe :: proc(t: ^testing.T, s: ^Probe) {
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
		testing.expect_value(t, s.read_result.err.kind, .None)
	case 1:
		testing.expect_value(t, s.read_result.err.kind, .None)
	case 2, 5:
		testing.expect_value(t, s.read_result.err.kind, .Cancelled)
	case 3:
		testing.expect_value(t, s.read_result.err.kind, .Timeout)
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
		testing.expect(t, s.read_before_write)
		testing.expect_value(t, s.read_result.err.kind, .Timeout)
		testing.expect_value(t, s.write_result.err.kind, .None)
		testing.expect_value(t, s.write_result.count, 32 << 20)
		testing.expect(t, s.loop.write_waits > 0)
		testing.expect(t, s.loop.partial_writes > 0)
	case 4:
		testing.expect_value(t, s.read_result.err.kind, .Closed)
		testing.expect_value(t, s.write_result.err.kind, .Closed)
	}
}

@(test)
transport_deferred_overlap_empty_cancel_deadline_close_and_runtime_cancel :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	for mode in 0 ..< 7 {
		run_probe(t, mode)
	}
}

// Force a real Pending write while the unrelated read's earlier budget expires.
delayed_drain :: proc(s: ^Probe, peer: net.TCP_Socket) {
	assert(sync.sema_wait_with_timeout(&s.peer_begin, 2 * time.Second))
	time.sleep(50 * time.Millisecond)
	s.peer_at = time.tick_now()
	buffer: [4096]u8
	used := 0

	for used < 32 << 20 {
		n, error := net.recv_tcp(peer, buffer[:])
		assert(error == nil && n > 0)
		for c, i in buffer[:n] {
			assert(c == u8((used + i) % 251))
		}
		used += n
	}
}
