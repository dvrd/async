package connection_test

import adapter "shared:async/connection"
import async "shared:async"
import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

Release_Probe :: struct {
	r:                      async.Runtime,
	task:                   async.Task,
	socket:                 async.Socket,
	backend:                ^adapter.Transport,
	loop:                   adapter.Executor,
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
	assert(op.result.err.kind == .None)
	assert(s.old_jobs == 32 && s.io_callbacks == 2)
	owner := s.backend
	s.backend = nil
	free(owner, s.allocator) // Core async connection contract permits this here.
	s.closed += 1
	e := adapter.executor(&s.loop)
	e.schedule(e.data, proc(p: rawptr) {(cast(^Release_Probe)p).final_jobs += 1}, s)
}

release_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Release_Probe)p

	if !s.initialized {
		assert(adapter.init_executor(&s.loop, &s.r, &s.task).kind == .None)
		assert(adapter.init_transport(s.backend, &s.loop, s.socket).kind == .None)
		stream := adapter.stream(s.backend)
		s.read = {
			callback  = release_io,
			user_data = s,
		}

		s.write = {
			callback  = release_io,
			user_data = s,
		}

		assert(net.async_read(stream, &s.read, nil).kind == .None)
		assert(net.async_write(stream, &s.write, nil).kind == .None)
		e := adapter.executor(&s.loop)

		for _ in 0 ..< 32 {
			e.schedule(e.data, proc(p: rawptr) {(cast(^Release_Probe)p).old_jobs += 1}, s)
		}

		s.close = {
			callback  = release_transport,
			user_data = s,
		}

		assert(net.async_close(adapter.stream(s.backend), &s.close).kind == .None)
		s.initialized = true
	}

	result := adapter.drive(&s.loop)

	if s.closed == 1 && s.final_jobs == 1 {
		assert(adapter.quiescent(&s.loop))
		return .Done
	}

	return result
}

@(test)
raw_close_callback_may_free_transport_while_task_data_survives :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	s := new(Release_Probe)
	defer free(s)
	mem.tracking_allocator_init(&s.track, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&s.track)
	s.allocator = mem.tracking_allocator(&s.track)
	s.backend = new(adapter.Transport, s.allocator)
	assert(async.init(&s.r, {workers = 2, task_capacity = 1, io_capacity = 1}).kind == .None)
	defer async.destroy(&s.r)
	client, peer := pair()
	defer net.close(peer)
	s.task = {
		data = s,
		resume = release_resume,
		on_cancel = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^Release_Probe)p).done, 1)},
	}

	assert(async.register(&s.r, &s.task).kind == .None)
	s.socket, _ = async.adopt(&s.r, &s.task, client)
	assert(async.wake(&s.r, &s.task))
	assert(async.start(&s.r).kind == .None)
	start := time.tick_now()

	for intrinsics.atomic_load(&s.done) == 0 {
		assert(time.tick_since(start) < 3 * time.Second)
		thread.yield()
	}

	assert(async.wait_idle(&s.r).kind == .None)
	testing.expect_value(t, s.closed, 1)
	testing.expect_value(t, s.final_jobs, 1)
	testing.expect_value(t, s.backend, nil)
	testing.expect_value(t, s.track.current_memory_allocated, i64(0))
}

release_io :: proc(op: ^net.Async_Operation) {
	s := cast(^Release_Probe)op.user_data
	assert(op.result.err.kind == .Closed && s.closed == 0)
	s.io_callbacks += 1
}
