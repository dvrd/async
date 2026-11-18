package async_test

import async "shared:async"
import "base:intrinsics"
import "base:runtime"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
tasks_coalesce_wakes_yield_fairly_and_release_capacity :: proc(t: ^testing.T) {
	r: async.Runtime
	testing.expect_value(t, async.init(&r, {workers = 1, task_capacity = 2, io_capacity = 0}).kind, .None)
	defer async.destroy(&r)
	State :: struct {
		calls: int,
	}

	states: [2]State
	tasks: [2]async.Task

	for &task, i in tasks {
		task = {
			data = &states[i],
			resume = proc(p: rawptr) -> async.Resume_Result {
				s := cast(^State)p
				s.calls += 1
				return .Yield if s.calls < 100 else .Done
			},
		}

		testing.expect_value(t, async.register(&r, &task).kind, .None)
		for _ in 0 ..< 100 {
			testing.expect(t, async.wake(&r, &task))
		}
	}

	extra := async.Task {
		resume = tasks[0].resume,
	}

	testing.expect_value(t, async.register(&r, &extra).kind, .Capacity)
	testing.expect_value(t, async.start(&r).kind, .None)
	testing.expect_value(t, async.wait_idle(&r).kind, .None)

	for &task, i in tasks {
		testing.expect_value(t, states[i].calls, 100)
		state, err := async.task_state(&r, &task)
		testing.expect_value(t, err.kind, .None)
		testing.expect_value(t, state, .Done)
		testing.expect_value(t, async.unregister(&r, &task).kind, .None)
	}

	testing.expect_value(t, async.register(&r, &extra).kind, .None)
	async.unregister(&r, &extra)
}

@(test)
concurrent_wakes_never_overlap_a_task :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 4, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		entered, release:       sync.Sema,
		calls, active, overlap: int,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			if intrinsics.atomic_add(&v.active, 1) != 0 {
				intrinsics.atomic_add(&v.overlap, 1)
			}
			call := intrinsics.atomic_add(&v.calls, 1) + 1

			if call == 1 {
				sync.post(&v.entered)
				assert(sync.sema_wait_with_timeout(&v.release, 2 * time.Second))
			}

			intrinsics.atomic_sub(&v.active, 1)
			return .Waiting if call == 1 else .Done
		},
	}

	async.spawn(&r, &task)
	async.start(&r)
	assert(sync.sema_wait_with_timeout(&v.entered, 2 * time.Second))
	handles: [4]^thread.Thread
	for &h in handles {
		h = thread.create_and_start_with_poly_data2(&r, &task, proc(r: ^async.Runtime, t: ^async.Task) {
			for _ in 0 ..< 1000 {
				assert(async.wake(r, t))
			}
		})
	}
	testing.expect_value(t, async.reserve(&r, {32, 0}).kind, .None)
	for h in handles {
		thread.destroy(h)
	}
	testing.expect_value(t, async.unregister(&r, &task).kind, .Task_Busy)
	sync.post(&v.release)
	async.wait_idle(&r)
	testing.expect_value(t, v.calls, 2)
	testing.expect_value(t, v.overlap, 0)
}

@(test)
cancel_waiting_task_invokes_cleanup_once_without_resuming :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		calls, done: int,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			intrinsics.atomic_add(&(cast(^State)p).calls, 1)
			return .Waiting
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_add(&(cast(^State)p).done, 1)},
	}

	async.spawn(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	async.cancel(&r, &task)
	async.wait_idle(&r)
	testing.expect_value(t, v.calls, 1)
	testing.expect_value(t, v.done, 1)
	testing.expect_value(t, async.cancel(&r, &task).kind, .Not_Registered)
}

@(test)
run_uses_the_calling_thread_and_shutdown_cannot_self_join :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		r:          ^async.Runtime,
		thread_id:  int,
		join_error: async.Error_Kind,
	}

	v := State {
		r = &r,
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			v.thread_id = sync.current_thread_id()
			async.shutdown(v.r)
			v.join_error = async.join(v.r).kind
			return .Done
		},
	}

	async.spawn(&r, &task)
	testing.expect_value(t, async.run(&r).kind, .None)
	testing.expect_value(t, v.thread_id, sync.current_thread_id())
	testing.expect_value(t, v.join_error, .Would_Deadlock)
}

@(test)
destroy_before_start_disposes_registered_tasks :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0})
	done := 0
	task := async.Task {
		data = &done,
		resume = proc(_: rawptr) -> async.Resume_Result {panic("must not execute")},
		on_done = proc(p: rawptr) {(cast(^int)p)^ += 1},
	}

	async.spawn(&r, &task)
	testing.expect_value(t, async.destroy(&r).kind, .None)
	testing.expect_value(t, done, 1)
	testing.expect_value(t, async.destroy(&r).kind, .Not_Initialized)
}

@(test)
allocation_failure_returns_an_error_and_runtime_can_be_retried :: proc(t: ^testing.T) {
	allocator := runtime.nil_allocator()
	r: async.Runtime
	err := async.init(&r, {workers = 1, task_capacity = 4, io_capacity = 0, allocator = allocator})
	testing.expect_value(t, err.kind, .Allocation_Failed)
	testing.expect_value(t, async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0}).kind, .None)
	testing.expect_value(t, async.destroy(&r).kind, .None)
}

@(test)
cleanup_cannot_join_or_destroy_its_own_worker :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	State :: struct {
		r:                                     ^async.Runtime,
		join_error, idle_error, destroy_error: async.Error_Kind,
	}

	v := State {
		r = &r,
	}

	task := async.Task {
		data = &v,
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {
			v := cast(^State)p
			v.join_error = async.join(v.r).kind
			v.idle_error = async.wait_idle(v.r).kind
			v.destroy_error = async.destroy(v.r).kind
		},
	}

	async.spawn(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, v.join_error, .Would_Deadlock)
	testing.expect_value(t, v.idle_error, .Would_Deadlock)
	testing.expect_value(t, v.destroy_error, .Would_Deadlock)
}

@(test)
terminal_disposer_can_free_task_storage_on_a_worker :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 0})
	defer async.destroy(&r)
	Owned :: struct {
		task: async.Task,
		done: ^sync.Sema,
	}

	done: sync.Sema
	owned := new(Owned, runtime.heap_allocator())
	owned.done = &done
	owned.task = {
		data = owned,
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {
			owned := cast(^Owned)p
			done := owned.done
			free(owned, runtime.heap_allocator())
			sync.post(done)
		},
	}

	async.spawn(&r, &owned.task)
	async.start(&r)
	testing.expect(t, sync.sema_wait_with_timeout(&done, 2 * time.Second))
	async.wait_idle(&r)
}

@(test)
destroy_before_start_closes_admission_and_rejects_reentrant_cleanup_waits :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 2, io_capacity = 0})
	State :: struct {
		r:                                         ^async.Runtime,
		extra:                                     async.Task,
		register_error, join_error, destroy_error: async.Error_Kind,
	}

	v := State {
		r = &r,
		extra = {resume = proc(_: rawptr) -> async.Resume_Result {return .Done}},
	}

	task := async.Task {
		data = &v,
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
		on_done = proc(p: rawptr) {
			v := cast(^State)p
			v.register_error = async.register(v.r, &v.extra).kind
			v.join_error = async.join(v.r).kind
			// Only attempt reentrant destruction once admission is correctly closed.
			if v.register_error == .Stopping {
				v.destroy_error = async.destroy(v.r).kind
			}
		},
	}

	async.register(&r, &task)
	testing.expect_value(t, async.destroy(&r).kind, .None)
	testing.expect_value(t, v.register_error, .Stopping)
	testing.expect_value(t, v.join_error, .Would_Deadlock)
	testing.expect_value(t, v.destroy_error, .Would_Deadlock)
}
