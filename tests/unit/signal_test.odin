package async

import "base:intrinsics"
import "core:fmt"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async_runtime "runtime"
import rt "base:runtime"

Prepared_Group_Owner :: struct {
	task:                   async_runtime.Task,
	notice:                 Signal,
	completed:              ^sync.Sema,
	runs, callbacks, frees: ^int,
}
prepared_group_resume :: proc(data: rawptr) -> async_runtime.Resume_Result {
	owner := cast(^Prepared_Group_Owner)data
	intrinsics.atomic_add(owner.runs, 1)

	return .Done
}
prepared_group_dispose :: proc(owner: ^Prepared_Group_Owner, from_callback: bool) {
	completed, callbacks, frees := owner.completed, owner.callbacks, owner.frees
	signal_detach(owner.notice)
	signal_release(&owner.notice)
	free(owner, rt.heap_allocator())
	intrinsics.atomic_add(frees, 1)

	if from_callback {
		intrinsics.atomic_add(callbacks, 1)
		sync.post(completed)
	}
}
prepared_group_done :: proc(data: rawptr) {
	owner := cast(^Prepared_Group_Owner)data
	assert(!async_runtime.is_current_task(&owner.task))
	prepared_group_dispose(owner, true)
}
Prepared_Group_Producer :: struct {
	notice:   Signal,
	stop:     bool,
	attempts: int,
}
prepared_group_produce :: proc(p: ^Prepared_Group_Producer) {
	for !intrinsics.atomic_load(&p.stop) {
		_ = signal_wake(p.notice)
		intrinsics.atomic_add(&p.attempts, 1)
		thread.yield()
	}
}

@(test)
prepared_signal_group_survives_all_three_real_target_retirement_paths :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)

	for mode in 0 ..< 3 {
		for _ in 0 ..< 24 {
			runtime := new(async_runtime.Runtime, rt.heap_allocator())
			assert(async_runtime.init(runtime, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
			completed: sync.Sema
			runs, callbacks, frees := 0, 0, 0
			owner := new(Prepared_Group_Owner, rt.heap_allocator())
			owner.completed, owner.runs, owner.callbacks, owner.frees = &completed, &runs, &callbacks, &frees
			owner.task = {
				data    = owner,
				resume  = prepared_group_resume,
				on_done = prepared_group_done,
			}

			prepared, signal_error := signal_create(runtime, &owner.task)
			assert(signal_error == nil)
			owner.notice = prepared
			testing.expect(t, !signal_wake(prepared))
			producer: Prepared_Group_Producer
			producer.notice, signal_error = signal_retain(prepared)
			assert(signal_error == nil)
			worker := thread.create_and_start_with_poly_data(&producer, prepared_group_produce)
			assert(worker != nil)
			started := time.tick_now()

			for intrinsics.atomic_load(&producer.attempts) == 0 {
				assert(time.tick_since(started) < 30 * time.Second)
				thread.yield()
			}

			testing.expect_value(t, intrinsics.atomic_load(&runs), 0)
			members := [1]^async_runtime.Task{&owner.task}
			assert(async_runtime.register_group(runtime, members[:]) == nil)

			if mode == 0 {
				assert(async_runtime.start(runtime) == nil)
				assert(sync.sema_wait_with_timeout(&completed, 2 * time.Second))
				assert(async_runtime.destroy(runtime) == nil)
			} else if mode == 1 {
				assert(async_runtime.retire_group_unstarted(runtime, members[:]) == nil)
				testing.expect_value(t, intrinsics.atomic_load(&callbacks), 0)
				prepared_group_dispose(owner, false)
				assert(async_runtime.destroy(runtime) == nil)
			} else {
				// Existing destroy invokes on_done synchronously, without ever running
				// resume/on_cancel, in contrast to explicit no-callback ownership return.
				assert(async_runtime.destroy(runtime) == nil)
				assert(sync.sema_wait_with_timeout(&completed, time.Second))
			}

			free(runtime, rt.heap_allocator())
			// Independent producer reference remains live after both real heap owners
			// have been freed. Detachment must prevent all late target accesses.
			for _ in 0 ..< 32 {
				testing.expect(t, !signal_wake(producer.notice))
			}

			intrinsics.atomic_store(&producer.stop, true)
			thread.join(worker)
			thread.destroy(worker)
			signal_release(&producer.notice)
			testing.expect_value(t, intrinsics.atomic_load(&frees), 1)
			testing.expect_value(t, intrinsics.atomic_load(&runs), 1 if mode == 0 else 0)
			testing.expect_value(t, intrinsics.atomic_load(&callbacks), 0 if mode == 1 else 1)
		}
	}

	fmt.println("PREPARED_SIGNAL target_retirement_cells=72 late_wake_checks=2304 real_target_frees=72")
}

@(test)
prepared_signals_remain_caller_owned_after_atomic_group_rejection :: proc(t: ^testing.T) {
	runtime: async_runtime.Runtime
	assert(async_runtime.init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	callbacks := 0
	tasks := [2]async_runtime.Task {
		{
			resume = proc(_: rawptr) -> async_runtime.Resume_Result {return .Done},
			on_done = proc(data: rawptr) {intrinsics.atomic_add(cast(^int)data, 1)},
			data = &callbacks,
		},
		{
			resume = proc(_: rawptr) -> async_runtime.Resume_Result {return .Done},
			on_done = proc(data: rawptr) {intrinsics.atomic_add(cast(^int)data, 1)},
			data = &callbacks,
		},
	}

	notices: [2]Signal
	members := [2]^async_runtime.Task{&tasks[0], &tasks[1]}

	for member, i in members {
		value, signal_error := signal_create(&runtime, member)
		assert(signal_error == nil)
		notices[i] = value
		testing.expect(t, !signal_wake(value))
	}

	testing.expect_value(t, async_runtime.register_group(&runtime, members[:]), .Capacity)

	for notice in notices {
		testing.expect(t, !signal_wake(notice))
		signal_detach(notice)
	}

	for &notice in notices {
		signal_release(&notice)
	}

	assert(async_runtime.destroy(&runtime) == nil)
	testing.expect_value(t, callbacks, 0)

	for task in tasks {
		testing.expect(t, task.owner == nil)
	}
}

@(test)
prepared_signal_wake_before_suspension_and_repeated_detach_stay_compatible :: proc(t: ^testing.T) {
	Signal_State :: struct {
		task:        async_runtime.Task,
		notice:      Signal,
		calls, done: int,
	}

	runtime: async_runtime.Runtime
	assert(async_runtime.init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 0}) == nil)
	state: Signal_State
	state.task = {
		data = &state,
		resume = proc(data: rawptr) -> async_runtime.Resume_Result {
			value := cast(^Signal_State)data
			value.calls += 1

			if value.calls == 1 {
				assert(signal_wake(value.notice))
				return .Waiting
			}

			return .Done
		},
		on_done = proc(
			data: rawptr,
		) {value := cast(^Signal_State)data; signal_detach(value.notice); intrinsics.atomic_store(&value.done, 1)},
	}

	value, signal_error := signal_create(&runtime, &state.task)
	assert(signal_error == nil)
	state.notice = value
	testing.expect(t, !signal_wake(value))
	members := [1]^async_runtime.Task{&state.task}
	assert(async_runtime.register_group(&runtime, members[:]) == nil)
	assert(signal_wake(value))
	assert(async_runtime.start(&runtime) == nil)
	assert(async_runtime.wait_idle(&runtime) == nil)
	testing.expect_value(t, state.calls, 2)
	testing.expect_value(t, intrinsics.atomic_load(&state.done), 1)
	signal_detach(value)
	signal_detach(value)
	testing.expect(t, !signal_wake(value))
	signal_release(&state.notice)
	assert(async_runtime.destroy(&runtime) == nil)
}

@(test)
signal_create_refuses_a_nil_runtime_or_task :: proc(t: ^testing.T) {
	task: async_runtime.Task
	_, error := signal_create(nil, &task)
	testing.expect_value(t, error, Error(General_Error.Invalid_Config))

	runtime: async_runtime.Runtime
	_, error = signal_create(&runtime, nil)
	testing.expect_value(t, error, Error(General_Error.Invalid_Config))
}

@(test)
signal_retain_of_a_zero_signal_is_not_initialized :: proc(t: ^testing.T) {
	retained, error := signal_retain(Signal{})
	testing.expect_value(t, error, Error(.Not_Initialized))
	testing.expect_value(t, retained._state, nil)
}

@(test)
signal_create_and_retain_succeed_with_a_nil_error :: proc(t: ^testing.T) {
	runtime: async_runtime.Runtime
	task: async_runtime.Task
	created, create_error := signal_create(&runtime, &task)
	testing.expect_value(t, create_error, nil)
	testing.expect(t, created._state != nil)
	retained, retain_error := signal_retain(created)
	testing.expect_value(t, retain_error, nil)
	signal_detach(created)
	signal_release(&retained)
	signal_release(&created)
}
