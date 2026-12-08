package async

import async_runtime "runtime"
import rt "base:runtime"
import "core:mem"
import "core:sync"

// A retained producer handle for a detachable runtime task. Copies are aliases;
// signal_retain a separate owner before publishing to another thread. Detach on the
// owner before the task's on_done returns, and before destroying its runtime.
// Producers never receive the task/runtime pointers and may outlive both.
Signal :: struct {
	_state: ^Signal_State,
}

Signal_State :: struct {
	mu:         sync.Mutex,
	references: int,
	runtime:    ^async_runtime.Runtime,
	task:       ^async_runtime.Task,
	allocator:  mem.Allocator,
}

// Prepare for a stable task/runtime whose lifetime the caller owns. The target
// may be unregistered: signal_wake returns false until registration. The signal does not
// extend either lifetime; signal_detach before freeing either, including failed group
// publication. Detach synchronizes with any active signal_wake.
signal_create :: proc(
	runtime: ^async_runtime.Runtime,
	task: ^async_runtime.Task,
) -> (Signal, Error) {
	if runtime == nil || task == nil {
		return {}, General_Error.Invalid_Config
	}

	allocator := rt.heap_allocator()
	state, error := new(Signal_State, allocator)

	if error != nil {
		return {}, error
	}

	if state == nil {
		return {}, mem.Allocator_Error.Out_Of_Memory
	}

	state.references, state.runtime, state.task, state.allocator = 1, runtime, task, allocator

	return { state }, nil
}

signal_retain :: proc(source: Signal) -> (Signal, Error) {
	if source._state == nil {
		return {}, .Not_Initialized
	}

	state := source._state
	sync.lock(&state.mu)
	assert(state.references > 0 && state.references < max(int))
	state.references += 1
	sync.unlock(&state.mu)

	return source, nil
}

// Bounded notification only: no user callback executes under this mutex. The
// scheduler coalesces a signal_wake before suspension with the current task execution.
signal_wake :: proc(source: Signal) -> bool {
	state := source._state

	if state == nil {
		return false
	}

	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	if state.task == nil {
		return false
	}

	return async_runtime.wake(state.runtime, state.task)
}

// Idempotent. After return no producer can access the former target, including
// a producer that entered signal_wake before signal_detach. Call outside scheduler locks.
signal_detach :: proc(source: Signal) {
	state := source._state

	if state == nil {
		return
	}

	sync.lock(&state.mu)
	state.task, state.runtime = nil, nil
	sync.unlock(&state.mu)
}

// Release requires an owned reference. Releasing an attached final reference
// does not cancel or own the target; the owner still must signal_detach before free.
signal_release :: proc(owner: ^Signal) {
	if owner == nil {
		return
	}

	state := owner._state
	owner^ = {}
	if state == nil {
		return
	}

	sync.lock(&state.mu)
	assert(state.references > 0)
	state.references -= 1
	last := state.references == 0
	sync.unlock(&state.mu)
	if last {
		free(state, state.allocator)
	}
}
