package async

import async_runtime "runtime"
import rt "base:runtime"
import "core:mem"
import "core:sync"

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

signal_detach :: proc(source: Signal) {
	state := source._state

	if state == nil {
		return
	}

	sync.lock(&state.mu)
	state.task, state.runtime = nil, nil
	sync.unlock(&state.mu)
}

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
