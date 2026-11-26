package signal

import async "shared:async/runtime"
import rt "base:runtime"
import "core:mem"
import "core:sync"

// A retained producer handle for a detachable runtime task. Copies are aliases;
// retain a separate owner before publishing to another thread. Detach on the
// owner before the task's on_done returns, and before destroying its runtime.
// Producers never receive the task/runtime pointers and may outlive both.
Signal :: struct {
	_state: ^State,
}
@(private)
State :: struct {
	mu:         sync.Mutex,
	references: int,
	runtime:    ^async.Runtime,
	task:       ^async.Task,
	allocator:  mem.Allocator,
}

// Prepare for a stable task/runtime whose lifetime the caller owns. The target
// may be unregistered: wake returns false until registration. The signal does not
// extend either lifetime; detach before freeing either, including failed group
// publication. Detach synchronizes with any active wake.
create :: proc(runtime: ^async.Runtime, task: ^async.Task) -> (Signal, bool) {
	if runtime == nil || task == nil {
		return {}, false
	}
	allocator := rt.heap_allocator()
	state, error := new(State, allocator)
	if error != nil || state == nil {
		return {}, false
	}
	state.references, state.runtime, state.task, state.allocator = 1, runtime, task, allocator

	return {state}, true
}

retain :: proc(source: Signal) -> (Signal, bool) {
	if source._state == nil {
		return {}, false
	}
	state := source._state
	sync.lock(&state.mu)
	assert(state.references > 0 && state.references < max(int))
	state.references += 1
	sync.unlock(&state.mu)

	return source, true
}

// Bounded notification only: no user callback executes under this mutex. The
// scheduler coalesces a wake before suspension with the current task execution.
wake :: proc(source: Signal) -> bool {
	state := source._state
	if state == nil {
		return false
	}
	sync.lock(&state.mu)
	defer sync.unlock(&state.mu)
	if state.task == nil {
		return false
	}

	return async.wake(state.runtime, state.task)
}

// Idempotent. After return no producer can access the former target, including
// a producer that entered wake before detach. Call outside scheduler locks.
detach :: proc(source: Signal) {
	state := source._state
	if state == nil {
		return
	}
	sync.lock(&state.mu)
	state.task, state.runtime = nil, nil
	sync.unlock(&state.mu)
}

// Release requires an owned reference. Releasing an attached final reference
// does not cancel or own the target; the owner still must detach before free.
release :: proc(owner: ^Signal) {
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
