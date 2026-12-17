package async

import "base:intrinsics"
import "base:runtime"

Deferred_State :: struct {
	completed:  bool,
	references: int,
}

Deferred :: struct {
	_runtime:  ^Runtime,
	_signal:   Signal,
	_state:    ^Deferred_State,
	_observed: bool,
}

Deferred_Producer :: struct {
	_signal: Signal,
	_state:  ^Deferred_State,
}

deferred_begin :: proc(d: ^Deferred, r: ^Runtime, task: ^Task) -> Error {
	if d == nil || r == nil || task == nil {
		return General_Error.Invalid_Config
	}

	if d._state != nil {
		return General_Error.Already_Initialized
	}

	state, allocation := new(Deferred_State, runtime.heap_allocator())

	if allocation != nil || state == nil {
		return allocation
	}

	s, signal_error := signal_create(r, task)

	if signal_error != nil {
		free(state, runtime.heap_allocator())
		return signal_error
	}

	state.references = 1
	d^ = {
		_runtime = r,
		_signal  = s,
		_state   = state,
	}

	return {}
}

deferred_producer :: proc(d: ^Deferred) -> (Deferred_Producer, Error) {
	if d == nil || d._state == nil {
		return {}, .Not_Initialized
	}

	retained, retain_error := signal_retain(d._signal)

	if retain_error != nil {
		return {}, retain_error
	}

	intrinsics.atomic_add(&d._state.references, 1)
	return { _signal = retained, _state = d._state }, {}
}

deferred_producer_complete :: proc(p: ^Deferred_Producer) -> bool {
	if p == nil || p._state == nil {
		return false
	}

	if _, first := intrinsics.atomic_compare_exchange_strong(&p._state.completed, false, true);
	   !first {
		return false
	}

	_ = signal_wake(p._signal)
	return true
}

deferred_producer_release :: proc(p: ^Deferred_Producer) {
	if p == nil {
		return
	}

	state := p._state
	signal_release(&p._signal)
	p^ = {}
	deferred_state_release(state)
}

deferred_poll :: proc(d: ^Deferred) -> bool {
	if d == nil || d._state == nil || d._observed {
		return false
	}

	if !intrinsics.atomic_load(&d._state.completed) {
		return false
	}

	d._observed = true
	return true
}

deferred_destroy :: proc(d: ^Deferred) {
	if d == nil || d._state == nil {
		return
	}

	state := d._state
	signal_detach(d._signal)
	signal_release(&d._signal)
	d^ = {}
	deferred_state_release(state)
}

offload_submit_deferred :: proc(
	p: ^Offload_Pool,
	d: ^Deferred,
	work: ^Offload_Work,
	scope: Budget_Scope = {},
	deadline: Deadline = {},
	unmanaged_bytes: u64 = 0,
) -> (
	Offload_Handle,
	Error,
) {
	if d == nil || d._state == nil {
		return {}, General_Error.Invalid_Config
	}

	producer, produced := deferred_producer(d)

	if produced != nil {
		return {}, General_Error.Invalid_Config
	}

	box, allocation := new(Deferred_Producer, runtime.heap_allocator())

	if allocation != nil || box == nil {
		deferred_producer_release(&producer)

		if allocation == nil {
			return {}, runtime.Allocator_Error.Out_Of_Memory
		}

		return {}, allocation
	}

	box^ = producer
	notification := Offload_Notification {
		data = box,
		wake = deferred_notification_wake,
		drop = deferred_notification_drop,
	}

	handle, error := offload_submit_scoped(
		p,
		work,
		&notification,
		deadline_to_tick(d._runtime, deadline),
		scope,
		unmanaged_bytes,
	)
	if error != nil {
		deferred_notification_drop(box)
		return {}, error
	}

	return handle, nil
}

deferred_notification_wake :: proc(data: rawptr) {
	_ = deferred_producer_complete(cast(^Deferred_Producer)data)
}

deferred_notification_drop :: proc(data: rawptr) {
	box := cast(^Deferred_Producer)data
	deferred_producer_release(box)
	free(box, runtime.heap_allocator())
}

deferred_state_release :: proc(state: ^Deferred_State) {
	if state == nil {
		return
	}

	if intrinsics.atomic_sub(&state.references, 1) == 1 {
		free(state, runtime.heap_allocator())
	}
}
