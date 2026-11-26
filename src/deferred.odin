package async

// Deferred work: a task hands a job to another thread (an offload pool, a
// coordinator, an upstream connection) and is woken once when it completes.
//
// Ownership:
//
// - The waiting task owns the Deferred. deferred_begin ties it to the task;
//   deferred_destroy detaches it and must run before the task's on_done returns,
//   and before its runtime is destroyed.
// - Each producer owns its own Deferred_Producer, never task memory. A producer
//   may outlive the task and the runtime: deferred_complete after deferred_destroy
//   wakes nothing. Release every producer with deferred_producer_release, on
//   any thread.
// - The task calls deferred_poll on each resume. It reports the completion
//   once; wakes are coalesced and may be spurious, so a resume where it
//   reports false is not a completion.

import "base:intrinsics"
import "base:runtime"
import offload_api "offload"
import signal_api "signal"

// Shared by a Deferred and its producers; the last of them frees it.
@(private)
Deferred_State :: struct {
	completed:  bool,
	references: int,
}

// Owned by the waiting task; see the file comment. The zero value is idle.
Deferred :: struct {
	_runtime:  ^Runtime,
	_signal:   Signal,
	_state:    ^Deferred_State,
	_observed: bool,
}

// Owned by one producer. It holds its own retained Signal and a reference to
// the completion flag, so it stays valid after the Deferred has ended.
Deferred_Producer :: struct {
	_signal: Signal,
	_state:  ^Deferred_State,
}

// Ties d to task on r. task must be the task that will poll d; it may still be
// unregistered (a wake before registration is lost, but the completion is not).
// .Already_Initialized if d has begun and not ended.
// Lifted from the signal handling of Saba offload/response.odin:81-115 and
// surf async/coordinator.odin:20-24, 55-79.
deferred_begin :: proc(d: ^Deferred, r: ^Runtime, task: ^Task) -> Error {
	if d == nil || r == nil || task == nil {
		return {kind = .Invalid_Config}
	}
	if d._state != nil {
		return {kind = .Already_Initialized}
	}
	state, allocation := new(Deferred_State, runtime.heap_allocator())
	if allocation != nil || state == nil {
		return {kind = .Allocation_Failed, allocation_cause = allocation}
	}
	s, created := signal_api.create(r, task)
	if !created {
		// Its arguments were checked above: what is left is its allocation.
		free(state, runtime.heap_allocator())
		return {kind = .Allocation_Failed, allocation_cause = .Out_Of_Memory}
	}
	state.references = 1
	d^ = {
		_runtime = r,
		_signal  = s,
		_state   = state,
	}
	return {}
}

// A new producer for d, to hand to another thread. .Not_Initialized if d has
// not begun or has ended.
deferred_producer :: proc(d: ^Deferred) -> (Deferred_Producer, Error) {
	if d == nil || d._state == nil {
		return {}, {kind = .Not_Initialized}
	}
	retained, ok := signal_api.retain(d._signal)
	if !ok {
		return {}, {kind = .Not_Initialized}
	}
	intrinsics.atomic_add(&d._state.references, 1)
	return {_signal = retained, _state = d._state}, {}
}

// Marks the work complete and wakes the task. Any thread. True only for the
// first completion of the Deferred, from whichever producer: a later call, or
// a call on a released producer, changes nothing and returns false. It does
// not release p.
deferred_complete :: proc(p: ^Deferred_Producer) -> bool {
	if p == nil || p._state == nil {
		return false
	}
	if _, first := intrinsics.atomic_compare_exchange_strong(&p._state.completed, false, true); !first {
		return false
	}
	_ = signal_api.wake(p._signal)
	return true
}

// Releases p. Any thread; idempotent.
deferred_producer_release :: proc(p: ^Deferred_Producer) {
	if p == nil {
		return
	}
	state := p._state
	signal_api.release(&p._signal)
	p^ = {}
	deferred_state_release(state)
}

// True exactly once: on the first call after the work has completed. Call it
// on the waiting task.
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

// Detaches the task, so no producer can wake it any more, and returns d to the
// zero value. Call it before the task's on_done returns. Idempotent.
deferred_destroy :: proc(d: ^Deferred) {
	if d == nil || d._state == nil {
		return
	}
	state := d._state
	signal_api.detach(d._signal)
	signal_api.release(&d._signal)
	d^ = {}
	deferred_state_release(state)
}

// Submits work to p with a notification that completes d when the job reaches
// an outcome (succeeded, failed, cancelled or expired). The task then reads the
// outcome with offload_poll and releases the handle with offload_release.
// deadline is a runtime Deadline of d's runtime, converted with
// deadline_to_tick; zero means none. scope and unmanaged_bytes are passed to
// offload_submit_scoped. On success work is transferred to the pool; on an
// error both work and d are unchanged.
// Lifted from Saba offload/response.odin:89-115 (start).
offload_submit_deferred :: proc(
	p: ^Offload_Pool,
	d: ^Deferred,
	work: ^Offload_Work,
	scope: Budget_Scope = {},
	deadline: Deadline = {},
	unmanaged_bytes: u64 = 0,
) -> (
	Offload_Handle,
	Offload_Error,
) {
	if d == nil || d._state == nil {
		return {}, .Invalid_Config
	}
	producer, produced := deferred_producer(d)
	if produced.kind != .None {
		return {}, .Invalid_Config
	}
	box, allocation := new(Deferred_Producer, runtime.heap_allocator())
	if allocation != nil || box == nil {
		deferred_producer_release(&producer)
		return {}, .Allocation_Failed
	}
	box^ = producer
	notification := offload_api.Notification {
		data = box,
		wake = deferred_notification_wake,
		drop = deferred_notification_drop,
	}
	handle, error := offload_api.submit_scoped(
		p,
		work,
		&notification,
		deadline_to_tick(d._runtime, deadline),
		scope,
		unmanaged_bytes,
	)
	if error != .None {
		// A rejected submission leaves the notification with the caller.
		deferred_notification_drop(box)
		return {}, error
	}
	return handle, .None
}

@(private)
deferred_notification_wake :: proc(data: rawptr) {
	_ = deferred_complete(cast(^Deferred_Producer)data)
}

@(private)
deferred_notification_drop :: proc(data: rawptr) {
	box := cast(^Deferred_Producer)data
	deferred_producer_release(box)
	free(box, runtime.heap_allocator())
}

@(private)
deferred_state_release :: proc(state: ^Deferred_State) {
	if state == nil {
		return
	}
	if intrinsics.atomic_sub(&state.references, 1) == 1 {
		free(state, runtime.heap_allocator())
	}
}
