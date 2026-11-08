package async

Task_State :: enum {
	Waiting,
	Queued,
	Running,
	Done,
}

Resume_Result :: enum {
	Waiting, // Suspend until an external event wakes the task.
	Yield, // Work remains; queue another execution.
	Done, // Finished; ignore future wakes.
}

// Keep the task and data at stable addresses until unregister succeeds or
// destroy returns. Resume/data are immutable while registered. A callback
// cannot free its own task: the worker still needs to publish its result.
Task :: struct {
	resume:                     proc(data: rawptr) -> Resume_Result,
	data:                       rawptr,
	// Optional ownership transfer: after Done, unregister then call outside the lock.
	// The callback may free this Task and data; wait_idle includes its completion.
	on_done:                    proc(data: rawptr),

	// Scheduler-owned while registered. Inspect through task_state().
	state:                      Task_State,
	wake_pending:               bool,
	affinity_worker:            u32,
	owner:                      ^Scheduler,
	runtime:                    ^Runtime,
	cancel_requested:           bool,
	io_head:                    int,
	timer_active:               bool,
	timer_deadline:             i64,
	timer_previous, timer_next: ^Task,
	previous:                   ^Task,
	next:                       ^Task,
	// Optional bounded cancellation drain, immutable while registered.
	// Called instead of resume until Done; release accepted callback borrows.
	on_cancel: proc(data: rawptr) -> Resume_Result,

}
