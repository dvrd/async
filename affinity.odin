package async

import "core:sync"

// Bind the running Task to this worker for its remaining registered lifetime.
// This preserves strict executor-thread ownership; ordinary tasks stay movable.
// Initialize a thread-confined session only after this call succeeds.
pin_current_task :: proc() -> (int, Error) {
	task := _current_task
	if task == nil || _worker_runtime == nil || _worker_number == 0 {
		return 0, {kind = .Wrong_Task}
	}
	s := &_worker_runtime.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if task.owner != s || task.state != .Running do return 0, {kind = .Wrong_Task}
	id := sync.current_thread_id()
	if task.affinity_worker != 0 && task.affinity_worker != _worker_number {
		return 0, {kind = .Wrong_Task}
	}
	task.affinity_worker = _worker_number
	return id, {}
}

is_current_task :: proc(task: ^Task) -> bool {
	return task != nil && _current_task == task
}

// True throughout a runtime worker's loop, including on_done cleanup. Optional
// blocking adapters use this probe without exposing raw task/runtime pointers.
worker_thread_active :: proc() -> bool {return _worker_runtime != nil}
