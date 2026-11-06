#+private
package async

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:sync"
import "core:thread"

Scheduler_Error :: Error_Kind

// Optional readiness driver. Only one worker polls at a time. poll may call
// _scheduler_driver_awake followed by _scheduler_wake; interrupt must not acquire scheduler locks.
Driver :: struct {
	data:      rawptr,
	poll:      proc(data: rawptr, block: bool),
	interrupt: proc(data: rawptr),
}

// All queue/task state uses one mutex. Callbacks execute without that mutex.
// Lifecycle calls (_scheduler_init/_scheduler_start/_scheduler_join/_scheduler_destroy) belong to one controlling thread.
// The scheduler must stay at a stable address and must not be copied.
Scheduler :: struct {
	runtime:                                             ^Runtime,
	allocator:                                           mem.Allocator,
	allocation_error:                                    mem.Allocator_Error,
	mu:                                                  sync.Mutex,
	ready_changed:                                       sync.Cond,
	state_changed:                                       sync.Cond,
	ready:                                               []^Task,
	head, count:                                         int,
	active:                                              int,
	tasks:                                               ^Task,
	registered:                                          int,
	retiring:                                            int,
	threads:                                             []^thread.Thread,
	initialized:                                         bool,
	started:                                             bool,
	starting:                                            bool,
	stopping:                                            bool,
	joined:                                              bool,
	driver:                                              Driver,
	polling, poll_blocked, poll_interrupted:             bool,
	foreground, foreground_running, foreground_finished: bool,
}

// Allocate once before publishing tasks. Registered tasks bound queue usage:
// each task can have at most one entry, so _scheduler_wake never allocates or overflows.
_scheduler_init :: proc(
	s: ^Scheduler,
	workers: int,
	task_capacity: int,
	allocator: mem.Allocator,
) -> Scheduler_Error {
	if s.initialized do return .Already_Initialized
	if workers <= 0 || task_capacity <= 0 do return .Invalid_Config
	s.allocator = allocator
	var_err: mem.Allocator_Error
	s.ready, var_err = mem.make_slice([]^Task, task_capacity, allocator)
	if var_err != nil {
		s.allocation_error = var_err; return .Allocation_Failed
	}
	s.threads, var_err = mem.make_slice([]^thread.Thread, workers, allocator)
	if var_err != nil {
		s.allocation_error = var_err; delete(s.ready, allocator); s.ready = nil
		return .Allocation_Failed
	}
	s.initialized = true
	return .None
}

// Register only while external producers cannot access this task. Never
// _scheduler_register the same task concurrently with another scheduler or copy it.
_scheduler_register :: proc(s: ^Scheduler, task: ^Task) -> Scheduler_Error {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return .Not_Initialized
	if s.stopping do return .Stopping
	if task == nil || task.resume == nil do return .Invalid_Task
	if task.owner != nil do return .Already_Registered
	if s.registered + s.retiring == len(s.ready) do return .Capacity
	task.owner = s
	task.runtime = s.runtime
	task.state = .Waiting
	task.wake_pending = false
	task.previous = nil
	task.next = s.tasks
	if s.tasks != nil do s.tasks.previous = task
	s.tasks = task
	intrinsics.atomic_store_explicit(&task.cancel_requested, false, .Release)
	task.io_head = -1
	task.timer_active = false
	s.registered += 1
	return .None
}

// Stop external producers before _scheduler_unregister/free. Waiting is not itself proof
// that no external I/O callback will _scheduler_wake the task again.
_scheduler_unregister :: proc(s: ^Scheduler, task: ^Task) -> Scheduler_Error {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	return _scheduler_unregister_locked(s, task)
}

_scheduler_unregister_locked :: proc(s: ^Scheduler, task: ^Task) -> Scheduler_Error {
	if !s.initialized do return .Not_Initialized
	if task == nil || task.owner != s do return .Not_Registered
	if task.state == .Running || task.state == .Queued do return .Task_Busy
	if task.previous != nil do task.previous.next = task.next
	else do s.tasks = task.next
	if task.next != nil do task.next.previous = task.previous
	s.registered -= 1
	task.owner = nil
	task.previous = nil
	task.next = nil
	return .None
}

// Callable from any producer after registration, until producers are stopped.
// Queued wakes coalesce. A running _scheduler_wake schedules another execution only after
// the current callback returns; a terminal callback discards that notification.
_scheduler_wake :: proc(s: ^Scheduler, task: ^Task) -> bool {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	return wake_locked(s, task)
}

@(private)
wake_locked :: proc(s: ^Scheduler, task: ^Task) -> bool {
	if !s.initialized || s.stopping || task == nil || task.owner != s do return false
	switch task.state {
	case .Waiting:
		enqueue_locked(s, task)
	case .Queued:
	// One queue entry already represents this notification.
	case .Running:
		task.wake_pending = true
	case .Done:
		return false
	}
	return true
}

@(private)
enqueue_locked :: proc(s: ^Scheduler, task: ^Task) {
	assert(s.count < len(s.ready))
	task.state = .Queued
	s.ready[(s.head + s.count) % len(s.ready)] = task
	s.count += 1
	sync.cond_signal(&s.ready_changed)
	interrupt_poll_locked(s)
}

// Workers wait at a startup gate until the entire pool exists. Partial thread
// creation failure releases/joins the partial pool without executing tasks.
_scheduler_start :: proc(s: ^Scheduler, use_current_thread := false) -> Scheduler_Error {
	sync.lock(&s.mu)
	if !s.initialized {
		sync.unlock(&s.mu)
		return .Not_Initialized
	}
	if s.started {
		sync.unlock(&s.mu)
		return .Already_Started
	}
	if s.stopping {
		sync.unlock(&s.mu)
		return .Stopping
	}
	s.starting = true
	s.foreground = use_current_thread
	sync.unlock(&s.mu)

	failed := false
	for &handle, i in s.threads {
		if use_current_thread && i == len(s.threads) - 1 do break
		saved_allocator := context.allocator
		context.allocator = s.allocator
		handle = thread.create_and_start_with_poly_data(s, worker_loop)
		context.allocator = saved_allocator
		if handle == nil {
			failed = true
			break
		}
	}
	sync.lock(&s.mu)
	s.started = !failed
	s.starting = false
	sync.cond_broadcast(&s.ready_changed)
	sync.unlock(&s.mu)
	if failed {
		for &handle in s.threads {
			if handle != nil {
				thread.destroy(handle)
				handle = nil
			}
		}
		return .Thread_Creation_Failed
	}
	return .None
}

// Configure before _scheduler_start. A driver is optional for CPU-only users.
_scheduler_set_driver :: proc(s: ^Scheduler, driver: Driver) -> Scheduler_Error {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return .Not_Initialized
	if s.started || s.starting do return .Already_Started
	if driver.poll == nil || driver.interrupt == nil do return .Invalid_Driver
	s.driver = driver
	return .None
}

// Called as soon as the kernel wait returns, before publishing ready tasks.
// The polling lease remains held until poll returns, avoiding competing polls.
_scheduler_driver_awake :: proc(s: ^Scheduler) {
	sync.lock(&s.mu)
	s.poll_blocked = false
	sync.unlock(&s.mu)
}

// Batch publication keeps the ready queue locked once per reactor batch.
_scheduler_wake_many :: proc(s: ^Scheduler, tasks: []^Task) {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	for task in tasks do wake_locked(s, task)
}

@(private)
interrupt_poll_locked :: proc(s: ^Scheduler) {
	if s.poll_blocked && !s.poll_interrupted {
		s.poll_interrupted = true
		s.driver.interrupt(s.driver.data)
	}
}

// Participate after _scheduler_start(use_current_thread=true). Exactly the configured
// number of workers then exists, including this controlling thread.
_scheduler_run_current :: proc(s: ^Scheduler) -> Scheduler_Error {
	sync.lock(&s.mu)
	if !s.started || !s.foreground {
		sync.unlock(&s.mu); return .Not_Started
	}
	if s.foreground_running || s.foreground_finished {
		sync.unlock(&s.mu); return .Already_Started
	}
	s.foreground_running = true
	sync.unlock(&s.mu)
	worker_loop(s)
	sync.lock(&s.mu)
	s.foreground_running = false
	s.foreground_finished = true
	sync.unlock(&s.mu)
	return .None
}

@(private)
poll_locked :: proc(s: ^Scheduler, block: bool) {
	s.polling = true
	s.poll_blocked = block
	s.poll_interrupted = false
	sync.unlock(&s.mu)
	s.driver.poll(s.driver.data, block)
	sync.lock(&s.mu)
	s.poll_blocked = false
	s.polling = false
}

@(private)
worker_loop :: proc(s: ^Scheduler) {
	previous_runtime := _worker_runtime
	_worker_runtime = s.runtime
	defer {_worker_runtime = previous_runtime}
	sync.lock(&s.mu)
	for s.starting do sync.cond_wait(&s.ready_changed, &s.mu)
	started := s.started
	sync.unlock(&s.mu)
	if !started do return
	dispatched := 0
	for {
		sync.lock(&s.mu)
		if s.driver.poll != nil && !s.polling && dispatched >= 32 {
			poll_locked(s, false)
			dispatched = 0
		}
		for s.count == 0 && !s.stopping {
			if s.driver.poll != nil && !s.polling {
				poll_locked(s, true)
				dispatched = 0
			} else {
				sync.cond_wait(&s.ready_changed, &s.mu)
			}
		}
		if s.count == 0 && s.stopping {
			sync.unlock(&s.mu)
			return
		}
		task := s.ready[s.head]
		s.ready[s.head] = nil
		s.head = (s.head + 1) % len(s.ready)
		s.count -= 1
		assert(task.state == .Queued && task.owner == s)
		task.state = .Running
		task.wake_pending = false
		s.active += 1
		sync.unlock(&s.mu)

		result := Resume_Result.Done
		_current_task = task
		if !cancelled(task) {
			reactor_prepare_task(&s.runtime.reactor, task)
			callback_context := context
			context.allocator = runtime.heap_allocator()
			result = task.resume(task.data)
			context = callback_context
		}
		_current_task = nil
		dispatched += 1

		sync.lock(&s.mu)
		assert(task.state == .Running)
		if intrinsics.atomic_load_explicit(&task.cancel_requested, .Acquire) do result = .Done
		notified := task.wake_pending
		task.wake_pending = false
		switch result {
		case .Waiting:
			if notified do enqueue_locked(s, task)
			else do task.state = .Waiting
		case .Yield:
			enqueue_locked(s, task)
		case .Done:
			// Keep Running until reactor references have been removed. Manual
			// unregister must not free storage during this final cleanup.
			sync.unlock(&s.mu)
			reactor_release_task(&s.runtime.reactor, task)
			sync.lock(&s.mu)
			task.state = .Done
			if task.on_done != nil {
				done, data := task.on_done, task.data
				if task.previous != nil do task.previous.next = task.next
				else do s.tasks = task.next
				if task.next != nil do task.next.previous = task.previous
				s.registered -= 1
				s.retiring += 1
				task.owner = nil
				task.previous = nil
				task.next = nil
				sync.unlock(&s.mu)
				cleanup_context := context
				context.allocator = runtime.heap_allocator()
				done(data)
				context = cleanup_context
				// Task storage may have been freed. Access only the scheduler now.
				sync.lock(&s.mu)
				s.retiring -= 1
			}
		}
		s.active -= 1
		if s.active == 0 && s.count == 0 do sync.cond_broadcast(&s.state_changed)
		sync.unlock(&s.mu)
	}
}

// Observe state under the same lock used by workers. The task storage must
// remain alive; this is not a reference-count or a license to free it.
_scheduler_task_state :: proc(
	s: ^Scheduler,
	task: ^Task,
) -> (
	state: Task_State,
	err: Scheduler_Error,
) {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return {}, .Not_Initialized
	if task == nil || task.owner != s do return {}, .Not_Registered
	return task.state, .None
}

// Wait for the current queue and callbacks, not tasks waiting on external I/O.
// External producers may submit more work after this returns. Do not call from
// a resume callback, which would wait for itself.
_scheduler_wait_idle :: proc(s: ^Scheduler) -> Scheduler_Error {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return .Not_Initialized
	if !s.started do return .Not_Started
	for s.count != 0 || s.active != 0 {
		sync.cond_wait(&s.state_changed, &s.mu)
	}
	return .None
}

// Closes external _scheduler_wake/registration admission. Workers drain queued work and
// accepted notifications, including voluntary yields until Waiting or Done.
// This is cooperative: a callback that blocks or yields forever prevents _scheduler_join.
_scheduler_request_stop :: proc(s: ^Scheduler) {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return
	s.stopping = true
	for task := s.tasks; task != nil; task = task.next {
		intrinsics.atomic_store_explicit(&task.cancel_requested, true, .Release)
		if task.state == .Waiting do enqueue_locked(s, task)
	}
	interrupt_poll_locked(s)
	sync.cond_broadcast(&s.ready_changed)
}

// Controlling thread only, after _scheduler_request_stop. Never _scheduler_join from a callback.
_scheduler_join :: proc(s: ^Scheduler) -> Scheduler_Error {
	sync.lock(&s.mu)
	if !s.initialized {
		sync.unlock(&s.mu)
		return .Not_Initialized
	}
	if !s.started {
		sync.unlock(&s.mu)
		return .Not_Started
	}
	if !s.stopping {
		sync.unlock(&s.mu)
		return .Not_Stopping
	}
	if s.foreground && !s.foreground_finished {
		sync.unlock(&s.mu); return .Current_Worker_Active
	}
	already_joined := s.joined
	sync.unlock(&s.mu)
	if already_joined do return .None
	for handle in s.threads {
		if handle != nil {
			// Thread.id is populated asynchronously; _scheduler_join must not inspect it.
			// This API is controller-only, as documented above.
			thread.join(handle)
		}
	}
	sync.lock(&s.mu)
	s.joined = true
	sync.unlock(&s.mu)
	return .None
}

// Stop/drain external I/O and producers first; no caller may use this scheduler
// during/after destruction. Does not cancel I/O or free application payloads.
// Before _scheduler_start, queued notifications are discarded and tasks return to Waiting.
// After _scheduler_start, accepted work drains. Suspended tasks remain caller-owned.
_scheduler_destroy :: proc(s: ^Scheduler) -> Scheduler_Error {
	if !s.initialized do return .Not_Initialized
	_scheduler_request_stop(s)
	if s.started {
		if err := _scheduler_join(s); err != .None do return err
	}
	for handle in s.threads {
		if handle != nil do thread.destroy(handle)
	}
	task := s.tasks
	for task != nil {
		next := task.next
		if task.state == .Queued do task.state = .Waiting
		task.wake_pending = false
		task.owner = nil
		task.previous = nil
		task.next = nil
		task = next
	}
	delete(s.ready, s.allocator)
	delete(s.threads, s.allocator)
	// All users and workers are quiescent, so resetting synchronization is safe.
	s^ = {}
	return .None
}
