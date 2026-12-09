package async_runtime

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:sync"
import "core:thread"
import "core:time"

// The scheduler's own causes; _scheduler_init also reports an allocator's.
Scheduler_Error :: General_Error

SCHEDULER_POLL_BUDGET :: time.Millisecond

// Optional readiness driver. Only one thread polls at a time: a worker between
// callbacks, or the dedicated poller thread when one is configured. poll may call
// _scheduler_driver_awake followed by _scheduler_wake; interrupt must not acquire scheduler locks.
Driver :: struct {
	data:      rawptr,
	poll:      proc(data: rawptr, block: bool),
	interrupt: proc(data: rawptr),
}

// All queue/task state uses one mutex. Callbacks execute without that mutex.
// Lifecycle calls (_scheduler_init/_scheduler_start/_scheduler_join/_scheduler_destroy) belong to
// one controlling thread. The scheduler must stay at a stable address and must not be copied.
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
	// Workers parked on ready_changed with nothing to run and no poll to take.
	idle:                                                int,
	// Parked workers signalled that have not taken mu back yet. Each costs a
	// system call, and another signal while one is on its way may wake
	// nobody new: one per parked worker is enough.
	waking:                                              int,
	tasks:                                               ^Task,
	registered:                                          int,
	retiring:                                            int,
	threads:                                             []^thread.Thread,
	// With dedicated set, poller alone runs the driver and workers never poll.
	poller:                                              ^thread.Thread,
	dedicated:                                           bool,
	initialized:                                         bool,
	started:                                             bool,
	starting:                                            bool,
	stopping:                                            bool,
	joined:                                              bool,
	driver:                                              Driver,
	polling, poll_blocked, poll_interrupted:             bool,
	foreground, foreground_running, foreground_finished: bool,
	// The workers' temp arenas, temp_bytes each: worker n has the nth.
	temp:                                                []u8,
	temp_bytes:                                          int,
}

// Initial storage (or explicit reserve) bounds queue usage:
// each task can have at most one entry, so _scheduler_wake never allocates or overflows.
_scheduler_init :: proc(
	s: ^Scheduler,
	workers: int,
	task_capacity: int,
	allocator: mem.Allocator,
	temp_bytes: int,
) -> Error {
	if s.initialized {
		return .Already_Initialized
	}

	if workers <= 0 || task_capacity <= 0 || temp_bytes <= 0 || temp_bytes > max(int) / workers {
		return .Invalid_Config
	}

	s.allocator = allocator
	var_err: mem.Allocator_Error
	s.ready, var_err = mem.make_slice([]^Task, task_capacity, allocator)

	if var_err != nil {
		s.allocation_error = var_err
		return var_err
	}

	s.threads, var_err = mem.make_slice([]^thread.Thread, workers, allocator)

	if var_err != nil {
		s.allocation_error = var_err
		delete(s.ready, allocator)
		s.ready = nil
		return var_err
	}

	s.temp, var_err = mem.make_slice([]u8, workers * temp_bytes, allocator)

	if var_err != nil {
		s.allocation_error = var_err
		delete(s.threads, allocator)
		delete(s.ready, allocator)
		s.threads, s.ready = nil, nil
		return var_err
	}

	s.temp_bytes = temp_bytes

	s.initialized = true

	return nil
}

// Register only while external producers cannot access this task. Never
// register the same task concurrently with another scheduler or copy it.
_scheduler_register_locked :: proc(s: ^Scheduler, task: ^Task) -> Scheduler_Error {
	if !s.initialized {
		return .Not_Initialized
	}

	if s.stopping {
		return .Stopping
	}

	if task == nil || task.resume == nil {
		return .Invalid_Task
	}

	if task.owner != nil {
		return .Already_Registered
	}

	if s.registered + s.retiring == len(s.ready) {
		return .Capacity
	}

	task.owner = s
	task.runtime = s.runtime
	task.state = .Waiting
	task.affinity_worker = 0
	task.wake_pending = false
	task.previous = nil
	task.next = s.tasks
	if s.tasks != nil {
		s.tasks.previous = task
	}

	s.tasks = task
	intrinsics.atomic_store_explicit(&task.cancel_requested, false, .Release)
	task.io_head = -1
	task.timer_active = false
	task.timer_heap_index = 0
	s.registered += 1

	return .None
}

// Stop external producers before unregister/free. Waiting is not itself proof
// that no external I/O callback will _scheduler_wake the task again.
_scheduler_unregister_locked :: proc(s: ^Scheduler, task: ^Task) -> Scheduler_Error {
	if !s.initialized {
		return .Not_Initialized
	}

	if task == nil || task.owner != s {
		return .Not_Registered
	}

	if task.state == .Running || task.state == .Queued {
		return .Task_Busy
	}

	if task.previous != nil {
		task.previous.next = task.next
	} else {
		s.tasks = task.next
	}

	if task.next != nil {
		task.next.previous = task.previous
	}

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

wake_locked :: proc(s: ^Scheduler, task: ^Task) -> bool {
	if !s.initialized || s.stopping || task == nil || task.owner != s {
		return false
	}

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

enqueue_locked :: proc(s: ^Scheduler, task: ^Task) {
	assert(s.count < len(s.ready))
	task.state = .Queued
	s.ready[(s.head + s.count) % len(s.ready)] = task
	s.count += 1
	if task.affinity_worker == 0 {
		notify_locked(s)
	} else {
		sync.cond_broadcast(&s.ready_changed)
	}

	// A polling worker must return to run the task. A dedicated poller never
	// runs tasks, so it keeps waiting for readiness.
	if !s.dedicated {
		interrupt_poll_locked(s)
	}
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
		if use_current_thread && i == len(s.threads) - 1 {
			break
		}

		saved_allocator := context.allocator
		context.allocator = s.allocator
		handle = thread.create_and_start_with_poly_data2(s, u32(i + 1), worker_loop)
		context.allocator = saved_allocator

		if handle == nil {
			failed = true
			break
		}
	}

	if !failed && s.dedicated {
		saved_allocator := context.allocator
		context.allocator = s.allocator
		s.poller = thread.create_and_start_with_poly_data(s, poller_loop)
		context.allocator = saved_allocator
		failed = s.poller == nil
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

		if s.poller != nil {
			thread.destroy(s.poller)
			s.poller = nil
		}

		return .Thread_Creation_Failed
	}

	return .None
}

// Configure before _scheduler_start. A driver is optional for CPU-only users.
// dedicated moves every poll to one extra thread that only publishes ready tasks,
// so readiness, timers and deadlines advance while all workers are in callbacks.
_scheduler_set_driver :: proc(
	s: ^Scheduler,
	driver: Driver,
	dedicated := false,
) -> Scheduler_Error {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return .Not_Initialized
	}

	if s.started || s.starting {
		return .Already_Started
	}

	if driver.poll == nil || driver.interrupt == nil {
		return .Invalid_Driver
	}

	s.driver = driver
	s.dedicated = dedicated

	return .None
}

// Called as soon as the kernel wait returns, before publishing ready tasks.
// The polling lease remains held until poll returns, avoiding competing polls.
_scheduler_driver_awake :: proc(s: ^Scheduler) {
	sync.lock(&s.mu)
	s.poll_blocked = false
	sync.unlock(&s.mu)
}

// Wakes one parked worker that no signal is on its way to. A worker woken
// for work another took looks for work, or the poll, before it parks again.
notify_locked :: proc(s: ^Scheduler) {
	if s.idle > s.waking {
		s.waking += 1
		sync.cond_signal(&s.ready_changed)
	}
}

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
		sync.unlock(&s.mu)
		return .Not_Started
	}

	if s.foreground_running || s.foreground_finished {
		sync.unlock(&s.mu)
		return .Already_Started
	}

	s.foreground_running = true
	sync.unlock(&s.mu)
	worker_loop(s, u32(len(s.threads)))
	sync.lock(&s.mu)
	s.foreground_running = false
	s.foreground_finished = true
	sync.unlock(&s.mu)

	return .None
}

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

// The dedicated poller blocks in the driver and never executes a task. Stop
// interrupts its wait; wakes are rejected from then on, so it has nothing left
// to publish and exits without draining.
poller_loop :: proc(s: ^Scheduler) {
	sync.lock(&s.mu)
	for s.starting {
		sync.cond_wait(&s.ready_changed, &s.mu)
	}

	for s.started && !s.stopping {
		poll_locked(s, true)
	}

	sync.unlock(&s.mu)
}

worker_loop :: proc(s: ^Scheduler, worker: u32) {
	previous_worker := _worker_number
	_worker_number = worker
	defer {
		_worker_number = previous_worker
	}

	previous_runtime := _worker_runtime
	_worker_runtime = s.runtime
	defer {
		_worker_runtime = previous_runtime
	}

	sync.lock(&s.mu)
	for s.starting {
		sync.cond_wait(&s.ready_changed, &s.mu)
	}

	started := s.started
	sync.unlock(&s.mu)
	if !started {
		return
	}

	assert(worker >= 1 && int(worker) <= len(s.threads))
	temp: mem.Arena
	mem.arena_init(&temp, s.temp[int(worker - 1) * s.temp_bytes:][:s.temp_bytes])
	temp_allocator := mem.arena_allocator(&temp)
	dispatched := 0
	poll_started: time.Tick
	// Immutable after start. False for CPU-only runtimes and dedicated pollers.
	polls := s.driver.poll != nil && !s.dedicated

	if polls {
		poll_started = clock_tick()
	}

	for {
		// Bound time between polls after callbacks return; this does not
		// preempt a callback, which is what a dedicated poller is for.
		// CPU-only runtimes never sample this clock, and nothing samples it
		// under the lock.
		poll_due :=
			polls &&
			dispatched > 0 &&
			(dispatched >= 32 ||
				time.tick_diff(poll_started, clock_tick()) >= SCHEDULER_POLL_BUDGET)
		sync.lock(&s.mu)
		// Set by either poll below: this worker held the poll since it last ran
		// a task, so workers that looked meanwhile found it taken and parked.
		polled := false

		if poll_due && !s.polling {
			poll_locked(s, false)
			polled = true
			dispatched = 0
			poll_started = clock_tick()
		}

		task := take_ready_locked(s, worker)

		for task == nil && !s.stopping {
			if polls && !s.polling {
				poll_locked(s, true)
				polled = true
				dispatched = 0
				poll_started = clock_tick()
			} else {
				s.idle += 1
				sync.cond_wait(&s.ready_changed, &s.mu)
				s.idle -= 1
				// A broadcast or a spurious return wakes workers no signal
				// counted: the count only errs low, costing a spare signal.
				s.waking = max(s.waking - 1, 0)
			}

			task = take_ready_locked(s, worker)
		}

		if task == nil && s.stopping {
			sync.unlock(&s.mu)
			return
		}

		// This worker was the poller and now enters a callback. A parked worker
		// may have looked for work while the poll was still held, seen nothing
		// it could take (the task is pinned here) and parked. Hand it the
		// poll, or nobody waits for readiness until this returns.
		if polled {
			notify_locked(s)
		}

		assert(task.state == .Queued && task.owner == s)
		task.state = .Running
		task.wake_pending = false
		s.active += 1
		sync.unlock(&s.mu)

		result := Resume_Result.Done
		_current_task = task
		callback := task.resume
		tearing_down := cancelled(task)

		if tearing_down {
			callback = task.on_cancel
		}

		if callback != nil {
			reactor_prepare_task(&s.runtime.reactor, task)
			callback_context := context
			context.allocator = runtime.heap_allocator()
			context.temp_allocator = temp_allocator
			result = callback(task.data)
			context = callback_context
			mem.arena_free_all(&temp)
		}

		// An on_cancel that armed a timer or an I/O wait (both carry a
		// deadline for a cancelled task) waits for it instead of spinning.
		// Checked before the scheduler lock: the reactor's is taken first.
		armed := false

		if tearing_down && callback != nil && result == .Waiting {
			armed = reactor_task_armed(&s.runtime.reactor, task)
		}

		_current_task = nil
		dispatched += 1

		sync.lock(&s.mu)
		assert(task.state == .Running)

		if intrinsics.atomic_load_explicit(&task.cancel_requested, .Acquire) {
			if task.on_cancel == nil {
				result = .Done
			} else if result != .Done && !(armed && !s.stopping) {
				// While stopping, workers leave once nothing is ready: a
				// waiting task would never finish, so teardown keeps
				// running.
				result = .Yield
			}
		}

		notified := task.wake_pending
		task.wake_pending = false

		switch result {
		case .Waiting:
			if notified {
				enqueue_locked(s, task)
			} else {
				task.state = .Waiting
			}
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
				unlinked := _scheduler_unregister_locked(s, task)
				assert(unlinked == .None)
				s.retiring += 1
				sync.unlock(&s.mu)
				cleanup_context := context
				context.allocator = runtime.heap_allocator()
				context.temp_allocator = temp_allocator
				done(data)
				context = cleanup_context
				mem.arena_free_all(&temp)
				// Task storage may have been freed. Access only the scheduler now.
				sync.lock(&s.mu)
				s.retiring -= 1
			}
		}

		s.active -= 1
		if s.active == 0 && s.count == 0 {
			sync.cond_broadcast(&s.state_changed)
		}

		sync.unlock(&s.mu)
	}
}

// Closes external _scheduler_wake/registration admission. Workers drain queued work and
// accepted notifications, including voluntary yields until Waiting or Done.
// This is cooperative: a callback that blocks or yields forever prevents _scheduler_join.
_scheduler_request_stop :: proc(s: ^Scheduler) {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return
	}

	s.stopping = true

	for task := s.tasks; task != nil; task = task.next {
		intrinsics.atomic_store_explicit(&task.cancel_requested, true, .Release)
		if task.state == .Waiting {
			enqueue_locked(s, task)
		}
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
		sync.unlock(&s.mu)
		return .Current_Worker_Active
	}

	already_joined := s.joined
	sync.unlock(&s.mu)
	if already_joined {
		return .None
	}

	for handle in s.threads {
		if handle != nil {
			// Thread.id is populated asynchronously; _scheduler_join must not inspect it.
			// This API is controller-only, as documented above.
			thread.join(handle)
		}
	}

	if s.poller != nil {
		thread.join(s.poller)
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
	if !s.initialized {
		return .Not_Initialized
	}

	_scheduler_request_stop(s)

	if s.started {
		if err := _scheduler_join(s); err != .None {
			return err
		}
	}

	for handle in s.threads {
		if handle != nil {
			thread.destroy(handle)
		}
	}

	if s.poller != nil {
		thread.destroy(s.poller)
	}

	task := s.tasks

	for task != nil {
		next := task.next

		if task.state == .Queued {
			task.state = .Waiting
		}

		task.wake_pending = false
		task.owner = nil
		task.previous = nil
		task.next = nil
		task = next
	}

	delete(s.ready, s.allocator)
	delete(s.threads, s.allocator)
	delete(s.temp, s.allocator)
	// All users and workers are quiescent, so resetting synchronization is safe.
	s^ = {}

	return .None
}

// The ordinary FIFO head costs one lookup. Affined work remains ordered among
// eligible tasks; bounded prefix shifts preserve the order of skipped owners.
take_ready_locked :: #force_inline proc(s: ^Scheduler, worker: u32) -> ^Task {
	if s.count == 0 {
		return nil
	}

	task := s.ready[s.head]

	if task.affinity_worker == 0 || task.affinity_worker == worker {
		s.ready[s.head] = nil
		s.head = (s.head + 1) % len(s.ready)
		s.count -= 1
		return task
	}

	return take_affined_ready_locked(s, worker)
}

// Only an ineligible pinned head takes the bounded scan/shift path. Ordinary
// FIFO dispatch does not pay a second ring-index remainder or a prefix loop.
take_affined_ready_locked :: proc(s: ^Scheduler, worker: u32) -> ^Task {
	for i in 1 ..< s.count {
		task := s.ready[(s.head + i) % len(s.ready)]

		if task.affinity_worker != 0 && task.affinity_worker != worker {
			continue
		}

		for j := i; j > 0; j -= 1 {
			s.ready[(s.head + j) % len(s.ready)] = s.ready[(s.head + j - 1) % len(s.ready)]
		}

		s.ready[s.head] = nil
		s.head = (s.head + 1) % len(s.ready)
		s.count -= 1
		return task
	}

	return nil
}
