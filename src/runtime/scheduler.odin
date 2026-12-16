package async_runtime

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:sync"
import "core:thread"
import "core:time"

Scheduler_Error :: General_Error

SCHEDULER_POLL_BUDGET :: time.Millisecond

Driver :: struct {
	data:      rawptr,
	poll:      proc(data: rawptr, block: bool),
	interrupt: proc(data: rawptr),
}

Worker :: struct #align(128) {
	scheduler:                               ^Scheduler,
	number:                                  u32,
	mu:                                      sync.Mutex,
	ready_changed:                           sync.Cond,
	state_changed:                           sync.Cond,
	ready:                                   []^Task,
	head, count:                             int,
	active:                                  bool,
	parked:                                  bool,
	stopping:                                bool,
	polling, poll_blocked, poll_interrupted: bool,
	driver:                                  Driver,
	handle:                                  ^thread.Thread,
	poller:                                  ^thread.Thread,
	registered, retiring, capacity:          int,
}

Scheduler :: struct {
	runtime:                                             ^Runtime,
	allocator:                                           mem.Allocator,
	allocation_error:                                    mem.Allocator_Error,
	mu:                                                  sync.Mutex,
	start_changed:                                       sync.Cond,
	workers:                                             []Worker,
	tasks:                                               ^Task,
	registered, retiring, capacity:                      int,
	cursor:                                              int,
	dedicated:                                           bool,
	initialized:                                         bool,
	started:                                             bool,
	starting:                                            bool,
	stopping:                                            bool,
	joined:                                              bool,
	foreground, foreground_running, foreground_finished: bool,
	temp:                                                []u8,
	temp_bytes:                                          int,
}

worker_share :: proc(total, count, index: int) -> int {
	return total / count + (1 if index < total % count else 0)
}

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
	s.workers, var_err = mem.make_slice([]Worker, workers, allocator)

	if var_err != nil {
		s.allocation_error = var_err
		return var_err
	}

	for &w, i in s.workers {
		w.scheduler = s
		w.number = u32(i + 1)
		w.capacity = worker_share(task_capacity, workers, i)
		w.ready, var_err = mem.make_slice([]^Task, w.capacity, allocator)

		if var_err != nil {
			s.allocation_error = var_err
			scheduler_free_workers(s)
			return var_err
		}
	}

	s.temp, var_err = mem.make_slice([]u8, workers * temp_bytes, allocator)

	if var_err != nil {
		s.allocation_error = var_err
		scheduler_free_workers(s)
		return var_err
	}

	s.capacity = task_capacity
	s.temp_bytes = temp_bytes
	s.initialized = true

	return nil
}

scheduler_free_workers :: proc(s: ^Scheduler) {
	for &w in s.workers {
		delete(w.ready, s.allocator)
	}

	delete(s.workers, s.allocator)
	s.workers = nil
}

task_worker :: proc(s: ^Scheduler, task: ^Task) -> ^Worker {
	if task == nil {
		return nil
	}

	number := int(task.affinity_worker)

	if number == 0 || number > len(s.workers) {
		return nil
	}

	return &s.workers[number - 1]
}

place_locked :: proc(s: ^Scheduler) -> ^Worker {
	best: ^Worker
	best_free := 0

	for offset in 0 ..< len(s.workers) {
		w := &s.workers[(s.cursor + offset) % len(s.workers)]
		free := w.capacity - w.registered - w.retiring

		if free > best_free {
			best, best_free = w, free
		}
	}

	s.cursor = (s.cursor + 1) % len(s.workers)

	return best
}

_scheduler_register_locked :: proc(
	s: ^Scheduler,
	task: ^Task,
	worker: int = 0,
) -> Scheduler_Error {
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

	if s.registered + s.retiring == s.capacity {
		return .Capacity
	}

	w: ^Worker

	if worker == 0 {
		w = place_locked(s)
		assert(w != nil, "a worker has room while the scheduler does")
	} else {
		if worker < 0 || worker > len(s.workers) {
			return .Invalid_Task
		}

		w = &s.workers[worker - 1]

		if w.registered + w.retiring >= w.capacity {
			return .Capacity
		}
	}

	task.owner = s
	task.runtime = s.runtime
	task.state = .Waiting
	task.affinity_worker = w.number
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
	task.read_emptied = 0
	task.read_dry = 0
	s.registered += 1
	w.registered += 1

	return .None
}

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

	w := task_worker(s, task)
	assert(w != nil, "a registered task has a worker")
	if task.previous != nil {
		task.previous.next = task.next
	} else {
		s.tasks = task.next
	}

	if task.next != nil {
		task.next.previous = task.previous
	}

	s.registered -= 1
	w.registered -= 1
	task.owner = nil
	task.affinity_worker = 0
	task.previous = nil
	task.next = nil

	return .None
}

_scheduler_wake :: proc(s: ^Scheduler, task: ^Task) -> bool {
	w := task_worker(s, task)

	if w == nil {
		return false
	}

	sync.lock(&w.mu)
	defer sync.unlock(&w.mu)

	return wake_locked(w, task)
}

wake_locked :: proc(w: ^Worker, task: ^Task) -> bool {
	if w.stopping || task == nil || task.owner != w.scheduler || task.affinity_worker != w.number {
		return false
	}

	switch task.state {
	case .Waiting:
		enqueue_locked(w, task)
	case .Queued:
	case .Running:
		task.wake_pending = true
	case .Done:
		return false
	}

	return true
}

enqueue_locked :: proc(w: ^Worker, task: ^Task) {
	assert(w.count < len(w.ready))
	task.state = .Queued
	w.ready[(w.head + w.count) % len(w.ready)] = task
	w.count += 1
	if w.parked {
		sync.cond_signal(&w.ready_changed)
	}

	if !w.scheduler.dedicated {
		interrupt_poll_locked(w)
	}
}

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

	for &w, i in s.workers {
		if use_current_thread && i == len(s.workers) - 1 {
			break
		}

		saved_allocator := context.allocator
		context.allocator = s.allocator
		w.handle = thread.create_and_start_with_poly_data2(s, &w, worker_loop)
		context.allocator = saved_allocator

		if w.handle == nil {
			failed = true
			break
		}
	}

	if !failed && s.dedicated {
		for &w in s.workers {
			saved_allocator := context.allocator
			context.allocator = s.allocator
			w.poller = thread.create_and_start_with_poly_data(&w, poller_loop)
			context.allocator = saved_allocator

			if w.poller == nil {
				failed = true
				break
			}
		}
	}

	sync.lock(&s.mu)
	s.started = !failed
	s.starting = false
	sync.cond_broadcast(&s.start_changed)
	sync.unlock(&s.mu)

	if failed {
		for &w in s.workers {
			if w.handle != nil {
				thread.destroy(w.handle)
				w.handle = nil
			}

			if w.poller != nil {
				thread.destroy(w.poller)
				w.poller = nil
			}
		}

		return .Thread_Creation_Failed
	}

	return .None
}

_scheduler_set_driver :: proc(
	s: ^Scheduler,
	driver: Driver,
	dedicated := false,
	worker := 0,
) -> Scheduler_Error {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return .Not_Initialized
	}

	if s.started || s.starting {
		return .Already_Started
	}

	if driver.poll == nil || driver.interrupt == nil || worker < 0 || worker >= len(s.workers) {
		return .Invalid_Driver
	}

	s.workers[worker].driver = driver
	s.dedicated = dedicated

	return .None
}

_scheduler_driver_awake :: proc(w: ^Worker) {
	sync.lock(&w.mu)
	w.poll_blocked = false
	sync.unlock(&w.mu)
}

interrupt_poll_locked :: proc(w: ^Worker) {
	if w.poll_blocked && !w.poll_interrupted {
		w.poll_interrupted = true
		w.driver.interrupt(w.driver.data)
	}
}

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
	worker_loop(s, &s.workers[len(s.workers) - 1])
	sync.lock(&s.mu)
	s.foreground_running = false
	s.foreground_finished = true
	sync.unlock(&s.mu)

	return .None
}

poll_locked :: proc(w: ^Worker, block: bool) {
	w.polling = true
	w.poll_blocked = block
	w.poll_interrupted = false
	sync.unlock(&w.mu)
	w.driver.poll(w.driver.data, block)
	sync.lock(&w.mu)
	w.poll_blocked = false
	w.polling = false
}

scheduler_wait_start :: proc(s: ^Scheduler) -> bool {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	for s.starting {
		sync.cond_wait(&s.start_changed, &s.mu)
	}

	return s.started
}

poller_loop :: proc(w: ^Worker) {
	if !scheduler_wait_start(w.scheduler) {
		return
	}

	sync.lock(&w.mu)
	for !w.stopping {
		poll_locked(w, true)
	}

	sync.unlock(&w.mu)
}

worker_loop :: proc(s: ^Scheduler, w: ^Worker) {
	previous_worker := _worker_number
	_worker_number = w.number
	defer {
		_worker_number = previous_worker
	}

	previous_runtime := _worker_runtime
	_worker_runtime = s.runtime
	defer {
		_worker_runtime = previous_runtime
	}

	if !scheduler_wait_start(s) {
		return
	}

	temp: mem.Arena
	mem.arena_init(&temp, s.temp[int(w.number - 1) * s.temp_bytes:][:s.temp_bytes])
	temp_allocator := mem.arena_allocator(&temp)
	reactor := &s.runtime.reactors[w.number - 1]
	dispatched := 0
	poll_started: time.Tick
	polls := w.driver.poll != nil && !s.dedicated

	if polls {
		poll_started = clock_tick()
		_worker_polled = poll_started
		_worker_polling = w
	}

	defer {
		_worker_polling = nil
	}

	for {
		poll_due :=
			polls &&
			dispatched > 0 &&
			(dispatched >= 32 ||
				time.tick_diff(poll_started, clock_tick()) >= SCHEDULER_POLL_BUDGET)
		sync.lock(&w.mu)

		if poll_due {
			_worker_clock = {}
			poll_locked(w, false)
			dispatched = 0
			poll_started = worker_clock()
			_worker_polled = poll_started
		}

		task := take_ready_locked(w)

		for task == nil && !w.stopping {
			if polls {
				poll_locked(w, true)
				dispatched = 0
				poll_started = clock_tick()
				_worker_polled = poll_started
			} else {
				w.parked = true
				sync.cond_wait(&w.ready_changed, &w.mu)
				w.parked = false
			}

			task = take_ready_locked(w)
		}

		if task == nil {
			sync.unlock(&w.mu)
			return
		}

		assert(task.state == .Queued && task.owner == s && task.affinity_worker == w.number)
		task.state = .Running
		task.wake_pending = false
		w.active = true
		sync.unlock(&w.mu)

		result := Resume_Result.Done
		_current_task = task
		_worker_clock = {}
		callback := task.resume
		tearing_down := cancelled(task)

		if tearing_down {
			callback = task.on_cancel
		}

		if callback != nil {
			reactor_prepare_task(reactor, task)
			callback_context := context
			context.allocator = runtime.heap_allocator()
			context.temp_allocator = temp_allocator
			result = callback(task.data)
			context = callback_context
			mem.arena_free_all(&temp)
		}

		armed := false

		if tearing_down && callback != nil && result == .Waiting {
			armed = reactor_task_armed(reactor, task)
		}

		_current_task = nil
		dispatched += 1

		sync.lock(&w.mu)
		assert(task.state == .Running)

		if intrinsics.atomic_load_explicit(&task.cancel_requested, .Acquire) {
			if task.on_cancel == nil {
				result = .Done
			} else if result != .Done && !(armed && !w.stopping) {
				result = .Yield
			}
		}

		notified := task.wake_pending
		task.wake_pending = false

		switch result {
		case .Waiting:
			if notified {
				enqueue_locked(w, task)
			} else {
				task.state = .Waiting
			}
		case .Yield:
			enqueue_locked(w, task)
		case .Done:
			sync.unlock(&w.mu)
			reactor_release_task(reactor, task)
			done, data := task.on_done, task.data
			sync.lock(&s.mu)
			sync.lock(&w.mu)
			task.state = .Done

			if done != nil {
				unlinked := _scheduler_unregister_locked(s, task)
				assert(unlinked == .None)
				s.retiring += 1
				w.retiring += 1
			}

			sync.unlock(&w.mu)
			sync.unlock(&s.mu)

			if done != nil {
				cleanup_context := context
				context.allocator = runtime.heap_allocator()
				context.temp_allocator = temp_allocator
				done(data)
				context = cleanup_context
				mem.arena_free_all(&temp)
				sync.lock(&s.mu)
				s.retiring -= 1
				w.retiring -= 1
				sync.unlock(&s.mu)
			}

			sync.lock(&w.mu)
		}

		w.active = false
		if w.count == 0 {
			sync.cond_broadcast(&w.state_changed)
		}

		sync.unlock(&w.mu)
	}
}

_scheduler_request_stop :: proc(s: ^Scheduler) {
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return
	}

	s.stopping = true

	lock_workers(s)
	defer unlock_workers(s)

	for task := s.tasks; task != nil; task = task.next {
		intrinsics.atomic_store_explicit(&task.cancel_requested, true, .Release)
		if task.state == .Waiting {
			enqueue_locked(task_worker(s, task), task)
		}
	}

	for &w in s.workers {
		w.stopping = true
		interrupt_poll_locked(&w)
		sync.cond_broadcast(&w.ready_changed)
	}
}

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

	for &w in s.workers {
		if w.handle != nil {
			thread.join(w.handle)
		}

		if w.poller != nil {
			thread.join(w.poller)
		}
	}

	sync.lock(&s.mu)
	s.joined = true
	sync.unlock(&s.mu)

	return .None
}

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

	for &w in s.workers {
		if w.handle != nil {
			thread.destroy(w.handle)
		}

		if w.poller != nil {
			thread.destroy(w.poller)
		}
	}

	task := s.tasks

	for task != nil {
		next := task.next

		if task.state == .Queued {
			task.state = .Waiting
		}

		task.wake_pending = false
		task.owner = nil
		task.affinity_worker = 0
		task.previous = nil
		task.next = nil
		task = next
	}

	scheduler_free_workers(s)
	delete(s.temp, s.allocator)
	s^ = {}

	return .None
}

worker_clock_forget :: proc() {
	_worker_clock = {}
}

worker_clock :: proc() -> time.Tick {
	if _worker_clock == {} {
		return clock_tick()
	}

	return _worker_clock
}

worker_catch_up :: proc(r: ^Runtime, now: time.Tick) {
	w := _worker_polling

	if w == nil || _current_task == nil || _worker_runtime != r {
		return
	}

	if time.tick_diff(_worker_polled, now) < SCHEDULER_POLL_BUDGET {
		return
	}

	_worker_polled = now
	sync.lock(&w.mu)
	poll_locked(w, false)
	sync.unlock(&w.mu)
}

take_ready_locked :: #force_inline proc(w: ^Worker) -> ^Task {
	if w.count == 0 {
		return nil
	}

	task := w.ready[w.head]
	w.ready[w.head] = nil
	w.head = (w.head + 1) % len(w.ready)
	w.count -= 1

	return task
}

lock_workers :: proc(s: ^Scheduler) {
	for &w in s.workers {
		sync.lock(&w.mu)
	}
}

unlock_workers :: proc(s: ^Scheduler) {
	#reverse for &w in s.workers {
		sync.unlock(&w.mu)
	}
}
