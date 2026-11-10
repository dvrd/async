package async

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:time"

Error_Kind :: enum {
	None,
	Invalid_Config,
	Already_Initialized,
	Not_Initialized,
	Already_Started,
	Not_Started,
	Not_Stopping,
	Stopping,
	Invalid_Task,
	Already_Registered,
	Not_Registered,
	Capacity,
	Task_Busy,
	Invalid_Driver,
	Current_Worker_Active,
	Thread_Creation_Failed,
	Allocation_Failed,
	Pending,
	Peer_Closed,
	Closed,
	Timeout,
	Cancelled,
	Wrong_Task,
	Invalid_Socket,
	System_Error,
	Network_Error,
	Unsupported,
	Would_Deadlock,
	No_Progress,
	Datagram_Truncated,
	Partial_Datagram,
}

Error :: struct {
	kind:             Error_Kind,
	system_code:      i32,
	network_cause:    net.Network_Error,
	allocation_cause: mem.Allocator_Error,
}

Config :: struct {
	workers:       int,
	task_capacity: int,
	// Zero permits a CPU-only runtime on platforms without an I/O backend.
	io_capacity:   int,
	allocator:     mem.Allocator,
}

DEFAULT_CONFIG :: Config {
	workers       = 1,
	task_capacity = 1024,
	io_capacity   = 1024,
}

// Runtime stays at a stable address until destroy completes. Its fields are
// implementation state; interact through the procedures in this package.
Runtime :: struct {
	scheduler:  Scheduler,
	reactor:    Reactor,
	allocator:  mem.Allocator,
	last_error: Error,
	epoch:      u64,
}

// Deadlines are relative to this runtime's monotonic clock. Zero means none.
Deadline :: struct {
	at:    i64,
	epoch: u64,
}

@(private)
_next_epoch: u64

@(thread_local, private = "package")
_current_task: ^Task

@(thread_local, private = "package")
_worker_runtime: ^Runtime

@(thread_local, private = "package")
_worker_number: u32

init :: proc(r: ^Runtime, config: Config = DEFAULT_CONFIG) -> Error {
	if r.scheduler.initialized do return {kind = .Already_Initialized}
	if config.workers <= 0 ||
	   u64(config.workers) > u64(max(u32)) ||
	   config.task_capacity <= 0 ||
	   config.io_capacity < 0 ||
       config.workers > max(int) / size_of(rawptr) ||
       config.task_capacity > max(int) / size_of(^Task) ||
       config.io_capacity > max(int) / size_of(Waiter) ||
	   u64(config.io_capacity) > u64(max(u32)) - 1 {
		return {kind = .Invalid_Config}
	}
	allocator := config.allocator
	if allocator.procedure == nil do allocator = runtime.heap_allocator()
	if err := _scheduler_init(&r.scheduler, config.workers, config.task_capacity, allocator);
	   err != .None {
		result := Error {
			kind             = err,
			allocation_cause = r.scheduler.allocation_error,
		}
		r^ = {}
		return result
	}
	r.epoch = intrinsics.atomic_add(&_next_epoch, 1) + 1
	r.allocator = allocator
	r.scheduler.runtime = r
	if err := reactor_init(&r.reactor, r, config.io_capacity, allocator); err.kind != .None {
		_scheduler_destroy(&r.scheduler)
		r^ = {}
		return err
	}
	if config.io_capacity > 0 {
		_scheduler_set_driver(
			&r.scheduler,
			{data = &r.reactor, poll = reactor_poll, interrupt = reactor_interrupt},
		)
	}
	return {}
}

// Registration does not queue the task. Initialize its state and sockets,
// then wake it. Task/data storage must remain stable while registered.
register :: proc(r: ^Runtime, task: ^Task) -> Error {
	return {kind = _scheduler_register(&r.scheduler, task)}
}

spawn :: proc(r: ^Runtime, task: ^Task) -> Error {
	if err := register(r, task); err.kind != .None do return err
	wake(r, task)
	return {}
}

wake :: proc(r: ^Runtime, task: ^Task) -> bool {
	return _scheduler_wake(&r.scheduler, task)
}

// Publish a whole caller-owned group as Waiting tasks, or change nothing. The
// configured task capacity bounds the group and all duplicate checks. Stop
// producers before reusing/freeing task storage, as with register.
register_group :: proc(r: ^Runtime, tasks: []^Task) -> Error {
	if r == nil do return {kind = .Not_Initialized}
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return {kind = .Not_Initialized}
	if s.stopping do return {kind = .Stopping}
	if len(tasks) == 0 do return {kind = .Invalid_Task}
	if len(tasks) > len(s.ready) do return {kind = .Capacity}
	for task, i in tasks {
		if task == nil || task.resume == nil do return {kind = .Invalid_Task}
		if task.owner != nil do return {kind = .Already_Registered}
		for previous in tasks[:i] {
			if previous == task do return {kind = .Invalid_Task}
		}
	}
	if len(tasks) > len(s.ready) - s.registered - s.retiring do return {kind = .Capacity}
	for task in tasks {
		// All failure conditions were checked while holding this same mutex.
		error := _scheduler_register_locked(s, task)
		assert(error == .None)
	}
	return {}
}

// Return an entire group before workers have started, including shutdown-queued
// tasks. This closes attached I/O and calls no on_done. The caller owns every
// returned task and must detach producer signals before freeing it. Runtime
// start/join/destroy and this ownership return are controller-serialized.
retire_group_unstarted :: proc(r: ^Runtime, tasks: []^Task) -> Error {
	if r == nil do return {kind = .Not_Initialized}
	s := &r.scheduler
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return {kind = .Not_Initialized}
	if s.started || s.starting do return {kind = .Already_Started}
	if len(tasks) == 0 do return {kind = .Invalid_Task}
	if len(tasks) > len(s.ready) do return {kind = .Capacity}
	for task, i in tasks {
		if task == nil || task.owner != s do return {kind = .Not_Registered}
		if task.state != .Waiting && task.state != .Queued do return {kind = .Task_Busy}
		for previous in tasks[:i] {
			if previous == task do return {kind = .Invalid_Task}
		}
	}
	// Compact the circular ready queue in place, preserving unrelated FIFO order.
	kept := 0
	for i in 0 ..< s.count {
		index := (s.head + i) % len(s.ready)
		task := s.ready[index]
		remove := false
		for member in tasks {
			if member == task {remove = true; break}
		}
		s.ready[index] = nil
		if !remove {
			s.ready[(s.head + kept) % len(s.ready)] = task
			kept += 1
		}
	}
	s.count = kept
	for task in tasks {
		reactor_release_task_locked(&r.reactor, task)
		task.state = .Done
		task.wake_pending = false
		error := _scheduler_unregister_locked(s, task)
		assert(error == .None)
	}
	return {}
}

// Caller must keep task storage alive while external producers may wake or
// cancel it. on_done is the last library use; stop other producers before free.
cancel :: proc(r: ^Runtime, task: ^Task) -> Error {
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return {kind = .Not_Initialized}
	if task == nil || task.owner != s do return {kind = .Not_Registered}
	intrinsics.atomic_store_explicit(&task.cancel_requested, true, .Release)
	if task.state == .Waiting do enqueue_locked(s, task)
	return {}
}

cancelled :: proc(task: ^Task) -> bool {
	return task != nil && intrinsics.atomic_load_explicit(&task.cancel_requested, .Acquire)
}

// Removes a quiescent task and closes its attached sockets. This does not call
// on_done: unregister explicitly returns ownership to the caller.
unregister :: proc(r: ^Runtime, task: ^Task) -> Error {
	s := &r.scheduler
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized do return {kind = .Not_Initialized}
	if task == nil || task.owner != s do return {kind = .Not_Registered}
	if task.state == .Running || task.state == .Queued do return {kind = .Task_Busy}
	reactor_release_task_locked(&r.reactor, task)
	return {kind = _scheduler_unregister_locked(s, task)}
}

start :: proc(r: ^Runtime) -> Error {
	return {kind = _scheduler_start(&r.scheduler)}
}

// Runs one of the configured workers on the caller and blocks until shutdown.
run :: proc(r: ^Runtime) -> Error {
	if _worker_runtime != nil do return {kind = .Would_Deadlock}
	if err := _scheduler_start(&r.scheduler, use_current_thread = true); err != .None do return {kind = err}
	if err := _scheduler_run_current(&r.scheduler); err != .None do return {kind = err}
	return join(r)
}

// Cooperative stop: reject new tasks, cancel waiting/runnable tasks, and let
// running callbacks return. Task-owned sockets close before on_done is called.
shutdown :: proc(r: ^Runtime) {
	_scheduler_request_stop(&r.scheduler)
}

join :: proc(r: ^Runtime) -> Error {
	if _worker_runtime == r do return {kind = .Would_Deadlock}
	if err := _scheduler_join(&r.scheduler); err != .None do return {kind = err}
	if code := intrinsics.atomic_load(&r.reactor.wake_error); code != 0 do return {kind = .System_Error, system_code = code}
	return r.last_error
}

wait_idle :: proc(r: ^Runtime) -> Error {
	if _worker_runtime == r do return {kind = .Would_Deadlock}
	return {kind = _scheduler_wait_idle(&r.scheduler)}
}

task_state :: proc(r: ^Runtime, task: ^Task) -> (Task_State, Error) {
	state, err := _scheduler_task_state(&r.scheduler, task)
	return state, {kind = err}
}

deadline_after :: proc(r: ^Runtime, duration: time.Duration) -> Deadline {
	if duration <= 0 do return {at = reactor_now(&r.reactor), epoch = r.epoch}
	now := reactor_now(&r.reactor)
	return {at = now + min(i64(duration), max(i64) - now), epoch = r.epoch}
}

// Sleep must be called from a resume callback. Reuse the same absolute
// deadline after spurious wakes; Pending means return Waiting to the runtime.
sleep_until :: proc(r: ^Runtime, deadline: Deadline) -> Error {
	task := _current_task
	if task == nil || task.owner != &r.scheduler do return {kind = .Wrong_Task}
	if cancelled(task) do return {kind = .Cancelled}
	if deadline.epoch != r.epoch do return {kind = .Invalid_Config}
	if deadline.at <= reactor_now(&r.reactor) do return {}
	if !r.reactor.enabled do return {kind = .Unsupported}
	return reactor_sleep(&r.reactor, task, deadline.at)
}


// Compose watchdogs on the current task without extending an earlier timer.
// Like sleep_until, reuse absolute deadlines and return Waiting on Pending.
// The runtime clears timers before each resume; this does not alter I/O waits.
sleep_until_earlier :: proc(r: ^Runtime, deadline: Deadline) -> Error {
 task := _current_task
 if r == nil || task == nil || task.owner != &r.scheduler do return {kind = .Wrong_Task}
 if cancelled(task) do return {kind = .Cancelled}
 if deadline.epoch != r.epoch do return {kind = .Invalid_Config}
 if deadline.at <= reactor_now(&r.reactor) do return {}
 if !r.reactor.enabled do return {kind = .Unsupported}
 return reactor_sleep(&r.reactor, task, deadline.at, true)
}

destroy :: proc(r: ^Runtime) -> Error {
	if _worker_runtime == r do return {kind = .Would_Deadlock}
	s := &r.scheduler
	if !s.initialized do return {kind = .Not_Initialized}
	if s.started {
		shutdown(r)
		if err := join(r); err.kind != .None && err.kind != .System_Error do return err
	} else {
		// No workers exist, so disposal is synchronous and needs no execution.
		_scheduler_request_stop(s)
		s.count = 0
		for &entry in s.ready do entry = nil
		for s.tasks != nil {
			task := s.tasks
			reactor_release_task(&r.reactor, task)
			task.state = .Done
			done, data := task.on_done, task.data
			_scheduler_unregister(s, task)
			if done != nil {
				callback_context := context
				previous_runtime := _worker_runtime
				_worker_runtime = r
				context.allocator = runtime.heap_allocator()
				done(data)
				context = callback_context
				_worker_runtime = previous_runtime
			}
		}
	}
	reactor_destroy(&r.reactor)
	result := _scheduler_destroy(s)
	r^ = {}
	return {kind = result}
}
