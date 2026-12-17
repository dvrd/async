package async_runtime

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:time"

General_Error :: enum {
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
	Pending,
	EOF,
	Handle_Closed,
	Deadline_Exceeded,
	Host_Cancelled,
	Wrong_Task,
	Bad_Socket,
	Unsupported_Operation,
	Would_Deadlock,
	Datagram_Truncated,
	Wrong_Phase,
	Peer_Reset,
	Policy_Refused,
}

Platform_Error :: _Platform_Error

Error :: union #shared_nil {
	General_Error,
	net.Create_Socket_Error,
	net.Dial_Error,
	net.Listen_Error,
	net.Accept_Error,
	net.Bind_Error,
	net.TCP_Send_Error,
	net.UDP_Send_Error,
	net.TCP_Recv_Error,
	net.UDP_Recv_Error,
	net.Socket_Info_Error,
	net.Socket_Option_Error,
	net.Set_Blocking_Error,
	net.Shutdown_Error,
	net.Connection_Error,
	runtime.Allocator_Error,
	Platform_Error,
}

is_error :: #force_inline proc "contextless" (err: Error, value: General_Error) -> bool {
	general, ok := err.(General_Error)

	return ok && general == value
}

network_error :: proc(e: net.Network_Error) -> Error {
	switch cause in e {
	case net.Create_Socket_Error:
		return cause
	case net.Dial_Error:
		return cause
	case net.Listen_Error:
		return cause
	case net.Accept_Error:
		return cause
	case net.Bind_Error:
		return cause
	case net.TCP_Send_Error:
		return cause
	case net.UDP_Send_Error:
		return cause
	case net.TCP_Recv_Error:
		return cause
	case net.UDP_Recv_Error:
		return cause
	case net.Socket_Info_Error:
		return cause
	case net.Socket_Option_Error:
		return cause
	case net.Set_Blocking_Error:
		return cause
	case net.Connection_Error:
		return cause
	case net.Shutdown_Error:
		return cause
	case net.Interfaces_Error, net.Parse_Endpoint_Error, net.Resolve_Error, net.DNS_Error:
		return net.Connection_Error.Invalid_Operation
	}

	return nil
}

is_network_error :: proc(e: Error) -> bool {
	#partial switch _ in e {
	case net.Create_Socket_Error, net.Dial_Error, net.Listen_Error, net.Accept_Error,
		net.Bind_Error,
	     net.TCP_Send_Error, net.UDP_Send_Error, net.TCP_Recv_Error, net.UDP_Recv_Error,
	     net.Socket_Info_Error, net.Socket_Option_Error, net.Set_Blocking_Error, net.Shutdown_Error,
	     net.Connection_Error:
		return true
	}

	return false
}

is_timeout :: proc(e: Error) -> bool {
	#partial switch cause in e {
	case General_Error:
		return cause == .Deadline_Exceeded
	case net.Dial_Error:
		return cause == .Timeout
	case net.Accept_Error:
		return cause == .Timeout
	case net.TCP_Send_Error:
		return cause == .Timeout
	case net.UDP_Send_Error:
		return cause == .Timeout
	case net.TCP_Recv_Error:
		return cause == .Timeout
	case net.UDP_Recv_Error:
		return cause == .Timeout
	}

	return false
}

Config :: struct {
	workers:       int,
	task_capacity: int,
	io_capacity:   int,
	allocator:     mem.Allocator,
	dedicated_poller: bool,
	temp_bytes:       int,
}

DEFAULT_TEMP_BYTES :: 64 * 1024

DEFAULT_CONFIG :: Config {
	workers       = 1,
	task_capacity = 1024,
	io_capacity   = 1024,
}

Runtime :: struct {
	scheduler:   Scheduler,
	reactors:    []Reactor,
	allocator:   mem.Allocator,
	last_error:  Error,
	epoch:       u64,
	started:     time.Tick,
	io_capacity: int,
	io_used:     int,
}

Deadline :: struct {
	at:    i64,
	epoch: u64,
}

_next_epoch: u64

@(thread_local)
_current_task: ^Task

@(thread_local)
_worker_runtime: ^Runtime

@(thread_local)
_worker_number: u32

@(thread_local)
_worker_polling: ^Worker

@(thread_local)
_worker_polled: time.Tick

@(thread_local)
_worker_clock: time.Tick

init :: proc(r: ^Runtime, config: Config = DEFAULT_CONFIG) -> Error {
	if r.scheduler.initialized {
		return .Already_Initialized
	}

	if config.workers <= 0 { return .Invalid_Config }
	if u64(config.workers) > u64(max(u32)) { return .Invalid_Config }
	if config.task_capacity <= 0 { return .Invalid_Config }
	if config.io_capacity < 0 { return .Invalid_Config }
	if config.workers > max(int) / size_of(rawptr) { return .Invalid_Config }
	if config.task_capacity > max(int) / size_of(^Task) { return .Invalid_Config }
	if config.io_capacity > max(int) / size_of(Waiter) { return .Invalid_Config }
	if u64(config.io_capacity) > u64(max(u32)) - 1 { return .Invalid_Config }
	if config.temp_bytes < 0 { return .Invalid_Config }

	temp_bytes := config.temp_bytes if config.temp_bytes > 0 else DEFAULT_TEMP_BYTES

	if temp_bytes > max(int) / config.workers {
		return .Invalid_Config
	}

	allocator := config.allocator

	if allocator.procedure == nil {
		allocator = runtime.heap_allocator()
	}

	if err := _scheduler_init(
		&r.scheduler,
		config.workers,
		config.task_capacity,
		allocator,
		temp_bytes,
	);
	   err != nil {
		r^ = {}
		return err
	}

	r.epoch = intrinsics.atomic_add(&_next_epoch, 1) + 1
	r.allocator = allocator
	r.scheduler.runtime = r
	r.started = clock_tick()
	r.io_capacity = config.io_capacity
	var_err: mem.Allocator_Error
	r.reactors, var_err = mem.make_slice([]Reactor, config.workers, allocator)

	if var_err != nil {
		_scheduler_destroy(&r.scheduler)
		r^ = {}
		return var_err
	}

	for &rx, i in r.reactors {
		w := &r.scheduler.workers[i]
		err := reactor_init(
			&rx,
			r,
			w,
			worker_share(config.io_capacity, config.workers, i),
			w.capacity,
			config.io_capacity > 0,
			allocator,
		)

		if err != nil {
			for &initialized in r.reactors[:i + 1] {
				reactor_destroy(&initialized)
			}

			delete(r.reactors, allocator)
			_scheduler_destroy(&r.scheduler)
			r^ = {}
			return err
		}
	}

	if config.io_capacity > 0 {
		for &rx, i in r.reactors {
			driver := Driver {
				data      = &rx,
				poll      = reactor_poll,
				interrupt = reactor_interrupt,
			}

			_scheduler_set_driver(&r.scheduler, driver, config.dedicated_poller, i)
		}
	}

	return {}
}

runtime_now :: proc(r: ^Runtime) -> i64 {
	now := clock_tick()
	_worker_clock = now
	worker_catch_up(r, now)

	return i64(time.tick_diff(r.started, now))
}

operation_now :: proc(r: ^Runtime) -> i64 {
	if _current_task == nil || _worker_runtime != r || _worker_clock == {} {
		return runtime_now(r)
	}

	return i64(time.tick_diff(r.started, _worker_clock))
}

operation_clock :: proc(r: ^Runtime) -> (at: i64, tick: time.Tick) {
	if _current_task == nil || _worker_runtime != r || _worker_clock == {} {
		at = runtime_now(r)

		return at, time.tick_add(r.started, time.Duration(at))
	}

	return i64(time.tick_diff(r.started, _worker_clock)), _worker_clock
}

task_reactor :: proc(r: ^Runtime, task: ^Task) -> ^Reactor {
	w := task_worker(&r.scheduler, task)

	if w == nil {
		return nil
	}

	return &r.reactors[w.number - 1]
}

register :: proc(r: ^Runtime, task: ^Task) -> Error {
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)

	return _scheduler_register_locked(s, task)
}

register_on :: proc(r: ^Runtime, task: ^Task, worker: int) -> Error {
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)

	return _scheduler_register_locked(s, task, worker)
}

worker_count :: proc(r: ^Runtime) -> int {
	return len(r.scheduler.workers)
}

spawn :: proc(r: ^Runtime, task: ^Task) -> Error {
	if err := register(r, task); err != nil {
		return err
	}

	wake(r, task)

	return {}
}

wake :: proc(r: ^Runtime, task: ^Task) -> bool {
	return _scheduler_wake(&r.scheduler, task)
}

register_group :: proc(r: ^Runtime, tasks: []^Task) -> Error {
	if r == nil {
		return .Not_Initialized
	}

	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return .Not_Initialized
	}

	if s.stopping {
		return .Stopping
	}

	if len(tasks) == 0 {
		return .Invalid_Task
	}

	if len(tasks) > s.capacity {
		return .Capacity
	}

	for task, i in tasks {
		if task == nil || task.resume == nil {
			return .Invalid_Task
		}

		if task.owner != nil {
			return .Already_Registered
		}

		for previous in tasks[:i] {
			if previous == task {
				return .Invalid_Task
			}
		}
	}

	if len(tasks) > s.capacity - s.registered - s.retiring {
		return .Capacity
	}

	for task in tasks {
		error := _scheduler_register_locked(s, task)
		assert(error == .None)
	}

	return {}
}

lock_reactors :: proc(r: ^Runtime) {
	for &rx in r.reactors {
		sync.lock(&rx.mu)
	}
}

unlock_reactors :: proc(r: ^Runtime) {
	#reverse for &rx in r.reactors {
		sync.unlock(&rx.mu)
	}
}

retire_group_unstarted :: proc(r: ^Runtime, tasks: []^Task) -> Error {
	if r == nil {
		return .Not_Initialized
	}

	s := &r.scheduler
	lock_reactors(r)
	defer unlock_reactors(r)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	lock_workers(s)
	defer unlock_workers(s)
	if !s.initialized {
		return .Not_Initialized
	}

	if s.started || s.starting {
		return .Already_Started
	}

	if len(tasks) == 0 {
		return .Invalid_Task
	}

	if len(tasks) > s.capacity {
		return .Capacity
	}

	for task, i in tasks {
		if task == nil || task.owner != s {
			return .Not_Registered
		}

		if task.state != .Waiting && task.state != .Queued {
			return .Task_Busy
		}

		for previous in tasks[:i] {
			if previous == task {
				return .Invalid_Task
			}
		}
	}

	for &w in s.workers {
		kept := 0

		for i in 0 ..< w.count {
			index := (w.head + i) % len(w.ready)
			task := w.ready[index]
			remove := false

			for member in tasks {
				if member == task {
					remove = true
					break
				}
			}

			w.ready[index] = nil

			if !remove {
				w.ready[(w.head + kept) % len(w.ready)] = task
				kept += 1
			}
		}

		w.count = kept
	}

	for task in tasks {
		reactor_release_task_locked(task_reactor(r, task), task)
		task.state = .Done
		task.wake_pending = false
		error := _scheduler_unregister_locked(s, task)
		assert(error == .None)
	}

	return {}
}

lock_task_worker :: proc(r: ^Runtime, task: ^Task) -> (^Worker, Error) {
	s := &r.scheduler

	if !s.initialized {
		return nil, .Not_Initialized
	}

	w := task_worker(s, task)

	if w == nil {
		return nil, .Not_Registered
	}

	sync.lock(&w.mu)

	if task.owner != s || task.affinity_worker != w.number {
		sync.unlock(&w.mu)
		return nil, .Not_Registered
	}

	return w, nil
}

cancel :: proc(r: ^Runtime, task: ^Task) -> Error {
	w, error := lock_task_worker(r, task)

	if error != nil {
		return error
	}

	defer sync.unlock(&w.mu)
	intrinsics.atomic_store_explicit(&task.cancel_requested, true, .Release)
	if task.state == .Waiting {
		enqueue_locked(w, task)
	}

	return {}
}

cancelled :: proc(task: ^Task) -> bool {
	return task != nil && intrinsics.atomic_load_explicit(&task.cancel_requested, .Acquire)
}

unregister :: proc(r: ^Runtime, task: ^Task) -> Error {
	s := &r.scheduler

	if !s.initialized {
		return .Not_Initialized
	}

	rx := task_reactor(r, task)

	if rx == nil {
		return .Not_Registered
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	w := rx.worker
	sync.lock(&w.mu)
	defer sync.unlock(&w.mu)
	if task.owner != s || task.affinity_worker != w.number {
		return .Not_Registered
	}

	if task.state == .Running || task.state == .Queued {
		return .Task_Busy
	}

	reactor_release_task_locked(rx, task)

	return _scheduler_unregister_locked(s, task)
}

start :: proc(r: ^Runtime) -> Error {
	return _scheduler_start(&r.scheduler)
}

run :: proc(r: ^Runtime) -> Error {
	if _worker_runtime != nil {
		return .Would_Deadlock
	}

	if err := _scheduler_start(&r.scheduler, use_current_thread = true); err != .None {
		return err
	}

	if err := _scheduler_run_current(&r.scheduler); err != .None {
		return err
	}

	return join(r)
}

shutdown :: proc(r: ^Runtime) {
	_scheduler_request_stop(&r.scheduler)
}

join :: proc(r: ^Runtime) -> Error {
	if _worker_runtime == r {
		return .Would_Deadlock
	}

	if err := _scheduler_join(&r.scheduler); err != .None {
		return err
	}

	for &rx in r.reactors {
		if code := intrinsics.atomic_load(&rx.wake_error); code != 0 {
			return Platform_Error(code)
		}
	}

	return r.last_error
}

wait_idle :: proc(r: ^Runtime) -> Error {
	if _worker_runtime == r {
		return .Would_Deadlock
	}

	s := &r.scheduler
	sync.lock(&s.mu)
	initialized, started := s.initialized, s.started
	sync.unlock(&s.mu)

	if !initialized {
		return .Not_Initialized
	}

	if !started {
		return .Not_Started
	}

	for {
		lock_workers(s)
		busy: ^Worker

		for &w in s.workers {
			if w.count != 0 || w.active {
				busy = &w
				break
			}
		}

		if busy == nil {
			unlock_workers(s)
			return {}
		}

		#reverse for &w in s.workers {
			if &w != busy {
				sync.unlock(&w.mu)
			}
		}

		for busy.count != 0 || busy.active {
			sync.cond_wait(&busy.state_changed, &busy.mu)
		}

		sync.unlock(&busy.mu)
	}
}

task_state :: proc(r: ^Runtime, task: ^Task) -> (Task_State, Error) {
	w, error := lock_task_worker(r, task)

	if error != nil {
		return {}, error
	}

	defer sync.unlock(&w.mu)

	return task.state, {}
}

deadline_after :: proc(r: ^Runtime, duration: time.Duration) -> Deadline {
	now := runtime_now(r)

	if duration <= 0 {
		return { at = now, epoch = r.epoch }
	}

	return { at = now + min(i64(duration), max(i64) - now), epoch = r.epoch }
}

sleep_until :: proc(r: ^Runtime, deadline: Deadline) -> Error {
	return sleep_current_task(r, deadline, false)
}

sleep_until_earlier :: proc(r: ^Runtime, deadline: Deadline) -> Error {
	return sleep_current_task(r, deadline, true)
}

sleep_current_task :: proc(r: ^Runtime, deadline: Deadline, preserve_earlier: bool) -> Error {
	task := _current_task

	if r == nil || task == nil || task.owner != &r.scheduler {
		return .Wrong_Task
	}

	if cancelled(task) && deadline.at == 0 {
		return .Host_Cancelled
	}

	if deadline.epoch != r.epoch {
		return .Invalid_Config
	}

	if deadline.at <= operation_now(r) {
		return {}
	}

	rx := task_reactor(r, task)
	assert(rx != nil, "a registered task has a reactor")

	if !rx.enabled {
		return .Unsupported_Operation
	}

	return reactor_sleep(rx, task, deadline.at, preserve_earlier)
}

destroy :: proc(r: ^Runtime) -> Error {
	if _worker_runtime == r {
		return .Would_Deadlock
	}

	s := &r.scheduler

	if !s.initialized {
		return .Not_Initialized
	}

	if s.started {
		shutdown(r)
		if err := join(r); err != nil {
			if _, system := err.(Platform_Error); !system {
				return err
			}
		}

	} else {
		_scheduler_request_stop(s)
		for &w in s.workers {
			w.head, w.count = 0, 0
			for &entry in w.ready {
				entry = nil
			}
		}

		for s.tasks != nil {
			task := s.tasks
			reactor_release_task(task_reactor(r, task), task)
			task.state = .Done
			done, data := task.on_done, task.data
			sync.lock(&s.mu)
			_scheduler_unregister_locked(s, task)
			sync.unlock(&s.mu)

			if done != nil {
				callback_context := context
				previous_runtime := _worker_runtime
				_worker_runtime = r
				context.allocator = runtime.heap_allocator()
				temp: mem.Arena
				mem.arena_init(&temp, s.temp[:s.temp_bytes])
				context.temp_allocator = mem.arena_allocator(&temp)
				done(data)
				context = callback_context
				_worker_runtime = previous_runtime
			}
		}
	}

	for &rx in r.reactors {
		reactor_destroy(&rx)
	}

	delete(r.reactors, r.allocator)
	result := _scheduler_destroy(s)
	r^ = {}

	return result
}

Task_State :: enum {
	Waiting,
	Queued,
	Running,
	Done,
}

Resume_Result :: enum {
	Waiting,
	Yield,
	Done,
}

Task :: struct {
	resume:                     proc(data: rawptr) -> Resume_Result,
	data:                       rawptr,
	on_done:                    proc(data: rawptr),

	state:                      Task_State,
	wake_pending:               bool,
	affinity_worker:            u32,
	owner:                      ^Scheduler,
	runtime:                    ^Runtime,
	cancel_requested:           bool,
	read_dry:                   u32,
	io_head:                    int,
	io_waiting:                 u32,
	timer_active:               bool,
	timer_deadline:             i64,
	timer_heap_index:            u32,
	read_emptied:               u32,
	previous:                   ^Task,
	next:                       ^Task,
	on_cancel:                  proc(data: rawptr) -> Resume_Result,
	timer_key:                  i64,
}

Capacity :: struct {
	tasks, io: int,
}

capacity :: proc(r: ^Runtime) -> Capacity {
	sync.lock(&r.scheduler.mu)
	defer sync.unlock(&r.scheduler.mu)

	return { r.scheduler.capacity, r.io_capacity }
}

reserve :: proc(r: ^Runtime, requested: Capacity) -> Error {
	return reserve_internal(r, requested, nil)
}

reserve_internal :: proc(r: ^Runtime, requested: Capacity, metrics: ^Reserve_Metrics) -> Error {
	if requested.tasks <= 0 { return .Invalid_Config }
	if requested.io < 0 { return .Invalid_Config }
	if requested.tasks > max(int) / size_of(^Task) { return .Invalid_Config }
	if requested.io > max(int) / size_of(Waiter) { return .Invalid_Config }
	if u64(requested.io) > u64(max(u32)) - 1 { return .Invalid_Config }

	reactor_wait, scheduler_wait, held: time.Tick

	if metrics != nil {
		reactor_wait = time.tick_now()
	}

	lock_reactors(r)
	defer unlock_reactors(r)

	if metrics != nil {
		metrics.reactor_wait_ns = i64(time.tick_diff(reactor_wait, time.tick_now()))
		scheduler_wait = time.tick_now()
	}

	sync.lock(&r.scheduler.mu)
	lock_workers(&r.scheduler)

	if metrics != nil {
		held = time.tick_now()
		metrics.scheduler_wait_ns = i64(time.tick_diff(scheduler_wait, held))
		metrics.before = { r.scheduler.capacity, r.io_capacity }
		metrics.after = metrics.before
	}

	defer {
		if metrics != nil {
			metrics.both_locked_ns = i64(time.tick_diff(held, time.tick_now()))
		}

		unlock_workers(&r.scheduler)
		sync.unlock(&r.scheduler.mu)
	}

	if !r.scheduler.initialized {
		return .Not_Initialized
	}

	if r.scheduler.stopping {
		return .Stopping
	}

	if requested.io > r.io_capacity && !r.reactors[0].enabled {
		return .Unsupported_Operation
	}

	staged: Capacity_Storage
	defer {
		start: time.Tick

		if metrics != nil {
			start = time.tick_now()
		}

		capacity_storage_free(&staged, r.allocator)

		if metrics != nil {
			metrics.free_ns = i64(time.tick_diff(start, time.tick_now()))
		}
	}

	start: time.Tick

	if metrics != nil {
		start = time.tick_now()
	}

	err := capacity_storage_allocate(r, requested, &staged)

	if metrics != nil {
		metrics.allocation_ns = i64(time.tick_diff(start, time.tick_now()))
	}

	if err != nil {
		return err
	}

	if metrics != nil {
		start = time.tick_now()
	}

	capacity_storage_commit(r, requested, &staged, metrics)

	if metrics != nil {
		metrics.copy_commit_ns = i64(time.tick_diff(start, time.tick_now()))
		metrics.after = { r.scheduler.capacity, r.io_capacity }
		metrics.changed = metrics.before != metrics.after
	}

	return {}
}

Capacity_Storage :: struct {
	ready:      [][]^Task,
	timer_heap: [][]^Task,
	slots:      [][]Waiter,
	free_slots: [][]int,
}

capacity_storage_allocate :: proc(
	r: ^Runtime,
	requested: Capacity,
	staged: ^Capacity_Storage,
) -> mem.Allocator_Error {
	err: mem.Allocator_Error
	workers := len(r.reactors)

	if requested.tasks > r.scheduler.capacity {
		staged.ready, err = make([][]^Task, workers, r.allocator)
		if err != nil {
			return err
		}

		staged.timer_heap, err = make([][]^Task, workers, r.allocator)
		if err != nil {
			return err
		}

		for i in 0 ..< workers {
			share := worker_share(requested.tasks, workers, i)

			if share > len(r.scheduler.workers[i].ready) {
				staged.ready[i], err = make([]^Task, share, r.allocator)
				if err != nil {
					return err
				}
			}

			if r.reactors[i].enabled && share > len(r.reactors[i].timer_heap) {
				staged.timer_heap[i], err = make([]^Task, share, r.allocator)
				if err != nil {
					return err
				}
			}
		}
	}

	if requested.io > r.io_capacity {
		staged.slots, err = make([][]Waiter, workers, r.allocator)
		if err != nil {
			return err
		}

		staged.free_slots, err = make([][]int, workers, r.allocator)
		if err != nil {
			return err
		}

		for i in 0 ..< workers {
			share := worker_share(requested.io, workers, i)

			if share <= len(r.reactors[i].slots) {
				continue
			}

			staged.slots[i], err = make([]Waiter, share, r.allocator)
			if err != nil {
				return err
			}

			staged.free_slots[i], err = make([]int, share, r.allocator)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

capacity_storage_commit :: proc(
	r: ^Runtime,
	requested: Capacity,
	staged: ^Capacity_Storage,
	metrics: ^Reserve_Metrics = nil,
) {
	s := &r.scheduler

	for &ready, i in staged.ready {
		w := &s.workers[i]
		w.capacity = worker_share(requested.tasks, len(s.workers), i)

		if ready == nil {
			continue
		}

		if metrics != nil {
			metrics.copied_ready_bytes += u64(w.count) * u64(size_of(^Task))
		}

		for j in 0 ..< w.count {
			ready[j] = w.ready[(w.head + j) % len(w.ready)]
		}

		w.ready, ready = ready, w.ready
		w.head = 0
	}

	if staged.ready != nil {
		s.capacity = requested.tasks
	}

	for &heap, i in staged.timer_heap {
		if heap == nil {
			continue
		}

		rx := &r.reactors[i]
		copy(heap, rx.timer_heap[:rx.timer_count])
		rx.timer_heap, heap = heap, rx.timer_heap
	}

	for &slots, i in staged.slots {
		if slots == nil {
			continue
		}

		rx := &r.reactors[i]
		free_slots := &staged.free_slots[i]
		old_count := len(rx.slots)

		if metrics != nil {
			metrics.copied_io_bytes += u64(old_count) * u64(size_of(Waiter))
			metrics.copied_free_index_bytes += u64(rx.free_count) * u64(size_of(int))
			metrics.initialized_io_slots += len(slots) - old_count
			metrics.initialized_free_indices += len(slots) - old_count
		}

		copy(slots, rx.slots)
		copy(free_slots^, rx.free_slots[:rx.free_count])

		for j in old_count ..< len(slots) {
			free_slots[rx.free_count] = j
			rx.free_count += 1
		}

		rx.slots, slots = slots, rx.slots
		rx.free_slots, free_slots^ = free_slots^, rx.free_slots
	}

	if staged.slots != nil {
		r.io_capacity = requested.io
	}
}

capacity_storage_free :: proc(staged: ^Capacity_Storage, allocator: mem.Allocator) {
	for ready in staged.ready {
		delete(ready, allocator)
	}

	for heap in staged.timer_heap {
		delete(heap, allocator)
	}

	for slots in staged.slots {
		delete(slots, allocator)
	}

	for free_slots in staged.free_slots {
		delete(free_slots, allocator)
	}

	delete(staged.ready, allocator)
	delete(staged.timer_heap, allocator)
	delete(staged.slots, allocator)
	delete(staged.free_slots, allocator)
}

Reserve_Metrics :: struct {
	before, after:                                                Capacity,
	changed:                                                      bool,
	reactor_wait_ns, scheduler_wait_ns, both_locked_ns:           i64,
	allocation_ns, copy_commit_ns, free_ns, total_ns:             i64,
	copied_ready_bytes, copied_io_bytes, copied_free_index_bytes: u64,
	initialized_io_slots, initialized_free_indices:               int,
}

reserve_measured :: proc(
	r: ^Runtime,
	requested: Capacity,
) -> (error: Error, metrics: Reserve_Metrics) {
	start := time.tick_now()

	if r == nil {
		return .Invalid_Config, metrics
	}

	error = reserve_internal(r, requested, &metrics)
	metrics.total_ns = i64(time.tick_diff(start, time.tick_now()))

	return
}

Runtime_Snapshot :: struct {
	task_capacity, io_capacity:                                       int,
	registered_tasks, retiring_tasks, ready_tasks, running_callbacks: int,
	io_reserved, workers_configured:                                  int,
	bookkeeping_storage_bytes:                                        u64,
}

runtime_snapshot :: proc(r: ^Runtime) -> (Runtime_Snapshot, Error) {
	if r == nil {
		return {}, .Invalid_Config
	}

	s := &r.scheduler

	if !s.initialized {
		return {}, .Not_Initialized
	}

	lock_reactors(r)
	defer unlock_reactors(r)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	lock_workers(s)
	defer unlock_workers(s)
	snapshot := Runtime_Snapshot {
		task_capacity             = s.capacity,
		io_capacity               = r.io_capacity,
		registered_tasks          = s.registered,
		retiring_tasks            = s.retiring,
		workers_configured        = len(s.workers),
		bookkeeping_storage_bytes = u64(len(s.workers)) * u64(size_of(Worker)) +
		u64(len(r.reactors)) * u64(size_of(Reactor)) +
		u64(len(s.temp)),
	}

	for &w in s.workers {
		snapshot.ready_tasks += w.count
		snapshot.running_callbacks += 1 if w.active else 0
		snapshot.bookkeeping_storage_bytes += u64(len(w.ready)) * u64(size_of(^Task))
	}

	for &rx in r.reactors {
		snapshot.io_reserved += len(rx.slots) - rx.free_count
		snapshot.bookkeeping_storage_bytes +=
			u64(len(rx.timer_heap)) * u64(size_of(^Task)) +
			u64(len(rx.slots)) * u64(size_of(Waiter)) +
			u64(len(rx.free_slots)) * u64(size_of(int))
	}

	return snapshot, {}
}

pin_current_task :: proc() -> (int, Error) {
	task := _current_task

	if task == nil || _worker_runtime == nil || _worker_number == 0 {
		return 0, .Wrong_Task
	}

	w, error := lock_task_worker(_worker_runtime, task)

	if error != nil {
		return 0, .Wrong_Task
	}

	defer sync.unlock(&w.mu)
	if task.state != .Running || w.number != _worker_number {
		return 0, .Wrong_Task
	}

	return sync.current_thread_id(), {}
}

current_worker :: proc() -> u32 {
	return _worker_number
}

is_current_task :: proc(task: ^Task) -> bool {
	return task != nil && _current_task == task
}

Task_Caller :: enum {
	Owner,
	None,
	Other,
}

task_caller :: proc(task: ^Task) -> Task_Caller {
	switch {
	case _current_task == nil:
		return .None
	case _current_task == task:
		return .Owner
	}

	return .Other
}

worker_thread_active :: proc() -> bool {
	return _worker_runtime != nil
}

is_worker_thread :: proc(r: ^Runtime) -> bool {
	return r != nil && _worker_runtime == r
}
