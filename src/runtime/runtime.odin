package async_runtime

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:time"

// The runtime's own causes: events of this library, never a copy of one that
// core:net reports (a socket's error stays core:net's value, below). Each
// names what happened, so a caller can tell what to do: fix the call, retry,
// wait, read on or give up.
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
	// The peer finished what it was sending in an orderly way: a socket
	// read at the peer's close (core:net's recv_tcp returned 0 bytes and no
	// error), a Stream at its end, a response body, an HTTP/2 or HTTP/3
	// stream, a websocket's messages after its Close, a connection drained
	// after GOAWAY (io.EOF in Go). There is nothing more to read. Only the
	// root's connection bridge turns it into core:net's
	// net.Connection_Error.Peer_Closed, for the TLS engines (docs/errors.md).
	EOF,
	// The handle, or the one it belongs to, was closed, shut down or
	// destroyed on this side (Go's net.ErrClosed): a call on it, or one it
	// ended.
	Handle_Closed,
	// A deadline of this library passed: a call's, an exchange's, a
	// handshake's (Go's os.ErrDeadlineExceeded). is_timeout also takes
	// core:net's own Timeout causes.
	Deadline_Exceeded,
	// The host cancelled the task or the handle (*_cancel, cancel; Go's
	// context.Canceled).
	Host_Cancelled,
	Wrong_Task,
	// A socket handle this runtime does not hold, or one of another kind
	// (a Datagram_Socket used as a stream).
	Bad_Socket,
	// The operation is not supported here: a platform without an I/O
	// backend, a feature the peer or the protocol lacks (Go's
	// errors.ErrUnsupported).
	Unsupported_Operation,
	Would_Deadlock,
	Datagram_Truncated,
	// The call is never valid in the handle's current state (write after
	// finish, respond twice, I/O before a handshake ended).
	Wrong_Phase,
	// The peer reset the stream (HTTP/2 RST_STREAM, an HTTP/3 stream reset);
	// a clean end is .EOF.
	Peer_Reset,
	// A local policy refused, and any answer the refusal needed was sent: an
	// address policy, a refused websocket upgrade. A peer refusing a
	// connection is net.Dial_Error.Refused.
	Policy_Refused,
}

// The system's error number, as core:os names it: posix.Errno on Darwin and
// the BSDs, linux.Errno on Linux.
Platform_Error :: _Platform_Error

// Every failure of the runtime, as core:os reports its own: the variant says
// where it came from, its value says what.
//   General_Error: the runtime's own causes.
//   net.*_Error: what core:net said about a socket call, exactly as it said
//     it (net.Dial_Error.Network_Unreachable). The variants are the enums of
//     the calls the runtime makes, listed one by one so that a cause compares
//     as itself: err == net.Dial_Error.Refused.
//   runtime.Allocator_Error: an allocator's answer.
//   Platform_Error: a system call's error number.
// core:net repeats names across its enums (Timeout, Network_Unreachable, ...):
// write its causes with their enum. is_timeout tells any timeout.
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
	// A failed shutdown(2) (the connection bridge's close of the write side).
	net.Shutdown_Error,
	// The connection's own events: a call that transferred nothing
	// (No_Progress), and what core:net reported with this enum, as it is. A
	// socket read at the peer's orderly end is General_Error.EOF, never
	// Peer_Closed.
	net.Connection_Error,
	runtime.Allocator_Error,
	Platform_Error,
}

// Whether err is General_Error value, which must not be .None (that is the
// nil Error, never a General_Error variant). A tag check and one compare, where
// err == value compares the whole union through a generated procedure: the
// hot paths ask this of every socket call's result.
is_error :: #force_inline proc "contextless" (err: Error, value: General_Error) -> bool {
	general, ok := err.(General_Error)

	return ok && general == value
}

// A core:net error as the runtime's: the per-call enum it holds, as it is.
// Variants the runtime's calls never produce (a resolver's, an interface
// listing's) report what a caller can act on: a name that did not resolve, or
// an operation the runtime does not make.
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

// True when e is a cause core:net reported (one of its per-call enums), as
// core:os's is_platform_error tells a Platform_Error.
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

// True for any timeout: the runtime's Deadline_Exceeded and every Timeout
// core:net reports (dial, accept, TCP and UDP send and receive), as Go's
// net.Error.Timeout() is.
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

// Each worker runs its own tasks with its own reactor. A task is placed on a
// worker when it registers (the one with the most free task capacity) and
// stays there: its sockets, timers and callbacks never move, and a callback
// that runs long delays only its own worker's tasks (docs/architecture.md).
Config :: struct {
	workers:       int,
	// The tasks registered at once, across workers: each worker holds an even
	// share, and placement fills the emptiest, so registration fails only when
	// every worker is full.
	task_capacity: int,
	// The sockets held at once, across workers. Each worker starts with an
	// even share of the slots and grows its own while the total allows. Zero
	// permits a CPU-only runtime on platforms without an I/O backend.
	io_capacity:   int,
	allocator:     mem.Allocator,
	// Run each worker's reactor on an extra thread of its own instead of on
	// the worker between callbacks. Accepts, timers and deadlines then become
	// ready on time even while the worker is inside a callback; a ready task
	// still waits for its worker. Each readiness costs one thread handoff. No
	// effect when io_capacity is zero.
	dedicated_poller: bool,
	// Each worker's context.temp_allocator in a task callback (resume,
	// on_cancel, on_done): a fixed arena of this many bytes, taken from
	// allocator at init and emptied when each callback returns. An allocation
	// past it fails with .Out_Of_Memory; the fork's default temp allocator,
	// which takes 4 MiB per thread and grows, is not used. Negative is
	// refused. Zero is DEFAULT_TEMP_BYTES.
	temp_bytes:       int,
}

DEFAULT_TEMP_BYTES :: 64 * 1024

DEFAULT_CONFIG :: Config {
	workers       = 1,
	task_capacity = 1024,
	io_capacity   = 1024,
}

// Runtime stays at a stable address until destroy completes. Its fields are
// implementation state; interact through the procedures in this package.
Runtime :: struct {
	scheduler:   Scheduler,
	// One per worker, in worker order.
	reactors:    []Reactor,
	allocator:   mem.Allocator,
	last_error:  Error,
	epoch:       u64,
	// The clock every Deadline of this runtime counts from.
	started:     time.Tick,
	// Sockets all reactors may hold together, changed under every reactor's
	// lock; io_used of them are held (atomic).
	io_capacity: int,
	io_used:     int,
}

// Deadlines are relative to this runtime's monotonic clock. Zero means none:
// a socket operation without one waits as long as it takes. A sleep needs
// one (sleep_until).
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

// The worker this thread runs, when it polls its own reactor, and when it last
// did (worker_catch_up).
@(thread_local)
_worker_polling: ^Worker

@(thread_local)
_worker_polled: time.Tick

// The last clock read of runtime_now on this thread (worker_clock).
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

// The runtime's clock: nanoseconds since init, the time of its Deadlines.
// Called without any of the runtime's locks: in a callback it may poll the
// worker's reactor first (worker_catch_up).
runtime_now :: proc(r: ^Runtime) -> i64 {
	now := clock_tick()
	_worker_clock = now
	worker_catch_up(r, now)

	return i64(time.tick_diff(r.started, now))
}

// The clock for a socket operation's deadline: in a callback that read the
// clock already, that read (worker_clock), so the operations of one request
// share one clock read. A deadline is then judged late by at most the time
// since that read, never early, as the reactor's timers wait for the callback
// to end. Elsewhere it reads the clock.
operation_now :: proc(r: ^Runtime) -> i64 {
	if _current_task == nil || _worker_runtime != r || _worker_clock == {} {
		return runtime_now(r)
	}

	return i64(time.tick_diff(r.started, _worker_clock))
}

// The running callback's clock as one reading: the runtime's time, as
// operation_now gives it, and the monotonic tick of the same instant. In a
// callback that read the clock already it is that read, else a new one. The
// pair converts a deadline between the runtime's clock and monotonic ticks
// exactly however old the read is, since both halves are the same instant;
// to judge whether a deadline passed, the read's age only makes it later.
operation_clock :: proc(r: ^Runtime) -> (at: i64, tick: time.Tick) {
	if _current_task == nil || _worker_runtime != r || _worker_clock == {} {
		// runtime_now may poll first (worker_catch_up), and the poll reads the
		// clock again: the tick is the one of at's own read, not the last.
		at = runtime_now(r)

		return at, time.tick_add(r.started, time.Duration(at))
	}

	return i64(time.tick_diff(r.started, _worker_clock)), _worker_clock
}

// The reactor of a registered task's worker, or nil.
task_reactor :: proc(r: ^Runtime, task: ^Task) -> ^Reactor {
	w := task_worker(&r.scheduler, task)

	if w == nil {
		return nil
	}

	return &r.reactors[w.number - 1]
}

// Registration does not queue the task. Initialize its state and sockets,
// then wake it. Task/data storage must remain stable while registered.
// Registration places the task on a worker (Task.affinity_worker), where it
// runs for its registered life.
register :: proc(r: ^Runtime, task: ^Task) -> Error {
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)

	return _scheduler_register_locked(s, task)
}

// register on the worker numbered worker (one to worker_count, the value
// of Task.affinity_worker) instead of the emptiest: for a task that serves
// that worker, such as one of several listeners sharing a port. Capacity
// when that worker holds its share of task_capacity.
register_on :: proc(r: ^Runtime, task: ^Task, worker: int) -> Error {
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)

	return _scheduler_register_locked(s, task, worker)
}

// The runtime's workers, fixed at init.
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

// Publish a whole caller-owned group as Waiting tasks, or change nothing. The
// configured task capacity bounds the group and all duplicate checks. Stop
// producers before reusing/freeing task storage, as with register.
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
		// All failure conditions were checked while holding this same mutex.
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

// Return an entire group before workers have started, including shutdown-queued
// tasks. This closes attached I/O and calls no on_done. The caller owns every
// returned task and must detach producer signals before freeing it. Runtime
// start/join/destroy and this ownership return are controller-serialized.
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

	// Compact each circular ready queue in place, preserving unrelated FIFO order.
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

// Locks the worker of a task registered with r. The task's worker number is
// read before its lock; the lock then confirms the registration.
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

// Caller must keep task storage alive while external producers may wake or
// cancel it. on_done is the last library use; stop other producers before free.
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

// Removes a quiescent task and closes its attached sockets. This does not call
// on_done: unregister explicitly returns ownership to the caller.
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

// Runs one of the configured workers on the caller and blocks until shutdown.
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

// Cooperative stop: reject new tasks, cancel waiting/runnable tasks, and let
// running callbacks return. Task-owned sockets close before on_done is called.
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

// Waits until every worker's queue is empty and no callback runs, all at one
// instant, not for tasks waiting on external I/O. External producers may
// submit more work after this returns.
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

		// Wait on the first busy worker alone, then look at all of them again.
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

// Observes state under the lock used by workers. The task storage must remain
// alive; this is not a reference count or a license to free it.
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

// Sleep must be called from a resume callback. Reuse the same absolute
// deadline after spurious wakes; Pending means return Waiting to the runtime.
// The deadline must be this runtime's: the zero Deadline (none) is
// .Invalid_Config, like one of another runtime, since a timer without a time
// would hold the task through the runtime's stop (docs/errors.md, section
// 5); a passed one returns nil at once. Passed means by the clock as the
// callback last read it (operation_now): a deadline that passed since that
// read is judged late, never early, and the timer wakes the task at the
// worker's next poll. A cancelled task may sleep too, so
// its on_cancel can wait for teardown instead of yielding; its .Waiting is
// kept while the runtime is not stopping. A zero deadline is .Host_Cancelled
// for it.
sleep_until :: proc(r: ^Runtime, deadline: Deadline) -> Error {
	return sleep_current_task(r, deadline, false)
}

// Compose watchdogs on the current task without extending an earlier timer.
// Like sleep_until, reuse absolute deadlines and return Waiting on Pending.
// The runtime clears timers before each resume; this does not alter I/O waits.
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

	// The callback's clock read, as a socket operation judges its deadline:
	// a stale read only makes the deadline later, and the reactor's poll,
	// which reads the clock after the callback returns, fires the timer.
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
		// No workers exist, so disposal is synchronous and needs no execution.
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
				// The workers have stopped: the first one's arena is free.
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
	// The worker (one-based) the task was placed on at registration: it runs
	// there, and its sockets and timer live in that worker's reactor. Zero
	// while unregistered.
	affinity_worker:            u32,
	owner:                      ^Scheduler,
	runtime:                    ^Runtime,
	cancel_requested:           bool,
	// Owned by the running task, no lock: the slot (index plus one) of the
	// stream socket its last read found short, until the task waits for that
	// socket's input, a read fills its buffer or the slot closes
	// (read_would_block). In the padding after cancel_requested.
	read_dry:                   u32,
	io_head:                    int,
	// Under the reactor's lock, read without it by reactor_prepare_task: how
	// many of the task's slots wait (Waiter.waiting), and whether its timer is.
	io_waiting:                 u32,
	// The timer (reactor_sleep): timer_active while the task's last callback
	// armed it, timer_deadline when it fires. Its heap entry (timer_heap_index,
	// ordered by timer_key, below) outlives a disarm and a later deadline.
	timer_active:               bool,
	timer_deadline:             i64,
	timer_heap_index:            u32,
	// Owned by the running task, no lock: the slot (index plus one) of its
	// last stream read shorter than its buffer, not yet applied
	// (read_emptied, settle_read_locked).
	read_emptied:               u32,
	previous:                   ^Task,
	next:                       ^Task,
	// Optional bounded cancellation drain, immutable while registered.
	// Called instead of resume until Done; release accepted callback borrows.
	on_cancel:                  proc(data: rawptr) -> Resume_Result,
	// The deadline the timer's heap entry is sorted by: a task that re-arms
	// on every resume moves nothing in the heap. Never later than
	// timer_deadline while armed; the entry is re-sorted when it comes due
	// (expire_timers_locked). Last, so the hot fields keep their offsets.
	timer_key:                  i64,
}

Capacity :: struct {
	tasks, io: int,
}

// A synchronized storage snapshot: the task and io capacities across workers.
// Runtime lifetime must be externally owned; neither this call nor reserve may
// race init/destroy.
capacity :: proc(r: ^Runtime) -> Capacity {
	sync.lock(&r.scheduler.mu)
	defer sync.unlock(&r.scheduler.mu)

	return { r.scheduler.capacity, r.io_capacity }
}

// Grow bookkeeping while workers and producers run. Never shrinks or changes
// worker count. Both capacities commit together; allocation failure leaves all
// old storage intact. Existing socket tokens, waits and queue order survive.
// Each worker grows to its share of the new capacities.
// Allocators must support cross-thread allocation/free and must not reenter this
// runtime. Wake/read/write never allocate as a consequence of this operation.
reserve :: proc(r: ^Runtime, requested: Capacity) -> Error {
	return reserve_internal(r, requested, nil)
}

reserve_internal :: proc(r: ^Runtime, requested: Capacity, metrics: ^Reserve_Metrics) -> Error {
	if requested.tasks <= 0 { return .Invalid_Config }
	if requested.io < 0 { return .Invalid_Config }
	if requested.tasks > max(int) / size_of(^Task) { return .Invalid_Config }
	if requested.io > max(int) / size_of(Waiter) { return .Invalid_Config }
	if u64(requested.io) > u64(max(u32)) - 1 { return .Invalid_Config }

	// Follow the reactor -> registry -> worker order used by adoption/close/readiness.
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
		// Staged storage is freed first, preserving the existing locked lifecycle.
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

// Per worker, in worker order: the storage reserve swaps in, nil where the
// worker's share does not grow.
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

			// Every task of the worker may sleep at once, so its heap holds as many.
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

		// Swap old buffers into staged so the caller frees them after commit.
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

// Explicit reserve observations, not a background profiler. Durations are
// monotonic wall intervals, including observer clock overhead. both_locked_ns
// spans acquisition of every lock through immediately before their unlock;
// it includes allocation, copy/commit and old-storage free, as reserve does.
// copy_commit_ns also includes swaps and new free-index initialization. Byte
// and slot counts are summed over the workers.
Reserve_Metrics :: struct {
	before, after:                                                Capacity,
	changed:                                                      bool,
	reactor_wait_ns, scheduler_wait_ns, both_locked_ns:           i64,
	allocation_ns, copy_commit_ns, free_ns, total_ns:             i64,
	copied_ready_bytes, copied_io_bytes, copied_free_index_bytes: u64,
	// New logical slots zero-initialized by allocation, and new free indices
	// written by commit. Copy byte counts above describe only actual copies.
	initialized_io_slots, initialized_free_indices:               int,
}

// Preserves reserve's errors, ownership and atomic commit. Only this explicit
// path reads profiling clocks; ordinary reserve keeps its original signature.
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
	// Actual currently owned backing for the workers, the reactors and their
	// ready/timer/IO/free-index arrays and temp arenas, excluding
	// Runtime/Task payloads, OS allocations and allocator cache.
	bookkeeping_storage_bytes:                                        u64,
}

// Runtime lifetime remains externally owned, as with capacity. Does not race
// init/destroy. Snapshot is coherent under every reactor, registry and worker
// lock and never calls user callbacks. Counts are summed over the workers.
// io_reserved includes listeners and open idle sockets; it is not a count of
// armed readiness waits or active application connections.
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

// Every task is bound to its worker from registration; this confirms the
// running task is on the calling worker's thread and returns that thread's
// id, for state that is truly thread-affine. Initialize a thread-confined
// session only after this call succeeds.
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

// The one-based number of the worker this thread runs, 0 on any other thread.
current_worker :: proc() -> u32 {
	return _worker_number
}

is_current_task :: proc(task: ^Task) -> bool {
	return task != nil && _current_task == task
}

// Who is calling, relative to task: the task itself, no task at all (a thread
// outside the runtime's callbacks, or on_done), or another task.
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

// True throughout a runtime worker's loop, including on_done cleanup. Optional
// blocking adapters use this probe without exposing raw task/runtime pointers.
worker_thread_active :: proc() -> bool {
	return _worker_runtime != nil
}
