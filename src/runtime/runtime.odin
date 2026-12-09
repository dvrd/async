package async_runtime

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:time"
import "core:thread"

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

Config :: struct {
	workers:       int,
	task_capacity: int,
	// Zero permits a CPU-only runtime on platforms without an I/O backend.
	io_capacity:   int,
	allocator:     mem.Allocator,
	// Run the reactor on one extra thread instead of on workers between
	// callbacks. Accepts, timers and deadlines then become ready on time even
	// while every worker is inside a callback; a ready task still waits for a
	// worker. Each readiness costs one thread handoff. No effect when
	// io_capacity is zero.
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
	scheduler:  Scheduler,
	reactor:    Reactor,
	allocator:  mem.Allocator,
	last_error: Error,
	epoch:      u64,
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

	if err := reactor_init(&r.reactor, r, config.io_capacity, config.task_capacity, allocator);
	   err != nil {
		_scheduler_destroy(&r.scheduler)
		r^ = {}
		return err
	}

	if config.io_capacity > 0 {
		_scheduler_set_driver(
			&r.scheduler,
			{ data = &r.reactor, poll = reactor_poll, interrupt = reactor_interrupt },
			config.dedicated_poller,
		)
	}

	return {}
}

// Registration does not queue the task. Initialize its state and sockets,
// then wake it. Task/data storage must remain stable while registered.
register :: proc(r: ^Runtime, task: ^Task) -> Error {
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)

	return _scheduler_register_locked(s, task)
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

	if len(tasks) > len(s.ready) {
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

	if len(tasks) > len(s.ready) - s.registered - s.retiring {
		return .Capacity
	}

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
	if r == nil {
		return .Not_Initialized
	}

	s := &r.scheduler
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return .Not_Initialized
	}

	if s.started || s.starting {
		return .Already_Started
	}

	if len(tasks) == 0 {
		return .Invalid_Task
	}

	if len(tasks) > len(s.ready) {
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

	// Compact the circular ready queue in place, preserving unrelated FIFO order.
	kept := 0

	for i in 0 ..< s.count {
		index := (s.head + i) % len(s.ready)
		task := s.ready[index]
		remove := false

		for member in tasks {
			if member == task {
				remove = true
				break
			}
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
	if !s.initialized {
		return .Not_Initialized
	}

	if task == nil || task.owner != s {
		return .Not_Registered
	}

	intrinsics.atomic_store_explicit(&task.cancel_requested, true, .Release)
	if task.state == .Waiting {
		enqueue_locked(s, task)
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
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return .Not_Initialized
	}

	if task == nil || task.owner != s {
		return .Not_Registered
	}

	if task.state == .Running || task.state == .Queued {
		return .Task_Busy
	}

	reactor_release_task_locked(&r.reactor, task)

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

	if code := intrinsics.atomic_load(&r.reactor.wake_error); code != 0 {
		return Platform_Error(code)
	}

	return r.last_error
}

// Waits for the current queue and callbacks, not tasks waiting on external I/O.
// External producers may submit more work after this returns.
wait_idle :: proc(r: ^Runtime) -> Error {
	if _worker_runtime == r {
		return .Would_Deadlock
	}

	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return .Not_Initialized
	}

	if !s.started {
		return .Not_Started
	}

	for s.count != 0 || s.active != 0 {
		sync.cond_wait(&s.state_changed, &s.mu)
	}

	return {}
}

// Observes state under the lock used by workers. The task storage must remain
// alive; this is not a reference count or a license to free it.
task_state :: proc(r: ^Runtime, task: ^Task) -> (Task_State, Error) {
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if !s.initialized {
		return {}, .Not_Initialized
	}

	if task == nil || task.owner != s {
		return {}, .Not_Registered
	}

	return task.state, {}
}

deadline_after :: proc(r: ^Runtime, duration: time.Duration) -> Deadline {
	now := reactor_now(&r.reactor)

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
// 5); a passed one returns nil at once. A cancelled task may sleep too, so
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

	if deadline.at <= reactor_now(&r.reactor) {
		return {}
	}

	if !r.reactor.enabled {
		return .Unsupported_Operation
	}

	return reactor_sleep(&r.reactor, task, deadline.at, preserve_earlier)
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
		s.count = 0
		for &entry in s.ready {
			entry = nil
		}

		for s.tasks != nil {
			task := s.tasks
			reactor_release_task(&r.reactor, task)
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

	reactor_destroy(&r.reactor)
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
	affinity_worker:            u32,
	owner:                      ^Scheduler,
	runtime:                    ^Runtime,
	cancel_requested:           bool,
	io_head:                    int,
	// Under the reactor's lock, read without it by reactor_prepare_task: how
	// many of the task's slots wait (Waiter.waiting), and whether its timer is.
	io_waiting:                 u32,
	timer_active:               bool,
	timer_deadline:             i64,
	timer_heap_index:            u32,
	previous:                   ^Task,
	next:                       ^Task,
	// Optional bounded cancellation drain, immutable while registered.
	// Called instead of resume until Done; release accepted callback borrows.
	on_cancel:                  proc(data: rawptr) -> Resume_Result,
}

Capacity :: struct {
	tasks, io: int,
}

// A synchronized storage snapshot. Runtime lifetime must be externally owned;
// neither this call nor reserve may race init/destroy.
capacity :: proc(r: ^Runtime) -> Capacity {
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	defer sync.unlock(&r.scheduler.mu)

	return { len(r.scheduler.ready), len(r.reactor.slots) }
}

// Grow bookkeeping while workers and producers run. Never shrinks or changes
// worker count. Both capacities commit together; allocation failure leaves all
// old storage intact. Existing socket tokens, waits and queue order survive.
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

	// Follow the reactor -> scheduler order used by adoption/close/readiness.
	reactor_wait, scheduler_wait, held: time.Tick

	if metrics != nil {
		reactor_wait = time.tick_now()
	}

	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)

	if metrics != nil {
		metrics.reactor_wait_ns = i64(time.tick_diff(reactor_wait, time.tick_now()))
		scheduler_wait = time.tick_now()
	}

	sync.lock(&r.scheduler.mu)

	if metrics != nil {
		held = time.tick_now()
		metrics.scheduler_wait_ns = i64(time.tick_diff(scheduler_wait, held))
		metrics.before = { len(r.scheduler.ready), len(r.reactor.slots) }
		metrics.after = metrics.before
	}

	defer {
		// Staged storage is freed first, preserving the existing locked lifecycle.
		if metrics != nil {
			metrics.both_locked_ns = i64(time.tick_diff(held, time.tick_now()))
		}

		sync.unlock(&r.scheduler.mu)
	}

	if !r.scheduler.initialized {
		return .Not_Initialized
	}

	if r.scheduler.stopping {
		return .Stopping
	}

	if requested.io > len(r.reactor.slots) && !r.reactor.enabled {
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

	capacity_storage_commit(r, &staged, metrics)

	if metrics != nil {
		metrics.copy_commit_ns = i64(time.tick_diff(start, time.tick_now()))
		metrics.after = { len(r.scheduler.ready), len(r.reactor.slots) }
		metrics.changed = metrics.before != metrics.after
	}

	return {}
}

Capacity_Storage :: struct {
	ready:      []^Task,
	timer_heap: []^Task,
	slots:      []Waiter,
	free_slots: []int,
}

capacity_storage_allocate :: proc(
	r: ^Runtime,
	requested: Capacity,
	staged: ^Capacity_Storage,
) -> mem.Allocator_Error {
	err: mem.Allocator_Error

	if requested.tasks > len(r.scheduler.ready) {
		staged.ready, err = make([]^Task, requested.tasks, r.allocator)
		if err != nil {
			return err
		}

		// Every registered task may sleep at once, so the timer heap holds as many.
		if r.reactor.enabled {
			staged.timer_heap, err = make([]^Task, requested.tasks, r.allocator)
			if err != nil {
				return err
			}
		}
	}

	if requested.io > len(r.reactor.slots) {
		staged.slots, err = make([]Waiter, requested.io, r.allocator)
		if err != nil {
			return err
		}

		staged.free_slots, err = make([]int, requested.io, r.allocator)
		if err != nil {
			return err
		}
	}

	return nil
}

capacity_storage_commit :: proc(
	r: ^Runtime,
	staged: ^Capacity_Storage,
	metrics: ^Reserve_Metrics = nil,
) {
	s := &r.scheduler
	rx := &r.reactor

	if staged.ready != nil {
		if metrics != nil {
			metrics.copied_ready_bytes = u64(s.count) * u64(size_of(^Task))
		}

		for i in 0 ..< s.count {
			staged.ready[i] = s.ready[(s.head + i) % len(s.ready)]
		}

		// Swap old buffers into staged so the caller frees them after commit.
		s.ready, staged.ready = staged.ready, s.ready
		s.head = 0
	}

	if staged.timer_heap != nil {
		copy(staged.timer_heap, rx.timer_heap[:rx.timer_count])
		rx.timer_heap, staged.timer_heap = staged.timer_heap, rx.timer_heap
	}

	if staged.slots != nil {
		old_count := len(rx.slots)

		if metrics != nil {
			metrics.copied_io_bytes = u64(old_count) * u64(size_of(Waiter))
			metrics.copied_free_index_bytes = u64(rx.free_count) * u64(size_of(int))
			metrics.initialized_io_slots = len(staged.slots) - old_count
			metrics.initialized_free_indices = len(staged.slots) - old_count
		}

		copy(staged.slots, rx.slots)
		copy(staged.free_slots, rx.free_slots[:rx.free_count])

		for i in old_count ..< len(staged.slots) {
			staged.free_slots[rx.free_count] = i
			rx.free_count += 1
		}

		rx.slots, staged.slots = staged.slots, rx.slots
		rx.free_slots, staged.free_slots = staged.free_slots, rx.free_slots
	}
}

capacity_storage_free :: proc(staged: ^Capacity_Storage, allocator: mem.Allocator) {
	delete(staged.ready, allocator)
	delete(staged.timer_heap, allocator)
	delete(staged.slots, allocator)
	delete(staged.free_slots, allocator)
}

// Explicit reserve observations, not a background profiler. Durations are
// monotonic wall intervals, including observer clock overhead. both_locked_ns
// spans acquisition of both locks through immediately before scheduler unlock;
// it includes allocation, copy/commit and old-storage free, as reserve does.
// copy_commit_ns also includes swaps and new free-index initialization.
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
	// Actual currently owned backing for ready/timer/IO/free-index/worker-pointer
	// arrays, excluding Runtime/Task payloads, OS allocations and allocator cache.
	bookkeeping_storage_bytes:                                        u64,
}

// Runtime lifetime remains externally owned, as with capacity. Does not race
// init/destroy. Snapshot is coherent under reactor -> scheduler locks and never
// calls user callbacks. io_reserved includes listeners and open idle sockets;
// it is not a count of armed readiness waits or active application connections.
runtime_snapshot :: proc(r: ^Runtime) -> (Runtime_Snapshot, Error) {
	if r == nil {
		return {}, .Invalid_Config
	}

	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	defer sync.unlock(&r.scheduler.mu)
	s := &r.scheduler
	rx := &r.reactor

	if !s.initialized {
		return {}, .Not_Initialized
	}

	return {
		task_capacity = len(s.ready),
		io_capacity = len(rx.slots),
		registered_tasks = s.registered,
		retiring_tasks = s.retiring,
		ready_tasks = s.count,
		running_callbacks = s.active,
		io_reserved = len(rx.slots) - rx.free_count,
		workers_configured = len(s.threads),
		bookkeeping_storage_bytes = u64(len(s.ready)) * u64(size_of(^Task)) +
		u64(len(rx.timer_heap)) * u64(size_of(^Task)) +
		u64(len(rx.slots)) * u64(size_of(Waiter)) +
		u64(len(rx.free_slots)) * u64(size_of(int)) +
		u64(len(s.threads)) * u64(size_of(^thread.Thread)) +
		u64(len(s.temp)),
	}, {}
}

// Bind the running Task to this worker for its remaining registered lifetime.
// This preserves strict executor-thread ownership; ordinary tasks stay movable.
// Initialize a thread-confined session only after this call succeeds.
// A pinned task waits for its own worker even when others are idle, so pin only
// state that is truly thread-affine. The connection bridge does not pin.
pin_current_task :: proc() -> (int, Error) {
	task := _current_task

	if task == nil || _worker_runtime == nil || _worker_number == 0 {
		return 0, .Wrong_Task
	}

	s := &_worker_runtime.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if task.owner != s || task.state != .Running {
		return 0, .Wrong_Task
	}

	id := sync.current_thread_id()

	if task.affinity_worker != 0 && task.affinity_worker != _worker_number {
		return 0, .Wrong_Task
	}

	task.affinity_worker = _worker_number

	return id, {}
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
