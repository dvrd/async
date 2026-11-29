package connection

import async "shared:async/runtime"
import "base:intrinsics"
import "core:net"
import "core:sync"
import "core:time"

// Why the bridge failed its connection: a broken contract between the bridge
// and the protocol or host, never an I/O result.
Fault :: enum u8 {
	None,
	// schedule was called with the bounded deferred-callback queue full.
	Queue_Overflow,
	// schedule was called without a callback.
	Invalid_Callback,
	// The executor was used outside a callback of its owning task.
	Wrong_Owner,
	// drive was called from a callback that drive itself was running.
	Reentrant_Drive,
}

// The executor and Task survive until Task.on_done. The independent transport
// may be released by the raw close callback; active is cleared before that call.
//
// Ownership is by task, not by thread. Every call and callback runs inside a
// callback of the owning task, and the scheduler runs a task on one worker at
// a time, so the protocol sees the single serial event loop it requires. The
// worker may differ from one resume to the next: keep no thread identity and
// no thread-local state across resumes, and give the protocol an allocator
// that may be used from any worker.
Executor :: struct {
	_self:                                            ^Executor,
	_runtime:                                         ^async.Runtime,
	_task:                                            ^async.Task,
	_fault:                                           Fault,
	_anchor:                                          async.Deadline,
	_wall:                                            time.Time,
	_budget:                                          async.Deadline,
	_request_budget:                                  async.Deadline,
	_active:                                          ^Transport,
	_bound, _driving:                                 bool,
	_jobs:                                            [32]Job,
	_head, _count:                                    int,
	callbacks, scheduled, queue_hops, resumes:        u64,
	read_callbacks, write_callbacks, close_callbacks: u64,
	write_waits:                                      u64,
	// Successful native writes that accepted fewer than the remaining bytes.
	partial_writes:                                   u64,
	// Native reads (recv) the pending read operations made, and those of them
	// that found the socket empty and armed its read readiness.
	reads, read_waits:                                u64,
	// Native writes (send) the pending write operations made.
	writes:                                           u64,
}

Transport :: struct {
	_self:                 ^Transport,
	_executor:             ^Executor,
	_socket:               async.Socket,
	_read, _write, _close: Operation,
	_closing, _closed:     bool,
	close_error:           net.Network_Error,
	// The first runtime Error that core:net had no value for (a system_code,
	// an allocation_cause, a kind such as .Wrong_Task): the operation saw
	// TCP_*_Error.Unknown or Close_Failed, and the Stream reports this instead.
	cause:                 async.Error,
	// linger: the raw close reads out the peer's input until this deadline;
	// zero is none. _lingering once the write side is shut; _aborted by abort,
	// which never lingers.
	_linger:               async.Deadline,
	_lingering, _aborted:  bool,
	// The last recv of a read operation found the socket empty and armed its
	// read readiness, and no readiness has been consumed since without a recv
	// (see progress).
	_read_parked:          bool,
}

// Lingering reads per drive before it yields to other tasks.
@(private)
LINGER_ROUNDS :: 16

// Sends per drive for one write operation the socket takes only in part,
// before the drive moves on (and the task yields to others).
@(private)
WRITE_ROUNDS :: 8

@(private)
Job :: struct {
	callback: proc(_: rawptr),
	data:     rawptr,
}
@(private)
Operation :: struct {
	op:       ^net.Async_Operation,
	buffer:   []u8,
	deadline: i64,
	count:    int,
	done:     bool,
	error:    net.Network_Error,
}

// Initialize the independent loop owner from its running task, then bind one
// stream. A failed bind leaves the stream and executor available to the caller.
init_executor :: proc(
	e: ^Executor,
	r: ^async.Runtime,
	task: ^async.Task,
	budget: async.Deadline = {},
) -> async.Error {
	if e == nil || r == nil || task == nil {
		return {kind = .Invalid_Config}
	}
	if e._self != nil {
		return {kind = .Already_Initialized}
	}
	if !async.is_current_task(task) || task.runtime != r {
		return {kind = .Wrong_Task}
	}
	if task.on_cancel == nil {
		return {kind = .Invalid_Config}
	}
	now := async.deadline_after(r, 0)

	if (budget.epoch == 0 && budget.at != 0) ||
	   (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return {kind = .Invalid_Config}
	}

	if budget.epoch != 0 && budget.at <= now.at {
		return {kind = .Timeout}
	}
	e^ = {
		_self    = e,
		_runtime = r,
		_task    = task,
		_anchor  = now,
		_wall    = time.now(),
		_budget  = budget,
	}

	return {}
}

init_transport :: proc(s: ^Transport, e: ^Executor, socket: async.Socket) -> async.Error {
	if s == nil || !owns_executor(e) {
		return {kind = .Invalid_Config}
	}
	if s._self != nil || e._bound {
		return {kind = .Already_Initialized}
	}
	if error := async.check_stream_owner(socket); error.kind != .None {
		return error
	}
	s^ = {
		_self     = s,
		_executor = e,
		_socket   = socket,
	}

	e._active, e._bound = s, true

	return {}
}

@(private)
owns_executor :: proc(e: ^Executor) -> bool {
	return e != nil && e._self == e && async.is_current_task(e._task)
}

// The first fault since init_executor, or None. It is terminal: the next drive
// discards every deferred callback, closes the stream and returns Done, so the
// runtime retires that one task. No protocol callback runs after a fault, not
// even the TLS close callback; Task.on_done must free the connection's state by
// itself when this is not None. Callable from the owner and from on_done.
// For a TLS connection that means tls.server_async_abandon or tls.async_abandon
// before freeing it: they erase the keys and release the engine's buffers
// without the close that can no longer complete.
fault :: proc(e: ^Executor) -> Fault {
	if e == nil {
		return .None
	}

	return intrinsics.atomic_load(&e._fault)
}

// True once the owning task has finished: in its on_done and afterwards. No
// connection is left to fail then, so a query from on_done is not a fault.
@(private)
retired :: proc(e: ^Executor) -> bool {
	state, error := async.task_state(e._runtime, e._task)

	return error.kind == .Not_Registered || state == .Done
}

// Records the first fault and makes the owner run again to act on it. A caller
// that is not the owner touches nothing else. An uninitialized executor has no
// connection to fail.
@(private)
raise :: proc(e: ^Executor, kind: Fault) {
	if e == nil || e._self != e || retired(e) {
		return
	}

	if _, first := intrinsics.atomic_compare_exchange_strong(&e._fault, Fault.None, kind); first {
		async.wake(e._runtime, e._task)
	}
}

@(private)
owns :: proc(s: ^Transport) -> bool {
	return s != nil && s._self == s && owns_executor(s._executor)
}

stream :: proc(s: ^Transport) -> net.Async_Connection {
	if !owns(s) || fault(s._executor) != .None {
		return {}
	}

	return {data = s, submit = submit, cancel = cancel}
}

// For the one TLS client/server bound to this transport. Its pump coalesces
// schedules; the bounded queue must not be used as a general application queue.
executor :: proc(s: ^Executor) -> net.Async_Executor {
	if !owns_executor(s) || fault(s) != .None {
		return {}
	}

	return {data = s, schedule = schedule}
}

// net.Async_Executor.schedule returns nothing, so a rejected callback is
// dropped and the fault recorded by try_schedule fails the connection.
@(private)
schedule :: proc(p: rawptr, callback: proc(_: rawptr), data: rawptr) {
	_ = try_schedule(cast(^Executor)p, callback, data)
}

// A rejection leaves the queue unchanged and, unless the connection had already
// failed, records the fault that fails it.
@(private)
try_schedule :: proc(s: ^Executor, callback: proc(_: rawptr), data: rawptr) -> async.Error {
	if !owns_executor(s) {
		raise(s, .Wrong_Owner)
		return {kind = .Wrong_Task}
	}
	if fault(s) != .None {
		return {kind = .Closed}
	}
	if callback == nil {
		raise(s, .Invalid_Callback)
		return {kind = .Invalid_Task}
	}
	if s._count == len(s._jobs) {
		raise(s, .Queue_Overflow)
		return {kind = .Capacity}
	}
	s._jobs[(s._head + s._count) % len(s._jobs)] = {callback, data}
	s._count += 1
	s.scheduled += 1

	return {}
}

// Export the effective lifetime/request cap as a wall-clock time, using the
// initialization clock pair, for calls that take one, such as a TLS handshake.
// Accepted operations retain their own monotonic cutoff if wall time moves.
// Outside the owning task this is a fault and the result is already expired.
wall_budget :: proc(s: ^Executor) -> time.Time {
	if !owns_executor(s) {
		raise(s, .Wrong_Owner)
		return time.Time{_nsec = 1}
	}
	budget := effective_budget(s)
	if budget.epoch == 0 {
		return {}
	}
	ns := i128(time.time_to_unix_nano(s._wall)) + i128(budget.at) - i128(s._anchor.at)

	return time.Time{_nsec = i64(clamp(ns, i128(min(i64)), i128(max(i64))))}
}

// The same cap as a monotonic tick, which is what net.async_read and
// net.async_write take. Zero when there is no budget. Outside the owning task
// this is a fault and the result is already expired.
tick_budget :: proc(s: ^Executor) -> time.Tick {
	now := time.tick_now()
	if !owns_executor(s) {
		raise(s, .Wrong_Owner)
		return time.tick_add(now, -time.Nanosecond)
	}
	budget := effective_budget(s)
	if budget.epoch == 0 {
		return {}
	}
	left := budget.at - async.deadline_after(s._runtime, 0).at
	tick := time.tick_add(now, time.Duration(left))

	// Zero means no deadline: a budget that lands exactly there stays a deadline.
	return tick if tick != {} else time.Tick{_nsec = 1}
}

// The runtime clock and the tick clock read at one instant.
@(private)
Clock_Sample :: struct {
	at:   i64,
	tick: time.Tick,
}

// Both clocks are monotonic and advance together, so a tick deadline passes
// through as the same distance from the sample: no wall clock is involved.
@(private)
monotonic_deadline :: proc(s: ^Executor, deadline: time.Tick, sample: Clock_Sample) -> i64 {
	at := i64(0)

	if deadline != {} {
		// Widened by hand: time.tick_diff would wrap for ticks far apart.
		ns := i128(sample.at) + i128(deadline._nsec) - i128(sample.tick._nsec)
		at = i64(clamp(ns, i128(1), i128(max(i64))))
	}

	budget := effective_budget(s)
	if budget.epoch != 0 && (at == 0 || budget.at < at) {
		at = budget.at
	}

	return at
}

// Check after non-preemptible protocol work and before publishing success.
// A wall-clock TLS deadline cannot replace this retained monotonic budget.
budget_error :: proc(s: ^Executor) -> net.Network_Error {
	if !owns_executor(s) || fault(s) != .None {
		return net.Connection_Error.Invalid_Connection
	}
	if async.cancelled(s._task) {
		return net.Connection_Error.Cancelled
	}
	budget := effective_budget(s)

	if budget.epoch != 0 && async.deadline_after(s._runtime, 0).at >= budget.at {
		return net.TCP_Recv_Error.Timeout
	}

	return {}
}

@(private)
submit :: proc(
	p: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Tick,
) -> net.Network_Error {
	s := cast(^Transport)p
	if !owns(s) || fault(s._executor) != .None {
		return net.Connection_Error.Invalid_Connection
	}
	if op == nil || op.callback == nil {
		return net.Connection_Error.Invalid_Operation
	}
	if op.pending {
		return net.Connection_Error.Operation_Pending
	}
	if kind != .Close && (s._closing || s._closed) {
		return net.Connection_Error.Closed
	}
	channel: ^Operation
	switch kind {
	case .Read:
		channel = &s._read
	case .Write:
		channel = &s._write
	case .Close:
		channel = &s._close
	case:
		return net.Connection_Error.Invalid_Operation
	}
	if channel.op != nil {
		return net.Connection_Error.Operation_Pending
	}
	sample := Clock_Sample {
		at = async.deadline_after(s._executor._runtime, 0).at,
	}
	sample.tick = time.tick_now()
	channel^ = {
		op       = op,
		buffer   = buffer,
		deadline = monotonic_deadline(s._executor, deadline, sample),
	}
	op.kind, op.pending, op.result = kind, true, {}
	op._owner, op._backend = s, channel
	if kind == .Close {
		s._closing = true
		finish_pending(&s._read, net.Connection_Error.Closed)
		finish_pending(&s._write, net.Connection_Error.Closed)
	}
	return {}
}

@(private)
cancel :: proc(p: rawptr, op: ^net.Async_Operation) -> net.Network_Error {
	s := cast(^Transport)p
	if !owns(s) || fault(s._executor) != .None {
		return net.Connection_Error.Invalid_Connection
	}

	if op == nil || !op.pending || op._owner != s || op.kind == .Close {
		return net.Connection_Error.Invalid_Operation
	}

	channel := &s._read if op.kind == .Read else &s._write
	if channel.op != op {
		return net.Connection_Error.Invalid_Operation
	}
	finish_pending(channel, net.Connection_Error.Cancelled)

	return {}
}

@(private)
finish_pending :: proc(op: ^Operation, error: net.Network_Error) {
	if op.op != nil && !op.done {
		op.done = true
		op.error = error
	}
}

@(private)
emit :: proc(s: ^Executor, channel: ^Operation) {
	op := channel.op
	result := net.Async_Result {
		count = channel.count,
		err   = channel.error,
	}

	channel^ = {}
	op.pending, op._owner, op._backend, op.result = false, nil, nil, result
	callback := op.callback
	s.callbacks += 1

	switch op.kind {
	case .Read:
		s.read_callbacks += 1
	case .Write:
		s.write_callbacks += 1
	case .Close:
		s.close_callbacks += 1
	}

	callback(op) // No access to op after callback; it may reuse or free that storage.
}

@(private)
progress :: proc(s: ^Transport, channel: ^Operation, write: bool) {
	if channel.op == nil || channel.done {
		return
	}

	if channel.deadline > 0 &&
	   async.deadline_after(s._executor._runtime, 0).at >= channel.deadline {
		finish_pending(channel, timed_out(write))
		return
	}

	if len(channel.buffer) == channel.count {
		channel.done = true
		return
	}

	if !write && s._read_parked {
		// The last recv found the socket empty and armed its read readiness.
		// The reactor is edge-triggered and records every readable edge in
		// the socket's slot (data, the peer's end, an error) until a wait
		// consumes it, and nothing consumed one since without clearing
		// _read_parked (suspend does). So without a recorded edge another
		// recv would only find the socket empty again: this wait is the
		// check, a lock and no system call. Pending re-arms the read
		// interest; anything else (the edge, consumed now) is a recv.
		if async.wait_socket(s._socket, .Read, {}).kind == .Pending {
			return
		}
		s._read_parked = false
	}

	// A write the socket takes only in part is offered the rest again at once,
	// up to WRITE_ROUNDS times, rather than once per drive.
	for _ in 0 ..< (WRITE_ROUNDS if write else 1) {
		n: int
		error: async.Error

		if write {
			s._executor.writes += 1
			n, error = async.write(s._socket, channel.buffer[channel.count:])
		} else {
			s._executor.reads += 1
			n, error = async.read(s._socket, channel.buffer)
		}

		if n < 0 || n > len(channel.buffer) - channel.count {
			finish_pending(channel, net.Connection_Error.Invalid_Count)
			return
		}

		if write && error.kind == .None && n > 0 && n < len(channel.buffer) - channel.count {
			s._executor.partial_writes += 1
		}

		channel.count += n

		if error.kind == .Pending {
			if write {
				s._executor.write_waits += 1
			} else {
				s._executor.read_waits += 1
				s._read_parked = true
			}

			return
		}

		if error.kind != .None {
			finish_pending(channel, translate_kept(s, error, write))
			return
		}

		if !write || channel.count == len(channel.buffer) {
			channel.done = true
			return
		}
	}
}

// translate, keeping the runtime Error in s.cause when core:net cannot carry
// it (the first one wins).
@(private)
translate_kept :: proc(s: ^Transport, error: async.Error, write: bool) -> net.Network_Error {
	result := translate(error, write)
	#partial switch cause in result {
	case net.TCP_Send_Error:
		if cause == .Unknown {
			keep_cause(s, error)
		}
	case net.TCP_Recv_Error:
		if cause == .Unknown {
			keep_cause(s, error)
		}
	}

	return result
}

@(private)
keep_cause :: proc(s: ^Transport, error: async.Error) {
	if s.cause.kind == .None {
		s.cause = error
	}
}

@(private)
translate :: proc(error: async.Error, write: bool) -> net.Network_Error {
	#partial switch error.kind {
	case .None:
		return nil
	case .Peer_Closed:
		return net.Connection_Error.Peer_Closed
	case .Closed:
		return net.Connection_Error.Closed
	case .Timeout:
		return timed_out(write)
	case .Cancelled:
		return net.Connection_Error.Cancelled
	case .No_Progress:
		return net.Connection_Error.No_Progress
	case:
		// Keep what the socket reported when the runtime recorded it.
		if error.network_cause != nil {
			return error.network_cause
		}
		if write {
			return net.TCP_Send_Error.Unknown
		}
		return net.TCP_Recv_Error.Unknown
	}
}

// net has no timeout of its own for a connection: an expired operation reports
// the timeout of the socket call it stands for, as core:net's transports do.
@(private)
timed_out :: proc(write: bool) -> net.Network_Error {
	if write {
		return net.TCP_Send_Error.Timeout
	}
	return net.TCP_Recv_Error.Timeout
}

// Run once per owner resume. Only entry-queued callbacks run; notifications and
// schedules produced here remain deferred to the next resume. Protocol code must
// keep calling drive until its explicit TLS close callback, then retire the Task.
//
// A contract violation fails this connection instead of the process: drive
// stops running callbacks and returns Done (see fault). Return that result from
// the task's resume and on_cancel so the runtime retires the task.
drive :: proc(e: ^Executor) -> async.Resume_Result {
	if !owns_executor(e) {
		// Nothing of this executor may be touched here. The calling callback is
		// retired; the owner, if there is one, fails on its own next resume.
		raise(e, .Wrong_Owner)
		return .Done
	}
	if e._driving {
		// The outer drive observes the fault when this callback returns.
		raise(e, .Reentrant_Drive)
		return .Yield
	}
	if fault(e) != .None {
		return fail(e)
	}
	e._driving = true
	defer {
		e._driving = false
	}

	e.resumes += 1
	jobs := e._count
	s := e._active

	if s != nil {
		read_ready := s._read.op != nil && s._read.done
		write_ready := s._write.op != nil && s._write.done
		if read_ready {
			emit(e, &s._read)
		}
		if write_ready && fault(e) == .None {
			emit(e, &s._write)
		}
	}

	for _ in 0 ..< jobs {
		if fault(e) != .None {
			break
		}
		job := e._jobs[e._head]
		e._jobs[e._head] = {}
		e._head = (e._head + 1) % len(e._jobs)
		e._count -= 1
		job.callback(job.data)
	}

	// A callback above broke the contract, or another thread did meanwhile.
	if fault(e) != .None {
		return fail(e)
	}

	lingered := Linger_Step.Done

	if s != nil {
		progress(s, &s._read, false)
		progress(s, &s._write, true)

		if s._closing && !s._closed {
			lingered = linger_step(s)
		}

		if s._closing && !s._closed && lingered == .Done {
			error := async.close(s._socket)

			if error.kind != .None && error.kind != .Closed {
				s.close_error = net.Connection_Error.Close_Failed
				keep_cause(s, error)
			}

			s._closed = true
		}

		if s._close.op != nil && s._closed && s._read.op == nil && s._write.op == nil {
			// Another thread may have raised a fault since the check above.
			if fault(e) != .None {
				return fail(e)
			}

			if s._close.done && e._count == 0 {
				// Raw close is the last use of Transport. The callback may free it and
				// schedule final protocol work on the independent Executor.
				e._active = nil
				emit(e, &s._close)
				s = nil
			} else {
				s._close.done = true
				s._close.error = s.close_error
			}
		}
	}

	if local_work(e) {
		e.queue_hops += 1
		return .Yield
	}

	if s == nil {
		return .Waiting
	}

	switch lingered {
	case .Done:
	case .Yield:
		e.queue_hops += 1
		return .Yield
	case .Waiting:
		// The read wait is armed; the linger's bound wakes the task too.
		until := s._linger
		if budget := effective_budget(e); budget.epoch != 0 && budget.at < until.at {
			until = budget
		}
		if async.sleep_until_earlier(e._runtime, until).kind != .Pending {
			return .Yield
		}
		return .Waiting
	}

	return suspend(s)
}

// Owner only. Terminal teardown after a fault: protocol state can no longer be
// trusted to make progress, so nothing is delivered to it. Accepted operations
// and deferred callbacks are dropped and the stream is closed now.
@(private)
fail :: proc(e: ^Executor) -> async.Resume_Result {
	e._jobs = {}
	e._head, e._count = 0, 0

	if s := e._active; s != nil {
		if !s._closed {
			if error := async.close(s._socket); error.kind != .None && error.kind != .Closed {
				s.close_error = net.Connection_Error.Close_Failed
				keep_cause(s, error)
			}
		}

		s._closing, s._closed = true, true
		s._read, s._write, s._close = {}, {}, {}
		e._active = nil
	}

	return .Done
}

@(private)
local_work :: proc(e: ^Executor) -> bool {
	if e._count > 0 {
		return true
	}
	s := e._active
	if s == nil {
		return false
	}

	return(
		(s._read.op != nil && s._read.done) ||
		(s._write.op != nil && s._write.done) ||
		(s._close.op != nil && s._close.done) \
	)
}

@(private)
suspend :: proc(s: ^Transport) -> async.Resume_Result {
	read := s._read.op != nil && !s._read.done
	write := s._write.op != nil && !s._write.done
	if !read && !write {
		return .Waiting
	}
	deadline := i64(0)
	if read {
		deadline = s._read.deadline
	}

	if write && s._write.deadline > 0 && (deadline == 0 || s._write.deadline < deadline) {
		deadline = s._write.deadline
	}

	// One earliest wake only. Individual operation deadlines are checked by
	// progress, so the earlier direction never expires the other operation.
	error := async.wait_stream(s._socket, read, write)

	if error.kind == .None {
		// The readiness it consumed may be the read's: the next drive tries
		// recv again rather than waiting for an edge already taken.
		s._read_parked = false
		s._executor.queue_hops += 1
		return .Yield
	}

	if error.kind != .Pending {
		finish_pending(&s._read, translate_kept(s, error, false))
		finish_pending(&s._write, translate_kept(s, error, true))
		return .Yield
	}

	if deadline > 0 {
		error = async.sleep_until_earlier(
			s._executor._runtime,
			{epoch = s._executor._anchor.epoch, at = deadline},
		)
		if error.kind != .Pending {
			return .Yield
		}
	}

	return .Waiting
}

// The owner's on_cancel initiates TLS close, calls abort and keeps driving its
// deferred protocol/transport callbacks until close completion. No IO is replayed.
// Outside the owning task this is a fault and changes nothing else.
abort :: proc(e: ^Executor) {
	if !owns_executor(e) {
		raise(e, .Wrong_Owner)
		return
	}
	s := e._active
	if s == nil {
		return
	}
	s._closing, s._aborted = true, true
	finish_pending(&s._read, net.Connection_Error.Cancelled)
	finish_pending(&s._write, net.Connection_Error.Cancelled)
}

// Makes the transport's raw close linger. Once the protocol's Close operation
// reaches the transport (a TLS engine submits it after its close_notify), the
// write side is shut, so the peer reads everything sent and then the end, and
// what the peer still sends is read and dropped until its end, a failed read,
// until or the executor's budget; only then is the socket closed and the
// close completed. A socket closed with input unread is answered with a TCP
// reset, and a reset can cost the peer what it had not read yet. abort ends a
// linger at once, and an aborted transport never lingers. A zero until is no
// linger, the default: the close is immediate. Call it from the owning task
// before the close; a deadline of another runtime is .Invalid_Config.
linger :: proc(s: ^Transport, until: async.Deadline) -> async.Error {
	if s == nil || s._self != s || s._executor == nil {
		return {kind = .Invalid_Config}
	}
	if !owns(s) {
		return {kind = .Wrong_Task}
	}
	if until != {} && until.epoch != s._executor._anchor.epoch {
		return {kind = .Invalid_Config}
	}
	if s._closed || s._lingering {
		return {kind = .Closed}
	}
	s._linger = until

	return {}
}

// What one drive of a closing transport's linger asks for.
@(private)
Linger_Step :: enum u8 {
	// The linger ended, or there is none: close the socket.
	Done,
	// Nothing to read yet: the read wait is armed.
	Waiting,
	// More may be there: run again.
	Yield,
}

// One step of the linger of a closing transport (see linger).
@(private)
linger_step :: proc(s: ^Transport) -> Linger_Step {
	if s._linger == {} || s._aborted || s._close.op == nil {
		return .Done
	}
	e := s._executor
	until := s._linger
	if budget := effective_budget(e); budget.epoch != 0 && budget.at < until.at {
		until = budget
	}
	if async.deadline_after(e._runtime, 0).at >= until.at {
		s._linger = {}
		return .Done
	}
	if !s._lingering {
		s._lingering = true
		if shutdown_write(s._socket).kind != .None {
			s._linger = {}
			return .Done
		}
	}
	// These reads consume the read readiness themselves.
	s._read_parked = false
	scratch: [4096]u8
	for _ in 0 ..< LINGER_ROUNDS {
		_, error := async.read(s._socket, scratch[:])
		#partial switch error.kind {
		case .None:
		case .Pending:
			return .Waiting
		case:
			// The peer's end, or a read that failed.
			s._linger = {}
			return .Done
		}
	}

	return .Yield
}

// Shuts the write side of the transport's socket: the peer reads what was sent,
// then the end, while this side can still read.
@(private)
shutdown_write :: proc(socket: async.Socket) -> async.Error {
	r := socket._runtime
	if r == nil {
		return {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, error := async.owned_socket_locked(socket, .Stream)
	if error.kind != .None {
		return error
	}
	if cause := net.shutdown(slot.socket, .Send); cause != nil {
		return {kind = .Network_Error, network_cause = cause}
	}

	return {}
}

// True once the bound transport has completed its close, or failed, and no
// deferred callback remains. Also answers in the task's on_done. Anywhere else
// outside the owning task this is a fault and false.
quiescent :: proc(e: ^Executor) -> bool {
	if !owns_executor(e) {
		if e != nil && e._self == e && retired(e) {
			return e._bound && e._active == nil && e._count == 0
		}
		raise(e, .Wrong_Owner)
		return false
	}

	return e._bound && e._active == nil && e._count == 0
}

// Replace the request cap only at an idle adapter boundary on its owning task.
// Zero clears this cap; it never clears the immutable init_executor budget.
// The caller must separately establish protocol/application quiescence: empty
// raw slots cannot prove that a TLS owner has no accepted operation of its own.
set_request_budget :: proc(e: ^Executor, budget: async.Deadline) -> async.Error {
	if e == nil || e._self != e {
		return {kind = .Invalid_Config}
	}
	if !owns_executor(e) {
		return {kind = .Wrong_Task}
	}
	if async.cancelled(e._task) {
		return {kind = .Cancelled}
	}
	if fault(e) != .None {
		return {kind = .Closed}
	}
	if e._driving || e._count != 0 {
		return {kind = .Task_Busy}
	}
	s := e._active
	if e._bound && s == nil {
		return {kind = .Closed}
	}

	if s != nil {
		if s._closing || s._closed {
			return {kind = .Closed}
		}
		// A completed slot is still borrowed until its callback is emitted.
		if s._read.op != nil || s._write.op != nil || s._close.op != nil {
			return {kind = .Task_Busy}
		}
	}

	now := async.deadline_after(e._runtime, 0)

	if (budget.epoch == 0 && budget.at != 0) ||
	   (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return {kind = .Invalid_Config}
	}

	// An expired old request can be replaced after drain; an expired lifetime
	// cannot. No accepted operation deadline or cancellation state is changed.
	if (e._budget.epoch != 0 && e._budget.at <= now.at) ||
	   (budget.epoch != 0 && budget.at <= now.at) {
		return {kind = .Timeout}
	}

	e._request_budget = budget

	return {}
}

@(private)
effective_budget :: proc(e: ^Executor) -> async.Deadline {
	budget := e._budget
	request := e._request_budget

	if request.epoch != 0 && (budget.epoch == 0 || request.at < budget.at) {
		budget = request
	}

	return budget
}

// Nonconsuming point-in-time queue observation on a live owner-task transport.
// This exposes no borrowed Socket or native descriptor. Establish protocol and
// operation idleness separately before using Empty to permit another exchange;
// bytes or closure can still arrive after the observation. No drive, wait,
// callback, allocation, deadline replacement or adapter mutation occurs here.
probe_stream :: proc(s: ^Transport) -> (async.Stream_Probe, async.Error) {
	if s == nil || s._self != s || s._executor == nil {
		return .Invalid, {kind = .Invalid_Config}
	}

	if !owns(s) {
		return .Invalid, {kind = .Wrong_Task}
	}

	if s._closing || s._closed {
		return .Invalid, {kind = .Closed}
	}

	return async.probe_stream(s._socket)
}
