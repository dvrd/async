package async

import rt "runtime"
import "base:intrinsics"
import "core:net"
import "core:time"

// Why the bridge failed its connection: a broken contract between the bridge
// and the protocol or host, never an I/O result.
Connection_Fault :: enum u8 {
	None,
	// schedule was called with the bounded deferred-callback queue full.
	Queue_Overflow,
	// schedule was called without a callback.
	Invalid_Callback,
	// The executor was used outside a callback of its owning task.
	Wrong_Owner,
	// connection_drive was called from a callback that connection_drive itself was running.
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
Connection_Executor :: struct {
	_self:                                            ^Connection_Executor,
	_runtime:                                         ^rt.Runtime,
	_task:                                            ^rt.Task,
	_fault:                                           Connection_Fault,
	_anchor:                                          rt.Deadline,
	_wall:                                            time.Time,
	_budget:                                          rt.Deadline,
	_request_budget:                                  rt.Deadline,
	_active:                                          ^Connection_Transport,
	// I/O before timers: an operation whose deadline passed still takes what
	// the socket holds (or takes) now, and times out only when it would wait.
	// Set for a TLS server's handshake, so a deadline that passed while the
	// task was not scheduled does not fail input that arrived in time.
	_input_first:                                     bool,
	_bound, _driving:                                 bool,
	_jobs:                                            [32]Connection_Job,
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

Connection_Transport :: struct {
	_self:                 ^Connection_Transport,
	_executor:             ^Connection_Executor,
	_socket:               rt.Socket,
	_read, _write, _close: Connection_Operation,
	_closing, _closed:     bool,
	close_error:           net.Network_Error,
	// The first runtime Error that core:net had no value for (a
	// Platform_Error, an allocator's error, a cause such as .Wrong_Task): the
	// operation saw
	// TCP_*_Error.Unknown or Close_Failed, and the Stream reports this instead.
	cause:                 rt.Error,
	// linger: the raw close reads out the peer's input until this deadline;
	// zero is none. _lingering once the write side is shut; _aborted by connection_abort,
	// which never lingers.
	_linger:               rt.Deadline,
	_lingering, _aborted:  bool,
	// Why the linger ended (Linger_End); None while it goes on, and when the
	// transport did not linger.
	linger_ended:          Linger_End,
	// The last recv of a read operation found the socket empty and armed its
	// read readiness, and no readiness has been consumed since without a recv
	// (see connection_progress).
	_read_parked:          bool,
	// A wait for the socket to become readable, without a read
	// (connection_wait_readable).
	_readable:             Connection_Readable_Wait,
}

// A wait for readability: done runs once, from a drive, with nil when the
// socket is readable (data, the peer's end or an error to read), or the
// read's error at deadline (TCP_Recv_Error.Timeout) or failure. It never
// carries bytes, and a read's zero count keeps its meaning of an end.
Connection_Readable_Wait :: struct {
	done:     proc(user: rawptr, error: net.Network_Error),
	user:     rawptr,
	// On the runtime's clock, as an operation's (connection_monotonic_deadline);
	// zero is none.
	deadline: i64,
	active:   bool,
	// A suspend's wait took the socket's readiness while this wait was
	// active (connection_suspend): the readable edge may be gone with it, so
	// the next drive ends the wait as readable instead of waiting for an edge
	// that may never come.
	taken:    bool,
}

// Waits, from the drives that follow, until the socket is readable or
// deadline (a zero Tick is none) passes, and then calls done. No read is
// made and no buffer is held. Operation_Pending while a wait or a read is
// already in progress.
connection_wait_readable :: proc(
	s: ^Connection_Transport,
	deadline: time.Tick,
	done: proc(user: rawptr, error: net.Network_Error),
	user: rawptr,
) -> net.Network_Error {
	if !connection_owns(s) {
		return net.Connection_Error.Invalid_Connection
	}

	if s._readable.active || s._read.op != nil {
		return net.Connection_Error.Operation_Pending
	}

	if s._closing || s._closed {
		return net.Connection_Error.Closed
	}

	sample := Connection_Clock_Sample {
		at = rt.deadline_after(s._executor._runtime, 0).at,
	}

	sample.tick = rt.clock_tick()
	s._readable = {
		done     = done,
		user     = user,
		deadline = connection_monotonic_deadline(s._executor, deadline, sample),
		active   = true,
	}

	return nil
}

// Ends a wait connection_wait_readable began, without calling its done.
connection_cancel_readable :: proc(s: ^Connection_Transport) {
	s._readable = {}
}

// From a drive: completes the readable wait when the socket is readable or
// its deadline passed.
connection_readable_progress :: proc(s: ^Connection_Transport) {
	wait := s._readable

	if !wait.active {
		return
	}

	error: net.Network_Error
	expired :=
		wait.deadline > 0 &&
		rt.deadline_after(s._executor._runtime, 0).at >= wait.deadline

	if expired {
		error = net.TCP_Recv_Error.Timeout
	} else if !wait.taken {
		ready := rt.wait_socket(s._socket, .Read, {})

		if ready == .Pending {
			return
		}

		if ready != nil {
			error = connection_translate(ready, false)
		}

		s._read_parked = false
	}

	s._readable = {}
	wait.done(wait.user, error)
}

// Ends a readable wait with error, from a drive: the wait for readiness
// failed (a cancelled task's wait, a socket gone), and asking again would
// only fail again, a drive and a yield each time.
connection_finish_readable :: proc(s: ^Connection_Transport, error: net.Network_Error) {
	wait := s._readable

	if !wait.active {
		return
	}

	s._readable = {}
	wait.done(wait.user, error)
}

// Lingering reads per drive before it yields to other tasks.
CONNECTION_LINGER_ROUNDS :: 16

// Sends per drive for one write operation the socket takes only in part,
// before the drive moves on (and the task yields to others).
CONNECTION_WRITE_ROUNDS :: 8

Connection_Job :: struct {
	callback: proc(_: rawptr),
	data:     rawptr,
}

Connection_Operation :: struct {
	op:       ^net.Async_Operation,
	buffer:   []u8,
	deadline: i64,
	count:    int,
	done:     bool,
	error:    net.Network_Error,
}

// Initialize the independent loop owner from its running task, then bind one
// stream. A failed bind leaves the stream and executor available to the caller.
connection_init_executor :: proc(
	e: ^Connection_Executor,
	r: ^rt.Runtime,
	task: ^rt.Task,
	budget: rt.Deadline = {},
) -> rt.Error {
	if e == nil || r == nil || task == nil {
		return General_Error.Invalid_Config
	}

	if e._self != nil {
		return General_Error.Already_Initialized
	}

	if !rt.is_current_task(task) || task.runtime != r {
		return .Wrong_Task
	}

	if task.on_cancel == nil {
		return General_Error.Invalid_Config
	}

	now := rt.deadline_after(r, 0)

	if (budget.epoch == 0 && budget.at != 0) { return General_Error.Invalid_Config }

	if (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return General_Error.Invalid_Config
	}

	if budget.epoch != 0 && budget.at <= now.at {
		return .Deadline_Exceeded
	}

	e^ = {
		_self    = e,
		_runtime = r,
		_task    = task,
		_anchor  = now,
		_wall    = rt.clock_wall(),
		_budget  = budget,
	}

	return {}
}

connection_init_transport :: proc(
	s: ^Connection_Transport,
	e: ^Connection_Executor,
	socket: rt.Socket,
) -> rt.Error {
	if s == nil || !connection_owns_executor(e) {
		return General_Error.Invalid_Config
	}

	if s._self != nil || e._bound {
		return General_Error.Already_Initialized
	}

	if error := rt.check_stream_owner(socket); error != nil {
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

connection_owns_executor :: proc(e: ^Connection_Executor) -> bool {
	return e != nil && e._self == e && rt.is_current_task(e._task)
}

// The first fault since connection_init_executor, or None. It is terminal: the next drive
// discards every deferred callback, closes the stream and returns Done, so the
// runtime retires that one task. No protocol callback runs after a fault, not
// even the TLS close callback; Task.on_done must free the connection's state by
// itself when this is not None. Callable from the owner and from on_done.
// For a TLS connection that means tls.server_async_abandon or tls.async_abandon
// before freeing it: they erase the keys and release the engine's buffers
// without the close that can no longer complete.
connection_fault :: proc(e: ^Connection_Executor) -> Connection_Fault {
	if e == nil {
		return .None
	}

	return intrinsics.atomic_load(&e._fault)
}

// True once the owning task has finished: in its on_done and afterwards. No
// connection is left to fail then, so a query from on_done is not a fault.
connection_retired :: proc(e: ^Connection_Executor) -> bool {
	state, error := rt.task_state(e._runtime, e._task)

	return error == .Not_Registered || state == .Done
}

// Records the first fault and makes the owner run again to act on it. A caller
// that is not the owner touches nothing else. An uninitialized executor has no
// connection to fail.
connection_raise :: proc(e: ^Connection_Executor, kind: Connection_Fault) {
	if e == nil || e._self != e || connection_retired(e) {
		return
	}

	if _, first := intrinsics.atomic_compare_exchange_strong(
		&e._fault,
		Connection_Fault.None,
		kind,
	);
	   first {
		rt.wake(e._runtime, e._task)
	}
}

connection_owns :: proc(s: ^Connection_Transport) -> bool {
	return s != nil && s._self == s && connection_owns_executor(s._executor)
}

connection_stream :: proc(s: ^Connection_Transport) -> net.Async_Connection {
	if !connection_owns(s) || connection_fault(s._executor) != .None {
		return {}
	}

	return { data = s, submit = connection_submit, cancel = connection_cancel }
}

// For the one TLS client/server bound to this transport. Its pump coalesces
// schedules; the bounded queue must not be used as a general application queue.
connection_executor :: proc(s: ^Connection_Executor) -> net.Async_Executor {
	if !connection_owns_executor(s) || connection_fault(s) != .None {
		return {}
	}

	return { data = s, schedule = connection_schedule }
}

// net.Async_Executor.schedule returns nothing, so a rejected callback is
// dropped and the fault recorded by connection_try_schedule fails the connection.
connection_schedule :: proc(p: rawptr, callback: proc(_: rawptr), data: rawptr) {
	_ = connection_try_schedule(cast(^Connection_Executor)p, callback, data)
}

// A rejection leaves the queue unchanged and, unless the connection had already
// failed, records the fault that fails it.
connection_try_schedule :: proc(
	s: ^Connection_Executor,
	callback: proc(_: rawptr),
	data: rawptr,
) -> rt.Error {
	if !connection_owns_executor(s) {
		connection_raise(s, .Wrong_Owner)
		return .Wrong_Task
	}

	if connection_fault(s) != .None {
		return .Handle_Closed
	}

	if callback == nil {
		connection_raise(s, .Invalid_Callback)
		return .Invalid_Task
	}

	if s._count == len(s._jobs) {
		connection_raise(s, .Queue_Overflow)
		return .Capacity
	}

	s._jobs[(s._head + s._count) % len(s._jobs)] = { callback, data }
	s._count += 1
	s.scheduled += 1

	return {}
}

// Export the effective lifetime/request cap as a wall-clock time, using the
// initialization clock pair, for calls that take one, such as a TLS handshake.
// Accepted operations retain their own monotonic cutoff if wall time moves.
// Outside the owning task this is a fault and the result is already expired.
connection_wall_budget :: proc(s: ^Connection_Executor) -> time.Time {
	if !connection_owns_executor(s) {
		connection_raise(s, .Wrong_Owner)
		return time.Time{ _nsec = 1 }
	}

	budget := connection_effective_budget(s)

	if budget.epoch == 0 {
		return {}
	}

	ns := i128(time.time_to_unix_nano(s._wall)) + i128(budget.at) - i128(s._anchor.at)

	return time.Time{ _nsec = i64(clamp(ns, i128(min(i64)), i128(max(i64)))) }
}

// The same cap as a monotonic tick, which is what net.async_read and
// net.async_write take. Zero when there is no budget. Outside the owning task
// this is a fault and the result is already expired.
connection_tick_budget :: proc(s: ^Connection_Executor) -> time.Tick {
	now := rt.clock_tick()

	if !connection_owns_executor(s) {
		connection_raise(s, .Wrong_Owner)
		return time.tick_add(now, -time.Nanosecond)
	}

	budget := connection_effective_budget(s)

	if budget.epoch == 0 {
		return {}
	}

	left := budget.at - rt.deadline_after(s._runtime, 0).at
	tick := time.tick_add(now, time.Duration(left))

	// Zero means no deadline: a budget that lands exactly there stays a deadline.
	return tick if tick != {} else time.Tick{ _nsec = 1 }
}

// The runtime clock and the tick clock read at one instant.
Connection_Clock_Sample :: struct {
	at:   i64,
	tick: time.Tick,
}

// Both clocks are monotonic and advance together, so a tick deadline passes
// through as the same distance from the sample: no wall clock is involved.
connection_monotonic_deadline :: proc(
	s: ^Connection_Executor,
	deadline: time.Tick,
	sample: Connection_Clock_Sample,
) -> i64 {
	at := i64(0)

	if deadline != {} {
		// Widened by hand: time.tick_diff would wrap for ticks far apart.
		ns := i128(sample.at) + i128(deadline._nsec) - i128(sample.tick._nsec)
		at = i64(clamp(ns, i128(1), i128(max(i64))))
	}

	budget := connection_effective_budget(s)

	if budget.epoch != 0 && (at == 0 || budget.at < at) {
		at = budget.at
	}

	return at
}

// Check after non-preemptible protocol work and before publishing success.
// A wall-clock TLS deadline cannot replace this retained monotonic budget.
connection_budget_error :: proc(s: ^Connection_Executor) -> net.Network_Error {
	if !connection_owns_executor(s) || connection_fault(s) != .None {
		return net.Connection_Error.Invalid_Connection
	}

	if rt.cancelled(s._task) {
		return net.Connection_Error.Cancelled
	}

	budget := connection_effective_budget(s)

	if budget.epoch != 0 && rt.deadline_after(s._runtime, 0).at >= budget.at {
		return net.TCP_Recv_Error.Timeout
	}

	return {}
}

connection_submit :: proc(
	p: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Tick,
) -> net.Network_Error {
	s := cast(^Connection_Transport)p

	if !connection_owns(s) || connection_fault(s._executor) != .None {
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

	channel: ^Connection_Operation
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

	sample := Connection_Clock_Sample {
		at = rt.deadline_after(s._executor._runtime, 0).at,
	}

	sample.tick = rt.clock_tick()
	channel^ = {
		op       = op,
		buffer   = buffer,
		deadline = connection_monotonic_deadline(s._executor, deadline, sample),
	}

	op.kind, op.pending, op.result = kind, true, {}
	op._owner, op._backend = s, channel
	if kind == .Close {
		s._closing = true
		connection_finish_pending(&s._read, net.Connection_Error.Closed)
		connection_finish_pending(&s._write, net.Connection_Error.Closed)
	}

	return {}
}

connection_cancel :: proc(p: rawptr, op: ^net.Async_Operation) -> net.Network_Error {
	s := cast(^Connection_Transport)p

	if !connection_owns(s) || connection_fault(s._executor) != .None {
		return net.Connection_Error.Invalid_Connection
	}

	if op == nil || !op.pending || op._owner != s || op.kind == .Close {
		return net.Connection_Error.Invalid_Operation
	}

	channel := &s._read if op.kind == .Read else &s._write

	if channel.op != op {
		return net.Connection_Error.Invalid_Operation
	}

	connection_finish_pending(channel, net.Connection_Error.Cancelled)

	return {}
}

connection_finish_pending :: proc(op: ^Connection_Operation, error: net.Network_Error) {
	if op.op != nil && !op.done {
		op.done = true
		op.error = error
	}
}

connection_emit :: proc(s: ^Connection_Executor, channel: ^Connection_Operation) {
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

connection_progress :: proc(s: ^Connection_Transport, channel: ^Connection_Operation, write: bool) {
	if channel.op == nil || channel.done {
		return
	}

	expired :=
		channel.deadline > 0 &&
		rt.deadline_after(s._executor._runtime, 0).at >= channel.deadline

	if expired && !s._executor._input_first {
		connection_finish_pending(channel, connection_timed_out(write))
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
		// _read_parked (connection_suspend does). So without a recorded edge another
		// recv would only find the socket empty again: this wait is the
		// check, a lock and no system call. Pending re-arms the read
		// interest; anything else (the edge, consumed now) is a recv.
		if rt.wait_socket(s._socket, .Read, {}) == .Pending {
			if expired {
				connection_finish_pending(channel, connection_timed_out(write))
			}

			return
		}

		s._read_parked = false
	}

	// A write the socket takes only in part is offered the rest again at once,
	// up to CONNECTION_WRITE_ROUNDS times, rather than once per drive.
	for _ in 0 ..< (CONNECTION_WRITE_ROUNDS if write else 1) {
		n: int
		error: rt.Error

		if write {
			s._executor.writes += 1
			n, error = rt.write(s._socket, channel.buffer[channel.count:])
		} else {
			s._executor.reads += 1
			n, error = rt.read(s._socket, channel.buffer)
		}

		if n < 0 || n > len(channel.buffer) - channel.count {
			connection_finish_pending(channel, net.Connection_Error.Invalid_Count)
			return
		}

		if write && error == nil && n > 0 && n < len(channel.buffer) - channel.count {
			s._executor.partial_writes += 1
		}

		channel.count += n

		if error == .Pending {
			if write {
				s._executor.write_waits += 1
			} else {
				s._executor.read_waits += 1
				s._read_parked = true
			}

			if expired {
				// Past its deadline (_input_first): nothing more is waited for.
				connection_finish_pending(channel, connection_timed_out(write))
			}

			return
		}

		if error != nil {
			connection_finish_pending(channel, connection_translate_kept(s, error, write))
			return
		}

		if !write || channel.count == len(channel.buffer) {
			channel.done = true
			return
		}
	}
}

// connection_translate, keeping the runtime Error in s.cause when core:net cannot carry
// it (the first one wins).
connection_translate_kept :: proc(
	s: ^Connection_Transport,
	error: rt.Error,
	write: bool,
) -> net.Network_Error {
	result := connection_translate(error, write)
	#partial switch cause in result {
	case net.TCP_Send_Error:
		if cause == .Unknown {
			connection_keep_cause(s, error)
		}
	case net.TCP_Recv_Error:
		if cause == .Unknown {
			connection_keep_cause(s, error)
		}
	}

	return result
}

connection_keep_cause :: proc(s: ^Connection_Transport, error: rt.Error) {
	if s.cause == nil {
		s.cause = error
	}
}

connection_translate :: proc(error: rt.Error, write: bool) -> net.Network_Error {
	switch error {
	case nil:
		return nil
	case .EOF:
		return net.Connection_Error.Peer_Closed
	case .Handle_Closed:
		return net.Connection_Error.Closed
	case .Deadline_Exceeded:
		return connection_timed_out(write)
	case .Host_Cancelled:
		return net.Connection_Error.Cancelled
	case net.Connection_Error.No_Progress:
		return net.Connection_Error.No_Progress
	case:
		// Keep what the socket reported when the runtime recorded it.
		#partial switch cause in error {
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
		case net.Shutdown_Error:
			return cause
		case net.Connection_Error:
			return cause
		}

		if write {
			return net.TCP_Send_Error.Unknown
		}

		return net.TCP_Recv_Error.Unknown
	}
}

// net has no timeout of its own for a connection: an expired operation reports
// the timeout of the socket call it stands for, as core:net's transports do.
connection_timed_out :: proc(write: bool) -> net.Network_Error {
	if write {
		return net.TCP_Send_Error.Timeout
	}

	return net.TCP_Recv_Error.Timeout
}

// Run once per owner resume. Only entry-queued callbacks run; notifications and
// schedules produced here remain deferred to the next resume. Protocol code must
// keep calling connection_drive until its explicit TLS close callback, then retire the Task.
//
// A contract violation fails this connection instead of the process: connection_drive
// stops running callbacks and returns Done (see connection_fault). Return that result from
// the task's resume and on_cancel so the runtime retires the task.
connection_drive :: proc(e: ^Connection_Executor) -> rt.Resume_Result {
	if !connection_owns_executor(e) {
		// Nothing of this executor may be touched here. The calling callback is
		// retired; the owner, if there is one, fails on its own next resume.
		connection_raise(e, .Wrong_Owner)
		return .Done
	}

	if e._driving {
		// The outer drive observes the fault when this callback returns.
		connection_raise(e, .Reentrant_Drive)
		return .Yield
	}

	if connection_fault(e) != .None {
		return connection_fail(e)
	}

	e._driving = true
	defer {
		e._driving = false
	}

	e.resumes += 1
	jobs := e._count
	s := e._active

	if s != nil {
		connection_readable_progress(s)
		read_ready := s._read.op != nil && s._read.done
		write_ready := s._write.op != nil && s._write.done

		if read_ready {
			connection_emit(e, &s._read)
		}

		if write_ready && connection_fault(e) == .None {
			connection_emit(e, &s._write)
		}
	}

	for _ in 0 ..< jobs {
		if connection_fault(e) != .None {
			break
		}

		job := e._jobs[e._head]
		e._jobs[e._head] = {}
		e._head = (e._head + 1) % len(e._jobs)
		e._count -= 1
		job.callback(job.data)
	}

	// A callback above broke the contract, or another thread did meanwhile.
	if connection_fault(e) != .None {
		return connection_fail(e)
	}

	lingered := Connection_Linger_Step.Done

	if s != nil {
		connection_progress(s, &s._read, false)
		connection_progress(s, &s._write, true)

		if s._closing && !s._closed {
			lingered = connection_linger_step(s)
		}

		if s._closing && !s._closed && lingered == .Done {
			error := rt.close(s._socket)

			if error != nil && error != .Handle_Closed {
				s.close_error = net.Connection_Error.Close_Failed
				connection_keep_cause(s, error)
			}

			s._closed = true
		}

		if s._close.op != nil && s._closed && s._read.op == nil && s._write.op == nil {
			// Another thread may have raised a fault since the check above.
			if connection_fault(e) != .None {
				return connection_fail(e)
			}

			if s._close.done && e._count == 0 {
				// Raw close is the last use of Transport. The callback may free it and
				// schedule final protocol work on the independent Executor.
				e._active = nil
				connection_emit(e, &s._close)
				s = nil
			} else {
				s._close.done = true
				s._close.error = s.close_error
			}
		}
	}

	if connection_local_work(e) {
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

		if budget := connection_effective_budget(e); budget.epoch != 0 && budget.at < until.at {
			until = budget
		}

		if rt.sleep_until_earlier(e._runtime, until) != .Pending {
			return .Yield
		}

		return .Waiting
	}

	return connection_suspend(s)
}

// Owner only. Terminal teardown after a fault: protocol state can no longer be
// trusted to make progress, so nothing is delivered to it. Accepted operations
// and deferred callbacks are dropped and the stream is closed now.
connection_fail :: proc(e: ^Connection_Executor) -> rt.Resume_Result {
	e._jobs = {}
	e._head, e._count = 0, 0

	if s := e._active; s != nil {
		if !s._closed {
			if error := rt.close(s._socket); error != nil && error != .Handle_Closed {
				s.close_error = net.Connection_Error.Close_Failed
				connection_keep_cause(s, error)
			}
		}

		s._closing, s._closed = true, true
		s._read, s._write, s._close = {}, {}, {}
		e._active = nil
	}

	return .Done
}

connection_local_work :: proc(e: ^Connection_Executor) -> bool {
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

connection_suspend :: proc(s: ^Connection_Transport) -> rt.Resume_Result {
	// A readability wait is a read interest too: a write blocked meanwhile
	// must not hide the peer's next record.
	read := (s._read.op != nil && !s._read.done) || s._readable.active
	write := s._write.op != nil && !s._write.done

	if !read && !write {
		return .Waiting
	}

	deadline := i64(0)

	if s._read.op != nil && !s._read.done {
		deadline = s._read.deadline
	}

	if s._readable.active && s._readable.deadline > 0 &&
	   (deadline == 0 || s._readable.deadline < deadline) {
		deadline = s._readable.deadline
	}

	if write && s._write.deadline > 0 && (deadline == 0 || s._write.deadline < deadline) {
		deadline = s._write.deadline
	}

	// One earliest wake only. Individual operation deadlines are checked by
	// progress, so the earlier direction never expires the other operation.
	error := rt.wait_stream(s._socket, read, write)

	if error == nil {
		// The readiness it consumed may be the read's: the next drive tries
		// recv again rather than waiting for an edge already taken, and a
		// readable wait ends as readable (a read that finds nothing waits
		// again).
		s._read_parked = false

		if s._readable.active {
			s._readable.taken = true
		}

		s._executor.queue_hops += 1
		return .Yield
	}

	if error != .Pending {
		connection_finish_pending(&s._read, connection_translate_kept(s, error, false))
		connection_finish_pending(&s._write, connection_translate_kept(s, error, true))
		connection_finish_readable(s, connection_translate_kept(s, error, false))
		return .Yield
	}

	if deadline > 0 {
		error = rt.sleep_until_earlier(
			s._executor._runtime,
			{ epoch = s._executor._anchor.epoch, at = deadline },
		)
		if error != .Pending {
			return .Yield
		}
	}

	return .Waiting
}

// The owner's on_cancel initiates TLS close, calls connection_abort and keeps driving its
// deferred protocol/transport callbacks until close completion. No IO is replayed.
// Outside the owning task this is a fault and changes nothing else.
connection_abort :: proc(e: ^Connection_Executor) {
	if !connection_owns_executor(e) {
		connection_raise(e, .Wrong_Owner)
		return
	}

	s := e._active

	if s == nil {
		return
	}

	s._closing, s._aborted = true, true
	connection_finish_pending(&s._read, net.Connection_Error.Cancelled)
	connection_finish_pending(&s._write, net.Connection_Error.Cancelled)
}

// Makes the transport's raw close linger. Once the protocol's Close operation
// reaches the transport (a TLS engine submits it after its close_notify), the
// write side is shut, so the peer reads everything sent and then the end, and
// what the peer still sends is read and dropped until its end, a failed read,
// until or the executor's budget; only then is the socket closed and the
// close completed. A socket closed with input unread is answered with a TCP
// reset, and a reset can cost the peer what it had not read yet. connection_abort ends a
// linger at once, and an aborted transport never lingers. A zero until is no
// linger, the default: the close is immediate. Call it from the owning task
// before the close; a deadline of another runtime is .Invalid_Config.
connection_linger :: proc(s: ^Connection_Transport, until: rt.Deadline) -> rt.Error {
	if s == nil || s._self != s || s._executor == nil {
		return General_Error.Invalid_Config
	}

	if !connection_owns(s) {
		return .Wrong_Task
	}

	if until != {} && until.epoch != s._executor._anchor.epoch {
		return General_Error.Invalid_Config
	}

	if s._closed || s._lingering {
		return .Handle_Closed
	}

	s._linger = until

	return {}
}

// What one drive of a closing transport's linger asks for.
Connection_Linger_Step :: enum u8 {
	// The linger ended, or there is none: close the socket.
	Done,
	// Nothing to read yet: the read wait is armed.
	Waiting,
	// More may be there: run again.
	Yield,
}

// One step of the linger of a closing transport (see connection_linger).
connection_linger_step :: proc(s: ^Connection_Transport) -> Connection_Linger_Step {
	if s._linger == {} || s._aborted || s._close.op == nil {
		return .Done
	}

	e := s._executor
	until := s._linger

	if budget := connection_effective_budget(e); budget.epoch != 0 && budget.at < until.at {
		until = budget
	}

	if rt.deadline_after(e._runtime, 0).at >= until.at {
		s._linger = {}
		s.linger_ended = .Deadline
		return .Done
	}

	if !s._lingering {
		s._lingering = true
		if connection_shutdown_write(s._socket) != nil {
			s._linger = {}
			return .Done
		}
	}

	// These reads consume the read readiness themselves.
	s._read_parked = false
	scratch: [4096]u8
	for _ in 0 ..< CONNECTION_LINGER_ROUNDS {
		_, error := rt.read(s._socket, scratch[:])

		switch error {
		case nil:
		case .Pending:
			return .Waiting
		case:
			s._linger = {}
			s.linger_ended = linger_end_of_read(error)
			return .Done
		}
	}

	return .Yield
}

// Shuts the write side of the transport's socket: the peer reads what was sent,
// then the end, while this side can still read.
connection_shutdown_write :: proc(socket: rt.Socket) -> rt.Error {
	return rt.shutdown_write(socket)
}

// True once the bound transport has completed its close, or failed, and no
// deferred callback remains. Also answers in the task's on_done. Anywhere else
// outside the owning task this is a fault and false.
connection_quiescent :: proc(e: ^Connection_Executor) -> bool {
	if !connection_owns_executor(e) {
		if e != nil && e._self == e && connection_retired(e) {
			return e._bound && e._active == nil && e._count == 0
		}

		connection_raise(e, .Wrong_Owner)
		return false
	}

	return e._bound && e._active == nil && e._count == 0
}

// Replace the request cap only at an idle adapter boundary on its owning task.
// Zero clears this cap; it never clears the immutable connection_init_executor budget.
// The caller must separately establish protocol/application quiescence: empty
// raw slots cannot prove that a TLS owner has no accepted operation of its own.
connection_set_request_budget :: proc(e: ^Connection_Executor, budget: rt.Deadline) -> rt.Error {
	if e == nil || e._self != e {
		return General_Error.Invalid_Config
	}

	if !connection_owns_executor(e) {
		return .Wrong_Task
	}

	if rt.cancelled(e._task) {
		return .Host_Cancelled
	}

	if connection_fault(e) != .None {
		return .Handle_Closed
	}

	if e._driving || e._count != 0 {
		return .Task_Busy
	}

	s := e._active

	if e._bound && s == nil {
		return .Handle_Closed
	}

	if s != nil {
		if s._closing || s._closed {
			return .Handle_Closed
		}

		// A completed slot is still borrowed until its callback is emitted.
		if s._read.op != nil || s._write.op != nil || s._close.op != nil {
			return .Task_Busy
		}
	}

	now := rt.deadline_after(e._runtime, 0)

	if (budget.epoch == 0 && budget.at != 0) { return General_Error.Invalid_Config }

	if (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return General_Error.Invalid_Config
	}

	// An expired old request can be replaced after drain; an expired lifetime
	// cannot. No accepted operation deadline or cancellation state is changed.
	if (e._budget.epoch != 0 && e._budget.at <= now.at) { return .Deadline_Exceeded }
	if (budget.epoch != 0 && budget.at <= now.at) { return .Deadline_Exceeded }

	e._request_budget = budget

	return {}
}

connection_effective_budget :: proc(e: ^Connection_Executor) -> rt.Deadline {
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
connection_probe_stream :: proc(s: ^Connection_Transport) -> (rt.Stream_Probe, rt.Error) {
	if s == nil || s._self != s || s._executor == nil {
		return .Invalid, General_Error.Invalid_Config
	}

	if !connection_owns(s) {
		return .Invalid, .Wrong_Task
	}

	if s._closing || s._closed {
		return .Invalid, .Handle_Closed
	}

	return rt.probe_stream(s._socket)
}
