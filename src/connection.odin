package async

import rt "runtime"
import "base:intrinsics"
import "core:net"
import "core:time"

Connection_Fault :: enum u8 {
	None,
	Queue_Overflow,
	Invalid_Callback,
	Wrong_Owner,
	Reentrant_Drive,
}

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
	_input_first:                                     bool,
	_bound, _driving:                                 bool,
	_jobs:                                            [32]Connection_Job,
	_head, _count:                                    int,
	callbacks, scheduled, queue_hops, resumes:        u64,
	read_callbacks, write_callbacks, close_callbacks: u64,
	write_waits:                                      u64,
	partial_writes:                                   u64,
	reads, read_waits:                                u64,
	writes:                                           u64,
}

Connection_Transport :: struct {
	_self:                 ^Connection_Transport,
	_executor:             ^Connection_Executor,
	_socket:               rt.Socket,
	_read, _write, _close: Connection_Operation,
	_closing, _closed:     bool,
	close_error:           net.Network_Error,
	cause:                 rt.Error,
	_linger:               rt.Deadline,
	_lingering, _aborted:  bool,
	linger_ended:          Linger_End,
	_read_parked:          bool,
	_wants_room:           bool,
	_readable:             Connection_Readable_Wait,
	received, sent:        int,
}

Connection_Readable_Wait :: struct {
	done:     proc(user: rawptr, error: net.Network_Error),
	user:     rawptr,
	deadline: i64,
	active:   bool,
	taken:    bool,
}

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

	sample: Connection_Clock_Sample
	sample.at, sample.tick = rt.operation_clock(s._executor._runtime)
	s._readable = {
		done     = done,
		user     = user,
		deadline = connection_monotonic_deadline(s._executor, deadline, sample),
		active   = true,
	}

	return nil
}

connection_cancel_readable :: proc(s: ^Connection_Transport) {
	s._readable = {}
}

connection_readable_progress :: proc(s: ^Connection_Transport) {
	wait := s._readable

	if !wait.active {
		return
	}

	error: net.Network_Error
	expired :=
		wait.deadline > 0 &&
		rt.operation_now(s._executor._runtime) >= wait.deadline

	if expired {
		error = net.TCP_Recv_Error.Timeout
	} else if !wait.taken {
		ready := rt.wait_socket(s._socket, .Read, {})

		if rt.is_error(ready, .Pending) {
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

connection_finish_readable :: proc(s: ^Connection_Transport, error: net.Network_Error) {
	wait := s._readable

	if !wait.active {
		return
	}

	s._readable = {}
	wait.done(wait.user, error)
}

CONNECTION_LINGER_ROUNDS :: 16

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

connection_fault :: proc(e: ^Connection_Executor) -> Connection_Fault {
	if e == nil {
		return .None
	}

	return intrinsics.atomic_load(&e._fault)
}

connection_retired :: proc(e: ^Connection_Executor) -> bool {
	state, error := rt.task_state(e._runtime, e._task)

	return error == .Not_Registered || state == .Done
}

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

connection_executor :: proc(s: ^Connection_Executor) -> net.Async_Executor {
	if !connection_owns_executor(s) || connection_fault(s) != .None {
		return {}
	}

	return { data = s, schedule = connection_schedule }
}

connection_schedule :: proc(p: rawptr, callback: proc(_: rawptr), data: rawptr) {
	_ = connection_try_schedule(cast(^Connection_Executor)p, callback, data)
}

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

connection_tick_budget :: proc(s: ^Connection_Executor) -> time.Tick {
	if !connection_owns_executor(s) {
		connection_raise(s, .Wrong_Owner)
		return time.tick_add(rt.clock_tick(), -time.Nanosecond)
	}

	budget := connection_effective_budget(s)

	if budget.epoch == 0 {
		return {}
	}

	at, now := rt.operation_clock(s._runtime)
	left := budget.at - at
	tick := time.tick_add(now, time.Duration(left))

	return tick if tick != {} else time.Tick{ _nsec = 1 }
}

Connection_Clock_Sample :: struct {
	at:   i64,
	tick: time.Tick,
}

connection_monotonic_deadline :: proc(
	s: ^Connection_Executor,
	deadline: time.Tick,
	sample: Connection_Clock_Sample,
) -> i64 {
	at := i64(0)

	if deadline != {} {
		ns := i128(sample.at) + i128(deadline._nsec) - i128(sample.tick._nsec)
		at = i64(clamp(ns, i128(1), i128(max(i64))))
	}

	budget := connection_effective_budget(s)

	if budget.epoch != 0 && (at == 0 || budget.at < at) {
		at = budget.at
	}

	return at
}

connection_budget_error :: proc(s: ^Connection_Executor) -> net.Network_Error {
	if !connection_owns_executor(s) || connection_fault(s) != .None {
		return net.Connection_Error.Invalid_Connection
	}

	if rt.cancelled(s._task) {
		return net.Connection_Error.Cancelled
	}

	budget := connection_effective_budget(s)

	if budget.epoch != 0 && rt.operation_now(s._runtime) >= budget.at {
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

	sample: Connection_Clock_Sample
	sample.at, sample.tick = rt.operation_clock(s._executor._runtime)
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

	callback(op)
}

connection_progress :: proc(s: ^Connection_Transport, channel: ^Connection_Operation, write: bool) {
	if channel.op == nil || channel.done {
		return
	}

	expired :=
		channel.deadline > 0 &&
		rt.operation_now(s._executor._runtime) >= channel.deadline

	if expired && !s._executor._input_first {
		connection_finish_pending(channel, connection_timed_out(write))
		return
	}

	if len(channel.buffer) == channel.count {
		channel.done = true
		return
	}

	if !write && s._read_parked {
		if rt.is_error(rt.wait_socket(s._socket, .Read, {}), .Pending) {
			if expired {
				connection_finish_pending(channel, connection_timed_out(write))
			}

			return
		}

		s._read_parked = false
	}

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

		if write {
			s.sent += n
		} else {
			s.received += n
		}

		if rt.is_error(error, .Pending) {
			if write {
				s._executor.write_waits += 1
			} else {
				s._executor.read_waits += 1
				s._read_parked = true
			}

			if expired {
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

connection_timed_out :: proc(write: bool) -> net.Network_Error {
	if write {
		return net.TCP_Send_Error.Timeout
	}

	return net.TCP_Recv_Error.Timeout
}

connection_drive :: proc(e: ^Connection_Executor) -> rt.Resume_Result {
	if !connection_owns_executor(e) {
		connection_raise(e, .Wrong_Owner)
		return .Done
	}

	if e._driving {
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
			if connection_fault(e) != .None {
				return connection_fail(e)
			}

			if s._close.done && e._count == 0 {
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

	error := rt.wait_stream(s._socket, read, write || s._wants_room)

	if error == nil {
		s._read_parked = false

		if s._readable.active {
			s._readable.taken = true
		}

		s._executor.queue_hops += 1
		return .Yield
	}

	if !rt.is_error(error, .Pending) {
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
		if !rt.is_error(error, .Pending) {
			return .Yield
		}
	}

	return .Waiting
}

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

Connection_Linger_Step :: enum u8 {
	Done,
	Waiting,
	Yield,
}

connection_linger_step :: proc(s: ^Connection_Transport) -> Connection_Linger_Step {
	if s._linger == {} || s._aborted || s._close.op == nil {
		return .Done
	}

	e := s._executor
	until := s._linger

	if budget := connection_effective_budget(e); budget.epoch != 0 && budget.at < until.at {
		until = budget
	}

	if rt.operation_now(e._runtime) >= until.at {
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

connection_shutdown_write :: proc(socket: rt.Socket) -> rt.Error {
	return rt.shutdown_write(socket)
}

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

		if s._read.op != nil || s._write.op != nil || s._close.op != nil {
			return .Task_Busy
		}
	}

	now := rt.deadline_after(e._runtime, 0)

	if (budget.epoch == 0 && budget.at != 0) { return General_Error.Invalid_Config }

	if (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return General_Error.Invalid_Config
	}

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
