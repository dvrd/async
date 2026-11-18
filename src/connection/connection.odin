package connection

import async ".."
import "core:net"
import "core:sync"
import "core:time"

// The executor and Task survive until Task.on_done. The independent transport
// may be released by the raw close callback; active is cleared before that call.
Executor :: struct {
	_self:                                            ^Executor,
	_runtime:                                         ^async.Runtime,
	_task:                                            ^async.Task,
	_thread:                                          int,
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
}

Transport :: struct {
	_self:                 ^Transport,
	_executor:             ^Executor,
	_socket:               async.Socket,
	_read, _write, _close: Operation,
	_closing, _closed:     bool,
	close_error:           net.Connection_Error,
}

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
	error:    net.Connection_Error,
}

// Initialize the independent loop owner from its running task, then bind one
// stream. A failed bind leaves the stream and executor available to the caller.
init_executor :: proc(e: ^Executor, r: ^async.Runtime, task: ^async.Task, budget: async.Deadline = {}) -> async.Error {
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

	if (budget.epoch == 0 && budget.at != 0) || (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return {kind = .Invalid_Config}
	}

	if budget.epoch != 0 && budget.at <= now.at {
		return {kind = .Timeout}
	}
	id, error := async.pin_current_task()
	if error.kind != .None {
		return error
	}
	e^ = {
		_self    = e,
		_runtime = r,
		_task    = task,
		_thread  = id,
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
	return e != nil && e._self == e && async.is_current_task(e._task) && sync.current_thread_id() == e._thread
}

@(private)
owns :: proc(s: ^Transport) -> bool {
	return s != nil && s._self == s && owns_executor(s._executor)
}

stream :: proc(s: ^Transport) -> net.Async_Connection {
	if !owns(s) {
		return {}
	}

	return {data = s, submit = submit, cancel = cancel}
}

// For the one TLS client/server bound to this transport. Its pump coalesces
// schedules; the bounded queue must not be used as a general application queue.
executor :: proc(s: ^Executor) -> net.Async_Executor {
	if !owns_executor(s) {
		return {}
	}

	return {data = s, schedule = schedule}
}

@(private)
schedule :: proc(p: rawptr, callback: proc(_: rawptr), data: rawptr) {
	s := cast(^Executor)p
	assert(owns_executor(s) && callback != nil)
	assert(s._count < len(s._jobs), "protocol exceeded bounded deferred callback contract")
	s._jobs[(s._head + s._count) % len(s._jobs)] = {callback, data}
	s._count += 1
	s.scheduled += 1
}

// Export the effective lifetime/request cap using the initialization clock pair.
// Accepted operations retain their own monotonic cutoff if wall time moves.
wall_budget :: proc(s: ^Executor) -> time.Time {
	assert(owns_executor(s))
	budget := effective_budget(s)
	if budget.epoch == 0 {
		return {}
	}
	ns := i128(time.time_to_unix_nano(s._wall)) + i128(budget.at) - i128(s._anchor.at)

	return time.Time{_nsec = i64(clamp(ns, i128(min(i64)), i128(max(i64))))}
}

@(private)
Clock_Sample :: struct {
	at:   i64,
	wall: time.Time,
}

@(private)
monotonic_deadline :: proc(s: ^Executor, wall: time.Time, sample: Clock_Sample) -> i64 {
	at := i64(0)

	if wall != (time.Time{}) {
		ns := i128(sample.at) + i128(time.time_to_unix_nano(wall)) - i128(time.time_to_unix_nano(sample.wall))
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
budget_error :: proc(s: ^Executor) -> net.Connection_Error {
	if !owns_executor(s) {
		return {kind = .Invalid_Connection}
	}
	if async.cancelled(s._task) {
		return {kind = .Cancelled}
	}
	budget := effective_budget(s)

	if budget.epoch != 0 && async.deadline_after(s._runtime, 0).at >= budget.at {
		return {kind = .Timeout}
	}

	return {}
}

@(private)
submit :: proc(
	p: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Time,
) -> net.Connection_Error {
	s := cast(^Transport)p
	if !owns(s) {
		return {kind = .Invalid_Connection}
	}
	if op == nil || op.callback == nil {
		return {kind = .Invalid_Operation}
	}
	if op.pending {
		return {kind = .Operation_Pending}
	}
	if kind != .Close && (s._closing || s._closed) {
		return {kind = .Closed}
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
		return {kind = .Invalid_Operation}
	}
	if channel.op != nil {
		return {kind = .Operation_Pending}
	}
	sample := Clock_Sample {
		at = async.deadline_after(s._executor._runtime, 0).at,
	}
	sample.wall = time.now()
	channel^ = {
		op       = op,
		buffer   = buffer,
		deadline = monotonic_deadline(s._executor, deadline, sample),
	}
	op.kind, op.pending, op.result = kind, true, {}
	op._owner, op._backend = s, channel
	if kind == .Close {
		s._closing = true
		finish_pending(&s._read, {kind = .Closed})
		finish_pending(&s._write, {kind = .Closed})
	}
	return {}
}

@(private)
cancel :: proc(p: rawptr, op: ^net.Async_Operation) -> net.Connection_Error {
	s := cast(^Transport)p
	if !owns(s) {
		return {kind = .Invalid_Connection}
	}

	if op == nil || !op.pending || op._owner != s || op.kind == .Close {
		return {kind = .Invalid_Operation}
	}

	channel := &s._read if op.kind == .Read else &s._write
	if channel.op != op {
		return {kind = .Invalid_Operation}
	}
	finish_pending(channel, {kind = .Cancelled})

	return {}
}

@(private)
finish_pending :: proc(op: ^Operation, error: net.Connection_Error) {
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

	if channel.deadline > 0 && async.deadline_after(s._executor._runtime, 0).at >= channel.deadline {
		finish_pending(channel, {kind = .Timeout})
		return
	}

	if len(channel.buffer) == channel.count {
		channel.done = true
		return
	}

	n: int
	error: async.Error

	if write {
		n, error = async.write(s._socket, channel.buffer[channel.count:])
	} else {
		n, error = async.read(s._socket, channel.buffer)
	}

	if n < 0 || n > len(channel.buffer) - channel.count {
		finish_pending(channel, {kind = .Invalid_Count})
		return
	}

	if write && error.kind == .None && n > 0 && n < len(channel.buffer) - channel.count {
		s._executor.partial_writes += 1
	}

	channel.count += n

	if error.kind == .Pending {
		if write {
			s._executor.write_waits += 1
		}

		return
	}

	if error.kind != .None {
		finish_pending(channel, translate(error, write))
		return
	}

	if !write || channel.count == len(channel.buffer) {
		channel.done = true
	}
}

@(private)
translate :: proc(error: async.Error, write: bool) -> net.Connection_Error {
	#partial switch error.kind {
	case .None:
		return {}
	case .Peer_Closed:
		return {kind = .Peer_Closed}
	case .Closed:
		return {kind = .Closed}
	case .Timeout:
		return {kind = .Timeout}
	case .Cancelled:
		return {kind = .Cancelled}
	case .No_Progress:
		return {kind = .No_Progress}
	case:
		return {kind = .Write_Failed if write else .Read_Failed}
	}
}

// Run once per owner resume. Only entry-queued callbacks run; notifications and
// schedules produced here remain deferred to the next resume. Protocol code must
// keep calling drive until its explicit TLS close callback, then retire the Task.
drive :: proc(e: ^Executor) -> async.Resume_Result {
	assert(owns_executor(e) && !e._driving)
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
		if write_ready {
			emit(e, &s._write)
		}
	}

	for _ in 0 ..< jobs {
		job := e._jobs[e._head]
		e._jobs[e._head] = {}
		e._head = (e._head + 1) % len(e._jobs)
		e._count -= 1
		job.callback(job.data)
	}

	if s != nil {
		progress(s, &s._read, false)
		progress(s, &s._write, true)

		if s._closing && !s._closed {
			error := async.close(s._socket)

			if error.kind != .None && error.kind != .Closed {
				s.close_error = {
					kind = .Close_Failed,
				}
			}

			s._closed = true
		}

		if s._close.op != nil && s._closed && s._read.op == nil && s._write.op == nil {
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

	return suspend(s)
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
		s._executor.queue_hops += 1
		return .Yield
	}

	if error.kind != .Pending {
		finish_pending(&s._read, translate(error, false))
		finish_pending(&s._write, translate(error, true))
		return .Yield
	}

	if deadline > 0 {
		error = async.sleep_until_earlier(s._executor._runtime, {epoch = s._executor._anchor.epoch, at = deadline})
		if error.kind != .Pending {
			return .Yield
		}
	}

	return .Waiting
}

// The owner's on_cancel initiates TLS close, calls abort and keeps driving its
// deferred protocol/transport callbacks until close completion. No IO is replayed.
abort :: proc(e: ^Executor) {
	assert(owns_executor(e))
	s := e._active
	if s == nil {
		return
	}
	s._closing = true
	finish_pending(&s._read, {kind = .Cancelled})
	finish_pending(&s._write, {kind = .Cancelled})
}

quiescent :: proc(e: ^Executor) -> bool {
	assert(owns_executor(e))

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

	if (budget.epoch == 0 && budget.at != 0) || (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return {kind = .Invalid_Config}
	}

	// An expired old request can be replaced after drain; an expired lifetime
	// cannot. No accepted operation deadline or cancellation state is changed.
	if (e._budget.epoch != 0 && e._budget.at <= now.at) || (budget.epoch != 0 && budget.at <= now.at) {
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

// Nonconsuming point-in-time queue observation on a live owner-thread transport.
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
