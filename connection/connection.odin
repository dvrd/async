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
init_executor :: proc(
	e: ^Executor,
	r: ^async.Runtime,
	task: ^async.Task,
	budget: async.Deadline = {},
) -> async.Error {
	if e == nil || r == nil || task == nil do return {kind = .Invalid_Config}
	if e._self != nil do return {kind = .Already_Initialized}
	if !async.is_current_task(task) || task.runtime != r do return {kind = .Wrong_Task}
	if task.on_cancel == nil do return {kind = .Invalid_Config}
	now := async.deadline_after(r, 0)
	if (budget.epoch == 0 && budget.at != 0) ||
	   (budget.epoch != 0 && (budget.epoch != now.epoch || budget.at <= 0)) {
		return {kind = .Invalid_Config}
	}
	if budget.epoch != 0 && budget.at <= now.at do return {kind = .Timeout}
	id, error := async.pin_current_task()
	if error.kind != .None do return error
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
	if s == nil || !owns_executor(e) do return {kind = .Invalid_Config}
	if s._self != nil || e._bound do return {kind = .Already_Initialized}
	if error := async.check_stream_owner(socket); error.kind != .None do return error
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
	return(
		e != nil &&
		e._self == e &&
		async.is_current_task(e._task) &&
		sync.current_thread_id() == e._thread \
	)
}

@(private)
owns :: proc(s: ^Transport) -> bool {
	return s != nil && s._self == s && owns_executor(s._executor)
}

stream :: proc(s: ^Transport) -> net.Async_Connection {
	if !owns(s) do return {}
	return {data = s, submit = submit, cancel = cancel}
}

// For the one TLS client/server bound to this transport. Its pump coalesces
// schedules; the bounded queue must not be used as a general application queue.
executor :: proc(s: ^Executor) -> net.Async_Executor {
	if !owns_executor(s) do return {}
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
	if budget.epoch == 0 do return {}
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
		ns :=
			i128(sample.at) +
			i128(time.time_to_unix_nano(wall)) -
			i128(time.time_to_unix_nano(sample.wall))
		at = i64(clamp(ns, i128(1), i128(max(i64))))
	}
	budget := effective_budget(s)
	if budget.epoch != 0 && (at == 0 || budget.at < at) do at = budget.at
	return at
}

// Check after non-preemptible protocol work and before publishing success.
// A wall-clock TLS deadline cannot replace this retained monotonic budget.
budget_error :: proc(s: ^Executor) -> net.Connection_Error {
	if !owns_executor(s) do return {kind = .Invalid_Connection}
	if async.cancelled(s._task) do return {kind = .Cancelled}
	budget := effective_budget(s)
	if budget.epoch != 0 && async.deadline_after(s._runtime, 0).at >= budget.at {
		return {kind = .Timeout}
	}
	return {}
}
