package connection

import async ".."

// Run once per owner resume. Only entry-queued callbacks run; notifications and
// schedules produced here remain deferred to the next resume. Protocol code must
// keep calling drive until its explicit TLS close callback, then retire the Task.
drive :: proc(e: ^Executor) -> async.Resume_Result {
	assert(owns_executor(e) && !e._driving)
	e._driving = true
	defer {e._driving = false}
	e.resumes += 1
	jobs := e._count
	s := e._active
	if s != nil {
		read_ready := s._read.op != nil && s._read.done
		write_ready := s._write.op != nil && s._write.done
		if read_ready do emit(e, &s._read)
		if write_ready do emit(e, &s._write)
	}
	for _ in 0 ..< jobs {
		job := e._jobs[e._head]; e._jobs[e._head] = {}
		e._head = (e._head + 1) % len(e._jobs); e._count -= 1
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
				s._close.done = true; s._close.error = s.close_error
			}
		}
	}
	if local_work(e) {
		e.queue_hops += 1; return .Yield
	}
	if s == nil do return .Waiting
	return suspend(s)
}

@(private)
local_work :: proc(e: ^Executor) -> bool {
	if e._count > 0 do return true
	s := e._active
	if s == nil do return false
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
	if !read && !write do return .Waiting
	deadline := i64(0)
	if read do deadline = s._read.deadline
	if write && s._write.deadline > 0 && (deadline == 0 || s._write.deadline < deadline) {
		deadline = s._write.deadline
	}
	// One earliest wake only. Individual operation deadlines are checked by
	// progress, so the earlier direction never expires the other operation.
	error := async.wait_stream(s._socket, read, write)
	if error.kind == .None {
		s._executor.queue_hops += 1; return .Yield
	}
	if error.kind != .Pending {
		finish_pending(&s._read, translate(error, false))
		finish_pending(&s._write, translate(error, true))
		return .Yield
	}
	if deadline > 0 {
		error = async.sleep_until_earlier(
			s._executor._runtime,
			{epoch = s._executor._anchor.epoch, at = deadline},
		)
		if error.kind != .Pending do return .Yield
	}
	return .Waiting
}

// The owner's on_cancel initiates TLS close, calls abort and keeps driving its
// deferred protocol/transport callbacks until close completion. No IO is replayed.
abort :: proc(e: ^Executor) {
	assert(owns_executor(e))
	s := e._active
	if s == nil do return
	s._closing = true
	finish_pending(&s._read, {kind = .Cancelled})
	finish_pending(&s._write, {kind = .Cancelled})
}

quiescent :: proc(e: ^Executor) -> bool {
	assert(owns_executor(e))
	return e._bound && e._active == nil && e._count == 0
}
