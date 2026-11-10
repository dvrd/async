package connection

import async ".."
import "core:net"
import "core:time"

@(private)
submit :: proc(
	p: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Time,
) -> net.Connection_Error {
	s := cast(^Transport)p
	if !owns(s) do return {kind = .Invalid_Connection}
	if op == nil || op.callback == nil do return {kind = .Invalid_Operation}
	if op.pending do return {kind = .Operation_Pending}
	if kind != .Close && (s._closing || s._closed) do return {kind = .Closed}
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
	if channel.op != nil do return {kind = .Operation_Pending}
	sample := Clock_Sample{at = async.deadline_after(s._executor._runtime, 0).at}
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
	if !owns(s) do return {kind = .Invalid_Connection}
	if op == nil || !op.pending || op._owner != s || op.kind == .Close {
		return {kind = .Invalid_Operation}
	}
	channel := &s._read if op.kind == .Read else &s._write
	if channel.op != op do return {kind = .Invalid_Operation}
	finish_pending(channel, {kind = .Cancelled})
	return {}
}

@(private)
finish_pending :: proc(op: ^Operation, error: net.Connection_Error) {
	if op.op != nil && !op.done {
		op.done = true; op.error = error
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
	if channel.op == nil || channel.done do return
	if channel.deadline > 0 &&
	   async.deadline_after(s._executor._runtime, 0).at >= channel.deadline {
		finish_pending(channel, {kind = .Timeout}); return
	}
	if len(channel.buffer) == channel.count {
		channel.done = true; return
	}
	n: int; error: async.Error
	if write {
		n, error = async.write(s._socket, channel.buffer[channel.count:])
	} else {
		n, error = async.read(s._socket, channel.buffer)
	}
	if n < 0 || n > len(channel.buffer) - channel.count {
		finish_pending(channel, {kind = .Invalid_Count}); return
	}
	if write && error.kind == .None && n > 0 && n < len(channel.buffer)-channel.count {
		s._executor.partial_writes += 1
	}
	channel.count += n
	if error.kind == .Pending {
		if write do s._executor.write_waits += 1; return
	}
	if error.kind != .None {
		finish_pending(channel, translate(error, write)); return
	}
	if !write || channel.count == len(channel.buffer) do channel.done = true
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
