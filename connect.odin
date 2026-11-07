package async

import "core:net"
import "core:sync"

// Copies borrow one task-owned Connecting slot. A successful begin is not an
// established stream. Only finish_connect transitions it and returns a Socket.
// The initial absolute deadline is retained by value; retries cannot extend it.
Connecting_Socket :: struct {
	_socket:   Socket,
	_deadline: Deadline,
}

// Starts numeric TCP setup without DNS, waiting, callbacks or a new I/O owner.
// The registered owner must not be queued/running on another worker, just like
// adopt. Successful return transfers descriptor ownership to the runtime.
begin_connect :: proc(
	r: ^Runtime,
	owner: ^Task,
	endpoint: net.Endpoint,
	deadline: Deadline = {},
) -> (
	Connecting_Socket,
	Error,
) {
	if r == nil || !r.scheduler.initialized {
		return {}, {kind = .Not_Initialized}
	}
	if !connect_supported() || !r.reactor.enabled {
		return {}, {kind = .Unsupported}
	}
	if endpoint.address == nil || endpoint.port <= 0 || endpoint.port > 65535 {
		return {}, {kind = .Invalid_Config}
	}
	if deadline.epoch == 0 && deadline.at != 0 {
		return {}, {kind = .Invalid_Config}
	}
	if deadline.epoch != 0 {
		if deadline.epoch != r.epoch {
			return {}, {kind = .Invalid_Config}
		}
		if reactor_now(&r.reactor) >= deadline.at {
			return {}, {kind = .Timeout}
		}
	}
	sync.lock(&r.reactor.mu)
	sync.lock(&r.scheduler.mu)
	admission := socket_admission_locked(r, owner)
	sync.unlock(&r.scheduler.mu)
	sync.unlock(&r.reactor.mu)
	if admission.kind != .None {
		return {}, admission
	}
	socket, _, error := connect_native_begin(endpoint)
	if error.kind != .None {
		return {}, error
	}
	handle, adopt_error := adopt_socket(r, owner, socket, .Connecting, connect_deadline_ns=deadline.at)
	if adopt_error.kind != .None {
		return {}, adopt_error
	}
	return {_socket = handle, _deadline = deadline}, {}
}

// Called only by the owning running task. Pending retains no caller data and
// arms existing writable readiness; return Waiting then retry the whole finish.
// A supplied deadline can only shorten the begin budget. Terminal network,
// timeout/cancellation errors retire Connecting. Invalid/stale/wrong-owner/kind
// arguments never close another owner or the stream returned by earlier success.
finish_connect :: proc(connecting: Connecting_Socket, deadline: Deadline = {}) -> (Socket, Error) {
	socket := connecting._socket
	r := socket._runtime
	if r == nil {
		return {}, {kind = .Closed}
	}
	if !r.scheduler.initialized || r.epoch != socket._epoch { return {}, {kind=.Closed} }
	if (deadline.epoch == 0 && deadline.at != 0) ||
	   (deadline.epoch != 0 && deadline.epoch != r.epoch) {
		return {}, {kind = .Invalid_Config}
	}
	selected := connecting._deadline
	if (selected.epoch == 0 && selected.at != 0) ||
	   (selected.epoch != 0 && selected.epoch != r.epoch) {
		return {}, {kind = .Invalid_Config}
	}
	if deadline.epoch != 0 && (selected.epoch == 0 || deadline.at < selected.at) {
		selected = deadline
	}
	for {
		effective, budget_error := connect_operation_deadline(socket, selected)
		if budget_error.kind != .None {
			return {}, budget_error
		}
		selected = effective
		fd, error := operation_socket(socket, selected, .Connecting, .Write)
		if error.kind != .None {
			if error.kind == .Timeout || error.kind == .Cancelled {
				_ = close_connect(connecting)
			}
			return {}, error
		}
		connected, poll_error := connect_native_poll(fd)
		if poll_error.kind != .None {
			_ = close_connect(connecting)
			return {}, poll_error
		}
		if connected {
			sync.lock(&r.reactor.mu)
			slot, _, lookup_error := lookup_socket_locked(socket)
			if lookup_error.kind == .None {
				if slot.kind != .Connecting {
					lookup_error = {
						kind = .Invalid_Socket,
					}
				} else if slot.task != _current_task {
					lookup_error = {
						kind = .Wrong_Task,
					}
				} else if cancelled(slot.task) {
					lookup_error = {
						kind = .Cancelled,
					}
				} else if selected.epoch != 0 && reactor_now(&r.reactor) >= selected.at {
					lookup_error = {
						kind = .Timeout,
					}
				} else {
					slot.kind = .Stream; clear_wait_locked(&r.reactor, slot)
				}
			}
			sync.unlock(&r.reactor.mu)
			if lookup_error.kind != .None {
				if lookup_error.kind == .Timeout || lookup_error.kind == .Cancelled {
					_ = close_connect(connecting)
				}
				return {}, lookup_error
			}
			return socket, {}
		}
		pending := wait_socket(socket, .Write, selected)
		if pending.kind == .None {
			continue
		}
		if pending.kind == .Timeout || pending.kind == .Cancelled {
			_ = close_connect(connecting)
		}
		return {}, pending
	}
}

// May close a parked Connecting owner and wake it. A consumed Connecting handle
// cannot close the established stream; that requires the returned Socket.
close_connect :: proc(socket: Connecting_Socket) -> Error {
	return close_socket_kind(socket._socket, .Connecting, true)
}

connect_bound_endpoint :: proc(connecting: Connecting_Socket) -> (net.Endpoint, Error) {
	socket := connecting._socket
	r := socket._runtime
	if r == nil {
		return {}, {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, error := lookup_socket_locked(socket)
	if error.kind != .None {
		return {}, error
	}
	if slot.kind != .Connecting {
		return {}, {kind = .Invalid_Socket}
	}
	endpoint, cause := net.bound_endpoint(slot.socket)
	if cause != .None {
		return {}, {kind = .Network_Error, network_cause = cause}
	}
	return endpoint, {}
}

// A connecting slot's deadline_ns is also its earliest lifetime cutoff while
// not armed. It remains separate from deadline_waiters, which counts interests.
@(private)
connect_operation_deadline :: proc(socket: Socket, requested: Deadline) -> (Deadline, Error) {
	r := socket._runtime
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, error := lookup_socket_locked(socket)
	if error.kind != .None {
		return {}, error
	}
	if slot.kind != .Connecting {
		return {}, {kind = .Invalid_Socket}
	}
	if slot.task != _current_task {
		return {}, {kind = .Wrong_Task}
	}
	selected := requested
	if slot.deadline_ns > 0 && (selected.epoch == 0 || slot.deadline_ns < selected.at) {
		selected = {
			epoch = r.epoch,
			at    = slot.deadline_ns,
		}
	}
	if selected.epoch != 0 {
		if slot.waiting != {} {
			was_timed := slot.deadline_ns > 0
			will_be_timed := selected.at > 0
			if !was_timed && will_be_timed {r.reactor.deadline_waiters += 1}
			if was_timed && !will_be_timed {r.reactor.deadline_waiters -= 1}
		}
		slot.deadline_ns = selected.at
	}
	return selected, {}
}
