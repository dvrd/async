package async

import "core:sync"

// Arm simultaneous stream directions after attempting each pending operation.
// None is a readiness hint: retry instead of parking. Pending means Waiting.
// Use one earliest wake budget, then recheck each operation's own deadline.
// Existing read/write calls retain their single-direction suspension contract.
wait_stream :: proc(socket: Socket, read, write: bool, deadline: Deadline = {}) -> Error {
	if !read && !write do return {kind = .Invalid_Config}
	r := socket._runtime
	if r == nil do return {kind = .Closed}
	if (deadline.epoch == 0 && deadline.at != 0) ||
	   (deadline.epoch != 0 && deadline.epoch != r.epoch) {
		return {kind = .Invalid_Config}
	}
	sync.lock(&r.reactor.mu)
	slot, _, error := lookup_socket_locked(socket)
	if error.kind == .None {
		if slot.kind != .Stream do error = {
			kind = .Invalid_Socket,
		}
		else if slot.task != _current_task do error = {
			kind = .Wrong_Task,
		}
		else if cancelled(slot.task) do error = {
			kind = .Cancelled,
		}
		else if deadline.epoch != 0 && deadline.at <= reactor_now(&r.reactor) {
			error = {
				kind = .Timeout,
			}
		} else {
			directions: bit_set[Direction]
			if read do directions += {.Read}
			if write do directions += {.Write}
			error = stream_wait_locked(&r.reactor, slot, directions, deadline.at)
		}
	}
	sync.unlock(&r.reactor.mu)
	if error.kind == .Pending && deadline.at > 0 do reactor_interrupt(&r.reactor)
	return error
}

@(private)
stream_wait_locked :: proc(
	r: ^Reactor,
	slot: ^Waiter,
	directions: bit_set[Direction],
	deadline_ns: i64,
) -> Error {
	assert(directions != {})
	expired := slot.expired & directions
	if expired != {} {
		slot.expired -= expired
		return {kind = .Timeout}
	}
	ready := slot.ready & directions
	if ready != {} {
		slot.ready -= ready
		return {}
	}
	clear_wait_locked(r, slot)
	slot.waiting = directions
	set_wait_deadline_locked(r, slot, deadline_ns)
	return {kind = .Pending}
}

// Validate a stream before transferring it to a callback adapter; no IO/wait.
check_stream_owner :: proc(socket: Socket) -> Error {
	r := socket._runtime
	if r == nil do return {kind = .Closed}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, error := lookup_socket_locked(socket)
	if error.kind != .None do return error
	if slot.kind != .Stream do return {kind = .Invalid_Socket}
	if slot.task != _current_task do return {kind = .Wrong_Task}
	if cancelled(slot.task) do return {kind = .Cancelled}
	return {}
}
