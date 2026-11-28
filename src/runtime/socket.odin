#+feature using-stmt
package async_runtime

import "core:net"
import "core:sync"

// Socket is a generation-checked TCP handle. Copies borrow the same socket.
// A socket belongs to a task, not an OS thread. Runtime must outlive its handles.
Socket :: struct {
	_runtime: ^Runtime,
	_epoch:   u64,
	_token:   u64,
}

// adopt consumes the descriptor, including on failure. Register the owning
// task before adoption, and wake it only after its state/socket is initialized.
// It does not change the descriptor's close-on-exec flag: a descriptor the
// caller created keeps the flag the caller gave it (set_close_on_exec sets it).
adopt :: proc(r: ^Runtime, owner: ^Task, socket: net.TCP_Socket) -> (Socket, Error) {
	return adopt_socket(r, owner, socket, .Stream)
}

adopt_socket :: proc(
	r: ^Runtime,
	owner: ^Task,
	socket: net.TCP_Socket,
	kind: Socket_Kind,
	connect_deadline_ns: i64 = 0,
) -> (
	Socket,
	Error,
) {
	if r == nil || !r.scheduler.initialized {
		net.close(socket)
		return {}, {kind = .Not_Initialized}
	}
	if !r.reactor.enabled {
		net.close(socket)
		return {}, {kind = .Unsupported}
	}
	if err := net.set_blocking(socket, false); err != nil {
		net.close(socket)
		return {}, {kind = .Network_Error, network_cause = err}
	}
	_ = net.set_option(socket, .No_SIGPIPE_From_EPIPE, true)
	s := &r.scheduler
	rx := &r.reactor
	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	if error := socket_admission_locked(r, owner); error.kind != .None {
		net.close(socket)
		return {}, error
	}
	index := rx.free_slots[rx.free_count - 1]
	slot := &rx.slots[index]
	generation := slot.generation + 1
	if generation == 0 {
		generation = 1
	}
	slot.generation = generation
	token := (u64(generation) << 32) | u64(index + 1)
	if err := reactor_kernel_attach(rx, socket, token); err.kind != .None {
		net.close(socket)
		return {}, err
	}
	rx.free_count -= 1
	slot^ = {
		task        = owner,
		socket      = socket,
		generation  = generation,
		previous    = -1,
		next        = owner.io_head,
		kind        = kind,
		deadline_ns = connect_deadline_ns,
	}
	if owner.io_head >= 0 {
		rx.slots[owner.io_head].previous = index
	}
	owner.io_head = index
	return {_runtime = r, _epoch = r.epoch, _token = token}, {}
}

listen :: proc(r: ^Runtime, owner: ^Task, endpoint: net.Endpoint, backlog: int = 128) -> (Socket, Error) {
	if r == nil || !r.scheduler.initialized {
		return {}, {kind = .Not_Initialized}
	}
	// core:net requires a backlog below max(i32).
	if backlog <= 0 || backlog >= int(max(i32)) {
		return {}, {kind = .Invalid_Config}
	}
	socket, err := net.listen_tcp(endpoint, backlog)
	if err != nil {
		return {}, {kind = .Network_Error, network_cause = err}
	}
	if error := set_close_on_exec(socket); error.kind != .None {
		net.close(socket)
		return {}, error
	}

	return adopt_socket(r, owner, socket, .Listener)
}

lookup_socket_locked :: proc(socket: Socket) -> (^Waiter, int, Error) {
	r := socket._runtime
	if r == nil || !r.scheduler.initialized || r.epoch != socket._epoch {
		return nil, 0, {kind = .Closed}
	}
	index := int(u32(socket._token)) - 1
	if index < 0 || index >= len(r.reactor.slots) {
		return nil, 0, {kind = .Invalid_Socket}
	}
	slot := &r.reactor.slots[index]
	if slot.task == nil || slot.generation != u32(socket._token >> 32) {
		return nil, 0, {kind = .Closed}
	}

	return slot, index, {}
}

// A live slot of the expected kind, used by its own running, uncancelled task.
// teardown_wait admits a cancelled task too: a wait with a deadline, which
// lets its on_cancel wait for a close to finish instead of spinning. Caller
// holds the reactor lock.
owned_socket_locked :: proc(socket: Socket, kind: Socket_Kind, teardown_wait := false) -> (^Waiter, Error) {
	slot, _, err := lookup_socket_locked(socket)
	if err.kind != .None {
		return nil, err
	}
	if slot.kind != kind {
		return nil, {kind = .Invalid_Socket}
	}
	if slot.task != _current_task {
		return nil, {kind = .Wrong_Task}
	}
	if cancelled(slot.task) && !teardown_wait {
		return nil, {kind = .Cancelled}
	}

	return slot, {}
}

// An unset deadline is all zero; a set one belongs to this runtime's clock.
deadline_valid :: proc(r: ^Runtime, deadline: Deadline) -> bool {
	if deadline.epoch == 0 {
		return deadline.at == 0
	}

	return deadline.epoch == r.epoch
}

operation_socket :: proc(
	socket: Socket,
	deadline: Deadline,
	kind: Socket_Kind,
	direction: Direction,
) -> (
	net.TCP_Socket,
	Error,
) {
	r := socket._runtime
	if r == nil {
		return {}, {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, err := owned_socket_locked(socket, kind)
	if err.kind != .None {
		return {}, err
	}
	// A deadline without an epoch is not from this runtime's clock.
	if !deadline_valid(r, deadline) {
		return {}, {kind = .Invalid_Config}
	}
	if deadline.epoch != 0 && reactor_now(&r.reactor) >= deadline.at {
		// This reports the expiry the reactor recorded for the wait, so
		// consume it: left set, the next operation would time out as well.
		slot.expired -= {direction}
		return {}, {kind = .Timeout}
	}
	if direction in slot.expired {
		slot.expired -= {direction}
		return {}, {kind = .Timeout}
	}
	return slot.socket, {}
}

wait_socket :: proc(socket: Socket, direction: Direction, deadline: Deadline) -> Error {
	r := socket._runtime
	sync.lock(&r.reactor.mu)
	slot, _, err := lookup_socket_locked(socket)
	if err.kind == .None {
		err = reactor_wait_locked(&r.reactor, slot, direction, deadline.at)
	}
	sync.unlock(&r.reactor.mu)
	if err.kind == .Pending && deadline.at > 0 {
		reactor_interrupt(&r.reactor)
	}

	return err
}

// accept returns a caller-owned native descriptor, close-on-exec. Register a
// child task and adopt the descriptor into it. Pending has already armed
// listener readiness.
accept :: proc(listener: Socket, deadline: Deadline = {}) -> (net.TCP_Socket, Error) {
	socket, err := operation_socket(listener, deadline, .Listener, .Read)
	if err.kind != .None {
		return {}, err
	}

	for {
		client, _, cause := net.accept_tcp(socket)
		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := wait_socket(listener, .Read, deadline)
			if pending.kind == .None {
				continue
			}
			return {}, pending
		}

		if cause != .None {
			return {}, {kind = .Network_Error, network_cause = cause}
		}
		if error := set_close_on_exec(client); error.kind != .None {
			net.close(client)
			return {}, error
		}
		return client, {}
	}
}

// Buffers are borrowed only during this call, including when Pending is
// returned. No read/write buffer pointer is retained by the runtime.
read :: proc(socket: Socket, dst: []byte, deadline: Deadline = {}) -> (int, Error) {
	fd, err := operation_socket(socket, deadline, .Stream, .Read)
	if err.kind != .None {
		return 0, err
	}
	if len(dst) == 0 {
		return 0, {}
	}

	for {
		n, cause := net.recv_tcp(fd, dst)
		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := wait_socket(socket, .Read, deadline)
			if pending.kind == .None {
				continue
			}
			return 0, pending
		}

		if cause != nil {
			return n, {kind = .Network_Error, network_cause = cause}
		}
		if n == 0 {
			return 0, {kind = .Peer_Closed}
		}
		return n, {}
	}
}

write :: proc(socket: Socket, src: []byte, deadline: Deadline = {}) -> (int, Error) {
	fd, err := operation_socket(socket, deadline, .Stream, .Write)
	if err.kind != .None {
		return 0, err
	}
	if len(src) == 0 {
		return 0, {}
	}

	for {
		n, send_error := socket_send_once(fd, src)

		if send_error.kind == .Pending {
			pending := wait_socket(socket, .Write, deadline)
			if pending.kind == .None {
				continue
			}
			return 0, pending
		}

		if n == 0 && send_error.kind == .None {
			return 0, {kind = .No_Progress}
		}
		return n, send_error
	}
}

// The most parts write_parts hands the system in one call; it writes the
// parts past them on a later call.
WRITE_PARTS_MAX :: 16

// Writes parts as one byte stream, in order, in one system call (sendmsg with
// an I/O vector, so nothing is copied) and returns how many bytes the socket
// took: a prefix of the concatenation, which may end inside a part. Empty
// parts are skipped; at most WRITE_PARTS_MAX non-empty parts go out per call.
// Otherwise as write: Pending has armed write readiness, nothing at all is 0
// with no error, and the parts are borrowed only during the call.
write_parts :: proc(socket: Socket, parts: [][]byte, deadline: Deadline = {}) -> (int, Error) {
	fd, err := operation_socket(socket, deadline, .Stream, .Write)
	if err.kind != .None {
		return 0, err
	}
	total := 0
	for part in parts {
		total += len(part)
	}
	if total == 0 {
		return 0, {}
	}

	for {
		n, send_error := socket_send_parts_once(fd, parts)

		if send_error.kind == .Pending {
			pending := wait_socket(socket, .Write, deadline)
			if pending.kind == .None {
				continue
			}
			return 0, pending
		}

		if n == 0 && send_error.kind == .None {
			return 0, {kind = .No_Progress}
		}
		return n, send_error
	}
}

// A running task exclusively uses its socket. An outside caller can close a
// suspended socket (waking its task), or cancel the task to stop running I/O.
close_stream :: proc(socket: Socket) -> Error {
	return close_socket_kind(socket, .Stream, false)
}

close_datagram :: proc(socket: Datagram_Socket) -> Error {
	return close_socket_kind(socket._socket, .Stream, false)
}

close :: proc {
	close_stream,
	close_datagram,
}

close_socket_kind :: proc(socket: Socket, kind: Socket_Kind, check_kind: bool) -> Error {
	r := socket._runtime
	if r == nil {
		return {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, index, err := lookup_socket_locked(socket)
	if err.kind != .None {
		return err
	}
	if check_kind && slot.kind != kind {
		return {kind = .Invalid_Socket}
	}
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	owner := slot.task
	if owner.state == .Running && owner != _current_task {
		return {kind = .Task_Busy}
	}
	was_waiting := slot.waiting != {}
	close_slot_locked(&r.reactor, index)
	if was_waiting && owner != _current_task && owner.state != .Done {
		wake_locked(s, owner)
	}

	return {}
}

bound_endpoint :: proc(socket: Socket) -> (net.Endpoint, Error) {
	r := socket._runtime
	if r == nil {
		return {}, {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, err := lookup_socket_locked(socket)
	if err.kind != .None {
		return {}, err
	}
	endpoint, cause := net.bound_endpoint(slot.socket)
	if cause != .None {
		return {}, {kind = .Network_Error, network_cause = cause}
	}

	return endpoint, {}
}

set_option :: proc(socket: Socket, option: net.Socket_Option, value: any) -> Error {
	r := socket._runtime
	if r == nil {
		return {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, err := lookup_socket_locked(socket)
	if err.kind != .None {
		return err
	}
	if cause := net.set_option(slot.socket, option, value); cause != nil {
		return {kind = .Network_Error, network_cause = cause}
	}

	return {}
}

// Caller holds reactor then scheduler locks. Shared by socket adoption and
// outbound preflight; adoption repeats it after native setup to cover races.
socket_admission_locked :: proc(r: ^Runtime, owner: ^Task) -> Error {
	s := &r.scheduler

	if owner == nil || owner.owner != s {
		return {kind = .Not_Registered}
	}

	if s.stopping || cancelled(owner) {
		return {kind = .Cancelled}
	}

	if owner.state == .Done || owner.state == .Queued || (owner.state == .Running && owner != _current_task) {
		return {kind = .Task_Busy}
	}

	if r.reactor.free_count == 0 {
		return {kind = .Capacity}
	}

	return {}
}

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
	if !deadline_valid(r, deadline) {
		return {}, {kind = .Invalid_Config}
	}
	if deadline.epoch != 0 && reactor_now(&r.reactor) >= deadline.at {
		return {}, {kind = .Timeout}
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
	if cloexec := set_close_on_exec(socket); cloexec.kind != .None {
		net.close(socket)
		return {}, cloexec
	}
	handle, adopt_error := adopt_socket(r, owner, socket, .Connecting, connect_deadline_ns = deadline.at)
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

	if !r.scheduler.initialized || r.epoch != socket._epoch {
		return {}, {kind = .Closed}
	}

	selected := connecting._deadline

	if !deadline_valid(r, deadline) || !deadline_valid(r, selected) {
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
			slot, lookup_error := owned_socket_locked(socket, .Connecting)

			if lookup_error.kind == .None {
				if selected.epoch != 0 && reactor_now(&r.reactor) >= selected.at {
					lookup_error = {
						kind = .Timeout,
					}
				} else {
					slot.kind = .Stream
					clear_wait_locked(&r.reactor, slot)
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
		set_wait_deadline_locked(&r.reactor, slot, selected.at)
	}

	return selected, {}
}

// Copies borrow one task-owned generation-checked socket. The runtime retains
// readiness interest only, never a datagram buffer or a completion callback.
Datagram_Socket :: struct {
	_socket: Socket,
}
MAX_DATAGRAM_PAYLOAD :: 65507 // Fits ordinary IPv4 and IPv6 UDP; no jumbograms.

// Consumes the descriptor even on failure, matching adopt's ownership rule.
// Like adopt, it leaves the descriptor's close-on-exec flag as the caller set it.
adopt_udp :: proc(r: ^Runtime, owner: ^Task, socket: net.UDP_Socket) -> (Datagram_Socket, Error) {
	if r == nil {
		net.close(socket)
		return {}, {kind = .Not_Initialized}
	}

	if !udp_supported() {
		net.close(socket)
		return {}, {kind = .Unsupported}
	} else {
		// Reactor backends operate on descriptors. The private TCP-typed field
		// is not used for TCP I/O on this slot: operation_socket checks its kind.
		handle, error := adopt_socket(r, owner, net.TCP_Socket(socket), .Datagram)
		return {_socket = handle}, error
	}
}

bind_udp :: proc(r: ^Runtime, owner: ^Task, endpoint: net.Endpoint) -> (Datagram_Socket, Error) {
	if r == nil || !r.scheduler.initialized {
		return {}, {kind = .Not_Initialized}
	}

	if endpoint.address == nil || endpoint.port < 0 || endpoint.port > 65535 {
		return {}, {kind = .Invalid_Config}
	}

	if !udp_supported() {
		return {}, {kind = .Unsupported}
	} else {
		socket, cause := net.make_unbound_udp_socket(net.family_from_endpoint(endpoint))

		if cause != nil {
			return {}, {kind = .Network_Error, network_cause = cause}
		}

		if error := set_close_on_exec(net.TCP_Socket(socket)); error.kind != .None {
			net.close(socket)
			return {}, error
		}

		if error := net.bind(socket, endpoint); error != .None {
			net.close(socket)
			return {}, {kind = .Network_Error, network_cause = error}
		}

		return adopt_udp(r, owner, socket)
	}
}

// Each successful call consumes exactly one message. Zero bytes with no error
// is a valid empty datagram, not EOF. dst must be nonempty. Truncation consumes
// that message, returns its copied prefix/source and Datagram_Truncated; the
// remainder is discarded, never returned as a second datagram. Pending consumes
// nothing and borrows dst only during this call; retry after the task resumes.
receive_udp :: proc(socket: Datagram_Socket, dst: []u8, deadline: Deadline = {}) -> (int, net.Endpoint, Error) {
	if len(dst) == 0 {
		return 0, {}, {kind = .Invalid_Config}
	}

	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Read)

		if error.kind != .None {
			return 0, {}, error
		}

		n, peer, cause := net.recv_udp(net.UDP_Socket(fd), dst)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := wait_socket(socket._socket, .Read, deadline)

			if pending.kind == .None {
				continue
			}

			return 0, {}, pending
		}

		if cause == .Excess_Truncated {
			return n, peer, {kind = .Datagram_Truncated, network_cause = cause}
		}

		if cause != nil {
			return n, peer, {kind = .Network_Error, network_cause = cause}
		}

		return n, peer, {}
	}
}

// Sends one complete datagram, including an empty payload. Pending means no
// datagram was sent; retry the whole payload, never a stream-style remainder.
// src is borrowed only for this call. Larger/jumbo payloads are rejected before I/O.
send_udp :: proc(socket: Datagram_Socket, peer: net.Endpoint, src: []u8, deadline: Deadline = {}) -> (int, Error) {
	if len(src) > MAX_DATAGRAM_PAYLOAD || peer.address == nil || peer.port <= 0 || peer.port > 65535 {
		return 0, {kind = .Invalid_Config}
	}

	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Write)

		if error.kind != .None {
			return 0, error
		}

		n, cause := net.send_udp(net.UDP_Socket(fd), src, peer)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := wait_socket(socket._socket, .Write, deadline)

			if pending.kind == .None {
				continue
			}

			return 0, pending
		}

		if cause != nil {
			return n, {kind = .Network_Error, network_cause = cause}
		}

		if n != len(src) {
			return n, {kind = .Partial_Datagram}
		}

		return n, {}
	}
}

udp_bound_endpoint :: proc(socket: Datagram_Socket) -> (net.Endpoint, Error) {
	return bound_endpoint(socket._socket)
}
udp_set_option :: proc(socket: Datagram_Socket, option: net.Socket_Option, value: any) -> Error {
	return set_option(socket._socket, option, value)
}

// Metadata variants retain the same pending/deadline and datagram ownership
// rules as receive_udp/send_udp. Ancillary truncation is explicit metadata.
receive_udp_metadata :: proc(
	socket: Datagram_Socket,
	dst: []u8,
	deadline: Deadline = {},
) -> (
	int,
	net.Endpoint,
	net.UDP_Metadata,
	Error,
) {
	if len(dst) == 0 {
		return 0, {}, {}, {kind = .Invalid_Config}
	}
	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Read)

		if error.kind != .None {
			return 0, {}, {}, error
		}

		n, peer, metadata, cause := net.recv_udp_metadata(net.UDP_Socket(fd), dst)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := wait_socket(socket._socket, .Read, deadline)

			if pending.kind == .None {
				continue
			}

			return 0, {}, {}, pending
		}

		if cause == .Excess_Truncated {
			return n, peer, metadata, {kind = .Datagram_Truncated, network_cause = cause}
		}

		if cause != nil {
			return n, peer, metadata, {kind = .Network_Error, network_cause = cause}
		}

		return n, peer, metadata, {}
	}
}

send_udp_ecn :: proc(
	socket: Datagram_Socket,
	peer: net.Endpoint,
	src: []u8,
	ecn: net.ECN_Codepoint,
	deadline: Deadline = {},
) -> (
	int,
	Error,
) {
	if u8(ecn) > 3 || len(src) > MAX_DATAGRAM_PAYLOAD || peer.address == nil || peer.port <= 0 || peer.port > 65535 {
		return 0, {kind = .Invalid_Config}
	}
	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Write)

		if error.kind != .None {
			return 0, error
		}

		n, cause := net.send_udp_ecn(net.UDP_Socket(fd), src, peer, ecn)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := wait_socket(socket._socket, .Write, deadline)

			if pending.kind == .None {
				continue
			}

			return 0, pending
		}

		if cause != nil {
			return n, {kind = .Network_Error, network_cause = cause}
		}

		if n != len(src) {
			return n, {kind = .Partial_Datagram}
		}

		return n, {}
	}
}

// Capability failure leaves the socket usable for unmarked traffic.
udp_enable_ecn :: proc(socket: Datagram_Socket, family: net.Address_Family) -> (bool, Error) {
	r := socket._socket._runtime

	if r == nil {
		return false, {kind = .Closed}
	}

	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, e := lookup_socket_locked(socket._socket)

	if e.kind != .None {
		return false, e
	}

	if slot.kind != .Datagram {
		return false, {kind = .Invalid_Socket}
	}

	return net.udp_enable_ecn(net.UDP_Socket(slot.socket), family), {}
}

// Borrow a generation-checked descriptor only while holding the reactor lock.
// Neither operation exposes the descriptor or changes its task ownership.
udp_disable_fragmentation :: proc(
	socket: Datagram_Socket,
	family: net.Address_Family,
) -> (
	net.UDP_Fragmentation_Result,
	Error,
) {
	return udp_fragmentation_policy_locked(socket, family, true)
}
udp_fragmentation_policy :: proc(
	socket: Datagram_Socket,
	family: net.Address_Family,
) -> (
	net.UDP_Fragmentation_Result,
	Error,
) {
	return udp_fragmentation_policy_locked(socket, family, false)
}
udp_fragmentation_policy_locked :: proc(
	socket: Datagram_Socket,
	family: net.Address_Family,
	configure: bool,
) -> (
	net.UDP_Fragmentation_Result,
	Error,
) {
	r := socket._socket._runtime
	if r == nil {
		return {status = .Invalid_Socket}, {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, error := lookup_socket_locked(socket._socket)
	if error.kind != .None {
		return {status = .Invalid_Socket}, error
	}
	if slot.kind != .Datagram {
		return {status = .Invalid_Socket}, {kind = .Invalid_Socket}
	}
	result: net.UDP_Fragmentation_Result
	if configure {
		result = net.udp_disable_fragmentation(net.UDP_Socket(slot.socket), family)
	} else {
		result = net.udp_fragmentation_policy(net.UDP_Socket(slot.socket), family)
	}
	switch result.status {
	case .Configured, .Not_Configured:
		return result, {}
	case .Unsupported:
		return result, {kind = .Unsupported, system_code = result.native_error}
	case .Invalid_Family:
		return result, {kind = .Invalid_Config}
	case .Invalid_Socket:
		return result, {kind = .Invalid_Socket}
	case .Failed:
		return result, {kind = .System_Error, system_code = result.native_error}
	}
	return result, {kind = .System_Error}
}

// Arm simultaneous stream directions after attempting each pending operation.
// None is a readiness hint: retry instead of parking. Pending means Waiting.
// Use one earliest wake budget, then recheck each operation's own deadline.
// Existing read/write calls retain their single-direction suspension contract.
wait_stream :: proc(socket: Socket, read, write: bool, deadline: Deadline = {}) -> Error {
	return wait_directions(socket, .Stream, read, write, deadline)
}

// wait_stream for a datagram socket the current task owns: arms read and/or
// write interest with one earliest deadline. None is a readiness hint, so
// retry the I/O; Pending means the task returns Waiting. A caller that keeps a
// datagram pending after Would_Block waits for both directions at once.
wait_datagram :: proc(socket: Datagram_Socket, read, write: bool, deadline: Deadline = {}) -> Error {
	return wait_directions(socket._socket, .Datagram, read, write, deadline)
}

// The body of wait_stream and wait_datagram, for a slot of kind.
@(private)
wait_directions :: proc(socket: Socket, kind: Socket_Kind, read, write: bool, deadline: Deadline) -> Error {
	if !read && !write {
		return {kind = .Invalid_Config}
	}
	r := socket._runtime
	if r == nil {
		return {kind = .Closed}
	}
	if !deadline_valid(r, deadline) {
		return {kind = .Invalid_Config}
	}
	sync.lock(&r.reactor.mu)
	// A cancelled task may wait with a deadline: its teardown waits, bounded,
	// instead of yielding until the socket settles.
	slot, error := owned_socket_locked(socket, kind, teardown_wait = deadline.at != 0)

	if error.kind == .None {
		directions: Directions
		if read {
			directions += {.Read}
		}
		if write {
			directions += {.Write}
		}

		if deadline.epoch != 0 && deadline.at <= reactor_now(&r.reactor) {
			// As in operation_socket: this Timeout consumes the recorded expiry.
			slot.expired -= directions
			error = {
				kind = .Timeout,
			}
		} else {
			error = stream_wait_locked(&r.reactor, slot, directions, deadline.at)
		}
	}

	sync.unlock(&r.reactor.mu)
	if error.kind == .Pending && deadline.at > 0 {
		reactor_interrupt(&r.reactor)
	}

	return error
}

stream_wait_locked :: proc(r: ^Reactor, slot: ^Waiter, directions: Directions, deadline_ns: i64) -> Error {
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
	if r == nil {
		return {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	_, error := owned_socket_locked(socket, .Stream)

	return error
}

// A point-in-time receive-queue observation, never a promise that a peer remains
// healthy. Errors have no probe value and must not be treated as Empty.
Stream_Probe :: enum {
	Invalid,
	Empty,
	Data,
	Closed,
}

// Inspect one byte without consuming it or changing readiness/timers. Call only
// on the owning task with a live stream and no concurrent reader. All adopted
// descriptors are nonblocking. Data includes incomplete protocol records; callers
// that require a clean boundary should retire conservatively. No retry or wait.
probe_stream :: proc(socket: Socket) -> (Stream_Probe, Error) {
	r := socket._runtime
	if r == nil {
		return .Invalid, {kind = .Closed}
	}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, error := owned_socket_locked(socket, .Stream)
	if error.kind != .None {
		return .Invalid, error
	}

	return socket_probe_once(slot.socket)
}

// Isolated compatibility probe for older cores. The supported compiler's
// qualified #defined(import.member) checks the import declaration scope, so
// use procedure-local using and unqualified probes.
connect_supported :: proc() -> bool {
	using net

	when #defined(TCP_NONBLOCKING_CONNECT_SUPPORTED) && #defined(begin_tcp_connect) && #defined(poll_tcp_connect) {
		return TCP_NONBLOCKING_CONNECT_SUPPORTED
	} else {
		return false
	}
}

connect_native_begin :: proc(endpoint: net.Endpoint) -> (net.TCP_Socket, bool, Error) {
	using net

	when #defined(TCP_NONBLOCKING_CONNECT_SUPPORTED) && #defined(begin_tcp_connect) && #defined(poll_tcp_connect) {
		when TCP_NONBLOCKING_CONNECT_SUPPORTED {
			socket, connected, cause := begin_tcp_connect(endpoint)

			if cause != nil {
				return 0, false, {kind = .Network_Error, network_cause = cause}
			}

			return socket, connected, {}
		}
	}

	return 0, false, {kind = .Unsupported}
}

connect_native_poll :: proc(socket: net.TCP_Socket) -> (bool, Error) {
	using net

	when #defined(TCP_NONBLOCKING_CONNECT_SUPPORTED) && #defined(begin_tcp_connect) && #defined(poll_tcp_connect) {
		when TCP_NONBLOCKING_CONNECT_SUPPORTED {
			connected, cause := poll_tcp_connect(socket)

			if cause != nil {
				return false, {kind = .Network_Error, network_cause = cause}
			}

			return connected, {}
		}
	}

	return false, {kind = .Unsupported}
}

// Probe without importing the optional callback adapter. Older cores may keep
// ordinary runtime TCP usable while lacking the net callback/Executor contract.
callback_transport_supported :: proc() -> bool {
	using net
	when #defined(
		Async_Connection,
	) && #defined(Async_Executor) && #defined(Async_Operation) && #defined(Async_Result) && #defined(async_read) && #defined(async_write) && #defined(async_cancel) && #defined(async_close) {
		return true
	} else {
		return false
	}
}

// Older cores silently omit empty sends/truncate receives. Keep TCP usable and
// report Unsupported for UDP until the native contract exists. Qualified
// #defined(import.member) examines the import declaration scope in the supported
// compiler; this one procedure uses an unqualified check in a narrowed namespace.
// Keep the namespace narrowed to this procedure.
udp_supported :: proc() -> bool {
	using net

	when #defined(UDP_DATAGRAM_BOUNDARIES_SUPPORTED) {
		return UDP_DATAGRAM_BOUNDARIES_SUPPORTED
	} else {
		return false
	}
}
