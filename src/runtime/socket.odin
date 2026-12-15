#+feature using-stmt
package async_runtime

import "base:intrinsics"
import "core:net"
import "core:sync"

// Socket is a generation-checked TCP handle. Copies borrow the same socket.
// A socket belongs to a task, not an OS thread. Runtime must outlive its handles.
Socket :: struct {
	_runtime: ^Runtime,
	_epoch:   u64,
	_token:   u64,
	// The owning task's worker, zero-based: its reactor holds the slot.
	_worker:  u32,
}

// The reactor that holds socket's slot, or nil for a socket of no runtime.
// Take its lock, then check the socket (lookup_socket_locked).
socket_reactor :: proc(socket: Socket) -> ^Reactor {
	r := socket._runtime

	if r == nil || int(socket._worker) >= len(r.reactors) {
		return nil
	}

	return &r.reactors[socket._worker]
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
		return {}, .Not_Initialized
	}

	if !r.reactors[0].enabled {
		net.close(socket)
		return {}, .Unsupported_Operation
	}

	rx := task_reactor(r, owner)

	if rx == nil {
		net.close(socket)
		return {}, .Not_Registered
	}

	if err := net.set_blocking(socket, false); err != nil {
		net.close(socket)
		return {}, network_error(err)
	}

	_ = net.set_option(socket, .No_SIGPIPE_From_EPIPE, true)
	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	sync.lock(&rx.worker.mu)
	defer sync.unlock(&rx.worker.mu)
	if error := socket_admission_locked(r, rx, owner); error != nil {
		net.close(socket)
		return {}, error
	}

	if !io_take(r) {
		net.close(socket)
		return {}, .Capacity
	}

	if rx.free_count == 0 {
		if error := reactor_grow_locked(rx); error != nil {
			intrinsics.atomic_sub_explicit(&r.io_used, 1, .Relaxed)
			net.close(socket)
			return {}, error
		}
	}

	index := rx.free_slots[rx.free_count - 1]
	slot := &rx.slots[index]
	generation := slot.generation + 1

	if generation == 0 {
		generation = 1
	}

	slot.generation = generation
	token := (u64(generation) << 32) | u64(index + 1)

	if err := reactor_kernel_attach(rx, socket, token); err != nil {
		intrinsics.atomic_sub_explicit(&r.io_used, 1, .Relaxed)
		net.close(socket)
		return {}, err
	}

	rx.free_count -= 1
	slot^ = {
		task        = owner,
		socket      = socket,
		generation  = generation,
		next        = u32(owner.io_head + 1),
		kind        = kind,
		deadline_ns = connect_deadline_ns,
	}

	if owner.io_head >= 0 {
		rx.slots[owner.io_head].previous = u32(index + 1)
	}

	owner.io_head = index
	return { _runtime = r, _epoch = r.epoch, _token = token, _worker = rx.worker.number - 1 }, {}
}

// Takes one socket of the runtime's io capacity, unless every one is held.
// Under a reactor's lock, which keeps io_capacity still.
io_take :: proc(r: ^Runtime) -> bool {
	used := intrinsics.atomic_load_explicit(&r.io_used, .Relaxed)

	for used < r.io_capacity {
		previous, swapped := intrinsics.atomic_compare_exchange_weak_explicit(
			&r.io_used,
			used,
			used + 1,
			.Relaxed,
			.Relaxed,
		)

		if swapped {
			return true
		}

		used = previous
	}

	return false
}

listen :: proc(
	r: ^Runtime,
	owner: ^Task,
	endpoint: net.Endpoint,
	backlog: int = 128,
) -> (Socket, Error) {
	if r == nil || !r.scheduler.initialized {
		return {}, .Not_Initialized
	}

	// core:net requires a backlog below max(i32).
	if backlog <= 0 || backlog >= int(max(i32)) {
		return {}, .Invalid_Config
	}

	socket, err := net.listen_tcp(endpoint, backlog)

	if err != nil {
		return {}, network_error(err)
	}

	return adopt_socket(r, owner, socket, .Listener)
}

// Caller holds socket_reactor(socket)'s lock.
lookup_socket_locked :: proc(socket: Socket) -> (^Waiter, int, Error) {
	r := socket._runtime

	if r == nil || !r.scheduler.initialized || r.epoch != socket._epoch {
		return nil, 0, .Handle_Closed
	}

	rx := &r.reactors[socket._worker]
	index := int(u32(socket._token)) - 1

	if index < 0 || index >= len(rx.slots) {
		return nil, 0, .Bad_Socket
	}

	slot := &rx.slots[index]

	if slot.task == nil || slot.generation != u32(socket._token >> 32) {
		return nil, 0, .Handle_Closed
	}

	return slot, index, {}
}

// A live slot of the expected kind, used by its own running, uncancelled task.
// teardown_wait admits a cancelled task too: a wait with a deadline, which
// lets its on_cancel wait for a close to finish instead of spinning. Caller
// holds the reactor lock.
owned_socket_locked :: proc(
	socket: Socket,
	kind: Socket_Kind,
	teardown_wait := false,
) -> (^Waiter, Error) {
	slot, _, err := lookup_socket_locked(socket)

	if err != nil {
		return nil, err
	}

	if slot.kind != kind {
		return nil, .Bad_Socket
	}

	if slot.task != _current_task {
		return nil, .Wrong_Task
	}

	if cancelled(slot.task) && !teardown_wait {
		return nil, .Host_Cancelled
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

// Checks an operation of direction on socket and returns its descriptor. When
// the last operation of that direction found the socket empty and no event of
// it came since (Waiter.drained), a system call would find it empty again:
// this arms the wait as operation_wait does and returns .Pending instead. An
// empty operation (nothing to move) is checked but never touches the socket.
operation_socket :: proc(
	socket: Socket,
	deadline: Deadline,
	kind: Socket_Kind,
	direction: Direction,
	empty := false,
) -> (
	net.TCP_Socket,
	Error,
) {
	r := socket._runtime
	rx := socket_reactor(socket)

	if rx == nil {
		return {}, .Handle_Closed
	}

	now := operation_now(r) if deadline.epoch != 0 else 0
	interrupt := false
	defer if interrupt {
		reactor_interrupt(rx)
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	settle_read_locked(rx)
	slot, err := owned_socket_locked(socket, kind)

	if err != nil {
		return {}, err
	}

	// A deadline without an epoch is not from this runtime's clock.
	if !deadline_valid(r, deadline) {
		return {}, .Invalid_Config
	}

	if deadline.epoch != 0 && now >= deadline.at {
		// This reports the expiry the reactor recorded for the wait, so
		// consume it: left set, the next operation would time out as well.
		slot.expired -= { direction }
		return {}, .Deadline_Exceeded
	}

	if take_expiry_locked(slot, { direction }, deadline.at) {
		return {}, .Deadline_Exceeded
	}

	if empty {
		return slot.socket, {}
	}

	if direction in slot.drained {
		err, interrupt = socket_wait_locked(rx, slot, direction, deadline.at, now)
		assert(err != nil, "a drained direction has no readiness")
		return {}, err
	}

	slot.probing += { direction }

	return slot.socket, {}
}

// Arms a wait of the socket's own task for direction until deadline (a hint:
// nil means retry the operation now, .Pending that the task returns Waiting).
wait_socket :: proc(socket: Socket, direction: Direction, deadline: Deadline) -> Error {
	return socket_wait(socket, direction, deadline, false)
}

// wait_socket after an operation of direction found the socket empty (EAGAIN).
// Readiness the reactor recorded before the operation began is spent: the
// operation saw the socket empty after it, so it does not end the wait, and the
// direction is drained until an event of it comes. An event that came while the
// operation ran ends the wait at once (nil): retry the operation. This is the
// edge-triggered race: readiness that arrives between the empty system call and
// this wait was published under the reactor's lock, which this takes.
operation_wait :: proc(socket: Socket, direction: Direction, deadline: Deadline) -> Error {
	return socket_wait(socket, direction, deadline, true)
}

// The body of wait_socket and operation_wait.
socket_wait :: proc(
	socket: Socket,
	direction: Direction,
	deadline: Deadline,
	found_empty: bool,
) -> Error {
	r := socket._runtime
	rx := socket_reactor(socket)

	if rx == nil {
		return .Handle_Closed
	}

	now := operation_now(r) if deadline.at > 0 else 0
	interrupt := false

	if direction == .Read && _current_task != nil && _current_task.read_dry == u32(socket._token) {
		_current_task.read_dry = 0
	}

	sync.lock(&rx.mu)
	settle_read_locked(rx)
	slot, _, err := lookup_socket_locked(socket)

	if err == nil {
		if found_empty {
			drain_locked(slot, direction)
		}

		err, interrupt = socket_wait_locked(rx, slot, direction, deadline.at, now)
		if found_empty && err == nil {
			// The retry is an operation that begins now.
			slot.probing += { direction }
		}
	}

	sync.unlock(&rx.mu)
	if interrupt {
		reactor_interrupt(rx)
	}

	return err
}

// A stream read shorter than its buffer emptied the socket: the kernel copies
// until the receive queue is empty. As after EAGAIN, the readiness recorded
// before the read began is spent and the direction drained, so the next read
// waits without the system call that would only find the socket empty.
// Recorded on the reading task without the reactor's lock (Task.read_emptied);
// the task's next locked socket call applies it (settle_read_locked), so a
// short read takes the lock once, in operation_socket.
read_emptied :: proc(socket: Socket) {
	_current_task.read_emptied = u32(socket._token)
}

// Whether the running task's last read of socket found it empty (shorter
// than its buffer, or nothing) and the task has not waited for its input
// since: a read now would most likely find nothing, and the caller can wait
// for readiness instead, without the read's lock. A hint, read without a
// lock or a system call. Input that came since the read is not lost: the
// wait that follows reports it at once, and the wait ends the hint, so the
// retry reads.
read_would_block :: proc(socket: Socket) -> bool {
	task := _current_task

	return task != nil && task.read_dry != 0 && task.read_dry == u32(socket._token)
}

// Under the reactor's lock, in a socket call of the running task: applies its
// last short read (read_emptied). Unless an event of the read side came since
// that read began, the direction is drained. Not once the peer ended its side:
// the queue is empty but the end is still to be read, and its edge came
// already. A slot the task closed meanwhile has no note (close_slot_locked).
settle_read_locked :: proc(r: ^Reactor) {
	task := _current_task

	// A call on another worker's socket leaves the note for the task's own.
	if task == nil || task.read_emptied == 0 || task.affinity_worker != r.worker.number {
		return
	}

	index := int(task.read_emptied) - 1
	task.read_emptied = 0

	if index >= len(r.slots) {
		return
	}

	slot := &r.slots[index]

	if slot.task == task && !slot.closed {
		drain_locked(slot, .Read)
	}
}

// Under mu, after an operation of direction found the socket empty: unless an
// event of direction came since the operation began, the readiness recorded
// before it is spent and the direction is drained.
drain_locked :: proc(slot: ^Waiter, direction: Direction) {
	if direction in slot.probing {
		slot.ready -= { direction }
		slot.drained += { direction }
	}
}

// Under mu: arms slot's wait for direction until deadline_ns (reactor_wait_locked,
// and the kernel's write event where it needs one), and whether the poller
// must wake to recompute its timeout for it (reactor_interrupt after the unlock).
socket_wait_locked :: proc(
	r: ^Reactor,
	slot: ^Waiter,
	direction: Direction,
	deadline_ns: i64,
	now: i64,
) -> (
	Error,
	bool,
) {
	err := reactor_wait_locked(r, slot, direction, deadline_ns, now)

	if is_error(err, .Pending) {
		err = arm_write_locked(r, slot, { direction })
	}

	interrupt :=
		is_error(err, .Pending) &&
		deadline_ns > 0 &&
		reactor_deadline_needs_interrupt_locked(r, deadline_ns)

	return err, interrupt
}

// accept returns a caller-owned native descriptor, close-on-exec. Register a
// child task and adopt the descriptor into it. Pending has already armed
// listener readiness.
accept :: proc(listener: Socket, deadline: Deadline = {}) -> (net.TCP_Socket, Error) {
	socket, err := operation_socket(listener, deadline, .Listener, .Read)

	if err != nil {
		return {}, err
	}

	for {
		client, _, cause := net.accept_tcp(socket)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := operation_wait(listener, .Read, deadline)

			if pending == nil {
				continue
			}

			return {}, pending
		}

		if cause != .None {
			return {}, network_error(cause)
		}

		return client, {}
	}
}

// Buffers are borrowed only during this call, including when Pending is
// returned. No read/write buffer pointer is retained by the runtime.
read :: proc(socket: Socket, dst: []byte, deadline: Deadline = {}) -> (int, Error) {
	fd, err := operation_socket(socket, deadline, .Stream, .Read, len(dst) == 0)

	if err != nil {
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
			pending := operation_wait(socket, .Read, deadline)

			if pending == nil {
				continue
			}

			return 0, pending
		}

		if cause != nil {
			return n, network_error(cause)
		}

		if n == 0 {
			return 0, .EOF
		}

		if n < len(dst) {
			read_emptied(socket)
			_current_task.read_dry = u32(socket._token)
		} else if _current_task.read_dry == u32(socket._token) {
			_current_task.read_dry = 0
		}

		return n, {}
	}
}

write :: proc(socket: Socket, src: []byte, deadline: Deadline = {}) -> (int, Error) {
	fd, err := operation_socket(socket, deadline, .Stream, .Write, len(src) == 0)

	if err != nil {
		return 0, err
	}

	if len(src) == 0 {
		return 0, {}
	}

	for {
		n, send_error := socket_send_once(fd, src)

		if is_error(send_error, .Pending) {
			pending := operation_wait(socket, .Write, deadline)

			if pending == nil {
				continue
			}

			return 0, pending
		}

		if n == 0 && send_error == nil {
			return 0, net.Connection_Error.No_Progress
		}

		return n, send_error
	}
}

// The most parts write_parts hands the system in one call; it writes the
// parts past them on a later call.
WRITE_PARTS_MAX :: 128

// Writes parts as one byte stream, in order, in one system call (sendmsg with
// an I/O vector, so nothing is copied) and returns how many bytes the socket
// took: a prefix of the concatenation, which may end inside a part. Empty
// parts are skipped; at most WRITE_PARTS_MAX non-empty parts go out per call.
// Otherwise as write: Pending has armed write readiness, nothing at all is 0
// with no error, and the parts are borrowed only during the call.
write_parts :: proc(socket: Socket, parts: [][]byte, deadline: Deadline = {}) -> (int, Error) {
	total := 0

	for part in parts {
		total += len(part)
	}

	fd, err := operation_socket(socket, deadline, .Stream, .Write, total == 0)

	if err != nil {
		return 0, err
	}

	if total == 0 {
		return 0, {}
	}

	for {
		n, send_error := socket_send_parts_once(fd, parts)

		if is_error(send_error, .Pending) {
			pending := operation_wait(socket, .Write, deadline)

			if pending == nil {
				continue
			}

			return 0, pending
		}

		if n == 0 && send_error == nil {
			return 0, net.Connection_Error.No_Progress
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
	rx := socket_reactor(socket)

	if rx == nil {
		return .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, index, err := lookup_socket_locked(socket)

	if err != nil {
		return err
	}

	if check_kind && slot.kind != kind {
		return .Bad_Socket
	}

	w := rx.worker
	sync.lock(&w.mu)
	defer sync.unlock(&w.mu)
	owner := slot.task

	if owner.state == .Running && owner != _current_task {
		return .Task_Busy
	}

	was_waiting := slot.waiting != {}
	close_slot_locked(rx, index)
	if was_waiting && owner != _current_task && owner.state != .Done {
		wake_locked(w, owner)
	}

	return {}
}

bound_endpoint :: proc(socket: Socket) -> (net.Endpoint, Error) {
	rx := socket_reactor(socket)

	if rx == nil {
		return {}, .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, err := lookup_socket_locked(socket)

	if err != nil {
		return {}, err
	}

	endpoint, cause := net.bound_endpoint(slot.socket)

	if cause != .None {
		return {}, network_error(cause)
	}

	return endpoint, {}
}

set_option :: proc(socket: Socket, option: net.Socket_Option, value: any) -> Error {
	rx := socket_reactor(socket)

	if rx == nil {
		return .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, err := lookup_socket_locked(socket)

	if err != nil {
		return err
	}

	if cause := net.set_option(slot.socket, option, value); cause != nil {
		return network_error(cause)
	}

	return {}
}

// Caller holds the owner's reactor (rx) then its worker's lock. Shared by
// socket adoption and outbound preflight; adoption repeats it after native
// setup to cover races.
socket_admission_locked :: proc(r: ^Runtime, rx: ^Reactor, owner: ^Task) -> Error {
	s := &r.scheduler

	if owner == nil || owner.owner != s || owner.affinity_worker != rx.worker.number {
		return .Not_Registered
	}

	if rx.worker.stopping || cancelled(owner) {
		return .Host_Cancelled
	}

	if owner.state == .Done { return .Task_Busy }
	if owner.state == .Queued { return .Task_Busy }
	if (owner.state == .Running && owner != _current_task) { return .Task_Busy }

	// As io_take judges it: a free slot of this worker's does not help once
	// the runtime's sockets fill its io capacity.
	if intrinsics.atomic_load_explicit(&r.io_used, .Relaxed) >= r.io_capacity {
		return .Capacity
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
		return {}, .Not_Initialized
	}

	if !connect_supported() || !r.reactors[0].enabled {
		return {}, .Unsupported_Operation
	}

	if endpoint.address == nil || endpoint.port <= 0 || endpoint.port > 65535 {
		return {}, .Invalid_Config
	}

	if !deadline_valid(r, deadline) {
		return {}, .Invalid_Config
	}

	if deadline.epoch != 0 && runtime_now(r) >= deadline.at {
		return {}, .Deadline_Exceeded
	}

	rx := task_reactor(r, owner)

	if rx == nil {
		return {}, .Not_Registered
	}

	sync.lock(&rx.mu)
	sync.lock(&rx.worker.mu)
	admission := socket_admission_locked(r, rx, owner)
	sync.unlock(&rx.worker.mu)
	sync.unlock(&rx.mu)
	if admission != nil {
		return {}, admission
	}

	socket, _, error := connect_native_begin(endpoint)

	if error != nil {
		return {}, error
	}

	handle, adopt_error := adopt_socket(
		r,
		owner,
		socket,
		.Connecting,
		connect_deadline_ns = deadline.at,
	)

	if adopt_error != nil {
		return {}, adopt_error
	}

	return { _socket = handle, _deadline = deadline }, {}
}

// Called only by the owning running task. Pending retains no caller data and
// arms existing writable readiness; return Waiting then retry the whole finish.
// A supplied deadline can only shorten the begin budget. Terminal network,
// timeout/cancellation errors retire Connecting. Invalid/stale/wrong-owner/kind
// arguments never close another owner or the stream returned by earlier success.
finish_connect :: proc(connecting: Connecting_Socket, deadline: Deadline = {}) -> (Socket, Error) {
	socket := connecting._socket
	r := socket._runtime
	rx := socket_reactor(socket)

	if rx == nil {
		return {}, .Handle_Closed
	}

	if !r.scheduler.initialized || r.epoch != socket._epoch {
		return {}, .Handle_Closed
	}

	selected := connecting._deadline

	if !deadline_valid(r, deadline) || !deadline_valid(r, selected) {
		return {}, .Invalid_Config
	}

	if deadline.epoch != 0 && (selected.epoch == 0 || deadline.at < selected.at) {
		selected = deadline
	}

	for {
		effective, budget_error := connect_operation_deadline(socket, selected)

		if budget_error != nil {
			return {}, budget_error
		}

		selected = effective
		fd, error := operation_socket(socket, selected, .Connecting, .Write)

		if error != nil {
			if error == .Deadline_Exceeded || error == .Host_Cancelled {
				_ = close_connect(connecting)
			}

			return {}, error
		}

		connected, poll_error := connect_native_poll(fd)

		if poll_error != nil {
			_ = close_connect(connecting)
			return {}, poll_error
		}

		if connected {
			now := runtime_now(r)
			sync.lock(&rx.mu)
			slot, lookup_error := owned_socket_locked(socket, .Connecting)

			if lookup_error == nil {
				if selected.epoch != 0 && now >= selected.at {
					lookup_error = .Deadline_Exceeded
				} else {
					slot.kind = .Stream
					clear_wait_locked(rx, slot)
				}
			}

			sync.unlock(&rx.mu)

			if lookup_error != nil {
				if lookup_error == .Deadline_Exceeded || lookup_error == .Host_Cancelled {
					_ = close_connect(connecting)
				}

				return {}, lookup_error
			}

			return socket, {}
		}

		pending := wait_socket(socket, .Write, selected)

		if pending == nil {
			continue
		}

		if pending == .Deadline_Exceeded || pending == .Host_Cancelled {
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
	rx := socket_reactor(socket)

	if rx == nil {
		return {}, .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, error := lookup_socket_locked(socket)

	if error != nil {
		return {}, error
	}

	if slot.kind != .Connecting {
		return {}, .Bad_Socket
	}

	endpoint, cause := net.bound_endpoint(slot.socket)

	if cause != .None {
		return {}, network_error(cause)
	}

	return endpoint, {}
}

// A connecting slot's deadline_ns is also its earliest lifetime cutoff while
// not armed. It remains separate from deadline_waiters, which counts interests.
connect_operation_deadline :: proc(socket: Socket, requested: Deadline) -> (Deadline, Error) {
	r := socket._runtime
	rx := socket_reactor(socket)

	if rx == nil {
		return {}, .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, error := lookup_socket_locked(socket)

	if error != nil {
		return {}, error
	}

	if slot.kind != .Connecting {
		return {}, .Bad_Socket
	}

	if slot.task != _current_task {
		return {}, .Wrong_Task
	}

	selected := requested

	if slot.deadline_ns > 0 && (selected.epoch == 0 || slot.deadline_ns < selected.at) {
		selected = {
			epoch = r.epoch,
			at    = slot.deadline_ns,
		}
	}

	if selected.epoch != 0 {
		set_wait_deadline_locked(rx, slot, selected.at)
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
		return {}, .Not_Initialized
	}

	if !udp_supported() {
		net.close(socket)
		return {}, .Unsupported_Operation
	} else {
		// Reactor backends operate on descriptors. The private TCP-typed field
		// is not used for TCP I/O on this slot: operation_socket checks its kind.
		handle, error := adopt_socket(r, owner, net.TCP_Socket(socket), .Datagram)

		return { _socket = handle }, error
	}
}

bind_udp :: proc(r: ^Runtime, owner: ^Task, endpoint: net.Endpoint) -> (Datagram_Socket, Error) {
	if r == nil || !r.scheduler.initialized {
		return {}, .Not_Initialized
	}

	if endpoint.address == nil || endpoint.port < 0 || endpoint.port > 65535 {
		return {}, .Invalid_Config
	}

	if !udp_supported() {
		return {}, .Unsupported_Operation
	} else {
		socket, cause := net.make_unbound_udp_socket(net.family_from_endpoint(endpoint))

		if cause != nil {
			return {}, network_error(cause)
		}

		if error := net.bind(socket, endpoint); error != .None {
			net.close(socket)
			return {}, network_error(error)
		}

		return adopt_udp(r, owner, socket)
	}
}

// Each successful call consumes exactly one message. Zero bytes with no error
// is a valid empty datagram, not EOF. dst must be nonempty. Truncation consumes
// that message, returns its copied prefix/source and Datagram_Truncated; the
// remainder is discarded, never returned as a second datagram. Pending consumes
// nothing and borrows dst only during this call; retry after the task resumes.
receive_udp :: proc(
	socket: Datagram_Socket,
	dst: []u8,
	deadline: Deadline = {},
) -> (int, net.Endpoint, Error) {
	if len(dst) == 0 {
		return 0, {}, .Invalid_Config
	}

	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Read)

		if error != nil {
			return 0, {}, error
		}

		n, peer, cause := net.recv_udp(net.UDP_Socket(fd), dst)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := operation_wait(socket._socket, .Read, deadline)

			if pending == nil {
				continue
			}

			return 0, {}, pending
		}

		if cause == .Excess_Truncated {
			return n, peer, .Datagram_Truncated
		}

		if cause != nil {
			return n, peer, network_error(cause)
		}

		return n, peer, {}
	}
}

// Sends one complete datagram, including an empty payload. Pending means no
// datagram was sent; retry the whole payload, never a stream-style remainder.
// src is borrowed only for this call. Larger/jumbo payloads are rejected before I/O.
send_udp :: proc(
	socket: Datagram_Socket,
	peer: net.Endpoint,
	src: []u8,
	deadline: Deadline = {},
) -> (int, Error) {
	if len(src) > MAX_DATAGRAM_PAYLOAD { return 0, .Invalid_Config }
	if peer.address == nil { return 0, .Invalid_Config }
	if peer.port <= 0 { return 0, .Invalid_Config }
	if peer.port > 65535 { return 0, .Invalid_Config }

	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Write)

		if error != nil {
			return 0, error
		}

		n, cause := net.send_udp(net.UDP_Socket(fd), src, peer)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := operation_wait(socket._socket, .Write, deadline)

			if pending == nil {
				continue
			}

			return 0, pending
		}

		if cause != nil {
			return n, network_error(cause)
		}

		ensure(n == len(src), "socket: a datagram send is whole or fails")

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
		return 0, {}, {}, .Invalid_Config
	}

	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Read)

		if error != nil {
			return 0, {}, {}, error
		}

		n, peer, metadata, cause := net.recv_udp_metadata(net.UDP_Socket(fd), dst)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := operation_wait(socket._socket, .Read, deadline)

			if pending == nil {
				continue
			}

			return 0, {}, {}, pending
		}

		if cause == .Excess_Truncated {
			return n, peer, metadata, .Datagram_Truncated
		}

		if cause != nil {
			return n, peer, metadata, network_error(cause)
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
	if u8(ecn) > 3 { return 0, .Invalid_Config }
	if len(src) > MAX_DATAGRAM_PAYLOAD { return 0, .Invalid_Config }
	if peer.address == nil { return 0, .Invalid_Config }
	if peer.port <= 0 { return 0, .Invalid_Config }
	if peer.port > 65535 { return 0, .Invalid_Config }

	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Write)

		if error != nil {
			return 0, error
		}

		n, cause := net.send_udp_ecn(net.UDP_Socket(fd), src, peer, ecn)

		if cause == .Interrupted {
			continue
		}

		if cause == .Would_Block {
			pending := operation_wait(socket._socket, .Write, deadline)

			if pending == nil {
				continue
			}

			return 0, pending
		}

		if cause != nil {
			return n, network_error(cause)
		}

		ensure(n == len(src), "socket: a datagram send is whole or fails")

		return n, {}
	}
}

// Capability failure leaves the socket usable for unmarked traffic.
udp_enable_ecn :: proc(socket: Datagram_Socket, family: net.Address_Family) -> (bool, Error) {
	rx := socket_reactor(socket._socket)

	if rx == nil {
		return false, .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, e := lookup_socket_locked(socket._socket)

	if e != nil {
		return false, e
	}

	if slot.kind != .Datagram {
		return false, .Bad_Socket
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
	rx := socket_reactor(socket._socket)

	if rx == nil {
		return { status = .Invalid_Socket }, .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, error := lookup_socket_locked(socket._socket)

	if error != nil {
		return { status = .Invalid_Socket }, error
	}

	if slot.kind != .Datagram {
		return { status = .Invalid_Socket }, .Bad_Socket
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
		return result, .Unsupported_Operation
	case .Invalid_Family:
		return result, .Invalid_Config
	case .Invalid_Socket:
		return result, .Bad_Socket
	case .Failed:
		return result, Platform_Error(result.native_error)
	}

	return result, Platform_Error(result.native_error)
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
wait_datagram :: proc(
	socket: Datagram_Socket,
	read,
	write: bool,
	deadline: Deadline = {},
) -> Error {
	return wait_directions(socket._socket, .Datagram, read, write, deadline)
}

// The body of wait_stream and wait_datagram, for a slot of kind.
wait_directions :: proc(
	socket: Socket,
	kind: Socket_Kind,
	read,
	write: bool,
	deadline: Deadline,
) -> Error {
	if !read && !write {
		return .Invalid_Config
	}

	r := socket._runtime
	rx := socket_reactor(socket)

	if rx == nil {
		return .Handle_Closed
	}

	if !deadline_valid(r, deadline) {
		return .Invalid_Config
	}

	now := operation_now(r) if deadline.epoch != 0 else 0

	if read && _current_task != nil && _current_task.read_dry == u32(socket._token) {
		_current_task.read_dry = 0
	}

	sync.lock(&rx.mu)
	settle_read_locked(rx)
	// A cancelled task may wait with a deadline: its teardown waits, bounded,
	// instead of yielding until the socket settles.
	slot, error := owned_socket_locked(socket, kind, teardown_wait = deadline.at != 0)

	if error == nil {
		directions: Directions
		if read {
			directions += { .Read }
		}

		if write {
			directions += { .Write }
		}

		if deadline.epoch != 0 && deadline.at <= now {
			// As in operation_socket: this Timeout consumes the recorded expiry.
			slot.expired -= directions
			error = .Deadline_Exceeded
		} else {
			error = stream_wait_locked(rx, slot, directions, deadline.at)
		}

		if is_error(error, .Pending) {
			error = arm_write_locked(rx, slot, directions)
		}
	}

	interrupt :=
		is_error(error, .Pending) &&
		deadline.at > 0 &&
		reactor_deadline_needs_interrupt_locked(rx, deadline.at)
	sync.unlock(&rx.mu)
	if interrupt {
		reactor_interrupt(rx)
	}

	return error
}

stream_wait_locked :: proc(
	r: ^Reactor,
	slot: ^Waiter,
	directions: Directions,
	deadline_ns: i64,
) -> Error {
	assert(directions != {})
	if take_expiry_locked(slot, directions, deadline_ns) {
		return .Deadline_Exceeded
	}

	ready := slot.ready & directions

	if ready != {} {
		slot.ready -= ready
		return {}
	}

	set_wait_locked(r, slot, directions, deadline_ns)

	return .Pending
}

// Shuts the write side of a stream the running task owns: the peer reads what
// was sent, then the end, while this side can still read.
shutdown_write :: proc(socket: Socket) -> Error {
	rx := socket_reactor(socket)

	if rx == nil {
		return .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, error := owned_socket_locked(socket, .Stream)

	if error != nil {
		return error
	}

	if cause := net.shutdown(slot.socket, .Send); cause != nil {
		return cause
	}

	return {}
}

// Validate a stream before transferring it to a callback adapter; no IO/wait.
check_stream_owner :: proc(socket: Socket) -> Error {
	rx := socket_reactor(socket)

	if rx == nil {
		return .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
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
	rx := socket_reactor(socket)

	if rx == nil {
		return .Invalid, .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, error := owned_socket_locked(socket, .Stream)

	if error != nil {
		return .Invalid, error
	}

	return socket_probe_once(slot.socket)
}

// Isolated compatibility probe for older cores. The supported compiler's
// qualified #defined(import.member) checks the import declaration scope, so
// use procedure-local using and unqualified probes.
connect_supported :: proc() -> bool {
	using net

	when #defined(TCP_NONBLOCKING_CONNECT_SUPPORTED) &&
	     #defined(begin_tcp_connect) &&
	     #defined(poll_tcp_connect) {
		return TCP_NONBLOCKING_CONNECT_SUPPORTED
	} else {
		return false
	}
}

connect_native_begin :: proc(endpoint: net.Endpoint) -> (net.TCP_Socket, bool, Error) {
	using net

	when #defined(TCP_NONBLOCKING_CONNECT_SUPPORTED) &&
	     #defined(begin_tcp_connect) &&
	     #defined(poll_tcp_connect) {
		when TCP_NONBLOCKING_CONNECT_SUPPORTED {
			socket, connected, cause := begin_tcp_connect(endpoint)

			if cause != nil {
				return 0, false, network_error(cause)
			}

			return socket, connected, {}
		}
	}

	return 0, false, .Unsupported_Operation
}

connect_native_poll :: proc(socket: net.TCP_Socket) -> (bool, Error) {
	using net

	when #defined(TCP_NONBLOCKING_CONNECT_SUPPORTED) &&
	     #defined(begin_tcp_connect) &&
	     #defined(poll_tcp_connect) {
		when TCP_NONBLOCKING_CONNECT_SUPPORTED {
			connected, cause := poll_tcp_connect(socket)

			if cause != nil {
				return false, network_error(cause)
			}

			return connected, {}
		}
	}

	return false, .Unsupported_Operation
}

// Probe without importing the optional callback adapter. Older cores may keep
// ordinary runtime TCP usable while lacking the net callback/Executor contract.
callback_transport_supported :: proc() -> bool {
	using net
	when #defined(Async_Connection) &&
	     #defined(Async_Executor) &&
	     #defined(Async_Operation) &&
	     #defined(Async_Result) &&
	     #defined(async_read) &&
	     #defined(async_write) &&
	     #defined(async_cancel) &&
	     #defined(async_close) {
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
