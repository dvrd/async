package async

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
adopt :: proc(r: ^Runtime, owner: ^Task, socket: net.TCP_Socket) -> (Socket, Error) {
	return adopt_socket(r, owner, socket, .Stream)
}

@(private)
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
	if !r.scheduler.initialized {
		net.close(socket); return {}, {kind = .Not_Initialized}
	}
	if !r.reactor.enabled {
		net.close(socket); return {}, {kind = .Unsupported}
	}
	if err := net.set_blocking(socket, false); err != nil {
		net.close(socket); return {}, {kind = .Network_Error, network_cause = err}
	}
	_ = net.set_option(socket, .No_SIGPIPE_From_EPIPE, true)
	s := &r.scheduler
	rx := &r.reactor
	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
 if error:=socket_admission_locked(r,owner);error.kind!=.None {
  net.close(socket);return {},error
 }
	index := rx.free_slots[rx.free_count - 1]
	slot := &rx.slots[index]
	generation := slot.generation + 1
	if generation == 0 do generation = 1
	slot.generation = generation
	token := (u64(generation) << 32) | u64(index + 1)
	if err := reactor_kernel_attach(rx, socket, token); err.kind != .None {
		net.close(socket); return {}, err
	}
	rx.free_count -= 1
	slot^ = {
		task       = owner,
		socket     = socket,
		generation = generation,
		previous   = -1,
		next       = owner.io_head,
		kind       = kind,
  deadline_ns = connect_deadline_ns,
	}
	if owner.io_head >= 0 do rx.slots[owner.io_head].previous = index
	owner.io_head = index
	return {_runtime = r, _epoch = r.epoch, _token = token}, {}
}

listen :: proc(
	r: ^Runtime,
	owner: ^Task,
	endpoint: net.Endpoint,
	backlog: int = 128,
) -> (
	Socket,
	Error,
) {
	if !r.scheduler.initialized do return {}, {kind = .Not_Initialized}
	if backlog <= 0 || backlog > int(max(i32)) do return {}, {kind = .Invalid_Config}
	socket, err := net.listen_tcp(endpoint, backlog)
	if err != nil do return {}, {kind = .Network_Error, network_cause = err}
	return adopt_socket(r, owner, socket, .Listener)
}

@(private)
lookup_socket_locked :: proc(socket: Socket) -> (^Waiter, int, Error) {
	r := socket._runtime
	if r == nil || !r.scheduler.initialized || r.epoch != socket._epoch do return nil, 0, {kind = .Closed}
	index := int(u32(socket._token)) - 1
	if index < 0 || index >= len(r.reactor.slots) do return nil, 0, {kind = .Invalid_Socket}
	slot := &r.reactor.slots[index]
	if slot.task == nil || slot.generation != u32(socket._token >> 32) do return nil, 0, {kind = .Closed}
	return slot, index, {}
}

@(private)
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
	if r == nil do return {}, {kind = .Closed}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, err := lookup_socket_locked(socket)
	if err.kind != .None do return {}, err
	if slot.kind != kind do return {}, {kind = .Invalid_Socket}
	if slot.task != _current_task do return {}, {kind = .Wrong_Task}
	if cancelled(slot.task) do return {}, {kind = .Cancelled}
	if deadline.epoch != 0 {
		if deadline.epoch != r.epoch do return {}, {kind = .Invalid_Config}
		if reactor_now(&r.reactor) >= deadline.at do return {}, {kind = .Timeout}
	}
	if direction in slot.expired {
		slot.expired -= {direction}; return {}, {kind = .Timeout}
	}
	return slot.socket, {}
}

@(private)
wait_socket :: proc(socket: Socket, direction: Direction, deadline: Deadline) -> Error {
	r := socket._runtime
	sync.lock(&r.reactor.mu)
	slot, _, err := lookup_socket_locked(socket)
	if err.kind == .None do err = reactor_wait_locked(&r.reactor, slot, direction, deadline.at)
	sync.unlock(&r.reactor.mu)
	if err.kind == .Pending && deadline.at > 0 do reactor_interrupt(&r.reactor)
	return err
}

// accept returns a caller-owned native descriptor. Register a child task and
// adopt the descriptor into it. Pending has already armed listener readiness.
accept :: proc(listener: Socket, deadline: Deadline = {}) -> (net.TCP_Socket, Error) {
	socket, err := operation_socket(listener, deadline, .Listener, .Read)
	if err.kind != .None do return {}, err
	for {
		client, _, cause := net.accept_tcp(socket)
		if cause == .Interrupted do continue
		if cause == .Would_Block {
			pending := wait_socket(listener, .Read, deadline)
			if pending.kind == .None do continue
			return {}, pending
		}
		if cause != .None do return {}, {kind = .Network_Error, network_cause = cause}
		return client, {}
	}
}

// Buffers are borrowed only during this call, including when Pending is
// returned. No read/write buffer pointer is retained by the runtime.
read :: proc(socket: Socket, dst: []byte, deadline: Deadline = {}) -> (int, Error) {
	fd, err := operation_socket(socket, deadline, .Stream, .Read)
	if err.kind != .None do return 0, err
	if len(dst) == 0 do return 0, {}
	for {
		n, cause := net.recv_tcp(fd, dst)
		if cause == .Interrupted do continue
		if cause == .Would_Block {
			pending := wait_socket(socket, .Read, deadline)
			if pending.kind == .None do continue
			return 0, pending
		}
		if cause != nil do return n, {kind = .Network_Error, network_cause = cause}
		if n == 0 do return 0, {kind = .Peer_Closed}
		return n, {}
	}
}

write :: proc(socket: Socket, src: []byte, deadline: Deadline = {}) -> (int, Error) {
	fd, err := operation_socket(socket, deadline, .Stream, .Write)
	if err.kind != .None do return 0, err
	if len(src) == 0 do return 0, {}
	for {
		n, send_error := socket_send_once(fd, src)
		if send_error.kind == .Pending {
			pending := wait_socket(socket, .Write, deadline)
			if pending.kind == .None do continue
			return 0, pending
		}
		if n == 0 && send_error.kind == .None do return 0, {kind = .No_Progress}
		return n, send_error
	}
}

// A running task exclusively uses its socket. An outside caller can close a
// suspended socket (waking its task), or cancel the task to stop running I/O.
close :: proc(socket: Socket) -> Error {
 return close_socket_kind(socket,.Stream,false)
}

@(private)
close_socket_kind :: proc(socket: Socket,kind:Socket_Kind,check_kind:bool) -> Error {
	r := socket._runtime
	if r == nil do return {kind = .Closed}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, index, err := lookup_socket_locked(socket)
	if err.kind != .None do return err
	if check_kind && slot.kind != kind do return {kind=.Invalid_Socket}
	s := &r.scheduler
	sync.lock(&s.mu)
	defer sync.unlock(&s.mu)
	owner := slot.task
	if owner.state == .Running && owner != _current_task do return {kind = .Task_Busy}
	was_waiting := slot.waiting != {}
	close_slot_locked(&r.reactor, index)
	if was_waiting && owner != _current_task && owner.state != .Done do wake_locked(s, owner)
	return {}
}

bound_endpoint :: proc(socket: Socket) -> (net.Endpoint, Error) {
	r := socket._runtime
	if r == nil do return {}, {kind = .Closed}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, err := lookup_socket_locked(socket)
	if err.kind != .None do return {}, err
	endpoint, cause := net.bound_endpoint(slot.socket)
	if cause != .None do return {}, {kind = .Network_Error, network_cause = cause}
	return endpoint, {}
}

set_option :: proc(socket: Socket, option: net.Socket_Option, value: any) -> Error {
	r := socket._runtime
	if r == nil do return {kind = .Closed}
	sync.lock(&r.reactor.mu)
	defer sync.unlock(&r.reactor.mu)
	slot, _, err := lookup_socket_locked(socket)
	if err.kind != .None do return err
	if cause := net.set_option(slot.socket, option, value); cause != nil do return {kind = .Network_Error, network_cause = cause}
	return {}
}

// Caller holds reactor then scheduler locks. Shared by socket adoption and
// outbound preflight; adoption repeats it after native setup to cover races.
@(private)
socket_admission_locked :: proc(r:^Runtime,owner:^Task)->Error {
 s:=&r.scheduler
 if owner==nil || owner.owner!=s { return {kind=.Not_Registered} }
 if s.stopping || cancelled(owner) { return {kind=.Cancelled} }
 if owner.state==.Done || owner.state==.Queued || (owner.state==.Running && owner!=_current_task) { return {kind=.Task_Busy} }
 if r.reactor.free_count==0 { return {kind=.Capacity} }
 return {}
}
