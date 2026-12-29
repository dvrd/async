#+feature using-stmt
package async_runtime

import "base:intrinsics"
import "core:net"
import "core:sync"
import "core:time"

Socket :: struct {
	_runtime: ^Runtime,
	_epoch:   u64,
	_token:   u64,
	_worker:  u32,
}

socket_reactor :: proc(socket: Socket) -> ^Reactor {
	r := socket._runtime

	if r == nil || int(socket._worker) >= len(r.reactors) {
		return nil
	}

	return &r.reactors[socket._worker]
}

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
		task           = owner,
		socket         = socket,
		generation     = generation,
		next           = u32(owner.io_head + 1),
		kind           = kind,
		deadline_ns    = connect_deadline_ns,
		farewell_until = slot.farewell_until,
	}

	if owner.io_head >= 0 {
		rx.slots[owner.io_head].previous = u32(index + 1)
	}

	owner.io_head = index
	return { _runtime = r, _epoch = r.epoch, _token = token, _worker = rx.worker.number - 1 }, {}
}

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

	if backlog <= 0 || backlog >= int(max(i32)) {
		return {}, .Invalid_Config
	}

	socket, err := net.listen_tcp(endpoint, backlog)

	if err != nil {
		return {}, network_error(err)
	}

	return adopt_socket(r, owner, socket, .Listener)
}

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

	if !deadline_valid(r, deadline) {
		return {}, .Invalid_Config
	}

	if deadline.epoch != 0 && now >= deadline.at {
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

wait_socket :: proc(socket: Socket, direction: Direction, deadline: Deadline) -> Error {
	return socket_wait(socket, direction, deadline, false)
}

operation_wait :: proc(socket: Socket, direction: Direction, deadline: Deadline) -> Error {
	return socket_wait(socket, direction, deadline, true)
}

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
			slot.probing += { direction }
		}
	}

	sync.unlock(&rx.mu)
	if interrupt {
		reactor_interrupt(rx)
	}

	return err
}

read_emptied :: proc(socket: Socket) {
	_current_task.read_emptied = u32(socket._token)
}

read_would_block :: proc(socket: Socket) -> bool {
	task := _current_task

	return task != nil && task.read_dry != 0 && task.read_dry == u32(socket._token)
}

settle_read_locked :: proc(r: ^Reactor) {
	task := _current_task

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

drain_locked :: proc(slot: ^Waiter, direction: Direction) {
	if direction in slot.probing {
		slot.ready -= { direction }
		slot.drained += { direction }
	}
}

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

WRITE_PARTS_MAX :: 128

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

write_room :: proc(socket: Socket) -> Error {
	fd := operation_socket(socket, {}, .Stream, .Write) or_return

	for !socket_has_room(fd) {
		operation_wait(socket, .Write, {}) or_return
	}

	return {}
}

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

address_limit_key :: proc(address: net.Address) -> net.Address {
	ip, is6 := address.(net.IP6_Address)

	if !is6 {
		return address
	}

	mapped := ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0 && ip[5] == 0xffff

	if mapped {
		return address
	}

	ip[4], ip[5], ip[6], ip[7] = 0, 0, 0, 0

	return ip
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

unconfirmed :: proc(socket: Socket) -> (int, Error) {
	rx := socket_reactor(socket)

	if rx == nil {
		return 0, .Handle_Closed
	}

	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, err := lookup_socket_locked(socket)

	if err != nil {
		return 0, err
	}

	return socket_unconfirmed(slot.socket)
}

GIVE_UP_FAREWELL_MAX :: 10 * time.Minute

give_up :: proc(socket: Socket, farewell: time.Duration) -> Error {
	if farewell < time.Second || farewell > GIVE_UP_FAREWELL_MAX {
		return .Invalid_Config
	}

	rx := socket_reactor(socket)

	if rx == nil {
		return .Handle_Closed
	}

	now := operation_now(socket._runtime)
	sync.lock(&rx.mu)
	defer sync.unlock(&rx.mu)
	slot, _, err := lookup_socket_locked(socket)

	if err != nil {
		return err
	}

	earlier_one_ended := i64(slot.farewell_until) * i64(time.Second) <= now
	says, error := socket_give_up(slot.socket, farewell if earlier_one_ended else 0)

	if says {
		slot.farewell_until = u32((now + i64(farewell)) / i64(time.Second)) + 1
	}

	return error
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

	if intrinsics.atomic_load_explicit(&r.io_used, .Relaxed) >= r.io_capacity {
		return .Capacity
	}

	return {}
}

Connecting_Socket :: struct {
	_socket:   Socket,
	_deadline: Deadline,
}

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

Datagram_Socket :: struct {
	_socket: Socket,
}

MAX_DATAGRAM_PAYLOAD :: 65507

adopt_udp :: proc(r: ^Runtime, owner: ^Task, socket: net.UDP_Socket) -> (Datagram_Socket, Error) {
	if r == nil {
		net.close(socket)
		return {}, .Not_Initialized
	}

	if !udp_supported() {
		net.close(socket)
		return {}, .Unsupported_Operation
	} else {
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

wait_stream :: proc(socket: Socket, read, write: bool, deadline: Deadline = {}) -> Error {
	return wait_directions(socket, .Stream, read, write, deadline)
}

wait_datagram :: proc(
	socket: Datagram_Socket,
	read,
	write: bool,
	deadline: Deadline = {},
) -> Error {
	return wait_directions(socket._socket, .Datagram, read, write, deadline)
}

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

Stream_Probe :: enum {
	Invalid,
	Empty,
	Data,
	Closed,
}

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

udp_supported :: proc() -> bool {
	using net

	when #defined(UDP_DATAGRAM_BOUNDARIES_SUPPORTED) {
		return UDP_DATAGRAM_BOUNDARIES_SUPPORTED
	} else {
		return false
	}
}
