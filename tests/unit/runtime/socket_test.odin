#+build darwin, linux
package async_runtime

import "base:intrinsics"
import "core:net"
import "core:testing"
import "core:time"

@(test)
connect_keeps_waiter_layout_and_handle_storage_bounded :: proc(t: ^testing.T) {
	when size_of(rawptr) == 8 {
		testing.expect_value(t, size_of(Waiter), 64)
		testing.expect_value(t, size_of(Connecting_Socket), 48)
	}
}

@(test)
stream_union_retains_directions_and_accounts_earliest_wake_once :: proc(t: ^testing.T) {
	task: Task
	storage := [1]Waiter{{task = &task}}
	r := Reactor {
		slots = storage[:],
	}

	p := &storage[0]
	e := stream_wait_locked(&r, p, {.Read, .Write}, 100)
	testing.expect_value(t, e, .Pending)
	testing.expect_value(t, p.waiting, bit_set[Direction]{.Read, .Write})
	testing.expect_value(t, r.deadline_waiters, 1)
	e = stream_wait_locked(&r, p, {.Read}, 90)
	testing.expect_value(t, e, .Pending)
	testing.expect_value(t, p.waiting, bit_set[Direction]{.Read})
	testing.expect_value(t, r.deadline_waiters, 1)
	p.ready = {.Write}
	e = stream_wait_locked(&r, p, {.Read, .Write}, 100)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, p.ready, bit_set[Direction]{})
	p.expired = {.Read, .Write}
	p.expired_at = 100
	e = stream_wait_locked(&r, p, {.Read}, 100)
	testing.expect_value(t, e, .Deadline_Exceeded)
	testing.expect_value(t, p.expired, bit_set[Direction]{.Write})
	e = stream_wait_locked(&r, p, {.Write}, 200)
	testing.expect_value(t, e, .Pending)
	testing.expect_value(t, p.expired, bit_set[Direction]{})
	clear_wait_locked(&r, p)
	testing.expect_value(t, r.deadline_waiters, 0)
}

Slot_Fixture :: struct {
	r:        Runtime,
	task:     Task,
	slot:     ^Waiter,
	original: Waiter,
	live:     Socket,
}

slot_fixture_init :: proc(f: ^Slot_Fixture) {
	assert(init(&f.r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	f.task.io_head = -1
	f.task.affinity_worker = 1
	f.slot = &f.r.reactors[0].slots[1]
	f.original = f.slot^
	f.slot.task = &f.task
	f.slot.generation = 7
	f.slot.kind = .Stream
	f.slot.socket = net.TCP_Socket(-1)
	f.live = {
		_runtime = &f.r,
		_epoch   = f.r.epoch,
		_token   = (u64(7) << 32) | 2,
	}
}

slot_fixture_destroy :: proc(f: ^Slot_Fixture) {
	clear_wait_locked(&f.r.reactors[0], f.slot)
	f.slot^ = f.original
	assert(destroy(&f.r) == nil)
}

@(test)
handles_without_a_runtime_report_closed :: proc(t: ^testing.T) {
	zero: Socket
	buffer: [4]u8
	n, error := read(zero, buffer[:])
	testing.expect(t, n == 0 && error == .Handle_Closed)
	n, error = write(zero, buffer[:])
	testing.expect(t, n == 0 && error == .Handle_Closed)
	parts := [1][]u8{buffer[:]}
	n, error = write_parts(zero, parts[:])
	testing.expect(t, n == 0 && error == .Handle_Closed)
	testing.expect_value(t, write_room(zero), .Handle_Closed)
	_, error = accept(zero)
	testing.expect_value(t, error, .Handle_Closed)
	_, error = bound_endpoint(zero)
	testing.expect_value(t, error, .Handle_Closed)
	testing.expect_value(t, set_option(zero, .Reuse_Address, true), .Handle_Closed)
	queued, queue_error := unconfirmed(zero)
	testing.expect(t, queued == 0 && queue_error == .Handle_Closed)
	testing.expect_value(t, give_up(zero, time.Second), .Handle_Closed)
	testing.expect_value(t, give_up(zero, 0), .Invalid_Config)
	testing.expect_value(t, give_up(zero, GIVE_UP_FAREWELL_MAX + 1), .Invalid_Config)
	testing.expect_value(t, check_stream_owner(zero), .Handle_Closed)
	state, probe_error := probe_stream(zero)
	testing.expect(t, state == .Invalid && probe_error == .Handle_Closed)
	testing.expect_value(t, wait_stream(zero, true, false), .Handle_Closed)
	testing.expect_value(t, wait_stream(zero, false, false), .Invalid_Config)
	testing.expect_value(t, wait_datagram(Datagram_Socket{}, false, true), .Handle_Closed)
	testing.expect_value(t, close(zero), .Handle_Closed)
	testing.expect_value(t, close(Datagram_Socket{}), .Handle_Closed)
}

@(test)
lookup_rejects_another_epoch_an_unknown_index_and_a_stale_generation :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	found, index, error := lookup_socket_locked(f.live)
	testing.expect(t, found == f.slot && index == 1 && error == nil)
	other := f.live
	other._epoch += 1
	_, _, error = lookup_socket_locked(other)
	testing.expect_value(t, error, .Handle_Closed)

	for token in ([]u64{u64(7) << 32, (u64(7) << 32) | 3, (u64(7) << 32) | u64(max(u32))}) {
		other = f.live
		other._token = token
		_, _, error = lookup_socket_locked(other)
		testing.expectf(t, error == .Bad_Socket, "token %x: %v", token, error)
	}

	other = f.live
	other._token = (u64(8) << 32) | 2
	_, _, error = lookup_socket_locked(other)
	testing.expect_value(t, error, .Handle_Closed)
	other._token = (u64(7) << 32) | 1
	_, _, error = lookup_socket_locked(other)
	testing.expect_value(t, error, .Handle_Closed)
	idle: Runtime
	_, _, error = lookup_socket_locked({_runtime = &idle, _token = f.live._token})
	testing.expect_value(t, error, .Handle_Closed)
}

@(test)
owned_socket_checks_kind_owner_and_cancellation :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	previous := _current_task
	defer _current_task = previous
	_current_task = nil
	_, error := owned_socket_locked(f.live, .Listener)
	testing.expect_value(t, error, .Bad_Socket)
	_, error = owned_socket_locked(f.live, .Stream)
	testing.expect_value(t, error, .Wrong_Task)
	testing.expect_value(t, check_stream_owner(f.live), .Wrong_Task)
	_current_task = &f.task
	slot: ^Waiter
	slot, error = owned_socket_locked(f.live, .Stream)
	testing.expect(t, slot == f.slot && error == nil)
	testing.expect_value(t, check_stream_owner(f.live), nil)
	intrinsics.atomic_store(&f.task.cancel_requested, true)
	_, error = owned_socket_locked(f.live, .Stream)
	testing.expect_value(t, error, .Host_Cancelled)
	slot, error = owned_socket_locked(f.live, .Stream, teardown_wait = true)
	testing.expect(t, slot == f.slot && error == nil)
	testing.expect_value(t, check_stream_owner(f.live), .Host_Cancelled)
	state, probe_error := probe_stream(f.live)
	testing.expect(t, state == .Invalid && probe_error == .Host_Cancelled)
}

@(test)
deadline_valid_accepts_only_unset_or_this_runtimes_clock :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	testing.expect(t, deadline_valid(&r, {}))
	testing.expect(t, !deadline_valid(&r, {at = 5}), "a time without a clock")
	testing.expect(t, deadline_valid(&r, {epoch = r.epoch}))
	testing.expect(t, deadline_valid(&r, {epoch = r.epoch, at = 123}))
	testing.expect(t, !deadline_valid(&r, {epoch = r.epoch + 1, at = 123}), "another runtime's clock")
	testing.expect(t, deadline_valid(&r, deadline_after(&r, time.Second)))
}

@(test)
operations_time_out_or_return_before_touching_the_descriptor :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	previous := _current_task
	defer _current_task = previous
	_current_task = &f.task
	buffer: [4]u8
	passed := Deadline {
		epoch = f.r.epoch,
		at    = 1,
	}

	f.slot.expired = {.Read, .Write}
	n, error := read(f.live, buffer[:], passed)
	testing.expect(t, n == 0 && error == .Deadline_Exceeded)
	testing.expect_value(t, f.slot.expired, Directions{.Write})
	n, error = write(f.live, buffer[:], passed)
	testing.expect(t, n == 0 && error == .Deadline_Exceeded)
	testing.expect_value(t, f.slot.expired, Directions{})
	f.slot.expired = {.Write}
	f.slot.expired_at = reactor_now(&f.r.reactors[0])
	parts := [2][]u8{{}, buffer[:]}
	n, error = write_parts(f.live, parts[:])
	testing.expect(t, n == 0 && error == Platform_Error.EBADF)
	testing.expect_value(t, f.slot.expired, Directions{})
	f.slot.expired = {.Write}
	n, error = write(f.live, buffer[:], deadline_after(&f.r, time.Hour))
	testing.expect(t, n == 0 && error == Platform_Error.EBADF)
	testing.expect_value(t, f.slot.expired, Directions{})
	n, error = read(f.live, buffer[:], {epoch = f.r.epoch + 1, at = 1})
	testing.expect(t, n == 0 && error == .Invalid_Config)
	n, error = read(f.live, buffer[:0])
	testing.expect(t, n == 0 && error == nil)
	n, error = write(f.live, nil)
	testing.expect(t, n == 0 && error == nil)
	empty := [3][]u8{}
	n, error = write_parts(f.live, empty[:])
	testing.expect(t, n == 0 && error == nil)
	_, error = accept(f.live)
	testing.expect_value(t, error, .Bad_Socket)
	n, error = write(f.live, buffer[:])
	testing.expect(t, n == 0 && error == Platform_Error.EBADF)
}

@(test)
accept_and_send_udp_time_out_on_a_passed_deadline :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	previous := _current_task
	defer _current_task = previous
	_current_task = &f.task
	passed := Deadline {
		epoch = f.r.epoch,
		at    = 1,
	}

	f.slot.kind = .Listener
	f.slot.expired = {.Read}
	_, error := accept(f.live, passed)
	testing.expect_value(t, error, Error(General_Error.Deadline_Exceeded))
	testing.expect_value(t, f.slot.expired, Directions{})
	_, error = accept(f.live, passed)
	testing.expect_value(t, error, Error(General_Error.Deadline_Exceeded))
	_, error = accept(f.live, {epoch = f.r.epoch + 1, at = 1})
	testing.expect_value(t, error, Error(General_Error.Invalid_Config))

	f.slot.kind = .Datagram
	f.slot.expired = {.Write, .Read}
	datagram := Datagram_Socket{f.live}
	payload: [4]u8
	n: int
	n, error = send_udp(datagram, {net.IP4_Loopback, 53}, payload[:], passed)
	testing.expect(t, n == 0 && error == General_Error.Deadline_Exceeded)
	testing.expect_value(t, f.slot.expired, Directions{.Read})
}

@(test)
wait_stream_arms_reports_readiness_and_consumes_expiry :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	previous := _current_task
	defer _current_task = previous
	_current_task = &f.task
	testing.expect_value(t, wait_stream(f.live, false, false), .Invalid_Config)
	testing.expect_value(t, wait_stream(f.live, true, false, {epoch = f.r.epoch + 1, at = 5}), .Invalid_Config)
	f.slot.expired = {.Read, .Write}
	testing.expect_value(t, wait_stream(f.live, true, false, {epoch = f.r.epoch, at = 1}), .Deadline_Exceeded)
	testing.expect_value(t, f.slot.expired, Directions{.Write})
	f.slot.expired = {.Read}
	testing.expect_value(t, wait_stream(f.live, true, false), .Pending)
	testing.expect_value(t, f.slot.expired, Directions{})
	testing.expect_value(t, f.slot.waiting, Directions{.Read})
	testing.expect_value(t, f.r.reactors[0].deadline_waiters, 0)
	f.slot.ready = {.Write}
	testing.expect_value(t, wait_stream(f.live, true, true), nil)
	testing.expect_value(t, f.slot.ready, Directions{})
	testing.expect_value(t, wait_stream(f.live, true, false, deadline_after(&f.r, time.Hour)), .Pending)
	testing.expect_value(t, f.slot.waiting, Directions{.Read})
	testing.expect_value(t, f.r.reactors[0].deadline_waiters, 1)
	testing.expect_value(t, wait_datagram({_socket = f.live}, true, false), .Bad_Socket)
}

@(test)
listen_and_admission_refuse_before_opening_a_descriptor :: proc(t: ^testing.T) {
	task: Task
	socket, error := listen(nil, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, error, .Not_Initialized)
	testing.expect_value(t, socket, Socket{})
	idle: Runtime
	_, error = listen(&idle, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, error, .Not_Initialized)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
	defer destroy(&r)

	for backlog in ([]int{0, -1, int(max(i32)), int(max(i32)) + 1}) {
		_, error = listen(&r, &task, {net.IP4_Loopback, 0}, backlog)
		testing.expect_value(t, error, .Invalid_Config)
	}

	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], nil), .Not_Registered)
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &task), .Not_Registered)
	owner := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Waiting},
	}

	assert(register(&r, &owner) == nil)
	defer unregister(&r, &owner)
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), nil)

	for state in ([]Task_State{.Queued, .Running, .Done}) {
		owner.state = state
		testing.expectf(t, socket_admission_locked(&r, &r.reactors[0], &owner) == .Task_Busy, "%v", state)
	}

	owner.state = .Waiting
	intrinsics.atomic_store(&owner.cancel_requested, true)
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), .Host_Cancelled)
	intrinsics.atomic_store(&owner.cancel_requested, false)
	free_count := r.reactors[0].free_count
	r.reactors[0].free_count = 0
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), nil)
	r.io_used = r.io_capacity
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), .Capacity)
	r.reactors[0].free_count = free_count
	testing.expect(t, free_count > 0)
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), .Capacity)
	r.io_used = 0
}

@(test)
a_drained_direction_waits_without_touching_the_descriptor :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	previous := _current_task
	defer _current_task = previous
	_current_task = &f.task
	buffer: [4]u8
	f.slot.drained = {.Read}
	n, error := read(f.live, buffer[:], deadline_after(&f.r, time.Hour))
	testing.expect(t, n == 0 && error == .Pending)
	testing.expect_value(t, f.slot.waiting, Directions{.Read})
	testing.expect_value(t, f.r.reactors[0].deadline_waiters, 1)
	testing.expect_value(t, f.slot.probing, Directions{})
	n, error = read(f.live, buffer[:0])
	testing.expect(t, n == 0 && error == nil)
	n, error = write(f.live, buffer[:])
	testing.expect(t, n == 0 && error == Platform_Error.EBADF)
	testing.expect_value(t, f.slot.probing, Directions{.Write})
	testing.expect_value(t, f.slot.drained, Directions{.Read})
}

@(test)
operation_wait_spends_readiness_recorded_before_the_operation :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	previous := _current_task
	defer _current_task = previous
	_current_task = &f.task
	f.slot.ready = {.Read}
	f.slot.probing = {.Read}
	testing.expect_value(t, operation_wait(f.live, .Read, {}), .Pending)
	testing.expect_value(t, f.slot.ready, Directions{})
	testing.expect_value(t, f.slot.drained, Directions{.Read})
	testing.expect_value(t, f.slot.waiting, Directions{.Read})
	testing.expect(t, reactor_publish_locked(&f.r.reactors[0], f.slot, {directions = {.Read}}))
	testing.expect_value(t, f.slot.waiting, Directions{})
	testing.expect_value(t, f.slot.drained, Directions{})
	testing.expect_value(t, f.slot.probing, Directions{})
	testing.expect_value(t, operation_wait(f.live, .Read, {}), nil)
	testing.expect_value(t, f.slot.ready, Directions{})
	testing.expect_value(t, f.slot.probing, Directions{.Read})
	testing.expect_value(t, f.slot.drained, Directions{})
	f.slot.ready = {.Read}
	testing.expect_value(t, wait_socket(f.live, .Read, {}), nil)
	testing.expect_value(t, f.slot.drained, Directions{})
	testing.expect_value(t, wait_socket(f.live, .Read, {}), .Pending)
	testing.expect_value(t, f.slot.drained, Directions{})
	testing.expect(t, !reactor_publish_locked(&f.r.reactors[0], f.slot, {directions = {.Write}}))
	testing.expect_value(t, f.slot.waiting, Directions{.Read})
}

@(test)
a_short_read_drains_until_the_peer_ended_its_side :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	rx := &f.r.reactors[0]
	previous := _current_task
	_current_task = &f.task
	defer {
		_current_task = previous
	}

	f.slot.ready = {.Read}
	f.slot.probing = {.Read}
	read_emptied(f.live)
	testing.expect_value(t, f.task.read_emptied, u32(2))
	testing.expect_value(t, f.slot.drained, Directions{})
	other_worker := Worker{number = f.task.affinity_worker + 1}
	elsewhere := Reactor{worker = &other_worker}
	settle_read_locked(&elsewhere)
	testing.expect_value(t, f.task.read_emptied, u32(2))
	settle_read_locked(rx)
	testing.expect_value(t, f.task.read_emptied, u32(0))
	testing.expect_value(t, f.slot.drained, Directions{.Read})
	testing.expect_value(t, f.slot.ready, Directions{})
	f.slot.probing = {.Read}
	read_emptied(f.live)
	testing.expect(t, !reactor_publish_locked(rx, f.slot, {directions = {.Read}}))
	settle_read_locked(rx)
	testing.expect_value(t, f.slot.drained, Directions{})
	testing.expect_value(t, f.slot.ready, Directions{.Read})
	testing.expect(t, !reactor_publish_locked(rx, f.slot, {directions = {.Read}, closed = true}))
	testing.expect(t, f.slot.closed)
	f.slot.probing = {.Read}
	read_emptied(f.live)
	settle_read_locked(rx)
	testing.expect_value(t, f.slot.drained, Directions{})
	testing.expect_value(t, f.slot.ready, Directions{.Read})
	f.slot.closed = false
	other: Task
	f.slot.task = &other
	read_emptied(f.live)
	settle_read_locked(rx)
	f.slot.task = &f.task
	testing.expect_value(t, f.task.read_emptied, u32(0))
	testing.expect_value(t, f.slot.drained, Directions{})
}

@(test)
address_limit_key_groups_an_ipv6_address_by_its_first_64_bits :: proc(t: ^testing.T) {
	one := net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 1}
	two := net.IP6_Address{0x2001, 0xdb8, 1, 2, 0xffff, 0xffff, 0xffff, 0xfffe}
	other := net.IP6_Address{0x2001, 0xdb8, 1, 3, 0, 0, 0, 1}
	prefix := net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 0}
	testing.expect_value(t, address_limit_key(one), net.Address(prefix))
	testing.expect_value(t, address_limit_key(two), net.Address(prefix))
	testing.expect(t, address_limit_key(other) != address_limit_key(one))

	v4 := net.IP4_Address{10, 0, 0, 1}
	testing.expect_value(t, address_limit_key(v4), net.Address(v4))
	testing.expect(t, address_limit_key(net.IP4_Address{10, 0, 0, 2}) != address_limit_key(v4))

	mapped := net.IP6_Address{0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001}
	neighbour := net.IP6_Address{0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0002}
	testing.expect_value(t, address_limit_key(mapped), net.Address(mapped))
	testing.expect(t, address_limit_key(neighbour) != address_limit_key(mapped))
	testing.expect_value(t, address_limit_key(nil), net.Address(nil))
}
