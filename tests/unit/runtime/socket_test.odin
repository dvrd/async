#+build darwin, linux
package async_runtime

import "base:intrinsics"
import "core:net"
import "core:testing"
import "core:time"

@(test)
connect_keeps_waiter_layout_and_handle_storage_bounded :: proc(t: ^testing.T) {
	when size_of(rawptr) == 8 {
		// One cache line, with the cutoff of the recorded expiry.
		testing.expect_value(t, size_of(Waiter), 64)
		// 40 before a Socket named the worker whose reactor holds it.
		testing.expect_value(t, size_of(Connecting_Socket), 48)
	}
}

@(test)
stream_union_retains_directions_and_accounts_earliest_wake_once :: proc(t: ^testing.T) {
	task: Task
	// The deadline index requires real slot-relative addresses.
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
	// A later deadline drops the recorded expiry and waits again.
	e = stream_wait_locked(&r, p, {.Write}, 200)
	testing.expect_value(t, e, .Pending)
	testing.expect_value(t, p.expired, bit_set[Direction]{})
	clear_wait_locked(&r, p)
	testing.expect_value(t, r.deadline_waiters, 0)
}

// Slot_Fixture places one Stream slot in an initialized runtime by hand, with
// no descriptor behind it (-1), so the handle checks run without the network.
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

// A handle that never had a runtime is closed for every operation; a wait
// that names no direction is refused before the handle is looked at.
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
	_, error = accept(zero)
	testing.expect_value(t, error, .Handle_Closed)
	_, error = bound_endpoint(zero)
	testing.expect_value(t, error, .Handle_Closed)
	testing.expect_value(t, set_option(zero, .Reuse_Address, true), .Handle_Closed)
	testing.expect_value(t, check_stream_owner(zero), .Handle_Closed)
	state, probe_error := probe_stream(zero)
	testing.expect(t, state == .Invalid && probe_error == .Handle_Closed)
	testing.expect_value(t, wait_stream(zero, true, false), .Handle_Closed)
	testing.expect_value(t, wait_stream(zero, false, false), .Invalid_Config)
	testing.expect_value(t, wait_datagram(Datagram_Socket{}, false, true), .Handle_Closed)
	testing.expect_value(t, close(zero), .Handle_Closed)
	testing.expect_value(t, close(Datagram_Socket{}), .Handle_Closed)
}

// The token names a slot by index and generation, and the handle carries the
// runtime's epoch: each part must match the live slot.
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
	// Slot 0 has no task: a handle to it is closed whatever its generation.
	other._token = (u64(7) << 32) | 1
	_, _, error = lookup_socket_locked(other)
	testing.expect_value(t, error, .Handle_Closed)
	// A runtime that was never initialized owns no slot.
	idle: Runtime
	_, _, error = lookup_socket_locked({_runtime = &idle, _token = f.live._token})
	testing.expect_value(t, error, .Handle_Closed)
}

// Only the slot's own task uses it, as the kind it was opened for; a cancelled
// task is refused unless it waits for its teardown.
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

// A passed deadline or a recorded expiry times an operation out before the
// descriptor is used, consuming the expiry of that direction only; nothing to
// move returns at once. The slot's descriptor is -1, so any system call would
// fail with EBADF instead.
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
	// A cleared or later deadline wins over a recorded expiry, as in Go: the
	// expiry is dropped and the descriptor is reached (-1 is EBADF).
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
	// With a live check passed, the descriptor is reached: -1 is EBADF.
	n, error = write(f.live, buffer[:])
	testing.expect(t, n == 0 && error == Platform_Error.EBADF)
}

// accept and send_udp take a deadline as read does: a passed one times out
// before the descriptor is used and consumes the recorded expiry of that
// direction. The descriptor is -1, so a system call would fail with EBADF.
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

// wait_stream arms every named direction with one cutoff, reports a ready
// direction at once and consumes an expiry, which times it out only under a
// deadline no later than the one that fired; wait_datagram needs a datagram.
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
	// Without a deadline the recorded expiry is dropped and the wait arms. A
	// write wait asks the kernel for its event as well, which this slot
	// without a descriptor cannot have: write_wait_* in the integration suite.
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

// listen checks its runtime and backlog before it opens anything, and
// admission refuses an owner that cannot take a socket now.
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
	// Room in the runtime's io capacity, whether the worker has a free slot
	// or grows one: adopt takes its socket from that total (io_take).
	free_count := r.reactors[0].free_count
	r.reactors[0].free_count = 0
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), nil)
	r.io_used = r.io_capacity
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), .Capacity)
	// A free slot of the worker's own does not help once other workers hold
	// the whole total.
	r.reactors[0].free_count = free_count
	testing.expect(t, free_count > 0)
	testing.expect_value(t, socket_admission_locked(&r, &r.reactors[0], &owner), .Capacity)
	r.io_used = 0
}

// A direction whose last operation found the socket empty, with no event of
// it since, waits without a system call: the slot's descriptor is -1, so one
// would fail with EBADF. The other direction and an empty read still go on.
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

// operation_wait spends the readiness recorded before its operation began,
// which saw the socket empty after it, and drains the direction; an event
// that came while the operation ran ends the wait at once for a retry. The
// public wait_socket keeps its hint: readiness ends it, nothing is drained.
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
	// An event while the operation ran: published, it clears probing.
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
	// An event of the other direction leaves a waiting read alone.
	testing.expect(t, !reactor_publish_locked(&f.r.reactors[0], f.slot, {directions = {.Write}}))
	testing.expect_value(t, f.slot.waiting, Directions{.Read})
}

// A short read drains the direction like EAGAIN, unless an event reported
// the read side ended: its end is still to be read, and its edge came.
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

	// The short read notes the slot on its task; the task's next locked
	// socket call drains it.
	f.slot.ready = {.Read}
	f.slot.probing = {.Read}
	read_emptied(f.live)
	testing.expect_value(t, f.task.read_emptied, u32(2))
	testing.expect_value(t, f.slot.drained, Directions{})
	// A call on another worker's socket leaves the note for the task's own.
	other_worker := Worker{number = f.task.affinity_worker + 1}
	elsewhere := Reactor{worker = &other_worker}
	settle_read_locked(&elsewhere)
	testing.expect_value(t, f.task.read_emptied, u32(2))
	settle_read_locked(rx)
	testing.expect_value(t, f.task.read_emptied, u32(0))
	testing.expect_value(t, f.slot.drained, Directions{.Read})
	testing.expect_value(t, f.slot.ready, Directions{})
	// An event of the read side between the read and the call keeps it ready.
	f.slot.probing = {.Read}
	read_emptied(f.live)
	testing.expect(t, !reactor_publish_locked(rx, f.slot, {directions = {.Read}}))
	settle_read_locked(rx)
	testing.expect_value(t, f.slot.drained, Directions{})
	testing.expect_value(t, f.slot.ready, Directions{.Read})
	// Once the peer ended its side the end is still to be read.
	testing.expect(t, !reactor_publish_locked(rx, f.slot, {directions = {.Read}, closed = true}))
	testing.expect(t, f.slot.closed)
	f.slot.probing = {.Read}
	read_emptied(f.live)
	settle_read_locked(rx)
	testing.expect_value(t, f.slot.drained, Directions{})
	testing.expect_value(t, f.slot.ready, Directions{.Read})
	// A note of a slot that no longer belongs to the task is dropped.
	f.slot.closed = false
	other: Task
	f.slot.task = &other
	read_emptied(f.live)
	settle_read_locked(rx)
	f.slot.task = &f.task
	testing.expect_value(t, f.task.read_emptied, u32(0))
	testing.expect_value(t, f.slot.drained, Directions{})
}
