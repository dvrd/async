#+build darwin, linux
package async_runtime

import "base:intrinsics"
import "core:net"
import "core:testing"
import "core:time"

@(test)
connect_keeps_waiter_layout_and_handle_storage_bounded :: proc(t: ^testing.T) {
	when size_of(rawptr) == 8 {
		testing.expect_value(t, size_of(Waiter), 56)
		testing.expect_value(t, size_of(Connecting_Socket), 40)
	}
}

@(test)
stream_union_retains_directions_and_accounts_earliest_wake_once :: proc(t: ^testing.T) {
	slot: Waiter
	// The deadline index requires real slot-relative addresses.
	storage := [1]Waiter{slot}
	r := Reactor {
		slots = storage[:],
	}

	p := &storage[0]
	e := stream_wait_locked(&r, p, {.Read, .Write}, 100)
	testing.expect_value(t, e.kind, .Pending)
	testing.expect_value(t, p.waiting, bit_set[Direction]{.Read, .Write})
	testing.expect_value(t, r.deadline_waiters, 1)
	e = stream_wait_locked(&r, p, {.Read}, 90)
	testing.expect_value(t, e.kind, .Pending)
	testing.expect_value(t, p.waiting, bit_set[Direction]{.Read})
	testing.expect_value(t, r.deadline_waiters, 1)
	p.ready = {.Write}
	e = stream_wait_locked(&r, p, {.Read, .Write}, 100)
	testing.expect_value(t, e.kind, .None)
	testing.expect_value(t, p.ready, bit_set[Direction]{})
	p.expired = {.Read, .Write}
	e = stream_wait_locked(&r, p, {.Read}, 100)
	testing.expect_value(t, e.kind, .Timeout)
	testing.expect_value(t, p.expired, bit_set[Direction]{.Write})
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
	assert(init(&f.r, {workers = 1, task_capacity = 1, io_capacity = 2}).kind == .None)
	f.task.io_head = -1
	f.slot = &f.r.reactor.slots[1]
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
	clear_wait_locked(&f.r.reactor, f.slot)
	f.slot^ = f.original
	assert(destroy(&f.r).kind == .None)
}

// A handle that never had a runtime is closed for every operation; a wait
// that names no direction is refused before the handle is looked at.
@(test)
handles_without_a_runtime_report_closed :: proc(t: ^testing.T) {
	zero: Socket
	buffer: [4]u8
	n, error := read(zero, buffer[:])
	testing.expect(t, n == 0 && error.kind == .Closed)
	n, error = write(zero, buffer[:])
	testing.expect(t, n == 0 && error.kind == .Closed)
	parts := [1][]u8{buffer[:]}
	n, error = write_parts(zero, parts[:])
	testing.expect(t, n == 0 && error.kind == .Closed)
	_, error = accept(zero)
	testing.expect_value(t, error.kind, Error_Kind.Closed)
	_, error = bound_endpoint(zero)
	testing.expect_value(t, error.kind, Error_Kind.Closed)
	testing.expect_value(t, set_option(zero, .Reuse_Address, true).kind, Error_Kind.Closed)
	testing.expect_value(t, check_stream_owner(zero).kind, Error_Kind.Closed)
	state, probe_error := probe_stream(zero)
	testing.expect(t, state == .Invalid && probe_error.kind == .Closed)
	testing.expect_value(t, wait_stream(zero, true, false).kind, Error_Kind.Closed)
	testing.expect_value(t, wait_stream(zero, false, false).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, wait_datagram(Datagram_Socket{}, false, true).kind, Error_Kind.Closed)
	testing.expect_value(t, close(zero).kind, Error_Kind.Closed)
	testing.expect_value(t, close(Datagram_Socket{}).kind, Error_Kind.Closed)
}

// The token names a slot by index and generation, and the handle carries the
// runtime's epoch: each part must match the live slot.
@(test)
lookup_rejects_another_epoch_an_unknown_index_and_a_stale_generation :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	found, index, error := lookup_socket_locked(f.live)
	testing.expect(t, found == f.slot && index == 1 && error.kind == .None)
	other := f.live
	other._epoch += 1
	_, _, error = lookup_socket_locked(other)
	testing.expect_value(t, error.kind, Error_Kind.Closed)

	for token in ([]u64{u64(7) << 32, (u64(7) << 32) | 3, (u64(7) << 32) | u64(max(u32))}) {
		other = f.live
		other._token = token
		_, _, error = lookup_socket_locked(other)
		testing.expectf(t, error.kind == .Invalid_Socket, "token %x: %v", token, error.kind)
	}

	other = f.live
	other._token = (u64(8) << 32) | 2
	_, _, error = lookup_socket_locked(other)
	testing.expect_value(t, error.kind, Error_Kind.Closed)
	// Slot 0 has no task: a handle to it is closed whatever its generation.
	other._token = (u64(7) << 32) | 1
	_, _, error = lookup_socket_locked(other)
	testing.expect_value(t, error.kind, Error_Kind.Closed)
	// A runtime that was never initialized owns no slot.
	idle: Runtime
	_, _, error = lookup_socket_locked({_runtime = &idle, _token = f.live._token})
	testing.expect_value(t, error.kind, Error_Kind.Closed)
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
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Socket)
	_, error = owned_socket_locked(f.live, .Stream)
	testing.expect_value(t, error.kind, Error_Kind.Wrong_Task)
	testing.expect_value(t, check_stream_owner(f.live).kind, Error_Kind.Wrong_Task)
	_current_task = &f.task
	slot: ^Waiter
	slot, error = owned_socket_locked(f.live, .Stream)
	testing.expect(t, slot == f.slot && error.kind == .None)
	testing.expect_value(t, check_stream_owner(f.live).kind, Error_Kind.None)
	intrinsics.atomic_store(&f.task.cancel_requested, true)
	_, error = owned_socket_locked(f.live, .Stream)
	testing.expect_value(t, error.kind, Error_Kind.Cancelled)
	slot, error = owned_socket_locked(f.live, .Stream, teardown_wait = true)
	testing.expect(t, slot == f.slot && error.kind == .None)
	testing.expect_value(t, check_stream_owner(f.live).kind, Error_Kind.Cancelled)
	state, probe_error := probe_stream(f.live)
	testing.expect(t, state == .Invalid && probe_error.kind == .Cancelled)
}

@(test)
deadline_valid_accepts_only_unset_or_this_runtimes_clock :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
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
	testing.expect(t, n == 0 && error.kind == .Timeout)
	testing.expect_value(t, f.slot.expired, Directions{.Write})
	n, error = write(f.live, buffer[:], passed)
	testing.expect(t, n == 0 && error.kind == .Timeout)
	testing.expect_value(t, f.slot.expired, Directions{})
	// Without a deadline a recorded expiry still times out once.
	f.slot.expired = {.Write}
	parts := [2][]u8{{}, buffer[:]}
	n, error = write_parts(f.live, parts[:])
	testing.expect(t, n == 0 && error.kind == .Timeout)
	testing.expect_value(t, f.slot.expired, Directions{})
	n, error = read(f.live, buffer[:], {epoch = f.r.epoch + 1, at = 1})
	testing.expect(t, n == 0 && error.kind == .Invalid_Config)
	n, error = read(f.live, buffer[:0])
	testing.expect(t, n == 0 && error.kind == .None)
	n, error = write(f.live, nil)
	testing.expect(t, n == 0 && error.kind == .None)
	empty := [3][]u8{}
	n, error = write_parts(f.live, empty[:])
	testing.expect(t, n == 0 && error.kind == .None)
	_, error = accept(f.live)
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Socket)
	// With a live check passed, the descriptor is reached: -1 is EBADF.
	n, error = write(f.live, buffer[:])
	testing.expect(t, n == 0 && error.kind == .System_Error)
}

// wait_stream arms every named direction with one cutoff, reports a ready
// direction at once and consumes an expiry; wait_datagram needs a datagram.
@(test)
wait_stream_arms_reports_readiness_and_consumes_expiry :: proc(t: ^testing.T) {
	f: Slot_Fixture
	slot_fixture_init(&f)
	defer slot_fixture_destroy(&f)
	previous := _current_task
	defer _current_task = previous
	_current_task = &f.task
	testing.expect_value(t, wait_stream(f.live, false, false).kind, Error_Kind.Invalid_Config)
	testing.expect_value(t, wait_stream(f.live, true, false, {epoch = f.r.epoch + 1, at = 5}).kind, Error_Kind.Invalid_Config)
	f.slot.expired = {.Read, .Write}
	testing.expect_value(t, wait_stream(f.live, true, false, {epoch = f.r.epoch, at = 1}).kind, Error_Kind.Timeout)
	testing.expect_value(t, f.slot.expired, Directions{.Write})
	testing.expect_value(t, wait_stream(f.live, false, true).kind, Error_Kind.Timeout)
	testing.expect_value(t, f.slot.expired, Directions{})
	testing.expect_value(t, f.slot.waiting, Directions{})
	testing.expect_value(t, wait_stream(f.live, true, true).kind, Error_Kind.Pending)
	testing.expect_value(t, f.slot.waiting, Directions{.Read, .Write})
	testing.expect_value(t, f.r.reactor.deadline_waiters, 0)
	f.slot.ready = {.Write}
	testing.expect_value(t, wait_stream(f.live, true, true).kind, Error_Kind.None)
	testing.expect_value(t, f.slot.ready, Directions{})
	testing.expect_value(t, wait_stream(f.live, true, false, deadline_after(&f.r, time.Hour)).kind, Error_Kind.Pending)
	testing.expect_value(t, f.slot.waiting, Directions{.Read})
	testing.expect_value(t, f.r.reactor.deadline_waiters, 1)
	testing.expect_value(t, wait_datagram({_socket = f.live}, true, false).kind, Error_Kind.Invalid_Socket)
}

// listen checks its runtime and backlog before it opens anything, and
// admission refuses an owner that cannot take a socket now.
@(test)
listen_and_admission_refuse_before_opening_a_descriptor :: proc(t: ^testing.T) {
	task: Task
	socket, error := listen(nil, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
	testing.expect_value(t, socket, Socket{})
	idle: Runtime
	_, error = listen(&idle, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, error.kind, Error_Kind.Not_Initialized)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
	defer destroy(&r)

	for backlog in ([]int{0, -1, int(max(i32)), int(max(i32)) + 1}) {
		_, error = listen(&r, &task, {net.IP4_Loopback, 0}, backlog)
		testing.expect_value(t, error.kind, Error_Kind.Invalid_Config)
	}

	testing.expect_value(t, socket_admission_locked(&r, nil).kind, Error_Kind.Not_Registered)
	testing.expect_value(t, socket_admission_locked(&r, &task).kind, Error_Kind.Not_Registered)
	owner := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Waiting},
	}

	assert(register(&r, &owner).kind == .None)
	defer unregister(&r, &owner)
	testing.expect_value(t, socket_admission_locked(&r, &owner).kind, Error_Kind.None)

	for state in ([]Task_State{.Queued, .Running, .Done}) {
		owner.state = state
		testing.expectf(t, socket_admission_locked(&r, &owner).kind == .Task_Busy, "%v", state)
	}

	owner.state = .Waiting
	intrinsics.atomic_store(&owner.cancel_requested, true)
	testing.expect_value(t, socket_admission_locked(&r, &owner).kind, Error_Kind.Cancelled)
	intrinsics.atomic_store(&owner.cancel_requested, false)
	free_count := r.reactor.free_count
	r.reactor.free_count = 0
	testing.expect_value(t, socket_admission_locked(&r, &owner).kind, Error_Kind.Capacity)
	r.reactor.free_count = free_count
}
