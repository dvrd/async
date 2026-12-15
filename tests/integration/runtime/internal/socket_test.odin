#+build darwin, linux
package async_runtime

import "base:intrinsics"
import "core:bytes"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:time"
import rt "base:runtime"

Probe_Node :: struct {
	task:                       Task,
	runtime:                    ^Runtime,
	track:                      ^mem.Tracking_Allocator,
	socket, listener, datagram: Socket,
	mode, length, offset, done: int,
	got:                        [8]u8,
	completed:                  sync.Sema,
	replacement:                net.TCP_Socket,
}
probe_pair :: proc() -> (client, peer: net.TCP_Socket) {
	listener, cause := net.listen_tcp({net.IP4_Loopback, 0})
	assert(cause == nil)
	endpoint, error := net.bound_endpoint(listener)
	assert(error == nil)
	client, cause = net.dial_tcp(endpoint)
	assert(cause == nil)
	peer, _, cause = net.accept_tcp(listener)
	assert(cause == nil)
	net.close(listener)

	return
}
probe_expect :: proc(socket: Socket, want: Stream_Probe, kind: General_Error = nil) {
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	value, error := probe_stream(socket)
	context = previous

	if value != want || error != kind {
		fmt.eprintf(
			"STREAM_PROBE expected=%v actual=%v error=%v system=%d\n",
			want,
			value,
			error,
			i32(error.(Platform_Error) or_else .NONE),
		)
	}

	assert(value == want && error == kind)
}
probe_done :: proc(data: rawptr) {
	n := cast(^Probe_Node)data
	intrinsics.atomic_add(&n.done, 1)
	sync.post(&n.completed)
}

// Runnable-idle is not completion: a task may still borrow this node while
// waiting for IO. Always retire that borrow before peer close or stack reuse.
probe_wait_done :: proc(n: ^Probe_Node, timeout: time.Duration = time.Second) -> bool {
	completed := sync.sema_wait_with_timeout(&n.completed, timeout)

	if !completed {
		shutdown(n.runtime)
		assert(join(n.runtime) == nil)
	}

	assert(wait_idle(n.runtime) == nil)

	return completed
}

// None consumes an existing readiness hint; Pending is the armed wait. Neither
// result proves that bytes/FIN have arrived, so retry only through the scheduler.
probe_wait_readable :: proc(n: ^Probe_Node) -> Resume_Result {
	error := wait_stream(n.socket, true, false)
	assert(error == nil || error == .Pending)

	return error == nil ? Resume_Result.Yield : Resume_Result.Waiting
}

probe_closed :: proc(n: ^Probe_Node) -> Resume_Result {
	observed, error := probe_stream(n.socket)
	assert(error == nil)
	if observed == .Empty {
		return probe_wait_readable(n)
	}
	assert(observed == .Closed)
	probe_expect(n.socket, .Closed)

	return .Done
}

probe_resume :: proc(data: rawptr) -> Resume_Result {
	n := cast(^Probe_Node)data

	switch n.mode {
	case 0:
		// A real pending read and task timer are present before the observation.
		deadline := deadline_after(n.runtime, time.Second)
		scratch: [1]u8
		count, error := read(n.socket, scratch[:], deadline)
		assert(count == 0 && error == .Pending)
		assert(sleep_until(n.runtime, deadline) == .Pending)
		sync.lock(&n.runtime.reactors[0].mu)
		slot, _, lookup := lookup_socket_locked(n.socket)
		assert(lookup == nil)
		before: [size_of(Waiter)]u8
		copy(before[:], (cast(^[size_of(Waiter)]u8)slot)[:])
		active, at, heap_index := n.task.timer_active, n.task.timer_deadline, n.task.timer_heap_index
		heap_length := n.runtime.reactors[0].timer_count
		sync.unlock(&n.runtime.reactors[0].mu)
		sync.lock(&n.track.mutex)
		allocations, frees := n.track.total_allocation_count, n.track.total_free_count
		sync.unlock(&n.track.mutex)

		for _ in 0 ..< 64 {
			probe_expect(n.socket, .Empty)
		}

		sync.lock(&n.track.mutex)
		assert(allocations == n.track.total_allocation_count && frees == n.track.total_free_count)
		sync.unlock(&n.track.mutex)
		sync.lock(&n.runtime.reactors[0].mu)
		assert(bytes.equal(before[:], (cast(^[size_of(Waiter)]u8)slot)[:]))
		assert(
			n.task.timer_active == active &&
			n.task.timer_deadline == at &&
			n.task.timer_heap_index == heap_index &&
			n.runtime.reactors[0].timer_count == heap_length,
		)
		sync.unlock(&n.runtime.reactors[0].mu)
	case 1, 2:
		if n.offset < n.length {
			observed, error := probe_stream(n.socket)
			assert(error == nil)
			if observed == .Empty {
				return probe_wait_readable(n)
			}
			assert(observed == .Data)

			for _ in 0 ..< 32 {
				probe_expect(n.socket, .Data)
			}

			count, read_error := read(n.socket, n.got[n.offset:n.length])
			assert(read_error == nil && count > 0)
			n.offset += count

			if n.offset < n.length {
				return .Yield
			}
		}

		if n.mode == 2 {
			return probe_closed(n)
		}
		probe_expect(n.socket, .Empty)
	case 3:
		return probe_closed(n)
	case 4:
		probe_expect({}, .Invalid, .Handle_Closed)
		bad := n.socket
		bad._epoch += 1
		probe_expect(bad, .Invalid, .Handle_Closed)
		bad = n.socket
		bad._token = 0
		probe_expect(bad, .Invalid, .Bad_Socket)
		bad = n.socket
		bad._token += u64(1) << 32
		probe_expect(bad, .Invalid, .Handle_Closed)
		old := n.socket
		assert(close(old) == nil)
		fresh, error := adopt(n.runtime, &n.task, n.replacement)
		assert(error == nil)
		assert(fresh._token != old._token)
		probe_expect(old, .Invalid, .Handle_Closed)
		probe_expect(fresh, .Empty)
	case 5:
		probe_expect(n.listener, .Invalid, .Bad_Socket)
		probe_expect(n.datagram, .Invalid, .Bad_Socket)
	case 6:
		assert(cancel(n.runtime, &n.task) == nil)
		probe_expect(n.socket, .Invalid, .Host_Cancelled)
	case 7:
		probe_expect(n.socket, .Invalid, .Wrong_Task)
	case 8:
		observed, error := probe_stream(n.socket)

		if observed == .Empty {
			assert(error == nil)
			return probe_wait_readable(n)
		}

		assert(observed == .Invalid && error == Platform_Error.ECONNRESET)
	}

	return .Done
}

Datagram_Wait_Node :: struct {
	task:                Task,
	runtime:             ^Runtime,
	socket:              Datagram_Socket,
	stream:              Socket,
	sender:              net.UDP_Socket,
	phase:               int,
	pendings, timeouts:  int,
	got:                 [4]u8,
	received:            int,
	invalid, wrong_kind: Error,
	stream_wrong_kind:   Error,
	writable:            Error,
	deadline:            Deadline,
	completed:           sync.Sema,
}

datagram_wait_resume :: proc(data: rawptr) -> Resume_Result {
	n := cast(^Datagram_Wait_Node)data

	for {
		switch n.phase {
		case 0:
			// No datagram yet: a short read wait parks, and its expiry is
			// reported once by the next wait under the same deadline (a later
			// one would drop it).
			if n.deadline == {} {
				n.deadline = deadline_after(n.runtime, 20 * time.Millisecond)
			}
			error := wait_datagram(n.socket, true, false, n.deadline)
			if error == .Pending {
				n.pendings += 1
				return .Waiting
			}
			if error == .Deadline_Exceeded {
				n.timeouts += 1
				n.phase = 1
				continue
			}
			assert(error == nil)
			return .Yield
		case 1:
			n.invalid = wait_datagram(n.socket, false, false)
			n.wrong_kind = wait_datagram({_socket = n.stream}, true, false)
			n.stream_wrong_kind = wait_stream(n.socket._socket, true, false)
			n.writable = wait_datagram(n.socket, false, true)
			endpoint, error := udp_bound_endpoint(n.socket)
			assert(error == nil)
			payload := [4]u8{1, 2, 3, 4}
			sent, cause := net.send_udp(n.sender, payload[:], endpoint)
			assert(cause == nil && sent == 4)
			n.phase = 2
		case 2:
			fd, error := operation_socket(n.socket._socket, {}, .Datagram, .Read)
			assert(error == nil)
			count, _, cause := net.recv_udp(net.UDP_Socket(fd), n.got[:])
			if cause == nil {
				n.received = count
				return .Done
			}
			assert(cause == .Would_Block)
			// Read and write together, as a capsule holding a pending datagram does.
			wait := wait_datagram(n.socket, true, true, deadline_after(n.runtime, time.Second))
			if wait == .Pending {
				return .Waiting
			}
			assert(wait == nil)
		}
	}
}

// socket_close_on_exec reports FD_CLOEXEC on the descriptor behind a handle.
socket_close_on_exec :: proc(socket: Socket) -> bool {
	sync.lock(&socket._runtime.reactors[0].mu)
	slot, _, error := lookup_socket_locked(socket)
	sync.unlock(&socket._runtime.reactors[0].mu)
	assert(error == nil)
	flags := posix.fcntl(posix.FD(slot.socket), .GETFD)
	assert(flags >= 0)
	return flags & posix.FD_CLOEXEC != 0
}

@(test)
connect_earlier_finish_budget_survives_readiness_and_later_retry :: proc(t: ^testing.T) {
	listener, cause := net.listen_tcp({net.IP4_Loopback, 0})
	assert(cause == nil)
	defer net.close(listener)
	endpoint, be := net.bound_endpoint(listener)
	assert(be == .None)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}

	assert(register(&r, &task) == nil)
	initial := deadline_after(&r, time.Second)
	connecting, error := begin_connect(&r, &task, endpoint, initial)
	assert(error == nil)
	// Model a parked finish that selected an earlier1ms budget, followed by the
	// reactor's readiness wake before the task resumes after that budget elapsed.
	slot := &r.reactors[0].slots[0]
	earlier := deadline_after(&r, time.Millisecond)
	set_wait_locked(&r.reactors[0], slot, {.Write}, earlier.at)
	time.sleep(2 * time.Millisecond)
	reactor_prepare_task(&r.reactors[0], &task)
	previous := _current_task
	previous_state := task.state
	_current_task = &task
	task.state = .Running
	defer {
		_current_task = previous
		task.state = previous_state
	}

	_, finish_error := finish_connect(connecting, deadline_after(&r, time.Second))
	testing.expect_value(t, finish_error, .Deadline_Exceeded)
	testing.expect_value(t, close_connect(connecting), .Handle_Closed)
	testing.expect_value(t, r.reactors[0].deadline_waiters, 0)
	testing.expect_value(t, r.reactors[0].slots[0].deadline_ns, i64(0))
}

@(test)
connect_zero_cutoff_retires_timed_waiter_once :: proc(t: ^testing.T) {
	listener, cause := net.listen_tcp({net.IP4_Loopback, 0})
	assert(cause == nil)
	defer net.close(listener)
	endpoint, be := net.bound_endpoint(listener)
	assert(be == .None)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}

	assert(register(&r, &task) == nil)
	connecting, error := begin_connect(&r, &task, endpoint, deadline_after(&r, time.Second))
	assert(error == nil)
	slot := &r.reactors[0].slots[0]
	set_wait_locked(&r.reactors[0], slot, {.Write}, slot.deadline_ns)
	previous := _current_task
	previous_state := task.state
	_current_task = &task
	task.state = .Running
	defer {
		_current_task = previous
		task.state = previous_state
	}

	_, finish_error := finish_connect(connecting, Deadline{at = 0, epoch = r.epoch})
	testing.expect_value(t, finish_error, .Deadline_Exceeded)
	testing.expect_value(t, close_connect(connecting), .Handle_Closed)
	testing.expect_value(t, r.reactors[0].deadline_waiters, 0)
}

@(test)
stream_probe_observes_owned_queue_without_consumption_or_readiness_mutation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	payload := [8]u8{23, 3, 3, 0, 3, 'a', 'b', 'c'}
	cells := 0

	for mode in 0 ..< 4 {
		lengths := [4]int{1, 2, 5, 8}

		for length in lengths {
			if (mode == 0 || mode == 3) && length != 1 {
				continue
			}

			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			runtime: Runtime
			assert(
				init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1, allocator = mem.tracking_allocator(&track)}) ==
				nil,
			)
			n := Probe_Node {
				runtime = &runtime,
				track   = &track,
				mode    = mode,
				length  = length,
			}

			n.task = {
				resume  = probe_resume,
				on_done = probe_done,
				data    = &n,
			}

			assert(register(&runtime, &n.task) == nil)
			client, peer := probe_pair()
			socket, error := adopt(&runtime, &n.task, peer)
			assert(error == nil)
			n.socket = socket

			if mode == 1 || mode == 2 {
				count, cause := net.send_tcp(client, payload[:length])
				assert(cause == nil && count == length)
			}

			if mode == 2 || mode == 3 {
				net.close(client)
			}

			assert(wake(&runtime, &n.task) && start(&runtime) == nil)
			testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
			testing.expect_value(t, n.done, 1)

			if mode == 1 || mode == 2 {
				testing.expect(t, bytes.equal(payload[:length], n.got[:length]))
			}

			if mode == 0 || mode == 1 {
				net.close(client)
			}

			assert(destroy(&runtime) == nil)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
			cells += 1
		}
	}

	fmt.println("STREAM_PROBE queue_cells=10 repeated_peek_nonconsuming=true pending_read_and_timer_unchanged=true")
	testing.expect_value(t, cells, 10)
}

@(test)
stream_probe_rejects_stale_wrong_kind_and_cancelled_handles :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)

	for mode in 4 ..< 7 {
		runtime: Runtime
		assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 3}) == nil)
		n := Probe_Node {
			runtime = &runtime,
			mode    = mode,
		}

		n.task = {
			resume  = probe_resume,
			on_done = probe_done,
			data    = &n,
		}

		assert(register(&runtime, &n.task) == nil)
		client, peer := probe_pair()
		socket, error := adopt(&runtime, &n.task, peer)
		assert(error == nil)
		n.socket = socket
		replacement_client, replacement_peer := probe_pair()

		if mode == 4 {
			n.replacement = replacement_peer
		} else {
			net.close(replacement_peer)
		}

		if mode == 5 {
			n.listener, error = listen(&runtime, &n.task, {net.IP4_Loopback, 0})
			assert(error == nil)
			udp, udp_error := bind_udp(&runtime, &n.task, {net.IP4_Loopback, 0})
			assert(udp_error == nil)
			n.datagram = udp._socket
		}

		assert(wake(&runtime, &n.task) && start(&runtime) == nil)
		testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
		testing.expect_value(t, n.done, 1)
		assert(destroy(&runtime) == nil)
		probe_expect(socket, .Invalid, .Handle_Closed)
		net.close(client)
		net.close(replacement_client)
	}

	fmt.println("STREAM_PROBE rejection_cells=3 stale_generation=true cancelled=true listener_udp=true")
}

@(test)
stream_probe_foreign_task_and_controller_cannot_observe_owner_socket :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 2, io_capacity = 1}) == nil)
	owner: Task
	owner.resume = proc(_: rawptr) -> Resume_Result {return .Waiting}
	assert(register(&runtime, &owner) == nil)
	client, peer := probe_pair()
	socket, error := adopt(&runtime, &owner, peer)
	assert(error == nil)
	probe_expect(socket, .Invalid, .Wrong_Task)
	n := Probe_Node {
		runtime = &runtime,
		socket  = socket,
		mode    = 7,
	}

	n.task = {
		resume  = probe_resume,
		on_done = probe_done,
		data    = &n,
	}

	assert(register(&runtime, &n.task) == nil && wake(&runtime, &n.task) && start(&runtime) == nil)
	testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
	assert(unregister(&runtime, &owner) == nil)
	assert(wait_idle(&runtime) == nil && destroy(&runtime) == nil)
	net.close(client)
	testing.expect_value(t, n.done, 1)
}

@(test)
stream_probe_reports_real_peer_reset_as_error_not_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	n := Probe_Node {
		runtime = &runtime,
		mode    = 8,
	}

	n.task = {
		resume  = probe_resume,
		on_done = probe_done,
		data    = &n,
	}

	assert(register(&runtime, &n.task) == nil)
	client, peer := probe_pair()
	socket, error := adopt(&runtime, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	// Real OS abortive close generates ECONNRESET at the receiving endpoint.
	linger := posix.linger {
		l_onoff  = 1,
		l_linger = 0,
	}

	assert(posix.setsockopt(posix.FD(client), posix.SOL_SOCKET, .LINGER, &linger, size_of(linger)) == .OK)
	net.close(client)
	assert(wake(&runtime, &n.task) && start(&runtime) == nil)
	testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
	testing.expect_value(t, n.done, 1)
	assert(destroy(&runtime) == nil)
	fmt.println("STREAM_PROBE actual_peer_reset=ECONNRESET error_never_empty=true")
}

@(test)
stream_probe_completion_timeout_joins_before_node_and_peer_retire :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	n := Probe_Node {
		runtime = &runtime,
		mode    = 1,
		length  = 1,
	}

	n.task = {
		resume  = probe_resume,
		on_done = probe_done,
		data    = &n,
	}

	assert(register(&runtime, &n.task) == nil)
	client, peer := probe_pair()
	socket, error := adopt(&runtime, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	sync.lock(&runtime.reactors[0].mu)
	hinted, _, hint_error := lookup_socket_locked(n.socket)
	assert(hint_error == nil)
	hinted.ready += {.Read}
	sync.unlock(&runtime.reactors[0].mu)
	assert(wake(&runtime, &n.task) && start(&runtime) == nil)
	assert(wait_idle(&runtime) == nil)
	sync.lock(&runtime.reactors[0].mu)
	slot, _, lookup := lookup_socket_locked(n.socket)
	assert(lookup == nil)
	waiting := slot.waiting
	sync.unlock(&runtime.reactors[0].mu)
	testing.expect(t, .Read in waiting)
	testing.expect(t, !probe_wait_done(&n, time.Millisecond))
	testing.expect_value(t, n.done, 1)
	testing.expect(t, runtime.scheduler.joined)
	testing.expect_value(t, runtime.reactors[0].free_count, 1)
	net.close(client)
	assert(destroy(&runtime) == nil)
}

@(test)
udp_fragmentation_borrow_checks_kind_generation_and_closure :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	owner := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Waiting},
	}

	assert(register(&r, &owner) == nil)

	for endpoint in ([]net.Endpoint{{net.IP4_Loopback, 0}, {net.IP6_Loopback, 0}}) {
		socket, error := bind_udp(&r, &owner, endpoint)
		assert(error == nil)
		family := net.family_from_endpoint(endpoint)
		policy, pe := udp_disable_fragmentation(socket, family)
		testing.expect(t, pe == nil && policy.status == .Configured)
		observed, qe := udp_fragmentation_policy(socket, family)
		testing.expect(t, qe == nil && observed == policy)
		_, invalid := udp_disable_fragmentation(socket, net.Address_Family(17))
		testing.expect(t, invalid == .Invalid_Config)
		assert(close(socket) == nil)
		replacement, re := bind_udp(&r, &owner, endpoint)
		assert(re == nil)
		_, stale := udp_disable_fragmentation(socket, family)
		testing.expect(t, stale == .Handle_Closed)
		assert(close(replacement) == nil)
	}

	tcp, create_error := net.create_socket(.IP4, .TCP)
	assert(create_error == nil)
	handle, adopt_error := adopt(&r, &owner, tcp.(net.TCP_Socket))
	assert(adopt_error == nil)
	_, wrong_kind := udp_disable_fragmentation({_socket = handle}, .IP4)
	testing.expect(t, wrong_kind == .Bad_Socket)
	assert(close(handle) == nil)
	assert(unregister(&r, &owner) == nil)
	assert(destroy(&r) == nil)
	_, closed := udp_disable_fragmentation({}, .IP4)
	testing.expect(t, closed == .Handle_Closed)
}

@(test)
adopt_and_listen_refuse_a_missing_runtime_and_an_unusable_backlog :: proc(t: ^testing.T) {
	task: Task
	socket, error := listen(nil, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, error, .Not_Initialized)
	testing.expect_value(t, socket, Socket{})

	// adopt consumes the descriptor even when it refuses it.
	raw, create_error := net.create_socket(.IP4, .TCP)
	assert(create_error == nil)
	socket, error = adopt(nil, &task, raw.(net.TCP_Socket))
	testing.expect_value(t, error, .Not_Initialized)

	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)

	for backlog in ([]int{0, -1, int(max(i32)), int(max(i32)) + 1}) {
		_, error = listen(&r, &task, {net.IP4_Loopback, 0}, backlog)
		testing.expect_value(t, error, .Invalid_Config)
	}
}

@(test)
wait_datagram_arms_both_directions_on_an_owned_datagram_socket :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	n := Datagram_Wait_Node {
		runtime = &r,
	}
	n.task = {
		resume = datagram_wait_resume,
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Datagram_Wait_Node)data).completed)
		},
		data = &n,
	}
	assert(register(&r, &n.task) == nil)
	socket, error := bind_udp(&r, &n.task, {net.IP4_Loopback, 0})
	assert(error == nil)
	n.socket = socket
	client, peer := probe_pair()
	defer net.close(client)
	n.stream, error = adopt(&r, &n.task, peer)
	assert(error == nil)
	sender, cause := net.make_unbound_udp_socket(.IP4)
	assert(cause == nil)
	defer net.close(sender)
	n.sender = sender

	// Outside its task the socket refuses the wait.
	testing.expect_value(t, wait_datagram(socket, true, false), .Wrong_Task)
	assert(wake(&r, &n.task) && start(&r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 5 * time.Second), "datagram wait timed out")
	assert(wait_idle(&r) == nil)
	testing.expect(t, n.pendings >= 1)
	testing.expect_value(t, n.timeouts, 1)
	testing.expect_value(t, n.invalid, .Invalid_Config)
	testing.expect_value(t, n.wrong_kind, .Bad_Socket)
	testing.expect_value(t, n.stream_wrong_kind, .Bad_Socket)
	testing.expect(t, n.writable == nil || n.writable == .Pending)
	testing.expect_value(t, n.received, 4)
	testing.expect_value(t, n.got, [4]u8{1, 2, 3, 4})
	assert(destroy(&r) == nil)
	testing.expect_value(t, wait_datagram(socket, true, false), .Handle_Closed)
}

@(test)
listen_accept_connect_and_bind_udp_create_close_on_exec_descriptors :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 4}) == nil)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}
	assert(register(&r, &task) == nil)
	previous := _current_task
	previous_state := task.state
	_current_task = &task
	task.state = .Running
	defer {
		_current_task = previous
		task.state = previous_state
	}

	listener, listen_error := listen(&r, &task, {net.IP4_Loopback, 0})
	assert(listen_error == nil)
	testing.expect(t, socket_close_on_exec(listener), "listen: FD_CLOEXEC clear")
	endpoint, endpoint_error := bound_endpoint(listener)
	assert(endpoint_error == nil)

	// A blocking dial, then a poll until the connection is in the accept
	// queue, so accept answers at once.
	peer, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	defer net.close(peer)
	sync.lock(&r.reactors[0].mu)
	listener_slot, _, lookup_error := lookup_socket_locked(listener)
	sync.unlock(&r.reactors[0].mu)
	assert(lookup_error == nil)
	ready := [1]posix.pollfd{{fd = posix.FD(listener_slot.socket), events = {.IN}}}
	testing.expect_value(t, posix.poll(raw_data(ready[:]), 1, 5000), i32(1))
	accepted, accept_error := accept(listener)
	assert(accept_error == nil)
	flags := posix.fcntl(posix.FD(accepted), .GETFD)
	testing.expect(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0, "accept: FD_CLOEXEC clear")
	net.close(accepted)

	connecting, connect_error := begin_connect(&r, &task, endpoint, deadline_after(&r, time.Second))
	assert(connect_error == nil)
	testing.expect(t, socket_close_on_exec(connecting._socket), "begin_connect: FD_CLOEXEC clear")
	assert(close_connect(connecting) == nil)

	for udp_endpoint in ([]net.Endpoint{{net.IP4_Loopback, 0}, {net.IP6_Loopback, 0}}) {
		datagram, bind_error := bind_udp(&r, &task, udp_endpoint)
		assert(bind_error == nil)
		testing.expect(t, socket_close_on_exec(datagram._socket), "bind_udp: FD_CLOEXEC clear")
		assert(close(datagram) == nil)
	}
	assert(close(listener) == nil)
}

@(test)
adopt_leaves_the_callers_close_on_exec_flag_as_it_was :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}
	assert(register(&r, &task) == nil)

	raw, create_error := net.create_socket(.IP4, .TCP)
	assert(create_error == nil)
	tcp := raw.(net.TCP_Socket)
	// Clear the flag, as a caller handing a descriptor to a child would.
	assert(posix.fcntl(posix.FD(tcp), .SETFD, i32(0)) == 0)
	stream, adopt_error := adopt(&r, &task, tcp)
	assert(adopt_error == nil)
	testing.expect(t, !socket_close_on_exec(stream), "adopt set FD_CLOEXEC")
	assert(close(stream) == nil)

	udp, udp_error := net.make_unbound_udp_socket(.IP4)
	assert(udp_error == nil)
	assert(posix.fcntl(posix.FD(udp), .SETFD, i32(0)) == 0)
	datagram, adopt_udp_error := adopt_udp(&r, &task, udp)
	assert(adopt_udp_error == nil)
	testing.expect(t, !socket_close_on_exec(datagram._socket), "adopt_udp set FD_CLOEXEC")
	assert(close(datagram) == nil)
}

// write_parts sends the parts as one byte stream: empty parts are skipped, at
// most WRITE_PARTS_MAX go out per call, nothing at all is 0 with no error, an
// expired deadline is .Timeout, and a peer that stops reading makes it
// .Pending with nothing taken.
@(test)
write_parts_sends_the_concatenation_of_its_parts :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	defer destroy(&r)
	task := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Done},
	}
	assert(register(&r, &task) == nil)
	previous := _current_task
	previous_state := task.state
	_current_task = &task
	task.state = .Running
	defer {
		_current_task = previous
		task.state = previous_state
	}
	client, peer := probe_pair()
	defer net.close(client)
	socket, adopt_error := adopt(&r, &task, peer)
	assert(adopt_error == nil)

	ab, cde := "ab", "cde"
	first := [4][]u8{nil, transmute([]u8)ab, {}, transmute([]u8)cde}
	n, error := write_parts(socket, first[:])
	testing.expect_value(t, n, 5)
	testing.expect_value(t, error, nil)
	// One octet a part, four more parts than one call takes.
	letters: [WRITE_PARTS_MAX + 4]u8
	many: [WRITE_PARTS_MAX + 4][]u8
	for &part, i in many {
		letters[i] = 'a' + u8(i % 26)
		part = letters[i:i + 1]
	}
	n, error = write_parts(socket, many[:])
	testing.expect_value(t, n, WRITE_PARTS_MAX)
	testing.expect_value(t, error, nil)
	empty := [3][]u8{}
	n, error = write_parts(socket, empty[:])
	testing.expect(t, n == 0 && error == nil)
	n, error = write_parts(socket, nil)
	testing.expect(t, n == 0 && error == nil)
	n, error = write_parts(socket, first[:], Deadline{at = 1, epoch = r.epoch})
	testing.expect(t, n == 0 && error == .Deadline_Exceeded, "an expired deadline")

	got: [5 + WRITE_PARTS_MAX]u8
	have := 0
	for have < len(got) {
		count, received := net.recv_tcp(client, got[have:])
		if received != nil || count <= 0 {
			break
		}
		have += count
	}
	testing.expect_value(t, string(got[:5]), "abcde")
	testing.expect_value(t, string(got[5:have]), string(letters[:WRITE_PARTS_MAX]))

	// The peer stops reading: the kernel's buffers fill.
	chunk := make([]u8, 64 << 10)
	defer delete(chunk)
	big := [2][]u8{chunk, chunk[:1000]}
	pending := false
	for _ in 0 ..< 4096 {
		n, error = write_parts(socket, big[:])
		if error == .Pending {
			pending = true
			testing.expect_value(t, n, 0)
			break
		}
		if !testing.expect_value(t, error, nil) || !testing.expect(t, n > 0 && n <= len(chunk) + 1000) {
			break
		}
	}
	testing.expect(t, pending, "a full socket is .Pending")
	assert(close(socket) == nil)
}

Write_Wait_Node :: struct {
	task:              Task,
	socket:            Socket,
	chunk:             []u8,
	sent, pendings:    int,
	total:             int,
	overran:           bool,
	failure:           Error,
	filled:            sync.Sema,
	completed:         sync.Sema,
}

// What the writer sends after the socket first refuses a write.
WRITE_WAIT_TOTAL :: 4 << 20
// A bound on what the kernel buffers before refusing one, past any
// autotuned send and receive buffer.
WRITE_WAIT_FILL_MAX :: 256 << 20

write_wait_resume :: proc(data: rawptr) -> Resume_Result {
	n := cast(^Write_Wait_Node)data

	for n.total == 0 || n.sent < n.total {
		left := len(n.chunk) if n.total == 0 else n.total - n.sent
		count, error := write(n.socket, n.chunk[:min(len(n.chunk), left)])

		if error == .Pending {
			n.pendings += 1

			// The peer reads nothing until the socket first fills: then the
			// writer has its total, and the reader is told what to expect.
			if n.total == 0 {
				n.total = n.sent + WRITE_WAIT_TOTAL
				sync.post(&n.filled)
			}

			return .Waiting
		}

		if n.total == 0 && n.sent >= WRITE_WAIT_FILL_MAX {
			n.overran = true
			sync.post(&n.filled)
			return .Done
		}

		if error != nil {
			n.failure = error
			if n.total == 0 {
				sync.post(&n.filled)
			}
			return .Done
		}

		n.sent += count
	}

	return .Done
}

// A write the full socket refused arms write readiness: the task wakes once
// the peer reads.
@(test)
write_pending_wakes_its_task_when_the_peer_reads :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n := Write_Wait_Node {
		chunk = make([]u8, 64 << 10),
	}
	defer delete(n.chunk)
	n.task = {
		data = &n,
		resume = write_wait_resume,
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Write_Wait_Node)data).completed)
		},
	}
	client, peer := probe_pair()
	defer net.close(client)
	// A small send buffer fills often. The receive buffer keeps its size:
	// Linux shrinking it on an open connection stalls every window for its
	// 200 ms timer, 26 s for the whole transfer.
	_ = net.set_option(peer, .Send_Buffer_Size, 16 << 10)
	assert(register(&r, &n.task) == nil)
	socket, error := adopt(&r, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	assert(wake(&r, &n.task) && start(&r) == nil)
	got := 0
	buffer: [16 << 10]u8
	// Reading only once the socket refused a write makes it fill however fast
	// the reader would drain it.
	filled := sync.sema_wait_with_timeout(&n.filled, 5 * time.Second)
	testing.expect(t, filled, "the socket never filled")
	testing.expect(t, !filled || !n.overran, "the socket took 256 MiB without refusing a write")
	total := n.total if filled else 0

	for got < total {
		count, cause := net.recv_tcp(client, buffer[:])
		if !testing.expect_value(t, cause, nil) || !testing.expect(t, count > 0) {
			break
		}
		got += count
	}

	if !testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 5 * time.Second), "the writer never finished") {
		return
	}

	testing.expect_value(t, n.failure, nil)
	testing.expect_value(t, got, total)
	testing.expect_value(t, n.sent, total)
}

Write_Arm_Node :: struct {
	task:      Task,
	socket:    Socket,
	calls:     int,
	first:     Error,
	second:    Error,
	completed: sync.Sema,
}

// wait_stream for a write on a socket with room arms the write event, which
// the kernel reports at once: the task wakes and its next wait finds the
// readiness.
@(test)
write_wait_stream_arms_the_write_event :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n := Write_Arm_Node{}
	n.task = {
		data = &n,
		resume = proc(data: rawptr) -> Resume_Result {
			n := cast(^Write_Arm_Node)data
			n.calls += 1
			if n.calls == 1 {
				n.first = wait_stream(n.socket, false, true)
				return .Waiting if n.first == .Pending else .Done
			}
			n.second = wait_stream(n.socket, false, true)
			return .Done
		},
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Write_Arm_Node)data).completed)
		},
	}
	client, peer := probe_pair()
	defer net.close(client)
	assert(register(&r, &n.task) == nil)
	socket, error := adopt(&r, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	assert(wake(&r, &n.task) && start(&r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 10 * time.Second), "the write event never came")
	// epoll keeps write interest from the attach: its event may have been
	// taken before the first wait, which then finds the readiness at once.
	if n.first == nil {
		testing.expect_value(t, n.calls, 1)
	} else {
		testing.expect_value(t, n.first, Error(General_Error.Pending))
		testing.expect_value(t, n.calls, 2)
		testing.expect_value(t, n.second, nil)
	}
}

Drained_Node :: struct {
	task:                   Task,
	socket:                 Socket,
	calls:                  int,
	first, second, third:   Error,
	drained, swapped_out:   bool,
	got:                    [8]u8,
	count:                  int,
	completed:              sync.Sema,
}

drained_resume :: proc(data: rawptr) -> Resume_Result {
	n := cast(^Drained_Node)data
	n.calls += 1
	buffer: [8]u8

	if n.calls == 1 {
		_, n.first = read(n.socket, buffer[:])
		slot, _, _ := lookup_socket_locked(n.socket)
		n.drained = .Read in slot.drained
		// The next read must not reach the descriptor: with -1 in its place a
		// system call would fail with EBADF.
		fd := slot.socket
		slot.socket = net.TCP_Socket(-1)
		_, n.second = read(n.socket, buffer[:])
		slot.socket = fd
		intrinsics.atomic_store(&n.swapped_out, true)
		return .Waiting
	}

	n.count, n.third = read(n.socket, n.got[:])

	return .Done
}

// A read that found the socket empty drains the direction: the next read
// waits without a system call, and data from the peer wakes the task, whose
// read then gets it.
@(test)
a_read_after_an_empty_one_waits_without_a_system_call :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n := Drained_Node{}
	n.task = {
		data = &n,
		resume = drained_resume,
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Drained_Node)data).completed)
		},
	}
	client, peer := probe_pair()
	defer net.close(client)
	assert(register(&r, &n.task) == nil)
	socket, error := adopt(&r, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	assert(wake(&r, &n.task) && start(&r) == nil)

	for !intrinsics.atomic_load(&n.swapped_out) {
		time.sleep(time.Millisecond)
	}

	_, cause := net.send_tcp(client, transmute([]u8)string("hello"))
	testing.expect_value(t, cause, nil)
	testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 10 * time.Second), "never woke")
	testing.expect_value(t, n.first, General_Error.Pending)
	testing.expect(t, n.drained, "an empty read drains the direction")
	testing.expect_value(t, n.second, General_Error.Pending)
	testing.expect_value(t, n.third, nil)
	testing.expect_value(t, string(n.got[:n.count]), "hello")
}

short_read_resume :: proc(data: rawptr) -> Resume_Result {
	n := cast(^Drained_Node)data
	n.calls += 1

	if n.calls == 1 {
		n.count, n.first = read(n.socket, n.got[:])
		// Noted on the task; the next read applies it under the lock.
		n.drained = n.task.read_emptied == u32(n.socket._token)
		slot, _, _ := lookup_socket_locked(n.socket)
		fd := slot.socket
		slot.socket = net.TCP_Socket(-1)
		buffer: [8]u8
		_, n.second = read(n.socket, buffer[:])
		slot.socket = fd
		intrinsics.atomic_store(&n.swapped_out, true)
		return .Waiting
	}

	n.count, n.third = read(n.socket, n.got[:])

	return .Done
}

// A read shorter than its buffer emptied the socket: the next read waits
// without a system call, and the peer's next bytes wake the task.
@(test)
a_short_read_drains_the_direction :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n := Drained_Node{}
	n.task = {
		data = &n,
		resume = short_read_resume,
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Drained_Node)data).completed)
		},
	}
	client, peer := probe_pair()
	defer net.close(client)
	_, cause := net.send_tcp(client, transmute([]u8)string("hi"))
	assert(cause == nil)
	// The bytes are in the peer's receive queue before the task first reads.
	for {
		state, _ := socket_probe_once(peer)
		if state == .Data {
			break
		}
		time.sleep(time.Millisecond)
	}
	assert(register(&r, &n.task) == nil)
	socket, error := adopt(&r, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	assert(wake(&r, &n.task) && start(&r) == nil)

	for !intrinsics.atomic_load(&n.swapped_out) {
		time.sleep(time.Millisecond)
	}

	testing.expect_value(t, n.first, nil)
	testing.expect_value(t, string(n.got[:n.count]), "hi")
	_, cause = net.send_tcp(client, transmute([]u8)string("again"))
	testing.expect_value(t, cause, nil)
	testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 10 * time.Second), "never woke")
	testing.expect(t, n.drained, "a short read drains the direction")
	testing.expect_value(t, n.second, General_Error.Pending)
	testing.expect_value(t, n.third, nil)
	testing.expect_value(t, string(n.got[:n.count]), "again")
}

Ended_Node :: struct {
	task:         Task,
	socket:       Socket,
	first, second: Error,
	count:        int,
	got:          [8]u8,
	completed:    sync.Sema,
}

// The peer's bytes and its end arrive before the task reads: the read that
// gets the bytes is short, and the next one reports the end instead of
// waiting for an edge that came already.
@(test)
a_short_read_before_the_peers_end_still_reads_the_end :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n := Ended_Node{}
	n.task = {
		data = &n,
		resume = proc(data: rawptr) -> Resume_Result {
			n := cast(^Ended_Node)data
			if n.count == 0 {
				n.count, n.first = read(n.socket, n.got[:])
				if n.first == .Pending {
					n.count = 0
					return .Waiting
				}
			}

			buffer: [8]u8
			_, n.second = read(n.socket, buffer[:])
			if n.second == .Pending {
				return .Waiting
			}

			return .Done
		},
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Ended_Node)data).completed)
		},
	}
	client, peer := probe_pair()
	defer net.close(client)
	_, cause := net.send_tcp(client, transmute([]u8)string("hi"))
	assert(cause == nil)
	assert(posix.shutdown(posix.FD(client), .WR) == .OK)
	assert(register(&r, &n.task) == nil)
	socket, error := adopt(&r, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	assert(wake(&r, &n.task) && start(&r) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 10 * time.Second), "the end was never read")
	testing.expect_value(t, n.first, nil)
	testing.expect_value(t, string(n.got[:n.count]), "hi")
	testing.expect_value(t, n.second, General_Error.EOF)
}

Catch_Up_Node :: struct {
	task:                     Task,
	runtime:                  ^Runtime,
	socket:                   Socket,
	calls:                    int,
	first, second:            Error,
	drained_before:           bool,
	drained_after:            bool,
	got:                      [8]u8,
	count:                    int,
	send, sent, completed:    sync.Sema,
}

catch_up_resume :: proc(data: rawptr) -> Resume_Result {
	n := cast(^Catch_Up_Node)data
	n.calls += 1
	buffer: [8]u8

	if n.calls == 1 {
		_, n.first = read(n.socket, buffer[:])
		return .Yield
	}

	// The peer's data arrives while this callback runs, after the budget
	// since the worker's last poll: no other thread polls this reactor.
	sync.post(&n.send)
	sync.wait(&n.sent)
	time.sleep(2 * SCHEDULER_POLL_BUDGET)
	sync.lock(&task_reactor(n.runtime, &n.task).mu)
	slot, _, _ := lookup_socket_locked(n.socket)
	n.drained_before = .Read in slot.drained
	sync.unlock(&task_reactor(n.runtime, &n.task).mu)
	_ = runtime_now(n.runtime)
	sync.lock(&task_reactor(n.runtime, &n.task).mu)
	slot, _, _ = lookup_socket_locked(n.socket)
	n.drained_after = .Read in slot.drained
	sync.unlock(&task_reactor(n.runtime, &n.task).mu)
	n.count, n.second = read(n.socket, n.got[:])

	return .Done
}

// I/O before timers on a worker that polls its own reactor: a callback that
// reads the clock while its worker is overdue for a poll publishes what
// arrived first, so a read after the clock (a deadline's judgement) sees it
// instead of a drained direction.
@(test)
a_clock_read_overdue_for_a_poll_publishes_the_input_first :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n := Catch_Up_Node{runtime = &r}
	n.task = {
		data = &n,
		resume = catch_up_resume,
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Catch_Up_Node)data).completed)
		},
	}
	client, peer := probe_pair()
	defer net.close(client)
	assert(register(&r, &n.task) == nil)
	socket, error := adopt(&r, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	assert(wake(&r, &n.task) && start(&r) == nil)
	sync.wait(&n.send)
	_, cause := net.send_tcp(client, transmute([]u8)string("hello"))
	testing.expect_value(t, cause, nil)
	// The data is in the peer's receive queue before the callback goes on.
	time.sleep(10 * time.Millisecond)
	sync.post(&n.sent)
	testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 10 * time.Second), "never finished")
	testing.expect_value(t, n.first, General_Error.Pending)
	testing.expect(t, n.drained_before, "the empty read drained the direction")
	testing.expect(t, !n.drained_after, "the clock read polled the reactor")
	testing.expect_value(t, n.second, nil)
	testing.expect_value(t, string(n.got[:n.count]), "hello")
}

Dry_Node :: struct {
	task:                     Task,
	socket:                   Socket,
	calls:                    int,
	count:                    int,
	got:                      [8]u8,
	first, written, waited:   Error,
	after_read, after_write:  bool,
	after_wait, after_resume: bool,
	after_full:               bool,
	swapped_out:              bool,
	completed:                sync.Sema,
}

dry_resume :: proc(data: rawptr) -> Resume_Result {
	n := cast(^Dry_Node)data
	n.calls += 1

	if n.calls == 1 {
		n.count, n.first = read(n.socket, n.got[:])
		n.after_read = read_would_block(n.socket)
		_, n.written = write(n.socket, transmute([]u8)string("x"))
		n.after_write = read_would_block(n.socket)
		n.waited = wait_stream(n.socket, true, false)
		n.after_wait = read_would_block(n.socket)
		intrinsics.atomic_store(&n.swapped_out, true)
		return .Waiting
	}

	n.after_resume = read_would_block(n.socket)
	n.count, n.first = read(n.socket, n.got[:])
	n.after_full = read_would_block(n.socket)

	return .Done
}

// read_would_block holds from a read that found the socket short until the
// task waits for its input: a write in between keeps it, the wait ends it
// (the wait reports what came), and a read that fills its buffer does not
// set it.
@(test)
read_would_block_lasts_from_a_short_read_to_the_next_wait :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	defer destroy(&r)
	n := Dry_Node{}
	n.task = {
		data = &n,
		resume = dry_resume,
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^Dry_Node)data).completed)
		},
	}
	client, peer := probe_pair()
	defer net.close(client)
	_, cause := net.send_tcp(client, transmute([]u8)string("hi"))
	assert(cause == nil)
	for {
		state, _ := socket_probe_once(peer)
		if state == .Data {
			break
		}
		time.sleep(time.Millisecond)
	}
	assert(register(&r, &n.task) == nil)
	socket, error := adopt(&r, &n.task, peer)
	assert(error == nil)
	n.socket = socket
	assert(wake(&r, &n.task) && start(&r) == nil)

	for !intrinsics.atomic_load(&n.swapped_out) {
		time.sleep(time.Millisecond)
	}

	testing.expect_value(t, n.first, nil)
	testing.expect(t, n.after_read, "a short read sets the hint")
	testing.expect_value(t, n.written, nil)
	testing.expect(t, n.after_write, "a write keeps it")
	testing.expect_value(t, n.waited, General_Error.Pending)
	testing.expect(t, !n.after_wait, "the wait for input ends it")

	_, cause = net.send_tcp(client, transmute([]u8)string("12345678"))
	testing.expect_value(t, cause, nil)
	testing.expect(t, sync.sema_wait_with_timeout(&n.completed, 10 * time.Second), "never woke")
	testing.expect(t, !n.after_resume)
	testing.expect_value(t, n.first, nil)
	testing.expect_value(t, n.count, 8)
	testing.expect(t, !n.after_full, "a read that fills its buffer does not set it")
}
