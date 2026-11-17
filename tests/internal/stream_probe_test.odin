#+build darwin, linux, freebsd, openbsd, netbsd
package async

import "base:intrinsics"
import rt "base:runtime"
import "core:bytes"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:sys/posix"
import "core:time"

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
probe_expect :: proc(socket: Socket, want: Stream_Probe, kind: Error_Kind = .None) {
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	value, error := probe_stream(socket)
	context = previous

	if value != want || error.kind != kind {
		fmt.eprintf(
			"STREAM_PROBE expected=%v actual=%v error=%v system=%d\n",
			want,
			value,
			error.kind,
			error.system_code,
		)
	}

	assert(value == want && error.kind == kind)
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
		assert(join(n.runtime).kind == .None)
	}

	assert(wait_idle(n.runtime).kind == .None)

	return completed
}

// None consumes an existing readiness hint; Pending is the armed wait. Neither
// result proves that bytes/FIN have arrived, so retry only through the scheduler.
probe_wait_readable :: proc(n: ^Probe_Node) -> Resume_Result {
	error := wait_stream(n.socket, true, false)
	assert(error.kind == .None || error.kind == .Pending)

	return error.kind == .None ? Resume_Result.Yield : Resume_Result.Waiting
}

probe_closed :: proc(n: ^Probe_Node) -> Resume_Result {
	observed, error := probe_stream(n.socket)
	assert(error.kind == .None)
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
		assert(count == 0 && error.kind == .Pending)
		assert(sleep_until(n.runtime, deadline).kind == .Pending)
		sync.lock(&n.runtime.reactor.mu)
		slot, _, lookup := lookup_socket_locked(n.socket)
		assert(lookup.kind == .None)
		before: [size_of(Waiter)]u8
		copy(before[:], (cast(^[size_of(Waiter)]u8)slot)[:])
		active, at, previous, next :=
			n.task.timer_active, n.task.timer_deadline, n.task.timer_previous, n.task.timer_next
		timers := n.runtime.reactor.timers
		sync.unlock(&n.runtime.reactor.mu)
		sync.lock(&n.track.mutex)
		allocations, frees := n.track.total_allocation_count, n.track.total_free_count
		sync.unlock(&n.track.mutex)

		for _ in 0 ..< 64 {
			probe_expect(n.socket, .Empty)
		}

		sync.lock(&n.track.mutex)
		assert(allocations == n.track.total_allocation_count && frees == n.track.total_free_count)
		sync.unlock(&n.track.mutex)
		sync.lock(&n.runtime.reactor.mu)
		assert(bytes.equal(before[:], (cast(^[size_of(Waiter)]u8)slot)[:]))
		assert(
			n.task.timer_active == active &&
			n.task.timer_deadline == at &&
			n.task.timer_previous == previous &&
			n.task.timer_next == next &&
			n.runtime.reactor.timers == timers,
		)
		sync.unlock(&n.runtime.reactor.mu)
	case 1, 2:
		if n.offset < n.length {
			observed, error := probe_stream(n.socket)
			assert(error.kind == .None)
			if observed == .Empty {
				return probe_wait_readable(n)
			}
			assert(observed == .Data)

			for _ in 0 ..< 32 {
				probe_expect(n.socket, .Data)
			}

			count, read_error := read(n.socket, n.got[n.offset:n.length])
			assert(read_error.kind == .None && count > 0)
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
		probe_expect({}, .Invalid, .Closed)
		bad := n.socket
		bad._epoch += 1
		probe_expect(bad, .Invalid, .Closed)
		bad = n.socket
		bad._token = 0
		probe_expect(bad, .Invalid, .Invalid_Socket)
		bad = n.socket
		bad._token += u64(1) << 32
		probe_expect(bad, .Invalid, .Closed)
		old := n.socket
		assert(close(old).kind == .None)
		fresh, error := adopt(n.runtime, &n.task, n.replacement)
		assert(error.kind == .None)
		assert(fresh._token != old._token)
		probe_expect(old, .Invalid, .Closed)
		probe_expect(fresh, .Empty)
	case 5:
		probe_expect(n.listener, .Invalid, .Invalid_Socket)
		probe_expect(n.datagram, .Invalid, .Invalid_Socket)
	case 6:
		assert(cancel(n.runtime, &n.task).kind == .None)
		probe_expect(n.socket, .Invalid, .Cancelled)
	case 7:
		probe_expect(n.socket, .Invalid, .Wrong_Task)
	case 8:
		observed, error := probe_stream(n.socket)

		if observed == .Empty {
			assert(error.kind == .None)
			return probe_wait_readable(n)
		}

		assert(observed == .Invalid && error.kind == .System_Error && error.system_code == i32(posix.ECONNRESET))
	}

	return .Done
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
				init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1, allocator = mem.tracking_allocator(&track)}).kind ==
				.None,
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

			assert(register(&runtime, &n.task).kind == .None)
			client, peer := probe_pair()
			socket, error := adopt(&runtime, &n.task, peer)
			assert(error.kind == .None)
			n.socket = socket

			if mode == 1 || mode == 2 {
				count, cause := net.send_tcp(client, payload[:length])
				assert(cause == nil && count == length)
			}

			if mode == 2 || mode == 3 {
				net.close(client)
			}

			assert(wake(&runtime, &n.task) && start(&runtime).kind == .None)
			testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
			testing.expect_value(t, n.done, 1)

			if mode == 1 || mode == 2 {
				testing.expect(t, bytes.equal(payload[:length], n.got[:length]))
			}

			if mode == 0 || mode == 1 {
				net.close(client)
			}

			assert(destroy(&runtime).kind == .None)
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
		assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 3}).kind == .None)
		n := Probe_Node {
			runtime = &runtime,
			mode    = mode,
		}

		n.task = {
			resume  = probe_resume,
			on_done = probe_done,
			data    = &n,
		}

		assert(register(&runtime, &n.task).kind == .None)
		client, peer := probe_pair()
		socket, error := adopt(&runtime, &n.task, peer)
		assert(error.kind == .None)
		n.socket = socket
		replacement_client, replacement_peer := probe_pair()

		if mode == 4 {
			n.replacement = replacement_peer
		} else {
			net.close(replacement_peer)
		}

		if mode == 5 {
			n.listener, error = listen(&runtime, &n.task, {net.IP4_Loopback, 0})
			assert(error.kind == .None)
			udp, udp_error := bind_udp(&runtime, &n.task, {net.IP4_Loopback, 0})
			assert(udp_error.kind == .None)
			n.datagram = udp._socket
		}

		assert(wake(&runtime, &n.task) && start(&runtime).kind == .None)
		testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
		testing.expect_value(t, n.done, 1)
		assert(destroy(&runtime).kind == .None)
		probe_expect(socket, .Invalid, .Closed)
		net.close(client)
		net.close(replacement_client)
	}

	fmt.println("STREAM_PROBE rejection_cells=3 stale_generation=true cancelled=true listener_udp=true")
}

@(test)
stream_probe_foreign_task_and_controller_cannot_observe_owner_socket :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 2, io_capacity = 1}).kind == .None)
	owner: Task
	owner.resume = proc(_: rawptr) -> Resume_Result {return .Waiting}
	assert(register(&runtime, &owner).kind == .None)
	client, peer := probe_pair()
	socket, error := adopt(&runtime, &owner, peer)
	assert(error.kind == .None)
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

	assert(register(&runtime, &n.task).kind == .None && wake(&runtime, &n.task) && start(&runtime).kind == .None)
	testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
	assert(unregister(&runtime, &owner).kind == .None)
	assert(wait_idle(&runtime).kind == .None && destroy(&runtime).kind == .None)
	net.close(client)
	testing.expect_value(t, n.done, 1)
}

@(test)
stream_probe_reports_real_peer_reset_as_error_not_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	n := Probe_Node {
		runtime = &runtime,
		mode    = 8,
	}

	n.task = {
		resume  = probe_resume,
		on_done = probe_done,
		data    = &n,
	}

	assert(register(&runtime, &n.task).kind == .None)
	client, peer := probe_pair()
	socket, error := adopt(&runtime, &n.task, peer)
	assert(error.kind == .None)
	n.socket = socket
	// Real OS abortive close generates ECONNRESET at the receiving endpoint.
	linger := posix.linger {
		l_onoff  = 1,
		l_linger = 0,
	}

	assert(posix.setsockopt(posix.FD(client), posix.SOL_SOCKET, .LINGER, &linger, size_of(linger)) == .OK)
	net.close(client)
	assert(wake(&runtime, &n.task) && start(&runtime).kind == .None)
	testing.expect(t, probe_wait_done(&n), "owned probe completion timed out")
	testing.expect_value(t, n.done, 1)
	assert(destroy(&runtime).kind == .None)
	fmt.println("STREAM_PROBE actual_peer_reset=ECONNRESET error_never_empty=true")
}

@(test)
stream_probe_completion_timeout_joins_before_node_and_peer_retire :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	runtime: Runtime
	assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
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

	assert(register(&runtime, &n.task).kind == .None)
	client, peer := probe_pair()
	socket, error := adopt(&runtime, &n.task, peer)
	assert(error.kind == .None)
	n.socket = socket
	sync.lock(&runtime.reactor.mu)
	hinted, _, hint_error := lookup_socket_locked(n.socket)
	assert(hint_error.kind == .None)
	hinted.ready += {.Read}
	sync.unlock(&runtime.reactor.mu)
	assert(wake(&runtime, &n.task) && start(&runtime).kind == .None)
	assert(wait_idle(&runtime).kind == .None)
	sync.lock(&runtime.reactor.mu)
	slot, _, lookup := lookup_socket_locked(n.socket)
	assert(lookup.kind == .None)
	waiting := slot.waiting
	sync.unlock(&runtime.reactor.mu)
	testing.expect(t, .Read in waiting)
	testing.expect(t, !probe_wait_done(&n, time.Millisecond))
	testing.expect_value(t, n.done, 1)
	testing.expect(t, runtime.scheduler.joined)
	testing.expect_value(t, runtime.reactor.free_count, 1)
	net.close(client)
	assert(destroy(&runtime).kind == .None)
}
