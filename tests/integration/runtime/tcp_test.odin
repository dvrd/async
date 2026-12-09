#+build darwin, linux, freebsd, openbsd, netbsd
package async_test

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"

pair :: proc() -> (client, peer: net.TCP_Socket) {
	listener, err := net.listen_tcp({net.IP4_Loopback, 0})
	assert(err == nil)
	defer net.close(listener)
	ep, ep_err := net.bound_endpoint(listener)
	assert(ep_err == .None)
	client, err = net.dial_tcp(ep)
	assert(err == nil)
	var_err: net.Accept_Error
	peer, _, var_err = net.accept_tcp(listener)
	assert(var_err == .None)

	return
}

@(test)
tcp_read_pending_resumes_and_done_closes_owned_socket :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	testing.expect_value(t, async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1}), nil)
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		socket:   async.Socket,
		received: [1]byte,
		done:     int,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			n, err := async.read(v.socket, v.received[:])
			if err == .Pending {
				return .Waiting
			}
			assert(err == nil && n == 1)
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	async.register(&r, &task)
	socket, err := async.adopt(&r, &task, peer)
	assert(err == nil)
	v.socket = socket
	// Registration is explicit so initialization precedes wake.
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.reserve(&r, {8, 8}), nil)
	net.send_tcp(client, []byte{42})
	deadline := time.tick_now()
	for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(deadline) < 2 * time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, v.received[0], byte(42))
	buf: [1]byte
	n, recv_err := net.recv_tcp(client, buf[:])
	testing.expect_value(t, recv_err, nil)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, async.close(socket), .Handle_Closed)
}

@(test)
shutdown_cancels_suspended_io_and_closes_it_before_cleanup :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		socket:                async.Socket,
		calls, done:           int,
		closed_before_cleanup: bool,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			intrinsics.atomic_add(&v.calls, 1)
			buf: [1]byte
			_, err := async.read(v.socket, buf[:])
			assert(err == .Pending)
			return .Waiting
		},
		on_done = proc(p: rawptr) {
			v := cast(^State)p
			v.closed_before_cleanup = async.close(v.socket) == .Handle_Closed
			intrinsics.atomic_store(&v.done, 1)
		},
	}

	async.register(&r, &task)
	v.socket, _ = async.adopt(&r, &task, peer)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.reserve(&r, {8, 8}), nil)
	async.shutdown(&r)
	testing.expect_value(t, async.join(&r), nil)
	testing.expect_value(t, v.calls, 1)
	testing.expect_value(t, v.done, 1)
	testing.expect(t, v.closed_before_cleanup)
}

@(test)
read_deadline_wakes_a_parked_worker :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		r:        ^async.Runtime,
		socket:   async.Socket,
		deadline: async.Deadline,
		result:   async.Runtime_Error,
	}

	v := State {
		r = &r,
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			buf: [1]byte
			_, err := async.read(v.socket, buf[:], v.deadline)
			if err == .Pending {
				return .Waiting
			}
			v.result = err
			async.shutdown(v.r)
			return .Done
		},
	}

	async.register(&r, &task)
	v.socket, _ = async.adopt(&r, &task, peer)
	v.deadline = async.deadline_after(&r, 20 * time.Millisecond)
	async.wake(&r, &task)
	testing.expect_value(t, async.run(&r), nil)
	testing.expect_value(t, v.result, .Deadline_Exceeded)
}

@(test)
timer_and_external_wake_cannot_lose_suspension :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	State :: struct {
		r:        ^async.Runtime,
		deadline: async.Deadline,
		done:     int,
		calls:    int,
	}

	v := State {
		r        = &r,
		deadline = async.deadline_after(&r, 30 * time.Millisecond),
	}

	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			intrinsics.atomic_add(&v.calls, 1)
			if async.sleep_until(v.r, v.deadline) == .Pending {
				return .Waiting
			}
			return .Done
		},
		on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^State)p).done, 1)},
	}

	async.spawn(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.reserve(&r, {8, 8}), nil)

	for _ in 0 ..< 20 {
		async.wake(&r, &task)
		async.wait_idle(&r)
	}

	deadline := time.tick_now()
	for intrinsics.atomic_load(&v.done) == 0 {assert(time.tick_since(deadline) < 2 * time.Second); thread.yield()}
	async.wait_idle(&r)
	testing.expect_value(t, v.done, 1)
}

@(test)
stale_socket_handle_cannot_close_reused_slot_or_reinitialized_runtime :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	async.register(&r, &task)
	client, peer := pair()
	defer net.close(client)
	old, err := async.adopt(&r, &task, peer)
	assert(err == nil)
	testing.expect_value(t, async.close(old), nil)
	testing.expect_value(t, async.reserve(&r, {8, 8}), nil)
	client2, peer2 := pair()
	defer net.close(client2)
	fresh: async.Socket
	fresh, err = async.adopt(&r, &task, peer2)
	assert(err == nil)
	testing.expect_value(t, async.close(old), .Handle_Closed)
	_, err = async.bound_endpoint(fresh)
	testing.expect_value(t, err, nil)
	async.destroy(&r)
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	async.register(&r, &task)
	client3, peer3 := pair()
	defer net.close(client3)
	new_epoch, _ := async.adopt(&r, &task, peer3)
	testing.expect_value(t, async.close(fresh), .Handle_Closed)
	_, err = async.bound_endpoint(new_epoch)
	testing.expect_value(t, err, nil)
}

@(test)
capacity_failure_closes_consumed_descriptor_without_harming_existing_socket :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	async.register(&r, &task)
	client, peer := pair()
	defer net.close(client)
	first, err := async.adopt(&r, &task, peer)
	assert(err == nil)
	client2, peer2 := pair()
	defer net.close(client2)
	_, err = async.adopt(&r, &task, peer2)
	testing.expect_value(t, err, .Capacity)
	buf: [1]byte
	n, recv_err := net.recv_tcp(client2, buf[:])
	testing.expect_value(t, recv_err, nil)
	testing.expect_value(t, n, 0)
	_, err = async.bound_endpoint(first)
	testing.expect_value(t, err, nil)
}

@(test)
unregister_quiescent_task_removes_pending_io_before_storage_can_be_reused :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	socket: async.Socket
	task := async.Task {
		data = &socket,
		resume = proc(p: rawptr) -> async.Resume_Result {
			socket := (cast(^async.Socket)p)^
			buf: [1]byte
			_, err := async.read(socket, buf[:])
			assert(err == .Pending)
			return .Waiting
		},
	}

	async.register(&r, &task)
	socket, _ = async.adopt(&r, &task, peer)
	buf: [1]byte
	_, err := async.read(socket, buf[:])
	testing.expect_value(t, err, .Wrong_Task)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.unregister(&r, &task), nil)
	testing.expect(t, !async.wake(&r, &task))
	n, recv_err := net.recv_tcp(client, buf[:])
	testing.expect_value(t, recv_err, nil)
	testing.expect_value(t, n, 0)
}

@(test)
external_close_wakes_a_suspended_read_with_closed :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 2, task_capacity = 1, io_capacity = 1})
	defer async.destroy(&r)
	client, peer := pair()
	defer net.close(client)
	State :: struct {
		socket: async.Socket,
		result: async.Runtime_Error,
	}

	v: State
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			buf: [1]byte
			_, err := async.read(v.socket, buf[:])
			if err == .Pending {
				return .Waiting
			}
			v.result = err
			return .Done
		},
	}

	async.register(&r, &task)
	v.socket, _ = async.adopt(&r, &task, peer)
	async.wake(&r, &task)
	async.start(&r)
	async.wait_idle(&r)
	testing.expect_value(t, async.close(v.socket), nil)
	async.wait_idle(&r)
	testing.expect_value(t, v.result, .Handle_Closed)
}

@(test)
listen_failure_is_returned_without_disrupting_a_live_listener :: proc(t: ^testing.T) {
	r: async.Runtime
	async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 2})
	defer async.destroy(&r)
	task := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Done},
	}

	async.register(&r, &task)
	first, err := async.listen(&r, &task, {net.IP4_Loopback, 0})
	assert(err == nil)
	ep: net.Endpoint
	ep, err = async.bound_endpoint(first)
	assert(err == nil)
	_, err = async.listen(&r, &task, ep)
	testing.expectf(t, async.is_network_error(async.error_from_runtime(err)), "a network error: %v", err)
	_, err = async.bound_endpoint(first)
	testing.expect_value(t, err, nil)
}

Growth_Allocator :: struct {
	backing:              mem.Allocator,
	calls, fail_on, live: int,
}

growth_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Growth_Allocator)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1
		if state.calls == state.fail_on {
			return nil, .Out_Of_Memory
		}
	}
	result, err := state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
	if err == nil {
		if (mode == .Alloc || mode == .Alloc_Non_Zeroed) && len(result) > 0 {
			state.live += 1
		}

		if mode == .Free && old_memory != nil {
			state.live -= 1
		}
	}
	return result, err
}

@(test)
growth_allocation_failures_leave_both_capacities_and_queue_intact :: proc(t: ^testing.T) {
	for fail_on in 1 ..= 3 {
		allocator := Growth_Allocator {
			backing = runtime.heap_allocator(),
		}

		r: async.Runtime
		config := async.Config {
			workers       = 1,
			task_capacity = 2,
			io_capacity   = 2,
			allocator     = {growth_allocator_proc, &allocator},
		}

		assert(async.init(&r, config) == nil)
		calls := 0
		task := async.Task {
			data = &calls,
			resume = proc(p: rawptr) -> async.Resume_Result {
				(cast(^int)p)^ += 1
				return .Done
			},
		}

		assert(async.spawn(&r, &task) == nil)
		allocator.calls = 0
		allocator.fail_on = fail_on
		before := allocator.live
		testing.expect_value(t, async.reserve(&r, {8, 8}), .Out_Of_Memory)
		testing.expect_value(t, async.capacity(&r), async.Capacity{2, 2})
		testing.expect_value(t, allocator.live, before)
		allocator.fail_on = 0
		assert(async.reserve(&r, {8, 8}) == nil)
		testing.expect_value(t, async.capacity(&r), async.Capacity{8, 8})
		assert(async.reserve(&r, {1, 1}) == nil)
		testing.expect_value(t, async.capacity(&r), async.Capacity{8, 8})
		assert(async.start(&r) == nil)
		assert(async.wait_idle(&r) == nil)
		testing.expect_value(t, calls, 1)
		async.shutdown(&r)
		testing.expect_value(t, async.reserve(&r, {16, 16}), .Stopping)
		assert(async.destroy(&r) == nil)
		testing.expect_value(t, allocator.live, 0)
	}
}

Growth_Order :: struct {
	entered, release: sync.Sema,
	order:            [6]int,
	count:            int,
}
Growth_Item :: struct {
	shared: ^Growth_Order,
	id:     int,
}

growth_order_resume :: proc(p: rawptr) -> async.Resume_Result {
	item := cast(^Growth_Item)p
	state := item.shared

	if item.id == 2 {
		sync.post(&state.entered)
		assert(sync.sema_wait_with_timeout(&state.release, 2 * time.Second))
	}

	state.order[state.count] = item.id
	state.count += 1

	return .Done
}

@(test)
growth_preserves_wrapped_queue_order_while_callback_runs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 4}) == nil)
	defer async.destroy(&r)
	state: Growth_Order
	items: [6]Growth_Item
	tasks: [6]async.Task

	for &task, i in tasks {
		items[i] = {&state, i}
		task = {
			data   = &items[i],
			resume = growth_order_resume,
		}
	}

	assert(async.start(&r) == nil)
	for i in 0 ..< 2 {
		assert(async.spawn(&r, &tasks[i]) == nil)
	}
	assert(async.wait_idle(&r) == nil)
	for i in 0 ..< 2 {
		assert(async.unregister(&r, &tasks[i]) == nil)
	}
	assert(async.spawn(&r, &tasks[2]) == nil)
	assert(sync.sema_wait_with_timeout(&state.entered, 2 * time.Second))
	// Head now lies near the end of the ring; these three entries wrap it.
	for i in 3 ..< 6 {
		assert(async.spawn(&r, &tasks[i]) == nil)
	}
	testing.expect_value(t, async.reserve(&r, {16, 0}), nil)
	sync.post(&state.release)
	assert(async.wait_idle(&r) == nil)
	testing.expect_value(t, state.order, [6]int{0, 1, 2, 3, 4, 5})
}

Growth_Stop :: struct {
	runtime: ^async.Runtime,
	gate:    sync.Sema,
}

growth_stop_producer :: proc(state: ^Growth_Stop) {
	assert(sync.sema_wait_with_timeout(&state.gate, 2 * time.Second))

	for i in 1 ..= 32 {
		err := async.reserve(state.runtime, {8 + i * 8, 8 + i * 8})
		assert(err == nil || err == .Stopping)
	}
}

@(test)
growth_and_shutdown_from_concurrent_producers_complete :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 8, io_capacity = 8}) == nil)
	defer async.destroy(&r)
	assert(async.start(&r) == nil)
	state := Growth_Stop {
		runtime = &r,
	}

	producers: [2]^thread.Thread

	for &producer in producers {
		producer = thread.create_and_start_with_poly_data(&state, growth_stop_producer)
		assert(producer != nil)
	}

	stopper := thread.create_and_start_with_poly_data(&state, proc(state: ^Growth_Stop) {
		assert(sync.sema_wait_with_timeout(&state.gate, 2 * time.Second))
		async.shutdown(state.runtime)
	})
	assert(stopper != nil)
	for _ in 0 ..< 3 {
		sync.post(&state.gate)
	}
	for producer in producers {
		thread.destroy(producer)
	}
	thread.destroy(stopper)
	testing.expect_value(t, async.join(&r), nil)
	testing.expect_value(t, async.reserve(&r, {512, 512}), .Stopping)
}

// A parked accept wakes with Deadline_Exceeded at its deadline, and the
// listener keeps working: the next accept, without a deadline, waits for the
// next connection and takes it.
@(test)
accept_times_out_at_its_deadline_and_the_listener_keeps_working :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 90 * time.Second)
	r: async.Runtime
	testing.expect_value(t, async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}), nil)
	defer async.destroy(&r)
	State :: struct {
		runtime:   ^async.Runtime,
		listener:  async.Socket,
		deadline:  async.Deadline,
		started:   time.Tick,
		timed_out: time.Duration,
		first:     async.Runtime_Error,
		accepted:  net.TCP_Socket,
		second:    async.Runtime_Error,
		phase:     int,
	}
	v: State
	v.runtime = &r
	task := async.Task {
		data = &v,
		resume = proc(p: rawptr) -> async.Resume_Result {
			v := cast(^State)p
			if intrinsics.atomic_load(&v.phase) == 0 {
				if v.deadline == {} {
					v.started = time.tick_now()
					v.deadline = async.deadline_after(v.runtime, 20 * time.Millisecond)
				}
				_, err := async.accept(v.listener, v.deadline)
				if err == .Pending {
					return .Waiting
				}
				v.first = err
				v.timed_out = time.tick_since(v.started)
				intrinsics.atomic_store(&v.phase, 1)
			}
			client, err := async.accept(v.listener)
			if err == .Pending {
				return .Waiting
			}
			v.accepted, v.second = client, err
			intrinsics.atomic_store(&v.phase, 2)
			return .Done
		},
	}
	testing.expect_value(t, async.register(&r, &task), nil)
	listener, err := async.listen(&r, &task, {net.IP4_Loopback, 0})
	testing.expect_value(t, err, nil)
	v.listener = listener
	endpoint, bound := async.bound_endpoint(listener)
	testing.expect_value(t, bound, nil)
	async.wake(&r, &task)
	async.start(&r)
	// Nothing dials until the first accept ended: only its deadline can end
	// it, which the error names. The waits are hang guards.
	start := time.tick_now()
	for intrinsics.atomic_load(&v.phase) == 0 && time.tick_since(start) < 30 * time.Second {
		thread.yield()
	}
	testing.expect_value(t, intrinsics.atomic_load(&v.phase), 1)
	testing.expect_value(t, v.first, async.Runtime_Error(async.General_Error.Deadline_Exceeded))
	testing.expectf(t, v.timed_out < 30 * time.Second, "the accept timed out after %v", v.timed_out)
	client, dialed := net.dial_tcp(endpoint)
	testing.expect_value(t, dialed, nil)
	defer net.close(client)
	dialed_at := time.tick_now()
	for intrinsics.atomic_load(&v.phase) == 1 && time.tick_since(dialed_at) < 30 * time.Second {
		thread.yield()
	}
	async.wait_idle(&r)
	testing.expect_value(t, intrinsics.atomic_load(&v.phase), 2)
	testing.expect_value(t, v.second, nil)
	if v.second == nil {
		net.close(v.accepted)
	}
}

Busy_Worker_Probe :: struct {
	busy, echo:       async.Task,
	socket:           async.Socket,
	entered, release: sync.Sema,
	echoes:           int,
}

// A callback that runs long holds only its own worker: a connection on
// another worker is read and answered meanwhile, by that worker's own poll.
@(test)
a_busy_worker_does_not_stall_another_workers_connection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 2, io_capacity = 2}) == nil)
	defer async.destroy(&r)
	p := new(Busy_Worker_Probe)
	defer free(p)
	p.busy = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^Busy_Worker_Probe)data
			sync.post(&p.entered)
			assert(sync.sema_wait_with_timeout(&p.release, 15 * time.Second))
			return .Done
		},
	}

	p.echo = {
		data = p,
		resume = proc(data: rawptr) -> async.Resume_Result {
			p := cast(^Busy_Worker_Probe)data
			buffer: [16]u8

			for {
				n, error := async.read(p.socket, buffer[:])

				if error == .Pending {
					return .Waiting
				}

				if error != nil {
					return .Done
				}

				// Counted before the write: the client may read the reply
				// before this thread would count it after.
				intrinsics.atomic_add(&p.echoes, 1)
				written, write_error := async.write(p.socket, buffer[:n])
				assert(write_error == nil && written == n)
			}
		},
	}

	client, peer := pair()
	defer net.close(client)
	// Far shorter than the hold: a stalled echo fails the read.
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == nil)
	assert(async.register(&r, &p.busy) == nil)
	assert(async.register(&r, &p.echo) == nil)
	testing.expect(t, p.busy.affinity_worker != p.echo.affinity_worker)
	socket, error := async.adopt(&r, &p.echo, peer)
	assert(error == nil)
	p.socket = socket
	assert(async.wake(&r, &p.busy) && async.wake(&r, &p.echo))
	assert(async.start(&r) == nil)
	assert(sync.sema_wait_with_timeout(&p.entered, 5 * time.Second))

	for round in 0 ..< 3 {
		message := [3]u8{'a', 'b', u8('0' + round)}
		_, send_error := net.send_tcp(client, message[:])
		assert(send_error == nil)
		reply: [3]u8
		got := 0

		for got < len(reply) {
			n, recv_error := net.recv_tcp(client, reply[got:])
			assert(recv_error == nil && n > 0)
			got += n
		}

		testing.expect_value(t, reply, message)
	}

	// Every echo happened while the other worker was still held.
	testing.expect_value(t, intrinsics.atomic_load(&p.echoes), 3)
	sync.post(&p.release)
	async.shutdown(&r)
	testing.expect_value(t, async.join(&r), nil)
}
