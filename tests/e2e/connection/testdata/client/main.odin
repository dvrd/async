package main

import adapter "../../../../../src/connection"
import async "../../../../../src"
import "base:intrinsics"
import "core:bytes"
import "core:crypto/tls"
import "core:crypto/x509"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:sync"
import "core:thread"
import "core:time"

Mode :: enum {
	Normal,
	Wrong_Host,
	Wrong_Root,
	Timeout,
	Cancel,
	Read_Cancel,
}
Coordinator :: struct {
	authenticated: int,
	release:       bool,
}

Client :: struct {
	read_cancel_issued:                                              bool,
	read_cancels, partial_rx:                                        int,
	mode:                                                            Mode,
	wrapped_signal:                                                  int,
	handshake_finished:                                              bool,
	hs_error:                                                        net.Connection_Error_Kind,
	tls_error:                                                       tls.Handshake_Error_Kind,
	auth_error:                                                      tls.Authentication_Error_Kind,
	x509_error:                                                      x509.Error,
	request_error:                                                   net.Connection_Error_Kind,
	coordinator:                                                     ^Coordinator,
	read_submitting:                                                 bool,
	first_read_callbacks:                                            u64,
	handshake_elapsed:                                               i64,
	r:                                                               ^async.Runtime,
	task:                                                            async.Task,
	endpoint:                                                        net.Endpoint,
	budget:                                                          async.Deadline,
	connecting:                                                      async.Connecting_Socket,
	loop:                                                            adapter.Executor,
	backend:                                                         adapter.Transport,
	protocol:                                                        tls.Async_Conn,
	hs:                                                              tls.Async_Handshake_Operation,
	read_op, write_op, close_op:                                     net.Async_Operation,
	roots:                                                           ^tls.Root_Pool,
	allocator:                                                       mem.Allocator,
	tx, rx:                                                          [40000]u8,
	used, owner, done, handshakes, reads, writes, closes:            int,
	started, connected, wrapped, authenticated, io_started, closing: bool,
	preconnected:                                                    async.Socket,
	task_resumes:                                                    int,
	start, finished:                                                 time.Tick,
	elapsed:                                                         i64,
}

handshake_done :: proc(op: ^tls.Async_Handshake_Operation) {
	s := cast(^Client)op.user_data
	assert(sync.current_thread_id() == s.owner)
	s.hs_error, s.tls_error, s.auth_error = op.err.kind, op.result.kind, op.result.authentication.kind
	s.x509_error = op.result.authentication.x509
	s.request_error = adapter.budget_error(&s.loop).kind
	s.handshakes += 1
	s.handshake_finished = true
	s.handshake_elapsed = i64(time.tick_since(s.start))

	if s.mode == .Normal || s.mode == .Read_Cancel {
		assert(op.err.kind == .None && op.result.kind == .None)
		assert(adapter.budget_error(&s.loop).kind == .None)
		assert(tls.async_connection_state(&s.protocol).handshake_complete)
		s.authenticated = true
		intrinsics.atomic_add(&s.coordinator.authenticated, 1)
	} else {
		assert(op.err.kind != .None)
		assert(!tls.async_connection_state(&s.protocol).handshake_complete)

		if s.mode == .Wrong_Host || s.mode == .Wrong_Root {
			assert(op.result.kind == .Authentication_Failed)
			expected := x509.Error.Hostname_Mismatch if s.mode == .Wrong_Host else .Unknown_Authority
			assert(s.x509_error == expected)
		}

		if s.mode == .Timeout {
			assert(op.err.kind == .Timeout && s.request_error == .Timeout)
		}
		if s.mode == .Cancel {
			assert(s.request_error == .Cancelled)
		}
	}
}

read_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Client)op.user_data
	assert(!s.read_submitting)

	if op.result.err.kind == .Cancelled && s.mode == .Read_Cancel {
		assert(s.read_cancel_issued && s.read_cancels == 0 && op.result.count == 0)
		assert(s.protocol.rx_used == s.partial_rx && s.partial_rx > 0)
		s.read_cancels += 1
		s.read_submitting = true
		assert(
			net.async_read(tls.async_connection(&s.protocol), op, s.rx[:1], adapter.wall_budget(&s.loop)).kind ==
			.None,
		)
		s.read_submitting = false
		return
	}

	assert(sync.current_thread_id() == s.owner && op.result.err.kind == .None)
	assert(op.result.count > 0 && op.result.count <= len(s.rx) - s.used)
	s.reads += 1
	s.used += op.result.count
	if s.reads == 1 {
		s.first_read_callbacks = s.loop.read_callbacks
	}

	if s.reads == 2 {
		assert(s.used == 2 && s.loop.read_callbacks == s.first_read_callbacks)
	}

	if s.used < len(s.rx) {
		s.read_submitting = true
		end := 2 if s.used == 1 else len(s.rx)
		assert(
			net.async_read(tls.async_connection(&s.protocol), op, s.rx[s.used:end], adapter.wall_budget(&s.loop)).kind ==
			.None,
		)
		s.read_submitting = false
	}
}

write_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Client)op.user_data
	assert(sync.current_thread_id() == s.owner && op.result.err.kind == .None)
	assert(op.result.count == len(s.tx))
	s.writes += 1
}

close_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Client)op.user_data
	assert(sync.current_thread_id() == s.owner && op.result.err.kind == .None)
	s.closes += 1
}

wrap :: proc(s: ^Client, socket: async.Socket) {
	assert(adapter.init_executor(&s.loop, s.r, &s.task, s.budget).kind == .None)
	assert(adapter.init_transport(&s.backend, &s.loop, socket).kind == .None)
	s.owner = sync.current_thread_id()
	name := "wrong.example" if s.mode == .Wrong_Host else "localhost"
	assert(
		tls.async_client(
			&s.protocol,
			adapter.stream(&s.backend),
			adapter.executor(&s.loop),
			{server_name = name, root_cas = s.roots.roots[:s.roots.count]},
			s.allocator,
		) ==
		.None,
	)
	s.hs = {
		callback  = handshake_done,
		user_data = s,
	}

	s.read_op = {
		callback  = read_done,
		user_data = s,
	}

	s.write_op = {
		callback  = write_done,
		user_data = s,
	}

	s.close_op = {
		callback  = close_done,
		user_data = s,
	}

	assert(tls.async_handshake(&s.protocol, &s.hs, adapter.wall_budget(&s.loop)).kind == .None)
	s.wrapped = true
	intrinsics.atomic_store(&s.wrapped_signal, 1)
}

resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Client)p
	s.task_resumes += 1

	if !s.started {
		s.start = time.tick_now()
		s.budget = async.deadline_after(s.r, 10 * time.Millisecond if s.mode == .Timeout else 30 * time.Second)

		if !s.connected {
			pending, error := async.begin_connect(s.r, &s.task, s.endpoint, s.budget)
			assert(error.kind == .None)
			s.connecting = pending
		}

		s.started = true
	}

	if !s.wrapped && s.connected {
		wrap(s, s.preconnected)
	}

	if !s.wrapped {
		socket, error := async.finish_connect(s.connecting, s.budget)
		if error.kind == .Pending {
			return .Waiting
		}
		if error.kind != .None {
			fmt.eprintf("numeric connect failed: %v\n", error)
		}
		assert(error.kind == .None)
		wrap(s, socket)
	}

	result := adapter.drive(&s.loop)

	if s.mode != .Normal && s.mode != .Read_Cancel && s.handshake_finished && !s.closing {
		assert(net.async_close(tls.async_connection(&s.protocol), &s.close_op).kind == .None)
		s.closing = true
		return .Yield
	}

	if s.authenticated && !s.io_started {
		if !intrinsics.atomic_load(&s.coordinator.release) {
			return result
		}
		stream := tls.async_connection(&s.protocol)
		deadline := adapter.wall_budget(&s.loop)
		assert(net.async_read(stream, &s.read_op, s.rx[:1], deadline).kind == .None)
		assert(net.async_write(stream, &s.write_op, s.tx[:], deadline).kind == .None)
		s.io_started = true
		return .Yield
	}

	if s.mode == .Read_Cancel &&
	   s.io_started &&
	   !s.read_cancel_issued &&
	   s.protocol.rx_used > 0 &&
	   s.protocol.rx_used < 5 &&
	   s.protocol.rx.pending {
		s.partial_rx = s.protocol.rx_used
		s.read_cancel_issued = true
		assert(net.async_cancel(tls.async_connection(&s.protocol), &s.read_op).kind == .None)
		return .Yield
	}

	if s.used == len(s.rx) && s.writes == 1 && !s.closing {
		assert(bytes.equal(s.tx[:], s.rx[:]))
		assert(adapter.budget_error(&s.loop).kind == .None)
		assert(net.async_close(tls.async_connection(&s.protocol), &s.close_op).kind == .None)
		s.closing = true
		return .Yield
	}

	if s.closes == 1 {
		assert(adapter.quiescent(&s.loop))
		s.elapsed = i64(time.tick_since(s.start))
		return .Done
	}

	return result
}

cancel_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Client)p
	s.task_resumes += 1
	if !s.wrapped {
		return .Done
	}

	if !s.closing {
		assert(net.async_close(tls.async_connection(&s.protocol), &s.close_op).kind == .None)
		s.closing = true
	}

	adapter.abort(&s.loop)
	result := adapter.drive(&s.loop)

	if s.closes == 1 {
		s.elapsed = i64(time.tick_since(s.start))
		return .Done
	}

	return result
}

run :: proc(endpoint: net.Endpoint, count: int, allocator: mem.Allocator, admitted: bool, mode: Mode) {
	r: async.Runtime
	config := async.Config {
		workers       = 4,
		task_capacity = count,
		io_capacity   = count,
		allocator     = allocator,
	}

	assert(async.init(&r, config).kind == .None)
	pool := new(tls.Root_Pool, allocator)
	defer free(pool, allocator)
	root := #load("wrong-root.pem") if mode == .Wrong_Root else #load("root.pem")
	assert(tls.root_pool_parse(pool, root, allocator).kind == .None)
	defer tls.root_pool_destroy(pool)
	coordinator: Coordinator
	clients := make([]Client, count, allocator)
	defer delete(clients, allocator)

	for &s in clients {
		s.r, s.endpoint, s.roots, s.allocator = &r, endpoint, pool, allocator
		s.coordinator = &coordinator
		s.mode = mode
		for &c, i in s.tx {
			c = u8(i % 251)
		}
		s.task = {
			data = &s,
			resume = resume,
			on_cancel = cancel_resume,
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^Client)p).done, 1)},
		}

		assert(async.register(&r, &s.task).kind == .None)

		if admitted {
			socket, error := net.dial_tcp_until(endpoint, time.time_add(time.now(), time.Second))
			assert(error == nil)
			s.preconnected, _ = async.adopt(&r, &s.task, socket)
			s.connected = true
		}

		assert(async.wake(&r, &s.task))
	}

	assert(async.start(&r).kind == .None)
	start := time.tick_now()
	cancel_sent := false

	for {
		if mode == .Cancel && !cancel_sent && intrinsics.atomic_load(&clients[0].wrapped_signal) == 1 {
			assert(async.cancel(&r, &clients[0].task).kind == .None)
			cancel_sent = true
		}

		if intrinsics.atomic_load(&coordinator.authenticated) == count &&
		   !intrinsics.atomic_load(&coordinator.release) {
			intrinsics.atomic_store(&coordinator.release, true)
			for &s in clients {
				assert(async.wake(&r, &s.task))
			}
		}

		finished := 0
		for &s in clients {
			finished += intrinsics.atomic_load(&s.done)
		}
		if finished == count {
			break
		}
		assert(time.tick_since(start) < 40 * time.Second)
		thread.yield()
	}

	assert(async.wait_idle(&r).kind == .None)
	assert(async.destroy(&r).kind == .None)
	report_clients(clients, mode)
}

report_clients :: proc(clients: []Client, mode: Mode) {
	for &s, i in clients {
		assert(s.handshakes == 1 && s.closes == 1)
		positive := mode == .Normal || mode == .Read_Cancel
		assert(s.writes == (1 if positive else 0))
		if mode == .Read_Cancel {
			assert(s.read_cancels == 1 && s.partial_rx > 0)
		}
		if !positive {
			assert(s.used == 0 && !s.authenticated)
		}
		fmt.print("{")
		fmt.printf("\"handshake_ns\":%d,\"buffered_reads\":%d,", s.handshake_elapsed, 1 if positive else 0)
		fmt.printf("\"read_cancels\":%d,\"partial_rx\":%d,", s.read_cancels, s.partial_rx)
		fmt.printf("\"mode\":\"%v\",\"hs_error\":\"%v\",", mode, s.hs_error)
		fmt.printf("\"tls_error\":\"%v\",\"auth_error\":\"%v\",", s.tls_error, s.auth_error)
		fmt.printf("\"x509_error\":\"%v\",\"request_error\":\"%v\",", s.x509_error, s.request_error)
		fmt.printf("\"index\":%d,\"owner\":%d,\"elapsed_ns\":%d,\"reads\":%d,", i, s.owner, s.elapsed, s.reads)
		fmt.printf(
			"\"handshakes\":%d,\"writes\":%d,\"closes\":%d,\"callbacks\":%d,",
			s.handshakes,
			s.writes,
			s.closes,
			s.loop.callbacks,
		)
		fmt.printf(
			"\"queue_hops\":%d,\"resumes\":%d,\"scheduled\":%d}\n",
			s.task_resumes - 1,
			s.task_resumes,
			s.loop.scheduled,
		)
	}
}

main :: proc() {
	assert(len(os.args) >= 3 && len(os.args) <= 5)
	endpoint, ok := net.parse_endpoint(os.args[1])
	assert(ok)
	count, parsed := strconv.parse_int(os.args[2])
	assert(parsed && count >= 1 && count <= 256)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	mode := Mode.Normal

	if len(os.args) == 5 {
		switch os.args[4] {
		case "normal":
		case "wrong-host":
			mode = .Wrong_Host
		case "wrong-root":
			mode = .Wrong_Root
		case "timeout":
			mode = .Timeout
		case "cancel":
			mode = .Cancel
		case "read-cancel":
			mode = .Read_Cancel
		case:
			panic("unknown scenario")
		}
	}

	if mode != .Normal {
		assert(count == 1)
	}
	run(endpoint, count, allocator, len(os.args) >= 4 && os.args[3] == "admitted", mode)
	assert(track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
	fmt.print("{")
	fmt.printf(
		"\"memory_peak\":%d,\"memory_final\":%d,\"allocations\":%d,",
		track.peak_memory_allocated,
		track.current_memory_allocated,
		track.total_allocation_count,
	)
	fmt.printf(
		"\"client_inline\":%d,\"transport_inline\":%d,\"executor_inline\":%d,\"workers\":4}\n",
		size_of(Client),
		size_of(adapter.Transport),
		size_of(adapter.Executor),
	)
}
