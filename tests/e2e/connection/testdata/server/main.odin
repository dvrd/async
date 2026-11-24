package main

import adapter "../../../../../src/connection"
import async "../../../../../src"
import "base:intrinsics"
import "core:crypto/tls"
import credentials "core:crypto/tls/credentials"
import store "core:crypto/tls/credentials/store"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:sync"
import "core:thread"
import "core:time"

Session :: struct {
	r:                                                             ^async.Runtime,
	task:                                                          async.Task,
	socket:                                                        async.Socket,
	loop:                                                          adapter.Executor,
	backend:                                                       adapter.Transport,
	server:                                                        ^tls.Server_Async_Conn,
	stats:                                                         tls.Server_Async_Stats,
	hs:                                                            tls.Server_Async_Handshake_Operation,
	read_op, write_op, close_op:                                   net.Async_Operation,
	credentials:                                                   ^store.Store,
	allocator:                                                     mem.Allocator,
	prepared_time:                                                 time.Time,
	alpn:                                                          [1]string,
	input, output:                                                 [40000]u8,
	used, owner, done, handshakes, reads, writes, closes, resumes: int,
	initialized, authenticated, io_started, closing:               bool,
	start:                                                         time.Tick,
	elapsed:                                                       i64,
}

handshake_done :: proc(op: ^tls.Server_Async_Handshake_Operation) {
	s := cast(^Session)op.user_data
	assert(sync.current_thread_id() == s.owner && op.err.kind == .None)
	assert(adapter.budget_error(&s.loop).kind == .None)
	state := tls.server_async_connection_state(s.server)
	assert(state.handshake_complete && state.negotiated_protocol == "http/1.1")
	s.handshakes += 1
	s.authenticated = true
}

read_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Session)op.user_data
	assert(sync.current_thread_id() == s.owner && op.result.err.kind == .None)
	assert(op.result.count > 0 && op.result.count <= len(s.input) - s.used)
	for c, i in s.input[s.used:s.used + op.result.count] {
		assert(c == u8((s.used + i) % 251))
	}
	s.used += op.result.count
	s.reads += 1

	if s.used < len(s.input) {
		assert(
			net.async_read(tls.server_async_connection(s.server), op, s.input[s.used:], adapter.wall_budget(&s.loop)).kind ==
			.None,
		)
	}
}

write_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Session)op.user_data
	assert(sync.current_thread_id() == s.owner && op.result.err.kind == .None)
	assert(op.result.count == len(s.output))
	s.writes += 1
}

close_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Session)op.user_data
	assert(sync.current_thread_id() == s.owner && op.result.err.kind == .None)
	s.stats = tls.server_async_stats(s.server)
	assert(s.stats.live_bytes == 0)
	owner := s.server
	s.server = nil
	free(owner, s.allocator) // Legal terminal callback release; backend/Task stay alive.
	s.closes += 1
}

initialize :: proc(s: ^Session) {
	s.start = time.tick_now()
	budget := async.deadline_after(s.r, 30 * time.Second)
	assert(adapter.init_executor(&s.loop, s.r, &s.task, budget).kind == .None)
	assert(adapter.init_transport(&s.backend, &s.loop, s.socket).kind == .None)
	s.owner = sync.current_thread_id()
	s.server = new(tls.Server_Async_Conn, s.allocator)
	config := tls.Server_Async_Config {
		store = s.credentials,
		credential_time = s.prepared_time,
		handshake_timeout = 30 * time.Second,
		parameters = {alpn_protocols = s.alpn[:], require_alpn = true},
	}

	assert(
		tls.server_async_server(
			s.server,
			adapter.stream(&s.backend),
			adapter.executor(&s.loop),
			config,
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

	assert(tls.server_async_handshake(s.server, &s.hs, adapter.wall_budget(&s.loop)).kind == .None)
	s.initialized = true
}

resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Session)p
	s.resumes += 1
	if !s.initialized {
		initialize(s)
	}
	result := adapter.drive(&s.loop)

	if s.authenticated && !s.io_started {
		stream := tls.server_async_connection(s.server)
		deadline := adapter.wall_budget(&s.loop)
		assert(net.async_read(stream, &s.read_op, s.input[:], deadline).kind == .None)
		assert(net.async_write(stream, &s.write_op, s.output[:], deadline).kind == .None)
		s.io_started = true
		return .Yield
	}

	if s.used == len(s.input) && s.writes == 1 && !s.closing {
		assert(adapter.budget_error(&s.loop).kind == .None)
		assert(net.async_close(tls.server_async_connection(s.server), &s.close_op).kind == .None)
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
	s := cast(^Session)p
	s.resumes += 1
	if !s.initialized {
		return .Done
	}

	if !s.closing {
		assert(net.async_close(tls.server_async_connection(s.server), &s.close_op).kind == .None)
		s.closing = true
	}

	adapter.abort(&s.loop)
	result := adapter.drive(&s.loop)
	if s.closes == 1 {
		return .Done
	}

	return result
}

prepare_store :: proc(cert, key: string, allocator: mem.Allocator) -> ^store.Store {
	cp, ce := os.read_entire_file(cert, allocator)
	assert(ce == nil)
	defer delete(cp, allocator)
	kp, ke := os.read_entire_file(key, allocator)
	assert(ke == nil)
	defer delete(kp, allocator)
	credential, error := credentials.create(cp, kp, {}, allocator)
	assert(error == .None)
	result, store_error := store.create({}, allocator)
	assert(store_error.kind == .None)
	assert(store.replace(result, &credential).kind == .None)

	return result
}

serve :: proc(cert, key: string, count: int, allocator: mem.Allocator) {
	credentials := prepare_store(cert, key, allocator)
	defer store.destroy(&credentials)
	listener, error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(error == nil)
	defer net.close(listener)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)
	r: async.Runtime
	config := async.Config {
		workers       = 4,
		task_capacity = count,
		io_capacity   = count,
		allocator     = allocator,
	}

	assert(async.init(&r, config).kind == .None)
	sessions := make([]Session, count, allocator)
	defer delete(sessions, allocator)
	assert(async.start(&r).kind == .None)
	fmt.printf("READY 127.0.0.1:%d\n", endpoint.port)

	for &s, index in sessions {
		s.r, s.credentials, s.allocator = &r, credentials, allocator
		s.prepared_time, s.alpn = time.now(), {"http/1.1"}
		for &c, i in s.output {
			c = u8(250 - i % 251)
		}
		s.task = {
			data = &s,
			resume = resume,
			on_cancel = cancel_resume,
			on_done = proc(p: rawptr) {intrinsics.atomic_store(&(cast(^Session)p).done, 1)},
		}

		socket, _, accept_error := net.accept_tcp(listener)
		assert(accept_error == .None)
		assert(async.register(&r, &s.task).kind == .None)
		s.socket, _ = async.adopt(&r, &s.task, socket)
		assert(async.wake(&r, &s.task))
		fmt.printf("ADMITTED %d\n", index)
	}

	start := time.tick_now()

	for {
		finished := 0
		for &s in sessions {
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
	report(sessions)
	assert(store.close(credentials).kind == .None)
	stats, _ := store.stats(credentials)
	assert(stats.active_leases == 0 && stats.generations == 0)
}

report :: proc(sessions: []Session) {
	for &s, i in sessions {
		assert(s.handshakes == 1 && s.writes == 1 && s.closes == 1)
		stats := s.stats
		fmt.print("{")
		fmt.printf("\"index\":%d,\"owner\":%d,\"elapsed_ns\":%d,", i, s.owner, s.elapsed)
		fmt.printf(
			"\"handshakes\":%d,\"reads\":%d,\"writes\":%d,\"closes\":%d,",
			s.handshakes,
			s.reads,
			s.writes,
			s.closes,
		)
		fmt.printf("\"callbacks\":%d,\"queue_hops\":%d,\"resumes\":%d,", s.loop.callbacks, s.resumes - 1, s.resumes)
		fmt.printf("\"tls_peak\":%d,\"tls_final\":%d}\n", stats.peak_bytes, stats.live_bytes)
	}
}

main :: proc() {
	assert(len(os.args) == 4)
	count, ok := strconv.parse_int(os.args[3])
	assert(ok && count >= 1 && count <= 256)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	serve(os.args[1], os.args[2], count, mem.tracking_allocator(&track))
	assert(track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
	fmt.print("{")
	fmt.printf(
		"\"memory_peak\":%d,\"memory_final\":%d,\"workers\":4,",
		track.peak_memory_allocated,
		track.current_memory_allocated,
	)
	fmt.printf(
		"\"server_inline\":%d,\"transport_inline\":%d,\"executor_inline\":%d}\n",
		size_of(Session),
		size_of(adapter.Transport),
		size_of(adapter.Executor),
	)
}
