package main

import async "../../../../src"
import "base:intrinsics"
import "base:runtime"
import "core:bytes"
import "shared:async/tls"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:sys/posix"
import "core:thread"
import "core:time"

// Deliberately incorrect test control, never the default consumer recipe.
REBASE_TLS_FOR_TEST_ONLY :: #config(REBASE_TLS_FOR_TEST_ONLY, false)

Flow :: struct {
	r:                                                     async.Runtime,
	task, heartbeat:                                       async.Task,
	query:                                                 async.DNS_Query,
	dial:                                                  async.DNS_Connect,
	socket:                                                async.Socket,
	loop:                                                  async.Connection_Executor,
	transport:                                             async.Connection_Transport,
	protocol:                                              tls.Async_Conn,
	hs:                                                    tls.Async_Handshake_Operation,
	read_op, write_op, close_op:                           net.Async_Operation,
	tx, rx:                                                [512]u8,
	aliases:                                               [9]async.DNS_Name,
	results:                                               [4]net.Endpoint,
	ids:                                                   [4]u16,
	roots:                                                 ^tls.Root_Pool,
	allocator:                                             mem.Allocator,
	dns_server:                                            [1]net.Endpoint,
	budget, original:                                      async.Deadline,
	duration:                                              time.Duration,
	port:                                                  int,
	mode:                                                  string,
	begun, resolved, connected, wrapped, hs_done:          bool,
	io_started, closing:                                   bool,
	done, signal, heartbeats:                              int,
	fds_before, fds_after:                                 int,
	fds_runtime_before, fds_runtime_after:                 int,
	dns_at, connect_at, tls_at, auth_at, end_at:           i64,
	dns_heartbeat_at, tls_heartbeat_at:                    i64,
	dns_error:                                             async.DNS_Status,
	connect_error, handoff_error:                          async.Error_Kind,
	// What the handshake reported: nil, or why the peer was not accepted.
	tls_error:                                             tls.Error,
	hs_error, request_error:                               Outcome,
	authenticated:                                         bool,
	reads, writes, closes, hs_calls, used, connect_yields: int,
	body:                                                  [3]u8,
}

now :: proc(s: ^Flow) -> i64 {
	return async.deadline_after(&s.r, 0).at
}

start :: proc(s: ^Flow) {
	s.begun = true
	s.budget = async.deadline_after(&s.r, s.duration)
	s.original = s.budget
	config := async.DNS_Config {
		nameservers     = s.dns_server[:],
		ids             = s.ids[:],
		max_queries     = len(s.ids),
		rounds          = 1,
		attempt_timeout = 2 * time.Second,
		max_messages    = 8,
	}

	work := async.DNS_Workspace{s.tx[:], s.rx[:], s.aliases[:], s.results[:]}
	family := async.DNS_Family.Both_AAAA_First if s.mode == "multiple" else .A_Only
	error := async.begin_dns(&s.r, &s.task, &s.query, "localhost", s.port, family, config, work, s.budget)
	assert(error.status == .Success)
	assert(async.begin_dns_connect(&s.dial, &s.query).status == .Success)
	intrinsics.atomic_store(&s.signal, 1)
}

// Use a task timer, never a blocking sleep in a runtime callback.
pause_past_budget :: proc(s: ^Flow) -> bool {
	cutoff := async.Deadline {
		epoch = s.original.epoch,
		at    = s.original.at + i64(20 * time.Millisecond),
	}

	if now(s) >= cutoff.at {
		return false
	}
	error := async.sleep_until(&s.r, cutoff)
	assert(error.kind == .Pending || error.kind == .None)

	return error.kind == .Pending
}

finish_dial :: proc(s: ^Flow) -> async.Resume_Result {
	if !s.resolved {
		result, error := async.finish_dns(&s.query)

		if result != .Done {
			if result == .Waiting {
				intrinsics.atomic_store(&s.signal, 4)
			}
			return result
		}

		s.dns_error = error.status
		s.dns_at = now(s)

		if error.status != .Success {
			if error.status == .Cancelled {
				s.request_error = .Cancelled
			}
			if error.status == .Timeout {
				s.request_error = .Timeout
			}
			return .Done
		}

		results := async.dns_results(&s.query)
		assert(len(results) > 0)

		if s.mode == "multiple" {
			assert(len(results) == 2)
			assert(results[0].address == net.IP6_Loopback)
			assert(results[1].address == net.IP4_Loopback)
		}

		s.resolved = true
	}

	if s.mode == "dns-gap" && pause_past_budget(s) {
		return .Waiting
	}
	socket, result, error := async.finish_dns_connect(&s.dial)
	if result == .Yield {
		s.connect_yields += 1
	}
	if result != .Done {
		return result
	}
	s.dns_error = error.status
	s.connect_error = error.cause.kind

	if error.status != .Success {
		if error.status == .Cancelled {
			s.request_error = .Cancelled
		}
		if error.status == .Timeout {
			s.request_error = .Timeout
		}
		return .Done
	}

	s.socket, s.connected, s.connect_at = socket, true, now(s)

	return .Yield
}

// How an operation ended, as the gate reads it.
Outcome :: enum {
	None,
	Timeout,
	Cancelled,
	Failed,
}

outcome :: proc(error: net.Network_Error) -> Outcome {
	if error == nil {
		return .None
	}
	if error == net.TCP_Recv_Error.Timeout || error == net.TCP_Send_Error.Timeout {
		return .Timeout
	}
	if error == net.Connection_Error.Cancelled {
		return .Cancelled
	}
	return .Failed
}

handshake_done :: proc(op: ^tls.Async_Handshake_Operation) {
	s := cast(^Flow)op.user_data
	s.hs_calls += 1
	s.hs_done = true
	s.hs_error = outcome(op.err)
	s.request_error = outcome(async.connection_budget_error(&s.loop))
	s.tls_error = tls.async_handshake_error(op)

	if op.err == nil && s.request_error == .None {
		assert(s.tls_error == nil)
		assert(tls.async_connection_state(&s.protocol).handshake_complete)
		s.authenticated, s.auth_at = true, now(s)
	}
}

io_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Flow)op.user_data
	assert(op.result.err == nil)

	switch op.kind {
	case .Read:
		assert(op.result.count > 0 && s.used + op.result.count <= len(s.body))
		s.used += op.result.count
		s.reads += 1

		if s.used < len(s.body) {
			error := net.async_read(
				tls.async_connection(&s.protocol),
				op,
				s.body[s.used:],
				async.connection_tick_budget(&s.loop),
			)
			assert(error == nil)
		}
	case .Write:
		assert(op.result.count == 3)
		s.writes += 1
	case .Close:
		s.closes += 1
	}
}

wrap :: proc(s: ^Flow) -> bool {
	assert(s.budget == s.original)
	budget := s.budget
	when REBASE_TLS_FOR_TEST_ONLY {
		budget = async.deadline_after(&s.r, s.duration)
	}
	error := async.connection_init_executor(&s.loop, &s.r, &s.task, budget)
	s.tls_at = now(s)

	if error.kind != .None {
		s.handoff_error = error.kind
		if error.kind == .Timeout {
			s.request_error = .Timeout
		}
		assert(async.close(s.socket).kind == .None)
		return false
	}

	assert(async.connection_init_transport(&s.transport, &s.loop, s.socket).kind == .None)
	name := "wrong.example" if s.mode == "wrong-host" else "localhost"
	assert(
		tls.async_client(
			&s.protocol,
			async.connection_stream(&s.transport),
			async.connection_executor(&s.loop),
			{server_name = name, root_cas = s.roots.roots[:s.roots.count]},
			s.allocator,
		) ==
		nil,
	)
	s.hs = {
		callback  = handshake_done,
		user_data = s,
	}

	s.read_op = {
		callback  = io_done,
		user_data = s,
	}

	s.write_op = {
		callback  = io_done,
		user_data = s,
	}

	s.close_op = {
		callback  = io_done,
		user_data = s,
	}

	assert(tls.async_handshake(&s.protocol, &s.hs, async.connection_wall_budget(&s.loop)) == nil)
	s.wrapped = true
	intrinsics.atomic_store(&s.signal, 2)
	assert(async.wake(&s.r, &s.heartbeat))

	return true
}

submit_close :: proc(s: ^Flow) {
	if s.closing {
		return
	}
	assert(net.async_close(tls.async_connection(&s.protocol), &s.close_op) == nil)
	s.closing = true
}

finish_tls :: proc(s: ^Flow) -> async.Resume_Result {
	result := async.connection_drive(&s.loop)
	if s.loop.write_callbacks > 0 && !s.hs_done {
		intrinsics.atomic_store(&s.signal, 3)
	}

	if s.hs_done && !s.authenticated && !s.closing {
		submit_close(s)
		return .Yield
	}

	if s.authenticated && !s.io_started {
		s.io_started = true
		stream := tls.async_connection(&s.protocol)
		deadline := async.connection_tick_budget(&s.loop)
		assert(net.async_read(stream, &s.read_op, s.body[:], deadline) == nil)
		assert(net.async_write(stream, &s.write_op, transmute([]u8)string("abc"), deadline) == nil)
		return .Yield
	}

	if s.used == 3 && s.writes == 1 && !s.closing {
		assert(bytes.equal(s.body[:], transmute([]u8)string("abc")))
		assert(async.connection_budget_error(&s.loop) == nil)
		submit_close(s)
		return .Yield
	}

	if s.closes == 1 {
		assert(async.connection_quiescent(&s.loop))
		return .Done
	}

	return result
}

resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Flow)p
	if !s.begun {
		start(s)
	}

	if !s.connected {
		original_context := context
		defer context = original_context
		context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
		return finish_dial(s)
	}

	if !s.wrapped {
		if s.mode == "tls-gap" && pause_past_budget(s) {
			return .Waiting
		}
		if !wrap(s) {
			return .Done
		}
	}

	return finish_tls(s)
}

cancel_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Flow)p
	s.request_error = .Cancelled

	if !s.wrapped {
		if s.begun {
			error := async.close_dns_connect(&s.dial)
			assert(error.status == .Success || error.status == .Cancelled)
			if !s.connected {
				s.dns_error = error.status
			}
			if s.connected {
				assert(async.close(s.socket).kind == .None)
			}
		}

		return .Done
	}

	submit_close(s)
	async.connection_abort(&s.loop)
	result := async.connection_drive(&s.loop)

	if s.closes == 1 {
		assert(async.connection_quiescent(&s.loop))
		return .Done
	}

	return result
}

finished :: proc(p: rawptr) {
	s := cast(^Flow)p
	s.end_at = now(s)
	intrinsics.atomic_store(&s.done, 1)
}

run :: proc(s: ^Flow) {
	assert(async.init(&s.r, {workers = 1, task_capacity = 2, io_capacity = 2, allocator = s.allocator}).kind == .None)
	s.fds_runtime_before = count_fds()
	s.task = {
		data      = s,
		resume    = resume,
		on_cancel = cancel_resume,
		on_done   = finished,
	}

	assert(async.spawn(&s.r, &s.task).kind == .None)
	s.heartbeat = {
		data   = s,
		resume = heartbeat_resume,
	}

	assert(async.spawn(&s.r, &s.heartbeat).kind == .None)
	assert(async.start(&s.r).kind == .None)
	started := time.tick_now()
	cancelled := false

	for intrinsics.atomic_load(&s.done) == 0 {
		signal := intrinsics.atomic_load(&s.signal)

		if !cancelled && ((s.mode == "cancel-dns" && signal == 4) || (s.mode == "cancel-tls" && signal == 3)) {
			assert(async.cancel(&s.r, &s.task).kind == .None)
			cancelled = true
		}

		assert(time.tick_since(started) < 5 * time.Second)
		thread.yield()
	}

	assert(async.wait_idle(&s.r).kind == .None)
	s.fds_runtime_after = count_fds()
	assert(s.fds_runtime_after == s.fds_runtime_before)
	assert(async.destroy(&s.r).kind == .None)
	assert(s.heartbeats >= 1 && s.budget == s.original)
}

heartbeat_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Flow)p
	signal := intrinsics.atomic_load(&s.signal)
	intrinsics.atomic_add(&s.heartbeats, 1)
	if signal == 1 || signal == 4 {
		s.dns_heartbeat_at = now(s)
	}
	if signal == 2 {
		s.tls_heartbeat_at = now(s)
	}

	return .Waiting
}

count_fds :: proc() -> int {
	count := 0

	for fd in 0 ..< 4096 {
		if posix.fcntl(posix.FD(fd), .GETFD) >= 0 {
			count += 1
		}
	}

	return count
}

report :: proc(s: ^Flow, peak, retained: i64) {
	fmt.print("{")
	fmt.printf("\"fds_before\":%d,\"fds_after\":%d,\"sampled_fd_limit\":4096,", s.fds_before, s.fds_after)
	fmt.printf("\"fds_runtime_before\":%d,\"fds_runtime_after\":%d,", s.fds_runtime_before, s.fds_runtime_after)
	fmt.printf("\"connect_yields\":%d,", s.connect_yields)
	fmt.printf("\"mode\":\"%s\",\"dns\":\"%v\",\"connect\":\"%v\",", s.mode, s.dns_error, s.connect_error)
	fmt.printf("\"handoff\":\"%v\",\"tls\":\"%v\",", s.handoff_error, s.tls_error)
	fmt.printf("\"handshake\":\"%v\",\"request\":\"%v\",", s.hs_error, s.request_error)
	fmt.printf(
		"\"authenticated\":%t,\"hs_calls\":%d,\"writes\":%d,\"closes\":%d,",
		s.authenticated,
		s.hs_calls,
		s.writes,
		s.closes,
	)
	fmt.printf(
		"\"budget_at\":%d,\"budget_epoch\":%d,\"duration_ns\":%d,",
		s.original.at,
		s.original.epoch,
		i64(s.duration),
	)
	fmt.printf(
		"\"dns_at\":%d,\"connect_at\":%d,\"tls_at\":%d,\"auth_at\":%d,\"end_at\":%d,",
		s.dns_at,
		s.connect_at,
		s.tls_at,
		s.auth_at,
		s.end_at,
	)
	fmt.printf("\"dns_heartbeat_at\":%d,\"tls_heartbeat_at\":%d,", s.dns_heartbeat_at, s.tls_heartbeat_at)
	fmt.printf(
		"\"memory_peak\":%d,\"memory_final\":%d,\"heartbeats\":%d,\"rebased_control\":%t}\n",
		peak,
		retained,
		s.heartbeats,
		REBASE_TLS_FOR_TEST_ONLY,
	)
}

main :: proc() {
	assert(len(os.args) == 5)
	server, valid := net.parse_endpoint(os.args[1])
	assert(valid)
	port, port_ok := strconv.parse_int(os.args[2])
	assert(port_ok && port > 0 && port <= 65535)
	duration, ms_ok := strconv.parse_int(os.args[4])
	assert(ms_ok && duration > 0 && duration <= 2000)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	s := new(Flow, allocator)
	s.allocator, s.dns_server[0], s.mode = allocator, server, os.args[3]
	s.port, s.duration = port, time.Duration(duration) * time.Millisecond
	assert(async.prepare_dns_ids(s.ids[:]).kind == .None)
	s.roots = new(tls.Root_Pool, allocator)
	assert(tls.root_pool_parse(s.roots, #load("../../../testdata/credentials/root.pem"), allocator) == nil)
	s.fds_before = count_fds()
	run(s)
	s.fds_after = count_fds()
	assert(s.fds_after == s.fds_before)
	tls.root_pool_destroy(s.roots)
	free(s.roots, allocator)
	// Snapshot outside the tracked heap before releasing the final owner.
	snapshot := s^
	free(s, allocator)
	assert(track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
	report(&snapshot, track.peak_memory_allocated, track.current_memory_allocated)
}
