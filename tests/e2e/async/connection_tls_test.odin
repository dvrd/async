package async_e2e

import "base:intrinsics"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"
import "shared:async/tls"

MIGRATION_PAYLOAD :: 20000

// Occupies one known worker: the first resume pins the task there, the second
// blocks that worker until the test releases it.
Worker_Block :: struct {
	task:                            async.Task,
	entered, gate, blocked, release: ^sync.Sema,
	thread, calls:                   int,
	// Waits on the worker that gave up (TLS_HANG_GUARD): the test reports
	// them, and the worker goes on.
	stuck:                           int,
}

// How long a wait in these tests may take before it is called hung: a hang
// guard, not a speed bound.
TLS_HANG_GUARD :: 30 * time.Second

worker_block_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Worker_Block)p
	s.calls += 1

	if s.calls == 1 {
		id, error := async.pin_current_task()
		assert(error == nil)
		s.thread = id
		sync.post(s.entered)
		if !sync.sema_wait_with_timeout(s.gate, TLS_HANG_GUARD) {
			s.stuck += 1
		}
		return .Waiting
	}

	sync.post(s.blocked)
	if !sync.sema_wait_with_timeout(s.release, 2 * TLS_HANG_GUARD) {
		s.stuck += 1
	}

	return .Done
}

// A TLS server connection that echoes what it reads until the peer closes.
Echo_Session :: struct {
	r:                                                ^async.Runtime,
	task:                                             async.Task,
	socket:                                           async.Socket,
	loop:                                             async.Connection_Executor,
	backend:                                          async.Connection_Transport,
	server:                                           ^tls.Server_Async_Conn,
	hs:                                               tls.Server_Async_Handshake_Operation,
	read_op, write_op, close_op:                      net.Async_Operation,
	credentials:                                      ^tls.Certificate,
	allocator:                                        mem.Allocator,
	buffer:                                           [4096]u8,
	first_driven, finished:                           sync.Sema,
	// Thread of the first resume; the blocked worker's thread once one is.
	first_thread:                                     int,
	blocked_thread:                                   int,
	worker_blocked:                                   bool,
	resumes, resumes_after_block, resumes_on_blocked: int,
	handshake_thread, close_thread:                   int,
	echoed, handshakes, closes:                       int,
	initialized, reading, peer_done, closing:         bool,
	failure:                                          net.Network_Error,
	// What on_done saw of a failed bridge and of the TLS engine's memory.
	fault:                                            async.Connection_Fault,
	live_at_fault, live_abandoned:                    int,
}

echo_handshake_done :: proc(op: ^tls.Server_Async_Handshake_Operation) {
	s := cast(^Echo_Session)op.user_data
	assert(async.is_current_task(&s.task))
	s.handshake_thread = sync.current_thread_id()

	if op.err != nil {
		s.failure, s.peer_done = op.err, true
		return
	}

	assert(tls.server_async_connection_state(s.server).handshake_complete)
	s.handshakes += 1
}

echo_read_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Echo_Session)op.user_data
	assert(async.is_current_task(&s.task))

	if op.result.err != nil || op.result.count == 0 {
		s.peer_done = true
		return
	}

	stream := tls.server_async_connection(s.server)
	assert(net.async_write(stream, &s.write_op, s.buffer[:op.result.count]) == nil)
}

echo_write_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Echo_Session)op.user_data
	assert(async.is_current_task(&s.task))

	if op.result.err != nil {
		s.failure, s.peer_done = op.result.err, true
		return
	}

	s.echoed += op.result.count
	assert(net.async_read(tls.server_async_connection(s.server), &s.read_op, s.buffer[:]) == nil)
}

echo_close_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Echo_Session)op.user_data
	assert(async.is_current_task(&s.task))
	s.close_thread = sync.current_thread_id()
	owner := s.server
	s.server = nil
	free(owner, s.allocator)
	s.closes += 1
}

echo_initialize :: proc(s: ^Echo_Session) {
	assert(async.connection_init_executor(&s.loop, s.r, &s.task) == nil)
	assert(async.connection_init_transport(&s.backend, &s.loop, s.socket) == nil)
	s.server = new(tls.Server_Async_Conn, s.allocator)
	config := tls.Server_Async_Config {
		get_certificate      = e2e_certificate,
		get_certificate_user = s.credentials,
		handshake_timeout = 20 * time.Second,
	}

	assert(
		tls.server_async_server(s.server, async.connection_stream(&s.backend), async.connection_executor(&s.loop), config, s.allocator) ==
		nil,
	)
	s.hs = {
		callback  = echo_handshake_done,
		user_data = s,
	}

	s.read_op = {
		callback  = echo_read_done,
		user_data = s,
	}

	s.write_op = {
		callback  = echo_write_done,
		user_data = s,
	}

	s.close_op = {
		callback  = echo_close_done,
		user_data = s,
	}

	assert(tls.server_async_handshake(s.server, &s.hs) == nil)
	s.initialized = true
}

echo_step :: proc(s: ^Echo_Session) -> async.Resume_Result {
	result := async.connection_drive(&s.loop)

	if s.handshakes == 1 && !s.reading {
		assert(net.async_read(tls.server_async_connection(s.server), &s.read_op, s.buffer[:]) == nil)
		s.reading = true
		return .Yield
	}

	if s.peer_done && !s.closing {
		assert(net.async_close(tls.server_async_connection(s.server), &s.close_op) == nil)
		s.closing = true
		return .Yield
	}

	if s.closes == 1 {
		assert(async.connection_quiescent(&s.loop))
		return .Done
	}

	return result
}

echo_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Echo_Session)p
	thread := sync.current_thread_id()
	s.resumes += 1
	first := !s.initialized

	if first {
		s.first_thread = thread
		echo_initialize(s)
	} else if intrinsics.atomic_load(&s.worker_blocked) {
		s.resumes_after_block += 1
		if thread == s.blocked_thread {
			s.resumes_on_blocked += 1
		}
	}

	result := echo_step(s)

	if first {
		// The handshake now waits for the client's first flight.
		assert(result == .Waiting)
		sync.post(&s.first_driven)
	}

	return result
}

echo_cancel :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Echo_Session)p
	if !s.initialized || s.closes == 1 {
		return .Done
	}

	if !s.closing {
		assert(net.async_close(tls.server_async_connection(s.server), &s.close_op) == nil)
		s.closing = true
	}

	async.connection_abort(&s.loop)
	result := async.connection_drive(&s.loop)

	return .Done if s.closes == 1 else result
}

echo_store :: proc(allocator: mem.Allocator) -> ^tls.Certificate {
	result, store_error := tls.certificate_from_pem(
		#load("../../testdata/credentials/pss-ec-chain.pem"),
		#load("../../testdata/credentials/p256.pem"),
		allocator,
	)
	assert(store_error == nil)

	return result
}

// The blocking TLS client of the fork, on the test's own thread: handshake,
// send the payload, read it back, close. Takes the TCP socket: tls.close also
// closes it, and after a failed handshake it is closed here.
echo_client :: proc(t: ^testing.T, client: net.TCP_Socket, allocator: mem.Allocator) -> (echoed: int) {
	roots := new(tls.Cert_Pool, allocator)
	defer free(roots, allocator)
	if added, roots_error := tls.cert_pool_parse(roots, #load("../../testdata/credentials/pss-root.pem"), allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	assert(net.set_option(client, .Send_Timeout, 5 * time.Second) == .None)
	socket: tls.Socket
	error := tls.client_handshake(&socket, client, "synthetic.invalid", roots.roots[:roots.count], allocator = allocator)
	testing.expectf(t, error == nil, "client handshake: %v", error)
	if error != nil {
		net.close(client)
		return 0
	}

	defer tls.close(&socket)
	sent := make([]u8, MIGRATION_PAYLOAD, allocator)
	defer delete(sent, allocator)
	received := make([]u8, MIGRATION_PAYLOAD, allocator)
	defer delete(received, allocator)

	for &c, i in sent {
		c = u8(i % 251)
	}

	// Chunks small enough that each echo returns before the next is sent.
	for at := 0; at < len(sent); {
		size := min(1000, len(sent) - at)
		n, send_error := tls.send(&socket, sent[at:at + size])
		testing.expectf(t, send_error == nil && n == size, "client send: %v", send_error)
		if send_error != nil || n != size {
			return echoed
		}

		for echoed < at + size {
			count, recv_error := tls.recv(&socket, received[echoed:at + size])
			testing.expectf(t, recv_error == nil && count > 0, "client recv: %v", recv_error)
			if recv_error != nil || count <= 0 {
				return echoed
			}
			echoed += count
		}

		at += size
	}

	for c, i in received {
		if c != sent[i] {
			testing.expectf(t, false, "echo differs at byte %d", i)
			return 0
		}
	}

	return echoed
}

// A task stays on its worker (docs/architecture.md, "The runtime's workers"):
// a TLS connection completes on the worker that drove it first, while the
// other worker is blocked in a callback.
@(test)
tls_connection_completes_on_its_worker_while_the_other_is_blocked :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 6 * TLS_HANG_GUARD)
	allocator := runtime.heap_allocator()
	credentials := echo_store(allocator)
	defer tls.certificate_destroy(credentials)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 3, io_capacity = 1}) == nil)

	// One blocker per worker: both stay in their first callback until each has
	// entered, so they are pinned to different workers.
	entered, gate, blocked, release: sync.Sema
	blockers: [2]Worker_Block

	for &b in blockers {
		b.entered, b.gate, b.blocked, b.release = &entered, &gate, &blocked, &release
		b.task = {
			data   = &b,
			resume = worker_block_resume,
		}

		assert(async.spawn(&r, &b.task) == nil)
	}

	assert(async.start(&r) == nil)

	for _ in blockers {
		testing.expect(t, sync.sema_wait_with_timeout(&entered, TLS_HANG_GUARD), "a blocker entered")
	}

	for _ in blockers {
		sync.post(&gate)
	}

	assert(async.wait_idle(&r) == nil)
	testing.expect(t, blockers[0].thread != blockers[1].thread)

	listener, listen_error := e2e_listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)
	client, dial_error := e2e_dial_tcp(endpoint)
	assert(dial_error == nil)
	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)

	s := new(Echo_Session, allocator)
	defer free(s, allocator)
	s.r, s.credentials, s.allocator = &r, credentials, allocator
	s.task = {
		data = s,
		resume = echo_resume,
		on_cancel = echo_cancel,
		on_done = proc(p: rawptr) {sync.post(&(cast(^Echo_Session)p).finished)},
	}

	assert(async.register(&r, &s.task) == nil)
	adopted: async.Runtime_Error
	s.socket, adopted = async.adopt(&r, &s.task, accepted)
	assert(adopted == nil)
	assert(async.wake(&r, &s.task))

	// The connection has been driven once and waits for the client, which has
	// sent nothing yet. Block the other worker.
	testing.expect(t, sync.sema_wait_with_timeout(&s.first_driven, TLS_HANG_GUARD), "the connection was driven")
	assert(async.wait_idle(&r) == nil)
	first := s.first_thread
	other := 0

	for &b in blockers {
		if b.thread != first {
			other = b.thread
			assert(async.wake(&r, &b.task))
		}
	}

	testing.expect(t, other != 0 && other != first)
	testing.expect(t, sync.sema_wait_with_timeout(&blocked, TLS_HANG_GUARD), "the worker is blocked")
	s.blocked_thread = other
	intrinsics.atomic_store(&s.worker_blocked, true)

	// Handshake, echo and close all happen on the connection's worker while
	// the other stays blocked.
	echoed := echo_client(t, client, allocator)
	testing.expect_value(t, echoed, MIGRATION_PAYLOAD)
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second))
	testing.expect_value(t, blockers[0].calls + blockers[1].calls, 3)
	testing.expect_value(t, s.failure, nil)
	testing.expect_value(t, s.handshakes, 1)
	testing.expect_value(t, s.echoed, MIGRATION_PAYLOAD)
	testing.expect_value(t, s.closes, 1)
	testing.expect(t, s.resumes_after_block > 0)
	testing.expect_value(t, s.resumes_on_blocked, 0)
	testing.expect_value(t, s.handshake_thread, first)
	testing.expect_value(t, s.close_thread, first)

	sync.post(&release)
	assert(async.wait_idle(&r) == nil)
	testing.expect_value(t, blockers[0].stuck + blockers[1].stuck, 0)
	async.shutdown(&r)
	testing.expect_value(t, async.join(&r), nil)
	testing.expect_value(t, async.destroy(&r), nil)
	testing.expect_value(t, tls.certificate_close(credentials), tls.Certificate_Error.None)
}

// After a bridge fault no close callback arrives, so on_done releases the TLS
// engine itself: abandon erases its keys and returns its memory.
echo_done_after_fault :: proc(p: rawptr) {
	s := cast(^Echo_Session)p
	s.fault = async.connection_fault(&s.loop)

	if s.server != nil {
		s.live_at_fault = tls.server_async_stats(s.server).live_bytes
		if s.fault != .None {
			tls.server_async_abandon(s.server)
		}
		s.live_abandoned = tls.server_async_stats(s.server).live_bytes
		free(s.server, s.allocator)
		s.server = nil
	}

	sync.post(&s.finished)
}

@(test)
faulted_tls_connection_releases_its_engine_through_abandon :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	credentials := echo_store(context.allocator)
	defer tls.certificate_destroy(credentials)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)

	listener, listen_error := e2e_listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)
	client, dial_error := e2e_dial_tcp(endpoint)
	assert(dial_error == nil)
	accepted, _, accept_error := e2e_accept_tcp(listener)
	assert(accept_error == .None)
	net.close(listener)

	s := new(Echo_Session)
	defer free(s)
	s.r, s.credentials, s.allocator = &r, credentials, allocator
	s.task = {
		data      = s,
		resume    = echo_resume,
		on_cancel = echo_cancel,
		on_done   = echo_done_after_fault,
	}

	assert(async.register(&r, &s.task) == nil)
	adopted: async.Runtime_Error
	s.socket, adopted = async.adopt(&r, &s.task, accepted)
	assert(adopted == nil)
	assert(async.start(&r) == nil)
	assert(async.wake(&r, &s.task))
	testing.expect(t, sync.sema_wait_with_timeout(&s.first_driven, TLS_HANG_GUARD), "the connection was driven")

	// Handshake and one echo, so the engine holds its keys and record buffers
	// and waits in a read. The client stays connected.
	roots := new(tls.Cert_Pool)
	defer free(roots)
	if added, roots_error := tls.cert_pool_parse(roots, #load("../../testdata/credentials/pss-root.pem"), context.allocator); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(roots)
	assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == .None)
	socket: tls.Socket
	handshake := tls.client_handshake(&socket, client, "synthetic.invalid", roots.roots[:roots.count])
	testing.expectf(t, handshake == nil, "client handshake: %v", handshake)

	if handshake != nil {
		net.close(client)
		async.shutdown(&r)
		async.join(&r)
		async.destroy(&r)
		return
	}

	message := "abandon"
	echoed: [16]u8
	sent, send_error := tls.send(&socket, transmute([]u8)message)
	testing.expect(t, send_error == nil && sent == len(message))
	received, recv_error := tls.recv(&socket, echoed[:])
	testing.expect(t, recv_error == nil && string(echoed[:received]) == message)
	assert(async.wait_idle(&r) == nil)

	// Break the bridge contract from outside the owning task. The bridge fails
	// this one connection: no close callback, the task is retired.
	testing.expect(t, !async.connection_quiescent(&s.loop))
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second))
	assert(async.wait_idle(&r) == nil)
	testing.expect_value(t, s.fault, async.Connection_Fault.Wrong_Owner)
	testing.expect_value(t, s.closes, 0)
	testing.expect(t, s.live_at_fault > 0)
	testing.expect_value(t, s.live_abandoned, 0)

	// Everything the engine took from the connection's allocator is back.
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)

	// The peer sees the stream end, not a TLS close.
	_, recv_error = tls.recv(&socket, echoed[:])
	testing.expect(t, recv_error != nil)
	tls.close(&socket)
	async.shutdown(&r)
	testing.expect_value(t, async.join(&r), nil)
	testing.expect_value(t, async.destroy(&r), nil)
	testing.expect_value(t, tls.certificate_close(credentials), tls.Certificate_Error.None)
}
