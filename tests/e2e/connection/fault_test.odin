package connection_test

import adapter "shared:async/connection"
import async "shared:async"
import "shared:async/tls"
import store "shared:async/tls/credentials/store"
import "core:mem"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"

// After a bridge fault no close callback arrives, so on_done releases the TLS
// engine itself: abandon erases its keys and returns its memory.
echo_done_after_fault :: proc(p: rawptr) {
	s := cast(^Echo_Session)p
	s.fault = adapter.fault(&s.loop)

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
	defer store.destroy(&credentials)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)

	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)
	client, dial_error := net.dial_tcp(endpoint)
	assert(dial_error == nil)
	accepted, _, accept_error := net.accept_tcp(listener)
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

	assert(async.register(&r, &s.task).kind == .None)
	adopted: async.Error
	s.socket, adopted = async.adopt(&r, &s.task, accepted)
	assert(adopted.kind == .None)
	assert(async.start(&r).kind == .None)
	assert(async.wake(&r, &s.task))
	assert(sync.sema_wait_with_timeout(&s.first_driven, 5 * time.Second))

	// Handshake and one echo, so the engine holds its keys and record buffers
	// and waits in a read. The client stays connected.
	roots := new(tls.Root_Pool)
	defer free(roots)
	assert(tls.root_pool_parse(roots, #load("testdata/peer/credentials/pss-root.pem"), context.allocator) == nil)
	defer tls.root_pool_destroy(roots)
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
	assert(async.wait_idle(&r).kind == .None)

	// Break the bridge contract from outside the owning task. The bridge fails
	// this one connection: no close callback, the task is retired.
	testing.expect(t, !adapter.quiescent(&s.loop))
	testing.expect(t, sync.sema_wait_with_timeout(&s.finished, 10 * time.Second))
	assert(async.wait_idle(&r).kind == .None)
	testing.expect_value(t, s.fault, adapter.Fault.Wrong_Owner)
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
	testing.expect_value(t, async.join(&r).kind, async.Error_Kind.None)
	testing.expect_value(t, async.destroy(&r).kind, async.Error_Kind.None)
	testing.expect_value(t, store.close(credentials).kind, store.Error_Kind.None)
}
