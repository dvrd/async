#+build darwin, linux
package tests

import "core:net"
import "shared:async/quic"
import "core:testing"
import "shared:async"
import rt "shared:async/runtime"

@(test)
conn_udp_facade_configures_each_borrowed_socket_generation :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	owner := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Waiting},
	}
	assert(async.register(&r, &owner) == nil)
	for endpoint in ([]net.Endpoint{{net.IP4_Loopback, 0}, {net.IP6_Loopback, 0}}) {
		socket, error := rt.bind_udp(&r, &owner, endpoint)
		assert(error == nil)
		family := net.family_from_endpoint(endpoint)
		before, be := rt.udp_fragmentation_policy(socket, family)
		assert(be == nil)
		testing.expect(t, before.status == .Not_Configured)
		// A zero-buffer exchange performs no UDP read/write, but validates the socket
		// policy before the facade is permitted to emit future protected datagrams.
		hold: quic.Udp_Hold
		sent, received, cause := quic.exchange_udp(p.client, &hold, socket, endpoint, nil, nil, 0)
		testing.expect(t, cause == .None && sent == 0 && received == 0)
		after, ae := rt.udp_fragmentation_policy(socket, family)
		testing.expect(t, ae == nil && after.status == .Configured)
		assert(async.close(socket) == nil)
		_, _, closed := quic.exchange_udp(p.client, &hold, socket, endpoint, nil, nil, 0)
		testing.expect(t, closed == .Closed)
	}
	assert(async.unregister(&r, &owner) == nil)
	assert(async.destroy(&r) == nil)
}

// A connection that exchange_udp drives keeps its datagrams within the hold
// that takes them while a send is pending (UDP_HOLD_BYTES), even one whose
// max_datagram had grown past it and that pads every packet to it: no packet
// the recovery model admitted is then refused as .Capacity.
@(test)
conn_udp_exchange_holds_datagrams_to_its_hold :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), true)
	defer close_pair(p)
	settle(t, p)
	quic.pmtu_set(p.client, 8000)
	p.client.model.congestion_window = 1 << 20
	n, we := quic.write(p.client, 0, []u8{1, 2, 3}, false)
	testing.expect(t, we == .None && n == 3)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 1, io_capacity = 2}) == nil)
	owner := async.Task {
		resume = proc(_: rawptr) -> async.Resume_Result {return .Waiting},
	}
	assert(async.register(&r, &owner) == nil)
	socket, error := rt.bind_udp(&r, &owner, {net.IP4_Loopback, 0})
	assert(error == nil)
	peer, pe := rt.bind_udp(&r, &owner, {net.IP4_Loopback, 0})
	assert(pe == nil)
	peer_endpoint, be := rt.udp_bound_endpoint(peer)
	assert(be == nil)
	send_buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(send_buf)
	// Outside a task the send itself does not complete; what matters is the
	// datagram the hold took.
	hold: quic.Udp_Hold
	_, _, cause := quic.exchange_udp(p.client, &hold, socket, peer_endpoint, nil, send_buf, us(p.link.now))
	testing.expect(t, cause != .Capacity, "an admitted packet the hold refused")
	testing.expectf(t, hold.len > 0 && hold.len <= quic.UDP_HOLD_BYTES, "a hold of %d bytes", hold.len)
	testing.expect_value(t, p.client.max_datagram, quic.UDP_HOLD_BYTES)
	assert(async.close(socket) == nil)
	assert(async.close(peer) == nil)
	assert(async.unregister(&r, &owner) == nil)
	assert(async.destroy(&r) == nil)
}
