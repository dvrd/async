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

@(test)
conn_udp_exchange_goes_on_to_receive_when_no_packet_record_is_free :: proc(t: ^testing.T) {
	APP :: int(quic.Space.Application)
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	c := p.client
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	cause := quic.Connection_Error.None

	for k in 0 ..= quic.CONNECTION_PACKETS {
		n, we := quic.write(c, 0, []u8{u8(k)}, false)
		testing.expect(t, n == 1 && we == .None)
		_, cause = quic.pump(c, us(p.link.now), packet[:])

		if cause != .None {
			break
		}
	}

	testing.expect_value(t, cause, quic.Connection_Error.Capacity)
	testing.expect_value(t, c.model.order_n[APP], len(c.model.packets[APP]))
	hold: quic.Udp_Hold
	peer := net.Endpoint{net.IP4_Loopback, 4433}
	sent, blocked, waited := quic.flush_udp(c, &hold, {}, peer, packet[:], us(p.link.now), {})
	testing.expect_value(t, sent, 0)
	testing.expect_value(t, waited, quic.Connection_Error.Capacity)
	testing.expect(t, !blocked, "a send that waits for a packet record kept the exchange from receiving")
	testing.expect_value(t, hold.len, 0)
	testing.expect_value(t, c.phase, quic.Connection_Phase.Established)
}
