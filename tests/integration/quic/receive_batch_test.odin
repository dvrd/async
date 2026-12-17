#+build darwin, linux
package tests

import "core:net"
import "core:testing"
import "core:time"
import "shared:async/quic"

@(test)
socket_receive_many_takes_queued_datagrams :: proc(t: ^testing.T) {
	receiver, error := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(error == nil)
	defer net.close(receiver)
	assert(net.udp_enable_ecn(receiver, .IP4))
	sender, sender_error := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(sender_error == nil)
	defer net.close(sender)
	to, _ := net.bound_endpoint(receiver)
	from, _ := net.bound_endpoint(sender)
	sizes := [?]int{100, 1200, 7}

	for size, i in sizes {
		payload: [1200]u8
		payload[0] = u8(i)
		_, e := net.send_udp_ecn(sender, payload[:size], to, .ECT_0)
		assert(e == nil)
	}

	batch := new(quic.Receive_Batch)
	defer free(batch)
	quic.receive_batch_init(batch)
	got := 0
	until := time.tick_add(time.tick_now(), 5 * time.Second)
	assert(net.set_blocking(receiver, false) == nil)

	for got < len(sizes) && time.tick_diff(time.tick_now(), until) > 0 {
		count, e := quic.socket_receive_many(receiver, batch.slots[got:])

		if e == .Would_Block {
			time.sleep(time.Millisecond)
			continue
		}

		testing.expect_value(t, e, nil)

		for i in got ..< got + count {
			slot := batch.slots[i]
			testing.expect(t, slot.n == sizes[i] && slot.bytes[0] == u8(i) && slot.error == nil)
			testing.expect_value(t, slot.from, from)
			testing.expect(t, slot.metadata.ecn_valid && slot.metadata.ecn == .ECT_0)
		}

		got += count
	}

	testing.expect_value(t, got, len(sizes))
	_, e := quic.socket_receive_many(receiver, batch.slots[:])
	testing.expect_value(t, e, net.UDP_Recv_Error.Would_Block)
}

when ODIN_OS == .Linux {
	RECEIVE_SECOND_IP4 :: net.IP4_Address{127, 0, 0, 2}
} else {
	RECEIVE_SECOND_IP4 :: net.IP4_Loopback
}

@(test)
wildcard_socket_records_the_destination_and_replies_from_it :: proc(t: ^testing.T) {
	cases := [?]struct {
		bound, dialed: net.Address,
		family:        net.Address_Family,
	} {
		{net.IP4_Any, RECEIVE_SECOND_IP4, .IP4},
		{net.IP6_Any, net.IP6_Loopback, .IP6},
	}

	for c in cases {
		receiver, error := net.make_unbound_udp_socket(c.family)
		assert(error == nil)
		defer net.close(receiver)
		testing.expect(t, quic.socket_local_address_enable(receiver, c.family))
		assert(net.bind(receiver, {c.bound, 0}) == .None)
		bound, _ := net.bound_endpoint(receiver)
		dialed := net.Endpoint{c.dialed, bound.port}
		client, client_error := net.make_unbound_udp_socket(c.family)
		assert(client_error == nil)
		defer net.close(client)
		assert(net.set_option(client, .Receive_Timeout, 5 * time.Second) == nil)
		assert(net.set_option(receiver, .Receive_Timeout, 5 * time.Second) == nil)
		_, sent := net.send_udp(client, []u8{1, 2, 3}, dialed)
		assert(sent == nil)

		batch := new(quic.Receive_Batch)
		defer free(batch)
		quic.receive_batch_init(batch)
		count, e := quic.socket_receive_many(receiver, batch.slots[:1])
		testing.expect(t, e == nil && count == 1)
		slot := batch.slots[0]
		testing.expect_value(t, slot.local, c.dialed)

		written, se := quic.socket_send_from(receiver, []u8{9}, slot.from, slot.local, .ECT_0)
		testing.expect(t, se == nil && written == 1)
		reply: [8]u8
		n, from, re := net.recv_udp(client, reply[:])
		testing.expect(t, re == nil && n == 1 && reply[0] == 9)
		testing.expect_value(t, from, dialed)
	}
}
