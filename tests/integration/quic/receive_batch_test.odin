#+build darwin, linux
package tests

import "core:net"
import "core:testing"
import "core:time"
import "shared:async/quic"

// socket_receive_many returns the queued datagrams in order with their
// sizes, sources and ECN marks, and waits for none past the first.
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
