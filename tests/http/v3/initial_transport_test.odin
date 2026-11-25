package http3

import "core:net"
import "shared:async/quic"
import "core:testing"
import "core:time"

// Real protected UDP datagrams exercise the largest Retry token and a ClientHello
// larger than the entire retained-flight journal. ACKs must unblock all fragments.
@(test)
h3_initial_large_hello_max_retry_token :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = 8
	c.odcid_len = 8
	c.dcid_len = 16
	c.have_dcid = true
	c.scid[0] = 1
	c.odcid[0] = 2
	c.dcid[0] = 3
	c.retry.accepted = true
	c.retry.token_len = len(c.retry.token)

	for &b, i in c.retry.token {
		b = u8(i % 251)
	}

	c.hello_len = len(c.hello)

	for &b, i in c.hello {
		b = u8(i % 239)
	}

	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	pe, qe := quic.handshake_install_initial(&c.hs, c.dcid[:c.dcid_len])
	assert(pe == .None && qe == .None)
	peer, e := net.make_unbound_udp_socket(.IP4)
	assert(e == nil)
	defer net.close(peer)
	assert(net.bind(peer, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(peer, .Receive_Timeout, 100 * time.Millisecond) == nil)
	c.peer, _ = net.bound_endpoint(peer)
	socket, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	c.socket = socket
	c.have_socket = true
	received: [CLIENT_HELLO_CAP]u8
	at := 0
	packets := 0

	for at < c.hello_len {
		before := c.next_pn[0]
		assert(client_send_initial(c))

		for _ in before ..< c.next_pn[0] {
			packet: [1400]u8
			n, _, error := net.recv_udp(peer, packet[:])
			assert(error == nil)
			testing.expect_value(t, n, 1200)
			view, used, de := quic.packet_decode_v1(packet[:n])
			assert(de == .None && used == n)
			testing.expect_value(t, string(view.token), string(c.retry.token[:c.retry.token_len]))
			assert(quic.initial_header_protection_remove(packet[:n], &c.hs.initial.client) == .None)
			opened, _, oe := quic.packet_decode_v1(packet[:n])
			assert(oe == .None)
			fields, fe := quic.unprotected_fields_decode(opened, packet[:n])
			assert(fe == .None)
			header := opened.packet_number_offset + fields.packet_number_length
			plain: [1200]u8
			pn, po := quic.initial_payload_open(
				plain[:],
				packet[:header],
				packet[header:n],
				&c.hs.initial.client,
				u64(fields.packet_number),
			)
			assert(po == .None)
			offset, data, _, ce := quic.crypto_frame_decode(plain[:pn])
			assert(ce == .None)
			testing.expect_value(t, int(offset), at)
			at += copy(received[at:], data)
			packets += 1
			// ACK original transmissions only after the first journal fills.
			if packets > len(c.flights) {
				client_retire_range(c, 0, u64(fields.packet_number), u64(fields.packet_number))
			}
		}

		if packets == len(c.flights) {
			frozen := c.initial_at
			assert(client_send_initial(c))
			testing.expect_value(t, c.initial_at, frozen)
			next := c.next_pn[0]
			assert(client_retransmit(c))
			testing.expect_value(t, c.next_pn[0], next)

			for &flight in c.flights {
				flight.sent_at_ms = transport_now() - 1001
			}

			assert(client_retransmit(c))
			testing.expect_value(t, c.next_pn[0], next + u64(len(c.flights)))

			for &flight in c.flights {
				packet: [1400]u8
				n, _, error := net.recv_udp(peer, packet[:])
				assert(error == nil)
				testing.expect_value(t, n, 1200)
				assert(quic.initial_header_protection_remove(packet[:n], &c.hs.initial.client) == .None)
				opened, _, oe := quic.packet_decode_v1(packet[:n])
				assert(oe == .None)
				fields, fe := quic.unprotected_fields_decode(opened, packet[:n])
				assert(fe == .None)
				testing.expect_value(t, u64(fields.packet_number), flight.sent_pn[1])
				testing.expect_value(t, flight.sent_count, 2)
				client_retire_range(c, 0, flight.sent_pn[0], flight.sent_pn[0])
				testing.expect(t, flight.acked)
			}
		}
	}

	testing.expect(t, c.initial_sent && packets > len(c.flights))
	testing.expect_value(t, received, c.hello)
}

@(test)
h3_initial_late_original_ack_retires_retransmission :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	flight := client_new_flight(c, 0, []u8{1}, true)
	assert(flight != nil)
	flight.pn = 19
	flight.sent_pn[0] = 7
	flight.sent_pn[1] = 19
	flight.sent_count = 2
	client_retire_range(c, 1, 7, 7)
	testing.expect(t, !flight.acked)
	client_retire_range(c, 0, 8, 18)
	testing.expect(t, !flight.acked)
	client_retire_range(c, 0, 7, 7)
	testing.expect(t, flight.acked)
}

@(test)
h3_initial_transport_parameters_unique :: proc(t: ^testing.T) {
	buf: [512]u8
	n := client_transport_parameters(buf[:], []u8{1, 2, 3})
	seen: [32]bool
	at := 0
	active := 0

	for at < n {
		id, width, e := quic.varint_decode(buf[at:n])
		assert(e == .None)
		at += width
		length, lw, le := quic.varint_decode(buf[at:n])
		assert(le == .None)
		at += lw
		assert(id < u64(len(seen)) && length <= u64(n - at))
		testing.expect(t, !seen[id])
		seen[id] = true

		if id == 0x0e {
			value, _, ve := quic.varint_decode(buf[at:at + int(length)])
			assert(ve == .None)
			testing.expect_value(t, value, 4)
			active += 1
		}

		at += int(length)
	}

	testing.expect_value(t, active, 1)
}
