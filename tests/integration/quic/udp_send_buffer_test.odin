#+build darwin, linux
package tests

import "core:net"
import "core:testing"
import "core:time"
import "shared:async/quic"

@(test)
udp_send_buffer_holds_the_largest_probe_with_its_ecn_mark :: proc(t: ^testing.T) {
	for endpoint in ([]net.Endpoint{{net.IP4_Loopback, 0}, {net.IP6_Loopback, 0}}) {
		receiver, re := net.make_bound_udp_socket(endpoint.address, 0)
		assert(re == nil)
		defer net.close(receiver)
		assert(net.set_option(receiver, .Receive_Buffer_Size, quic.UDP_SEND_BUFFER) == nil)
		assert(net.set_option(receiver, .Receive_Timeout, time.Second) == nil)
		to, be := net.bound_endpoint(receiver)
		assert(be == nil)
		sender, se := net.make_bound_udp_socket(endpoint.address, 0)
		assert(se == nil)
		defer net.close(sender)
		assert(net.set_blocking(sender, false) == nil)
		quic.udp_ask_send_buffer(sender)
		datagram: [9216]u8
		sent, send_error := net.send_udp_ecn(sender, datagram[:], to, .ECT_0)
		testing.expect_value(t, send_error, nil)
		testing.expect_value(t, sent, len(datagram))
		received: [quic.CONNECTION_MAX_DATAGRAM]u8
		n, _, receive_error := net.recv_udp(receiver, received[:])
		testing.expect_value(t, receive_error, nil)
		testing.expect_value(t, n, len(datagram))
	}
}
