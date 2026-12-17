package quic

import "core:net"
import "core:testing"

@(thread_local)
batch_reads: int

@(test)
listener_hands_out_a_batch_before_reading_again :: proc(t: ^testing.T) {
	received := new(Receive_Batch)
	defer free(received)
	receive_batch_init(received)
	s: Listener
	s.received = received
	batch_reads = 0
	s.hooks.receive = proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		batch_reads += 1

		if batch_reads > 2 {
			return 0, .Would_Block
		}

		for i in 0 ..< 3 {
			batch[i].bytes[0] = u8(10 * batch_reads + i)
			receive_batch_put(&batch[i], 1 + i, {net.IP4_Loopback, i}, nil, {}, nil)
		}

		return 3, nil
	}

	buf: [CONNECTION_MAX_DATAGRAM]u8

	for read in 1 ..= 2 {
		for i in 0 ..< 3 {
			n, from, _, _, e := listener_socket_receive(&s, buf[:])
			testing.expect(t, e == nil && n == 1 + i && from.port == i)
			testing.expect_value(t, buf[0], u8(10 * read + i))
			testing.expect_value(t, batch_reads, read)
		}
	}

	_, _, _, _, e := listener_socket_receive(&s, buf[:])
	testing.expect_value(t, e, net.UDP_Recv_Error.Would_Block)
}

@(test)
listener_hands_out_a_datagram_in_place :: proc(t: ^testing.T) {
	received := new(Receive_Batch)
	defer free(received)
	receive_batch_init(received)
	s: Listener
	s.received = received
	s.hooks.receive = proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		batch[0].bytes[0] = 42
		receive_batch_put(&batch[0], 5, {}, nil, {}, nil)
		return 1, nil
	}

	buf: [8]u8
	data, _, _, _, e := listener_socket_datagram(&s, buf[:])
	testing.expect(t, e == nil && len(data) == 5 && data[0] == 42)
	testing.expect(t, raw_data(data) == &received.storage[0][0], "the datagram was copied")
	testing.expect_value(t, buf[0], u8(0))
}

@(test)
listener_without_a_batch_reads_one :: proc(t: ^testing.T) {
	s: Listener
	s.hooks.receive = proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		assert(len(batch) == 1)
		batch[0].bytes[0] = 7
		receive_batch_put(&batch[0], 1, {}, nil, {}, .Excess_Truncated)
		return 1, nil
	}

	buf: [8]u8
	n, _, _, _, e := listener_socket_receive(&s, buf[:])
	testing.expect(t, n == 1 && buf[0] == 7)
	testing.expect_value(t, e, net.UDP_Recv_Error.Excess_Truncated)
}

when ODIN_OS == .Linux {
	@(test)
	receive_control_parse_reads_tos_and_traffic_class :: proc(t: ^testing.T) {
		Control :: struct {
			length:      uint,
			level, kind: i32,
			value:       i32,
			_:           i32,
		}

		tos := [1]Control{{ length = 17, level = 0, kind = 1, value = 0xb6 }}
		got, _ := receive_control_parse((cast([^]u8)(&tos))[:size_of(tos)], false)
		testing.expect(t, got.ecn_valid && got.ecn == .ECT_0)

		class := [1]Control{{ length = 20, level = 41, kind = 67, value = 3 }}
		got, _ = receive_control_parse((cast([^]u8)(&class))[:size_of(class)], false)
		testing.expect(t, got.ecn_valid && got.ecn == .CE)

		twice := [2]Control{tos[0], class[0]}
		got, _ = receive_control_parse((cast([^]u8)(&twice))[:size_of(twice)], false)
		testing.expect(t, !got.ecn_valid)

		long := [1]Control{{ length = 99, level = 0, kind = 1, value = 1 }}
		got, _ = receive_control_parse((cast([^]u8)(&long))[:size_of(long)], false)
		testing.expect(t, !got.ecn_valid)

		got, _ = receive_control_parse((cast([^]u8)(&tos))[:size_of(tos)], true)
		testing.expect(t, !got.ecn_valid && got.control_truncated)
	}
}

@(test)
receive_control_parse_reads_the_destination_address :: proc(t: ^testing.T) {
	control: [CONTROL_RECEIVE_WORDS]u64
	bytes := (cast([^]u8)(&control))[:size_of(control)]
	info: [IN_PKTINFO_SIZE]u8
	info[0] = 3
	info[8], info[9], info[10], info[11] = 127, 0, 0, 2
	used := control_put(bytes, 0, IPPROTO_IP, IP_PKTINFO, info[:])
	tos := [1]u8{2}
	used += control_put(bytes, used, IPPROTO_IP, IP_RECEIVED_TOS, tos[:])
	metadata, local := receive_control_parse(bytes[:used], false)
	testing.expect_value(t, local, net.Address(net.IP4_Address{127, 0, 0, 2}))
	testing.expect(t, metadata.ecn_valid && metadata.ecn == .ECT_0)

	info6: [IN6_PKTINFO_SIZE]u8
	info6[15] = 1
	used = control_put(bytes, 0, IPPROTO_IPV6, IPV6_PKTINFO, info6[:])
	metadata, local = receive_control_parse(bytes[:used], false)
	testing.expect_value(t, local, net.Address(net.IP6_Loopback))
	testing.expect(t, !metadata.ecn_valid)

	short := control_put(bytes, 0, IPPROTO_IP, IP_PKTINFO, info[:4])
	_, local = receive_control_parse(bytes[:short], false)
	testing.expect_value(t, local, nil)

	_, local = receive_control_parse(bytes[:used], true)
	testing.expect_value(t, local, nil)
}

@(test)
receive_local_of_maps_an_ipv4_destination_for_an_ipv6_peer :: proc(t: ^testing.T) {
	local := net.Address(net.IP4_Address{127, 0, 0, 2})
	testing.expect_value(t, receive_local_of(local, {net.IP4_Loopback, 1}), local)
	mapped := receive_local_of(local, {net.IP6_Address{0, 0, 0, 0, 0, 0xffff, 0x7f00, 1}, 1})
	testing.expect_value(t, mapped, net.Address(net.IP6_Address{0, 0, 0, 0, 0, 0xffff, 0x7f00, 2}))
	testing.expect_value(t, receive_local_of(nil, {net.IP6_Loopback, 1}), nil)
}

@(test)
control_put_source_matches_the_peer_family :: proc(t: ^testing.T) {
	control: [CONTROL_RECEIVE_WORDS]u64
	bytes := (cast([^]u8)(&control))[:size_of(control)]
	v4 := net.Address(net.IP4_Address{127, 0, 0, 2})
	used := control_put_source(bytes, 0, v4, {net.IP4_Loopback, 1})
	testing.expect_value(t, used, control_space(CONTROL_HEAD + IN_PKTINFO_SIZE))
	length, level, kind := control_header(bytes)
	testing.expect(t, length == CONTROL_HEAD + IN_PKTINFO_SIZE && level == 0 && kind == IP_PKTINFO)
	testing.expect(t, bytes[CONTROL_HEAD + 4] == 127 && bytes[CONTROL_HEAD + 7] == 2)
	testing.expect_value(t, control_put_source(bytes, 0, v4, {net.IP6_Loopback, 1}), 0)

	used = control_put_source(bytes, 0, net.IP6_Loopback, {net.IP6_Loopback, 1})
	testing.expect_value(t, used, control_space(CONTROL_HEAD + IN6_PKTINFO_SIZE))
	length, level, kind = control_header(bytes)
	testing.expect(t, level == IPPROTO_IPV6 && kind == IPV6_PKTINFO && bytes[CONTROL_HEAD + 15] == 1)
	testing.expect_value(t, control_put_source(bytes, 0, nil, {net.IP4_Loopback, 1}), 0)
}

@(test)
address_unspecified_knows_the_wildcards :: proc(t: ^testing.T) {
	testing.expect(t, address_unspecified(net.IP4_Any))
	testing.expect(t, address_unspecified(net.IP6_Any))
	testing.expect(t, !address_unspecified(net.IP4_Loopback))
	testing.expect(t, !address_unspecified(net.IP6_Loopback))
	testing.expect(t, !address_unspecified(nil))
}
