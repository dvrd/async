package quic

import "core:net"
import "core:testing"

@(test)
path_of_is_stable_and_separates_addresses_and_ports :: proc(t: ^testing.T) {
	a := net.Endpoint{net.IP4_Loopback, 4000}
	testing.expect_value(t, path_of(a), path_of(a))
	testing.expect(t, path_of(a) != path_of({net.IP4_Loopback, 4001}))
	testing.expect(t, path_of(a) != path_of({net.IP4_Address{127, 0, 0, 2}, 4000}))
	testing.expect(t, path_of(a) != path_of({net.IP6_Loopback, 4000}))
	testing.expect_value(t, path_of({net.IP6_Loopback, 4000}), path_of({net.IP6_Loopback, 4000}))
	testing.expect_value(t, path_of({nil, 7}), u32(2166136261) ~ 7)
}

@(test)
exchange_udp_refuses_bad_arguments_before_touching_the_socket :: proc(t: ^testing.T) {
	peer := net.Endpoint{net.IP4_Loopback, 4000}
	buf: [16]u8
	hold: Udp_Hold
	s, r, e := exchange_udp(nil, &hold, {}, peer, buf[:], buf[:], 0)
	testing.expect(t, s == 0 && r == 0 && e == .Invalid)
	c := new(Connection)
	defer free(c)
	_, _, e = exchange_udp(c, &hold, {}, peer, buf[:], buf[:], 0)
	testing.expect_value(t, e, Connection_Error.Invalid)
	c.initialized = true
	_, _, e = exchange_udp(c, nil, {}, peer, buf[:], buf[:], 0)
	testing.expect_value(t, e, Connection_Error.Invalid)
	_, _, e = exchange_udp(c, &hold, {}, peer, buf[:], buf[:], -1)
	testing.expect_value(t, e, Connection_Error.Invalid)
	_, _, e = exchange_udp(c, &hold, {}, {}, buf[:], buf[:], 0)
	testing.expect_value(t, e, Connection_Error.Invalid)
	hold.bytes[0], hold.len = 0x40, 1
	c.cancelled = true
	_, _, e = exchange_udp(c, &hold, {}, peer, buf[:], buf[:], 0)
	testing.expect_value(t, e, Connection_Error.Cancelled)
	testing.expect(t, hold.len == 0 && hold.bytes[0] == 0, "a cancelled connection's hold was kept")
}

@(test)
ecn_enable_starts_the_accounting_over :: proc(t: ^testing.T) {
	ecn_enable(nil, true)
	testing.expect_value(t, output_ecn(nil), net.ECN_Codepoint.Not_ECT)
	c := new(Connection)
	defer free(c)
	c.ecn.sender.spaces[1].sent.ect0 = 9
	ecn_enable(c, true, 55)
	testing.expect_value(t, c.ecn.sender.state, ECN_State.Testing)
	testing.expect_value(t, c.ecn.sender.spaces[1].sent.ect0, u64(0))
	testing.expect_value(t, c.ecn.started, i64(55))
	ecn_enable(c, false)
	testing.expect_value(t, c.ecn.sender.state, ECN_State.Disabled)
	c.ecn.output = .ECT_0
	testing.expect_value(t, output_ecn(c), net.ECN_Codepoint.ECT_0)
}

@(test)
ecn_continue_space_carries_only_handshake_spaces :: proc(t: ^testing.T) {
	ecn_continue_space(nil, 0, {}, {}, true)
	c := new(Connection)
	defer free(c)
	ecn_enable(c, true)
	sent := ECN_Space {
		sent        = {ect0 = 3},
		peer        = {ect0 = 2},
		largest     = 7,
		has_largest = true,
	}
	ecn_continue_space(c, 1, sent, {ect0 = 4}, true)
	testing.expect_value(t, c.ecn.sender.spaces[1], sent)
	testing.expect_value(t, c.ecn.received[1], ECN_Counts{ect0 = 4})
	testing.expect(t, c.ecn.receive_valid[1])
	ecn_continue_space(c, 2, sent, {ect0 = 4}, true)
	ecn_continue_space(c, -1, sent, {ect0 = 4}, true)
	testing.expect_value(t, c.ecn.sender.spaces[2], ECN_Space{})
	testing.expect(t, !c.ecn.receive_valid[2])
}

@(test)
ecn_received_counts_only_valid_marks :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.ecn.incoming = .CE
	ecn_received(c, 2)
	testing.expect(t, !c.ecn.receive_valid[2])
	c.ecn.incoming_valid = true
	ecn_received(c, 2)
	ecn_received(c, 2)
	testing.expect(t, c.ecn.receive_valid[2])
	testing.expect_value(t, c.ecn.received[2], ECN_Counts{ce = 2})
	testing.expect_value(t, ingest_from_ecn(nil, 0, {}, nil, .CE, true), Connection_Error.Invalid)
}

@(test)
encode_transport_ack_adds_ecn_counts_once_marks_were_seen :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	frame: [64]u8
	n, ok := encode_transport_ack(c, frame[:], 0, 2, 20, 10)
	testing.expect(t, ok && frame[0] == 0x02)
	parsed, pok := frames_parsed(frame[:n])
	testing.expect(t, pok && parsed.ack && !parsed.ack_ecn)
	c.ecn.receive_valid[2] = true
	c.ecn.received[2] = {ect0 = 5, ect1 = 1, ce = 300}
	n, ok = encode_transport_ack(c, frame[:], 0, 2, 20, 10, 7)
	testing.expect(t, ok && frame[0] == 0x03)
	parsed, pok = frames_parsed(frame[:n])
	testing.expect(t, pok && parsed.ack_ecn)
	testing.expect_value(t, parsed.ecn_counts, ECN_Counts{5, 1, 300})
	testing.expect_value(t, parsed.ack_largest, u64(20))
	testing.expect_value(t, parsed.ack_delay, u64(7))
	_, ok = encode_transport_ack(c, frame[:n - 1], 0, 2, 20, 10, 7)
	testing.expect(t, !ok)
}

@(test)
encode_transport_ack_carries_every_range_of_the_bitmap :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	sp := &c.model.spaces[2]
	sp.has_recv = true
	sp.recv_base = 100
	for pn in ([?]u64{100, 101, 104, 107, 108, 109}) {
		sp.recv_bits |= u64(1) << uint(pn - 100)
	}
	m := new(Recovery)
	defer free(m)
	m^ = c.model
	m.initialized = true
	m.ack_pending[2] = true
	lo, hi, ready := recovery_pending_ack(m, .Application)
	testing.expect(t, ready && lo == 107 && hi == 109)
	frame: [ACK_FRAME_MAX]u8
	n, ok := encode_transport_ack(c, frame[:], 0, 2, hi, lo)
	testing.expect(t, ok)
	parsed, pok := frames_parsed(frame[:n])
	testing.expect(t, pok && parsed.ack)
	testing.expect_value(t, parsed.ack_n, 3)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{107, 109})
	testing.expect_value(t, parsed.ack_ranges[1], [2]u64{104, 104})
	testing.expect_value(t, parsed.ack_ranges[2], [2]u64{100, 101})

	sp.recv_bits = 0x5555_5555_5555_5555
	c.ecn.receive_valid[2] = true
	c.ecn.received[2] = {ect0 = 1 << 61, ect1 = 1 << 61, ce = 1 << 61}
	n, ok = encode_transport_ack(c, frame[:], 0, 2, 162, 162, 1 << 61)
	testing.expect(t, ok)
	parsed, pok = frames_parsed(frame[:n])
	testing.expect(t, pok && parsed.ack_ecn)
	testing.expect_value(t, parsed.ack_n, 32)
	testing.expect_value(t, parsed.ack_ranges[31], [2]u64{100, 100})
}

@(test)
ecn_ack_validates_marks_and_signals_congestion :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	packets: [4]Recovery_Packet
	c.model.packets[2] = packets[:]
	c.model.max_datagram_size = 1200
	c.model.congestion_window = 12000
	c.model.initialized = true
	ecn_enable(c, true)
	packets[0] = {active = true, number = 1, sent_at = 10, ecn_mark = u8(net.ECN_Codepoint.ECT_0)}
	packets[1] = {active = true, number = 2, sent_at = 20, ecn_mark = u8(net.ECN_Codepoint.ECT_0)}
	order_injected(&c.model, 2)
	ecn_sent(&c.ecn.sender, 2, .ECT_0)
	ecn_sent(&c.ecn.sender, 2, .ECT_0)

	none := Parsed{}
	ecn_ack(c, 30, 2, &none)
	testing.expect_value(t, c.ecn.sender.state, ECN_State.Testing)

	p := Parsed {
		ack         = true,
		ack_n       = 1,
		ack_largest = 2,
		ack_ecn     = true,
		ecn_counts  = {ect0 = 1, ce = 1},
	}
	p.ack_ranges[0] = {1, 2}
	ecn_ack(c, 30, 2, &p)
	testing.expect_value(t, c.ecn.sender.state, ECN_State.Capable)
	testing.expect(t, c.model.in_recovery)
	testing.expect_value(t, c.model.congestion_window, 6000)
	testing.expect_value(t, c.model.ecn_congestion_events, 1)

	d := new(Connection)
	defer free(d)
	d.model.packets[2] = packets[:]
	order_injected(&d.model, 2)
	ecn_enable(d, true)
	ecn_sent(&d.ecn.sender, 2, .ECT_0)
	q := p
	q.ack_ecn = false
	ecn_ack(d, 30, 2, &q)
	testing.expect_value(t, d.ecn.sender.state, ECN_State.Failed)
}

ecn_test_connection :: proc(packets: []Recovery_Packet, n: int) -> ^Connection {
	c := new(Connection)
	c.model.packets[2] = packets
	c.model.max_datagram_size = 1200
	c.model.congestion_window = 12000
	c.model.initialized = true
	ecn_enable(c, true)

	for _ in 0 ..< n {
		ecn_sent(&c.ecn.sender, 2, .ECT_0)
	}

	return c
}

ecn_test_ack :: proc(largest, smallest: u64, ect0, ce: u64) -> Parsed {
	p := Parsed {
		ack         = true,
		ack_n       = 1,
		ack_largest = largest,
		ack_ecn     = true,
		ecn_counts  = {ect0 = ect0, ce = ce},
	}
	p.ack_ranges[0] = {smallest, largest}
	return p
}

@(test)
ecn_ack_dates_an_ack_only_largest_by_its_number :: proc(t: ^testing.T) {
	packets: [4]Recovery_Packet
	c := ecn_test_connection(packets[:], 12)
	defer free(c)
	c.model.spaces[2].next_send = 3
	ack := ecn_test_ack(0, 0, 0, 1)
	ecn_ack(c, 50, 2, &ack)
	testing.expect(t, c.model.in_recovery && c.model.recovery_start == 50)
	testing.expect_value(t, c.model.congestion_window, 6000)
	testing.expect_value(t, c.model.ecn_congestion_events, 1)

	ack = ecn_test_ack(2, 1, 0, 3)
	ecn_ack(c, 60, 2, &ack)
	testing.expect_value(t, c.model.congestion_window, 6000)
	testing.expect_value(t, c.model.ecn_congestion_events, 1)

	c.model.recovery_first[2] = 3
	c.model.spaces[2].next_send = 12
	ack = ecn_test_ack(4, 3, 0, 5)
	ecn_ack(c, 70, 2, &ack)
	testing.expect_value(t, c.model.congestion_window, 3000)
	testing.expect_value(t, c.model.ecn_congestion_events, 2)
}

@(test)
ecn_ack_dates_an_ack_only_largest_past_an_older_packet_in_flight :: proc(t: ^testing.T) {
	packets: [4]Recovery_Packet
	c := ecn_test_connection(packets[:], 2)
	defer free(c)
	packets[0] = {active = true, number = 1, sent_at = 10, ecn_mark = u8(net.ECN_Codepoint.ECT_0)}
	order_injected(&c.model, 2)
	c.model.spaces[2].next_send = 2
	testing.expect(t, on_congestion_event(&c.model, 50, 10))
	c.model.recovery_first[2] = 2
	c.model.spaces[2].next_send = 3
	ack := ecn_test_ack(2, 2, 0, 1)
	ecn_ack(c, 70, 2, &ack)
	testing.expect(t, c.model.recovery_start == 70)
	testing.expect_value(t, c.model.congestion_window, 3000)
	testing.expect_value(t, c.model.ecn_congestion_events, 1)
}

@(test)
ecn_ack_ignores_a_largest_from_before_the_path_epoch :: proc(t: ^testing.T) {
	packets: [4]Recovery_Packet
	c := ecn_test_connection(packets[:], 2)
	defer free(c)
	c.model.spaces[2].next_send = 4
	recovery_migrate_path(&c.model, 10)
	ack := ecn_test_ack(3, 3, 0, 1)
	ecn_ack(c, 50, 2, &ack)
	testing.expect(t, !c.model.in_recovery)
	testing.expect_value(t, c.model.ecn_congestion_events, 0)
}
