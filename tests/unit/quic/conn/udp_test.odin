package conn

import "core:net"
import "core:testing"
import ecn "shared:async/quic/ecn"
import "shared:async/quic/harness"

@(test)
path_of_is_stable_and_separates_addresses_and_ports :: proc(t: ^testing.T) {
	a := net.Endpoint{net.IP4_Loopback, 4000}
	testing.expect_value(t, path_of(a), path_of(a))
	testing.expect(t, path_of(a) != path_of({net.IP4_Loopback, 4001}))
	testing.expect(t, path_of(a) != path_of({net.IP4_Address{127, 0, 0, 2}, 4000}))
	testing.expect(t, path_of(a) != path_of({net.IP6_Loopback, 4000}))
	testing.expect_value(t, path_of({net.IP6_Loopback, 4000}), path_of({net.IP6_Loopback, 4000}))
	// No address hashes only the port over the FNV offset basis.
	testing.expect_value(t, path_of({nil, 7}), u32(2166136261) ~ 7)
}

@(test)
exchange_udp_refuses_bad_arguments_before_touching_the_socket :: proc(t: ^testing.T) {
	peer := net.Endpoint{net.IP4_Loopback, 4000}
	buf: [16]u8
	s, r, e := exchange_udp(nil, {}, peer, buf[:], buf[:], 0)
	testing.expect(t, s == 0 && r == 0 && e == .Invalid)
	c := new(Connection)
	defer free(c)
	_, _, e = exchange_udp(c, {}, peer, buf[:], buf[:], 0)
	testing.expect_value(t, e, Error.Invalid) // not initialized
	c.initialized = true
	_, _, e = exchange_udp(c, {}, peer, buf[:], buf[:], -1)
	testing.expect_value(t, e, Error.Invalid) // negative time
	_, _, e = exchange_udp(c, {}, {}, buf[:], buf[:], 0)
	testing.expect_value(t, e, Error.Invalid) // no peer address
	c.cancelled = true
	_, _, e = exchange_udp(c, {}, peer, buf[:], buf[:], 0)
	testing.expect_value(t, e, Error.Cancelled)
}

@(test)
ecn_enable_starts_the_accounting_over :: proc(t: ^testing.T) {
	ecn_enable(nil, true)
	testing.expect_value(t, output_ecn(nil), net.ECN_Codepoint.Not_ECT)
	c := new(Connection)
	defer free(c)
	c.ecn.sender.spaces[1].sent.ect0 = 9
	ecn_enable(c, true, 55)
	testing.expect_value(t, c.ecn.sender.state, ecn.State.Testing)
	testing.expect_value(t, c.ecn.sender.spaces[1].sent.ect0, u64(0))
	testing.expect_value(t, c.ecn.started, i64(55))
	ecn_enable(c, false)
	testing.expect_value(t, c.ecn.sender.state, ecn.State.Disabled)
	c.ecn.output = .ECT_0
	testing.expect_value(t, output_ecn(c), net.ECN_Codepoint.ECT_0)
}

@(test)
ecn_continue_space_carries_only_handshake_spaces :: proc(t: ^testing.T) {
	ecn_continue_space(nil, 0, {}, {}, true)
	c := new(Connection)
	defer free(c)
	ecn_enable(c, true)
	sent := ecn.Space {
		sent        = {ect0 = 3},
		peer        = {ect0 = 2},
		largest     = 7,
		has_largest = true,
	}
	ecn_continue_space(c, 1, sent, {ect0 = 4}, true)
	testing.expect_value(t, c.ecn.sender.spaces[1], sent)
	testing.expect_value(t, c.ecn.received[1], ecn.Counts{ect0 = 4})
	testing.expect(t, c.ecn.receive_valid[1])
	ecn_continue_space(c, 2, sent, {ect0 = 4}, true)
	ecn_continue_space(c, -1, sent, {ect0 = 4}, true)
	testing.expect_value(t, c.ecn.sender.spaces[2], ecn.Space{}) // the application space is not carried
	testing.expect(t, !c.ecn.receive_valid[2])
}

@(test)
ecn_received_counts_only_valid_marks :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.ecn.incoming = .CE
	ecn_received(c, 2)
	testing.expect(t, !c.ecn.receive_valid[2]) // metadata was missing
	c.ecn.incoming_valid = true
	ecn_received(c, 2)
	ecn_received(c, 2)
	testing.expect(t, c.ecn.receive_valid[2])
	testing.expect_value(t, c.ecn.received[2], ecn.Counts{ce = 2})
	testing.expect_value(t, ingest_from_ecn(nil, 0, {}, nil, .CE, true), Error.Invalid)
}

@(test)
encode_transport_ack_adds_ecn_counts_once_marks_were_seen :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	frame: [64]u8
	n, ok := encode_transport_ack(c, frame[:], 0, 2, 20, 10)
	testing.expect(t, ok && frame[0] == 0x02)
	parsed, pok := parse_frames(frame[:n])
	testing.expect(t, pok && parsed.ack && !parsed.ack_ecn)
	c.ecn.receive_valid[2] = true
	c.ecn.received[2] = {ect0 = 5, ect1 = 1, ce = 300}
	n, ok = encode_transport_ack(c, frame[:], 0, 2, 20, 10, 7)
	testing.expect(t, ok && frame[0] == 0x03)
	parsed, pok = parse_frames(frame[:n])
	testing.expect(t, pok && parsed.ack_ecn)
	testing.expect_value(t, parsed.ecn_counts, ecn.Counts{5, 1, 300})
	testing.expect_value(t, parsed.ack_largest, u64(20))
	testing.expect_value(t, parsed.ack_delay, u64(7))
	_, ok = encode_transport_ack(c, frame[:n - 1], 0, 2, 20, 10, 7)
	testing.expect(t, !ok) // no room for the last count
}

@(test)
ecn_ack_validates_marks_and_signals_congestion :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	packets: [4]harness.Packet
	c.model.packets[2] = packets[:]
	c.model.max_datagram_size = 1200
	c.model.congestion_window = 12000
	c.model.initialized = true
	ecn_enable(c, true)
	packets[0] = {active = true, number = 1, sent_at = 10, ecn_mark = u8(net.ECN_Codepoint.ECT_0)}
	packets[1] = {active = true, number = 2, sent_at = 20, ecn_mark = u8(net.ECN_Codepoint.ECT_0)}
	ecn.sent(&c.ecn.sender, 2, .ECT_0)
	ecn.sent(&c.ecn.sender, 2, .ECT_0)

	ecn_ack(c, 30, 2, Parsed{}) // not an ACK: nothing happens
	testing.expect_value(t, c.ecn.sender.state, ecn.State.Testing)

	p := Parsed {
		ack         = true,
		ack_n       = 1,
		ack_largest = 2,
		ack_ecn     = true,
		ecn_counts  = {ect0 = 1, ce = 1},
	}
	p.ack_ranges[0] = {1, 2}
	ecn_ack(c, 30, 2, p)
	testing.expect_value(t, c.ecn.sender.state, ecn.State.Capable)
	testing.expect(t, c.model.in_recovery) // CE reduces the window
	testing.expect_value(t, c.model.congestion_window, 6000)

	// An ACK without counts for newly acknowledged marked packets fails validation.
	d := new(Connection)
	defer free(d)
	d.model.packets[2] = packets[:]
	ecn_enable(d, true)
	ecn.sent(&d.ecn.sender, 2, .ECT_0)
	q := p
	q.ack_ecn = false
	ecn_ack(d, 30, 2, q)
	testing.expect_value(t, d.ecn.sender.state, ecn.State.Failed)
}
