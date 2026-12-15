package quic

import "core:testing"

// Caller storage for a model under test: init borrows the slices.
Unit_Hold :: struct {
	m:          Recovery,
	ip, hp, ap: [8]Recovery_Packet,
	st:         [4]Recovery_Stream,
}

unit_boot :: proc(t: ^testing.T, h: ^Unit_Hold, role: Recovery_Role) {
	testing.expect_value(t, recovery_init(&h.m, role, []u8{1}, []u8{2}, h.ip[:], h.hp[:], h.ap[:], h.st[:], 1200), Recovery_Error.None)
}

@(test)
init_sets_the_rfc_9002_defaults :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect(t, m.initialized)
	testing.expect_value(t, m.congestion_window, 12000)
	testing.expect_value(t, m.ssthresh, i64(-1))
	testing.expect_value(t, m.smoothed_rtt, K_INITIAL_RTT)
	testing.expect_value(t, m.rttvar, K_INITIAL_RTT / 2)
	testing.expect_value(t, m.max_ack_delay, K_MAX_ACK_DELAY)
	testing.expect_value(t, m.peer_ack_delay_exponent, K_ACK_DELAY_EXPONENT)
	testing.expect_value(t, m.next_send_stream, u64(0))
	testing.expect_value(t, m.next_recv_stream, u64(1))
	testing.expect_value(t, m.local_cid[0], u8(1))
	testing.expect_value(t, m.peer_cid[0], u8(2))
	for p in h.ip {
		testing.expect_value(t, p.stream_slot, -1)
	}
	testing.expect(t, recovery_audit(m))

	server: Unit_Hold
	unit_boot(t, &server, .Server)
	testing.expect_value(t, server.m.next_send_stream, u64(1))
	testing.expect_value(t, server.m.next_recv_stream, u64(0))
}

@(test)
init_rejects_bad_state_input_capacity_and_overlap :: proc(t: ^testing.T) {
	h: Unit_Hold
	testing.expect_value(t, recovery_init(nil, .Client, nil, nil, h.ip[:], h.hp[:], h.ap[:], h.st[:], 1200), Recovery_Error.Invalid_State)
	unit_boot(t, &h, .Client)
	testing.expect_value(t, recovery_init(&h.m, .Client, nil, nil, h.ip[:], h.hp[:], h.ap[:], h.st[:], 1200), Recovery_Error.Invalid_State)

	f: Unit_Hold
	long: [21]u8
	testing.expect_value(t, recovery_init(&f.m, .Client, long[:], nil, f.ip[:], f.hp[:], f.ap[:], f.st[:], 1200), Recovery_Error.Invalid_Input)
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, long[:], f.ip[:], f.hp[:], f.ap[:], f.st[:], 1200), Recovery_Error.Invalid_Input)
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, f.ip[:], f.hp[:], f.ap[:], f.st[:], 1199), Recovery_Error.Invalid_Input)
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, f.ip[:], f.hp[:], f.ap[:], f.st[:], K_MAX_DATAGRAM + 1), Recovery_Error.Invalid_Input)
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, nil, f.hp[:], f.ap[:], f.st[:], 1200), Recovery_Error.Capacity)
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, f.ip[:], nil, f.ap[:], f.st[:], 1200), Recovery_Error.Capacity)
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, f.ip[:], f.hp[:], nil, f.st[:], 1200), Recovery_Error.Capacity)
	big: [K_MAX_PACKETS_PER_SPACE + 1]Recovery_Packet
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, big[:], f.hp[:], f.ap[:], f.st[:], 1200), Recovery_Error.Capacity)
	streams: [K_MAX_STREAMS + 1]Recovery_Stream
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, f.ip[:], f.hp[:], f.ap[:], streams[:], 1200), Recovery_Error.Capacity)
	testing.expect_value(t, recovery_init(&f.m, .Client, nil, nil, f.ip[:], f.ip[2:], f.ap[:], f.st[:], 1200), Recovery_Error.Overlap)
	testing.expect(t, !f.m.initialized, "a refused init leaves the model untouched")
	testing.expect(t, !recovery_audit(&f.m))
	testing.expect(t, !recovery_audit(nil))
}

@(test)
destroy_resets_the_model_and_tolerates_nil :: proc(t: ^testing.T) {
	recovery_destroy(nil)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	recovery_destroy(&h.m)
	testing.expect(t, !h.m.initialized)
	unit_boot(t, &h, .Server)
}

@(test)
stats_mirrors_the_model :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	h.m.bytes_in_flight = 77
	h.m.pto_count = 2
	h.m.path_received = 5
	s := recovery_stats(&h.m)
	testing.expect_value(t, s.bytes_in_flight, 77)
	testing.expect_value(t, s.pto_count, 2)
	testing.expect_value(t, s.path_received, 5)
	testing.expect_value(t, s.congestion_window, 12000)
	testing.expect_value(t, s.smoothed_rtt, K_INITIAL_RTT)
}

@(test)
audit_catches_inconsistent_counters :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	h.m.live_packets = 1
	testing.expect(t, !recovery_audit(&h.m), "peak below live")
	h.m.peak_packets = 1
	testing.expect(t, !recovery_audit(&h.m), "no active packet backs the count")
	h.ip[0].active = true
	testing.expect(t, !recovery_audit(&h.m), "the packet is not in the order")
	order_injected(&h.m, 0)
	testing.expect(t, recovery_audit(&h.m))
	h.m.bytes_in_flight = -1
	testing.expect(t, !recovery_audit(&h.m))
}

@(test)
windows_follow_rfc_9002_section_7_2 :: proc(t: ^testing.T) {
	testing.expect_value(t, initial_window(1200), 12000)
	testing.expect_value(t, initial_window(1472), 14720)
	testing.expect_value(t, initial_window(2000), 14720)
	testing.expect_value(t, initial_window(8000), 16000)
	testing.expect_value(t, initial_window(0), 0)
	testing.expect_value(t, initial_window(-1), 0)
	testing.expect_value(t, initial_window(max(int)), 0)
	testing.expect_value(t, minimum_window(1200), 2400)
	testing.expect_value(t, minimum_window(0), 0)
	testing.expect_value(t, minimum_window(max(int)), 0)
}

@(test)
published_constants_and_self_check :: proc(t: ^testing.T) {
	testing.expect_value(t, initial_handshake_pto(), 999 * MICROS)
	period, duration, persistent := persistent_congestion_example()
	testing.expect_value(t, period, 7)
	testing.expect_value(t, duration, 6)
	testing.expect(t, persistent)
	testing.expect(t, recovery_self_check())
	peer, ok := darwin_vs_linux_gate()
	testing.expect(t, !peer && ok)
}

@(test)
ceil_log2_of_powers_and_neighbours :: proc(t: ^testing.T) {
	testing.expect_value(t, ceil_log2(0), 0)
	testing.expect_value(t, ceil_log2(1), 0)
	testing.expect_value(t, ceil_log2(2), 1)
	testing.expect_value(t, ceil_log2(3), 2)
	testing.expect_value(t, ceil_log2(255), 8)
	testing.expect_value(t, ceil_log2(256), 8)
	testing.expect_value(t, ceil_log2(257), 9)
	testing.expect_value(t, ceil_log2(max(u64)), 64)
}

@(test)
pn_wire_length_follows_appendix_a_2 :: proc(t: ^testing.T) {
	n, trunc, err := pn_wire_length(0xac5c02, true, 0xabe8b3)
	testing.expect(t, err == .None && n == 2 && trunc == 0x5c02)
	n, trunc, err = pn_wire_length(0xace8fe, true, 0xabe8b3)
	testing.expect(t, err == .None && n == 3 && trunc == 0xace8fe)
	n, trunc, err = pn_wire_length(0, false, 0)
	testing.expect(t, err == .None && n == 1 && trunc == 0)
	n, _, err = pn_wire_length(300, false, 0)
	testing.expect(t, err == .None && n == 2, "301 unacknowledged needs 10 bits")
	n, _, err = pn_wire_length(0x1000010, true, 0x10)
	testing.expect(t, err == .None && n == 4)
	_, _, err = pn_wire_length(5, true, 5)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	_, _, err = pn_wire_length(4, true, 5)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	_, _, err = pn_wire_length(u64(1) << 62, false, 0)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	_, _, err = pn_wire_length(u64(1) << 33, true, 0)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input) // more than 4 bytes of gap
}

@(test)
pn_decode_follows_appendix_a_3 :: proc(t: ^testing.T) {
	full, ok := pn_decode(true, 0xa82f30ea, 0x9b32, 16)
	testing.expect(t, ok && full == 0xa82f9b32)
	full, ok = pn_decode(false, 0, 5, 8)
	testing.expect(t, ok && full == 5, "no packet yet expects 0")
	full, ok = pn_decode(true, 0xff, 0x01, 8)
	testing.expect(t, ok && full == 0x101, "wraps forward past the window")
	full, ok = pn_decode(true, 0x100, 0xff, 8)
	testing.expect(t, ok && full == 0xff, "stays behind when closer")
	_, ok = pn_decode(true, 0, 0, 12)
	testing.expect(t, !ok, "bit counts other than 8, 16, 24, 32 are refused")
	_, ok = pn_decode(true, 0, 0x100, 8)
	testing.expect(t, !ok, "truncated value wider than its bits")
	_, ok = pn_decode(true, (u64(1) << 62) - 1, 0, 8)
	testing.expect(t, !ok, "no packet number follows the largest")
}

@(test)
migrate_path_starts_a_new_congestion_epoch :: proc(t: ^testing.T) {
	recovery_migrate_path(nil, 0)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.bytes_in_flight = 500
	m.congestion_window = 3000
	m.ssthresh = 3000
	m.smoothed_rtt = 50
	m.has_first_rtt = true
	m.in_recovery = true
	m.pto_count = 3
	recovery_migrate_path(m, 900)
	testing.expect_value(t, m.path_epoch, u64(1))
	testing.expect_value(t, m.bytes_in_flight, 0)
	testing.expect_value(t, m.congestion_window, 12000)
	testing.expect_value(t, m.ssthresh, i64(-1))
	testing.expect_value(t, m.smoothed_rtt, K_INITIAL_RTT)
	testing.expect(t, !m.has_first_rtt && !m.in_recovery)
	testing.expect_value(t, m.first_rtt_sample, i64(900))
	testing.expect_value(t, m.pto_count, 0)
}

@(test)
ecn_congestion_halves_once_per_recovery_period :: proc(t: ^testing.T) {
	testing.expect(t, !recovery_ecn_congestion(nil, 0, 2, 0))
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	h.m.spaces[2].next_send = 5
	testing.expect(t, recovery_ecn_congestion(&h.m, 100, 2, 4))
	testing.expect_value(t, h.m.congestion_window, 6000)
	testing.expect(t, h.m.in_recovery)
	// Packet 4 was sent before the recovery period began: no second event.
	testing.expect(t, !recovery_ecn_congestion(&h.m, 120, 2, 4))
	testing.expect_value(t, h.m.congestion_window, 6000)
	h.m.recovery_first[2] = 5 // as recovery_emit sets it
	testing.expect(t, recovery_ecn_congestion(&h.m, 300, 2, 5))
	testing.expect_value(t, h.m.congestion_window, 3000)
	testing.expect_value(t, h.m.ecn_congestion_events, 2)
	// A change of network: what was numbered before it reports nothing.
	h.m.spaces[2].next_send = 9
	recovery_migrate_path(&h.m, 400)
	testing.expect(t, !recovery_ecn_congestion(&h.m, 500, 2, 8))
	testing.expect(t, recovery_ecn_congestion(&h.m, 500, 2, 9))
	testing.expect_value(t, h.m.ecn_congestion_events, 3)
}

@(test)
reject_early_packets_retires_only_application_packets :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_reject_early_packets(nil), Recovery_Error.Invalid_State)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	h.ip[0] = {active = true, number = 0, in_flight = true, ack_eliciting = true, sent_bytes = 100, stream_slot = -1}
	h.ap[0] = {active = true, number = 0, in_flight = true, ack_eliciting = true, sent_bytes = 200, stream_slot = -1}
	order_injected(m, 0)
	order_injected(m, 2)
	m.live_packets = 2
	m.peak_packets = 2
	m.bytes_in_flight = 300
	m.spaces[0].ack_eliciting_flight = 1
	m.spaces[2].ack_eliciting_flight = 1
	m.spaces[2].has_loss_at = true
	m.pto_count = 2
	testing.expect_value(t, recovery_reject_early_packets(m), Recovery_Error.None)
	testing.expect(t, h.ip[0].active && !h.ap[0].active)
	testing.expect_value(t, m.bytes_in_flight, 100)
	testing.expect_value(t, m.live_packets, 1)
	testing.expect(t, !m.spaces[2].has_loss_at)
	testing.expect_value(t, m.spaces[2].ack_eliciting_flight, 0)
	testing.expect_value(t, m.pto_count, 0)
	testing.expect(t, recovery_audit(m))
}

@(test)
early_key_discard_at_is_three_ptos_and_saturates :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	// 333 + 4 * 166.5 + 25 = 1024 ms per PTO in the application space.
	testing.expect_value(t, recovery_early_key_discard_at(&h.m, 1000), 1000 + 3 * 1024 * MICROS)
	testing.expect_value(t, recovery_early_key_discard_at(&h.m, max(i64) - 10), max(i64))
}

// The length rounds the logarithm up (RFC 9000 A.2): one byte carries up to
// 128 unacknowledged packets, two up to 2^15, three up to 2^23. With the
// logarithm rounded down, 129 to 255 unacknowledged packets took one byte,
// and a peer that had seen nothing past the acknowledged packet decoded a
// different number.
@(test)
pn_wire_length_rounds_the_logarithm_up :: proc(t: ^testing.T) {
	Case :: struct {
		unacked: u64,
		nbytes:  int,
	}
	cases := []Case {
		{1, 1}, {2, 1}, {127, 1}, {128, 1}, {129, 2}, {201, 2}, {255, 2}, {256, 2},
		{1 << 15, 2}, {1 << 15 + 1, 3}, {1 << 23, 3}, {1 << 23 + 1, 4}, {1 << 31, 4},
	}
	for c in cases {
		largest_acked := u64(1000)
		full := largest_acked + c.unacked
		n, truncated, err := pn_wire_length(full, true, largest_acked)
		testing.expectf(t, err == .None && n == c.nbytes, "%d unacknowledged: %d bytes (%v), want %d", c.unacked, n, err, c.nbytes)
		// The peer's largest received packet may be the acknowledged one.
		decoded, ok := pn_decode(true, largest_acked, truncated, n * 8)
		testing.expectf(t, ok && decoded == full, "%d unacknowledged in %d bytes decoded %d, sent %d", c.unacked, n, decoded, full)
	}
	_, _, err := pn_wire_length(1000 + 1 << 31 + 1, true, 1000)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
}
