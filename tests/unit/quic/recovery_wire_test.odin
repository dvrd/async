package quic

import "core:testing"

unit_emit :: proc(m: ^Recovery, now: i64, req: Recovery_Emit) -> (int, Recovery_Error) {
	req := req
	if req.bytes == 0 do req.bytes = max(recovery_least_bytes(m, req), 40)
	err := recovery_emit(m, now, req)

	return req.bytes if err == .None else 0, err
}

@(test)
pending_ack_delay_counts_from_the_largest_arrival :: proc(t: ^testing.T) {
	m: Recovery
	m.initialized = true
	for &sp in m.spaces {
		sp.has_largest_recv_at = true
		sp.largest_recv_at = 100
	}
	testing.expect_value(t, recovery_pending_ack_delay(&m, .Application, 130), i64(30))
	testing.expect_value(t, recovery_pending_ack_delay(&m, .Application, 100), i64(0))
	testing.expect_value(t, recovery_pending_ack_delay(&m, .Application, 90), i64(0))
	testing.expect_value(t, recovery_pending_ack_delay(&m, .Initial, 130), i64(0))
	testing.expect_value(t, recovery_pending_ack_delay(&m, .Handshake, 130), i64(0))
	m.spaces[int(Space.Application)].has_largest_recv_at = false
	testing.expect_value(t, recovery_pending_ack_delay(&m, .Application, 130), i64(0))
	testing.expect_value(t, recovery_pending_ack_delay(nil, .Application, 130), i64(0))
}


@(test)
receive_window_keeps_the_largest_packet :: proc(t: ^testing.T) {
	Case :: struct { pn: u64, duplicate: bool }
	sequences := [][]Case {
		{{100, false}, {40, false}, {0, true}, {100, true}, {40, true}},
		{{10, false}, {5, false}, {74, false}, {9, true}, {74, true}},
		{{63, false}, {0, false}, {63, true}},
	}
	for sequence, i in sequences {
		sp: Recovery_Space_State
		for c, j in sequence {
			testing.expectf(t, mark_received(&sp, c.pn) == c.duplicate, "sequence %d step %d (pn %d)", i, j, c.pn)
		}
	}
}

@(test)
only_eliciting_frames_elicit_an_ack :: proc(t: ^testing.T) {
	testing.expect(t, !ack_eliciting_emit({attach_ack = true, connection_close = true}))
	testing.expect(t, ack_eliciting_emit({ping = true}))
	testing.expect(t, ack_eliciting_emit({handshake_confirmed = true}))
}

@(test)
pending_ack_names_the_top_contiguous_range :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	_, _, ok := recovery_pending_ack(m, .Application)
	testing.expect(t, !ok, "nothing received")
	sp := &m.spaces[int(Space.Application)]
	for pn in ([]u64{3, 5, 6, 7}) {
		testing.expect(t, !mark_received(sp, pn))
	}
	_, _, ok = recovery_pending_ack(m, .Application)
	testing.expect(t, !ok, "received but no ACK owed")
	m.ack_pending[int(Space.Application)] = true
	smallest, largest, aok := recovery_pending_ack(m, .Application)
	testing.expect(t, aok && smallest == 5 && largest == 7)
	_, _, ok = recovery_pending_ack(nil, .Application)
	testing.expect(t, !ok)
}

@(test)
emit_refuses_what_cannot_be_sent :: proc(t: ^testing.T) {
	Case :: struct {
		role:   Recovery_Role,
		change: proc(m: ^Recovery),
		now:    i64,
		req:    Recovery_Emit,
		want:   Recovery_Error,
	}

	as_is :: proc(m: ^Recovery) {}
	confirmed :: proc(m: ^Recovery) {m.handshake_confirmed = true}
	cases := [?]Case {
		{.Client, proc(m: ^Recovery) {m.initialized = false}, 0, {ping = true, bytes = 1200}, .Invalid_State},
		{.Client, proc(m: ^Recovery) {m.closed = true}, 0, {ping = true, bytes = 1200}, .Closed},
		{.Client, as_is, -1, {ping = true, bytes = 1200}, .Invalid_Input},
		{.Client, proc(m: ^Recovery) {m.spaces[0].discarded = true}, 0, {ping = true, bytes = 1200}, .Discarded},
		{.Client, as_is, 0, {ping = true, connection_close = true, bytes = 1200}, .Invalid_Input},
		{.Client, as_is, 0, {attach_ack = true, connection_close = true, bytes = 1200}, .Invalid_Input},
		{.Client, as_is, 0, {space = .Handshake, ping = true, bytes = 100}, .Invalid_Input},
		{.Client, as_is, 0, {space = .Application, ping = true, bytes = 100}, .Invalid_Input},
		{.Client, as_is, 0, {space = .Application, connection_close = true, bytes = 100}, .None},
		{.Client, as_is, 0, {space = .Application, ping = true, zero_rtt = true, bytes = 100}, .None},
		{.Client, as_is, 0, {space = .Initial, ping = true, zero_rtt = true, bytes = 1200}, .Invalid_Input},
		{.Server, as_is, 0, {space = .Application, ping = true, zero_rtt = true, bytes = 100}, .Invalid_Input},
		{.Client, confirmed, 0, {space = .Application, ping = true, zero_rtt = true, bytes = 100}, .Invalid_Input},
		{.Client, confirmed, 0, {space = .Application, ping = true, bytes = 100}, .None},
		{.Client, as_is, 0, {attach_ack = true, bytes = 1199}, .Datagram_Too_Small},
		{.Client, as_is, 0, {ping = true, bytes = 1200}, .None},
		{.Client, as_is, 0, {ping = true, bytes = 1201}, .Datagram_Too_Small},
		{.Client, confirmed, 0, {space = .Application, ping = true}, .Datagram_Too_Small},
		{.Server, as_is, 0, {ping = true, bytes = 1199}, .Datagram_Too_Small},
		{.Server, as_is, 0, {attach_ack = true, bytes = 100}, .Anti_Amplification},
		{.Server, proc(m: ^Recovery) {m.path_received = 33}, 0, {attach_ack = true, bytes = 100}, .Anti_Amplification},
		{.Server, proc(m: ^Recovery) {m.path_received = 34}, 0, {attach_ack = true, bytes = 100}, .None},
		{.Client, proc(m: ^Recovery) {m.congestion_window = 1199}, 0, {ping = true, bytes = 1200}, .Congestion_Limited},
		{.Client, proc(m: ^Recovery) {m.congestion_window = 1199}, 0, {ping = true, probe = true, bytes = 1200}, .None},
		{.Client, proc(m: ^Recovery) {m.congestion_window = 1199}, 0, {attach_ack = true, bytes = 1200}, .None},
		{.Client, proc(m: ^Recovery) {m.allocation_failures = 1}, 0, {ping = true, bytes = 1200}, .Allocation},
		{.Client, proc(m: ^Recovery) {m.allocation_failures = 1}, 0, {attach_ack = true, bytes = 1200}, .None},
	}

	for c, i in cases {
		h: Unit_Hold
		unit_boot(t, &h, c.role)
		c.change(&h.m)
		before := h.m
		got := recovery_emit(&h.m, c.now, c.req)
		testing.expectf(t, got == c.want, "case %d: %v, not %v", i, got, c.want)
		sent := h.m.spaces[int(c.req.space)].next_send
		testing.expectf(t, sent == (1 if c.want == .None else 0), "case %d took %d numbers", i, sent)
		if c.want != .None {
			testing.expectf(t, h.m.bytes_in_flight == 0 && h.m.live_packets == 0, "case %d kept a packet", i)
			testing.expectf(t, h.m.path_sent == before.path_sent, "case %d counted octets", i)
		}
	}

	testing.expect_value(t, recovery_emit(nil, 0, {ping = true, bytes = 1200}), Recovery_Error.Invalid_State)
	testing.expect_value(t, recovery_receive(nil, 0, {bytes = 1200}), Recovery_Error.Invalid_State)
}

@(test)
only_a_client_is_done_with_initial_when_it_sends_a_handshake_packet :: proc(t: ^testing.T) {
	for role in Recovery_Role {
		h: Unit_Hold
		unit_boot(t, &h, role)
		m := &h.m
		m.path_received = 10 * 1200
		testing.expect_value(t, recovery_emit(m, 0, {ping = true, bytes = 1200}), Recovery_Error.None)
		testing.expect_value(t, recovery_arm_handshake(m), Recovery_Error.None)
		testing.expect(t, !m.spaces[0].discarded)
		testing.expect_value(t, recovery_emit(m, 1, {space = .Handshake, ping = true, bytes = 100}), Recovery_Error.None)
		testing.expectf(t, m.spaces[0].discarded == (role == .Client), "%v", role)
		testing.expect_value(t, m.bytes_in_flight, 100 if role == .Client else 1300)
	}
}

@(test)
emit_without_a_free_record_is_refused_before_it_takes_a_number :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	h.m.congestion_window = 100 * 1200
	h.m.pacer_tokens = 100 * 1200

	for i in 0 ..< len(h.ip) {
		testing.expect_value(t, recovery_emit(&h.m, 0, {ping = true, probe = true, bytes = 1200}), Recovery_Error.None)
		testing.expect_value(t, h.ip[i].number, u64(i))
	}

	testing.expect_value(t, recovery_emit(&h.m, 0, {ping = true, probe = true, bytes = 1200}), Recovery_Error.Capacity)
	testing.expect_value(t, h.m.spaces[0].next_send, u64(len(h.ip)))
	testing.expect_value(t, recovery_emit(&h.m, 0, {attach_ack = true, bytes = 1200}), Recovery_Error.None)
	testing.expect_value(t, h.m.live_packets, len(h.ip))
	testing.expect(t, recovery_audit(&h.m))
}

@(test)
receive_counts_what_it_refuses_and_acts_only_on_new_packets :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Server)
	m := &h.m
	testing.expect_value(t, recovery_receive(m, -1, {bytes = 1200}), Recovery_Error.Invalid_Input)
	testing.expect_value(t, recovery_receive(m, 0, {bytes = -1}), Recovery_Error.Invalid_Input)
	testing.expect(t, m.path_received == 0 && !m.has_path)
	testing.expect_value(t, recovery_receive(m, 5, {path = 7, bytes = 1199, eliciting = true}), Recovery_Error.Datagram_Too_Small)
	testing.expect(t, m.path_received == 1199 && !m.ack_pending[0] && m.has_path && m.path == 7)
	testing.expect_value(t, recovery_receive(m, 6, {path = 7, bytes = 1200, eliciting = true}), Recovery_Error.None)
	testing.expect(t, m.path_received == 2399 && m.ack_pending[0] && m.spaces[0].largest_recv_at == 6)
	testing.expect(t, !m.address_validated && !m.handshake_armed, "an Initial packet proves no address")

	m.ack_pending[0] = false
	again := Recovery_Arrival{path = 7, bytes = 1200, eliciting = true, handshake_confirmed = true, connection_close = true}
	testing.expect_value(t, recovery_receive(m, 9, again), Recovery_Error.None)
	testing.expect(t, !m.ack_pending[0] && !m.closed && !m.handshake_confirmed, "a repeated packet acts once")
	testing.expect(t, m.path_received == 3599 && m.spaces[0].largest_recv_at == 6)

	testing.expect_value(t, recovery_receive(m, 10, {space = .Handshake, path = 7, bytes = 50}), Recovery_Error.None)
	testing.expect(t, m.address_validated && m.handshake_armed && m.spaces[0].discarded && !m.ack_pending[1])
	testing.expect_value(t, recovery_receive(m, 11, {number = 1, path = 7, bytes = 1200}), Recovery_Error.Discarded)

	testing.expect_value(t, recovery_receive(m, 12, {space = .Application, path = 8, bytes = 60}), Recovery_Error.None)
	testing.expect(t, !m.address_validated && m.path == 8 && m.path_received == 60, "a new path starts unproven")
	m.path_received = max(int) - 10
	testing.expect_value(t, recovery_receive(m, 13, {space = .Application, number = 1, path = 8, bytes = 11}), Recovery_Error.Protocol)
	m.path_received = 0

	last := Recovery_Arrival{space = .Application, number = 2, path = 8, bytes = 30, connection_close = true}
	testing.expect_value(t, recovery_receive(m, 14, last), Recovery_Error.None)
	testing.expect(t, m.closed)
	testing.expect_value(t, recovery_receive(m, 15, {space = .Application, number = 3, path = 8, bytes = 30}), Recovery_Error.Closed)
	testing.expect_value(t, m.path_received, 60)
}

@(test)
packets_in_flight_before_the_first_arrival_join_its_path :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	testing.expect_value(t, recovery_emit(&h.m, 0, {ping = true, bytes = 1200}), Recovery_Error.None)
	testing.expect_value(t, h.ip[0].path, u32(0))
	testing.expect_value(t, recovery_receive(&h.m, 1, {path = 3, bytes = 1200}), Recovery_Error.None)
	testing.expect_value(t, h.ip[0].path, u32(3))
	testing.expect_value(t, recovery_receive(&h.m, 2, {number = 1, path = 4, bytes = 1200}), Recovery_Error.None)
	testing.expect_value(t, h.ip[0].path, u32(3))
}

@(test)
a_free_packet_record_and_the_identifiers_are_found :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	testing.expect(t, cid_equal(h.m.peer_cid[:h.m.peer_cid_len], []u8{2}))
	testing.expect(t, !cid_equal(h.m.peer_cid[:h.m.peer_cid_len], []u8{2, 0}))
	testing.expect_value(t, free_packet(&h.m, 0), 0)
}

@(test)
emit_in_flight_anchors_the_loss_detection_timer :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	n, err := unit_emit(&h.m, 50, {space = .Initial, ping = true, more_data = true})
	testing.expect(t, err == .None && n == 1200)
	testing.expect(t, h.m.has_timer_anchor && h.m.timer_anchor == 50 && h.m.clock == 50)
}

@(test)
receive_reset_refuses_a_send_only_stream :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	slot := alloc_stream(&h.m, 2)
	testing.expect_value(t, recovery_stream_receive_reset(&h.m, 2, 0), Recovery_Error.Protocol)
	testing.expect(t, h.m.streams[slot].recv != .Reset_Recvd)
}

@(test)
receive_discard_gives_back_the_credit_of_all_that_was_not_read :: proc(t: ^testing.T) {
	Row :: struct {
		highest, kept, read: int,
		fin:                 bool,
		withheld:            u64,
		granted:             u64,
		state:               Recovery_Recv_State,
	}

	for row, index in ([]Row {
		{0, 0, 0, false, 0, 0, .Recv},
		{900, 300, 0, false, 0, 900, .Recv},
		{900, 300, 200, false, 0, 700, .Recv},
		{900, 300, 200, false, 500, 200, .Recv},
		{900, 300, 200, false, 900, 0, .Recv},
		{900, 300, 0, true, 0, 900, .Data_Recvd},
	}) {
		h: Unit_Hold
		unit_boot(t, &h, .Server)
		m := &h.m
		m.max_streams_recv = 1
		m.max_stream_data_recv, m.recv_max_data = 1000, 1000
		admitted := recovery_stream_receive_admit(m, 0, 0, row.highest, row.kept, u64(row.read), row.fin)
		testing.expect_value(t, admitted, Recovery_Error.None)
		testing.expect_value(t, recovery_stream_receive_release(m, 0, row.read), Recovery_Error.None)
		recovery_receive_withhold(m, row.withheld)
		limit := m.recv_max_data

		for expected in ([]u64{row.granted, 0}) {
			highest, granted := recovery_stream_receive_discard(m, 0)
			testing.expectf(t, highest == u64(row.highest) && granted == expected, "row %d: %d of %d", index, granted, highest)
			testing.expectf(t, m.recv_max_data == limit + row.granted, "row %d: %d", index, m.recv_max_data - limit)
		}

		s := stream_at(m, find_stream(m, 0))
		testing.expectf(t, s.recv == row.state, "row %d: %v", index, s.recv)
		testing.expectf(t, s.recv_retained == 0 && s.recv_got == s.recv_highest, "row %d: %d kept", index, s.recv_retained)
		credit, released := recovery_stream_release(m, 0)
		testing.expectf(t, credit == 0 && released == .None, "row %d: %d given back twice", index, credit)
	}

	h: Unit_Hold
	unit_boot(t, &h, .Server)
	highest, granted := recovery_stream_receive_discard(&h.m, 4)
	testing.expect(t, highest == 0 && granted == 0, "a stream nothing came for has nothing to give back")
}

@(test)
emit_waits_for_the_pacer_but_not_probes_or_close :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.congestion_window = 100 * 1200
	m.smoothed_rtt = 100
	sent := 0
	for _ in 0 ..< 8 {
		n, err := unit_emit(m, 50, {space = .Initial, ping = true, more_data = true})
		if err != .None {
			break
		}
		testing.expect_value(t, n, 1200)
		sent += 1
	}
	testing.expect_value(t, sent, 8)
	testing.expect_value(t, m.pacer_tokens, 12000 - 8 * 1200)
	h.ip[0].active = false
	h.ip[1].active = false
	h.ip[2].active = false
	m.packet_active[0] &~= 0b111
	order_injected(m, 0)
	m.live_packets -= 3
	_, err := unit_emit(m, 50, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.None)
	_, err = unit_emit(m, 50, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.pacer_tokens, 0)
	_, err = unit_emit(m, 50, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	testing.expect(t, m.pacer_blocked)
	at, armed := recovery_pacing_timer(m)
	testing.expect(t, armed && at == 51)
	n, perr := unit_emit(m, 50, {space = .Initial, ping = true, probe = true})
	testing.expect(t, perr == .None && n == 1200)
	n, perr = unit_emit(m, 50, {space = .Initial, attach_ack = true, ack_largest = 0, ack_smallest = 0})
	testing.expect(t, perr == .None && n == 1200)
	h.ip[3].active = false
	m.packet_active[0] &~= 0b1000
	order_injected(m, 0)
	m.live_packets -= 1
	n, perr = unit_emit(m, 51, {space = .Initial, ping = true, more_data = true})
	testing.expect(t, perr == .None && n == 1200)
	testing.expect(t, !m.pacer_blocked)
	_, armed = recovery_pacing_timer(m)
	testing.expect(t, !armed)
	m.pacer_tokens = 0
	n, perr = unit_emit(m, 51, {space = .Initial, connection_close = true})
	testing.expect(t, perr == .None && n == 1200)
}

@(test)
urgent_packets_do_not_wait_for_a_batch :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.congestion_window = 100 * 1200
	m.smoothed_rtt = 100
	m.pacer_tokens = 0
	m.pacer_at = 50

	_, err := unit_emit(m, 50, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, PACER_BATCH * 1200)

	_, err = unit_emit(m, 50, {space = .Initial, ping = true, urgent = true})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, 1200)
	at, armed := recovery_pacing_timer(m)
	testing.expect(t, armed && at == 51)

	n, perr := unit_emit(m, 51, {space = .Initial, ping = true, urgent = true})
	testing.expect(t, perr == .None && n == 1200)
	testing.expect(t, !m.pacer_urgent && !m.pacer_blocked)
}

@(test)
mtu_probe_is_not_paced_and_empties_the_bucket :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.congestion_window = 100 * 1200
	m.smoothed_rtt = 100
	m.pacer_at = 50
	m.pacer_tokens = 2000
	m.max_datagram_size = 3000

	_, err := unit_emit(m, 50, {space = .Initial, ping = true, bytes = 3000})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	m.pacer_blocked = false

	n, perr := unit_emit(m, 50, {space = .Initial, ping = true, bytes = 3000, mtu_probe = true})
	testing.expect(t, perr == .None && n == 3000)
	testing.expect_value(t, m.pacer_tokens, 0)
	testing.expect(t, !m.pacer_blocked)
}

@(test)
emit_numbers_recovery_first_after_the_recovery_start :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	testing.expect(t, on_congestion_event(&h.m, 50, 40))
	_, err := unit_emit(&h.m, 50, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.recovery_first[0] == RECOVERY_FIRST_UNSET)
	testing.expect(t, !on_ecn_congestion(&h.m, 60, 0, 0))
	_, err = unit_emit(&h.m, 51, {space = .Initial, attach_ack = true})
	testing.expect_value(t, err, .None)
	testing.expect_value(t, h.m.recovery_first[0], u64(1))
	testing.expect(t, on_ecn_congestion(&h.m, 70, 0, 1))
}

