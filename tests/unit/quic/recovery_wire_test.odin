package quic

import "core:mem"
import "core:testing"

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
big_endian_helpers_round_trip_and_refuse_short_input :: proc(t: ^testing.T) {
	buf: [8]u8
	put_u16(buf[:], 0xbeef)
	v16, ok16 := get_u16(buf[:])
	testing.expect(t, ok16 && v16 == 0xbeef && buf[0] == 0xbe)
	put_u32(buf[:], 0x01020304)
	v32, ok32 := get_u32(buf[:])
	testing.expect(t, ok32 && v32 == 0x01020304 && buf[3] == 4)
	put_u64(buf[:], 0x0102030405060708)
	v64, ok64 := get_u64(buf[:])
	testing.expect(t, ok64 && v64 == 0x0102030405060708 && buf[7] == 8)
	_, ok16 = get_u16(buf[:1])
	_, ok32 = get_u32(buf[:3])
	_, ok64 = get_u64(buf[:7])
	testing.expect(t, !ok16 && !ok32 && !ok64)
}

@(test)
only_eliciting_frames_elicit_an_ack :: proc(t: ^testing.T) {
	testing.expect(t, !ack_eliciting_emit({attach_ack = true, padding = true, connection_close = true}))
	testing.expect(t, ack_eliciting_emit({ping = true}))
	testing.expect(t, ack_eliciting_emit({stream = true}))
	testing.expect(t, ack_eliciting_emit({max_data = true}))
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
emit_and_receive_refuse_an_uninitialised_model :: proc(t: ^testing.T) {
	m: Recovery
	buf: [64]u8
	_, err := recovery_emit(&m, 0, buf[:], {ping = true})
	testing.expect_value(t, err, Recovery_Error.Invalid_State)
	_, err = recovery_emit(nil, 0, buf[:], {ping = true})
	testing.expect_value(t, err, Recovery_Error.Invalid_State)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	testing.expect(t, cid_equal(h.m.peer_cid[:h.m.peer_cid_len], []u8{2}))
	testing.expect(t, !cid_equal(h.m.peer_cid[:h.m.peer_cid_len], []u8{2, 0}))
	testing.expect(t, storage_alias(&h.m, mem_bytes_of(&h.ip[0])))
	page: Stream_Page
	pages := [1]^Stream_Page{&page}
	testing.expect(t, !storage_alias(&h.m, mem.ptr_to_bytes(&page.model[7])))
	h.m.pages = pages[:]
	testing.expect(t, storage_alias(&h.m, mem.ptr_to_bytes(&page.model[7])))
	testing.expect(t, !storage_alias(&h.m, buf[:]))
	testing.expect(t, !storage_alias(&h.m, nil))
	testing.expect_value(t, free_packet(&h.m, 0), 0)
}

@(test)
receive_refuses_a_body_shorter_than_its_flags :: proc(t: ^testing.T) {
	Case :: struct {
		flag: u8,
		size: int,
	}

	cases := [?]Case{{RECOVERY_FLAG_ACK, 33}, {RECOVERY_FLAG_STREAM, 19}, {RECOVERY_FLAG_RESET, 16}}
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	pn := u32(0)

	for c in cases {
		for extra in 0 ..< c.size {
			datagram: [96]u8
			n, _, err := long_header_encode_v1(datagram[:], {
				kind = .Initial,
				destination_id = []u8{1},
				source_id = []u8{2},
				packet_number = pn,
				packet_number_length = 1,
				ciphertext_length = u64(6 + extra),
			})
			testing.expect_value(t, err, Error.None)
			put_u32(datagram[n:], RECOVERY_WIRE_MAGIC)
			datagram[n + 4] = RECOVERY_WIRE_VERSION
			datagram[n + 5] = c.flag
			got := recovery_receive(&h.m, i64(pn), 1, datagram[:n + 6 + extra])
			testing.expectf(t, got == .Protocol, "flag %d with %d octets: %v", c.flag, extra, got)
			pn += 1
		}
	}

	testing.expect(t, !h.m.ack_pending[0])
}

mem_bytes_of :: proc(p: ^Recovery_Packet) -> []u8 {
	return (cast([^]u8)p)[:size_of(Recovery_Packet)]
}

@(test)
emit_in_flight_anchors_the_loss_detection_timer :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	buf: [1200]u8
	n, err := recovery_emit(&h.m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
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
	buf: [1200]u8
	for i in 0 ..< 8 {
		h.ip[i] = {stream_slot = -1}
	}
	sent := 0
	for _ in 0 ..< 8 {
		n, err := recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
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
	_, err := recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.None)
	_, err = recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.pacer_tokens, 0)
	_, err = recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	testing.expect(t, m.pacer_blocked)
	at, armed := recovery_pacing_timer(m)
	testing.expect(t, armed && at == 51)
	n, perr := recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, probe = true})
	testing.expect(t, perr == .None && n == 1200)
	n, perr = recovery_emit(m, 50, buf[:], {space = .Initial, attach_ack = true, ack_largest = 0, ack_smallest = 0})
	testing.expect(t, perr == .None && n == 1200)
	h.ip[3].active = false
	m.packet_active[0] &~= 0b1000
	order_injected(m, 0)
	m.live_packets -= 1
	n, perr = recovery_emit(m, 51, buf[:], {space = .Initial, ping = true, more_data = true})
	testing.expect(t, perr == .None && n == 1200)
	testing.expect(t, !m.pacer_blocked)
	_, armed = recovery_pacing_timer(m)
	testing.expect(t, !armed)
	m.pacer_tokens = 0
	n, perr = recovery_emit(m, 51, buf[:], {space = .Initial, connection_close = true})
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
	buf: [1200]u8

	_, err := recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, PACER_BATCH * 1200)

	_, err = recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, urgent = true})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, 1200)
	at, armed := recovery_pacing_timer(m)
	testing.expect(t, armed && at == 51)

	n, perr := recovery_emit(m, 51, buf[:], {space = .Initial, ping = true, urgent = true})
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
	buf: [3000]u8

	_, err := recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, bytes = 3000})
	testing.expect_value(t, err, Recovery_Error.Congestion_Limited)
	m.pacer_blocked = false

	n, perr := recovery_emit(m, 50, buf[:], {space = .Initial, ping = true, bytes = 3000, mtu_probe = true})
	testing.expect(t, perr == .None && n == 3000)
	testing.expect_value(t, m.pacer_tokens, 0)
	testing.expect(t, !m.pacer_blocked)
}

@(test)
emit_numbers_recovery_first_after_the_recovery_start :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	buf: [1200]u8
	testing.expect(t, on_congestion_event(&h.m, 50, 40))
	_, err := recovery_emit(&h.m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.recovery_first[0] == RECOVERY_FIRST_UNSET)
	testing.expect(t, !on_ecn_congestion(&h.m, 60, 0, 0))
	_, err = recovery_emit(&h.m, 51, buf[:], {space = .Initial, attach_ack = true})
	testing.expect_value(t, err, .None)
	testing.expect_value(t, h.m.recovery_first[0], u64(1))
	testing.expect(t, on_ecn_congestion(&h.m, 70, 0, 1))
}

@(test)
stream_release_detaches_its_packets_in_flight :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, recovery_confirm_handshake(m), Recovery_Error.None)
	limits := Recovery_Limits{1000, 1000, 4, 1000, 1000, 4, 0}
	testing.expect_value(t, recovery_configure(m, limits), Recovery_Error.None)
	dst: [1200]u8
	req := Recovery_Emit {
		space      = .Application,
		stream     = true,
		stream_id  = 0,
		stream_len = 10,
		probe      = true,
	}
	_, e := recovery_emit(m, 10, dst[:], req)
	testing.expect_value(t, e, Recovery_Error.None)
	slot := find_stream(m, 0)
	testing.expect(t, slot >= 0)
	testing.expect_value(t, m.streams[slot].packets, u8(1))
	_, re := recovery_stream_release(m, 0)
	testing.expect_value(t, re, Recovery_Error.None)
	testing.expect(t, !m.streams[slot].active)
	testing.expect_value(t, h.ap[0].stream_slot, -1)
	_, ae := recovery_acknowledge(m, 20, .Application, 0, 0, 0, false, 0, nil)
	testing.expect_value(t, ae, Recovery_Error.None)
	testing.expect_value(t, m.live_packets, 0)
	testing.expect(t, recovery_audit(m))
}

@(test)
emit_for_a_caller_that_writes_leaves_dst_alone :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	for i in 0 ..< len(h.ip) {
		h.ip[i] = {stream_slot = -1}
	}
	written: [1200]u8
	n, err := recovery_emit(m, 50, written[:], {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, Recovery_Error.None)

	left: [1200]u8
	for &b in left {
		b = 0xaa
	}
	k, kerr := recovery_emit(m, 60, left[:], {space = .Initial, ping = true, more_data = true, caller_writes = true})
	testing.expect_value(t, kerr, Recovery_Error.None)
	testing.expect_value(t, k, n)
	for b in left {
		if b != 0xaa {
			testing.expect(t, false, "the model wrote into dst")
			break
		}
	}
	testing.expect_value(t, m.live_packets, 2)
	testing.expect_value(t, m.packets[0][1].sent_bytes, k)
}
