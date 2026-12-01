package quic

import "core:testing"

// The ACK Delay is the time since the largest packet arrived, in the
// application space only: Initial and Handshake ACKs report 0.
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
		// 0 is 100 below the largest: too old. The replayed 100 must be caught.
		{{100, false}, {40, false}, {0, true}, {100, true}, {40, true}},
		{{10, false}, {5, false}, {74, false}, {9, true}, {74, true}},
		// Boundary: passes before and after the fix.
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
	testing.expect(t, !storage_alias(&h.m, buf[:]))
	testing.expect(t, !storage_alias(&h.m, nil))
	testing.expect_value(t, free_packet(&h.m, 0), 0)
}

mem_bytes_of :: proc(p: ^Recovery_Packet) -> []u8 {
	return (cast([^]u8)p)[:size_of(Recovery_Packet)]
}

// A packet sent in flight is an event that sets the loss detection timer
// (RFC 9002 Appendix A.5), so it anchors the anti-deadlock timer.
@(test)
emit_in_flight_anchors_the_loss_detection_timer :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	buf: [1200]u8
	n, err := recovery_emit(&h.m, 50, buf[:], {space = .Initial, ping = true, more_data = true})
	testing.expect(t, err == .None && n == 1200)
	testing.expect(t, h.m.has_timer_anchor && h.m.timer_anchor == 50 && h.m.clock == 50)
}

// A unidirectional stream this endpoint opened has no receive side, so a
// RESET_STREAM for it is refused even once the stream holds a slot.
@(test)
receive_reset_refuses_a_send_only_stream :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	slot := alloc_stream(&h.m)
	h.m.streams[slot].id = 2
	testing.expect_value(t, recovery_stream_receive_reset(&h.m, 2, 0), Recovery_Error.Protocol)
	testing.expect(t, h.m.streams[slot].recv != .Reset_Recvd)
}
