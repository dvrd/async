package tests

import "core:mem"
import "shared:async/quic"
import sim "../../support/quic_sim"
import "core:testing"

Hold :: struct {
	m:          quic.Recovery,
	ip, hp, ap: [64]quic.Recovery_Packet,
	st:         [32]quic.Recovery_Stream,
}

wide :: proc() -> quic.Recovery_Limits {
	return {
		max_data = 1_000_000,
		max_stream_data = 1_000_000,
		max_streams = 32,
		recv_max_data = 1_000_000,
		recv_max_stream_data = 1_000_000,
		recv_max_streams = 32,
	}
}

boot :: proc(t: ^testing.T, h: ^Hold, role: quic.Recovery_Role, local, peer: u8) {
	testing.expect_value(
		t,
		quic.recovery_init(&h.m, role, []u8{local}, []u8{peer}, h.ip[:], h.hp[:], h.ap[:], h.st[:], 1200),
		.None,
	)
}

emit :: proc(m: ^quic.Recovery, now: i64, req: quic.Recovery_Emit) -> (int, quic.Recovery_Error) {
	req := req
	if req.bytes == 0 do req.bytes = max(quic.recovery_least_bytes(m, req), 40)
	err := quic.recovery_emit(m, now, req)

	return req.bytes if err == .None else 0, err
}

active :: proc(m: ^quic.Recovery, space: quic.Space, pn: u64) -> bool {
	for p in m.packets[int(space)] {
		if p.active && p.number == pn {
			return true
		}
	}
	return false
}

@(test)
published_vectors :: proc(t: ^testing.T) {
	n, trunc, err := quic.pn_wire_length(0xac5c02, true, 0xabe8b3)
	testing.expect(t, err == .None && n == 2 && trunc == 0x5c02)
	n, trunc, err = quic.pn_wire_length(0xace8fe, true, 0xabe8b3)
	testing.expect(t, err == .None && n == 3 && trunc == 0xace8fe)
	full, ok := quic.pn_decode(true, 0xa82f30ea, 0x9b32, 16)
	testing.expect(t, ok && full == 0xa82f9b32)
	full, ok = quic.pn_decode(false, 0, 0x9b32, 16)
	testing.expect(t, ok && full == 0x9b32)
	testing.expect_value(t, quic.initial_window(1200), 12000)
	testing.expect_value(t, quic.initial_window(2000), 14720)
	testing.expect_value(t, quic.initial_window(10000), 20000)
	testing.expect_value(t, quic.minimum_window(1200), 2400)
	testing.expect_value(t, quic.initial_handshake_pto(), 999 * quic.MICROS)
}

@(test)
initial_pto_and_anti_deadlock :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	timer := quic.recovery_loss_detection_timer(&h.m, 0)
	testing.expect(t, timer.armed && timer.kind == .Anti_Deadlock_Initial && timer.at == 999 * quic.MICROS)
	testing.expect_value(t, quic.recovery_arm_handshake(&h.m), .None)
	timer = quic.recovery_loss_detection_timer(&h.m, 0)
	testing.expect(t, timer.armed && timer.kind == .Anti_Deadlock_Handshake && timer.space == .Handshake)
	n, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect(t, err == .None && n == 1200)
	timer = quic.recovery_loss_detection_timer(&h.m, 0)
	testing.expect(t, timer.armed && timer.kind == .Probe && timer.space == .Initial && timer.at == 999 * quic.MICROS)
	_, _, early := quic.recovery_on_timeout(&h.m, 999 * quic.MICROS - 1, nil)
	testing.expect_value(t, early, .Invalid_Input)
	testing.expect(t, active(&h.m, .Initial, 0) && h.m.pto_count == 0 && h.m.congestion_window == 12000)
	lost_n, kind, te := quic.recovery_on_timeout(&h.m, 999 * quic.MICROS, nil)
	testing.expect(t, te == .None && kind == .Probe && lost_n == 0)
	testing.expect(t, active(&h.m, .Initial, 0) && h.m.pto_count == 1 && h.m.congestion_window == 12000)
}

@(test)
application_pto_is_1022 :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&h.m), .None)
	_, err := emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	timer := quic.recovery_loss_detection_timer(&h.m, 0)
	testing.expect(t, timer.armed && timer.kind == .Probe && timer.at == 1024 * quic.MICROS && timer.space == .Application)
}

@(test)
zero_rtt_does_not_arm_pto :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_configure(&h.m, wide()), .None)
	_, err := emit(&h.m, 0, {space = .Application, zero_rtt = true, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	timer := quic.recovery_loss_detection_timer(&h.m, 0)
	testing.expect(t, !timer.armed && h.m.bytes_in_flight > 0)
	testing.expect_value(t, quic.recovery_reject_zero_rtt(&h.m), .None)
	testing.expect(t, h.m.bytes_in_flight == 0 && h.m.congestion_window == 12000 && !h.m.in_recovery)
}

@(test)
handshake_levels_and_spaces :: proc(t: ^testing.T) {
	client, server: Hold
	boot(t, &client, .Client, 1, 2)
	boot(t, &server, .Server, 2, 1)
	defer quic.recovery_destroy(&client.m)
	defer quic.recovery_destroy(&server.m)
	n, err := emit(&client.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect(t, err == .None && n == 1200)
	testing.expect_value(t, quic.recovery_receive(&server.m, 0, {space = .Initial, path = 1, bytes = n, eliciting = true}), .None)
	testing.expect_value(t, server.m.path_received, 1200)
	_, serr := emit(&server.m, 1, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, serr, .None)
	testing.expect_value(t, quic.recovery_arm_handshake(&server.m), .None)
	hn, herr := emit(&server.m, 1, {space = .Handshake, ping = true, more_data = true})
	testing.expect_value(t, herr, .None)
	testing.expect(t, !server.m.spaces[int(quic.Space.Initial)].discarded && active(&server.m, .Initial, 0))
	testing.expect(t, server.m.congestion_window == 12000 && !server.m.in_recovery)
	testing.expect_value(t, quic.recovery_receive(&client.m, 2, {space = .Handshake, path = 1, bytes = hn, eliciting = true}), .None)
	testing.expect(t, client.m.spaces[int(quic.Space.Initial)].discarded && client.m.handshake_armed)
	testing.expect(t, !client.m.peer_validated_us && client.m.congestion_window == 12000 && !client.m.in_recovery)

	acked: Hold
	boot(t, &acked, .Client, 1, 2)
	defer quic.recovery_destroy(&acked.m)
	_, err = emit(&acked.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	_, aerr := quic.recovery_acknowledge(&acked.m, 50, .Initial, 0, 0, 0, false, 0, nil)
	testing.expect(t, aerr == .None && !acked.m.peer_validated_us)

	testing.expect_value(t, quic.recovery_arm_handshake(&client.m), .None)
	cn, cerr := emit(&client.m, 3, {space = .Handshake, ping = true, more_data = true})
	testing.expect(t, cerr == .None && client.m.spaces[int(quic.Space.Initial)].discarded)
	testing.expect(t, client.m.bytes_in_flight == cn && client.m.congestion_window == 12000 && !client.m.in_recovery)
	testing.expect_value(t, quic.recovery_receive(&server.m, 4, {space = .Handshake, path = 1, bytes = cn, eliciting = true}), .None)
	testing.expect(t, server.m.spaces[int(quic.Space.Initial)].discarded && server.m.address_validated)
	testing.expect(t, server.m.congestion_window == 12000 && !server.m.in_recovery)
	an, aerr2 := emit(&server.m, 5, {space = .Handshake, attach_ack = true, ack_largest = 0, ack_smallest = 0})
	testing.expect_value(t, aerr2, .None)
	testing.expect_value(t, quic.recovery_receive(&client.m, 6, {space = .Handshake, number = 1, path = 1, bytes = an}), .None)
	testing.expect(t, !client.m.peer_validated_us)
	_, aerr = quic.recovery_acknowledge(&client.m, 6, .Handshake, 0, 0, 0, false, 0, nil)
	testing.expect(t, aerr == .None && client.m.peer_validated_us)
}

@(test)
ack_does_not_cross_spaces :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Server, 2, 1)
	defer quic.recovery_destroy(&h.m)
	h.m.address_validated = true
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	testing.expect_value(t, quic.recovery_arm_handshake(&h.m), .None)
	_, err = emit(&h.m, 0, {space = .Handshake, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	lost: [64]u64
	ln, aerr := quic.recovery_acknowledge(&h.m, 10, .Handshake, 0, 0, 0, false, 0, lost[:])
	testing.expect(t, aerr == .None && ln == 0)
	testing.expect(t, active(&h.m, .Initial, 0) && !active(&h.m, .Handshake, 0))
	ln, aerr = quic.recovery_acknowledge(&h.m, 10, .Initial, 0, 0, 0, false, 0, lost[:])
	testing.expect(t, aerr == .None && !active(&h.m, .Initial, 0))
}

@(test)
slow_start_app_limited_and_flow_limited :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	ln, aerr := quic.recovery_acknowledge(&h.m, 100, .Initial, 0, 0, 0, false, 0, nil)
	testing.expect(t, aerr == .None && ln == 0 && h.m.congestion_window == 13200)

	limited: Hold
	boot(t, &limited, .Client, 1, 2)
	defer quic.recovery_destroy(&limited.m)
	_, err = emit(&limited.m, 0, {space = .Initial, ping = true, more_data = false})
	testing.expect(t, err == .None && limited.m.app_limited)
	_, aerr = quic.recovery_acknowledge(&limited.m, 100, .Initial, 0, 0, 0, false, 0, nil)
	testing.expect(t, aerr == .None && limited.m.congestion_window == 12000)
}

@(test)
slow_start_counts_half_the_window_in_flight_as_used :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	for i in 0 ..< 5 {
		_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = false, bytes = 1200})
		testing.expect_value(t, err, .None)
		testing.expect_value(t, h.m.app_limited, i < 4)
	}
	_, aerr := quic.recovery_acknowledge(&h.m, 100, .Initial, 0, 4, 0, false, 0, nil)
	testing.expect_value(t, aerr, quic.Recovery_Error.None)
	testing.expect_value(t, h.m.congestion_window, 18000)
}

@(test)
loss_recovery_epochs :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	for _ in 0 ..< 4 {
		_, err := emit(&h.m, 1000 * quic.MICROS, {space = .Initial, ping = true, more_data = true, bytes = 1200})
		testing.expect_value(t, err, .None)
	}
	ln, err := quic.recovery_acknowledge(&h.m, 1100 * quic.MICROS, .Initial, 3, 3, 0, false, 0, nil)
	testing.expect(t, err == .None && ln == 1)
	testing.expect(t, !active(&h.m, .Initial, 0) && active(&h.m, .Initial, 1) && active(&h.m, .Initial, 2))
	testing.expect(t, h.m.congestion_window == 6000 && h.m.ssthresh == 6000 && h.m.in_recovery && h.m.recovery_start == 1100 * quic.MICROS)
	_, err = emit(&h.m, 1200 * quic.MICROS, {space = .Initial, ping = true, more_data = true, bytes = 1200})
	testing.expect_value(t, err, .None)
	ln, err = quic.recovery_acknowledge(&h.m, 1300 * quic.MICROS, .Initial, 4, 4, 0, false, 0, nil)
	testing.expect(t, err == .None && ln == 2 && !active(&h.m, .Initial, 1) && !active(&h.m, .Initial, 2))
	testing.expect(t, h.m.congestion_window == 6240 && h.m.recovery_start == 1100 * quic.MICROS)
	for _ in 0 ..< 4 {
		_, err = emit(&h.m, 1400 * quic.MICROS, {space = .Initial, ping = true, more_data = true, bytes = 1200})
		testing.expect_value(t, err, .None)
	}
	ln, err = quic.recovery_acknowledge(&h.m, 1500 * quic.MICROS, .Initial, 8, 8, 0, false, 0, nil)
	testing.expect(t, err == .None && ln == 1 && !active(&h.m, .Initial, 5) && active(&h.m, .Initial, 6))
	testing.expect(t, h.m.congestion_window == 3120 && h.m.ssthresh == 3120 && h.m.recovery_start == 1500 * quic.MICROS && h.m.in_recovery)
}

@(test)
ecn_and_loss_reduce_once :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	_, err = quic.recovery_acknowledge(&h.m, 100, .Initial, 0, 0, 0, true, 1, nil)
	testing.expect(t, err == .None && h.m.congestion_window == 6000 && h.m.in_recovery)
	testing.expect_value(t, h.m.ecn_congestion_events, 1)
	both: Hold
	boot(t, &both, .Client, 1, 2)
	defer quic.recovery_destroy(&both.m)
	for _ in 0 ..< 4 {
		_, err = emit(&both.m, 1000, {space = .Initial, ping = true, more_data = true, bytes = 1200})
		testing.expect_value(t, err, .None)
	}
	_, err = quic.recovery_acknowledge(&both.m, 1100, .Initial, 3, 3, 0, true, 4, nil)
	testing.expect(t, err == .None && both.m.congestion_window == 6000 && both.m.in_recovery)
	testing.expect_value(t, both.m.ecn_congestion_events, 1)
}

@(test)
ecn_counts_reported_with_an_ack_only_largest_reduce :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	_, err = emit(&h.m, 10, {space = .Initial, attach_ack = true})
	testing.expect_value(t, err, .None)
	testing.expect(t, active(&h.m, .Initial, 0) && !active(&h.m, .Initial, 1))
	_, err = quic.recovery_acknowledge(&h.m, 100, .Initial, 0, 1, 0, true, 2, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.congestion_window == 6000 && h.m.in_recovery && h.m.recovery_start == 100)
	testing.expect_value(t, h.m.ecn_congestion_events, 1)
}

@(test)
ecn_counts_on_ack_only_packets_alone_reduce :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	_, err = quic.recovery_acknowledge(&h.m, 20, .Initial, 0, 0, 0, true, 0, nil)
	testing.expect(t, err == .None && !h.m.in_recovery)
	_, err = emit(&h.m, 30, {space = .Initial, attach_ack = true})
	testing.expect_value(t, err, .None)
	window := h.m.congestion_window
	_, err = quic.recovery_acknowledge(&h.m, 100, .Initial, 1, 1, 0, true, 1, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.congestion_window == window / 2 && h.m.in_recovery && h.m.recovery_start == 100)
	testing.expect_value(t, h.m.ecn_congestion_events, 1)
}

@(test)
ecn_counts_on_an_ack_only_largest_long_sent_start_a_new_event :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	_, err = emit(&h.m, 10, {space = .Initial, attach_ack = true})
	testing.expect_value(t, err, .None)
	_, err = quic.recovery_acknowledge(&h.m, 100, .Initial, 0, 1, 0, true, 1, nil)
	testing.expect(t, err == .None && h.m.ecn_congestion_events == 1)
	window := h.m.congestion_window

	for i in 0 ..< 8 {
		_, err = emit(&h.m, 110 + i64(i), {space = .Initial, attach_ack = true})
		testing.expect_value(t, err, .None)
	}

	_, err = quic.recovery_acknowledge(&h.m, 200, .Initial, 2, 3, 0, true, 2, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.congestion_window == window / 2 && h.m.recovery_start == 200)
	testing.expect_value(t, h.m.ecn_congestion_events, 2)
}

@(test)
ecn_counts_on_an_ack_only_largest_past_an_older_packet_start_a_new_event :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)

	for at in ([2]i64{0, 5}) {
		_, err := emit(&h.m, at, {space = .Initial, ping = true, more_data = true})
		testing.expect_value(t, err, .None)
	}

	_, err := quic.recovery_acknowledge(&h.m, 50, .Initial, 1, 1, 0, true, 1, nil)
	testing.expect(t, err == .None && h.m.recovery_start == 50 && active(&h.m, .Initial, 0))

	for i in 0 ..< 6 {
		_, err = emit(&h.m, 60 + i64(i), {space = .Initial, attach_ack = true})
		testing.expect_value(t, err, .None)
	}

	_, err = quic.recovery_acknowledge(&h.m, 100, .Initial, 2, 2, 0, true, 2, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.recovery_start == 100)
	testing.expect_value(t, h.m.ecn_congestion_events, 2)
}

@(test)
ecn_counts_on_a_packet_sent_before_recovery_fold_in :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)

	for at in ([2]i64{10, 20}) {
		_, err = emit(&h.m, at, {space = .Initial, attach_ack = true})
		testing.expect_value(t, err, .None)
	}

	_, err = quic.recovery_acknowledge(&h.m, 50, .Initial, 0, 0, 0, true, 1, nil)
	testing.expect(t, err == .None && h.m.ecn_congestion_events == 1)
	window := h.m.congestion_window
	_, err = quic.recovery_acknowledge(&h.m, 60, .Initial, 1, 2, 0, true, 2, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.congestion_window == window && h.m.recovery_start == 50)
	testing.expect_value(t, h.m.ecn_congestion_events, 1)
}

@(test)
ecn_counts_on_a_packet_of_the_previous_path_epoch_start_no_event :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&h.m), .None)
	_, err := emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	_, err = emit(&h.m, 10, {space = .Application, attach_ack = true})
	testing.expect_value(t, err, .None)
	quic.recovery_migrate_path(&h.m, 50)
	_, err = quic.recovery_acknowledge(&h.m, 100, .Application, 1, 1, 0, true, 1, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, !h.m.in_recovery)
	testing.expect_value(t, h.m.ecn_congestion_events, 0)
}

@(test)
persistent_congestion_scaled_replay :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&h.m), .None)
	_, err := emit(&h.m, 0, {space = .Application, ping = true, more_data = true, bytes = 1200})
	testing.expect_value(t, err, .None)
	_, err = quic.recovery_acknowledge(&h.m, 0, .Application, 0, 0, 0, false, 0, nil)
	testing.expect_value(t, err, .None)
	h.m.smoothed_rtt = 2
	h.m.rttvar = 0
	h.m.min_rtt = 2
	h.m.latest_rtt = 2
	h.m.granularity = 10
	h.m.max_ack_delay = 8
	h.m.spaces[int(quic.Space.Application)].next_send = 2
	times := [8]i64{10, 20, 30, 40, 50, 60, 80, 120}
	for at in times {
		_, err = emit(&h.m, at, {space = .Application, ping = true, more_data = true, bytes = 1200})
		testing.expect_value(t, err, .None)
	}
	testing.expect(t, !h.m.app_limited)
	ln: int
	ln, err = quic.recovery_acknowledge(&h.m, 122, .Application, 9, 9, 0, false, 0, nil)
	testing.expect(t, err == .None && ln == 7)
	testing.expect_value(t, h.m.ssthresh, i64(6600))
	testing.expect_value(t, h.m.congestion_window, 3600)
	testing.expect_value(t, h.m.bytes_in_flight, 0)
	testing.expect(t, !h.m.in_recovery)
	testing.expect(t, quic.recovery_audit(&h.m))
}

@(test)
time_threshold_loss_timer :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	for _ in 0 ..< 2 {
		_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
		testing.expect_value(t, err, .None)
	}
	_, err := quic.recovery_acknowledge(&h.m, 10 * quic.MICROS, .Initial, 1, 1, 0, false, 0, nil)
	testing.expect_value(t, err, .None)
	timer := quic.recovery_loss_detection_timer(&h.m, 10 * quic.MICROS)
	testing.expect(t, timer.armed && timer.kind == .Loss && timer.at == 11250 && active(&h.m, .Initial, 0))
	lost_n, kind, te := quic.recovery_on_timeout(&h.m, 11250, nil)
	testing.expect(t, te == .None && kind == .Loss && lost_n == 1 && h.m.pto_count == 0)
	testing.expect(t, !active(&h.m, .Initial, 0) && h.m.in_recovery && h.m.congestion_window == 6600)
}

@(test)
limits_only_grow_and_a_close_forgets_what_was_in_flight :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&h.m), .None)
	limits := wide()
	limits.max_data = 100
	limits.max_stream_data = 100
	testing.expect_value(t, quic.recovery_configure(&h.m, limits), .None)
	lower := limits
	lower.max_data = 99
	testing.expect_value(t, quic.recovery_configure(&h.m, lower), .Protocol)
	testing.expect_value(t, h.m.max_data, u64(100))
	testing.expect_value(t, quic.recovery_stream_send_admit(&h.m, 4, 40, true, 100, 32), .None)
	_, err := emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect(t, err == .None && h.m.retained == 40 && h.m.live_packets == 1 && h.m.live_streams == 1)
	_, err = emit(&h.m, 1, {space = .Application, ping = true, connection_close = true})
	testing.expect_value(t, err, .Invalid_Input)
	cn, cerr := emit(&h.m, 5, {space = .Application, connection_close = true})
	testing.expect(t, cerr == .None && cn > 0 && h.m.closed && h.m.retained == 0 && h.m.live_packets == 0 && h.m.live_streams == 0)
	testing.expect(t, h.m.peak_retained == 40 && quic.recovery_audit(&h.m))
	_, err = emit(&h.m, 6, {space = .Application, ping = true})
	testing.expect_value(t, err, .Closed)
}

@(test)
rejected_early_packets_leave_the_streams_alone :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_configure(&h.m, wide()), .None)
	testing.expect_value(t, quic.recovery_stream_send_admit(&h.m, 0, 8, false, 1000, 32), .None)
	_, err := emit(&h.m, 0, {space = .Application, zero_rtt = true, ping = true, more_data = true})
	testing.expect(t, err == .None && h.m.retained == 8 && h.m.bytes_in_flight > 0)
	testing.expect_value(t, quic.recovery_reject_zero_rtt(&h.m), .None)
	testing.expect(t, h.m.retained == 8 && h.m.bytes_in_flight == 0 && h.m.congestion_window == 12000 && h.m.live_streams == 1)
	testing.expect_value(t, quic.recovery_confirm_handshake(&h.m), .None)
	testing.expect_value(t, h.m.retained, 8)
	_, err = emit(&h.m, 1, {space = .Application, zero_rtt = true, ping = true})
	testing.expect_value(t, err, .Invalid_Input)
}

@(test)
anti_amplification_and_migration :: proc(t: ^testing.T) {
	client, server: Hold
	boot(t, &client, .Client, 1, 2)
	boot(t, &server, .Server, 2, 1)
	defer quic.recovery_destroy(&client.m)
	defer quic.recovery_destroy(&server.m)
	fresh := quic.recovery_loss_detection_timer(&server.m, 0)
	testing.expect(t, !fresh.armed)
	n, err := emit(&client.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect(t, err == .None && n == 1200)
	first := quic.Recovery_Arrival{space = .Initial, path = 1, bytes = n, eliciting = true}
	testing.expect_value(t, quic.recovery_receive(&server.m, 0, first), .None)
	for _ in 0 ..< 3 {
		sn, serr := emit(&server.m, 1, {space = .Initial, ping = true, more_data = true})
		testing.expect(t, serr == .None && sn == 1200)
	}
	testing.expect_value(t, server.m.path_sent, 3600)
	_, serr := emit(&server.m, 1, {space = .Initial, ping = true, more_data = true})
	testing.expect(t, serr == .Anti_Amplification && server.m.path_sent == 3600 && server.m.live_packets == 3)
	timer := quic.recovery_loss_detection_timer(&server.m, 1)
	testing.expect(t, !timer.armed)

	undersized: Hold
	boot(t, &undersized, .Server, 2, 1)
	defer quic.recovery_destroy(&undersized.m)
	small := quic.Recovery_Arrival{space = .Initial, number = 9, path = 1, bytes = quic.K_MIN_INITIAL_DATAGRAM - 1, eliciting = true}
	testing.expect_value(t, quic.recovery_receive(&undersized.m, 2, small), .Datagram_Too_Small)
	testing.expect(t, undersized.m.path_received == small.bytes && !undersized.m.ack_pending[0])
	small.bytes = -1
	testing.expect_value(t, quic.recovery_receive(&undersized.m, 2, small), .Invalid_Input)
	testing.expect_value(t, undersized.m.path_received, quic.K_MIN_INITIAL_DATAGRAM - 1)

	moved: Hold
	boot(t, &moved, .Server, 2, 1)
	defer quic.recovery_destroy(&moved.m)
	testing.expect_value(t, quic.recovery_receive(&moved.m, 0, first), .None)
	_, err = emit(&moved.m, 1, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	flight := moved.m.bytes_in_flight
	cwnd := moved.m.congestion_window
	n2, err2 := emit(&client.m, 2, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err2, .None)
	testing.expect_value(t, quic.recovery_receive(&moved.m, 3, {space = .Initial, number = 1, path = 2, bytes = n2, eliciting = true}), .None)
	testing.expect(t, moved.m.path == 2 && moved.m.path_received == n2 && moved.m.path_sent == 0)
	testing.expect(t, !moved.m.address_validated && moved.m.bytes_in_flight == flight && moved.m.congestion_window == cwnd)
}

@(test)
reorder_duplicate_and_holes :: proc(t: ^testing.T) {
	client, server: Hold
	boot(t, &client, .Client, 1, 2)
	boot(t, &server, .Server, 2, 1)
	defer quic.recovery_destroy(&client.m)
	defer quic.recovery_destroy(&server.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&client.m), .None)
	testing.expect_value(t, quic.recovery_confirm_handshake(&server.m), .None)
	testing.expect_value(t, quic.recovery_configure(&client.m, wide()), .None)
	testing.expect_value(t, quic.recovery_configure(&server.m, wide()), .None)
	server.m.address_validated = true
	an, aerr := emit(&client.m, 0, {space = .Application, ping = true, more_data = true})
	bn, berr := emit(&client.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect(t, aerr == .None && berr == .None)
	a := quic.Recovery_Arrival{space = .Application, number = 0, path = 4, bytes = an, eliciting = true}
	b := quic.Recovery_Arrival{space = .Application, number = 1, path = 4, bytes = bn, eliciting = true}
	testing.expect_value(t, quic.recovery_receive(&server.m, 1, b), .None)
	testing.expect_value(t, quic.recovery_receive(&server.m, 1, a), .None)
	lo, hi, ok := quic.recovery_pending_ack(&server.m, .Application)
	testing.expect(t, ok && lo == 0 && hi == 1)
	server.m.ack_pending = {}
	testing.expect_value(t, quic.recovery_receive(&server.m, 1, b), .None)
	testing.expect_value(t, server.m.path_received, an + bn + bn)
	testing.expect(t, !server.m.ack_pending[2], "a repeated packet asks for no second acknowledgement")
	b.number, b.eliciting = 2, false
	testing.expect_value(t, quic.recovery_receive(&server.m, 2, b), .None)
	testing.expect(t, !server.m.ack_pending[2] && server.m.spaces[2].largest_recv_at == 2, "nor does one that elicits nothing")
}

@(test)
allocation_failure_and_capacity :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&h.m), .None)
	testing.expect_value(t, quic.recovery_inject_allocation_failure(&h.m, 1), .None)
	_, err := emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect(t, err == .Allocation && h.m.live_packets == 0 && h.m.allocation_failures == 0)
	_, err = emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect(t, err == .None && h.m.live_packets == 1)
	for h.m.live_packets < 64 {
		_, err = emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
		testing.expect_value(t, err, .None)
	}
	testing.expect_value(t, quic.recovery_inject_allocation_failure(&h.m, 1), .None)
	_, err = emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect(t, err == .Allocation && h.m.live_packets == 64)
	_, err = emit(&h.m, 0, {space = .Application, ping = true, more_data = true})
	testing.expect(t, err == .Capacity && h.m.live_packets == 64 && quic.recovery_audit(&h.m))

	streams: Hold
	st: [2]quic.Recovery_Stream
	ip, hp, ap: [4]quic.Recovery_Packet
	testing.expect_value(
		t,
		quic.recovery_init(&streams.m, .Client, []u8{1}, []u8{2}, ip[:], hp[:], ap[:], st[:], 1200),
		.None,
	)
	defer quic.recovery_destroy(&streams.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&streams.m), .None)
	testing.expect_value(t, quic.recovery_configure(&streams.m, wide()), .None)
	testing.expect_value(t, quic.recovery_stream_send_admit(&streams.m, 0, 1, false, 1000, 32), .None)
	testing.expect_value(t, quic.recovery_stream_send_admit(&streams.m, 4, 1, false, 1000, 32), .None)
	testing.expect_value(t, quic.recovery_inject_allocation_failure(&streams.m, 1), .None)
	testing.expect_value(t, quic.recovery_stream_send_admit(&streams.m, 8, 1, false, 1000, 32), .Allocation)
	testing.expect(t, streams.m.live_streams == 2 && streams.m.allocation_failures == 0)
	testing.expect_value(t, quic.recovery_stream_send_admit(&streams.m, 8, 1, false, 1000, 32), .Capacity)

	recv: Hold
	boot(t, &recv, .Server, 2, 1)
	defer quic.recovery_destroy(&recv.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&recv.m), .None)
	testing.expect_value(t, quic.recovery_configure(&recv.m, wide()), .None)
	testing.expect_value(t, quic.recovery_inject_allocation_failure(&recv.m, 1), .None)
	testing.expect_value(t, quic.recovery_stream_receive_admit(&recv.m, 0, 0, 3, 3, 3, false), .Allocation)
	testing.expect(t, recv.m.live_streams == 0 && recv.m.retained == 0 && recv.m.allocation_failures == 0)
	testing.expect_value(t, quic.recovery_stream_receive_admit(&recv.m, 0, 0, 3, 3, 3, false), .None)
	testing.expect(t, recv.m.live_streams == 1 && recv.m.retained == 3)
}

@(test)
ack_only_is_not_retained :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&h.m), .None)
	before := h.m.live_packets
	_, err := emit(&h.m, 0, {space = .Application, attach_ack = true, ack_largest = 1, ack_smallest = 0})
	testing.expect(t, err == .None && h.m.live_packets == before && h.m.bytes_in_flight == 0)
	tiny: [1]u64
	_, err = quic.recovery_acknowledge(&h.m, 0, .Application, 0, 0, 0, false, 0, tiny[:])
	testing.expect_value(t, err, .Destination_Undersized)
	testing.expect(t, quic.recovery_audit(&h.m))
}

@(test)
nil_allocator_exchange :: proc(t: ^testing.T) {
	context.allocator = mem.nil_allocator()
	context.temp_allocator = mem.nil_allocator()
	client, server: Hold
	boot(t, &client, .Client, 1, 2)
	boot(t, &server, .Server, 2, 1)
	defer quic.recovery_destroy(&client.m)
	defer quic.recovery_destroy(&server.m)
	testing.expect_value(t, quic.recovery_confirm_handshake(&client.m), .None)
	testing.expect_value(t, quic.recovery_confirm_handshake(&server.m), .None)
	server.m.address_validated = true
	for number in 0 ..< u64(1000) {
		now := i64(number) * quic.MICROS
		n, err := emit(&client.m, now, {space = .Application, ping = true, more_data = true})
		assert(err == .None)
		assert(quic.recovery_receive(&server.m, now + 1, {space = .Application, number = number, path = 3, bytes = n, eliciting = true}) == .None)
		server.m.address_validated = true
		lo, hi, ok := quic.recovery_pending_ack(&server.m, .Application)
		assert(ok)
		an, aerr := emit(&server.m, now + 1, {space = .Application, attach_ack = true, ack_smallest = lo, ack_largest = hi})
		assert(aerr == .None)
		assert(quic.recovery_receive(&client.m, now + 2, {space = .Application, number = number, path = 3, bytes = an}) == .None)
		_, aerr = quic.recovery_acknowledge(&client.m, now + 2, .Application, lo, hi, 0, false, 0, nil)
		assert(aerr == .None)
		assert(client.m.live_packets == 0 && quic.recovery_audit(&client.m) && quic.recovery_audit(&server.m))
	}
	testing.expect(t, client.m.peak_packets >= 1 && client.m.live_packets == 0)
	_ = t
}

sim_arrive :: proc(m: ^quic.Recovery, event: sim.Event, datagram: []u8) -> quic.Recovery_Error {
	return quic.recovery_receive(m, us(event.at), {
		space = .Initial,
		number = u64(datagram[0]),
		path = event.source.path,
		bytes = event.size,
		eliciting = true,
	})
}

@(test)
sim_hosts_the_model :: proc(t: ^testing.T) {
	context.allocator = mem.nil_allocator()
	context.temp_allocator = mem.nil_allocator()
	packets: [4]sim.Packet_Slot
	timers: [2]sim.Timer_Slot
	storage: [4 * 1200]u8
	link: sim.Link
	testing.expect_value(t, sim.init(&link, packets[:], storage[:], 1200, timers[:]), .None)
	defer sim.destroy(&link)
	client, server: Hold
	boot(t, &client, .Client, 1, 2)
	boot(t, &server, .Server, 2, 1)
	defer quic.recovery_destroy(&client.m)
	defer quic.recovery_destroy(&server.m)
	from := sim.Address{peer = 1, path = 10}
	to := sim.Address{peer = 2, path = 20}
	dst: [1200]u8
	testing.expect_value(t, sim.inject_allocation_failure(&link, 1), .None)
	testing.expect_value(t, sim.send(&link, from, to, dst[:1], {drop = true}), .None)
	testing.expect_value(t, link.fail_allocations, 1)
	testing.expect_value(t, sim.send(&link, from, to, dst[:1], {delay = -1}), .Invalid_Time)
	testing.expect_value(t, link.fail_allocations, 1)
	n, err := emit(&client.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect(t, err == .None && n == 1200)
	timer := quic.recovery_loss_detection_timer(&client.m, 0)
	testing.expect(t, timer.armed && timer.at == 999 * quic.MICROS && timer.kind == .Probe)
	testing.expect_value(t, sim.send(&link, from, to, dst[:n]), .Allocation)
	testing.expect_value(t, sim.stats(&link).packets, 0)
	testing.expect_value(t, sim.send(&link, from, to, dst[:n], {drop = true}), .None)
	_, ok, se := sim.step(&link, 0, dst[:])
	testing.expect(t, !ok && se == .None && sim.now(&link) == 0)
	second := [1200]u8{0 = 1}
	n2, err2 := emit(&client.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err2, .None)
	testing.expect_value(t, sim.send(&link, from, to, dst[:n], {delay = 5}), .None)
	testing.expect_value(
		t,
		sim.send(&link, {peer = 1, path = 11}, to, second[:n2], {delay = 0, duplicate = true, duplicate_delay = 0}),
		.None,
	)
	out: [1200]u8
	event: sim.Event
	event, ok, se = sim.step(&link, 0, out[:])
	testing.expect(t, ok && se == .None && event.at == 0 && event.source.path == 11)
	testing.expect_value(t, sim_arrive(&server.m, event, out[:]), .None)
	event, ok, se = sim.step(&link, 0, out[:])
	testing.expect(t, ok && se == .None)
	testing.expect_value(t, sim_arrive(&server.m, event, out[:]), .None)
	testing.expect_value(t, server.m.path_received, n2 * 2)
	event, ok, se = sim.step(&link, 5, out[:])
	testing.expect(t, ok && se == .None && event.at == 5 && event.source.path == 10)
	testing.expect_value(t, sim_arrive(&server.m, event, out[:]), .None)
	lo, hi, pending := quic.recovery_pending_ack(&server.m, .Initial)
	testing.expect(t, pending && lo == 0 && hi == 1 && server.m.path == 10 && server.m.path_received == n)
	_, ok, se = sim.step(&link, 999, out[:])
	testing.expect(t, !ok && se == .None && sim.now(&link) == 999)
	testing.expect(t, quic.recovery_audit(&client.m) && quic.recovery_audit(&server.m))
}

@(test)
ecn_counts_on_a_packet_sent_as_recovery_began_fold_in :: proc(t: ^testing.T) {
	h: Hold
	boot(t, &h, .Client, 1, 2)
	defer quic.recovery_destroy(&h.m)
	_, err := emit(&h.m, 0, {space = .Initial, ping = true, more_data = true})
	testing.expect_value(t, err, .None)
	_, err = quic.recovery_acknowledge(&h.m, 50, .Initial, 0, 0, 0, true, 1, nil)
	testing.expect(t, err == .None && h.m.ecn_congestion_events == 1)
	window := h.m.congestion_window
	_, err = emit(&h.m, 50, {space = .Initial, attach_ack = true})
	testing.expect_value(t, err, .None)
	_, err = quic.recovery_acknowledge(&h.m, 60, .Initial, 1, 1, 0, true, 2, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.congestion_window == window && h.m.recovery_start == 50)
	testing.expect_value(t, h.m.ecn_congestion_events, 1)
	_, err = emit(&h.m, 61, {space = .Initial, attach_ack = true})
	testing.expect_value(t, err, .None)
	_, err = quic.recovery_acknowledge(&h.m, 70, .Initial, 2, 2, 0, true, 3, nil)
	testing.expect_value(t, err, .None)
	testing.expect(t, h.m.congestion_window == window / 2 && h.m.recovery_start == 70)
	testing.expect_value(t, h.m.ecn_congestion_events, 2)
}
