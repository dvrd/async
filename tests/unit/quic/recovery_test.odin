package quic

import "core:math/rand"
import "core:testing"

order_injected :: proc(m: ^Recovery, space: int) {
	m.order_n[space] = 0

	for {
		next := -1

		for p, i in m.packets[space] {
			if !p.active {
				continue
			}

			n := m.order_n[space]
			above := n == 0 || p.number > packet_order_number(m, space, n - 1)

			if above && (next < 0 || p.number < m.packets[space][next].number) {
				next = i
			}
		}

		if next < 0 {
			return
		}

		packet_order_add(m, space, next)
	}
}

@(test)
amplification_budget_is_three_times_received :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_amplification_budget(nil), 0)
	client: Unit_Hold
	unit_boot(t, &client, .Client)
	testing.expect_value(t, recovery_amplification_budget(&client.m), max(int))
	h: Unit_Hold
	unit_boot(t, &h, .Server)
	m := &h.m
	testing.expect_value(t, recovery_amplification_budget(m), 0)
	testing.expect(t, server_at_amp_limit(m))
	m.path_received = 1200
	m.path_sent = 1000
	testing.expect_value(t, recovery_amplification_budget(m), 2600)
	testing.expect(t, !server_at_amp_limit(m))
	m.path_sent = 4000
	testing.expect_value(t, recovery_amplification_budget(m), 0)
	m.path_received = max(int)
	m.path_sent = 10
	testing.expect_value(t, recovery_amplification_budget(m), max(int) - 10)
	m.address_validated = true
	testing.expect_value(t, recovery_amplification_budget(m), max(int))
	testing.expect(t, !server_at_amp_limit(m))
}

@(test)
peer_completed_and_any_ack_eliciting :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	testing.expect(t, !peer_completed(&h.m))
	h.m.handshake_confirmed = true
	testing.expect(t, peer_completed(&h.m))
	s: Unit_Hold
	unit_boot(t, &s, .Server)
	testing.expect(t, peer_completed(&s.m), "a server never waits on the client's address validation")
	testing.expect(t, !any_ack_eliciting(&s.m))
	s.m.spaces[1].ack_eliciting_flight = 1
	testing.expect(t, any_ack_eliciting(&s.m))
}

@(test)
recovery_saturating_add_ignores_negative_and_clamps :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_saturating_add(5, 7), i64(12))
	testing.expect_value(t, recovery_saturating_add(5, -7), i64(5))
	testing.expect_value(t, recovery_saturating_add(max(i64) - 1, 2), max(i64))
}

@(test)
pto_duration_backs_off_and_adds_ack_delay_in_application :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, pto_duration(m, .Initial), (333 + 666) * MICROS)
	testing.expect_value(t, pto_duration(m, .Application), (333 + 666 + 25) * MICROS)
	m.pto_count = 2
	testing.expect_value(t, pto_duration(m, .Initial), 4 * 999 * MICROS)
	testing.expect_value(t, pto_duration(m, .Application), (4 * 999 + 4 * 25) * MICROS)
	m.pto_count = 1000
	testing.expect_value(t, pto_duration(m, .Initial), (999 * MICROS) << 30)
	m.smoothed_rtt = max(i64) / 2
	m.rttvar = max(i64)
	testing.expect_value(t, pto_duration(m, .Application), max(i64))
	m.pto_count = 0
	m.smoothed_rtt = 0
	m.rttvar = 0
	testing.expect_value(t, pto_duration(m, .Initial), m.granularity)
}

@(test)
base_pto_ignores_backoff :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_base_pto(nil), 1000 * MICROS)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	h.m.pto_count = 5
	testing.expect_value(t, recovery_base_pto(&h.m), 1024 * MICROS)
	testing.expect_value(t, recovery_base_pto(&h.m, .Handshake), 999 * MICROS)
}

@(test)
loss_detection_timer_prefers_loss_then_anti_deadlock_then_probe :: proc(t: ^testing.T) {
	testing.expect(t, !recovery_loss_detection_timer(nil, 0).armed)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	timer := recovery_loss_detection_timer(m, 100)
	testing.expect(t, timer.armed && timer.kind == .Anti_Deadlock_Initial && timer.at == 100 + 999 * MICROS)
	testing.expect_value(t, recovery_arm_handshake(m), Recovery_Error.None)
	timer = recovery_loss_detection_timer(m, 100)
	testing.expect(t, timer.kind == .Anti_Deadlock_Handshake && timer.space == .Handshake)
	m.spaces[0].ack_eliciting_flight = 1
	m.spaces[0].last_ack_eliciting_at = 50
	timer = recovery_loss_detection_timer(m, 100)
	testing.expect(t, timer.kind == .Probe && timer.space == .Initial && timer.at == 50 + 999 * MICROS)
	m.spaces[1].has_loss_at = true
	m.spaces[1].loss_at = 70
	timer = recovery_loss_detection_timer(m, 100)
	testing.expect(t, timer.kind == .Loss && timer.space == .Handshake && timer.at == 70)
	m.closed = true
	testing.expect(t, !recovery_loss_detection_timer(m, 100).armed)
}

@(test)
loss_detection_timer_holds_application_pto_until_confirmed :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.spaces[2].ack_eliciting_flight = 1
	m.spaces[2].last_ack_eliciting_at = 10
	testing.expect(t, !recovery_loss_detection_timer(m, 20).armed)
	m.handshake_confirmed = true
	timer := recovery_loss_detection_timer(m, 20)
	testing.expect(t, timer.armed && timer.space == .Application && timer.at == 10 + 1024 * MICROS)
	testing.expect(t, !recovery_loss_detection_timer(m, 20, false).armed)
}

@(test)
on_timeout_counts_ptos_and_refuses_early_calls :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.handshake_confirmed = true
	_, _, err := recovery_on_timeout(m, 100, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_State)
	m.spaces[0].ack_eliciting_flight = 1
	m.spaces[0].last_ack_eliciting_at = 0
	_, _, err = recovery_on_timeout(m, 999 * MICROS - 1, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	testing.expect_value(t, m.pto_count, 0)
	_, kind, e2 := recovery_on_timeout(m, 999 * MICROS, nil)
	testing.expect(t, e2 == .None && kind == .Probe)
	testing.expect_value(t, m.pto_count, 1)
	_, _, err = recovery_on_timeout(m, 999 * MICROS, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
}

@(test)
pto_frees_a_slot_for_its_probe_only_when_the_space_is_full :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.handshake_confirmed = true
	fill :: proc(m: ^Recovery, n: int) {
		for i in 0 ..< n {
			m.packets[2][i] = {active = true, ack_eliciting = true, in_flight = true, number = u64(20 - i), sent_bytes = 1200, path = m.path, path_epoch = m.path_epoch, stream_slot = -1}
		}
		order_injected(m, 2)
		m.spaces[2].ack_eliciting_flight = n
		m.spaces[2].last_ack_eliciting_at = 0
		m.bytes_in_flight = n * 1200
		m.live_packets = n
	}
	fill(m, len(h.ap) - 1)
	_, kind, err := recovery_on_timeout(m, 10_000 * MICROS, nil)
	testing.expect(t, err == .None && kind == .Probe)
	testing.expect_value(t, m.live_packets, len(h.ap) - 1)
	testing.expect_value(t, m.bytes_in_flight, (len(h.ap) - 1) * 1200)

	full: Unit_Hold
	unit_boot(t, &full, .Client)
	f := &full.m
	f.handshake_confirmed = true
	fill(f, len(full.ap))
	lost: [8]u64
	n: int
	_, _, err = recovery_on_timeout(f, 10_000 * MICROS, lost[:1])
	testing.expect_value(t, err, Recovery_Error.Destination_Undersized)
	testing.expect_value(t, f.pto_count, 0)
	testing.expect_value(t, f.live_packets, len(full.ap))
	n, kind, err = recovery_on_timeout(f, 10_000 * MICROS, lost[:])
	testing.expect_value(t, n, 1)
	testing.expect_value(t, lost[0], u64(13))
	testing.expect(t, err == .None && kind == .Probe)
	testing.expect_value(t, f.live_packets, len(full.ap) - 1)
	testing.expect_value(t, f.bytes_in_flight, (len(full.ap) - 1) * 1200)
	testing.expect_value(t, f.spaces[2].ack_eliciting_flight, len(full.ap) - 1)
	oldest := u64(20 - (len(full.ap) - 1))
	for p in f.packets[2] {
		testing.expect(t, !p.active || p.number != oldest, "the oldest packet gave its slot up")
	}
	testing.expect(t, !f.packets[2][len(full.ap) - 1].active)
}

@(test)
abandon_application_retires_every_packet_and_collapses_the_window :: proc(t: ^testing.T) {
	APP :: int(Space.Application)
	HELD :: 5
	h: Unit_Hold
	unit_boot(t, &h, .Server)
	m := &h.m
	m.handshake_confirmed = true

	for i in 0 ..< HELD {
		m.packets[APP][i] = {
			active        = true,
			ack_eliciting = i != 2,
			in_flight     = true,
			number        = u64(34 - i),
			sent_at       = i64(100 - i),
			sent_bytes    = 1200,
			path          = m.path,
			path_epoch    = m.path_epoch,
			stream_slot   = -1,
		}
		m.packet_active[APP] |= u64(1) << uint(i)
	}

	order_injected(m, APP)
	m.spaces[APP].next_send = 35
	m.spaces[APP].ack_eliciting_flight = HELD - 1
	m.spaces[APP].has_loss_at = true
	m.bytes_in_flight = HELD * 1200
	m.live_packets = HELD
	m.pto_count = K_PERSISTENT_CONGESTION_THRESHOLD
	m.congestion_window = 40 * 1200
	rtt := [4]i64{m.latest_rtt, m.smoothed_rtt, m.rttvar, m.min_rtt}
	lost: [len(h.ap)]u64
	n := recovery_abandon_application(m, 1000, lost[:])
	testing.expect_value(t, n, HELD)
	testing.expect_value(t, lost, [len(h.ap)]u64{30, 31, 32, 33, 34, 0, 0, 0})
	testing.expect_value(t, m.order_n[APP], 0)
	testing.expect_value(t, m.packet_active[APP], 0)
	testing.expect_value(t, m.live_packets, 0)
	testing.expect_value(t, m.bytes_in_flight, 0)
	testing.expect_value(t, m.spaces[APP].ack_eliciting_flight, 0)
	testing.expect(t, !m.spaces[APP].has_loss_at)

	for p in m.packets[APP] {
		testing.expect(t, !p.active && p.stream_slot == -1)
	}

	testing.expect_value(t, m.congestion_window, minimum_window(1200))
	testing.expect_value(t, m.ssthresh, 20 * 1200)
	testing.expect(t, !m.in_recovery)
	testing.expect_value(t, m.pto_count, K_PERSISTENT_CONGESTION_THRESHOLD)
	testing.expect_value(t, [4]i64{m.latest_rtt, m.smoothed_rtt, m.rttvar, m.min_rtt}, rtt)

	late, err := recovery_acknowledge(m, 2000, .Application, 30, 34, 0, false, 0, lost[:])
	testing.expect(t, err == .None && late == 0)
	testing.expect_value(t, m.pto_count, K_PERSISTENT_CONGESTION_THRESHOLD)
	testing.expect_value(t, [4]i64{m.latest_rtt, m.smoothed_rtt, m.rttvar, m.min_rtt}, rtt)
	testing.expect_value(t, m.congestion_window, minimum_window(1200))
	testing.expect_value(t, m.order_n[APP], 0)
	testing.expect_value(t, m.spaces[APP].largest_acked, 34)
	testing.expect_value(t, m.spaces[APP].acked_eliciting_end, 0)
	testing.expect_value(t, recovery_abandon_application(m, 3000, lost[:]), 0)
}

@(test)
acknowledge_records_the_largest_ack_eliciting_packet_acknowledged :: proc(t: ^testing.T) {
	APP :: int(Space.Application)
	h: Unit_Hold
	unit_boot(t, &h, .Server)
	m := &h.m
	m.handshake_confirmed = true

	for i in 0 ..< 3 {
		m.packets[APP][i] = {
			active        = true,
			ack_eliciting = i == 1,
			in_flight     = true,
			number        = u64(5 + i),
			sent_at       = 10,
			sent_bytes    = 100,
			path          = m.path,
			path_epoch    = m.path_epoch,
			stream_slot   = -1,
		}
		m.packet_active[APP] |= u64(1) << uint(i)
	}

	order_injected(m, APP)
	m.spaces[APP].next_send = 8
	m.spaces[APP].ack_eliciting_flight = 1
	m.bytes_in_flight = 300
	m.live_packets = 3
	lost: [len(h.ap)]u64
	_, err := recovery_acknowledge(m, 20, .Application, 7, 7, 0, false, 0, lost[:])
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.spaces[APP].largest_acked, 7)
	testing.expect_value(t, m.spaces[APP].acked_eliciting_end, 0)
	_, err = recovery_acknowledge(m, 30, .Application, 5, 6, 0, false, 0, lost[:])
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.spaces[APP].acked_eliciting_end, 7)
	testing.expect_value(t, m.live_packets, 0)
}

@(test)
anti_deadlock_timer_runs_from_the_event_that_armed_it :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	h.ip[0] = {active = true, in_flight = true, ack_eliciting = true, sent_at = 0, sent_bytes = 1200, stream_slot = -1}
	order_injected(m, 0)
	m.live_packets = 1
	m.peak_packets = 1
	m.bytes_in_flight = 1200
	m.spaces[0].ack_eliciting_flight = 1
	_, err := recovery_acknowledge(m, 100 * MICROS, .Initial, 0, 0, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, pto_duration(m, .Initial), 300 * MICROS)
	for now in ([]i64{100 * MICROS, 200 * MICROS, 400 * MICROS - 1, 5000 * MICROS}) {
		timer := recovery_loss_detection_timer(m, now)
		testing.expect(t, timer.armed && timer.kind == .Anti_Deadlock_Initial && timer.space == .Initial)
		testing.expect_value(t, timer.at, 400 * MICROS)
	}
	_, _, early := recovery_on_timeout(m, 400 * MICROS - 1, nil)
	testing.expect_value(t, early, Recovery_Error.Invalid_Input)
	testing.expect_value(t, m.pto_count, 0)
	_, kind, fired := recovery_on_timeout(m, 400 * MICROS, nil)
	testing.expect(t, fired == .None && kind == .Anti_Deadlock_Initial)
	testing.expect_value(t, m.pto_count, 1)
	testing.expect_value(t, recovery_loss_detection_timer(m, 401 * MICROS).at, 1000 * MICROS)
	testing.expect_value(t, recovery_loss_detection_timer(m, 1000 * MICROS - 1).at, 1000 * MICROS)
	_, _, early = recovery_on_timeout(m, 1000 * MICROS - 1, nil)
	testing.expect_value(t, early, Recovery_Error.Invalid_Input)
	_, kind, fired = recovery_on_timeout(m, 1003 * MICROS, nil)
	testing.expect(t, fired == .None && kind == .Anti_Deadlock_Initial)
	testing.expect_value(t, m.pto_count, 2)
	testing.expect_value(t, recovery_loss_detection_timer(m, 1100 * MICROS).at, (1003 + 4 * 300) * MICROS)
	testing.expect_value(t, recovery_arm_handshake(m), Recovery_Error.None)
	timer := recovery_loss_detection_timer(m, 2000 * MICROS)
	testing.expect(t, timer.kind == .Anti_Deadlock_Handshake && timer.space == .Handshake)
	testing.expect_value(t, timer.at, (1003 + 4 * 300) * MICROS)
	_, kind, fired = recovery_on_timeout(m, (1003 + 4 * 300) * MICROS, nil)
	testing.expect(t, fired == .None && kind == .Anti_Deadlock_Handshake)
	testing.expect_value(t, m.pto_count, 3)
	m.spaces[1].ack_eliciting_flight = 1
	m.spaces[1].last_ack_eliciting_at = 50 * MICROS
	timer = recovery_loss_detection_timer(m, 9000 * MICROS)
	testing.expect(t, timer.kind == .Probe && timer.at == (50 + 8 * 300) * MICROS)
	m.spaces[1].has_loss_at = true
	m.spaces[1].loss_at = 70 * MICROS
	timer = recovery_loss_detection_timer(m, 9000 * MICROS)
	testing.expect(t, timer.kind == .Loss && timer.at == 70 * MICROS)
}

@(test)
anti_deadlock_timer_anchors_at_discard_and_without_an_event_at_the_query :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, recovery_loss_detection_timer(m, 100).at, 100 + 999 * MICROS)
	observe_time(m, 250)
	observe_time(m, 200)
	testing.expect_value(t, m.clock, i64(250))
	testing.expect_value(t, recovery_discard_space(m, .Initial), Recovery_Error.None)
	testing.expect(t, m.has_timer_anchor && m.timer_anchor == 250)
	testing.expect_value(t, recovery_loss_detection_timer(m, 900).at, 250 + 999 * MICROS)
	observe_time(m, 600)
	testing.expect_value(t, recovery_discard_space(m, .Initial), Recovery_Error.None)
	testing.expect_value(t, m.timer_anchor, i64(250))
	testing.expect_value(t, recovery_arm_handshake(m), Recovery_Error.None)
	testing.expect_value(t, m.timer_anchor, i64(600))
	observe_time(m, 700)
	testing.expect_value(t, recovery_arm_handshake(m), Recovery_Error.None)
	testing.expect_value(t, m.timer_anchor, i64(600))
	rearm_timer(m)
	testing.expect_value(t, m.timer_anchor, i64(700))
}

@(test)
loss_delay_is_nine_eighths_of_the_larger_rtt :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.smoothed_rtt = 80 * MICROS
	m.latest_rtt = 160 * MICROS
	testing.expect_value(t, loss_delay(m), 180 * MICROS)
	m.latest_rtt = 0
	m.smoothed_rtt = 0
	testing.expect_value(t, loss_delay(m), m.granularity)
	m.latest_rtt = max(i64)
	testing.expect_value(t, loss_delay(m), max(i64))
}

@(test)
update_rtt_follows_appendix_a_7 :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	U :: MICROS
	update_rtt(m, 50 * U, 0, 100 * U)
	testing.expect(t, !m.has_first_rtt, "a sample from the future is ignored")
	update_rtt(m, 100 * U, 0, 0)
	testing.expect_value(t, m.smoothed_rtt, 100 * U)
	testing.expect_value(t, m.rttvar, 50 * U)
	testing.expect_value(t, m.min_rtt, 100 * U)
	update_rtt(m, 300 * U, 40 * U, 100 * U)
	testing.expect_value(t, m.latest_rtt, 200 * U)
	testing.expect_value(t, m.rttvar, i64(52500))
	testing.expect_value(t, m.smoothed_rtt, i64(107500))
	m.handshake_confirmed = true
	update_rtt(m, 500 * U, 1000 * U, 300 * U)
	testing.expect_value(t, m.smoothed_rtt, (7 * 107500 + 175 * U) / 8)
	update_rtt(m, 550 * U, 0, 500 * U)
	testing.expect_value(t, m.min_rtt, 50 * U)
}

@(test)
congestion_event_halves_once_and_respects_the_floor :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect(t, on_congestion_event(m, 100, 90))
	testing.expect_value(t, m.congestion_window, 6000)
	testing.expect_value(t, m.ssthresh, i64(6000))
	testing.expect(t, in_recovery_at(m, 100) && !in_recovery_at(m, 101))
	testing.expect(t, !on_congestion_event(m, 110, 95))
	testing.expect_value(t, m.congestion_window, 6000)
	m.congestion_window = 3000
	testing.expect(t, on_congestion_event(m, 200, 150))
	testing.expect_value(t, m.congestion_window, 2400)
}

@(test)
ecn_congestion_dates_by_the_largest_packet_number :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.spaces[2].path_first = 3
	testing.expect(t, !on_ecn_congestion(m, 100, 2, 2))
	testing.expect(t, on_ecn_congestion(m, 100, 2, 3))
	testing.expect(t, m.recovery_first[2] == RECOVERY_FIRST_UNSET)
	testing.expect(t, !on_ecn_congestion(m, 110, 2, 6))
	m.recovery_first[2] = 7
	testing.expect(t, !on_ecn_congestion(m, 110, 2, 6))
	testing.expect(t, on_ecn_congestion(m, 120, 2, 7))
	testing.expect_value(t, m.ecn_congestion_events, 2)
	testing.expect(t, on_congestion_event(m, 130, 125))
	m.recovery_first[2] = 10
	testing.expect(t, !on_ecn_congestion(m, 140, 2, 9))
	testing.expect(t, on_ecn_congestion(m, 140, 2, 10))
	testing.expect_value(t, m.ecn_congestion_events, 3)
}

@(test)
ecn_congestion_ignores_a_largest_sent_to_another_address :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	h.ap[0] = {active = true, number = 4, sent_at = 40, off_network = true}
	h.ap[1] = {active = true, number = 5, sent_at = 50, path = 2}
	order_injected(m, 2)
	testing.expect(t, !on_ecn_congestion(m, 100, 2, 4))
	testing.expect_value(t, m.ecn_congestion_events, 0)
	testing.expect(t, on_ecn_congestion(m, 100, 2, 5))
	testing.expect_value(t, m.ecn_congestion_events, 1)
}

@(test)
packet_acked_grows_slow_start_then_avoidance :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	on_packet_acked_cc(m, 10, 1200)
	testing.expect_value(t, m.congestion_window, 13200)
	m.app_limited = true
	on_packet_acked_cc(m, 10, 1200)
	testing.expect_value(t, m.congestion_window, 13200)
	m.app_limited = false
	m.ssthresh = 12000
	on_packet_acked_cc(m, 10, 13200)
	testing.expect_value(t, m.congestion_window, 13200 + 1200)
	m.in_recovery = true
	m.recovery_start = 50
	on_packet_acked_cc(m, 40, 1200)
	testing.expect_value(t, m.congestion_window, 14400)
	on_packet_acked_cc(m, 60, 0)
	testing.expect_value(t, m.congestion_window, 14400)
}

@(test)
persistent_congestion_needs_two_eliciting_losses_past_the_duration :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.has_first_rtt = true
	m.first_rtt_sample = 0
	m.smoothed_rtt = 100 * MICROS
	m.rttvar = 10 * MICROS
	testing.expect_value(t, persistent_duration(m), 495 * MICROS)
	lost := []Recovery_Packet{{sent_at = 10 * MICROS, ack_eliciting = true}, {sent_at = 600 * MICROS, ack_eliciting = true}}
	note_persistent(m, lost[:1])
	testing.expect_value(t, m.congestion_window, 12000)
	short := []Recovery_Packet{{sent_at = 10 * MICROS, ack_eliciting = true}, {sent_at = 400 * MICROS, ack_eliciting = true}}
	note_persistent(m, short)
	testing.expect_value(t, m.congestion_window, 12000)
	note_persistent(m, lost)
	testing.expect_value(t, m.congestion_window, 2400)
	testing.expect(t, !m.in_recovery)
}

@(test)
packets_lost_cc_ignores_other_paths :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.path_epoch = 2
	on_packets_lost_cc(m, 100, []Recovery_Packet{{path_epoch = 1, in_flight = true, sent_at = 50}})
	testing.expect_value(t, m.congestion_window, 12000)
	on_packets_lost_cc(m, 100, []Recovery_Packet{{path_epoch = 2, in_flight = true, sent_at = 50}})
	testing.expect_value(t, m.congestion_window, 6000)
}

@(test)
discard_space_retires_packets_and_is_idempotent :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_discard_space(nil, .Initial), Recovery_Error.Invalid_State)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, recovery_discard_space(m, .Application), Recovery_Error.Invalid_Input)
	h.ip[0] = {active = true, in_flight = true, ack_eliciting = true, sent_bytes = 1200, stream_slot = -1}
	order_injected(m, 0)
	m.live_packets = 1
	m.peak_packets = 1
	m.bytes_in_flight = 1200
	m.spaces[0].ack_eliciting_flight = 1
	m.pto_count = 3
	testing.expect_value(t, recovery_discard_space(m, .Initial), Recovery_Error.None)
	testing.expect(t, !h.ip[0].active && m.spaces[0].discarded)
	testing.expect_value(t, h.ip[0].stream_slot, -1)
	testing.expect_value(t, m.bytes_in_flight, 0)
	testing.expect_value(t, m.pto_count, 0)
	testing.expect_value(t, recovery_discard_space(m, .Initial), Recovery_Error.None)
	testing.expect(t, recovery_audit(m))
}

@(test)
handshake_arm_confirm_and_closed_state :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_arm_handshake(nil), Recovery_Error.Invalid_State)
	testing.expect_value(t, recovery_confirm_handshake(nil), Recovery_Error.Invalid_State)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	testing.expect_value(t, recovery_confirm_handshake(&h.m), Recovery_Error.None)
	testing.expect(t, h.m.handshake_confirmed && h.m.peer_validated_us && h.m.spaces[1].discarded)
	h.m.closed = true
	testing.expect_value(t, recovery_arm_handshake(&h.m), Recovery_Error.Invalid_State)
	testing.expect_value(t, recovery_confirm_handshake(&h.m), Recovery_Error.Invalid_State)
}

@(test)
reject_zero_rtt_retires_only_zero_rtt_packets :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_reject_zero_rtt(nil), Recovery_Error.Invalid_State)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	h.ap[0] = {active = true, zero_rtt = true, in_flight = true, sent_bytes = 100, stream_slot = -1}
	h.ap[1] = {active = true, number = 1, in_flight = true, sent_bytes = 100, stream_slot = -1}
	order_injected(m, 2)
	m.live_packets = 2
	m.peak_packets = 2
	m.bytes_in_flight = 200
	testing.expect_value(t, recovery_reject_zero_rtt(m), Recovery_Error.None)
	testing.expect(t, !h.ap[0].active && h.ap[1].active)
	testing.expect_value(t, m.bytes_in_flight, 100)
}

@(test)
configure_only_raises_limits :: proc(t: ^testing.T) {
	testing.expect_value(t, recovery_configure(nil, {}), Recovery_Error.Invalid_State)
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	limits := Recovery_Limits{10, 20, 2, 30, 40, 3, 0}
	testing.expect_value(t, recovery_configure(m, limits), Recovery_Error.None)
	testing.expect_value(t, m.max_data, u64(10))
	testing.expect_value(t, m.max_stream_data_recv, u64(40))
	testing.expect_value(t, m.max_uni_stream_data_recv, u64(40))
	lower := limits
	lower.recv_max_streams = 2
	testing.expect_value(t, recovery_configure(m, lower), Recovery_Error.Protocol)
	testing.expect_value(t, m.max_streams_recv, u64(3))
	lower = limits
	lower.recv_max_uni_stream_data = 39
	testing.expect_value(t, recovery_configure(m, lower), Recovery_Error.Protocol)
	testing.expect_value(t, m.max_uni_stream_data_recv, u64(40))
	h.st[0] = {active = true, max_send = 5, recv_max = 50}
	h.st[1] = {active = true, id = 4, recv_max = 40}
	h.st[2] = {active = true, id = 3, recv_max = 40}
	raised := Recovery_Limits{10, 25, 2, 30, 45, 3, 60}
	testing.expect_value(t, recovery_configure(m, raised), Recovery_Error.None)
	testing.expect_value(t, h.st[0].max_send, u64(25))
	testing.expect_value(t, h.st[0].recv_max, u64(50))
	testing.expect_value(t, h.st[1].recv_max, u64(45))
	testing.expect_value(t, h.st[2].recv_max, u64(60))
}

@(test)
receive_start_is_the_limit_of_the_kind_of_stream :: proc(t: ^testing.T) {
	m := Recovery {
		max_stream_data_recv     = 40,
		max_uni_stream_data_recv = 7,
	}

	for id in u64(0) ..< 8 {
		testing.expect_value(t, recovery_receive_start(&m, id), u64(7 if id % 4 >= 2 else 40))
	}
}

@(test)
retained_accounting_tracks_peaks_and_never_goes_negative :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	i := alloc_stream(m, 4)
	testing.expect_value(t, i, 0)
	testing.expect_value(t, m.live_streams, 1)
	testing.expect_value(t, free_stream_slots(m), len(h.st) - 1)
	s := &h.st[i]
	testing.expect_value(t, find_stream(m, 4), 0)
	testing.expect_value(t, find_stream(m, 8), -1)
	add_send_retained(m, s, 100)
	add_recv_retained(m, s, 50)
	testing.expect_value(t, m.retained, 150)
	testing.expect_value(t, m.peak_retained, 150)
	sub_send_retained(m, s, 500)
	testing.expect_value(t, s.send_retained, 0)
	testing.expect_value(t, m.retained, 50)
	sub_recv_retained(m, s, 10)
	testing.expect_value(t, s.recv_retained, 40)
	testing.expect_value(t, m.peak_retained, 150)
	for k in 1 ..< len(h.st) {
		alloc_stream(m, u64(4 + 4 * k))
	}
	testing.expect_value(t, alloc_stream(m, 1 << 40), -1)
}

@(test)
stream_ownership_by_role :: proc(t: ^testing.T) {
	testing.expect(t, our_bidi(.Client, 0) && !our_bidi(.Client, 1) && !our_bidi(.Client, 2))
	testing.expect(t, peer_bidi(.Client, 1) && !peer_bidi(.Client, 0) && !peer_bidi(.Client, 3))
	testing.expect(t, our_bidi(.Server, 5) && peer_bidi(.Server, 4))
}

@(test)
ack_frame_takes_one_rtt_sample_from_its_largest_packet :: proc(t: ^testing.T) {
	boot :: proc(t: ^testing.T, h: ^Unit_Hold, eliciting_top: bool) {
		unit_boot(t, h, .Client)
		sent := [5]i64{0, 10 * MICROS, 20 * MICROS, 30 * MICROS, 50 * MICROS}
		for at, i in sent {
			h.ip[i] = {
				active        = true,
				number        = u64(i),
				in_flight     = true,
				ack_eliciting = i != 4 || eliciting_top,
				sent_at       = at,
				sent_bytes    = 100,
				stream_slot   = -1,
			}
			if h.ip[i].ack_eliciting {
				h.m.spaces[0].ack_eliciting_flight += 1
			}
		}
		order_injected(&h.m, 0)
		h.m.live_packets = 5
		h.m.bytes_in_flight = 500
		h.m.spaces[0].next_send = 5
	}
	h: Unit_Hold
	boot(t, &h, true)
	ranges := [][2]u64{{3, 4}, {0, 1}}
	_, err := recovery_acknowledge_ranges(&h.m, 100 * MICROS, .Initial, ranges, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect(t, h.m.has_first_rtt)
	testing.expect_value(t, h.m.latest_rtt, 50 * MICROS)
	testing.expect_value(t, h.m.min_rtt, 50 * MICROS)
	testing.expect_value(t, h.m.smoothed_rtt, 50 * MICROS)
	testing.expect_value(t, h.m.live_packets, 0)

	mixed: Unit_Hold
	boot(t, &mixed, false)
	_, err = recovery_acknowledge_ranges(&mixed.m, 100 * MICROS, .Initial, ranges, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect(t, mixed.m.has_first_rtt)
	testing.expect_value(t, mixed.m.latest_rtt, 50 * MICROS)

	again: Unit_Hold
	boot(t, &again, true)
	again.ip[4] = {stream_slot = -1}
	order_injected(&again.m, 0)
	again.m.live_packets = 4
	again.m.bytes_in_flight = 400
	again.m.spaces[0].ack_eliciting_flight -= 1
	again.m.spaces[0].largest_acked = 4
	again.m.spaces[0].has_largest_acked = true
	again.m.has_first_rtt = true
	again.m.latest_rtt = 77 * MICROS
	again.m.min_rtt = 77 * MICROS
	again.m.smoothed_rtt = 77 * MICROS
	_, err = recovery_acknowledge_ranges(&again.m, 400 * MICROS, .Initial, ranges, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, again.m.live_packets, 0)
	testing.expect_value(t, again.m.latest_rtt, 77 * MICROS)
	testing.expect_value(t, again.m.smoothed_rtt, 77 * MICROS)

	_, err = recovery_acknowledge_ranges(&again.m, 400, .Initial, nil, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	bad := [][2]u64{{4, 3}}
	_, err = recovery_acknowledge_ranges(&again.m, 400, .Initial, bad, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	rising := [][2]u64{{0, 1}, {3, 4}}
	_, err = recovery_acknowledge_ranges(&again.m, 400, .Initial, rising, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	overlapping := [][2]u64{{3, 4}, {1, 3}}
	_, err = recovery_acknowledge_ranges(&again.m, 400, .Initial, overlapping, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
}

@(test)
stale_ack_does_not_reset_pto_backoff :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.handshake_confirmed = true
	h.ip[1] = {active = true, number = 1, in_flight = true, ack_eliciting = true, sent_at = 10, sent_bytes = 100, stream_slot = -1}
	order_injected(m, 0)
	m.live_packets = 1
	m.bytes_in_flight = 100
	m.spaces[0].ack_eliciting_flight = 1
	m.spaces[0].next_send = 2
	m.pto_count = 3
	_, err := recovery_acknowledge(m, 20, .Initial, 0, 0, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.pto_count, 3)
	_, err = recovery_acknowledge(m, 30, .Initial, 0, 1, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.pto_count, 0)
}

@(test)
loss_detection_timer_is_disarmed_at_the_amplification_limit :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Server)
	m := &h.m
	m.spaces[0].ack_eliciting_flight = 1
	m.spaces[0].last_ack_eliciting_at = 10
	m.path_received = 1200
	m.path_sent = 3600
	testing.expect(t, server_at_amp_limit(m))
	testing.expect(t, !recovery_loss_detection_timer(m, 20).armed)
	m.path_received = 2400
	timer := recovery_loss_detection_timer(m, 20)
	testing.expect(t, timer.armed && timer.kind == .Probe && timer.space == .Initial)
	m.path_received = 1200
	m.spaces[0].has_loss_at = true
	m.spaces[0].loss_at = 40
	timer = recovery_loss_detection_timer(m, 20)
	testing.expect(t, timer.armed && timer.kind == .Loss && timer.at == 40)
}

persistent_boot :: proc(t: ^testing.T, h: ^Unit_Hold) {
	unit_boot(t, h, .Client)
	m := &h.m
	m.handshake_confirmed = true
	m.has_first_rtt = true
	m.first_rtt_sample = 0
	m.smoothed_rtt = 100 * MICROS
	m.rttvar = 10 * MICROS
	m.min_rtt = 100 * MICROS
	m.latest_rtt = 100 * MICROS
	sent := [8]i64{10, 210, 410, 610, 810, 1010, 1210, 1400}
	for at, i in sent {
		h.ap[i] = {
			active        = true,
			number        = u64(i),
			in_flight     = true,
			ack_eliciting = true,
			sent_at       = at * MICROS,
			sent_bytes    = 1200,
			stream_slot   = -1,
		}
	}
	order_injected(m, 2)
	m.live_packets = 8
	m.bytes_in_flight = 8 * 1200
	m.spaces[2].ack_eliciting_flight = 8
	m.spaces[2].next_send = 8
}

@(test)
persistent_congestion_needs_no_ack_between_the_two_losses :: proc(t: ^testing.T) {
	h: Unit_Hold
	persistent_boot(t, &h)
	split := [][2]u64{{7, 7}, {3, 3}}
	lost: [8]u64
	n, err := recovery_acknowledge_ranges(&h.m, 1420 * MICROS, .Application, split, 0, false, 0, lost[:])
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, n, 6)
	testing.expect_value(t, persistent_duration(&h.m), 675 * MICROS)
	testing.expect_value(t, h.m.congestion_window, 6000)

	whole: Unit_Hold
	persistent_boot(t, &whole)
	only := [][2]u64{{7, 7}}
	n, err = recovery_acknowledge_ranges(&whole.m, 1420 * MICROS, .Application, only, 0, false, 0, lost[:])
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, n, 7)
	testing.expect_value(t, whole.m.congestion_window, 2400 + 1200)

	earlier: Unit_Hold
	persistent_boot(t, &earlier)
	earlier.m.smoothed_rtt = 1000 * MICROS
	first := [][2]u64{{2, 2}}
	n, err = recovery_acknowledge_ranges(&earlier.m, 420 * MICROS, .Application, first, 0, false, 0, lost[:])
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, earlier.m.congestion_window, 13200)
	earlier.m.smoothed_rtt = 90 * MICROS
	earlier.m.rttvar = 27 * MICROS
	n, err = recovery_acknowledge_ranges(&earlier.m, 1420 * MICROS, .Application, only, 0, false, 0, lost[:])
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, n, 6)
	testing.expect_value(t, persistent_duration(&earlier.m), i64(771750))
	testing.expect_value(t, earlier.m.congestion_window, 6600)
}

@(test)
persistent_congestion_ignores_packets_that_are_not_ack_eliciting :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.has_first_rtt = true
	m.smoothed_rtt = 100 * MICROS
	m.rttvar = 10 * MICROS
	lost := []Recovery_Packet{{sent_at = 10 * MICROS, ack_eliciting = true}, {sent_at = 600 * MICROS, ack_eliciting = false}}
	note_persistent(m, lost)
	testing.expect_value(t, m.congestion_window, 12000)
	lost[1].ack_eliciting = true
	note_persistent(m, lost)
	testing.expect_value(t, m.congestion_window, 2400)
}

@(test)
min_rtt_restarts_from_the_newest_sample_after_persistent_congestion :: proc(t: ^testing.T) {
	h: Unit_Hold
	persistent_boot(t, &h)
	h.m.min_rtt = 15 * MICROS
	only := [][2]u64{{7, 7}}
	_, err := recovery_acknowledge_ranges(&h.m, 1420 * MICROS, .Application, only, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, h.m.congestion_window, 2400 + 1200)
	testing.expect_value(t, h.m.latest_rtt, 20 * MICROS)
	testing.expect_value(t, h.m.min_rtt, 20 * MICROS)

	kept: Unit_Hold
	persistent_boot(t, &kept)
	kept.m.min_rtt = 15 * MICROS
	split := [][2]u64{{7, 7}, {3, 3}}
	_, err = recovery_acknowledge_ranges(&kept.m, 1420 * MICROS, .Application, split, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, kept.m.min_rtt, 15 * MICROS)
}

@(test)
rtt_sample_from_the_future_is_ignored :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	update_rtt(m, 100, 0, 200)
	testing.expect(t, !m.has_first_rtt)
	testing.expect_value(t, m.smoothed_rtt, K_INITIAL_RTT)
	update_rtt(m, 100, 0, 60)
	testing.expect(t, m.has_first_rtt)
	testing.expect_value(t, m.latest_rtt, i64(40))
	update_rtt(m, 120, 0, 130)
	testing.expect_value(t, m.latest_rtt, i64(40))
	testing.expect_value(t, m.smoothed_rtt, i64(40))
	testing.expect_value(t, m.min_rtt, i64(40))
}

@(test)
pacer_refills_at_five_quarters_of_the_window_per_rtt :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, m.pacer_tokens, 12000)
	pacer_refill(m, 300)
	testing.expect(t, m.pacer_at == 300 && m.pacer_tokens == 12000)
	m.smoothed_rtt = 100
	m.pacer_tokens = 0
	pacer_refill(m, 310)
	testing.expect_value(t, m.pacer_tokens, 10 * 5 * 12000 / 400)
	testing.expect_value(t, m.pacer_at, i64(310))
	pacer_refill(m, 310)
	testing.expect_value(t, m.pacer_tokens, 1500)
	pacer_refill(m, 300)
	testing.expect(t, m.pacer_tokens == 1500 && m.pacer_at == 310)
	pacer_refill(m, 410)
	testing.expect_value(t, m.pacer_tokens, 12000)
	m.congestion_window = 120000
	m.pacer_tokens = 0
	pacer_refill(m, 460)
	testing.expect_value(t, m.pacer_tokens, 12000)
	m.congestion_window = 2400
	m.smoothed_rtt = 100000
	m.pacer_tokens = 0
	m.pacer_at = 0
	pacer_refill(m, 1)
	testing.expect(t, m.pacer_tokens == 0 && m.pacer_at == 0)
	pacer_refill(m, 40)
	testing.expect(t, m.pacer_tokens == 1 && m.pacer_at == 40)

	m.congestion_window = 12000
	m.smoothed_rtt = 100
	m.pacer_tokens = 0
	m.pacer_at = 1000
	_, armed := recovery_pacing_timer(m)
	testing.expect(t, !armed)
	m.pacer_blocked = true
	at: i64
	at, armed = recovery_pacing_timer(m)
	testing.expect(t, armed && at == 1008)
	m.pacer_tokens = 1200
	at, armed = recovery_pacing_timer(m)
	testing.expect(t, armed && at == 1000)
	m.closed = true
	_, armed = recovery_pacing_timer(m)
	testing.expect(t, !armed)
}

@(test)
sub_millisecond_rtt_is_estimated_in_microseconds :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	update_rtt(m, 100, 0, 0)
	testing.expect_value(t, m.latest_rtt, i64(100))
	testing.expect_value(t, m.smoothed_rtt, i64(100))
	testing.expect_value(t, m.rttvar, i64(50))
	testing.expect_value(t, m.min_rtt, i64(100))
	update_rtt(m, 1120, 0, 1000)
	testing.expect_value(t, m.latest_rtt, i64(120))
	testing.expect_value(t, m.rttvar, i64(42))
	testing.expect_value(t, m.smoothed_rtt, i64(102))
	testing.expect_value(t, m.min_rtt, i64(100))
	delay := ack_delay_micros(ack_delay_field(30), K_ACK_DELAY_EXPONENT)
	testing.expect_value(t, delay, i64(24))
	update_rtt(m, 2130, delay, 2000)
	testing.expect_value(t, m.latest_rtt, i64(130))
	testing.expect_value(t, m.rttvar, i64(32))
	testing.expect_value(t, m.smoothed_rtt, i64((7 * 102 + 106) / 8))
}

@(test)
pacer_rate_follows_a_100_microsecond_rtt :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.smoothed_rtt = 100
	m.congestion_window = 120000
	m.pacer_tokens = 0
	m.pacer_at = 0
	capacity := initial_window(m.max_datagram_size)
	sent := 0
	for now in i64(1) ..= 1000 {
		pacer_refill(m, now)
		testing.expect(t, m.pacer_tokens <= capacity, "the burst is one initial window at most")
		for m.pacer_tokens >= m.max_datagram_size {
			m.pacer_tokens -= m.max_datagram_size
			sent += m.max_datagram_size
		}
	}
	expected := 5 * 120000 * 1000 / (4 * 100)
	testing.expectf(t, sent <= expected && sent > expected - m.max_datagram_size, "sent %d in 1 ms, rate %d", sent, expected)

	m.pacer_tokens = 0
	m.pacer_blocked = true
	at, armed := recovery_pacing_timer(m)
	testing.expect(t, armed && at == m.pacer_at + 1)
}

@(test)
pto_and_loss_timers_scale_with_a_100_microsecond_rtt :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, m.granularity, 1000)
	m.has_first_rtt = true
	m.smoothed_rtt = 100
	m.rttvar = 50
	m.latest_rtt = 100
	m.min_rtt = 100
	testing.expect_value(t, pto_duration(m, .Initial), i64(100 + 1000))
	testing.expect_value(t, pto_duration(m, .Application), i64(100 + 1000 + 25000))
	testing.expect_value(t, recovery_base_pto(m), i64(100 + 1000 + 25000))
	testing.expect_value(t, loss_delay(m), i64(1000))
	m.smoothed_rtt = 2000
	m.latest_rtt = 2000
	testing.expect_value(t, loss_delay(m), i64(2250))

	m.smoothed_rtt = 100
	m.latest_rtt = 100
	m.spaces[0].ack_eliciting_flight = 1
	m.spaces[0].last_ack_eliciting_at = 5000
	timer := recovery_loss_detection_timer(m, 5000)
	testing.expect(t, timer.armed && timer.kind == .Probe && timer.at == 5000 + 1100)
	m.spaces[0].has_loss_at = true
	m.spaces[0].loss_at = 5000 + loss_delay(m)
	timer = recovery_loss_detection_timer(m, 5000)
	testing.expect(t, timer.armed && timer.kind == .Loss && timer.at == 6000)
}

pace_batches :: proc(m: ^Recovery, ready: int, duration: i64) -> (sent, wakes, burst: int) {
	start := m.pacer_at
	now := start

	for now < start + duration {
		at, armed := recovery_pacing_timer(m)
		now = max(at if armed else now, now + 1)
		pacer_refill(m, now)
		wakes += 1
		this := 0

		for m.pacer_tokens >= m.max_datagram_size {
			m.pacer_tokens -= m.max_datagram_size
			m.pacer_blocked = false
			this += 1
		}

		sent += this
		burst = max(burst, this * m.max_datagram_size)
		m.pacer_blocked = true
		m.pacer_need = m.max_datagram_size
		pacer_batch(m, ready)
	}

	return
}

@(test)
pacer_releases_a_batch_per_wake :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.smoothed_rtt = 10 * MICROS
	m.congestion_window = 120000
	m.pacer_tokens = 0
	m.pacer_at = 1000
	m.pacer_blocked = true
	m.pacer_need = m.max_datagram_size
	pacer_batch(m, max(int))

	duration := i64(100 * MICROS)
	sent, wakes, burst := pace_batches(m, max(int), duration)
	testing.expectf(t, burst <= initial_window(m.max_datagram_size), "a burst of %d bytes", burst)
	testing.expectf(t, sent >= 9 * wakes, "%d datagrams over %d wakes", sent, wakes)

	rate := 5 * i64(m.congestion_window) * duration / (4 * m.smoothed_rtt)
	bytes := i64(sent * m.max_datagram_size)
	testing.expectf(t, bytes <= rate + i64(initial_window(m.max_datagram_size)) && bytes >= rate * 95 / 100, "sent %d bytes, rate %d", bytes, rate)
}

@(test)
pacer_does_not_wait_for_a_batch_that_cannot_fill :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.smoothed_rtt = 10 * MICROS
	m.congestion_window = 120000
	m.pacer_tokens = 0
	m.pacer_at = 1000
	m.pacer_blocked = true
	m.pacer_need = m.max_datagram_size
	tail := 3 * m.max_datagram_size
	pacer_batch(m, tail)
	testing.expect_value(t, m.pacer_need, tail)
	at, armed := recovery_pacing_timer(m)
	testing.expect(t, armed)
	testing.expect_value(t, at, i64(1000 + 240))

	m.pacer_tokens = tail
	at, armed = recovery_pacing_timer(m)
	testing.expect(t, armed && at == m.pacer_at, "already in: due now")

	m.pacer_tokens = 0
	m.pacer_need = m.max_datagram_size
	m.bytes_in_flight = m.congestion_window - 2 * m.max_datagram_size
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, 2 * m.max_datagram_size)
}

@(test)
pacer_batch_is_capped_by_the_amplification_limit :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Server)
	m := &h.m
	m.congestion_window = 120000
	m.address_validated = false
	m.path_received = 1000
	m.path_sent = 600
	m.pacer_blocked = true
	m.pacer_need = 1200
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, 2400)

	m.address_validated = true
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, PACER_BATCH * m.max_datagram_size)
}

@(test)
mtu_probe_waits_for_room_and_a_full_bucket :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.smoothed_rtt = 10 * MICROS
	m.congestion_window = 120000
	m.pacer_at = 1000
	m.pacer_tokens = initial_window(m.max_datagram_size) - 1
	testing.expect(t, !recovery_mtu_probe_ready(m, 1000, 30000), "the bucket is not full")
	testing.expect(t, !m.pacer_blocked)
	testing.expect_value(t, m.pacer_need, 0)

	testing.expect(t, recovery_mtu_probe_ready(m, 1000 + 10 * MICROS, 30000))

	m.bytes_in_flight = m.congestion_window - 29999
	testing.expect(t, !recovery_mtu_probe_ready(m, 1000 + 10 * MICROS, 30000))
}

@(test)
packet_order_holds_every_packet_held_by_number :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, recovery_confirm_handshake(m), Recovery_Error.None)
	state := rand.create(20261215)
	context.random_generator = rand.default_random_generator(&state)
	dst: [K_MIN_INITIAL_DATAGRAM]u8
	now: i64 = 0
	full, acked := 0, 0

	for _ in 0 ..< 20000 {
		now += 10

		switch rand.int_max(4) {
		case 0, 1:
			_, e := recovery_emit(m, now, dst[:], {space = .Application, ping = true, probe = true})
			testing.expect(t, e == .None || e == .Capacity)
			full += 1 if e == .Capacity else 0
		case 2:
			sent := m.spaces[2].next_send
			if sent == 0 {
				continue
			}

			parsed: Parsed

			for _ in 0 ..< 1 + rand.int_max(4) {
				top := u64(rand.int_max(int(sent)))
				ack_range_add(&parsed, top - min(top, u64(rand.int_max(3))), top)
			}

			ranges := parsed.ack_ranges[:parsed.ack_n]
			live := m.live_packets
			_, e := recovery_acknowledge_ranges(m, now, .Application, ranges, 0, false, 0, nil)
			testing.expect_value(t, e, Recovery_Error.None)
			acked += 1 if m.live_packets < live else 0
		case 3:
			timer := recovery_loss_detection_timer(m, now)
			if timer.armed && now >= timer.at {
				_, _, e := recovery_on_timeout(m, now, nil)
				testing.expect_value(t, e, Recovery_Error.None)
			}
		}

		if !packet_order_valid(m, 2) {
			testing.expectf(t, false, "%d packets held, order of %d", m.live_packets, m.order_n[2])
			return
		}
	}

	testing.expect(t, full > 0 && acked > 0)
	testing.expect(t, recovery_audit(m))
}

@(test)
alloc_stream_takes_the_lowest_inactive_stream :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	seed := u64(0x2545f4914f6cdd1d)
	next_id := u64(0)
	full := false

	for step in 0 ..< 5_000 {
		seed = seed * 6364136223846793005 + 1442695040888963407
		roll := seed >> 33

		if roll % 3 != 0 {
			expected := -1
			for s, i in h.st {
				if !s.active {
					expected = i
					break
				}
			}
			got := alloc_stream(m, next_id)
			next_id += 4
			full ||= expected < 0
			if !testing.expectf(t, got == expected, "step %d: %d, not %d", step, got, expected) {
				return
			}
		} else if m.live_streams > 0 {
			at := int(roll / 3) % len(h.st)
			for !h.st[at].active {
				at = (at + 1) % len(h.st)
			}
			release_stream(m, &h.st[at])
		}
	}

	testing.expect(t, full, "the table never filled")
}

@(test)
recovery_init_clears_the_active_streams :: proc(t: ^testing.T) {
	h: Unit_Hold
	h.m.stream_active[0] = 0b111
	h.m.stream_active[1] = 1
	unit_boot(t, &h, .Client)
	testing.expect(t, h.m.stream_active == {}, "a stream left active in the mask")
	testing.expect_value(t, alloc_stream(&h.m, 40), 0)
}

@(test)
an_acknowledged_stream_packet_of_an_extension_slot_is_retired :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, recovery_confirm_handshake(m), Recovery_Error.None)
	limits := Recovery_Limits{1000, 1000, 8, 1000, 1000, 8, 0}
	testing.expect_value(t, recovery_configure(m, limits), Recovery_Error.None)
	extension: [2]Recovery_Stream
	m.streams_extension = extension[:]
	dst: [1200]u8

	for id := u64(0); id <= 16; id += 4 {
		req := Recovery_Emit {
			space      = .Application,
			stream     = true,
			stream_id  = id,
			stream_len = 10,
			probe      = true,
		}
		_, e := recovery_emit(m, 10, dst[:], req)
		testing.expect_value(t, e, Recovery_Error.None)
	}

	testing.expect_value(t, find_stream(m, 16), len(h.st))
	testing.expect_value(t, h.ap[4].stream_slot, len(h.st))
	testing.expect_value(t, extension[0].packets, u8(1))
	testing.expect_value(t, extension[0].send_retained, 10)
	_, ae := recovery_acknowledge(m, 20, .Application, 4, 4, 0, false, 0, nil)
	testing.expect_value(t, ae, Recovery_Error.None)
	testing.expect_value(t, extension[0].packets, u8(0))
	testing.expect_value(t, extension[0].send_retained, 0)
	testing.expect_value(t, extension[0].acked, u64(10))
	testing.expect(t, recovery_audit(m))
}
