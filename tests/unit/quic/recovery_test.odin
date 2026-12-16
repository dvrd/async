package quic

import "core:math/rand"
import "core:testing"

// Puts the packets a test wrote into a space's table, rather than sent with
// recovery_emit, into the space's order, by number.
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
	testing.expect_value(t, recovery_amplification_budget(m), 0) // overshoot clamps to zero
	m.path_received = max(int)
	m.path_sent = 10
	testing.expect_value(t, recovery_amplification_budget(m), max(int) - 10) // no overflow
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
	// 333 ms and four times its half, 166.5 ms.
	testing.expect_value(t, pto_duration(m, .Initial), (333 + 666) * MICROS)
	testing.expect_value(t, pto_duration(m, .Application), (333 + 666 + 25) * MICROS)
	m.pto_count = 2
	testing.expect_value(t, pto_duration(m, .Initial), 4 * 999 * MICROS)
	testing.expect_value(t, pto_duration(m, .Application), (4 * 999 + 4 * 25) * MICROS)
	m.pto_count = 1000
	testing.expect_value(t, pto_duration(m, .Initial), (999 * MICROS) << 30) // backoff stops at 2^30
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
	testing.expect_value(t, err, Recovery_Error.Invalid_State) // nothing armed
	m.spaces[0].ack_eliciting_flight = 1
	m.spaces[0].last_ack_eliciting_at = 0
	_, _, err = recovery_on_timeout(m, 999 * MICROS - 1, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input) // fired before the timer
	testing.expect_value(t, m.pto_count, 0)
	_, kind, e2 := recovery_on_timeout(m, 999 * MICROS, nil)
	testing.expect(t, e2 == .None && kind == .Probe)
	testing.expect_value(t, m.pto_count, 1)
	_, _, err = recovery_on_timeout(m, 999 * MICROS, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input) // the backed-off probe is later
}

// RFC 9002 section 6.2.4: a PTO must send a probe. With every packet slot of
// the space in flight, the oldest packet gives its slot up for it; with a
// free slot, nothing is retired.
@(test)
pto_frees_a_slot_for_its_probe_only_when_the_space_is_full :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.handshake_confirmed = true
	fill :: proc(m: ^Recovery, n: int) {
		for i in 0 ..< n {
			// Out of order in the table: the oldest is not the first slot.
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
	// Too short a lost_out for the space is refused before anything changes.
	_, _, err = recovery_on_timeout(f, 10_000 * MICROS, lost[:1])
	testing.expect_value(t, err, Recovery_Error.Destination_Undersized)
	testing.expect_value(t, f.pto_count, 0)
	testing.expect_value(t, f.live_packets, len(full.ap))
	n, kind, err = recovery_on_timeout(f, 10_000 * MICROS, lost[:])
	// The oldest packet, numbered 20 - 7, is given up as lost.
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

// RFC 9002 section 6.2.2.1 and Appendix A.8: a client with nothing in flight
// before the handshake is confirmed arms the PTO from the event that set the
// timer. A later look at the timer must not push it back, or it never fires.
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
	// RTT 100, rttvar 50: one PTO is 100 + 4*50 = 300 from the ACK at 100.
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
	// The next one runs from the timeout, backed off: 400 + 2*300.
	testing.expect_value(t, recovery_loss_detection_timer(m, 401 * MICROS).at, 1000 * MICROS)
	testing.expect_value(t, recovery_loss_detection_timer(m, 1000 * MICROS - 1).at, 1000 * MICROS)
	_, _, early = recovery_on_timeout(m, 1000 * MICROS - 1, nil)
	testing.expect_value(t, early, Recovery_Error.Invalid_Input)
	_, kind, fired = recovery_on_timeout(m, 1003 * MICROS, nil)
	testing.expect(t, fired == .None && kind == .Anti_Deadlock_Initial)
	testing.expect_value(t, m.pto_count, 2)
	testing.expect_value(t, recovery_loss_detection_timer(m, 1100 * MICROS).at, (1003 + 4 * 300) * MICROS)
	// Handshake keys rearm it from the latest time the model was handed.
	testing.expect_value(t, recovery_arm_handshake(m), Recovery_Error.None)
	timer := recovery_loss_detection_timer(m, 2000 * MICROS)
	testing.expect(t, timer.kind == .Anti_Deadlock_Handshake && timer.space == .Handshake)
	testing.expect_value(t, timer.at, (1003 + 4 * 300) * MICROS)
	_, kind, fired = recovery_on_timeout(m, (1003 + 4 * 300) * MICROS, nil)
	testing.expect(t, fired == .None && kind == .Anti_Deadlock_Handshake)
	testing.expect_value(t, m.pto_count, 3)
	// The probe and loss kinds still run from their packets.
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
	// No event yet: the timer runs from the query, as before.
	testing.expect_value(t, recovery_loss_detection_timer(m, 100).at, 100 + 999 * MICROS)
	observe_time(m, 250)
	observe_time(m, 200) // the clock never runs backwards
	testing.expect_value(t, m.clock, i64(250))
	testing.expect_value(t, recovery_discard_space(m, .Initial), Recovery_Error.None)
	testing.expect(t, m.has_timer_anchor && m.timer_anchor == 250)
	testing.expect_value(t, recovery_loss_detection_timer(m, 900).at, 250 + 999 * MICROS)
	// A space already discarded is no event.
	observe_time(m, 600)
	testing.expect_value(t, recovery_discard_space(m, .Initial), Recovery_Error.None)
	testing.expect_value(t, m.timer_anchor, i64(250))
	// Neither is arming the handshake twice.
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
	// latest 200, adjusted 160; rttvar (150+60)/4, smoothed (700+160)/8.
	testing.expect_value(t, m.latest_rtt, 200 * U)
	testing.expect_value(t, m.rttvar, i64(52500))
	testing.expect_value(t, m.smoothed_rtt, i64(107500))
	m.handshake_confirmed = true
	update_rtt(m, 500 * U, 1000 * U, 300 * U)
	// The delay is capped at max_ack_delay 25 once confirmed: adjusted 175.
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
	testing.expect_value(t, m.congestion_window, 2400) // never below the minimum window
}

@(test)
ecn_congestion_dates_by_the_largest_packet_number :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	m.spaces[2].path_first = 3
	testing.expect(t, !on_ecn_congestion(m, 100, 2, 2)) // before this path epoch
	testing.expect(t, on_ecn_congestion(m, 100, 2, 3))
	// Until a packet goes out after recovery began, every one was sent before.
	testing.expect(t, m.recovery_first[2] == RECOVERY_FIRST_UNSET)
	testing.expect(t, !on_ecn_congestion(m, 110, 2, 6))
	m.recovery_first[2] = 7 // as recovery_emit sets it
	testing.expect(t, !on_ecn_congestion(m, 110, 2, 6))
	testing.expect(t, on_ecn_congestion(m, 120, 2, 7))
	testing.expect_value(t, m.ecn_congestion_events, 2)
	// A period a loss started is one all the same.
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
	// Another path at the same address, a port-only rebind's, is this one.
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
	testing.expect_value(t, m.congestion_window, 13200) // application-limited
	m.app_limited = false
	m.ssthresh = 12000
	on_packet_acked_cc(m, 10, 13200)
	testing.expect_value(t, m.congestion_window, 13200 + 1200) // one datagram per window
	m.in_recovery = true
	m.recovery_start = 50
	on_packet_acked_cc(m, 40, 1200)
	testing.expect_value(t, m.congestion_window, 14400) // sent during recovery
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
	// (100 + 40 + 25) * 3
	testing.expect_value(t, persistent_duration(m), 495 * MICROS)
	lost := []Recovery_Packet{{sent_at = 10 * MICROS, ack_eliciting = true}, {sent_at = 600 * MICROS, ack_eliciting = true}}
	note_persistent(m, lost[:1])
	testing.expect_value(t, m.congestion_window, 12000) // one packet is not a period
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
	limits := Recovery_Limits{10, 20, 2, 30, 40, 3}
	testing.expect_value(t, recovery_configure(m, limits), Recovery_Error.None)
	testing.expect_value(t, m.max_data, u64(10))
	testing.expect_value(t, m.max_stream_data_recv, u64(40))
	lower := limits
	lower.recv_max_streams = 2
	testing.expect_value(t, recovery_configure(m, lower), Recovery_Error.Protocol)
	testing.expect_value(t, m.max_streams_recv, u64(3)) // a refused change applies nothing
	h.st[0] = {active = true, max_send = 5, recv_max = 50}
	raised := Recovery_Limits{10, 25, 2, 30, 45, 3}
	testing.expect_value(t, recovery_configure(m, raised), Recovery_Error.None)
	testing.expect_value(t, h.st[0].max_send, u64(25))
	testing.expect_value(t, h.st[0].recv_max, u64(50)) // a stream's larger window is kept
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
	testing.expect_value(t, alloc_stream(m, 1 << 40), -1) // every slot is taken
}

@(test)
stream_ownership_by_role :: proc(t: ^testing.T) {
	testing.expect(t, our_bidi(.Client, 0) && !our_bidi(.Client, 1) && !our_bidi(.Client, 2))
	testing.expect(t, peer_bidi(.Client, 1) && !peer_bidi(.Client, 0) && !peer_bidi(.Client, 3))
	testing.expect(t, our_bidi(.Server, 5) && peer_bidi(.Server, 4))
}

// RFC 9002 section 5.1: an ACK frame takes one RTT sample at most, from its
// largest acknowledged packet, and only when that packet is newly
// acknowledged and some packet the frame newly acknowledges is ack-eliciting.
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
	// Two ranges: the lower one's top packet (1) must not take a sample of its own.
	h: Unit_Hold
	boot(t, &h, true)
	ranges := [][2]u64{{3, 4}, {0, 1}}
	_, err := recovery_acknowledge_ranges(&h.m, 100 * MICROS, .Initial, ranges, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect(t, h.m.has_first_rtt)
	testing.expect_value(t, h.m.latest_rtt, 50 * MICROS)
	testing.expect_value(t, h.m.min_rtt, 50 * MICROS)
	testing.expect_value(t, h.m.smoothed_rtt, 50 * MICROS)
	// Packet 2, sent long before 4, is lost by time.
	testing.expect_value(t, h.m.live_packets, 0)

	// The largest packet is not ack-eliciting, but a lower range newly acknowledges one.
	mixed: Unit_Hold
	boot(t, &mixed, false)
	_, err = recovery_acknowledge_ranges(&mixed.m, 100 * MICROS, .Initial, ranges, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect(t, mixed.m.has_first_rtt)
	testing.expect_value(t, mixed.m.latest_rtt, 50 * MICROS)

	// A repeat whose largest was already acknowledged takes no sample, though
	// it newly acknowledges an ack-eliciting packet lower down.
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
	// The ranges come as a frame lists them: descending and disjoint.
	rising := [][2]u64{{0, 1}, {3, 4}}
	_, err = recovery_acknowledge_ranges(&again.m, 400, .Initial, rising, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
	overlapping := [][2]u64{{3, 4}, {1, 3}}
	_, err = recovery_acknowledge_ranges(&again.m, 400, .Initial, overlapping, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.Invalid_Input)
}

// RFC 9002 section 6.2.1 resets the PTO backoff when an acknowledgment is
// received, and Appendix A.7 leaves OnAckReceived before that reset when the
// frame newly acknowledges nothing. A peer repeating an old ACK must not hold
// this endpoint at the base PTO.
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
	// Packet 0 was acknowledged long ago; this ACK repeats it.
	_, err := recovery_acknowledge(m, 20, .Initial, 0, 0, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.pto_count, 3)
	_, err = recovery_acknowledge(m, 30, .Initial, 0, 1, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, m.pto_count, 0)
}

// RFC 9002 section 6.2.2.1: a server at the anti-amplification limit arms no
// PTO, since a probe could not be sent anyway; the timer comes back when the
// client's next datagram raises the budget.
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
	// A loss deadline is not a send, so the limit does not hold it back.
	m.path_received = 1200
	m.spaces[0].has_loss_at = true
	m.spaces[0].loss_at = 40
	timer = recovery_loss_detection_timer(m, 20)
	testing.expect(t, timer.armed && timer.kind == .Loss && timer.at == 40)
}

// Eight 1-RTT packets 200 ms apart with an established RTT of 100 ms.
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

// RFC 9002 section 7.6.2: persistent congestion needs two lost ack-eliciting
// packets more than the persistent-congestion duration apart with none of
// the packets sent between them acknowledged. Packet 3, acknowledged in the
// same frame that declares 0-2 and 4-6 lost, splits them into two runs of
// 400 ms, each shorter than the duration of 669 ms.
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
	testing.expect_value(t, h.m.congestion_window, 6000) // halved, not collapsed

	// Without the acknowledgment of packet 3, 0-6 span 1200 ms.
	whole: Unit_Hold
	persistent_boot(t, &whole)
	only := [][2]u64{{7, 7}}
	n, err = recovery_acknowledge_ranges(&whole.m, 1420 * MICROS, .Application, only, 0, false, 0, lost[:])
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, n, 7)
	// Collapsed to the minimum, then grown by packet 7, sent after the period.
	testing.expect_value(t, whole.m.congestion_window, 2400 + 1200)

	// An acknowledgment in an earlier frame splits the runs just the same.
	// With a 1 s RTT estimate the ACK of packet 2 at 420 declares nothing lost.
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
	// 0-1 and 3-6 span 200 and 600 ms; the duration is now 771.75 ms.
	testing.expect_value(t, persistent_duration(&earlier.m), i64(771750))
	testing.expect_value(t, earlier.m.congestion_window, 6600)
}

// RFC 9002 section 7.6.2: only ack-eliciting packets count as the two ends
// of a persistent-congestion period.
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

// RFC 9002 section 5.2: "Endpoints SHOULD set the min_rtt to the newest RTT
// sample after persistent congestion is established."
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

	// Without persistent congestion min_rtt keeps its lowest sample.
	kept: Unit_Hold
	persistent_boot(t, &kept)
	kept.m.min_rtt = 15 * MICROS
	split := [][2]u64{{7, 7}, {3, 3}}
	_, err = recovery_acknowledge_ranges(&kept.m, 1420 * MICROS, .Application, split, 0, false, 0, nil)
	testing.expect_value(t, err, Recovery_Error.None)
	testing.expect_value(t, kept.m.min_rtt, 15 * MICROS)
}

// An ACK that arrives "before" the packet it acknowledges was sent would give
// a negative RTT; such a sample is dropped and the estimate left as it was.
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

// RFC 9002 section 7.7: the pacer refills at N = 5/4 times the congestion
// window per smoothed RTT and holds at most the initial window.
@(test)
pacer_refills_at_five_quarters_of_the_window_per_rtt :: proc(t: ^testing.T) {
	h: Unit_Hold
	unit_boot(t, &h, .Client)
	m := &h.m
	testing.expect_value(t, m.pacer_tokens, 12000) // a fresh sender has one initial window
	pacer_refill(m, 300)
	testing.expect(t, m.pacer_at == 300 && m.pacer_tokens == 12000)
	m.smoothed_rtt = 100
	m.pacer_tokens = 0
	pacer_refill(m, 310)
	testing.expect_value(t, m.pacer_tokens, 10 * 5 * 12000 / 400)
	testing.expect_value(t, m.pacer_at, i64(310))
	pacer_refill(m, 310)
	testing.expect_value(t, m.pacer_tokens, 1500)
	pacer_refill(m, 300) // time never runs back
	testing.expect(t, m.pacer_tokens == 1500 && m.pacer_at == 310)
	pacer_refill(m, 410)
	testing.expect_value(t, m.pacer_tokens, 12000) // an RTT refills it
	// A large window refills fast, but the bucket stays one initial window.
	m.congestion_window = 120000
	m.pacer_tokens = 0
	pacer_refill(m, 460)
	testing.expect_value(t, m.pacer_tokens, 12000)
	// A slow rate is not lost to rounding: the time keeps adding up.
	m.congestion_window = 2400
	m.smoothed_rtt = 100000
	m.pacer_tokens = 0
	m.pacer_at = 0
	pacer_refill(m, 1)
	testing.expect(t, m.pacer_tokens == 0 && m.pacer_at == 0)
	pacer_refill(m, 40)
	testing.expect(t, m.pacer_tokens == 1 && m.pacer_at == 40)

	// The timer is armed only while a packet waits, for one datagram's tokens.
	m.congestion_window = 12000
	m.smoothed_rtt = 100
	m.pacer_tokens = 0
	m.pacer_at = 1000
	_, armed := recovery_pacing_timer(m)
	testing.expect(t, !armed)
	m.pacer_blocked = true
	at: i64
	at, armed = recovery_pacing_timer(m)
	// 1200 * 4 * 100 / (5 * 12000) = 8 ms.
	testing.expect(t, armed && at == 1008)
	m.pacer_tokens = 1200
	at, armed = recovery_pacing_timer(m)
	testing.expect(t, armed && at == 1000)
	m.closed = true
	_, armed = recovery_pacing_timer(m)
	testing.expect(t, !armed)
}

// The model counts microseconds: a LAN round trip of 100 us is a sample of
// 100, where whole milliseconds read it as 0.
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
	// Appendix A.7 from there: rttvar (3 * 50 + 20) / 4, smoothed (7 * 100 + 120) / 8.
	update_rtt(m, 1120, 0, 1000)
	testing.expect_value(t, m.latest_rtt, i64(120))
	testing.expect_value(t, m.rttvar, i64(42))
	testing.expect_value(t, m.smoothed_rtt, i64(102))
	testing.expect_value(t, m.min_rtt, i64(100))
	// A peer's ACK delay of 30 us travels as 3 units of 8 us and comes off
	// the next sample: 130 - 24 = 106, so rttvar (3 * 42 + 4) / 4.
	delay := ack_delay_micros(ack_delay_field(30), K_ACK_DELAY_EXPONENT)
	testing.expect_value(t, delay, i64(24))
	update_rtt(m, 2130, delay, 2000)
	testing.expect_value(t, m.latest_rtt, i64(130))
	testing.expect_value(t, m.rttvar, i64(32))
	testing.expect_value(t, m.smoothed_rtt, i64((7 * 102 + 106) / 8))
}

// At a 100 us RTT the pacer sends 5/4 of the window per 100 us: 1.5 MB in a
// millisecond for a 120000-byte window, in bursts of at most one initial window.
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

	// A datagram waits under a microsecond for its tokens: 1200 * 4 * 100 / (5 * 120000).
	m.pacer_tokens = 0
	m.pacer_blocked = true
	at, armed := recovery_pacing_timer(m)
	testing.expect(t, armed && at == m.pacer_at + 1)
}

// PTO and loss timers at a 100 us RTT: the variation and the loss delay are
// held to the 1 ms timer granularity, and the peer's max_ack_delay is added in
// microseconds.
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

// Paces a sender with ready bytes always waiting for duration microseconds,
// waking only at the pacing timer (at least a microsecond apart): returns the
// datagrams sent, the wakes, and the largest burst one wake sent.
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

// A paced sender with more than a batch ready wakes once per PACER_BATCH
// datagrams, never sends more than the bucket in one burst, and keeps the
// pacing rate of 5/4 of the window per RTT.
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

// Fewer bytes ready than a batch are waited for alone: three datagrams of a
// response's tail go once three datagrams of tokens are in, not ten; and with
// those tokens already in, at once.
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
	// 3600 bytes at 5/4 * 120000 bytes per 10 ms: 240 us.
	testing.expect(t, armed)
	testing.expect_value(t, at, i64(1000 + 240))

	m.pacer_tokens = tail
	at, armed = recovery_pacing_timer(m)
	testing.expect(t, armed && at == m.pacer_at, "already in: due now")

	// Nor a batch larger than the window leaves room for.
	m.pacer_tokens = 0
	m.pacer_need = m.max_datagram_size
	m.bytes_in_flight = m.congestion_window - 2 * m.max_datagram_size
	pacer_batch(m, max(int))
	testing.expect_value(t, m.pacer_need, 2 * m.max_datagram_size)
}

// Before its address is validated, a server waits for no larger batch than
// the anti-amplification limit lets it send: three times what it received
// less what it sent.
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

// A path MTU probe waits for the congestion window to have room for it and
// for a full bucket, a pause of the sender's; then it may go however large
// it is. Asking changes nothing the pacer holds: other packets never wait
// for a probe's tokens.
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

	// A pause refills it: a probe larger than the bucket may go.
	testing.expect(t, recovery_mtu_probe_ready(m, 1000 + 10 * MICROS, 30000))

	// A window without room for the probe holds it.
	m.bytes_in_flight = m.congestion_window - 29999
	testing.expect(t, !recovery_mtu_probe_ready(m, 1000 + 10 * MICROS, 30000))
}

// A space's order holds exactly the packets the model holds, by number,
// through random sends, acknowledgments of one to four ranges, losses and
// probes.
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

			// One to four ranges, as an ACK frame lists them.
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

// alloc_stream takes the lowest inactive stream, as a scan of the streams
// finds it (stream_active), through a random run of allocations and
// releases; a full table refuses.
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

// recovery_init leaves no stream active, in the streams or in their mask
// (stream_active), whatever the memory held: the first take is the first
// stream.
@(test)
recovery_init_clears_the_active_streams :: proc(t: ^testing.T) {
	h: Unit_Hold
	h.m.stream_active[0] = 0b111
	h.m.stream_active[1] = 1
	unit_boot(t, &h, .Client)
	testing.expect(t, h.m.stream_active == {}, "a stream left active in the mask")
	testing.expect_value(t, alloc_stream(&h.m, 40), 0)
}
