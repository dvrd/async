package quic
import "core:testing"

@(test)
receiver_counts_only_known_marks :: proc(t: ^testing.T) {
	c: ECN_Counts
	ecn_receive(&c, .ECT_0, true)
	ecn_receive(&c, .ECT_1, true)
	ecn_receive(&c, .CE, true)
	ecn_receive(&c, .CE, false)
	ecn_receive(&c, .Not_ECT, true)
	testing.expect_value(t, c, ECN_Counts{1, 1, 1})
}

@(test)
validated_ce_and_duplicate_ack :: proc(t: ^testing.T) {
	s: ECN_Sender
	ecn_init(&s, true)
	ecn_sent(&s, 2, .ECT_0)
	ecn_sent(&s, 2, .ECT_0)
	f := ecn_validate(&s, 2, 1, {ect0 = 2}, true, {ect0 = 1, ce = 1})
	testing.expect(t, f.accepted && f.congestion && s.state == .Capable)
	f = ecn_validate(&s, 2, 1, {}, true, {ce = 999})
	testing.expect(t, !f.disabled && !f.congestion && s.state == .Capable)
	ecn_sent(&s, 2, .ECT_0)
	f = ecn_validate(&s, 2, 2, {ect0 = 1}, true, {ect0 = 2, ce = 1})
	testing.expect(t, f.accepted && !f.congestion)
}

@(test)
bleach_remark_missing_and_invalid_counters_fall_back :: proc(t: ^testing.T) {
	for counts, i in ([]ECN_Counts{{}, {ect1 = 1}, {ect0 = 2}, {ce = 2}}) {
		s: ECN_Sender
		ecn_init(&s, true)
		ecn_sent(&s, 2, .ECT_0)
		f := ecn_validate(&s, 2, 1, {ect0 = 1}, i != 0, counts)
		testing.expect(t, f.disabled && ecn_mark(&s) == .Not_ECT)
	}
	s: ECN_Sender
	ecn_init(&s, true)
	ecn_sent(&s, 0, .ECT_0)
	testing.expect(t, ecn_validate(&s, 0, 1, {ect0 = 1}, true, {ect0 = 1}).accepted)
	ecn_sent(&s, 0, .ECT_0)
	testing.expect(t, ecn_validate(&s, 0, 2, {ect0 = 1}, true, {}).disabled)
}

@(test)
lost_ack_can_increase_feedback_more_than_newly_acked :: proc(t: ^testing.T) {
	s: ECN_Sender
	ecn_init(&s, true)
	for _ in 0 ..< 5 {ecn_sent(&s, 2, .ECT_0)}
	f := ecn_validate(&s, 2, 4, {ect0 = 1}, true, {ect0 = 5})
	testing.expect(t, f.accepted && !f.disabled)
	ecn_sent(&s, 0, .ECT_0)
	testing.expect(t, ecn_validate(&s, 0, 0, {ect0 = 1}, true, {ect0 = 1}).accepted)
	ecn_reset_path(&s)
	testing.expect_value(t, s.state, .Testing)
	ecn_timeout(&s)
	testing.expect_value(t, ecn_mark(&s), .Not_ECT)
}

@(test)
ect1_and_per_space_validation_do_not_cross_credit :: proc(t: ^testing.T) {
	s: ECN_Sender
	ecn_init(&s, true)
	ecn_sent(&s, 1, .ECT_1)
	testing.expect(t, ecn_validate(&s, 1, 0, {ect1 = 1}, true, {ce = 1}).congestion)
	ecn_sent(&s, 2, .ECT_0)
	testing.expect(t, ecn_validate(&s, 2, 0, {ect0 = 1}, true, {ce = 1}).congestion)
	ecn_sent(&s, 2, .ECT_0)
	testing.expect(t, ecn_validate(&s, 2, 1, {ect0 = 1}, true, {ect1 = 1, ce = 1}).disabled)
}

@(test)
unmarked_acks_do_not_establish_capability_and_disabled_is_inert :: proc(t: ^testing.T) {
	s: ECN_Sender
	ecn_init(&s, true)
	ecn_sent(&s, 2, .Not_ECT)
	testing.expect(t, !ecn_validate(&s, 2, 0, {}, false, {}).disabled && s.state == .Testing)
	ecn_timeout(&s)
	testing.expect(t, !ecn_validate(&s, 2, 1, {}, true, {}).accepted)
	ecn_init(&s, false)
	testing.expect_value(t, ecn_mark(&s), .Not_ECT)
	ecn_reset_path(&s)
	testing.expect_value(t, s.state, .Disabled)
}

// ecn_ack walks the acknowledged packets for their ECN marks only when
// ecn_validate reads them (ecn_validate_counts): for a sender that does not
// validate, and for an ACK no newer than the last, validation gives nothing
// and changes nothing whatever the counts it is given.
@(test)
ecn_validate_reads_counts_only_when_it_says :: proc(t: ^testing.T) {
	newly := ECN_Counts{ ect0 = 3, ect1 = 0, ce = 1 }
	for state in ECN_State {
		for has_largest in ([]bool{false, true}) {
			for largest in ([]u64{5, 10, 15}) {
				s: ECN_Sender
				s.state = state
				s.spaces[2].has_largest = has_largest
				s.spaces[2].largest = 10
				s.spaces[2].sent = { ect0 = 100 }
				reads := ecn_validate_counts(&s, 2, largest)
				expected := state != .Disabled && state != .Failed && (!has_largest || largest > 10)
				testing.expectf(t, reads == expected, "%v %v %d: %v", state, has_largest, largest, reads)
				if !reads {
					before := s
					feedback := ecn_validate(&s, 2, largest, newly, true, { ect0 = 3, ce = 1 })
					testing.expect(t, feedback == {}, "feedback without counts read")
					testing.expect(t, s == before, "a change without counts read")
				}
			}
		}
	}
}
