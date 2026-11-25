package http3
import "core:testing"
import ecn "shared:async/quic/ecn"

@(test)
handshake_ecn_auth_unique_counts_and_ack_wire :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, false, true)
	handshake_ecn_receive(&h, 0, 3, {ecn = .CE, ecn_valid = true})
	handshake_ecn_receive(&h, 0, 3, {ecn = .CE, ecn_valid = true})
	handshake_ecn_receive(&h, 1, 3, {ecn = .ECT_0, ecn_valid = true})
	handshake_ecn_receive(&h, 0, 2, {ecn = .ECT_1, ecn_valid = true})
	handshake_ecn_receive(&h, 0, 1, {ecn = .ECT_0, ecn_valid = false})
	testing.expect_value(t, h.received[0], ecn.Counts{ect1 = 1, ce = 1})
	testing.expect_value(t, h.received[1], ecn.Counts{ect0 = 1})
	w := Ack_Window {
		base = 2,
		bits = 3,
		have = true,
	}

	dst: [128]u8
	n := handshake_ecn_write_ack(&h, 0, dst[:], &w)
	testing.expect(t, n > 0 && dst[0] == 3 && live_skip_ack(dst[1:n], true) == n - 1)
	at := n - 3
	expected := [3]u8{0, 1, 1}
	testing.expect_value(t, string(dst[at:n]), string(expected[:]))
	handshake_ecn_init(&h, false, false)
	n = handshake_ecn_write_ack(&h, 0, dst[:], &w)
	testing.expect(t, n > 0 && dst[0] == 2)
}
@(test)
handshake_ecn_exact_sent_ranges_and_fallback :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)

	for pn in 0 ..< 3 {
		handshake_ecn_sent(&h, 0, u64(pn), handshake_ecn_mark(&h, 0))
	}

	// Ranges {0, 0} and {2, 2}.
	both, _, both_valid := handshake_ack_decode({2, 0, 1, 0, 0, 0}, false)
	testing.expect(t, both_valid)
	both.counts = {
		ect0 = 1,
		ce   = 1,
	}
	f := handshake_ecn_ack(&h, 0, both, true)
	testing.expect(t, f.accepted && f.congestion)
	// Older ACK with nonsensical counters is ignored for validation.
	older, _, older_valid := handshake_ack_decode({1, 0, 0, 0}, false)
	testing.expect(t, older_valid)
	older.counts = {
		ce = 999,
	}
	f = handshake_ecn_ack(&h, 0, older, true)
	testing.expect(t, !f.disabled && !f.congestion)
	handshake_ecn_sent(&h, 0, 3, handshake_ecn_mark(&h, 0))
	fresh, _, fresh_valid := handshake_ack_decode({3, 0, 0, 0}, false)
	testing.expect(t, fresh_valid)
	f = handshake_ecn_ack(&h, 0, fresh, false)
	testing.expect(t, f.disabled && handshake_ecn_mark(&h, 0) == .Not_ECT)
}
@(test)
handshake_ecn_history_exhaustion_is_bounded_unmarked :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)

	for pn in 0 ..< HANDSHAKE_ECN_PACKETS {
		handshake_ecn_sent(&h, 1, u64(pn), handshake_ecn_mark(&h, 1))
	}

	testing.expect_value(t, handshake_ecn_mark(&h, 1), .Not_ECT)
	testing.expect_value(t, h.sender.state, .Failed)
}

@(test)
handshake_ecn_three_pto_probe_timeout_is_unmarked :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)
	handshake_ecn_tick(&h, 100, 1000)
	handshake_ecn_tick(&h, 3099, 1000)
	testing.expect_value(t, handshake_ecn_mark(&h, 0), .ECT_0)
	handshake_ecn_tick(&h, 3100, 1000)
	testing.expect_value(t, handshake_ecn_mark(&h, 0), .Not_ECT)
}
