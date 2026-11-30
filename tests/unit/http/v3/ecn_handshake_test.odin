package http3
import "core:testing"
import "shared:async/quic/conn"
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

// The connection that adopts the handshake numbers the Handshake space on
// from where the handshake stopped, and the peer's ACKs there count every
// packet of the space: it takes over what the handshake sent and received, so
// a late Handshake ACK that reports the handshake's packets is accepted. It
// failed validation before (counts above what the connection had sent), and
// a connection marked by a relay then ignored the CE marks that followed.
@(test)
handshake_ecn_adopt_carries_the_handshake_spaces :: proc(t: ^testing.T) {
	h: Handshake_ECN
	handshake_ecn_init(&h, true, true)
	for pn in 0 ..< 3 {
		handshake_ecn_sent(&h, 1, u64(pn), handshake_ecn_mark(&h, 1))
	}
	handshake_ecn_sent(&h, 0, 0, handshake_ecn_mark(&h, 0))
	handshake_ecn_receive(&h, 1, 0, {ecn = .ECT_0, ecn_valid = true})
	handshake_ecn_receive(&h, 1, 1, {ecn = .CE, ecn_valid = true})

	transport := new(conn.Connection)
	defer free(transport)
	conn.ecn_enable(transport, true, 0)
	handshake_ecn_adopt(&h, transport)
	testing.expect_value(t, transport.ecn.sender.spaces[0].sent, ecn.Counts{ect0 = 1})
	testing.expect_value(t, transport.ecn.sender.spaces[1].sent, ecn.Counts{ect0 = 3})
	testing.expect_value(t, transport.ecn.received[1], ecn.Counts{ect0 = 1, ce = 1})
	testing.expect(t, transport.ecn.receive_valid[1], "the adopted Handshake ACKs carry ECN counts")
	testing.expect(t, !transport.ecn.receive_valid[2], "the application space starts empty")
	testing.expect_value(t, transport.ecn.sender.state, ecn.State.Testing)

	// The connection sends one Handshake packet of its own, then reads a
	// Handshake ACK of the handshake's first two packets: two ECT(0) counted.
	ecn.sent(&transport.ecn.sender, 1, .ECT_0)
	f := ecn.validate(&transport.ecn.sender, 1, 1, {}, true, {ect0 = 2})
	testing.expect(t, f.accepted && !f.disabled, "the late Handshake ACK is valid")
	testing.expect_value(t, transport.ecn.sender.state, ecn.State.Testing)

	// Without the handshake's accounting the same ACK reports more packets
	// than the connection sent.
	fresh := new(conn.Connection)
	defer free(fresh)
	conn.ecn_enable(fresh, true, 0)
	ecn.sent(&fresh.ecn.sender, 1, .ECT_0)
	f = ecn.validate(&fresh.ecn.sender, 1, 1, {}, true, {ect0 = 2})
	testing.expect(t, f.disabled, "a connection that starts the space over fails it")
}
