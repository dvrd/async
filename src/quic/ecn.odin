// Caller-serialized ECN accounting shared by QUIC packet owners. Packet owners
// provide exact newly acknowledged marks before retiring their sent history.

package quic

import "core:net"

ECN_Counts :: struct {
	ect0, ect1, ce: u64,
}

ECN_State :: enum {
	Disabled,
	Testing,
	Capable,
	Failed,
}

ECN_Space :: struct {
	sent, peer:  ECN_Counts,
	largest:     u64,
	has_largest: bool,
}

ECN_Sender :: struct {
	state:  ECN_State,
	spaces: [3]ECN_Space,
}

ECN_Feedback :: struct {
	accepted, congestion, disabled: bool,
}

ECN_MAX_COUNT :: (u64(1) << 62) - 1

ecn_init :: proc(s: ^ECN_Sender, enabled: bool) {
	s^ = {}
	if enabled {
		s.state = .Testing
	}
}

ecn_mark :: proc(s: ^ECN_Sender) -> net.ECN_Codepoint {
	if s != nil && (s.state == .Testing || s.state == .Capable) {
		return .ECT_0
	}

	return .Not_ECT
}

ecn_sent :: proc(s: ^ECN_Sender, space: int, codepoint: net.ECN_Codepoint) {
	if s == nil || space < 0 || space >= 3 {
		return
	}

	ecn_receive(&s.spaces[space].sent, codepoint, true)
}

// Call once per authenticated, nonduplicate QUIC packet, including each packet
// in a coalesced datagram. Unknown/missing ancillary metadata is not Not-ECT.
ecn_receive :: proc(counts: ^ECN_Counts, codepoint: net.ECN_Codepoint, valid: bool) {
	if counts == nil || !valid {
		return
	}

	#partial switch codepoint {
	case .ECT_0:
		counts.ect0 = min(ECN_MAX_COUNT, counts.ect0 + 1)
	case .ECT_1:
		counts.ect1 = min(ECN_MAX_COUNT, counts.ect1 + 1)
	case .CE:
		counts.ce = min(ECN_MAX_COUNT, counts.ce + 1)
	}
}

ecn_fail :: proc(s: ^ECN_Sender) -> ECN_Feedback {s.state = .Failed; return { disabled = true }}

ecn_validate :: proc(
	s: ^ECN_Sender,
	space: int,
	largest: u64,
	newly_acked: ECN_Counts,
	present: bool,
	counts: ECN_Counts,
) -> ECN_Feedback {
	if s == nil || space < 0 || space >= 3 || s.state == .Disabled || s.state == .Failed {
		return {}
	}

	sp := &s.spaces[space]
	// RFC9000 13.4.2.1: reordered ACK frames MUST NOT fail ECN validation.
	if sp.has_largest && largest <= sp.largest {
		return {}
	}

	sp.largest = largest
	sp.has_largest = true
	if !present {
		if newly_acked.ect0 > 0 || newly_acked.ect1 > 0 {
			return ecn_fail(s)
		}

		return {}
	}

	if counts.ect0 > ECN_MAX_COUNT { return ecn_fail(s) }
	if counts.ect1 > ECN_MAX_COUNT { return ecn_fail(s) }
	if counts.ce > ECN_MAX_COUNT { return ecn_fail(s) }
	if counts.ect0 < sp.peer.ect0 { return ecn_fail(s) }
	if counts.ect1 < sp.peer.ect1 { return ecn_fail(s) }
	if counts.ce < sp.peer.ce { return ecn_fail(s) }
	if counts.ect0 > sp.sent.ect0 { return ecn_fail(s) }
	if counts.ect1 > sp.sent.ect1 { return ecn_fail(s) }
	if counts.ce > sp.sent.ect0 + sp.sent.ect1 { return ecn_fail(s) }
	if counts.ect0 + counts.ect1 + counts.ce > sp.sent.ect0 + sp.sent.ect1 { return ecn_fail(s) }

	d0 := counts.ect0 - sp.peer.ect0
	d1 := counts.ect1 - sp.peer.ect1
	dc := counts.ce - sp.peer.ce

	if d0 + dc < newly_acked.ect0 { return ecn_fail(s) }
	if d1 + dc < newly_acked.ect1 { return ecn_fail(s) }
	if d0 + d1 + dc < newly_acked.ect0 + newly_acked.ect1 { return ecn_fail(s) }

	sp.peer = counts
	if newly_acked.ect0 > 0 || newly_acked.ect1 > 0 {
		s.state = .Capable
	}

	return { accepted = true, congestion = dc > 0 }
}

// Per-space cumulative feedback survives migration. A new path must prove ECN
// again; owners exclude prior-path ACKs from this path's validation input.
ecn_reset_path :: proc(s: ^ECN_Sender) {
	if s.state != .Disabled {
		s.state = .Testing
	}
}

// Caller arms a three-PTO probe deadline on a fresh path. Lack of validation
// falls back to unmarked traffic rather than abandoning the connection.
ecn_timeout :: proc(s: ^ECN_Sender) {
	if s.state == .Testing {
		s.state = .Failed
	}
}
