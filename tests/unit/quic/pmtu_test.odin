package quic

import "core:testing"

pmtu_test_connection :: proc() -> ^Connection {
	c := new(Connection)
	c.role = .Server
	pmtu_set(c, K_MIN_INITIAL_DATAGRAM)
	return c
}

// A probe in flight of size, packet number pn.
pmtu_test_probe :: proc(c: ^Connection, size: int, pn: u64) {
	c.pmtu.probe = size
	c.pmtu.probe_pn = pn
}

// The search tries the ceiling first, then halves the range between the
// largest size proven and the smallest refused, and stops once that range is
// narrower than PMTU_STEP.
@(test)
pmtu_search_halves_toward_the_ceiling :: proc(t: ^testing.T) {
	c := pmtu_test_connection()
	defer free(c)
	pmtu_configure(c, 65527)
	testing.expect_value(t, c.pmtu.ceiling, CONNECTION_MAX_DATAGRAM)
	testing.expect_value(t, pmtu_next(c), CONNECTION_MAX_DATAGRAM)

	// The ceiling is lost PMTU_MAX_PROBES times: it is above the path's MTU.
	for _ in 0 ..< PMTU_MAX_PROBES {
		size := pmtu_next(c)
		testing.expect_value(t, size, CONNECTION_MAX_DATAGRAM)
		pmtu_test_probe(c, size, 1)
		pmtu_lost(c)
	}

	testing.expect_value(t, c.pmtu.high, CONNECTION_MAX_DATAGRAM)
	middle := (K_MIN_INITIAL_DATAGRAM + CONNECTION_MAX_DATAGRAM) / 2
	testing.expect_value(t, pmtu_next(c), middle)

	// An acknowledged probe raises max_datagram, in the connection and its
	// recovery model, and the search goes on above it.
	pmtu_test_probe(c, middle, 7)
	testing.expect_value(t, pmtu_next(c), 0)
	parsed := Parsed {
		ack_n = 1,
	}
	parsed.ack_ranges[0] = {5, 9}
	pmtu_ack(c, &parsed)
	testing.expect_value(t, c.max_datagram, middle)
	testing.expect_value(t, c.model.max_datagram_size, middle)
	testing.expect_value(t, pmtu_next(c), (middle + CONNECTION_MAX_DATAGRAM) / 2)

	for {
		size := pmtu_next(c)

		if size == 0 {
			break
		}

		pmtu_test_probe(c, size, 20)
		parsed.ack_ranges[0] = {5, 9}
		pmtu_ack(c, &parsed)
		testing.expect(t, c.pmtu.probe != 0, "an acknowledgment of another packet proves nothing")
		parsed.ack_ranges[0] = {20, 20}
		pmtu_ack(c, &parsed)
	}

	testing.expect(t, CONNECTION_MAX_DATAGRAM - c.max_datagram <= PMTU_STEP)
}

// No search runs before the handshake is confirmed, nor when the peer allows
// no more than the floor; a path change goes back to the floor and searches
// again.
@(test)
pmtu_search_waits_for_room_and_restarts_on_a_new_path :: proc(t: ^testing.T) {
	c := pmtu_test_connection()
	defer free(c)
	pmtu_configure(c, K_MIN_INITIAL_DATAGRAM)
	testing.expect(t, !c.pmtu.enabled)
	testing.expect_value(t, pmtu_next(c), 0)

	pmtu_configure(c, 1500)
	c.role = .Client
	testing.expect_value(t, pmtu_next(c), 0)
	c.seen_done = true
	testing.expect_value(t, pmtu_next(c), 1500)

	pmtu_set(c, 1500)
	pmtu_reset(c)
	testing.expect_value(t, c.max_datagram, K_MIN_INITIAL_DATAGRAM)
	testing.expect_value(t, pmtu_next(c), 1500)
}

// A probe that left the recovery model without an acknowledgment was lost.
@(test)
pmtu_settle_counts_a_probe_gone_unacknowledged :: proc(t: ^testing.T) {
	c := pmtu_test_connection()
	defer free(c)
	pmtu_configure(c, 1500)
	pmtu_test_probe(c, 1500, 3)
	packets: [1]Recovery_Packet
	c.model.packets[2] = packets[:]
	c.model.packets[2][0] = {active = true, number = 3, mtu_probe = true}
	order_injected(&c.model, 2)
	pmtu_settle(c)
	testing.expect_value(t, c.pmtu.probe, 1500)
	c.model.packets[2][0] = {}
	order_injected(&c.model, 2)
	pmtu_settle(c)
	testing.expect_value(t, c.pmtu.probe, 0)
	testing.expect_value(t, c.pmtu.lost, 1)
}

// A path that stops carrying the size reached falls back to the floor, and
// the search starts again below that size: when the socket refuses a
// datagram (pmtu_too_large), and when PMTU_BLACK_HOLE_LOSSES datagrams above
// the floor are lost with none acknowledged (pmtu_black_hole).
@(test)
pmtu_falls_back_when_the_path_shrinks :: proc(t: ^testing.T) {
	c := pmtu_test_connection()
	defer free(c)
	pmtu_configure(c, 65527)
	pmtu_set(c, CONNECTION_MAX_DATAGRAM)
	pmtu_test_probe(c, CONNECTION_MAX_DATAGRAM, 9)

	pmtu_too_large(c, 3000)
	testing.expect_value(t, c.max_datagram, K_MIN_INITIAL_DATAGRAM)
	testing.expect_value(t, c.model.max_datagram_size, K_MIN_INITIAL_DATAGRAM)
	testing.expect_value(t, c.pmtu.high, 3000)
	testing.expect_value(t, c.pmtu.probe, 0)
	testing.expect_value(t, pmtu_next(c), (K_MIN_INITIAL_DATAGRAM + 3000) / 2)

	// The floor itself is never taken as too large.
	pmtu_too_large(c, K_MIN_INITIAL_DATAGRAM)
	testing.expect_value(t, c.pmtu.high, 3000)

	pmtu_set(c, 2000)
	c.model.oversize_lost = PMTU_BLACK_HOLE_LOSSES - 1
	pmtu_black_hole(c)
	testing.expect_value(t, c.max_datagram, 2000)
	c.model.oversize_lost += 1
	pmtu_black_hole(c)
	testing.expect_value(t, c.max_datagram, K_MIN_INITIAL_DATAGRAM)
	testing.expect_value(t, c.pmtu.high, 2000)
	testing.expect_value(t, c.model.oversize_lost, 0)

	pmtu_set(c, 2000)
	c.model.pto_count = PMTU_BLACK_HOLE_LOSSES
	pmtu_black_hole(c)
	testing.expect_value(t, c.max_datagram, K_MIN_INITIAL_DATAGRAM)
}

// The search may reach the largest UDP payload there is (RFC 9000 section
// 18.2): a peer that takes 65527 bytes is probed at 65527, and a peer that
// advertises more is held to it. On a path that carries large datagrams,
// such as loopback, a response then leaves in a datagram or two, not one per
// few kilobytes.
@(test)
pmtu_search_reaches_the_largest_udp_payload :: proc(t: ^testing.T) {
	c := pmtu_test_connection()
	defer free(c)
	pmtu_configure(c, 65527)
	testing.expect_value(t, c.pmtu.ceiling, 65527)
	testing.expect_value(t, pmtu_next(c), 65527)

	pmtu_configure(c, 1 << 62)
	testing.expect_value(t, c.pmtu.ceiling, 65527)
}

// A max_datagram above what the peer takes comes down to its
// max_udp_payload_size; pmtu_cap holds datagrams and the search to a size,
// and forgets a larger probe in flight.
@(test)
pmtu_holds_datagrams_to_the_peer_and_to_a_cap :: proc(t: ^testing.T) {
	c := pmtu_test_connection()
	defer free(c)
	pmtu_set(c, 3000)
	pmtu_configure(c, 1500)
	testing.expect_value(t, c.max_datagram, 1500)
	testing.expect_value(t, c.model.max_datagram_size, 1500)
	testing.expect(t, !c.pmtu.enabled)

	pmtu_configure(c, 65527)
	pmtu_set(c, 8000)
	pmtu_test_probe(c, 9000, 4)
	pmtu_cap(c, 4096)
	testing.expect_value(t, c.max_datagram, 4096)
	testing.expect_value(t, c.pmtu.ceiling, 4096)
	testing.expect_value(t, c.pmtu.probe, 0)
	testing.expect_value(t, pmtu_next(c), 0)
}

// A probe the socket refuses as larger than the path carries marks its size
// too large at once, not after PMTU_MAX_PROBES losses; with no probe in
// flight a refusal changes nothing.
@(test)
pmtu_refused_probe_is_too_large_at_once :: proc(t: ^testing.T) {
	c := pmtu_test_connection()
	defer free(c)
	pmtu_configure(c, 65527)
	pmtu_test_probe(c, 65527, 3)
	pmtu_refused(c, 65527)
	testing.expect_value(t, c.pmtu.high, 65527)
	testing.expect_value(t, c.pmtu.probe, 0)
	testing.expect_value(t, pmtu_next(c), (K_MIN_INITIAL_DATAGRAM + 65527) / 2)

	pmtu_refused(c, 2000)
	testing.expect_value(t, c.pmtu.high, 65527)
}
