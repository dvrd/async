package quic

// Datagram packetization layer path MTU discovery (RFC 8899, RFC 9000
// section 14.3). A connection starts at K_MIN_INITIAL_DATAGRAM. Once its
// handshake is confirmed it sends probes: a PING padded to the size tried,
// which only an acknowledgment proves. An acknowledged probe raises
// max_datagram to its size; a size lost PMTU_MAX_PROBES times in a row is
// above the path's MTU. The search halves the range between the largest size
// proven and the smallest one refused, starting with the ceiling: the peer's
// max_udp_payload_size, capped at CONNECTION_MAX_DATAGRAM. The loss of a
// probe is not a congestion signal (RFC 8899 section 3), and a probe the
// socket refuses (a size above the interface's MTU) is taken as lost. A path
// that stops carrying the size reached falls back to the floor
// (pmtu_too_large, pmtu_black_hole). A probe goes only when the congestion
// window has room for it and the pacer's bucket is full
// (recovery_mtu_probe_ready): under a bulk send that never pauses, the
// search moves on only in the sender's pauses.
PMTU_MAX_PROBES :: 3
// Datagrams above K_MIN_INITIAL_DATAGRAM lost with none of them acknowledged
// that take the path for a black hole: it no longer carries max_datagram
// (RFC 8899 section 4.3).
PMTU_BLACK_HOLE_LOSSES :: 3
// The search ends once the range is this narrow.
PMTU_STEP :: 32

Path_MTU :: struct {
	enabled:  bool,
	// The largest size worth trying, and the smallest one known too large
	// (ceiling + 1 while none is).
	ceiling:  int,
	high:     int,
	// The size and packet number of the probe in flight; zero size while
	// none is.
	probe:    int,
	probe_pn: u64,
	// Losses in a row at the size probed.
	lost:     int,
}

// Starts the search toward the peer's max_udp_payload_size. Call once its
// transport parameters are known; a peer that sent none allows 65527.
pmtu_configure :: proc(c: ^Connection, peer_max_udp_payload: u64) {
	ceiling := int(min(peer_max_udp_payload, u64(CONNECTION_MAX_DATAGRAM)))
	ceiling = max(ceiling, K_MIN_INITIAL_DATAGRAM)
	c.pmtu = {
		enabled = ceiling > c.max_datagram,
		ceiling = ceiling,
		high    = ceiling + 1,
	}

	// A configured max_datagram above what the peer takes comes down to it.
	pmtu_cap(c, ceiling)
}

// Holds the connection's datagrams to size bytes: max_datagram and the
// search's ceiling come down to it, and a larger probe in flight is
// forgotten. For the peer's max_udp_payload_size, and for a sender that can
// hold no larger datagram (exchange_udp, UDP_HOLD_BYTES).
pmtu_cap :: proc(c: ^Connection, size: int) {
	assert(size >= K_MIN_INITIAL_DATAGRAM)
	p := &c.pmtu

	if c.max_datagram > size {
		pmtu_set(c, size)
	}

	if p.ceiling > size {
		p.ceiling = size
		p.high = min(p.high, size + 1)
	}

	if p.probe > size {
		p.probe = 0
	}

	p.enabled = p.enabled && p.ceiling > c.max_datagram
}

// Back to the floor after the path changed: what the old path carried says
// nothing of the new one. The search starts again.
pmtu_reset :: proc(c: ^Connection) {
	if c.pmtu.ceiling == 0 {
		return
	}

	pmtu_set(c, K_MIN_INITIAL_DATAGRAM)
	pmtu_configure(c, u64(c.pmtu.ceiling))
}

pmtu_set :: proc(c: ^Connection, size: int) {
	assert(size >= K_MIN_INITIAL_DATAGRAM && size <= CONNECTION_MAX_DATAGRAM)
	c.max_datagram = size
	c.model.max_datagram_size = size
}

// The size to probe next, or zero when no probe is due.
pmtu_next :: proc(c: ^Connection) -> int {
	p := &c.pmtu

	if !p.enabled || p.probe != 0 || !connection_confirmed(c) {
		return 0
	}

	low := c.max_datagram

	if p.high - low <= PMTU_STEP {
		return 0
	}

	if p.high == p.ceiling + 1 {
		return p.ceiling
	}

	return (low + p.high) / 2
}

// Sends the next probe when one is due. sent is false when none is, or when
// the congestion window or the pacer has no room for it now
// (recovery_mtu_probe_ready).
pmtu_send :: proc(
	c: ^Connection,
	now: i64,
	dst: []u8,
) -> (
	n: int,
	e: Connection_Error,
	sent: bool,
) {
	pmtu_settle(c)
	size := pmtu_next(c)

	if size == 0 || len(dst) < size {
		return 0, .None, false
	}

	// A probe is never larger than the congestion window has room for: while
	// the window is small the search steps up through the sizes it allows,
	// and goes on as it grows.
	if room := c.model.congestion_window - c.model.bytes_in_flight; room < size {
		if room - c.max_datagram <= PMTU_STEP {
			return 0, .None, false
		}

		size = room
	}

	if !recovery_mtu_probe_ready(&c.model, now, size) {
		recovery_mtu_probe_wait(&c.model)
		return 0, .None, false
	}

	pn := c.model.spaces[2].next_send
	floor := c.max_datagram
	pmtu_set(c, size)
	probe := Recovery_Emit {
		space     = .Application,
		ping      = true,
		bytes     = size,
		mtu_probe = true,
	}

	// A PING, padded to size (seal_and_emit pads to probe.bytes).
	ping := [1]u8{ 0x01 }
	n, e = seal_and_emit(c, now, dst, probe, ping[:], 0)
	pmtu_set(c, floor)

	if e == .Congestion {
		return 0, .None, false
	}

	if e != .None {
		return n, e, true
	}

	assert(n == size)

	for &packet in c.model.packets[2] {
		if packet.active && packet.number == pn {
			packet.mtu_probe = true
			break
		}
	}

	c.pmtu.probe = size
	c.pmtu.probe_pn = pn
	c.output_mtu_probe = true
	return n, .None, true
}

// An acknowledgment of the probe raises max_datagram to its size.
pmtu_ack :: proc(c: ^Connection, parsed: ^Parsed) {
	p := &c.pmtu

	if p.probe == 0 || !acked_number(parsed^, p.probe_pn) {
		return
	}

	pmtu_set(c, p.probe)
	p.probe = 0
	p.lost = 0
}

// A probe no longer in flight and not acknowledged was lost.
pmtu_settle :: proc(c: ^Connection) {
	p := &c.pmtu

	if p.probe == 0 {
		return
	}

	for packet in c.model.packets[2] {
		if packet.active && packet.number == p.probe_pn {
			return
		}
	}

	pmtu_lost(c)
}

pmtu_lost :: proc(c: ^Connection) {
	p := &c.pmtu
	assert(p.probe != 0)
	p.lost += 1

	if p.lost >= PMTU_MAX_PROBES {
		p.high = p.probe
		p.lost = 0
	}

	p.probe = 0
}

// The socket refused the probe in flight as larger than the path carries
// (EMSGSIZE): its size is too large at once, without waiting for
// PMTU_MAX_PROBES losses that would say the same.
pmtu_refused :: proc(c: ^Connection, size: int) {
	p := &c.pmtu

	if p.probe == 0 {
		return
	}

	p.high = min(p.high, size)
	p.probe = 0
	p.lost = 0
}

// The path no longer carries datagrams of size: the socket refused one
// (the kernel learned a smaller MTU from an ICMP message), or they are lost
// (pmtu_black_hole). max_datagram falls back to K_MIN_INITIAL_DATAGRAM, which
// every QUIC path carries, and the search starts again below size. The data
// of the datagrams lost is sent again at the smaller size by recovery.
pmtu_too_large :: proc(c: ^Connection, size: int) {
	p := &c.pmtu

	if size <= K_MIN_INITIAL_DATAGRAM {
		return
	}

	pmtu_set(c, K_MIN_INITIAL_DATAGRAM)
	p.high = min(p.high, size)
	p.probe = 0
	p.lost = 0
	c.model.oversize_lost = 0
}

// Falls back to K_MIN_INITIAL_DATAGRAM when datagrams of the current size
// keep being lost and none is acknowledged, or when the probe timer expired
// PMTU_BLACK_HOLE_LOSSES times in a row: where every datagram that large is
// lost and nothing else is sent, nothing is acknowledged, so no loss is ever
// declared, and only the probe timeouts tell.
pmtu_black_hole :: proc(c: ^Connection) {
	if c.max_datagram <= K_MIN_INITIAL_DATAGRAM {
		return
	}

	if c.model.oversize_lost >= PMTU_BLACK_HOLE_LOSSES ||
	   c.model.pto_count >= PMTU_BLACK_HOLE_LOSSES {
		pmtu_too_large(c, c.max_datagram)
	}
}

// The probe pump last returned was not sent (the socket had no room): the
// search tries again, and its loss is not counted against the size.
pmtu_unsent :: proc(c: ^Connection) {
	c.pmtu.probe = 0
}

// The datagram pump last returned is a probe: a send the socket refuses
// loses it, and the connection goes on.
output_mtu_probe :: proc(c: ^Connection) -> bool {
	return c != nil && c.output_mtu_probe
}
