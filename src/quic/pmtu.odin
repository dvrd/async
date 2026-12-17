package quic

PMTU_MAX_PROBES :: 3
PMTU_BLACK_HOLE_LOSSES :: 3
PMTU_STEP :: 32

Path_MTU :: struct {
	enabled:  bool,
	ceiling:  int,
	high:     int,
	probe:    int,
	probe_pn: u64,
	lost:     int,
}

pmtu_configure :: proc(c: ^Connection, peer_max_udp_payload: u64) {
	ceiling := int(min(peer_max_udp_payload, u64(CONNECTION_MAX_DATAGRAM)))
	ceiling = max(ceiling, K_MIN_INITIAL_DATAGRAM)
	c.pmtu = {
		enabled = ceiling > c.max_datagram,
		ceiling = ceiling,
		high    = ceiling + 1,
	}

	pmtu_cap(c, ceiling)
}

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

	if slot := recovery_last_packet(&c.model, 2, pn); slot >= 0 {
		c.model.packets[2][slot].mtu_probe = true
	}

	c.pmtu.probe = size
	c.pmtu.probe_pn = pn
	c.output_mtu_probe = true
	return n, .None, true
}

pmtu_ack :: proc(c: ^Connection, parsed: ^Parsed) {
	p := &c.pmtu

	if p.probe == 0 || !acked_number(parsed^, p.probe_pn) {
		return
	}

	pmtu_set(c, p.probe)
	p.probe = 0
	p.lost = 0
}

pmtu_settle :: proc(c: ^Connection) {
	p := &c.pmtu

	if p.probe == 0 {
		return
	}

	if recovery_find_packet(&c.model, 2, p.probe_pn) >= 0 {
		return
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

pmtu_refused :: proc(c: ^Connection, size: int) {
	p := &c.pmtu

	if p.probe == 0 {
		return
	}

	recovery_unsent_packet(&c.model, 2, p.probe_pn)
	p.high = min(p.high, size)
	p.probe = 0
	p.lost = 0
}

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

pmtu_black_hole :: proc(c: ^Connection) {
	if c.max_datagram <= K_MIN_INITIAL_DATAGRAM {
		return
	}

	if c.model.oversize_lost >= PMTU_BLACK_HOLE_LOSSES ||
	   c.model.pto_count >= PMTU_BLACK_HOLE_LOSSES {
		pmtu_too_large(c, c.max_datagram)
	}
}

pmtu_unsent :: proc(c: ^Connection) {
	p := &c.pmtu

	if p.probe == 0 {
		return
	}

	recovery_unsent_packet(&c.model, 2, p.probe_pn)
	p.probe = 0
}

output_mtu_probe :: proc(c: ^Connection) -> bool {
	return c != nil && c.output_mtu_probe
}
