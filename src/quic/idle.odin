// Monotonic idle lifetime, independent of request and handshake budgets.

package quic

// The timeouts are milliseconds, as transport parameters give them; times
// (now, last_activity, a PTO) count units_per_ms to the millisecond: 1, the
// default, for a clock of milliseconds, MICROS for a connection's.
Idle_State :: struct {
	initialized:        bool,
	local_ms, peer_ms:  u64,
	last_activity:      i64,
	sent_after_receive: bool,
	units_per_ms:       i64,
}

// state with its times counted in units_per_ms to the millisecond.
idle_rescaled :: proc(state: Idle_State, units_per_ms: i64) -> Idle_State {
	result := state
	from := max(state.units_per_ms, 1)
	result.last_activity = state.last_activity * units_per_ms / from
	result.units_per_ms = units_per_ms
	return result
}

idle_configure :: proc(s: ^Idle_State, local_ms, peer_ms: u64, now: i64) -> bool {
	if s == nil || now < 0 {
		return false
	}

	if !s.initialized {
		s.initialized = true
		s.last_activity = now
	}

	s.local_ms = local_ms
	s.peer_ms = peer_ms
	return true
}

idle_negotiated :: proc(s: ^Idle_State) -> u64 {
	if s == nil || !s.initialized {
		return 0
	}

	if s.local_ms == 0 {
		return s.peer_ms
	}

	if s.peer_ms == 0 {
		return s.local_ms
	}

	return min(s.local_ms, s.peer_ms)
}

idle_saturating_add :: proc(a, b: i64) -> i64 {
	if b < 0 || a > max(i64) - b {
		return max(i64)
	}

	return a + b
}

idle_period :: proc(s: ^Idle_State, base_pto: i64) -> i64 {
	value := idle_negotiated(s)

	if value == 0 {
		return 0
	}

	unit := max(s.units_per_ms, 1)
	floor := max(i64) if base_pto > max(i64) / 3 else 3 * max(base_pto, 0)
	period := max(i64) if value > u64(max(i64) / unit) else i64(value) * unit

	return max(period, floor)
}

idle_deadline :: proc(s: ^Idle_State, base_pto: i64) -> (i64, bool) {
	delay := idle_period(s, base_pto)

	if delay == 0 {
		return 0, false
	}

	return idle_saturating_add(s.last_activity, delay), true
}

idle_expired :: proc(
	s: ^Idle_State,
	base_pto,
	now: i64,
) -> bool { at, armed := idle_deadline(s, base_pto); return armed && now >= at }

idle_received :: proc(s: ^Idle_State, now: i64) {
	if s == nil || !s.initialized || now < s.last_activity {
		return
	}

	s.last_activity = now
	s.sent_after_receive = false
}

idle_sent :: proc(s: ^Idle_State, now: i64, ack_eliciting: bool) {
	if s == nil { return }
	if !s.initialized { return }
	if !ack_eliciting { return }
	if s.sent_after_receive { return }
	if now < s.last_activity { return }

	s.last_activity = now
	s.sent_after_receive = true
}
