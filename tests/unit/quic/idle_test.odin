package quic
import "core:testing"
@(test)
idle_negotiation_floor_and_zero :: proc(t: ^testing.T) {
	s: Idle_State
	assert(idle_configure(&s, 0, 0, 10))
	_, armed := idle_deadline(&s, 100)
	testing.expect(t, !armed)
	assert(idle_configure(&s, 30000, 0, 20))
	testing.expect(t, idle_negotiated(&s) == 30000 && s.last_activity == 10)
	assert(idle_configure(&s, 30000, 50, 20))
	testing.expect(t, idle_period(&s, 100) == 300)
	testing.expect(t, !idle_expired(&s, 100, 309) && idle_expired(&s, 100, 310))
	assert(idle_configure(&s, 0, 500, 20))
	testing.expect(t, idle_period(&s, 100) == 500)
}

@(test)
idle_receive_and_only_first_successful_eliciting_send :: proc(t: ^testing.T) {
	s: Idle_State
	assert(idle_configure(&s, 100, 0, 0))
	idle_sent(&s, 20, false)
	testing.expect(t, s.last_activity == 0)
	idle_sent(&s, 30, true)
	idle_sent(&s, 60, true)
	testing.expect(t, s.last_activity == 30)
	idle_received(&s, 70)
	idle_sent(&s, 80, true)
	idle_sent(&s, 90, true)
	testing.expect(t, s.last_activity == 80)
	idle_received(&s, 10)
	testing.expect(t, s.last_activity == 80)
}

@(test)
idle_saturation_and_backwards_clock :: proc(t: ^testing.T) {
	s: Idle_State
	assert(!idle_configure(&s, 1, 1, -1))
	assert(idle_configure(&s, max(u64), 0, 100))
	at, armed := idle_deadline(&s, max(i64))
	testing.expect(t, armed && at == max(i64) && !idle_expired(&s, max(i64), max(i64) - 1))
}

// A rescale keeps every unit it can: to the same unit or a finer one it is
// exact, and only a coarser unit drops what is below it.
@(test)
idle_rescaled_keeps_the_microseconds :: proc(t: ^testing.T) {
	state := Idle_State {
		initialized   = true,
		last_activity = 5_000_999,
		units_per_ms  = MICROS,
	}

	testing.expect_value(t, idle_rescaled(state, MICROS).last_activity, i64(5_000_999))
	testing.expect_value(t, idle_rescaled(state, 1).last_activity, i64(5_000))
	coarse := idle_rescaled(state, 1)
	testing.expect_value(t, idle_rescaled(coarse, MICROS).last_activity, i64(5_000_000))
}
