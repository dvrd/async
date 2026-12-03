package http

import "core:testing"
import "core:time"

RT_T0 :: i64(1_000_000_000_000)

@(private = "file")
at :: proc(d: time.Duration) -> i64 {
	return RT_T0 + i64(d)
}

// Ticks on time charge the time between them while the peer is waited on.
@(test)
rate_tick_charges_the_wait_between_ticks :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, 2 * time.Second)
	testing.expect_value(t, rate_tick(&a, at(0), true), time.Duration(0))
	testing.expect_value(t, rate_tick(&a, at(300 * time.Millisecond), true), 300 * time.Millisecond)
	testing.expect_value(t, rate_tick(&a, at(time.Second), true), 700 * time.Millisecond)
	testing.expect_value(t, a.debt, time.Second)
	testing.expect_value(t, a.charged, time.Second)
	testing.expect(t, !rate_failed(a))
}

// A tick that comes late (the server was not running) charges one RATE_TICK,
// not the time lost: a 10 s stall costs a peer that keeps the rate one tick.
@(test)
rate_tick_caps_a_late_tick_at_one_tick :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, 2 * time.Second)
	rate_tick(&a, at(0), true)
	testing.expect_value(t, rate_tick(&a, at(10 * time.Second), true), RATE_TICK)
	testing.expect_value(t, a.debt, RATE_TICK)
	testing.expect(t, !rate_failed(a))
	// Without the cap, the same 10 s would have failed the rule five times
	// over; on time, ticks every second charge it all.
	b: Rate_Account
	rate_begin(&b, 1000, 2 * time.Second)
	for i in 0 ..= 10 {
		rate_tick(&b, at(time.Duration(i) * time.Second), true)
	}
	testing.expect_value(t, b.debt, 10 * time.Second)
	testing.expect(t, rate_failed(b))
}

// Time while the peer is not waited on (the application does not read, flow
// control holds the peer, the server has nothing to send) is not charged,
// however long; charging resumes from the tick that opens the gate again.
@(test)
rate_tick_pauses_while_not_waiting :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, time.Second)
	rate_tick(&a, at(0), true)
	rate_tick(&a, at(500 * time.Millisecond), false)
	testing.expect_value(t, a.debt, 500 * time.Millisecond)
	testing.expect_value(t, rate_tick(&a, at(30 * time.Second), true), time.Duration(0))
	testing.expect_value(t, a.debt, 500 * time.Millisecond)
	testing.expect_value(t, rate_tick(&a, at(30 * time.Second + 200 * time.Millisecond), true), 200 * time.Millisecond)
	testing.expect_value(t, a.debt, 700 * time.Millisecond)
	testing.expect_value(t, rate_next(a, at(30 * time.Second)) - at(30 * time.Second), i64(301 * time.Millisecond))
	rate_tick(&a, at(31 * time.Second), false)
	testing.expect_value(t, rate_next(a, at(31 * time.Second)), i64(0))
}

// Octets pay the balance down at the rate, to no less than minus grace: a
// fast start banks one grace of credit, no more.
@(test)
rate_pay_banks_at_most_one_grace :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, time.Second)
	rate_pay(&a, 500)
	testing.expect_value(t, a.debt, -500 * time.Millisecond)
	rate_pay(&a, 1_000_000)
	testing.expect_value(t, a.debt, -time.Second)
	// Two graces of waiting then fail it, not a thousand seconds.
	rate_tick(&a, at(0), true)
	rate_tick(&a, at(time.Second), true)
	rate_tick(&a, at(2 * time.Second), true)
	testing.expect(t, !rate_failed(a))
	rate_tick(&a, at(2 * time.Second + time.Millisecond), true)
	testing.expect(t, rate_failed(a))
}

// The deadline of a waited-on account: the next tick, a RATE_TICK on, or the
// moment the rule fails if that is sooner. A late tick moves that moment by
// the time the server lost beyond one tick, as Kestrel extends a pending
// write's deadline by a late heartbeat's extra time.
@(test)
rate_next_moves_by_a_late_ticks_extra_time :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, 2 * time.Second)
	rate_tick(&a, at(0), true)
	testing.expect_value(t, rate_next(a, at(0)), at(RATE_TICK))
	rate_tick(&a, at(time.Second), true)
	testing.expect_value(t, rate_next(a, at(time.Second)), at(2 * time.Second))
	// Half a second left after 1.5 s: the rule fails just past 2 s.
	rate_tick(&a, at(1500 * time.Millisecond), true)
	testing.expect_value(t, rate_next(a, at(1500 * time.Millisecond)), at(2001 * time.Millisecond))
	// On time, nothing moved by then fails it.
	b := a
	rate_tick(&b, at(2001 * time.Millisecond), true)
	testing.expect(t, rate_failed(b))
	// The server stalls until 6.5 s instead: the late tick charges one
	// second, and the 2000 octets the peer moved meanwhile, paid in the same
	// pass, cover it: the deadline moved by the 3.5 s lost past one tick.
	c := a
	testing.expect_value(t, rate_tick(&c, at(6500 * time.Millisecond), true), RATE_TICK)
	testing.expect_value(t, c.debt, 2500 * time.Millisecond)
	rate_pay(&c, 2000)
	testing.expect_value(t, c.debt, 500 * time.Millisecond)
	testing.expect(t, !rate_failed(c))
	testing.expect_value(t, rate_next(c, at(6500 * time.Millisecond)), at(7500 * time.Millisecond))
}

// Without a rate the account still charges the waits (an idle window is
// measured on charged), and never fails or sets a deadline of its own.
@(test)
rate_without_a_rate_counts_waits_only :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 0, time.Second)
	rate_tick(&a, at(0), true)
	rate_tick(&a, at(5 * time.Second), true)
	testing.expect_value(t, a.charged, RATE_TICK)
	testing.expect(t, !rate_failed(a))
	testing.expect_value(t, rate_left(a), max(time.Duration))
	testing.expect_value(t, rate_next(a, at(5 * time.Second)), at(5 * time.Second + RATE_TICK))
}

// 10 GB at 1 MiB a second: octets * 1e9 overflows an i64; counted in floating
// point the balance only reaches its floor. A steady transfer just above the
// rate never fails, however long.
@(test)
rate_pay_neither_overflows_nor_fails_a_steady_transfer :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1 << 20, time.Second)
	rate_pay(&a, 10_000_000_000)
	testing.expect_value(t, a.debt, -time.Second)
	steady: Rate_Account
	rate_begin(&steady, 1 << 20, time.Second)
	for i in 0 ..= 100_000 {
		rate_tick(&steady, at(time.Duration(i) * time.Second), true)
		rate_pay(&steady, (1 << 20) + (1 << 20) / 10)
	}
	testing.expect(t, !rate_failed(steady), "a steady transfer above the rate")
}

// charged is not capped: a window measured on it as the difference from an
// earlier value (HTTP/1.1's stall window, the client's body idle clock) still
// runs once more than RATE_MAX_DEBT was charged in all, as on a long-lived
// transfer that waited on its peer for days in short spells.
@(test)
rate_tick_charges_past_a_day :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 0, time.Second)
	now := at(0)
	rate_tick(&a, now, true)
	for _ in 0 ..< int((RATE_MAX_DEBT + time.Hour) / RATE_TICK) {
		now += i64(RATE_TICK)
		rate_tick(&a, now, true)
	}
	moved := a.charged
	for _ in 0 ..< 5 {
		now += i64(RATE_TICK)
		rate_tick(&a, now, true)
	}
	testing.expect_value(t, a.charged - moved, 5 * RATE_TICK)
}

// rate_skip drops the time since the last tick (the server ran a handler)
// and keeps the gate: the wait after it is charged again.
@(test)
rate_skip_charges_nothing_for_the_servers_time :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, time.Second)
	rate_tick(&a, at(0), true)
	rate_tick(&a, at(200 * time.Millisecond), true)
	rate_skip(&a, at(3 * time.Second))
	testing.expect_value(t, a.charged, 200 * time.Millisecond)
	testing.expect(t, a.waiting, "the gate stays open")
	testing.expect_value(t, rate_tick(&a, at(3 * time.Second + 300 * time.Millisecond), true), 300 * time.Millisecond)
	// An account never ticked has no time to skip.
	b: Rate_Account
	rate_skip(&b, at(time.Second))
	testing.expect_value(t, b.last, i64(0))
}
