package http

import "core:testing"
import "core:time"

RT_T0 :: i64(1_000_000_000_000)

at :: proc(d: time.Duration) -> i64 {
	return RT_T0 + i64(d)
}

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

@(test)
rate_tick_caps_a_late_tick_at_one_tick :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, 2 * time.Second)
	rate_tick(&a, at(0), true)
	testing.expect_value(t, rate_tick(&a, at(10 * time.Second), true), RATE_TICK)
	testing.expect_value(t, a.debt, RATE_TICK)
	testing.expect(t, !rate_failed(a))
	b: Rate_Account
	rate_begin(&b, 1000, 2 * time.Second)
	for i in 0 ..= 10 {
		rate_tick(&b, at(time.Duration(i) * time.Second), true)
	}
	testing.expect_value(t, b.debt, 10 * time.Second)
	testing.expect(t, rate_failed(b))
}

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

@(test)
rate_patience_shrinks_the_grace_and_its_credit_while_pressed :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, time.Minute)
	rate_tick(&a, at(0), true)
	rate_pay(&a, 1_000_000)
	testing.expect_value(t, a.debt, -time.Minute)
	rate_patience(&a, time.Minute, true)
	testing.expect_value(t, a.grace, RATE_PRESSED_GRACE)
	testing.expect_value(t, a.debt, -RATE_PRESSED_GRACE)
	a.debt = 20 * time.Second
	testing.expect(t, rate_failed(a), "20 s behind while pressed")
	rate_patience(&a, time.Minute, false)
	testing.expect_value(t, a.grace, time.Minute)
	testing.expect_value(t, a.debt, 20 * time.Second)
	testing.expect(t, !rate_failed(a), "20 s behind while there is room")
	rate_patience(&a, time.Second, true)
	testing.expect_value(t, a.grace, time.Second)
}

@(test)
rate_pay_banks_at_most_one_grace :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, time.Second)
	rate_pay(&a, 500)
	testing.expect_value(t, a.debt, -500 * time.Millisecond)
	rate_pay(&a, 1_000_000)
	testing.expect_value(t, a.debt, -time.Second)
	rate_tick(&a, at(0), true)
	rate_tick(&a, at(time.Second), true)
	rate_tick(&a, at(2 * time.Second), true)
	testing.expect(t, !rate_failed(a))
	rate_tick(&a, at(2 * time.Second + time.Millisecond), true)
	testing.expect(t, rate_failed(a))
}

@(test)
rate_next_moves_by_a_late_ticks_extra_time :: proc(t: ^testing.T) {
	a: Rate_Account
	rate_begin(&a, 1000, 2 * time.Second)
	rate_tick(&a, at(0), true)
	testing.expect_value(t, rate_next(a, at(0)), at(RATE_TICK))
	rate_tick(&a, at(time.Second), true)
	testing.expect_value(t, rate_next(a, at(time.Second)), at(2 * time.Second))
	rate_tick(&a, at(1500 * time.Millisecond), true)
	testing.expect_value(t, rate_next(a, at(1500 * time.Millisecond)), at(2001 * time.Millisecond))
	b := a
	rate_tick(&b, at(2001 * time.Millisecond), true)
	testing.expect(t, rate_failed(b))
	c := a
	testing.expect_value(t, rate_tick(&c, at(6500 * time.Millisecond), true), RATE_TICK)
	testing.expect_value(t, c.debt, 2500 * time.Millisecond)
	rate_pay(&c, 2000)
	testing.expect_value(t, c.debt, 500 * time.Millisecond)
	testing.expect(t, !rate_failed(c))
	testing.expect_value(t, rate_next(c, at(6500 * time.Millisecond)), at(7500 * time.Millisecond))
}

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
	b: Rate_Account
	rate_skip(&b, at(time.Second))
	testing.expect_value(t, b.last, i64(0))
}
