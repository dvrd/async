package http

import "core:time"

Rate_Account :: struct {
	rate:    i64,
	grace:   time.Duration,
	debt:    time.Duration,
	charged: time.Duration,
	last:    i64,
	waiting: bool,
}

RATE_TICK :: time.Second

RATE_MAX_DEBT :: 24 * time.Hour

RATE_PRESSED_GRACE :: 5 * time.Second

rate_begin :: proc(a: ^Rate_Account, rate: i64, grace: time.Duration) {
	a^ = { rate = rate, grace = grace }
}

rate_patience :: proc(a: ^Rate_Account, grace: time.Duration, pressed: bool) {
	a.grace = min(grace, RATE_PRESSED_GRACE) if pressed else grace
	a.debt = max(a.debt, -a.grace)
}

rate_tick :: proc(a: ^Rate_Account, now: i64, waiting: bool) -> time.Duration {
	charged: time.Duration
	if a.waiting && a.last != 0 && now > a.last {
		charged = min(time.Duration(now - a.last), RATE_TICK)
		a.debt = min(a.debt + charged, RATE_MAX_DEBT)
		a.charged += charged
	}

	a.last, a.waiting = now, waiting
	return charged
}

rate_skip :: proc(a: ^Rate_Account, now: i64) {
	if a.last != 0 && now > a.last {
		a.last = now
	}
}

rate_pay :: proc(a: ^Rate_Account, octets: i64) {
	if a.rate <= 0 || octets <= 0 {
		return
	}

	cover := f64(octets) * f64(time.Second) / f64(a.rate)
	floor := -a.grace

	if cover >= f64(a.debt - floor) {
		a.debt = floor
		return
	}

	a.debt -= time.Duration(cover)
}

rate_failed :: proc(a: Rate_Account) -> bool {
	return a.rate > 0 && a.debt > a.grace
}

rate_left :: proc(a: Rate_Account) -> time.Duration {
	if a.rate <= 0 {
		return max(time.Duration)
	}

	return a.grace - a.debt
}

rate_next :: proc(a: Rate_Account, now: i64) -> i64 {
	if !a.waiting {
		return 0
	}

	wait := RATE_TICK

	if left := rate_left(a); left < wait {
		wait = max(left + time.Millisecond, time.Millisecond)
	}

	return now + i64(wait)
}
