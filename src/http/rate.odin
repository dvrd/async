package http

import "core:time"

// The minimum-rate rules of the servers (HTTP/1.1 body and response,
// HTTP/2 request body and output, HTTP/3 response) keep one Rate_Account each,
// after Kestrel's TimeoutControl. The account is a balance: the time the peer
// was waited on, less the time the octets it moved cover at the rate. It
// fails once the balance passes one grace period (the first grace is free),
// and a peer ahead of the rate banks at most one grace period of credit, so a
// peer that moved many octets fast and then stops is cut within two grace
// periods, while a steady transfer above the rate never comes near the bound.
//
// Time is charged only on a tick (rate_tick), and only when the peer was
// waited on since the tick before: the server had octets the peer would not
// take, or wanted body octets the peer could send and did not. Between two
// ticks at most RATE_TICK is charged. The server ticks an account whenever it
// runs and wakes at least every RATE_TICK while it waits on the peer
// (rate_next), so on time the cap changes nothing; a tick that comes late
// because the server was not running (the host did not schedule it, another
// task held its worker or its poller) charges one RATE_TICK, not the time the
// server lost. Time the server was not running, or not waiting on the peer,
// is never charged; a late check charges at most one tick.
Rate_Account :: struct {
	// Octets a second the peer must keep; zero or less measures nothing
	// against a rate (charged still counts the waits).
	rate:    i64,
	grace:   time.Duration,
	// The balance, never below minus grace.
	debt:    time.Duration,
	// The time charged in all: the time the peer was waited on, each tick at
	// most RATE_TICK (an idle window such as HTTP/1.1's stall window is
	// measured on it, as the difference from an earlier value). Not capped:
	// it grows no faster than the clock, so it cannot overflow, and a cap
	// would freeze every window measured on it.
	charged: time.Duration,
	// The clock of the last tick (rate_tick's now), and whether the peer has
	// been waited on since.
	last:    i64,
	waiting: bool,
}

// The longest time one tick charges. A second: the interval at which the
// HTTP/3 listener steps every connection that holds anything
// (http3.LISTENER_MAX_WAIT) and Kestrel's heartbeat. A server waiting on a
// peer wakes this often at most to tick, one wake a second per waiting
// connection, and a late tick charges at most this. HTTP/1.1 and HTTP/2 wake
// just past the moment the rule fails (rate_next), so their cut comes on
// time; the HTTP/3 listener ticks only on its steps, so its cut comes at the
// first step past that moment, at most one tick late.
RATE_TICK :: time.Second

// The largest balance: far past any grace, so the sum cannot overflow. Only
// the balance is capped, not charged.
RATE_MAX_DEBT :: 24 * time.Hour

// Starts or restarts an account for a transfer at rate with grace: nothing
// charged, not waiting.
rate_begin :: proc(a: ^Rate_Account, rate: i64, grace: time.Duration) {
	a^ = { rate = rate, grace = grace }
}

// A tick at now, a monotonic clock in nanoseconds: the time since the last
// tick is charged, at most RATE_TICK, when the peer was waited on since;
// waiting says whether the peer is waited on from now to the next tick.
// Returns the time charged.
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

// The time from the last tick to now was the server's own (it ran a handler):
// nothing is charged for it, and the gate stays as it was. Tick first up to
// the start of that time, so the wait before it is charged.
rate_skip :: proc(a: ^Rate_Account, now: i64) {
	if a.last != 0 && now > a.last {
		a.last = now
	}
}

// octets the peer moved: the balance comes down by the time they cover at the
// rate, to no less than minus grace. Computed in floating point, so no count
// of octets overflows it.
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

// The rule failed: the balance passed the grace.
rate_failed :: proc(a: Rate_Account) -> bool {
	return a.rate > 0 && a.debt > a.grace
}

// The time the peer may still be waited on before the rule fails (the
// largest duration without a rate).
rate_left :: proc(a: Rate_Account) -> time.Duration {
	if a.rate <= 0 {
		return max(time.Duration)
	}

	return a.grace - a.debt
}

// When the account must be ticked next, on the clock of now: while the peer
// is waited on, at the earlier of RATE_TICK on and the moment the rule fails
// if nothing moves (just past rate_left); zero when it is not waited on.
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
