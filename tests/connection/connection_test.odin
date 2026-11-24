package connection

import "core:testing"

@(test)
fresh_operation_deadlines_follow_current_clock_pair :: proc(t: ^testing.T) {
	s := Executor {
		_anchor = {epoch = 7, at = 1000},
		_wall = {_nsec = 1000000},
	}

	// Forward and backward wall adjustments: a fresh +10s remains exactly +10s.
	walls := [2]i64{1000000000000, -1000000000000}

	for wall in walls {
		sample := Clock_Sample {
			at = 5000000000,
			wall = {_nsec = wall},
		}

		cutoff := monotonic_deadline(&s, {_nsec = wall + 10000000000}, sample)
		testing.expect_value(t, cutoff, i64(15000000000))
		s._budget = {
			epoch = 7,
			at    = 9000000000,
		}

		testing.expect_value(t, monotonic_deadline(&s, {_nsec = wall + 10000000000}, sample), i64(9000000000))
		s._budget = {}
	}

	sample := Clock_Sample {
		at = 5000,
		wall = {_nsec = 1000000},
	}

	testing.expect_value(t, monotonic_deadline(&s, {}, sample), i64(0))
	testing.expect_value(t, monotonic_deadline(&s, {_nsec = 999999}, sample), i64(4999))
	testing.expect_value(t, monotonic_deadline(&s, {_nsec = min(i64)}, sample), i64(1))
	testing.expect_value(
		t,
		monotonic_deadline(&s, {_nsec = max(i64)}, {at = 5000, wall = {_nsec = min(i64)}}),
		max(i64),
	)
	s._budget = {
		epoch = 7,
		at    = 4000,
	}

	testing.expect_value(t, monotonic_deadline(&s, {}, sample), i64(4000))
	testing.expect_value(t, monotonic_deadline(&s, {_nsec = max(i64)}, sample), i64(4000))
}

@(test)
request_and_lifetime_caps_compose_without_rebasing :: proc(t: ^testing.T) {
	for lifetime in ([4]i64{0, 100, 500, 900}) {
		for request in ([4]i64{0, 50, 600, 1000}) {
			e := Executor {
				_anchor = {epoch = 7, at = 10},
				_wall = {_nsec = 10000},
			}

			if lifetime != 0 {
				e._budget = {
					epoch = 7,
					at    = lifetime,
				}
			}

			if request != 0 {
				e._request_budget = {
					epoch = 7,
					at    = request,
				}
			}

			want := lifetime
			if request != 0 && (want == 0 || request < want) {
				want = request
			}
			testing.expect_value(t, effective_budget(&e).at, want)

			for wall in ([3]i64{-1000000000000, 10000, 1000000000000}) {
				sample := Clock_Sample {
					at = 30,
					wall = {_nsec = wall},
				}

				testing.expect_value(t, monotonic_deadline(&e, {}, sample), want)
				actual := monotonic_deadline(&e, {_nsec = wall + 200}, sample)
				expected := i64(230)
				if want != 0 && want < expected {
					expected = want
				}
				testing.expect_value(t, actual, expected)
			}

			testing.expect_value(t, e._budget.at, lifetime)
		}
	}

	e := Executor {
		_budget = {epoch = 7, at = 100},
		_request_budget = {epoch = 7, at = 50},
	}

	sample := Clock_Sample {
		at = 30,
		wall = {_nsec = 0},
	}

	testing.expect_value(t, monotonic_deadline(&e, {_nsec = max(i64)}, sample), i64(50))
	testing.expect_value(t, monotonic_deadline(&e, {_nsec = min(i64)}, sample), i64(1))
}
