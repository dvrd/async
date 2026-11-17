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
		testing.expect_value(
			t,
			monotonic_deadline(&s, {_nsec = wall + 10000000000}, sample),
			i64(9000000000),
		)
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
