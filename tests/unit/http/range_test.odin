package http

import "core:testing"
import rt "base:runtime"

@(test)
single_byte_ranges_are_bounded_and_overflow_safe :: proc(t: ^testing.T) {
	for item in ([]struct {
			value: string,
			size:  i64,
			want:  Byte_Range,
		} {
			{"bytes=0-0", 10, {.Partial, 0, 1}},
			{"bytes=3-5", 10, {.Partial, 3, 3}},
			{"bytes=3-", 10, {.Partial, 3, 7}},
			{"bytes=-3", 10, {.Partial, 7, 3}},
			{"bytes=-30", 10, {.Partial, 0, 10}},
			{" Bytes=0-99\t", 10, {.Partial, 0, 10}},
			{"bytes=0-999999999999999999999999", 10, {.Partial, 0, 10}},
			{"bytes=-999999999999999999999999", 10, {.Partial, 0, 10}},
			{"bytes=999999999999999999999999-", 10, {kind = .Unsatisfiable}},
			{"bytes=10-", 10, {kind = .Unsatisfiable}},
			{"bytes=-0", 10, {kind = .Unsatisfiable}},
			{"bytes=0-", 0, {kind = .Unsatisfiable}},
			{"bytes=-1", 0, {kind = .Unsatisfiable}},
			{"bytes=0-9223372036854775807", max(i64), {.Partial, 0, max(i64)}},
			{"bytes=0-0,4-5", 10, {}},
			{"items=0-1", 10, {}},
			{"bytes=5-3", 10, {}},
			{"bytes=999999999999999999999999-888888888888888888888888", 10, {}},
			{"bytes= 0-1", 10, {}},
			{"bytes=0 -1", 10, {}},
			{"bytes=0-+1", 10, {}},
			{"bytes=--1", 10, {}},
			{"bytes=-", 10, {}},
			{"bytes=0-9999999999999999999x", 10, {}},
		}) {
		actual: Byte_Range
		{
			context.allocator = rt.panic_allocator()
			context.temp_allocator = rt.panic_allocator()
			actual = byte_range(item.value, item.size)
		}
		testing.expect_value(t, actual, item.want)
	}
}
