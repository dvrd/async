#+build linux
package async_runtime

import "core:testing"
import "core:time"

@(test)
epoll_interrupt_ends_a_wait_without_reporting_an_event :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r), nil)
	testing.expect(t, r.kernel >= 0)
	testing.expect(t, r.wake_fd >= 0)
	events: [128]Ready_Event
	count, error := reactor_kernel_wait(&r, events[:], 0)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, reactor_kernel_interrupt(&r), nil)
	began := time.tick_now()
	count, error = reactor_kernel_wait(&r, events[:], 10 * time.Second)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, nil)
	testing.expect(t, time.tick_since(began) < 5 * time.Second)
	reactor_kernel_destroy(&r)
	testing.expect_value(t, r.kernel, i32(-1))
	testing.expect_value(t, r.wake_fd, i32(-1))
	reactor_kernel_destroy(&r)
	testing.expect_value(t, r.kernel, i32(-1))
	testing.expect_value(t, r.wake_fd, i32(-1))
}

// clock_tick reads time.tick_now's clock, and clock_wall time.now's: a
// reading of one falls between two readings of the other.
@(test)
clocks_read_the_clocks_of_core_time :: proc(t: ^testing.T) {
	before := time.tick_now()
	tick := clock_tick()
	after := time.tick_now()
	testing.expect(t, time.tick_diff(before, tick) >= 0)
	testing.expect(t, time.tick_diff(tick, after) >= 0)
	earlier := time.now()
	wall := clock_wall()
	later := time.now()
	testing.expect(t, time.diff(earlier, wall) >= 0)
	testing.expect(t, time.diff(wall, later) >= 0)
}

// epoll_pwait2's timeout: rounded up to the microsecond, never down, so a
// deadline is never early; zero still polls; a negative timeout is no
// timespec at all, a wait without end. epoll_pwait's fallback rounds up to the
// millisecond.
@(test)
kernel_timespec_rounds_the_timeout_up_to_the_microsecond :: proc(t: ^testing.T) {
	ts, bounded := reactor_kernel_timespec(0)
	testing.expect(t, bounded && ts.time_sec == 0 && ts.time_nsec == 0, "zero polls")

	_, bounded = reactor_kernel_timespec(-1)
	testing.expect(t, !bounded, "a negative timeout waits without end")

	ts, bounded = reactor_kernel_timespec(1)
	testing.expect(t, bounded && ts.time_sec == 0 && ts.time_nsec == 1000, "a nanosecond waits a microsecond")

	ts, _ = reactor_kernel_timespec(200 * time.Microsecond)
	testing.expect_value(t, ts.time_nsec, uint(200_000))

	ts, _ = reactor_kernel_timespec(200 * time.Microsecond + 1)
	testing.expect_value(t, ts.time_nsec, uint(201_000))

	ts, _ = reactor_kernel_timespec(time.Second + 500 * time.Millisecond + 1)
	testing.expect(t, ts.time_sec == 1 && ts.time_nsec == 500_001_000, "seconds and the rest")

	ts, bounded = reactor_kernel_timespec(max(time.Duration))
	testing.expect(t, bounded && ts.time_sec == uint(max(time.Duration) / time.Second), "the longest")

	testing.expect_value(t, reactor_kernel_wait_ms(-1), i32(-1))
	testing.expect_value(t, reactor_kernel_wait_ms(0), i32(0))
	testing.expect_value(t, reactor_kernel_wait_ms(200 * time.Microsecond), i32(1))
	testing.expect_value(t, reactor_kernel_wait_ms(max(time.Duration)), max(i32))
}
