#+build darwin, freebsd, openbsd, netbsd
package async_runtime

import "core:sys/posix"
import "core:testing"
import "core:time"

@(test)
kqueue_interrupt_ends_a_wait_without_reporting_an_event :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r), nil)
	testing.expect(t, r.kernel >= 0)
	// The kqueue does not survive an exec.
	flags := posix.fcntl(posix.FD(r.kernel), .GETFD)
	testing.expect(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0, "kqueue: FD_CLOEXEC clear")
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
	reactor_kernel_destroy(&r)
	testing.expect_value(t, r.kernel, i32(-1))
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
