package tools_tests

import tool ".."
import "core:sys/posix"
import "core:testing"

// The harness's deadlines run on awake time: on macOS now_ns reads
// CLOCK_UPTIME_RAW, which stops while the machine sleeps, not the
// CLOCK_MONOTONIC_RAW of time.tick_now, which counts the sleep. A suite that
// was running when the machine went to sleep was killed as a timeout on wake.
@(test)
now_ns_is_awake_time :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin {
		uptime :: proc(clock: posix.Clock) -> i64 {
			v: posix.timespec
			posix.clock_gettime(clock, &v)
			return i64(v.tv_sec) * 1e9 + i64(v.tv_nsec)
		}
		before := uptime(posix.Clock(8))
		now := tool.now_ns()
		after := uptime(posix.Clock(8))
		testing.expectf(t, before <= now && now <= after, "now_ns %d outside CLOCK_UPTIME_RAW [%d, %d]", now, before, after)
	}
}
