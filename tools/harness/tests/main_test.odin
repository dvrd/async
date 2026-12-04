package tools_tests

import tool ".."
import "core:sys/posix"
import "core:testing"

// The harness's deadlines run on awake time: on macOS now_ns reads
// CLOCK_UPTIME_RAW, which stops while the machine sleeps, not the
// CLOCK_MONOTONIC_RAW of time.tick_now, which counts the sleep. A suite that
// was running when the machine went to sleep was killed as a timeout on wake.
// On Linux CLOCK_MONOTONIC_RAW already stops during a suspend, and now_ns
// reads it through time.tick_now.
when ODIN_OS == .Darwin {
	AWAKE_CLOCK :: posix.Clock(8) // CLOCK_UPTIME_RAW
} else {
	AWAKE_CLOCK :: posix.Clock(4) // CLOCK_MONOTONIC_RAW
}

@(test)
now_ns_is_awake_time :: proc(t: ^testing.T) {
	awake :: proc() -> i64 {
		v: posix.timespec
		posix.clock_gettime(AWAKE_CLOCK, &v)
		return i64(v.tv_sec) * 1e9 + i64(v.tv_nsec)
	}
	before := awake()
	now := tool.now_ns()
	after := awake()
	testing.expectf(t, before <= now && now <= after, "now_ns %d outside the awake clock's [%d, %d]", now, before, after)
}
