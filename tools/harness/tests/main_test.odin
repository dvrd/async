package tools_tests

import tool ".."
import "core:os"
import "core:strings"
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

// A failed command's message names it and repeats the end of its stderr, where
// a compiler says why; an empty or missing stderr adds nothing.
@(test)
command_failure_repeats_the_end_of_stderr :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	folder, err := os.make_directory_temp("", "harness-failure-*", context.temp_allocator)
	testing.expect(t, err == nil)
	defer os.remove_all(folder)
	path := tool.join(folder, "build.stderr")

	testing.expect_value(t, tool.command_failure("build", 1, nil, path), "command failed: build (exit=1, wait=nil)")

	testing.expect(t, os.write_entire_file(path, "  \n") == nil)
	testing.expect_value(t, tool.command_failure("build", 1, nil, path), "command failed: build (exit=1, wait=nil)")

	testing.expect(t, os.write_entire_file(path, "main.odin(28:1) Syntax Error: Path does not exist\n") == nil)
	testing.expect_value(
		t,
		tool.command_failure("build", 1, nil, path),
		"command failed: build (exit=1, wait=nil)\nmain.odin(28:1) Syntax Error: Path does not exist",
	)

	long := strings.concatenate({"lost", strings.repeat("x", tool.COMMAND_FAILURE_STDERR), "end"})
	testing.expect(t, os.write_entire_file(path, long) == nil)
	message := tool.command_failure("build", 1, nil, path)
	testing.expect(t, !strings.contains(message, "lost") && strings.has_suffix(message, "end"), "only the end")
}
