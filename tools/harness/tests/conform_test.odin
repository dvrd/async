package tools_tests

import tool ".."
import "core:os"
import "core:sync"
import "core:testing"
import "core:time"

// Only a fault that kills the Autobahn container's process reads as the
// tool's crash: a failing exit, a timeout or a kill does not.
@(test)
autobahn_crash_signal_names_only_faults :: proc(t: ^testing.T) {
	testing.expect_value(t, tool.conform_tool_crash_signal(139), "SIGSEGV")
	testing.expect_value(t, tool.conform_tool_crash_signal(135), "SIGBUS")
	testing.expect_value(t, tool.conform_tool_crash_signal(132), "SIGILL")

	for code in ([]int{0, 1, 2, 124, 125, 126, 127, 130, 137, 143}) {
		testing.expect_value(t, tool.conform_tool_crash_signal(code), "")
	}
}

// A port with no listener does not answer, so a crash report says the
// server no longer answered.
@(test)
autobahn_server_check_needs_a_listener :: proc(t: ^testing.T) {
	testing.expect(t, !tool.conform_server_answers("1"))
	testing.expect(t, !tool.conform_server_answers("not a port"))
}

// A watched child ends normally while its output keeps coming, even when
// the whole run is longer than the stall limit.
@(test)
watched_drain_lets_progress_run :: proc(t: ^testing.T) {
	sync.guard(&children_lock)
	defer tool.cleanup_children()
	work := watched_work(t)
	c := tool.child_start({"sh", "-c", "for i in 1 2 3 4 5 6; do echo $i; sleep 0.4; done"}, work, "progress")
	output, code, end := tool.child_drain_watched(c, 1 * time.Second, 60 * time.Second)
	defer delete(output)
	testing.expect_value(t, end, tool.Drain_End.Exited)
	testing.expect_value(t, code, 0)
	testing.expect_value(t, output, "1\n2\n3\n4\n5\n6\n")
}

// Output on stderr counts as progress, as the Autobahn containers' progress
// lines do, and so does the stderr of a companion.
@(test)
watched_drain_counts_stderr_and_companion :: proc(t: ^testing.T) {
	sync.guard(&children_lock)
	defer tool.cleanup_children()
	work := watched_work(t)
	c := tool.child_start({"sh", "-c", "for i in 1 2 3 4 5 6; do echo $i >&2; sleep 0.4; done"}, work, "stderr")
	_, code, end := tool.child_drain_watched(c, 1 * time.Second, 60 * time.Second)
	testing.expect_value(t, end, tool.Drain_End.Exited)
	testing.expect_value(t, code, 0)

	companion := tool.child_start({"sh", "-c", "for i in 1 2 3 4 5 6 7 8; do echo $i >&2; sleep 0.4; done"}, work, "companion")
	quiet := tool.child_start({"sh", "-c", "sleep 2.5"}, work, "quiet")
	_, code, end = tool.child_drain_watched(quiet, 1 * time.Second, 60 * time.Second, companion)
	testing.expect_value(t, end, tool.Drain_End.Exited)
	testing.expect_value(t, code, 0)
}

// A child that stops producing output is stopped at the stall limit, long
// before the hang limit, and one that keeps talking is stopped at the hang
// limit.
@(test)
watched_drain_stops_a_stall_and_a_hang :: proc(t: ^testing.T) {
	sync.guard(&children_lock)
	defer tool.cleanup_children()
	work := watched_work(t)
	began := time.tick_now()
	c := tool.child_start({"sh", "-c", "echo started; exec sleep 60"}, work, "stall")
	output, _, end := tool.child_drain_watched(c, 1 * time.Second, 60 * time.Second)
	defer delete(output)
	testing.expect_value(t, end, tool.Drain_End.Stalled)
	testing.expect_value(t, output, "started\n")
	testing.expect(t, time.tick_since(began) < 10 * time.Second)

	chatty := tool.child_start({"sh", "-c", "while :; do echo tick; sleep 0.2; done"}, work, "hang")
	chatter, _, hung := tool.child_drain_watched(chatty, 1 * time.Second, 2 * time.Second)
	delete(chatter)
	testing.expect_value(t, hung, tool.Drain_End.Hung)
}

// The harness keeps its children in one list, and cleanup_children stops
// every child in it: tests that start children hold this lock so that one
// test's cleanup never stops another's.
children_lock: sync.Mutex

@(private = "file")
watched_work :: proc(t: ^testing.T) -> string {
	work, err := os.make_directory_temp("", "harness-watched-*", context.temp_allocator)
	testing.expect(t, err == nil)
	return work
}
