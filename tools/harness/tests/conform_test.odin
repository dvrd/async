package tools_tests

import tool ".."
import "core:testing"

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

// A port with no listener does not answer, so a crash with a dead server is
// never retried.
@(test)
autobahn_server_check_needs_a_listener :: proc(t: ^testing.T) {
	testing.expect(t, !tool.conform_server_answers("1"))
	testing.expect(t, !tool.conform_server_answers("not a port"))
}
