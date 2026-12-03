package tools_tests

import tool ".."
import "core:strings"
import "core:testing"
import "core:time"

// A suite's deadline is a hang guard counted in CPU time: a group that spins
// is stopped once it has used its budget, long before its awake-time limit,
// and one that blocks without using CPU is stopped by that limit. One test
// runs the cases in turn, because group_run keeps the running group in a
// global that group_stop signals.
@(test)
group_run_bounds_a_suite_by_cpu_time_and_by_awake_time :: proc(t: ^testing.T) {
	status := tool.group_run(isolated("sleep 2; exit 3"), ".", 60 * time.Second, "short", 30 * time.Second)
	testing.expect_value(t, status, 3)

	began := time.tick_now()
	status = tool.group_run(isolated("while :; do :; done"), ".", 120 * time.Second, "spinner", 2 * time.Second)
	testing.expect_value(t, status, 124)
	testing.expect(t, time.tick_since(began) < 60 * time.Second, "the CPU budget, not the awake-time limit, stopped the spinner")

	status = tool.group_run(isolated("exec sleep 60"), ".", 2 * time.Second, "sleeper", 120 * time.Second)
	testing.expect_value(t, status, 124)
}

// A suite built with a sanitizer runs several times slower, so its CPU
// budget is scaled; any other flag leaves the budget as it is.
@(test)
suite_cpu_budget_scales_under_a_sanitizer :: proc(t: ^testing.T) {
	testing.expect_value(t, tool.suite_cpu_budget({}), tool.SUITE_CPU_BUDGET)
	testing.expect_value(t, tool.suite_cpu_budget({"-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true", "-o:speed"}), tool.SUITE_CPU_BUDGET)
	scaled := tool.SUITE_SANITIZER_SCALE * tool.SUITE_CPU_BUDGET
	testing.expect_value(t, tool.suite_cpu_budget({"-sanitize:address", "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true"}), scaled)
	testing.expect_value(t, tool.suite_cpu_budget({"-o:speed", "-sanitize:thread"}), scaled)
}

// isolated runs script in a shell that first closes every descriptor above
// stderr. The forked child inherits the descriptors the tests running beside
// this one have open, and a child that outlives them for seconds would keep
// their sockets and pipes from closing.
@(private = "file")
isolated :: proc(script: string) -> []string {
	command := make([]string, 3, context.temp_allocator)
	command[0] = "bash"
	command[1] = "-c"
	command[2] = strings.concatenate(
		{`for fd in /dev/fd/*; do fd=${fd##*/}; if ((fd > 2)); then eval "exec $fd>&-"; fi; done 2>/dev/null; `, script},
		context.temp_allocator,
	)
	return command
}
