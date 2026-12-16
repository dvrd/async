package tools_tests

import tool ".."
import "core:mem/virtual"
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

// A suite fails on a leak or a bad free that the test runner's tracking
// allocator sees: every suite command carries the define once, and a flag
// that turns tracking or its failures off makes the command invalid.
@(test)
suite_command_fails_on_bad_memory :: proc(t: ^testing.T) {
	count :: proc(command: []string, flag: string) -> (n: int) {
		for argument in command {
			n += int(argument == flag)
		}

		return n
	}

	cases := []struct {
		flags: []string,
		valid: bool,
	} {
		{{}, true},
		{{"-sanitize:address", tool.SUITE_BAD_MEMORY_DEFINE}, true},
		{{"-define:ODIN_TEST_TRACK_MEMORY=true"}, true},
		{{"-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=false"}, false},
		{{"-define:ODIN_TEST_TRACK_MEMORY=false"}, false},
	}

	for c in cases {
		arena: virtual.Arena
		testing.expect_value(t, virtual.arena_init_growing(&arena), nil)
		defer virtual.arena_destroy(&arena)
		allocator := virtual.arena_allocator(&arena)
		command, valid := tool.suite_command("odin", "tests/unit/http", "shared", "", "work", c.flags, allocator)
		testing.expect_value(t, valid, c.valid)
		testing.expect_value(t, command[1], "test")
		testing.expect_value(t, command[2], "tests/unit/http")

		if c.valid {
			testing.expect_value(t, count(command[:], tool.SUITE_BAD_MEMORY_DEFINE), 1)
			testing.expect_value(t, count(command[:], "-out:work/tests"), 1)
		}
	}
}
