package tools_tests

import tool ".."
import "core:mem/virtual"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:time"

one_group_at_a_time: sync.Mutex

@(test)
group_run_bounds_a_suite_by_cpu_time_and_by_awake_time :: proc(t: ^testing.T) {
	sync.guard(&one_group_at_a_time)
	status := tool.group_run(isolated("sleep 2; exit 3"), ".", 60 * time.Second, "short", 30 * time.Second)
	testing.expect_value(t, status, 3)

	began := time.tick_now()
	status = tool.group_run(isolated("while :; do :; done"), ".", 120 * time.Second, "spinner", 2 * time.Second)
	testing.expect_value(t, status, 124)
	testing.expect(t, time.tick_since(began) < 60 * time.Second, "the CPU budget, not the awake-time limit, stopped the spinner")

	status = tool.group_run(isolated("exec sleep 60"), ".", 2 * time.Second, "sleeper", 120 * time.Second)
	testing.expect_value(t, status, 124)
}

@(test)
group_run_leaves_no_process_behind :: proc(t: ^testing.T) {
	sync.guard(&one_group_at_a_time)
	note, failed := os.create_temp_file("", "group-run-*")
	assert(failed == nil)
	path := strings.clone(os.name(note), context.temp_allocator)
	os.close(note)
	defer os.remove(path)
	stubborn := `bash -c 'trap "" TERM; echo $$ > "$0"; while :; do sleep 1; done' `
	script := strings.concatenate({ stubborn, path, " & exec sleep 60" }, context.temp_allocator)
	testing.expect_value(t, tool.group_run(isolated(script), ".", 2 * time.Second, "stubborn", 120 * time.Second), 124)

	text, unread := os.read_entire_file(path, context.temp_allocator)
	assert(unread == nil)
	pid, _ := strconv.parse_int(strings.trim_space(string(text)))
	testing.expectf(t, pid > 1, "the second process wrote %q", string(text))
	for _ in 0 ..< 100 {
		if posix.kill(posix.pid_t(pid), .NONE) != .OK do return
		time.sleep(20 * time.Millisecond)
	}
	testing.expect(t, false, "the second process outlived its group")
	posix.kill(posix.pid_t(pid), .SIGKILL)
}

@(test)
suite_cpu_budget_scales_under_a_sanitizer :: proc(t: ^testing.T) {
	testing.expect_value(t, tool.suite_cpu_budget({}), tool.SUITE_CPU_BUDGET)
	testing.expect_value(t, tool.suite_cpu_budget({"-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true", "-o:speed"}), tool.SUITE_CPU_BUDGET)
	scaled := tool.SUITE_SANITIZER_SCALE * tool.SUITE_CPU_BUDGET
	testing.expect_value(t, tool.suite_cpu_budget({"-sanitize:address", "-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true"}), scaled)
	testing.expect_value(t, tool.suite_cpu_budget({"-o:speed", "-sanitize:thread"}), scaled)
}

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
