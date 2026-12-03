package main

import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/posix"

// group_cpu_sample records the CPU time (user and system, nanoseconds) of
// each live process in process group pgid into seen, keyed by pid; a value
// only grows, so a process that exits keeps what it used.
group_cpu_sample :: proc(pgid: posix.pid_t, seen: ^map[posix.pid_t]i64) {
	tick := i64(posix.sysconf(._CLK_TCK))

	if tick <= 0 {
		tick = 100
	}

	entries, error := os.read_directory_by_path("/proc", -1, context.temp_allocator)

	if error != nil {
		return
	}

	for entry in entries {
		pid, numeric := strconv.parse_int(entry.name)

		if !numeric || pid <= 0 {
			continue
		}

		data, read_error := os.read_entire_file(strings.concatenate({"/proc/", entry.name, "/stat"}, context.temp_allocator), context.temp_allocator)

		if read_error != nil {
			continue
		}

		// After the command name in parentheses: state, ppid, pgrp, then
		// utime and stime as fields 12 and 13 of the rest.
		text := string(data)
		close := strings.last_index_byte(text, ')')

		if close < 0 {
			continue
		}

		fields := strings.fields(text[close + 1:], context.temp_allocator)

		if len(fields) < 13 {
			continue
		}

		group, group_ok := strconv.parse_int(fields[2])
		user, user_ok := strconv.parse_int(fields[11])
		system, system_ok := strconv.parse_int(fields[12])

		if !group_ok || !user_ok || !system_ok || group != int(pgid) {
			continue
		}

		key := posix.pid_t(pid)
		seen[key] = max(seen[key], i64(user + system) * 1_000_000_000 / tick)
	}
}
