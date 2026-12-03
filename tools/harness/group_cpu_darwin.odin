package main

import "core:sys/darwin"
import "core:sys/posix"

foreign import system "system:System"

@(default_calling_convention = "c")
foreign system {
	proc_listpgrppids :: proc(pgrpid: posix.pid_t, buffer: rawptr, buffersize: i32) -> i32 ---
	mach_timebase_info :: proc(info: ^Mach_Timebase) -> i32 ---
}

Mach_Timebase :: struct {
	numer, denom: u32,
}

// group_cpu_sample records the CPU time (user and system, nanoseconds) of
// each live process in process group pgid into seen, keyed by pid; a value
// only grows, so a process that exits keeps what it used.
group_cpu_sample :: proc(pgid: posix.pid_t, seen: ^map[posix.pid_t]i64) {
	@(static) timebase: Mach_Timebase

	if timebase.denom == 0 && mach_timebase_info(&timebase) != 0 {
		timebase = {1, 1}
	}

	pids: [1024]posix.pid_t
	count := proc_listpgrppids(pgid, &pids, size_of(pids))

	for pid in pids[:clamp(int(count), 0, len(pids))] {
		usage: darwin.rusage_info_v0

		if pid <= 0 || darwin.proc_pid_rusage(pid, .V0, &usage) != 0 {
			continue
		}

		ticks := usage.ri_user_time + usage.ri_system_time
		used := i64(ticks * u64(timebase.numer) / u64(timebase.denom))
		seen[pid] = max(seen[pid], used)
	}
}
