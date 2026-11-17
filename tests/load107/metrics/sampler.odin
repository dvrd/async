package metrics

import "base:intrinsics"
import "base:runtime"
import "core:encoding/json"
import "core:mem"
import "core:os"
import "core:thread"
import "core:time"

Sample :: struct {
	schema_version:                      i64,
	role:                                string,
	pid:                                 int,
	sample_ns, read_started_ns:          i64,
	process_start_abstime:               u64,
	user_cpu_ticks, system_cpu_ticks:    u64,
	timebase_numer, timebase_denom:      u32,
	user_cpu_ns, system_cpu_ns:          u64,
	rss_bytes, physical_footprint_bytes: u64,
	os_threads:                          i32,
}
Reader :: #type proc(pid: int) -> (Sample, string)
Sampler :: struct {
	worker:     ^thread.Thread,
	allocator:  mem.Allocator,
	output:     ^os.File,
	stop:       bool,
	failure:    string,
	pids:       [2]int,
	identities: [2]u64,
	interval:   time.Duration,
	reader:     Reader,
}

Rusage :: struct {
	uuid:                                                   [16]u8,
	user, system, idle_wakeups, interrupt_wakeups, pageins: u64,
	wired, resident, footprint, start, exit:                u64,
}
Task_Info :: struct {
	virtual_bytes, resident, total_user, total_system, threads_user, threads_system: u64,
	policy, faults, pageins, cow_faults, messages_sent, messages_received:           i32,
	syscalls_mach, syscalls_unix, csw, threadnum, numrunning, priority:              i32,
}
Timebase :: struct {
	numer, denom: u32,
}
#assert(size_of(Rusage) == 96)
#assert(size_of(Task_Info) == 96)

when ODIN_OS == .Darwin {
	foreign import native_proc "system:proc"
	foreign native_proc {
		proc_pid_rusage :: proc "c" (pid, flavor: i32, usage: rawptr) -> i32 ---
		proc_pidinfo :: proc "c" (pid, flavor: i32, arg: u64, buffer: rawptr, size: i32) -> i32 ---
		mach_timebase_info :: proc "c" (info: ^Timebase) -> i32 ---
	}
}

Read_Sample :: proc(pid: int) -> (Sample, string) {
	if pid <= 0 || pid > int(max(i32)) {
		return {}, "invalid process ID"
	}

	when ODIN_OS == .Darwin {
		usage: Rusage
		task: Task_Info
		base: Timebase

		if proc_pid_rusage(i32(pid), 0, &usage) != 0 {
			return {}, "proc_pid_rusage failed"
		}

		if proc_pidinfo(i32(pid), 4, 0, &task, i32(size_of(task))) != i32(size_of(task)) {
			return {}, "proc_pidinfo short or failed read"
		}

		if mach_timebase_info(&base) != 0 || base.numer == 0 || base.denom == 0 {
			return {}, "invalid Mach timebase"
		}

		user := u128(usage.user) * u128(base.numer) / u128(base.denom)
		system := u128(usage.system) * u128(base.numer) / u128(base.denom)

		if user > u128(max(u64)) || system > u128(max(u64)) || task.threadnum < 1 {
			return {}, "invalid CPU/thread counters"
		}

		return {
				process_start_abstime = usage.start,
				user_cpu_ticks = usage.user,
				system_cpu_ticks = usage.system,
				timebase_numer = base.numer,
				timebase_denom = base.denom,
				user_cpu_ns = u64(user),
				system_cpu_ns = u64(system),
				rss_bytes = usage.resident,
				physical_footprint_bytes = usage.footprint,
				os_threads = task.threadnum,
			},
			""
	} else {
		return {}, "Darwin libproc sampler requires macOS"
	}
}

sample_pair :: proc(s: ^Sampler) -> string {
	for pid, index in s.pids {
		before := time.tick_now()._nsec
		row, failure := s.reader(pid)

		if failure != "" {
			return failure
		}

		row.sample_ns = time.tick_now()._nsec
		row.read_started_ns = before
		if row.process_start_abstime == 0 ||
		   s.identities[index] != 0 && s.identities[index] != row.process_start_abstime {
			return "process identity changed"
		}

		s.identities[index] = row.process_start_abstime
		row.pid = pid
		row.role = "host" if index == 0 else "generator"
		row.schema_version = 1
		data, encode_error := json.marshal(row)

		if encode_error != nil {
			return "sample encoding failed"
		}

		defer delete(data)
		written, write_error := os.write(s.output, data)

		if write_error != nil || written != len(data) {
			return "sample write failed"
		}

		count, newline_error := os.write_string(s.output, "\n")

		if newline_error != nil || count != 1 {
			return "sample write failed"
		}
	}

	return ""
}

sample_worker :: proc(data: rawptr) {
	s := cast(^Sampler)data

	for !intrinsics.atomic_load(&s.stop) {
		time.sleep(s.interval)

		if intrinsics.atomic_load(&s.stop) {
			break
		}

		failure := sample_pair(s)

		if failure != "" {
			s.failure = failure
			break
		}
	}
}

Start :: proc(
	host_pid, generator_pid: int,
	path: string,
	interval: time.Duration = 50 * time.Millisecond,
	reader: Reader = Read_Sample,
) -> (
	^Sampler,
	string,
) {
	if host_pid <= 0 ||
	   generator_pid <= 0 ||
	   reader == nil ||
	   interval < 20 * time.Millisecond ||
	   interval > 50 * time.Millisecond {
		return nil, "two positive PIDs and a 20-50ms sampling interval required"
	}
	if directory_error := os.make_directory_all(os.dir(path)); directory_error != nil && directory_error != .Exist {
		return nil, "sample directory creation failed"
	}
	output, open_error := os.open(path, {.Write, .Create, .Excl}, os.perm_number(0o600))
	if open_error != nil {
		return nil, "exclusive sample output required"
	}
	s := new(Sampler)
	s^ = {
		output    = output,
		pids      = {host_pid, generator_pid},
		interval  = interval,
		reader    = reader,
		allocator = context.allocator,
	}
	failure := sample_pair(s)
	if failure != "" {
		os.close(output)
		free(s)
		return nil, failure
	}
	worker_context := context
	worker_context.allocator = runtime.heap_allocator()
	worker_context.temp_allocator = runtime.heap_allocator()
	s.worker = thread.create_and_start_with_data(s, sample_worker, worker_context)
	if s.worker == nil {
		os.close(output)
		free(s)
		return nil, "sampler thread failed"
	}
	return s, ""
}

// A timed-out stop retains ownership. Retry Stop before releasing either PID.
Stop :: proc(s: ^Sampler) -> string {
	if s == nil || s.worker == nil {
		return "sampler not started"
	}

	previous := context
	context.allocator = s.allocator
	defer context = previous
	intrinsics.atomic_store(&s.stop, true)
	deadline := time.tick_add(time.tick_now(), 2 * time.Second)

	for !thread.is_done(s.worker) {
		if time.tick_now()._nsec >= deadline._nsec {
			return "sampler did not stop"
		}

		time.sleep(time.Millisecond)
	}

	thread.join(s.worker)
	thread.destroy(s.worker)
	failure := s.failure

	if failure == "" {
		failure = sample_pair(s)
	}

	close_error := os.close(s.output)
	free(s)

	if close_error != nil && failure == "" {
		return "sample output close failed"
	}

	return failure
}
