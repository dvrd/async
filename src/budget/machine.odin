package budget

import "core:strconv"
import "core:strings"
import "core:sys/posix"
@(require) import "core:sys/unix"

Machine_Memory :: struct {
	physical_bytes:      i64,
	cgroup_bytes:        i64,
	address_space_bytes: i64,
	data_bytes:          i64,
}

Machine_Rlimit :: enum {
	Address_Space,
	Data,
}

Machine_Source :: struct {
	user:      rawptr,
	read_file: proc(user: rawptr, path: string, buffer: []u8) -> (int, bool),
	rlimit:    proc(user: rawptr, resource: Machine_Rlimit) -> (i64, bool),
	memsize:   proc(user: rawptr) -> i64,
}

MACHINE_LIMIT_NUMERATOR :: 3
MACHINE_LIMIT_DENOMINATOR :: 4

MACHINE_CGROUP_DEPTH_MAX :: 64

MACHINE_PATH_BYTES :: 4096

machine_memory_limit :: proc(machine: Machine_Memory) -> i64 {
	least := machine_memory_bytes(machine)

	return least / MACHINE_LIMIT_DENOMINATOR * MACHINE_LIMIT_NUMERATOR
}

machine_memory_bytes :: proc(machine: Machine_Memory) -> i64 {
	least: i64

	for bound in ([4]i64 {
			machine.physical_bytes,
			machine.cgroup_bytes,
			machine.address_space_bytes,
			machine.data_bytes,
		}) {
		if bound <= 0 do continue
		if least == 0 || bound < least do least = bound
	}

	return least
}

machine_memory_read :: proc(source: Machine_Source) -> Machine_Memory {
	when ODIN_OS == .Linux {
		return machine_memory_read_linux(source)
	} else when ODIN_OS == .Darwin {
		return machine_memory_read_darwin(source)
	} else {
		return machine_rlimits(source)
	}
}

machine_memory_read_linux :: proc(source: Machine_Source) -> Machine_Memory {
	machine := machine_rlimits(source)
	buffer: [MACHINE_PATH_BYTES]u8

	if n, read := source.read_file(source.user, "/proc/meminfo", buffer[:]); read {
		machine.physical_bytes = machine_meminfo_total(string(buffer[:n]))
	}

	if n, read := source.read_file(source.user, "/proc/self/cgroup", buffer[:]); read {
		machine.cgroup_bytes = machine_cgroup_bytes(source, string(buffer[:n]))
	}

	return machine
}

machine_memory_read_darwin :: proc(source: Machine_Source) -> Machine_Memory {
	machine := machine_rlimits(source)
	machine.physical_bytes = max(source.memsize(source.user), 0)
	return machine
}

machine_rlimits :: proc(source: Machine_Source) -> Machine_Memory {
	machine: Machine_Memory

	if bytes, limited := source.rlimit(source.user, .Address_Space); limited {
		machine.address_space_bytes = max(bytes, 0)
	}

	if bytes, limited := source.rlimit(source.user, .Data); limited {
		machine.data_bytes = max(bytes, 0)
	}

	return machine
}

machine_meminfo_total :: proc(text: string) -> i64 {
	rest := text

	for line in strings.split_lines_iterator(&rest) {
		if !strings.has_prefix(line, "MemTotal:") do continue
		value := line[len("MemTotal:"):]
		kibibytes := machine_parse_bytes(strings.trim_suffix(strings.trim_space(value), "kB"))

		if kibibytes > max(i64) / 1024 do return max(i64)
		return kibibytes * 1024
	}

	return 0
}

machine_cgroup_bytes :: proc(source: Machine_Source, text: string) -> i64 {
	rest := text
	v2_path, v1_path: string
	v2_found, v1_found: bool

	for line in strings.split_lines_iterator(&rest) {
		hierarchy, controllers, path, valid := machine_cgroup_line(line)

		if !valid do continue
		if hierarchy == "0" && controllers == "" {
			v2_path, v2_found = path, true
			continue
		}

		for controller in strings.split_iterator(&controllers, ",") {
			if controller == "memory" {
				v1_path, v1_found = path, true
			}
		}
	}

	v2, v1: i64
	if v2_found {
		files := []string{ "memory.max", "memory.high" }

		v2 = machine_cgroup_walk(source, "/sys/fs/cgroup", v2_path, files)
	}

	if v1_found {
		files := []string{ "memory.limit_in_bytes" }

		v1 = machine_cgroup_walk(source, "/sys/fs/cgroup/memory", v1_path, files)
	}

	return machine_least(v2, v1)
}

machine_least :: proc(a, b: i64) -> i64 {
	if a <= 0 do return max(b, 0)
	if b <= 0 do return a
	return min(a, b)
}

machine_cgroup_line :: proc(line: string) -> (hierarchy, controllers, path: string, valid: bool) {
	first := strings.index_byte(line, ':')

	if first < 0 do return
	second := strings.index_byte(line[first + 1:], ':')

	if second < 0 do return
	path = line[first + 1 + second + 1:]
	if !strings.has_prefix(path, "/") do return
	return line[:first], line[first + 1:][:second], path, true
}

machine_cgroup_walk :: proc(source: Machine_Source, mount, path: string, files: []string) -> i64 {
	least: i64
	directory := strings.trim_right(path, "/")

	for _ in 0 ..< MACHINE_CGROUP_DEPTH_MAX {
		for file in files {
			bound := machine_cgroup_file(source, mount, directory, file)

			if bound > 0 && (least == 0 || bound < least) do least = bound
		}

		if directory == "" do return least
		parent := strings.last_index_byte(directory, '/')

		assert(parent >= 0)
		directory = directory[:parent]
	}

	return least
}

machine_cgroup_file :: proc(source: Machine_Source, mount, directory, file: string) -> i64 {
	path_buffer: [MACHINE_PATH_BYTES]u8
	parts := [?]string{ mount, directory, "/", file }
	at := 0

	for part in parts {
		if len(part) > len(path_buffer) - at do return 0
		at += copy(path_buffer[at:], part)
	}

	buffer: [64]u8
	n, read := source.read_file(source.user, string(path_buffer[:at]), buffer[:])

	if !read do return 0
	return machine_parse_bytes(string(buffer[:n]))
}

machine_parse_bytes :: proc(text: string) -> i64 {
	value, valid := strconv.parse_u64_of_base(strings.trim_space(text), 10)

	if !valid do return 0
	return i64(min(value, u64(max(i64))))
}

machine_source_system :: proc() -> Machine_Source {
	return {
		read_file = machine_system_read_file,
		rlimit = machine_system_rlimit,
		memsize = machine_system_memsize,
	}
}

machine_system_read_file :: proc(user: rawptr, path: string, buffer: []u8) -> (int, bool) {
	name: [MACHINE_PATH_BYTES + 1]u8

	if len(path) >= len(name) do return 0, false
	copy(name[:], path)
	descriptor := posix.open(cstring(raw_data(name[:])), { .CLOEXEC })

	if descriptor < 0 do return 0, false
	defer posix.close(descriptor)
	at := 0

	for at < len(buffer) {
		rest := buffer[at:]
		n := posix.read(descriptor, raw_data(rest), uint(len(rest)))

		if n < 0 do return 0, false
		if n == 0 do break
		at += n
	}

	return at, true
}

machine_system_rlimit :: proc(user: rawptr, resource: Machine_Rlimit) -> (i64, bool) {
	limit: posix.rlimit
	which := posix.Resource.AS if resource == .Address_Space else posix.Resource.DATA

	if posix.getrlimit(which, &limit) != .OK do return 0, false
	if limit.rlim_cur == posix.RLIM_INFINITY do return 0, false
	return i64(min(u64(limit.rlim_cur), u64(max(i64)))), true
}

machine_system_memsize :: proc(user: rawptr) -> i64 {
	when ODIN_OS == .Darwin {
		bytes: u64

		if !unix.sysctlbyname("hw.memsize", &bytes) do return 0
		return i64(min(bytes, u64(max(i64))))
	} else {
		return 0
	}
}
