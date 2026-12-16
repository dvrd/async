package budget

import "core:strconv"
import "core:strings"
import "core:sys/posix"
// Darwin only (machine_system_memsize).
@(require) import "core:sys/unix"

// The memory a machine lets this process use, for a default memory_limit
// (plan 148, 4.2): a server that reserves more than its cgroup or its rlimit
// allows is killed or refused later, never at startup. Each field is zero
// when the machine sets no such bound.
Machine_Memory :: struct {
	// MemTotal of /proc/meminfo on Linux, hw.memsize on Darwin.
	physical_bytes:      i64,
	// Linux: the least memory.max and memory.high of the process's cgroup v2
	// and every ancestor, or memory.limit_in_bytes of its cgroup v1 memory
	// controller and every ancestor.
	cgroup_bytes:        i64,
	// The soft RLIMIT_AS and RLIMIT_DATA.
	address_space_bytes: i64,
	data_bytes:          i64,
}

Machine_Rlimit :: enum {
	Address_Space,
	Data,
}

// Where machine_memory_read finds the values. machine_source_system reads
// the running machine; a test passes its own.
Machine_Source :: struct {
	user:      rawptr,
	// Reads the file at path into buffer: the bytes read, false when it
	// cannot be opened. A file longer than buffer is cut at its end.
	read_file: proc(user: rawptr, path: string, buffer: []u8) -> (int, bool),
	// The soft limit, false when it is unlimited.
	rlimit:    proc(user: rawptr, resource: Machine_Rlimit) -> (i64, bool),
	// Darwin's hw.memsize; zero when unknown.
	memsize:   proc(user: rawptr) -> i64,
}

// Of what memory_limit takes by default: three quarters of the least bound
// (plan 148, 4.2). The other quarter is the host's: handler code, thread
// stacks, the binary, page cache and kernel slab.
MACHINE_LIMIT_NUMERATOR :: 3
MACHINE_LIMIT_DENOMINATOR :: 4

// The deepest cgroup path walked: a bound on the walk up its ancestors.
MACHINE_CGROUP_DEPTH_MAX :: 64

// The longest cgroup file path read: /sys/fs/cgroup/memory plus a path the
// kernel limits to PATH_MAX.
MACHINE_PATH_BYTES :: 4096

// The default memory_limit: three quarters of machine_memory_bytes, zero
// when the machine reports no bound at all.
machine_memory_limit :: proc(machine: Machine_Memory) -> i64 {
	least := machine_memory_bytes(machine)

	return least / MACHINE_LIMIT_DENOMINATOR * MACHINE_LIMIT_NUMERATOR
}

// The least of the machine's bounds, zero when it reports none.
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

// The running platform's bounds, read through source.
// Linux and Darwin are probed in full. Another platform (the BSDs) has no
// probe for its physical memory or its jails: only its rlimits are read, so
// a server there that sets no memory_limit usually finds no bound and
// refuses to begin (.Invalid_Config).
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

// MemTotal of /proc/meminfo, in bytes; zero when absent.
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

// The least memory bound of the cgroups in /proc/self/cgroup's text: its
// cgroup v2 entry ("0::/path") and its v1 memory controller's
// ("N:...memory...:/path"), each walked up its hierarchy. A systemd hybrid
// host (Ubuntu 20.04, Debian 10, and containers on them) lists both, with
// the memory controller on v1, so both are read and the least taken; a
// hierarchy with no such file sets no bound. Zero when no cgroup bounds it.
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

// The lesser of two bounds, a zero one being none.
machine_least :: proc(a, b: i64) -> i64 {
	if a <= 0 do return max(b, 0)
	if b <= 0 do return a
	return min(a, b)
}

// The fields of one /proc/self/cgroup line: hierarchy-ID:controllers:path.
machine_cgroup_line :: proc(line: string) -> (hierarchy, controllers, path: string, valid: bool) {
	first := strings.index_byte(line, ':')

	if first < 0 do return
	second := strings.index_byte(line[first + 1:], ':')

	if second < 0 do return
	path = line[first + 1 + second + 1:]
	if !strings.has_prefix(path, "/") do return
	return line[:first], line[first + 1:][:second], path, true
}

// The least of files under mount/path and under each ancestor of path, up to
// mount itself: a parent's limit binds its children (a container's cgroup
// sits under the host's). A file that cannot be read, or reads "max", sets
// no bound.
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

// A decimal byte count; zero for "max", an empty or invalid one.
machine_parse_bytes :: proc(text: string) -> i64 {
	value, valid := strconv.parse_u64_of_base(strings.trim_space(text), 10)

	if !valid do return 0
	return i64(min(value, u64(max(i64))))
}

// The running machine, read without allocating: files through posix calls
// into the caller's buffer.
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
