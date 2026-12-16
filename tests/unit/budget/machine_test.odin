package budget

import "core:strings"
import "core:testing"

// A machine made of files, rlimits and a memsize: what Machine_Source reads
// on a real one. A file absent from files cannot be opened.
Fake_Machine :: struct {
	files:         []Fake_File,
	address_space: i64,
	data:          i64,
	memsize:       i64,
	// The paths read, in order.
	read:          [64]string,
	reads:         int,
}

Fake_File :: struct {
	path, text: string,
}

fake_machine_source :: proc(machine: ^Fake_Machine) -> Machine_Source {
	return {
		user = machine,
		read_file = proc(user: rawptr, path: string, buffer: []u8) -> (int, bool) {
			machine := cast(^Fake_Machine)user
			if machine.reads < len(machine.read) {
				// The caller's buffer: kept past the call, so copied.
				machine.read[machine.reads] = strings.clone(path, context.temp_allocator)
				machine.reads += 1
			}
			for file in machine.files {
				if file.path == path {
					return copy(buffer, file.text), true
				}
			}
			return 0, false
		},
		rlimit = proc(user: rawptr, resource: Machine_Rlimit) -> (i64, bool) {
			machine := cast(^Fake_Machine)user
			bytes := machine.address_space if resource == .Address_Space else machine.data
			return bytes, bytes > 0
		},
		memsize = proc(user: rawptr) -> i64 {
			return (cast(^Fake_Machine)user).memsize
		},
	}
}

MEMINFO :: "MemTotal:       16384000 kB\nMemFree:         1000 kB\n"

// cgroup v2: the least of memory.max and memory.high over the cgroup and its
// ancestors, "max" and absent files setting none.
@(test)
machine_reads_cgroup_v2_limits_up_the_hierarchy :: proc(t: ^testing.T) {
	machine := Fake_Machine {
		files = {
			{"/proc/meminfo", MEMINFO},
			{"/proc/self/cgroup", "0::/system.slice/app.service\n"},
			{"/sys/fs/cgroup/system.slice/app.service/memory.max", "max\n"},
			{"/sys/fs/cgroup/system.slice/app.service/memory.high", "3221225472\n"},
			{"/sys/fs/cgroup/system.slice/memory.max", "4294967296\n"},
			{"/sys/fs/cgroup/memory.max", "1073741824\n"},
		},
	}
	read := machine_memory_read_linux(fake_machine_source(&machine))
	testing.expect_value(t, read.physical_bytes, i64(16384000) * 1024)
	// The root's memory.max binds too: a container's namespace root.
	testing.expect_value(t, read.cgroup_bytes, i64(1073741824))
	testing.expect_value(t, read.address_space_bytes, i64(0))
	testing.expect_value(t, machine_memory_bytes(read), i64(1073741824))
	testing.expect_value(t, machine_memory_limit(read), i64(805306368))
	// The walk: the cgroup, its parent, the mount's root, each file once.
	testing.expect_value(t, machine.reads, 2 + 3 * 2)
	testing.expect_value(t, machine.read[2], "/sys/fs/cgroup/system.slice/app.service/memory.max")
	testing.expect_value(t, machine.read[7], "/sys/fs/cgroup/memory.high")
}

// A cgroup v2 with no bound anywhere leaves physical memory and the
// rlimits; the least of those is the bound.
@(test)
machine_falls_back_to_rlimits_and_physical_memory :: proc(t: ^testing.T) {
	machine := Fake_Machine {
		files = {
			{"/proc/meminfo", MEMINFO},
			{"/proc/self/cgroup", "0::/\n"},
			{"/sys/fs/cgroup/memory.max", "max\n"},
		},
		address_space = 8 << 30,
		data = 2 << 30,
	}
	read := machine_memory_read_linux(fake_machine_source(&machine))
	testing.expect_value(t, read.cgroup_bytes, i64(0))
	testing.expect_value(t, read.address_space_bytes, i64(8 << 30))
	testing.expect_value(t, read.data_bytes, i64(2 << 30))
	testing.expect_value(t, machine_memory_limit(read), i64(3 << 29))

	// Nothing readable at all: no bound, no default.
	bare := Fake_Machine{}
	none := machine_memory_read_linux(fake_machine_source(&bare))
	testing.expect_value(t, none, Machine_Memory{})
	testing.expect_value(t, machine_memory_limit(none), i64(0))
}

// cgroup v1: the memory controller's memory.limit_in_bytes, up its
// hierarchy; another controller's line is not it, and v1's "unlimited"
// (a page-rounded i64 max) is larger than any machine.
@(test)
machine_reads_a_cgroup_v1_memory_controller :: proc(t: ^testing.T) {
	machine := Fake_Machine {
		files = {
			{"/proc/meminfo", MEMINFO},
			{"/proc/self/cgroup", "12:cpu,cpuacct:/other\n4:memory:/docker/abc\n1:name=systemd:/x\n"},
			{"/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes", "536870912\n"},
			{"/sys/fs/cgroup/memory/docker/memory.limit_in_bytes", "9223372036854771712\n"},
			{"/sys/fs/cgroup/memory/memory.limit_in_bytes", "9223372036854771712\n"},
		},
	}
	read := machine_memory_read_linux(fake_machine_source(&machine))
	testing.expect_value(t, read.cgroup_bytes, i64(536870912))
	testing.expect_value(t, machine_memory_limit(read), i64(402653184))

	unlimited := Fake_Machine {
		files = {
			{"/proc/meminfo", MEMINFO},
			{"/proc/self/cgroup", "4:memory:/\n"},
			{"/sys/fs/cgroup/memory/memory.limit_in_bytes", "9223372036854771712\n"},
		},
	}
	open := machine_memory_read_linux(fake_machine_source(&unlimited))
	testing.expect_value(t, machine_memory_bytes(open), i64(16384000) * 1024)
}

// A systemd hybrid host (Ubuntu 20.04, Debian 10, Docker on them) lists a
// cgroup v2 entry and a v1 memory controller at once, with the memory
// controller on v1: the v2 walk finds no memory.max, and the v1 limit binds.
// When both hierarchies bound it, the least does.
@(test)
machine_reads_both_hierarchies_of_a_hybrid_host :: proc(t: ^testing.T) {
	machine := Fake_Machine {
		files = {
			{"/proc/meminfo", "MemTotal:       67108864 kB\n"},
			{"/proc/self/cgroup", "12:memory:/docker/abc\n1:name=systemd:/docker/abc\n0::/docker/abc\n"},
			{"/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes", "1073741824\n"},
		},
	}
	read := machine_memory_read_linux(fake_machine_source(&machine))
	testing.expect_value(t, read.cgroup_bytes, i64(1073741824))
	// A 1 GiB container on a 64 GiB host: 768 MiB, not 48 GiB.
	testing.expect_value(t, machine_memory_limit(read), i64(805306368))

	both := Fake_Machine {
		files = {
			{"/proc/meminfo", MEMINFO},
			{"/proc/self/cgroup", "4:memory:/a\n0::/a\n"},
			{"/sys/fs/cgroup/memory/a/memory.limit_in_bytes", "2147483648\n"},
			{"/sys/fs/cgroup/a/memory.max", "1073741824\n"},
		},
	}
	least := machine_memory_read_linux(fake_machine_source(&both))
	testing.expect_value(t, least.cgroup_bytes, i64(1073741824))
	testing.expect_value(t, machine_least(0, 5), i64(5))
	testing.expect_value(t, machine_least(7, 0), i64(7))
	testing.expect_value(t, machine_least(7, 5), i64(5))
	testing.expect_value(t, machine_least(0, 0), i64(0))
}

// Darwin has no cgroups: hw.memsize and the rlimits.
@(test)
machine_reads_darwin_memsize_and_rlimits :: proc(t: ^testing.T) {
	machine := Fake_Machine{memsize = 16 << 30, data = 1 << 40}
	read := machine_memory_read_darwin(fake_machine_source(&machine))
	testing.expect_value(t, read.physical_bytes, i64(16 << 30))
	testing.expect_value(t, read.data_bytes, i64(1 << 40))
	testing.expect_value(t, machine.reads, 0)
	testing.expect_value(t, machine_memory_limit(read), i64(12 << 30))
}

// The parsers: /proc/meminfo's MemTotal, /proc/self/cgroup's lines and byte
// counts, refusing what is not one.
@(test)
machine_parses_its_files :: proc(t: ^testing.T) {
	testing.expect_value(t, machine_meminfo_total(MEMINFO), i64(16384000) * 1024)
	testing.expect_value(t, machine_meminfo_total("MemFree: 1 kB\n"), i64(0))
	testing.expect_value(t, machine_parse_bytes("max\n"), i64(0))
	testing.expect_value(t, machine_parse_bytes(" 4096 \n"), i64(4096))
	testing.expect_value(t, machine_parse_bytes("-1"), i64(0))
	testing.expect_value(t, machine_parse_bytes("18446744073709551615"), max(i64))
	hierarchy, controllers, path, valid := machine_cgroup_line("4:memory,blkio:/a/b")
	testing.expect(t, valid, "a v1 line")
	testing.expect_value(t, hierarchy, "4")
	testing.expect_value(t, controllers, "memory,blkio")
	testing.expect_value(t, path, "/a/b")
	_, _, _, broken := machine_cgroup_line("0:/no-second-colon")
	testing.expect(t, !broken, "no path")
	_, _, _, relative := machine_cgroup_line("0::relative")
	testing.expect(t, !relative, "a relative path")
}
