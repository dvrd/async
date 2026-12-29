package budget

import "base:sanitizer"
import "core:sync"
@(require) import "core:sys/linux"
import "core:sys/posix"

Block_Demand :: struct {
	region:      []u8,
	block_bytes: int,
	page_bytes:  int,
	keep:        int,
	next:        []u32,
	absent:      u32,
	absents:     int,
	bytes:       i64,
	gauge:       ^i64,
}

BLOCK_PRESENT :: max(u32)

block_demand_init :: proc(
	demand: ^Block_Demand,
	region: []u8,
	block_bytes: int,
	next: []u32,
	keep: int,
	gauge: ^i64,
) {
	count := len(region) / block_bytes
	assert(count > 0 && u64(count) < u64(BLOCK_PRESENT))
	assert(len(next) == count)
	assert(keep >= 0)
	demand^ = {
		region      = region,
		block_bytes = block_bytes,
		page_bytes  = system_page_bytes(),
		keep        = keep,
		next        = next,
		absents     = count,
		gauge       = gauge,
	}

	for &after, index in next {
		after = u32(index + 1)
	}

	sanitizer.address_poison(region)
}

block_demand_end :: proc(demand: ^Block_Demand) {
	gauge_add(demand.gauge, -demand.bytes)
	demand^ = {}
}

block_demand_on :: proc(demand: ^Block_Demand) -> bool {
	return len(demand.next) > 0
}

block_demand_take :: proc(demand: ^Block_Demand) -> ^Block_Link {
	if demand.absents == 0 do return nil
	index := int(demand.absent)
	first, last := block_demand_pages(demand, index)

	demand.absent = demand.next[index]
	demand.absents -= 1
	demand.next[index] = BLOCK_PRESENT
	block_demand_count(demand, last - first)
	block := demand.region[index * demand.block_bytes:][:demand.block_bytes]
	sanitizer.address_unpoison(block[:size_of(Block_Link)])
	return cast(^Block_Link)raw_data(block)
}

block_demand_give :: proc(demand: ^Block_Demand, link: ^Block_Link) {
	offset := int(uintptr(link) - uintptr(raw_data(demand.region)))
	index := offset / demand.block_bytes

	assert(index < len(demand.next) && index * demand.block_bytes == offset)
	assert(demand.next[index] == BLOCK_PRESENT)
	demand.next[index] = demand.absent
	demand.absent = u32(index)
	demand.absents += 1
	first, last := block_demand_pages(demand, index)

	block_demand_count(demand, first - last)
	if first < last {
		pages := block_demand_page(demand, first)[:(last - first) * demand.page_bytes]
		memory_give_back(pages)
		sanitizer.address_poison(pages)
	}

	sanitizer.address_poison(demand.region[offset:][:demand.block_bytes])
}

block_demand_count :: proc(demand: ^Block_Demand, pages: int) {
	bytes := i64(pages) * i64(demand.page_bytes)
	before := sync.atomic_add(&demand.bytes, bytes)
	assert(before + bytes >= 0)
	gauge_add(demand.gauge, bytes)
}

block_demand_held :: proc(demand: ^Block_Demand) -> i64 {
	return sync.atomic_load(&demand.bytes)
}

block_demand_lead :: proc(demand: ^Block_Demand) -> int {
	return int(uintptr(raw_data(demand.region)) % uintptr(demand.page_bytes))
}

block_demand_page :: proc(demand: ^Block_Demand, page: int) -> [^]u8 {
	return raw_data(demand.region)[page * demand.page_bytes - block_demand_lead(demand):]
}

block_demand_pages :: proc(demand: ^Block_Demand, index: int) -> (first, last: int) {
	lead := block_demand_lead(demand)
	start := lead + index * demand.block_bytes
	end := start + demand.block_bytes
	within := (lead + demand.page_bytes - 1) / demand.page_bytes
	beyond := (lead + len(demand.region)) / demand.page_bytes

	first = max(start / demand.page_bytes, within)
	last = min((end + demand.page_bytes - 1) / demand.page_bytes, beyond)

	for first < last && block_demand_shared(demand, first, index) {
		first += 1
	}

	for first < last && block_demand_shared(demand, last - 1, index) {
		last -= 1
	}

	return first, max(first, last)
}

block_demand_shared :: proc(demand: ^Block_Demand, page, index: int) -> bool {
	start := page * demand.page_bytes - block_demand_lead(demand)
	last := min((start + demand.page_bytes - 1) / demand.block_bytes, len(demand.next) - 1)
	assert(start >= 0)

	for other in start / demand.block_bytes ..= last {
		if other != index && demand.next[other] == BLOCK_PRESENT do return true
	}

	return false
}

system_page_bytes :: proc() -> int {
	bytes := int(posix.sysconf(._PAGESIZE))
	assert(bytes >= REGION_PAGE_BYTES)
	return bytes
}

memory_small_pages :: proc(pages: []u8) {
	when ODIN_OS == .Linux {
		_ = linux.madvise(raw_data(pages), uint(len(pages)), .NOHUGEPAGE)
	}
}

memory_give_back :: proc(pages: []u8) {
	when ODIN_OS == .Linux {
		_ = linux.madvise(raw_data(pages), uint(len(pages)), .DONTNEED)
	} else {
		flags := posix.Map_Flags { .ANONYMOUS, .PRIVATE, .FIXED }
		base := posix.mmap(raw_data(pages), uint(len(pages)), { .READ, .WRITE }, flags)
		assert(base == raw_data(pages))
	}
}
