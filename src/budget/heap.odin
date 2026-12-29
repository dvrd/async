package budget

import "base:sanitizer"
import "core:mem"
import "core:sync"

Slot_Heap :: struct {
	mu:         sync.Mutex,
	region:     Slot_Region,
	extensions: ^Block_Pool,
	tally:      ^Block_Tally,
	extended:   ^Slot_Heap_Extension,
	held:       int,
	live:       int,
	used:       int,
	peak:       int,
	refused:    int,
	orphan:     proc(user: rawptr),
	user:       rawptr,
}

Slot_Region :: struct {
	octets: []u8,
	first:  u32,
	high:   u32,
}

Slot_Heap_Extension :: struct {
	next:   ^Slot_Heap_Extension,
	live:   int,
	large:  bool,
	region: Slot_Region,
}

Slot_Heap_Block :: struct {
	size: u32,
	next: u32,
	free: bool,
}

SLOT_HEAP_ALIGNMENT :: 16
SLOT_HEAP_HEADER :: 16
SLOT_HEAP_LEAST :: 2 * SLOT_HEAP_HEADER
SLOT_HEAP_EXTENSION_HEADER :: 64
SLOT_REGION_END :: max(u32)
#assert(size_of(Slot_Heap_Block) <= SLOT_HEAP_HEADER)
#assert(size_of(Slot_Heap_Extension) <= SLOT_HEAP_EXTENSION_HEADER)

slot_heap_round :: proc(size: int) -> int {
	return (size + SLOT_HEAP_ALIGNMENT - 1) &~ (SLOT_HEAP_ALIGNMENT - 1)
}

slot_heap_init :: proc(heap: ^Slot_Heap, region: []u8, extensions: ^Block_Pool = nil) {
	assert(uintptr(raw_data(region)) % SLOT_HEAP_ALIGNMENT == 0 || len(region) == 0)
	assert(len(region) % SLOT_HEAP_ALIGNMENT == 0)
	assert(len(region) < int(SLOT_REGION_END))
	heap^ = {}
	slot_heap_extend(heap, extensions)
	slot_region_init(&heap.region, region)
}

slot_heap_extend :: proc(heap: ^Slot_Heap, extensions: ^Block_Pool) {
	if extensions == nil {
		heap.extensions = nil
		return
	}

	for pool in ([2]^Block_Pool{ extensions, extensions.large }) {
		if pool != nil {
			assert(slot_heap_most(pool) >= SLOT_HEAP_ALIGNMENT)
			assert(pool.block_bytes % SLOT_HEAP_ALIGNMENT == 0)
			assert(pool.block_bytes < int(SLOT_REGION_END))
		}
	}

	heap.extensions = extensions
}

slot_heap_most :: proc(extensions: ^Block_Pool) -> int {
	return extensions.block_bytes - SLOT_HEAP_EXTENSION_HEADER - SLOT_HEAP_HEADER
}

slot_heap_join_tally :: proc(heap: ^Slot_Heap, tally: ^Block_Tally) {
	sync.mutex_lock(&heap.mu)
	defer sync.mutex_unlock(&heap.mu)
	assert(heap.tally == nil && tally != nil)
	heap.tally = tally

	for at := heap.extended; at != nil; at = at.next {
		block_tally_add(tally, at.large, 1)
	}
}

slot_heap_leave_tally :: proc(heap: ^Slot_Heap) {
	sync.mutex_lock(&heap.mu)
	defer sync.mutex_unlock(&heap.mu)

	for at := heap.extended; at != nil; at = at.next {
		block_tally_add(heap.tally, at.large, -1)
	}

	heap.tally = nil
}

slot_region_init :: proc(region: ^Slot_Region, octets: []u8) {
	region^ = { first = SLOT_REGION_END }

	if len(octets) < SLOT_HEAP_LEAST {
		return
	}

	sanitizer.address_poison(octets)
	region.octets, region.first = octets, 0
	block := slot_region_header(region, 0)
	block^ = { size = u32(len(octets)), next = SLOT_REGION_END, free = true }
}

slot_region_wipe :: proc(region: ^Slot_Region) {
	used := region.octets[:region.high]
	sanitizer.address_unpoison(used)
	mem.zero_slice(used)
	region.high = 0
}

slot_heap_wipe :: proc(heap: ^Slot_Heap) {
	assert(heap.live == 0 && heap.extended == nil, "a slot heap is wiped once it is empty")
	slot_region_wipe(&heap.region)
}

slot_heap_allocator :: proc(heap: ^Slot_Heap) -> mem.Allocator {
	return { procedure = slot_heap_allocator_proc, data = heap }
}

slot_heap_live :: proc(heap: ^Slot_Heap) -> int {
	sync.mutex_lock(&heap.mu)
	defer sync.mutex_unlock(&heap.mu)

	return heap.live
}

slot_heap_held :: proc(heap: ^Slot_Heap) -> int {
	sync.mutex_lock(&heap.mu)
	defer sync.mutex_unlock(&heap.mu)

	return heap.held
}

slot_heap_orphan :: proc(heap: ^Slot_Heap, orphan: proc(user: rawptr), user: rawptr) -> bool {
	assert(orphan != nil)
	sync.mutex_lock(&heap.mu)
	defer sync.mutex_unlock(&heap.mu)

	if heap.live == 0 {
		return false
	}

	heap.orphan, heap.user = orphan, user
	return true
}

slot_heap_owns :: proc(heap: ^Slot_Heap, memory: rawptr) -> bool {
	return slot_region_owns(&heap.region, memory)
}

slot_region_owns :: proc(region: ^Slot_Region, memory: rawptr) -> bool {
	at := uintptr(memory)
	base := uintptr(raw_data(region.octets))

	return at >= base && at < base + uintptr(len(region.octets))
}

slot_heap_find :: proc(
	heap: ^Slot_Heap,
	memory: rawptr,
) -> (
	region: ^Slot_Region,
	extension: ^Slot_Heap_Extension,
	before: ^Slot_Heap_Extension,
	found: bool,
) {
	if slot_heap_owns(heap, memory) {
		return &heap.region, nil, nil, true
	}

	for at := heap.extended; at != nil; at = at.next {
		if slot_region_owns(&at.region, memory) {
			return &at.region, at, before, true
		}

		before = at
	}

	return nil, nil, nil, false
}

slot_region_header :: proc(region: ^Slot_Region, offset: u32) -> ^Slot_Heap_Block {
	header := region.octets[offset:][:SLOT_HEAP_HEADER]
	sanitizer.address_unpoison(header)

	return cast(^Slot_Heap_Block)raw_data(header)
}

slot_region_offset :: proc(region: ^Slot_Region, memory: rawptr) -> u32 {
	offset := int(uintptr(memory) - uintptr(raw_data(region.octets))) - SLOT_HEAP_HEADER
	assert(offset >= 0 && offset % SLOT_HEAP_ALIGNMENT == 0)

	return u32(offset)
}

slot_region_take :: proc(
	region: ^Slot_Region,
	size: int,
	zeroed: bool,
) -> (
	payload: []u8,
	taken: int,
) {
	if size <= 0 || size > len(region.octets) - SLOT_HEAP_HEADER {
		return nil, 0
	}

	need := u32(SLOT_HEAP_HEADER + slot_heap_round(size))
	link := &region.first

	for link^ != SLOT_REGION_END {
		offset := link^
		block := slot_region_header(region, offset)

		if block.size < need {
			link = &block.next
			continue
		}

		if block.size - need < SLOT_HEAP_LEAST {
			link^ = block.next
		} else {
			rest := slot_region_header(region, offset + need)
			rest^ = { size = block.size - need, next = block.next, free = true }
			block.size = need
			link^ = offset + need
		}

		block.free = false
		region.high = max(region.high, offset + block.size)
		payload = region.octets[int(offset) + SLOT_HEAP_HEADER:][:size]
		sanitizer.address_unpoison(payload)
		if zeroed do mem.zero_slice(payload)
		return payload, int(block.size)
	}

	return nil, 0
}

slot_region_give :: proc(region: ^Slot_Region, memory: rawptr) -> int {
	offset := slot_region_offset(region, memory)
	block := slot_region_header(region, offset)
	ensure(!block.free, "budget: a slot heap block given back twice")
	freed := int(block.size)
	payload := region.octets[int(offset) + SLOT_HEAP_HEADER:][:freed - SLOT_HEAP_HEADER]
	sanitizer.address_poison(payload)
	before := SLOT_REGION_END
	link := &region.first

	for link^ < offset {
		before = link^
		link = &slot_region_header(region, before).next
	}

	block.free, block.next = true, link^
	link^ = offset
	slot_region_join(region, offset)

	if before != SLOT_REGION_END {
		slot_region_join(region, before)
	}

	return freed
}

slot_region_join :: proc(region: ^Slot_Region, offset: u32) {
	block := slot_region_header(region, offset)

	if block.next != offset + block.size {
		return
	}

	next := slot_region_header(region, block.next)
	assert(next.free)
	joined := block.next
	block.size += next.size
	block.next = next.next
	sanitizer.address_poison(region.octets[joined:][:SLOT_HEAP_HEADER])
}

slot_region_block_size :: proc(region: ^Slot_Region, memory: rawptr) -> int {
	block := slot_region_header(region, slot_region_offset(region, memory))

	return int(block.size) - SLOT_HEAP_HEADER
}

slot_heap_take :: proc(heap: ^Slot_Heap, size: int, zeroed: bool) -> []u8 {
	payload, taken := slot_region_take(&heap.region, size, zeroed)

	for at := heap.extended; payload == nil && at != nil; at = at.next {
		if at.large {
			continue
		}

		payload, taken = slot_region_take(&at.region, size, zeroed)

		if payload != nil {
			at.live += 1
		}
	}

	if payload == nil {
		extension := slot_heap_extension_take(heap, size)

		if extension == nil {
			return nil
		}

		payload, taken = slot_region_take(&extension.region, size, zeroed)
		assert(payload != nil)
		extension.live += 1
	}

	heap.live += 1
	heap.used += taken
	heap.peak = max(heap.peak, heap.used)
	return payload
}

slot_heap_extension_take :: proc(heap: ^Slot_Heap, size: int) -> ^Slot_Heap_Extension {
	pool := heap.extensions

	if pool == nil || size <= 0 {
		return nil
	}

	large := size > slot_heap_most(pool)

	if large {
		pool = pool.large
	}

	if pool == nil || size > slot_heap_most(pool) || block_tally_refuses(heap.tally, pool, large) {
		return nil
	}

	block, error := block_take(pool)

	if error != nil {
		return nil
	}

	block_tally_add(heap.tally, large, 1)
	extension := cast(^Slot_Heap_Extension)block
	extension^ = { next = heap.extended, large = large }
	heap.extended = extension
	heap.held += 1
	slot_region_init(&extension.region, block[SLOT_HEAP_EXTENSION_HEADER:pool.block_bytes])
	return extension
}

slot_heap_give :: proc(
	heap: ^Slot_Heap,
	memory: rawptr,
) -> (
	orphan: proc(user: rawptr),
	user: rawptr,
	emptied: ^Slot_Heap_Extension,
) {
	region, extension, before, found := slot_heap_find(heap, memory)
	ensure(found, "budget: a slot heap given memory it did not grant")
	heap.used -= slot_region_give(region, memory)
	heap.live -= 1

	if extension != nil {
		extension.live -= 1

		if extension.live == 0 {
			if before == nil {
				heap.extended = extension.next
			} else {
				before.next = extension.next
			}

			block_tally_add(heap.tally, extension.large, -1)
			heap.held -= 1
			emptied = extension
		}
	}

	if heap.live == 0 && heap.orphan != nil {
		orphan, user = heap.orphan, heap.user
		heap.orphan, heap.user = nil, nil
	}

	return
}

slot_heap_alloc :: proc(
	heap: ^Slot_Heap,
	size, alignment: int,
	zeroed: bool,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	if size == 0 {
		return nil, nil
	}

	if alignment > SLOT_HEAP_ALIGNMENT {
		return nil, .Invalid_Argument
	}

	sync.mutex_lock(&heap.mu)
	defer sync.mutex_unlock(&heap.mu)
	payload := slot_heap_take(heap, size, zeroed)

	if payload == nil {
		heap.refused += 1
		return nil, .Out_Of_Memory
	}

	return payload, nil
}

slot_heap_free :: proc(heap: ^Slot_Heap, memory: rawptr) -> mem.Allocator_Error {
	if memory == nil {
		return nil
	}

	pool := heap.extensions
	sync.mutex_lock(&heap.mu)
	orphan, user, emptied := slot_heap_give(heap, memory)
	sync.mutex_unlock(&heap.mu)

	if emptied != nil {
		slot_region_wipe(&emptied.region)
		block_give(pool.large if emptied.large else pool, cast([^]u8)emptied)
	}

	if orphan != nil do orphan(user)
	return nil
}

slot_heap_resize :: proc(
	heap: ^Slot_Heap,
	memory: rawptr,
	old_size, size, alignment: int,
	zeroed: bool,
) -> ([]u8, mem.Allocator_Error) {
	if memory == nil {
		return slot_heap_alloc(heap, size, alignment, zeroed)
	}

	if size == 0 {
		return nil, slot_heap_free(heap, memory)
	}

	if alignment <= SLOT_HEAP_ALIGNMENT {
		sync.mutex_lock(&heap.mu)
		region, _, _, found := slot_heap_find(heap, memory)
		ensure(found, "budget: a slot heap given memory it did not grant")
		room := slot_region_block_size(region, memory)
		sync.mutex_unlock(&heap.mu)

		if size <= room {
			grown := ([^]u8)(memory)[:size]
			sanitizer.address_unpoison(grown)
			if zeroed && size > old_size do mem.zero_slice(grown[old_size:])
			return grown, nil
		}
	}

	grown, error := slot_heap_alloc(heap, size, alignment, zeroed)

	if error != nil {
		return nil, error
	}

	mem.copy(raw_data(grown), memory, min(old_size, size))
	_ = slot_heap_free(heap, memory)
	return grown, nil
}

slot_heap_allocator_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	heap := cast(^Slot_Heap)data

	switch mode {
	case .Alloc, .Alloc_Non_Zeroed:
		return slot_heap_alloc(heap, size, alignment, mode == .Alloc)
	case .Free:
		return nil, slot_heap_free(heap, old_memory)
	case .Resize, .Resize_Non_Zeroed:
		return slot_heap_resize(heap, old_memory, old_size, size, alignment, mode == .Resize)
	case .Query_Features:
		if old_memory != nil {
			(cast(^mem.Allocator_Mode_Set)old_memory)^ = {
				.Alloc,
				.Alloc_Non_Zeroed,
				.Free,
				.Resize,
				.Resize_Non_Zeroed,
				.Query_Features,
			}
		}

		return nil, nil
	case .Free_All, .Query_Info:
	}

	return nil, .Mode_Not_Implemented
}
