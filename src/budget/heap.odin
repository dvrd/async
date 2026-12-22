package budget

import "base:sanitizer"
import "core:mem"
import "core:sync"

Slot_Heap :: struct {
	mu:         sync.Mutex,
	region:     []u8,
	extensions: ^Block_Pool,
	extended:   ^Slot_Heap_Extension,
	held:       int,
	live:       int,
	used:       int,
	peak:       int,
	refused:    int,
	orphan:     proc(user: rawptr),
	user:       rawptr,
}

Slot_Heap_Extension :: struct {
	next: ^Slot_Heap_Extension,
	live: int,
}

Slot_Heap_Block :: struct {
	size:     u32,
	previous: u32,
	free:     bool,
}

SLOT_HEAP_ALIGNMENT :: 16
SLOT_HEAP_HEADER :: 16
SLOT_HEAP_LEAST :: 2 * SLOT_HEAP_HEADER
SLOT_HEAP_EXTENSION_HEADER :: 64
#assert(size_of(Slot_Heap_Block) <= SLOT_HEAP_HEADER)
#assert(size_of(Slot_Heap_Extension) <= SLOT_HEAP_EXTENSION_HEADER)

slot_heap_round :: proc(size: int) -> int {
	return (size + SLOT_HEAP_ALIGNMENT - 1) &~ (SLOT_HEAP_ALIGNMENT - 1)
}

slot_heap_init :: proc(heap: ^Slot_Heap, region: []u8, extensions: ^Block_Pool = nil) {
	assert(uintptr(raw_data(region)) % SLOT_HEAP_ALIGNMENT == 0 || len(region) == 0)
	assert(len(region) % SLOT_HEAP_ALIGNMENT == 0)
	assert(len(region) <= int(max(u32)))
	heap^ = { region = region }
	slot_heap_extend(heap, extensions)

	if len(region) < SLOT_HEAP_LEAST {
		heap.region = nil
		return
	}

	slot_region_init(region)
}

slot_heap_extend :: proc(heap: ^Slot_Heap, extensions: ^Block_Pool) {
	if extensions == nil {
		heap.extensions = nil
		return
	}

	room := extensions.block_bytes - SLOT_HEAP_EXTENSION_HEADER
	assert(room >= SLOT_HEAP_LEAST && room % SLOT_HEAP_ALIGNMENT == 0 && room <= int(max(u32)))
	heap.extensions = extensions
}

slot_heap_extension_bytes :: proc(heap: ^Slot_Heap) -> int {
	if heap.extensions == nil {
		return 0
	}

	return heap.extensions.block_bytes - SLOT_HEAP_EXTENSION_HEADER
}

slot_region_init :: proc(region: []u8) {
	sanitizer.address_poison(region)
	block := slot_region_header(region, 0)
	block^ = { size = u32(len(region)), free = true }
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
	return heap.region != nil && slot_region_owns(heap.region, memory)
}

slot_region_owns :: proc(region: []u8, memory: rawptr) -> bool {
	at := uintptr(memory)
	base := uintptr(raw_data(region))

	return at >= base && at < base + uintptr(len(region))
}

slot_extension_region :: proc(heap: ^Slot_Heap, extension: ^Slot_Heap_Extension) -> []u8 {
	block := cast([^]u8)extension

	return block[SLOT_HEAP_EXTENSION_HEADER:heap.extensions.block_bytes]
}

slot_heap_find :: proc(
	heap: ^Slot_Heap,
	memory: rawptr,
) -> (
	region: []u8,
	extension: ^Slot_Heap_Extension,
	before: ^Slot_Heap_Extension,
	found: bool,
) {
	if slot_heap_owns(heap, memory) {
		return heap.region, nil, nil, true
	}

	for at := heap.extended; at != nil; at = at.next {
		inside := slot_extension_region(heap, at)

		if slot_region_owns(inside, memory) {
			return inside, at, before, true
		}

		before = at
	}

	return nil, nil, nil, false
}

slot_region_header :: proc(region: []u8, offset: int) -> ^Slot_Heap_Block {
	header := region[offset:][:SLOT_HEAP_HEADER]
	sanitizer.address_unpoison(header)

	return cast(^Slot_Heap_Block)raw_data(header)
}

slot_region_take :: proc(region: []u8, size: int, zeroed: bool) -> (payload: []u8, taken: int) {
	if region == nil || size <= 0 || size > len(region) {
		return nil, 0
	}

	need := SLOT_HEAP_HEADER + slot_heap_round(size)
	offset := 0

	for offset < len(region) {
		block := slot_region_header(region, offset)

		if block.free && int(block.size) >= need {
			slot_region_split(region, offset, need)
			block.free = false
			payload = region[offset + SLOT_HEAP_HEADER:][:size]
			sanitizer.address_unpoison(payload)
			if zeroed do mem.zero_slice(payload)
			return payload, int(block.size)
		}

		offset += int(block.size)
	}

	return nil, 0
}

slot_region_split :: proc(region: []u8, offset, need: int) {
	block := slot_region_header(region, offset)
	rest := int(block.size) - need

	if rest < SLOT_HEAP_LEAST {
		return
	}

	block.size = u32(need)
	after := offset + need
	tail := slot_region_header(region, after)
	tail^ = { size = u32(rest), previous = u32(need), free = true }
	slot_region_link_next(region, after)
}

slot_region_link_next :: proc(region: []u8, offset: int) {
	block := slot_region_header(region, offset)
	next := offset + int(block.size)

	if next < len(region) {
		slot_region_header(region, next).previous = block.size
	}
}

slot_region_give :: proc(region: []u8, memory: rawptr) -> int {
	offset := int(uintptr(memory) - uintptr(raw_data(region))) - SLOT_HEAP_HEADER
	assert(offset >= 0 && offset % SLOT_HEAP_ALIGNMENT == 0)
	block := slot_region_header(region, offset)
	ensure(!block.free, "budget: a slot heap block given back twice")
	block.free = true
	freed := int(block.size)
	payload := region[offset + SLOT_HEAP_HEADER:][:int(block.size) - SLOT_HEAP_HEADER]
	sanitizer.address_poison(payload)
	next := offset + int(block.size)

	if next < len(region) {
		following := slot_region_header(region, next)

		if following.free {
			block.size += following.size
			sanitizer.address_poison(region[next:][:SLOT_HEAP_HEADER])
			slot_region_link_next(region, offset)
		}
	}

	if block.previous != 0 {
		before := offset - int(block.previous)
		earlier := slot_region_header(region, before)

		if earlier.free {
			earlier.size += block.size
			sanitizer.address_poison(region[offset:][:SLOT_HEAP_HEADER])
			slot_region_link_next(region, before)
		}
	}

	return freed
}

slot_region_block_size :: proc(region: []u8, memory: rawptr) -> int {
	offset := int(uintptr(memory) - uintptr(raw_data(region))) - SLOT_HEAP_HEADER

	return int(slot_region_header(region, offset).size) - SLOT_HEAP_HEADER
}

slot_heap_take :: proc(heap: ^Slot_Heap, size: int, zeroed: bool) -> []u8 {
	payload, taken := slot_region_take(heap.region, size, zeroed)

	for at := heap.extended; payload == nil && at != nil; at = at.next {
		payload, taken = slot_region_take(slot_extension_region(heap, at), size, zeroed)

		if payload != nil {
			at.live += 1
		}
	}

	room := slot_heap_extension_bytes(heap)

	fits := size > 0 && size <= room && SLOT_HEAP_HEADER + slot_heap_round(size) <= room

	if payload == nil && fits {
		extension := slot_heap_extension_take(heap)

		if extension != nil {
			payload, taken = slot_region_take(slot_extension_region(heap, extension), size, zeroed)
			assert(payload != nil)
			extension.live += 1
		}
	}

	if payload == nil {
		return nil
	}

	heap.live += 1
	heap.used += taken
	heap.peak = max(heap.peak, heap.used)
	return payload
}

slot_heap_extension_take :: proc(heap: ^Slot_Heap) -> ^Slot_Heap_Extension {
	block, error := block_take(heap.extensions)

	if error != nil {
		return nil
	}

	extension := cast(^Slot_Heap_Extension)block
	extension^ = { next = heap.extended }
	heap.extended = extension
	heap.held += 1
	slot_region_init(slot_extension_region(heap, extension))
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
	if emptied != nil do block_give(pool, cast([^]u8)emptied)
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
