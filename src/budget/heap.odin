package budget

import "base:sanitizer"
import "core:mem"
import "core:sync"

Slot_Heap :: struct {
	mu:       sync.Mutex,
	region:   []u8,
	fallback: mem.Allocator,
	live:     int,
	used:     int,
	peak:     int,
	spilled:  int,
	spills:   int,
	orphan:   proc(user: rawptr),
	user:     rawptr,
}

Slot_Heap_Block :: struct {
	size:     u32,
	previous: u32,
	free:     bool,
}

SLOT_HEAP_ALIGNMENT :: 16
SLOT_HEAP_HEADER :: 16
SLOT_HEAP_LEAST :: 2 * SLOT_HEAP_HEADER
#assert(size_of(Slot_Heap_Block) <= SLOT_HEAP_HEADER)

slot_heap_round :: proc(size: int) -> int {
	return (size + SLOT_HEAP_ALIGNMENT - 1) &~ (SLOT_HEAP_ALIGNMENT - 1)
}

slot_heap_init :: proc(heap: ^Slot_Heap, region: []u8, fallback: mem.Allocator) {
	assert(uintptr(raw_data(region)) % SLOT_HEAP_ALIGNMENT == 0 || len(region) == 0)
	assert(len(region) % SLOT_HEAP_ALIGNMENT == 0)
	assert(len(region) <= int(max(u32)))
	heap^ = { region = region, fallback = fallback }

	if len(region) < SLOT_HEAP_LEAST {
		heap.region = nil
		return
	}

	sanitizer.address_poison(region)
	block := slot_heap_header(heap, 0)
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
	at := uintptr(memory)
	base := uintptr(raw_data(heap.region))

	return heap.region != nil && at >= base && at < base + uintptr(len(heap.region))
}

slot_heap_header :: proc(heap: ^Slot_Heap, offset: int) -> ^Slot_Heap_Block {
	header := heap.region[offset:][:SLOT_HEAP_HEADER]
	sanitizer.address_unpoison(header)

	return cast(^Slot_Heap_Block)raw_data(header)
}

slot_heap_take :: proc(heap: ^Slot_Heap, size: int, zeroed: bool) -> []u8 {
	if heap.region == nil || size <= 0 || size > len(heap.region) {
		return nil
	}

	need := SLOT_HEAP_HEADER + slot_heap_round(size)
	offset := 0

	for offset < len(heap.region) {
		block := slot_heap_header(heap, offset)

		if block.free && int(block.size) >= need {
			slot_heap_split(heap, offset, need)
			block.free = false
			heap.live += 1
			heap.used += int(block.size)
			heap.peak = max(heap.peak, heap.used)
			payload := heap.region[offset + SLOT_HEAP_HEADER:][:size]
			sanitizer.address_unpoison(payload)
			if zeroed do mem.zero_slice(payload)
			return payload
		}

		offset += int(block.size)
	}

	return nil
}

slot_heap_split :: proc(heap: ^Slot_Heap, offset, need: int) {
	block := slot_heap_header(heap, offset)
	rest := int(block.size) - need

	if rest < SLOT_HEAP_LEAST {
		return
	}

	block.size = u32(need)
	after := offset + need
	tail := slot_heap_header(heap, after)
	tail^ = { size = u32(rest), previous = u32(need), free = true }
	slot_heap_link_next(heap, after)
}

slot_heap_link_next :: proc(heap: ^Slot_Heap, offset: int) {
	block := slot_heap_header(heap, offset)
	next := offset + int(block.size)

	if next < len(heap.region) {
		slot_heap_header(heap, next).previous = block.size
	}
}

slot_heap_give :: proc(
	heap: ^Slot_Heap,
	memory: rawptr,
) -> (
	orphan: proc(user: rawptr),
	user: rawptr,
) {
	offset := int(uintptr(memory) - uintptr(raw_data(heap.region))) - SLOT_HEAP_HEADER
	assert(offset >= 0 && offset % SLOT_HEAP_ALIGNMENT == 0)
	block := slot_heap_header(heap, offset)
	ensure(!block.free, "budget: a slot heap block given back twice")
	block.free = true
	heap.live -= 1
	heap.used -= int(block.size)
	payload := heap.region[offset + SLOT_HEAP_HEADER:][:int(block.size) - SLOT_HEAP_HEADER]
	sanitizer.address_poison(payload)
	next := offset + int(block.size)

	if next < len(heap.region) {
		following := slot_heap_header(heap, next)

		if following.free {
			block.size += following.size
			sanitizer.address_poison(heap.region[next:][:SLOT_HEAP_HEADER])
			slot_heap_link_next(heap, offset)
		}
	}

	if block.previous != 0 {
		before := offset - int(block.previous)
		earlier := slot_heap_header(heap, before)

		if earlier.free {
			earlier.size += block.size
			sanitizer.address_poison(heap.region[offset:][:SLOT_HEAP_HEADER])
			slot_heap_link_next(heap, before)
		}
	}

	if heap.live == 0 && heap.orphan != nil {
		orphan, user = heap.orphan, heap.user
		heap.orphan, heap.user = nil, nil
	}

	return
}

slot_heap_block_size :: proc(heap: ^Slot_Heap, memory: rawptr) -> int {
	offset := int(uintptr(memory) - uintptr(raw_data(heap.region))) - SLOT_HEAP_HEADER

	return int(slot_heap_header(heap, offset).size) - SLOT_HEAP_HEADER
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

	if alignment <= SLOT_HEAP_ALIGNMENT {
		sync.mutex_lock(&heap.mu)
		payload := slot_heap_take(heap, size, zeroed)

		if payload == nil do heap.spills += 1
		sync.mutex_unlock(&heap.mu)
		if payload != nil do return payload, nil
	}

	mode := mem.Allocator_Mode.Alloc if zeroed else .Alloc_Non_Zeroed
	result, error := heap.fallback.procedure(heap.fallback.data, mode, size, alignment, nil, 0)

	if error == nil {
		sync.atomic_add(&heap.spilled, 1)
	}

	return result, error
}

slot_heap_free :: proc(heap: ^Slot_Heap, memory: rawptr) -> mem.Allocator_Error {
	if memory == nil {
		return nil
	}

	if !slot_heap_owns(heap, memory) {
		_, error := heap.fallback.procedure(heap.fallback.data, .Free, 0, 0, memory, 0)

		if error == nil {
			sync.atomic_sub(&heap.spilled, 1)
		}

		return error
	}

	sync.mutex_lock(&heap.mu)
	orphan, user := slot_heap_give(heap, memory)
	sync.mutex_unlock(&heap.mu)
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

	if slot_heap_owns(heap, memory) && alignment <= SLOT_HEAP_ALIGNMENT {
		sync.mutex_lock(&heap.mu)
		room := slot_heap_block_size(heap, memory)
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
