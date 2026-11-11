#+build darwin
package spikes126

import "core:mem"
import "core:sync"
import "core:time"

// Model slot is 56 bytes because OKAMI-107 copied 1848 bytes for 33 waiters.
// lifecycle_test checks reserve_measured against this constant. A mismatch
// means this copy benchmark is not the production Waiter size.

SLOT_BYTES :: 56
OFF_GEN :: 0
OFF_LIVE :: 4
OFF_DEADLINE :: 8
OFF_CANCEL :: 16

Vector_Slots :: struct {
	raw:        []byte,
	capacity:   int,
	free:       []int,
	free_count: int,
	live:       int,
	mu:         sync.Mutex,
}

Segmented_Slots :: struct {
	pages:       [dynamic][]byte,
	page_slots:  int,
	capacity:    int,
	free_head:   int,
	live:        int,
	mu:          sync.Mutex,
	allocator:   mem.Allocator,
}

slot_at :: proc(raw: []byte, index: int) -> [^]byte {
	return raw_data(raw[index * SLOT_BYTES:])
}

read_u32 :: proc(p: [^]byte, offset: int) -> u32 {
	return (^u32)(uintptr(p) + uintptr(offset))^
}

write_u32 :: proc(p: [^]byte, offset: int, value: u32) {
	(^u32)(uintptr(p) + uintptr(offset))^ = value
}

read_int :: proc(p: [^]byte, offset: int) -> int {
	return (^int)(uintptr(p) + uintptr(offset))^
}

write_int :: proc(p: [^]byte, offset: int, value: int) {
	(^int)(uintptr(p) + uintptr(offset))^ = value
}

vector_init :: proc(v: ^Vector_Slots, capacity: int, allocator: mem.Allocator) -> bool {
	raw, err := make([]byte, capacity * SLOT_BYTES, allocator)
	if err != nil do return false
	free, free_err := make([]int, capacity, allocator)
	if free_err != nil {
		delete(raw, allocator)
		return false
	}
	v.raw = raw
	v.capacity = capacity
	v.free = free
	v.free_count = capacity
	for i in 0 ..< capacity do free[i] = capacity - 1 - i
	return true
}

vector_destroy :: proc(v: ^Vector_Slots, allocator: mem.Allocator) {
	delete(v.raw, allocator)
	delete(v.free, allocator)
	v^ = {}
}

// Copy every slot and the free stack, then publish. Failure frees only the
// staged buffers. Matches capacity_storage_allocate/commit rollback.
vector_grow :: proc(v: ^Vector_Slots, capacity: int, allocator: mem.Allocator) -> bool {
	if capacity <= v.capacity do return true
	raw, err := make([]byte, capacity * SLOT_BYTES, allocator)
	if err != nil do return false
	free, free_err := make([]int, capacity, allocator)
	if free_err != nil {
		delete(raw, allocator)
		return false
	}
	copy(raw, v.raw)
	copy(free, v.free[:v.free_count])
	free_count := v.free_count
	for i in v.capacity ..< capacity {
		free[free_count] = i
		free_count += 1
	}
	delete(v.raw, allocator)
	delete(v.free, allocator)
	v.raw = raw
	v.free = free
	v.free_count = free_count
	v.capacity = capacity
	return true
}

vector_slot :: proc(v: ^Vector_Slots, index: int) -> [^]byte {
	return slot_at(v.raw, index)
}

segment_init :: proc(s: ^Segmented_Slots, page_slots: int, allocator: mem.Allocator) -> bool {
	s.allocator = allocator
	s.page_slots = page_slots
	s.free_head = -1
	return segment_append(s, allocator)
}

segment_destroy :: proc(s: ^Segmented_Slots) {
	for page in s.pages do delete(page, s.allocator)
	delete(s.pages)
	s^ = {}
}

segment_append :: proc(s: ^Segmented_Slots, allocator: mem.Allocator) -> bool {
	page, err := make([]byte, s.page_slots * SLOT_BYTES, allocator)
	if err != nil do return false
	base := s.capacity
	// Publish the page only after its free links are written. On append
	// failure the previous pages and free head stay as they were.
	if _, append_err := append(&s.pages, page); append_err != nil {
		delete(page, allocator)
		return false
	}
	for i := s.page_slots - 1; i >= 0; i -= 1 {
		pointer := slot_at(page, i)
		write_int(pointer, OFF_CANCEL, s.free_head)
		s.free_head = base + i
	}
	s.capacity += s.page_slots
	return true
}

segment_slot :: proc(s: ^Segmented_Slots, index: int) -> [^]byte {
	page := index / s.page_slots
	offset := index % s.page_slots
	return slot_at(s.pages[page], offset)
}

Handle :: struct {
	token: u64,
}

alloc_common :: proc(pointer: [^]byte, index: int) -> Handle {
	generation := read_u32(pointer, OFF_GEN) + 1
	if generation == 0 do generation = 1
	write_u32(pointer, OFF_GEN, generation)
	write_u32(pointer, OFF_LIVE, 1)
	write_u32(pointer, OFF_DEADLINE, 0)
	write_int(pointer, OFF_CANCEL, 0)
	return {token = (u64(generation) << 32) | u64(index + 1)}
}

vector_alloc :: proc(v: ^Vector_Slots) -> (Handle, bool) {
	if v.free_count == 0 do return {}, false
	v.free_count -= 1
	index := v.free[v.free_count]
	v.live += 1
	return alloc_common(vector_slot(v, index), index), true
}

segment_alloc :: proc(s: ^Segmented_Slots) -> (Handle, bool) {
	if s.free_head < 0 do return {}, false
	index := s.free_head
	pointer := segment_slot(s, index)
	s.free_head = read_int(pointer, OFF_CANCEL)
	s.live += 1
	return alloc_common(pointer, index), true
}

vector_lookup :: proc(v: ^Vector_Slots, handle: Handle) -> ([^]byte, bool) {
	index := int(u32(handle.token)) - 1
	if index < 0 || index >= v.capacity do return nil, false
	pointer := vector_slot(v, index)
	if read_u32(pointer, OFF_LIVE) == 0 do return nil, false
	if read_u32(pointer, OFF_GEN) != u32(handle.token >> 32) do return nil, false
	return pointer, true
}

segment_lookup :: proc(s: ^Segmented_Slots, handle: Handle) -> ([^]byte, bool) {
	index := int(u32(handle.token)) - 1
	if index < 0 || index >= s.capacity do return nil, false
	pointer := segment_slot(s, index)
	if read_u32(pointer, OFF_LIVE) == 0 do return nil, false
	if read_u32(pointer, OFF_GEN) != u32(handle.token >> 32) do return nil, false
	return pointer, true
}

vector_close :: proc(v: ^Vector_Slots, handle: Handle) -> bool {
	pointer, ok := vector_lookup(v, handle)
	if !ok do return false
	index := int(u32(handle.token)) - 1
	write_u32(pointer, OFF_LIVE, 0)
	v.free[v.free_count] = index
	v.free_count += 1
	v.live -= 1
	return true
}

segment_close :: proc(s: ^Segmented_Slots, handle: Handle) -> bool {
	pointer, ok := segment_lookup(s, handle)
	if !ok do return false
	index := int(u32(handle.token)) - 1
	write_u32(pointer, OFF_LIVE, 0)
	write_int(pointer, OFF_CANCEL, s.free_head)
	s.free_head = index
	s.live -= 1
	return true
}

vector_cancel :: proc(v: ^Vector_Slots, handle: Handle) -> bool {
	pointer, ok := vector_lookup(v, handle)
	if !ok do return false
	write_int(pointer, OFF_CANCEL, 1)
	_, still := vector_lookup(v, handle)
	return still
}

segment_cancel :: proc(s: ^Segmented_Slots, handle: Handle) -> bool {
	pointer, ok := segment_lookup(s, handle)
	if !ok do return false
	write_int(pointer, OFF_CANCEL, 1)
	return true
}

vector_shutdown :: proc(v: ^Vector_Slots) {
	for index in 0 ..< v.capacity {
		pointer := vector_slot(v, index)
		if read_u32(pointer, OFF_LIVE) == 0 do continue
		write_u32(pointer, OFF_LIVE, 0)
		v.free[v.free_count] = index
		v.free_count += 1
		v.live -= 1
	}
}

segment_shutdown :: proc(s: ^Segmented_Slots) {
	for index in 0 ..< s.capacity {
		pointer := segment_slot(s, index)
		if read_u32(pointer, OFF_LIVE) == 0 do continue
		write_u32(pointer, OFF_LIVE, 0)
		write_int(pointer, OFF_CANCEL, s.free_head)
		s.free_head = index
		s.live -= 1
	}
}

vector_scan_deadlines :: proc(v: ^Vector_Slots, now: i64) -> int {
	found := 0
	for index in 0 ..< v.capacity {
		pointer := vector_slot(v, index)
		if read_u32(pointer, OFF_LIVE) == 0 do continue
		deadline := i64(read_u32(pointer, OFF_DEADLINE))
		if deadline > 0 && deadline <= now do found += 1
	}
	return found
}

segment_scan_deadlines :: proc(s: ^Segmented_Slots, now: i64) -> int {
	found := 0
	for index in 0 ..< s.capacity {
		pointer := segment_slot(s, index)
		if read_u32(pointer, OFF_LIVE) == 0 do continue
		deadline := i64(read_u32(pointer, OFF_DEADLINE))
		if deadline > 0 && deadline <= now do found += 1
	}
	return found
}

measure_vector_growth :: proc(samples: []i64, from, to: int, allocator: mem.Allocator) {
	for &sample in samples {
		v: Vector_Slots
		assert(vector_init(&v, from, allocator))
		sync.lock(&v.mu)
		start := time.tick_now()
		ok := vector_grow(&v, to, allocator)
		sample = i64(time.tick_diff(start, time.tick_now()))
		sync.unlock(&v.mu)
		assert(ok && v.capacity == to)
		vector_destroy(&v, allocator)
	}
}

measure_segment_growth :: proc(samples: []i64, page_slots, target: int, allocator: mem.Allocator) {
	pages := (target + page_slots - 1) / page_slots
	for &sample in samples {
		s: Segmented_Slots
		assert(segment_init(&s, page_slots, allocator))
		sync.lock(&s.mu)
		start := time.tick_now()
		ok := true
		for s.capacity < target && ok {
			ok = segment_append(&s, allocator)
		}
		sample = i64(time.tick_diff(start, time.tick_now()))
		sync.unlock(&s.mu)
		assert(ok && s.capacity >= target && len(s.pages) == pages)
		segment_destroy(&s)
	}
}

measure_vector_lookup :: proc(samples: []i64, capacity, ops: int, allocator: mem.Allocator) -> u64 {
	v: Vector_Slots
	assert(vector_init(&v, capacity, allocator))
	defer vector_destroy(&v, allocator)
	handles := make([]Handle, capacity) or_else panic("handles")
	defer delete(handles)
	for i in 0 ..< capacity {
		handle, ok := vector_alloc(&v)
		assert(ok)
		handles[i] = handle
		write_u32(vector_slot(&v, i), OFF_DEADLINE, u32(i + 1))
	}
	sink: u64
	for &sample in samples {
		start := time.tick_now()
		for i in 0 ..< ops {
			pointer, ok := vector_lookup(&v, handles[i % capacity])
			assert(ok)
			sink += u64(read_u32(pointer, OFF_GEN))
		}
		sink += u64(vector_scan_deadlines(&v, i64(capacity)))
		sample = i64(time.tick_diff(start, time.tick_now()))
	}
	return sink
}

measure_segment_lookup :: proc(
	samples: []i64,
	page_slots, capacity, ops: int,
	allocator: mem.Allocator,
) -> u64 {
	s: Segmented_Slots
	assert(segment_init(&s, page_slots, allocator))
	for s.capacity < capacity {
		assert(segment_append(&s, allocator))
	}
	defer segment_destroy(&s)
	handles := make([]Handle, capacity) or_else panic("handles")
	defer delete(handles)
	for i in 0 ..< capacity {
		handle, ok := segment_alloc(&s)
		assert(ok)
		handles[i] = handle
		write_u32(segment_slot(&s, i), OFF_DEADLINE, u32(i + 1))
	}
	sink: u64
	for &sample in samples {
		start := time.tick_now()
		for i in 0 ..< ops {
			pointer, ok := segment_lookup(&s, handles[i % capacity])
			assert(ok)
			sink += u64(read_u32(pointer, OFF_GEN))
		}
		sink += u64(segment_scan_deadlines(&s, i64(capacity)))
		sample = i64(time.tick_diff(start, time.tick_now()))
	}
	return sink
}

// Sparse scan after a high-water allocation with few live deadlines. This is
// the retained-capacity case from the 2026-11-06 review, not the 107 cell.
measure_sparse :: proc(page_slots: int, allocator: mem.Allocator) -> (vector_ns, segment_ns: i64, found: int) {
	capacity := 4096
	live := 64
	v: Vector_Slots
	assert(vector_init(&v, 64, allocator))
	assert(vector_grow(&v, capacity, allocator))
	defer vector_destroy(&v, allocator)
	s: Segmented_Slots
	assert(segment_init(&s, page_slots, allocator))
	for s.capacity < capacity {
		assert(segment_append(&s, allocator))
	}
	defer segment_destroy(&s)
	for i in 0 ..< live {
		index := i * (capacity / live)
		write_u32(vector_slot(&v, index), OFF_LIVE, 1)
		write_u32(vector_slot(&v, index), OFF_DEADLINE, 1)
		write_u32(segment_slot(&s, index), OFF_LIVE, 1)
		write_u32(segment_slot(&s, index), OFF_DEADLINE, 1)
	}
	start := time.tick_now()
	vector_found := 0
	for _ in 0 ..< 200 {
		vector_found += vector_scan_deadlines(&v, 1)
	}
	vector_ns = i64(time.tick_diff(start, time.tick_now()))
	start = time.tick_now()
	segment_found := 0
	for _ in 0 ..< 200 {
		segment_found += segment_scan_deadlines(&s, 1)
	}
	segment_ns = i64(time.tick_diff(start, time.tick_now()))
	assert(vector_found == segment_found)
	return vector_ns, segment_ns, vector_found
}
