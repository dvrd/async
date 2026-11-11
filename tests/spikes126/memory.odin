#+build darwin
package spikes126

import "base:runtime"
import "core:mem"
import "core:thread"
import "core:time"

// Sizes copied from the current consumers, not imported from them:
// saba TLS_State.input is 16 KiB; connection arenas use 16 KiB blocks and
// 8 KiB out-of-band; websocket default frames are 64 KiB. Plain bodies use
// the OKAMI-107 1 KiB payload plus the 512-byte embedded header. The 2 MiB
// body is the research spike's large response, not a 107 cell. Async itself
// borrows read/write buffers only for the call and does not pool them.

PLAIN_BYTES :: 512 + 1024
TLS_BYTES :: 16 * 1024
FRAME_BYTES :: 64 * 1024
MESSAGE_BYTES :: 1 * 1024 * 1024
LARGE_BYTES :: 2 * 1024 * 1024
ARENA_BLOCK :: 16 * 1024
ARENA_OUT_BAND :: 8 * 1024
MAX_HELD :: 32

Strategy :: enum {
	Arena,
	Owned,
	Slab_Bounded,
	Slab_Unbounded,
}

Holder :: struct {
	bytes:     []byte,
	arena:     mem.Dynamic_Arena,
	has_arena: bool,
}

Class :: struct {
	size, cap: int,
	free:      [dynamic][]byte,
}

Slab :: struct {
	bounded:   bool,
	classes:   [dynamic]Class,
	allocator: mem.Allocator,
}

Mem_Observation :: struct {
	name:                              string,
	requested, peak, retained:         i64,
	allocs:                            i64,
	timing:                            Summary,
	resident_before, resident_peak:    u64,
	resident_after:                    u64,
}

touch :: proc(buf: []byte) {
	if len(buf) == 0 do return
	if len(buf) < 16 * 1024 {
		buf[0] = 1
		return
	}
	for i := 0; i < len(buf); i += 16 * 1024 {
		buf[i] = 1
	}
}

slab_init :: proc(s: ^Slab, bounded: bool, allocator: mem.Allocator) {
	s.bounded = bounded
	s.allocator = allocator
	s.classes.allocator = runtime.heap_allocator()
	if bounded {
		_ = append(&s.classes, Class{size = TLS_BYTES, cap = 2})
		_ = append(&s.classes, Class{size = FRAME_BYTES, cap = 2})
	}
	for &class in s.classes do class.free.allocator = runtime.heap_allocator()
}

slab_destroy :: proc(s: ^Slab) {
	for &class in s.classes {
		for buf in class.free do delete(buf, s.allocator)
		delete(class.free)
	}
	delete(s.classes)
	s^ = {}
}

slab_class :: proc(s: ^Slab, n: int) -> int {
	best := -1
	for class, i in s.classes {
		if class.size < n do continue
		if best < 0 || class.size < s.classes[best].size do best = i
	}
	return best
}

slab_get :: proc(s: ^Slab, n: int) -> ([]byte, bool) {
	index := slab_class(s, n)
	if index < 0 && !s.bounded {
		class := Class {
			size = n,
			cap = max(int),
		}
		class.free.allocator = runtime.heap_allocator()
		if _, err := append(&s.classes, class); err != nil do return nil, false
		index = len(s.classes) - 1
	}
	if index >= 0 && len(s.classes[index].free) > 0 {
		return pop(&s.classes[index].free), true
	}
	size := n if index < 0 else s.classes[index].size
	buf, err := make([]byte, size, s.allocator)
	if err != nil do return nil, false
	return buf, true
}

slab_put :: proc(s: ^Slab, memory: []byte) {
	index := -1
	for class, i in s.classes {
		if class.size == len(memory) {
			index = i
			break
		}
	}
	if index >= 0 && len(s.classes[index].free) < s.classes[index].cap {
		_ = append(&s.classes[index].free, memory)
		return
	}
	delete(memory, s.allocator)
}

acquire :: proc(
	strategy: Strategy,
	holder: ^Holder,
	n: int,
	allocator: mem.Allocator,
	slab: ^Slab,
) -> bool {
	switch strategy {
	case .Arena:
		if holder.has_arena do return false
		mem.dynamic_arena_init(
			&holder.arena,
			block_allocator = allocator,
			array_allocator = allocator,
			block_size = ARENA_BLOCK,
			out_band_size = ARENA_OUT_BAND,
		)
		holder.has_arena = true
		bytes, err := make([]byte, n, mem.dynamic_arena_allocator(&holder.arena))
		if err != nil {
			mem.dynamic_arena_destroy(&holder.arena)
			holder^ = {}
			return false
		}
		holder.bytes = bytes
	case .Owned:
		bytes, err := make([]byte, n, allocator)
		if err != nil do return false
		holder.bytes = bytes
	case .Slab_Bounded, .Slab_Unbounded:
		bytes, ok := slab_get(slab, n)
		if !ok do return false
		holder.bytes = bytes
	}
	touch(holder.bytes)
	return true
}

release :: proc(strategy: Strategy, holder: ^Holder, allocator: mem.Allocator, slab: ^Slab) {
	switch strategy {
	case .Arena:
		if holder.has_arena do mem.dynamic_arena_destroy(&holder.arena)
	case .Owned:
		delete(holder.bytes, allocator)
	case .Slab_Bounded, .Slab_Unbounded:
		if len(holder.bytes) > 0 do slab_put(slab, holder.bytes)
	}
	holder^ = {}
}

observe :: proc(
	name: string,
	strategy: Strategy,
	samples: []i64,
	script: proc(strategy: Strategy, samples: []i64, allocator: mem.Allocator, slab: ^Slab, holders: ^[MAX_HELD]Holder) -> (i64, int),
) -> Mem_Observation {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator(), runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	tracked := mem.tracking_allocator(&track)
	slab: Slab
	slab_init(&slab, strategy == .Slab_Bounded, tracked)
	if strategy == .Slab_Unbounded do slab.bounded = false
	defer slab_destroy(&slab)
	holders: [MAX_HELD]Holder
	before := rss_now()
	allocs_before := track.total_allocation_count
	requested, _ := script(strategy, samples, tracked, &slab, &holders)
	peak := track.peak_memory_allocated
	mid := rss_now()
	retained := track.current_memory_allocated
	return {
		name = name,
		requested = requested,
		peak = peak,
		retained = retained,
		allocs = track.total_allocation_count - allocs_before,
		timing = summarize(samples),
		resident_before = before.resident,
		resident_peak = mid.resident,
		resident_after = rss_now().resident,
	}
}

script_plain :: proc(
	strategy: Strategy,
	samples: []i64,
	allocator: mem.Allocator,
	slab: ^Slab,
	holders: ^[MAX_HELD]Holder,
) -> (i64, int) {
	requested: i64
	for i in 0 ..< 32 {
		assert(acquire(strategy, &holders[i], PLAIN_BYTES, allocator, slab))
		requested += PLAIN_BYTES
	}
	for i in 0 ..< len(samples) {
		slot := i % 32
		start := time.tick_now()
		release(strategy, &holders[slot], allocator, slab)
		assert(acquire(strategy, &holders[slot], PLAIN_BYTES, allocator, slab))
		samples[i] = i64(time.tick_diff(start, time.tick_now()))
		requested += PLAIN_BYTES
	}
	for i in 0 ..< 32 do release(strategy, &holders[i], allocator, slab)
	return requested, 0
}

script_tls :: proc(
	strategy: Strategy,
	samples: []i64,
	allocator: mem.Allocator,
	slab: ^Slab,
	holders: ^[MAX_HELD]Holder,
) -> (i64, int) {
	requested: i64
	for i in 0 ..< 32 {
		assert(acquire(strategy, &holders[i], TLS_BYTES, allocator, slab))
		requested += TLS_BYTES
	}
	for i in 0 ..< len(samples) {
		slot := i % 32
		start := time.tick_now()
		release(strategy, &holders[slot], allocator, slab)
		assert(acquire(strategy, &holders[slot], TLS_BYTES, allocator, slab))
		samples[i] = i64(time.tick_diff(start, time.tick_now()))
		requested += TLS_BYTES
	}
	// Drop every connection. Slab caches remain until slab_destroy; arenas and
	// owned chunks must already be at zero tracked bytes.
	for i in 0 ..< 32 do release(strategy, &holders[i], allocator, slab)
	return requested, 0
}

script_websocket :: proc(
	strategy: Strategy,
	samples: []i64,
	allocator: mem.Allocator,
	slab: ^Slab,
	holders: ^[MAX_HELD]Holder,
) -> (i64, int) {
	requested: i64
	for i in 0 ..< 16 {
		assert(acquire(strategy, &holders[i], FRAME_BYTES, allocator, slab))
		requested += FRAME_BYTES
	}
	message: Holder
	for i in 0 ..< len(samples) {
		start := time.tick_now()
		assert(acquire(strategy, &message, MESSAGE_BYTES, allocator, slab))
		release(strategy, &message, allocator, slab)
		samples[i] = i64(time.tick_diff(start, time.tick_now()))
		requested += MESSAGE_BYTES
	}
	for i in 0 ..< 16 do release(strategy, &holders[i], allocator, slab)
	return requested, 0
}

script_large :: proc(
	strategy: Strategy,
	samples: []i64,
	allocator: mem.Allocator,
	slab: ^Slab,
	holders: ^[MAX_HELD]Holder,
) -> (i64, int) {
	requested: i64
	for i in 0 ..< 4 {
		assert(acquire(strategy, &holders[i], LARGE_BYTES, allocator, slab))
		requested += LARGE_BYTES
	}
	for i in 0 ..< 4 do release(strategy, &holders[i], allocator, slab)
	holder: Holder
	for i in 0 ..< len(samples) {
		start := time.tick_now()
		assert(acquire(strategy, &holder, LARGE_BYTES, allocator, slab))
		release(strategy, &holder, allocator, slab)
		samples[i] = i64(time.tick_diff(start, time.tick_now()))
		requested += LARGE_BYTES
	}
	return requested, 0
}

Cross_Worker :: struct {
	owned_retained, local_retained, shared_retained: i64,
	owned_final, local_final, shared_final:          i64,
}

Local_Cache :: struct {
	free:      [dynamic][]byte,
	allocator: mem.Allocator,
}

local_put :: proc(cache: ^Local_Cache, memory: []byte) {
	_ = append(&cache.free, memory)
}

local_bytes :: proc(cache: ^Local_Cache) -> i64 {
	total: i64
	for buf in cache.free do total += i64(len(buf))
	return total
}

local_destroy :: proc(cache: ^Local_Cache) {
	for buf in cache.free do delete(buf, cache.allocator)
	delete(cache.free)
	cache^ = {}
}

Cross_Mode :: enum {
	Owned,
	Local,
	Shared,
}

Cross_Job :: struct {
	buffers:   [][]byte,
	cache:     ^Local_Cache,
	allocator: mem.Allocator,
	mode:      Cross_Mode,
	slab:      ^Slab,
}

cross_release :: proc(job: ^Cross_Job) {
	for buf in job.buffers {
		switch job.mode {
		case .Owned:
			delete(buf, job.allocator)
		case .Local:
			local_put(job.cache, buf)
		case .Shared:
			slab_put(job.slab, buf)
		}
	}
}

// Allocate on one thread and release on another. Tasks can resume on any
// worker, so a thread-local cache does not return memory to the allocating
// worker and still retains it after the logical release.
measure_cross_worker :: proc() -> Cross_Worker {
	result: Cross_Worker
	count := 8
	modes := [?]Cross_Mode{.Owned, .Local, .Shared}
	for mode in modes {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, runtime.heap_allocator(), runtime.heap_allocator())
		tracked := mem.tracking_allocator(&track)
		cache: Local_Cache
		cache.allocator = tracked
		cache.free.allocator = runtime.heap_allocator()
		slab: Slab
		slab_init(&slab, true, tracked)
		buffers := make([][]byte, count) or_else panic("cross buffers")
		for i in 0 ..< count {
			buf, err := make([]byte, TLS_BYTES, tracked)
			assert(err == nil)
			buffers[i] = buf
		}
		job := Cross_Job {
			buffers = buffers,
			cache = &cache,
			allocator = tracked,
			mode = mode,
			slab = &slab,
		}
		worker := thread.create_and_start_with_poly_data(&job, cross_release)
		assert(worker != nil)
		thread.destroy(worker)
		switch mode {
		case .Owned:
			result.owned_retained = track.current_memory_allocated
		case .Local:
			result.local_retained = track.current_memory_allocated
		case .Shared:
			result.shared_retained = track.current_memory_allocated
		}
		local_destroy(&cache)
		slab_destroy(&slab)
		delete(buffers)
		final := track.current_memory_allocated
		switch mode {
		case .Owned:
			result.owned_final = final
		case .Local:
			result.local_final = final
		case .Shared:
			result.shared_final = final
		}
		mem.tracking_allocator_destroy(&track)
	}
	return result
}
