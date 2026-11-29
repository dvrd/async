package http2

// What a connection holds while it waits (plan 084): a stream's send queue
// starts with a ring of two slots, grows as it fills and goes back to two when
// the stream record is reaped; a ring that cannot grow is a full queue, never
// a failed stream. A header section takes its storage the first time its pool
// slot is used.

import rt "base:runtime"
import "core:mem"
import "core:testing"
import "shared:async/http/hpack"
import "shared:async/owned"

// A tracking allocator that refuses every allocation while refuse is set.
Ring_Budget :: struct {
	track:  mem.Tracking_Allocator,
	refuse: bool,
}

ring_budget_allocator :: proc(b: ^Ring_Budget) -> mem.Allocator {
	return {
		procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			b := cast(^Ring_Budget)data
			if b.refuse && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
				return nil, .Out_Of_Memory
			}
			inner := mem.tracking_allocator(&b.track)
			return inner.procedure(inner.data, mode, size, alignment, old, old_size, loc)
		},
		data = b,
	}
}

owned_test_chunk :: proc(mark: u8) -> owned.Chunk {
	chunk, error := owned.allocate(10, rt.heap_allocator())
	assert(error.kind == .None)
	chunk.data[0] = mark
	return chunk
}

@(test)
h2_owned_queue_grows_on_demand :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	allocator := ring_budget_allocator(&b)

	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 5, 1000, {}, allocator, on_demand = true).kind, .None)
	testing.expect_value(t, len(q._slots), OWNED_QUEUE_FIRST_SLOTS)
	first := b.track.current_memory_allocated

	// Rings of 2, then 4, then the capacity, 5; a sixth buffer is over it.
	lengths := [5]int{2, 2, 2, 4, 4}
	for i in 0 ..< 5 {
		chunk := owned_test_chunk(u8(i))
		testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)
		testing.expect_value(t, len(q._slots), lengths[i])
		if i == 1 {
			// Take one, so the ring wraps before it grows.
			buffer, ok := owned_queue_take(&q)
			testing.expect(t, ok && buffer.chunk.data[0] == 0)
			owned_buffer_destroy(&buffer)
		}
	}
	chunk := owned_test_chunk(5)
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)
	testing.expect_value(t, len(q._slots), 5)
	extra := owned_test_chunk(6)
	testing.expect_value(t, owned_queue_submit(&q, &extra).kind, .Limit_Exceeded)
	owned.destroy(&extra)

	// The order survived each move to a longer ring; a queue that holds a
	// buffer keeps its ring.
	testing.expect(t, !owned_queue_trim(&q))
	for want in 1 ..< 6 {
		buffer, ok := owned_queue_take(&q)
		testing.expect(t, ok && buffer.chunk.data[0] == u8(want), "taken in order")
		owned_buffer_destroy(&buffer)
	}
	testing.expect(t, owned_queue_trim(&q))
	testing.expect_value(t, len(q._slots), OWNED_QUEUE_FIRST_SLOTS)
	testing.expect_value(t, b.track.current_memory_allocated, first)

	owned_queue_destroy(&q)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(b.track.bad_free_array), 0)
}

// The allocator refuses the ring's growth: the submit is a full queue
// (.Limit_Exceeded) that leaves the chunk, the queue and the memory as they
// were, and once a buffer left the same chunk goes in; with memory again the
// ring grows. No buffer is lost on the way.
@(test)
h2_owned_queue_refused_growth_is_a_full_queue :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 8, 1000, {}, ring_budget_allocator(&b), on_demand = true).kind, .None)
	for i in 0 ..< 2 {
		chunk := owned_test_chunk(u8(i))
		testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)
	}

	b.refuse = true
	held := b.track.current_memory_allocated
	chunk := owned_test_chunk(2)
	storage := raw_data(chunk.storage)
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .Limit_Exceeded)
	testing.expect(t, raw_data(chunk.storage) == storage && q._count == 2 && len(q._slots) == 2, "nothing moved")
	testing.expect_value(t, b.track.current_memory_allocated, held)

	// A buffer leaves (the frame went out): the chunk fits the ring it has.
	buffer, ok := owned_queue_take(&q)
	testing.expect(t, ok && buffer.chunk.data[0] == 0)
	owned_buffer_destroy(&buffer)
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)

	// Memory again: the ring grows.
	b.refuse = false
	more := owned_test_chunk(3)
	testing.expect_value(t, owned_queue_submit(&q, &more).kind, .None)
	testing.expect_value(t, len(q._slots), 4)
	for want in 1 ..< 4 {
		taken, taken_ok := owned_queue_take(&q)
		testing.expect(t, taken_ok && taken.chunk.data[0] == u8(want), "taken in order")
		owned_buffer_destroy(&taken)
	}

	// A trim the allocator refuses keeps the longer ring.
	b.refuse = true
	testing.expect(t, !owned_queue_trim(&q))
	testing.expect_value(t, len(q._slots), 4)
	b.refuse = false
	testing.expect(t, owned_queue_trim(&q))
	owned_queue_destroy(&q)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(b.track.bad_free_array), 0)
}

// A first ring the allocator refuses fails the queue's construction, as the
// whole ring's did: the stream record that would hold it is not made.
@(test)
h2_owned_queue_refused_first_ring_fails_the_init :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	b.refuse = true
	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 4, 1000, {}, ring_budget_allocator(&b), on_demand = true).kind, .Allocation_Failed)
	testing.expect(t, q._self == nil, "no queue")
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
}

@(test)
h2_header_sections_take_storage_on_first_use :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	limits := hpack.Limits {
		encoded_block_bytes = 64,
		decoded_field_bytes = 4096,
		fields              = 16,
		string_bytes        = 64,
		integer_octets      = 11,
	}

	pool, error := detached_pool_create(4, 0, limits, {}, allocator)
	assert(error.kind == .None)
	created := track.current_memory_allocated
	testing.expectf(t, created < 4096, "the pool took %d bytes before any section was used", created)

	first, section, acquired := detached_pool_headers_acquire(pool)
	testing.expect_value(t, acquired.kind, .None)
	testing.expect(t, hpack.section_owns(section))
	one := track.current_memory_allocated
	testing.expectf(t, one - created >= 4096, "the first section took its storage: %d", one - created)
	testing.expect_value(t, headers_owner_destroy(&first).kind, .None)

	// Released and acquired again: the same storage, nothing new.
	again, _, reacquired := detached_pool_headers_acquire(pool)
	testing.expect_value(t, reacquired.kind, .None)
	testing.expect_value(t, track.current_memory_allocated, one)
	testing.expect_value(t, headers_owner_destroy(&again).kind, .None)

	detached_pool_release(&pool)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}
