package http2

// What a connection holds while it waits (plan 084): a stream's send queue
// takes its ring on the first submit and gives it back when the stream record
// is reaped, and a header section takes its storage the first time its pool
// slot is used.

import rt "base:runtime"
import "core:mem"
import "core:testing"
import "shared:async/http/hpack"
import "shared:async/owned"

@(test)
h2_owned_queue_grows_on_demand :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)

	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 5, 1000, {}, allocator, on_demand = true).kind, .None)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(q._slots), 0)

	// Rings of 2, then 4, then the capacity, 5; a sixth buffer is over it.
	lengths := [5]int{2, 2, 2, 4, 4}
	for i in 0 ..< 5 {
		chunk, error := owned.allocate(10, rt.heap_allocator())
		assert(error.kind == .None)
		chunk.data[0] = u8(i)
		testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)
		testing.expect_value(t, len(q._slots), lengths[i])
		if i == 1 {
			// Take one, so the ring wraps before it grows.
			buffer, ok := owned_queue_take(&q)
			testing.expect(t, ok && buffer.chunk.data[0] == 0)
			owned_buffer_destroy(&buffer)
		}
	}
	extra, extra_error := owned.allocate(10, rt.heap_allocator())
	assert(extra_error.kind == .None)
	chunk, error := owned.allocate(10, rt.heap_allocator())
	assert(error.kind == .None)
	chunk.data[0] = 5
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .None)
	testing.expect_value(t, len(q._slots), 5)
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
	testing.expect_value(t, len(q._slots), 0)
	testing.expect_value(t, track.current_memory_allocated, i64(0))

	// And again after the trim.
	again, again_error := owned.allocate(10, rt.heap_allocator())
	assert(again_error.kind == .None)
	testing.expect_value(t, owned_queue_submit(&q, &again).kind, .None)
	testing.expect_value(t, len(q._slots), 2)
	owned_queue_destroy(&q)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

// A ring the allocator refuses leaves the queue and the chunk as they were.
@(test)
h2_owned_queue_refused_ring_changes_nothing :: proc(t: ^testing.T) {
	q: Owned_Queue
	refusing := mem.Allocator {
		procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			#partial switch mode {
			case .Alloc, .Alloc_Non_Zeroed:
				return nil, .Out_Of_Memory
			case .Free:
				return nil, nil
			case .Query_Features:
				set := (^mem.Allocator_Mode_Set)(old)
				if set != nil {
					set^ = {.Alloc, .Free, .Query_Features}
				}
				return nil, nil
			}
			return nil, .Mode_Not_Implemented
		},
	}
	testing.expect_value(t, owned_queue_init(&q, 4, 1000, {}, refusing, on_demand = true).kind, .None)
	chunk, error := owned.allocate(10, rt.heap_allocator())
	assert(error.kind == .None)
	storage := raw_data(chunk.storage)
	testing.expect_value(t, owned_queue_submit(&q, &chunk).kind, .Allocation_Failed)
	testing.expect(t, raw_data(chunk.storage) == storage && q._count == 0 && q._bytes == 0, "nothing moved")
	owned.destroy(&chunk)
	owned_queue_destroy(&q)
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
