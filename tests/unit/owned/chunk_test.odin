package owned

import "core:mem"
import "core:testing"

return_slot :: proc(storage: []u8, user_data: rawptr) {
	slot := cast(^Pool_Slot)user_data
	assert(raw_data(storage) == &slot.bytes[0] || len(storage) == 0)
	slot.returned += 1
	slot.available = true
	// The exact owner must already be cleared when user release code runs.
	if slot.owner != nil {
		assert(!valid(slot.owner))
		destroy(slot.owner)
	}
}

@(test)
dynamic_move_charges_capacity_and_frees_with_original_allocator :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	allocator := mem.tracking_allocator(&tracker)
	array := make([dynamic]u8, 3, 64, allocator)
	copy(array[:], "abc")
	original := raw_data(array)
	chunk, error := take_dynamic(&array)
	testing.expect_value(t, error.kind, .None)
	testing.expect(t, len(array) == 0 && cap(array) == 0 && raw_data(array) == nil)
	testing.expect(t, raw_data(chunk.data) == original && string(chunk.data) == "abc")
	testing.expect_value(t, len(chunk.storage), 64)
	queue: Queue
	testing.expect_value(t, queue_init(&queue, 1, 63).kind, .None)
	testing.expect_value(t, queue_submit(&queue, &chunk), .Backpressure)
	testing.expect(t, valid(&chunk))
	queue_destroy(&queue)
	testing.expect_value(t, queue_init(&queue, 1, 64).kind, .None)
	defer queue_destroy(&queue)
	testing.expect_value(t, queue_submit(&queue, &chunk), .Accepted)
	testing.expect_value(t, queue.retained_bytes, 64)
	queue_close(&queue)
	testing.expect_value(t, tracker.total_free_count, 1)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	delete(array) // moved source remains safe to destroy
	destroy(&chunk)
	testing.expect_value(t, tracker.total_free_count, 1)
}

failing_allocate :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int,
	old_memory: rawptr, old_size: int, loc := #caller_location,
) -> ([]u8, mem.Allocator_Error) {
	return nil, .Out_Of_Memory
}

@(test)
bounded_copy_and_allocation_failures_preserve_owners :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	allocator := mem.tracking_allocator(&tracker)
	bytes := []u8{'a', 'b', 'c'}
	_, limit_error := copy_bounded(bytes, 2, allocator)
	testing.expect_value(t, limit_error.kind, .Limit_Exceeded)
	testing.expect_value(t, tracker.total_allocation_count, 0)
	chunk, error := copy_bounded(bytes, 3, allocator)
	testing.expect_value(t, error.kind, .None)
	bytes[0] = 'z'
	testing.expect_value(t, string(chunk.data), "abc")
	destroy(&chunk)
	destroy(&chunk)
	testing.expect_value(t, tracker.total_free_count, 1)
	failure := mem.Allocator{procedure=failing_allocate}
	_, allocation_error := copy_bounded(bytes, 3, failure)
	testing.expect(t, allocation_error.kind == .Allocation_Failed && allocation_error.allocation == .Out_Of_Memory)
	queue: Queue
	testing.expect_value(t, queue_init(&queue, 2, 6, failure).kind, .Allocation_Failed)
	testing.expect(t, queue.slots == nil && queue.count == 0 && !queue.closed)
	testing.expect_value(t, queue_init(&queue, max(int), max(int), allocator).kind, .Invalid_Input)
	testing.expect_value(t, tracker.total_allocation_count, 1)
	queue_destroy(&queue)
}

@(test)
move_rejection_adoption_failure_and_reentrant_destroy :: proc(t: ^testing.T) {
	first, second: Pool_Slot
	source := pooled(&first, "one")
	destination := pooled(&second, "two")
	defer destroy(&destination)
	original := raw_data(source.data)
	testing.expect(t, !move(&destination, &source))
	testing.expect(t, !move(&source, &source))
	testing.expect(t, raw_data(source.data) == original && string(destination.data) == "two")
	empty: Chunk
	testing.expect(t, !move(&empty, &empty))
	testing.expect(t, !move(&empty, nil))
	testing.expect(t, move(&empty, &source))
	testing.expect(t, !valid(&source))
	first.owner = &empty
	destroy(&empty)
	destroy(&empty)
	testing.expect_value(t, first.returned, 1)
	storage := second.bytes[:]
	_, invalid := take_custom(&storage, 17, return_slot, &second)
	testing.expect(t, invalid.kind == .Invalid_Input && len(storage) == 16)
	invalid_array: [dynamic]u8
	_, dynamic_error := take_dynamic(&invalid_array)
	testing.expect(t, dynamic_error.kind == .Invalid_Input && cap(invalid_array) == 0)
}

@(test)
invalid_payload_view_cannot_bypass_backing_budget :: proc(t: ^testing.T) {
	queue: Queue
	testing.expect_value(t, queue_init(&queue, 1, 16).kind, .None)
	defer queue_destroy(&queue)
	slot: Pool_Slot
	chunk := pooled(&slot, "body")
	defer destroy(&chunk)
	outside := []u8{'o', 't', 'h', 'e', 'r'}
	chunk.data = outside
	testing.expect(t, !valid(&chunk))
	testing.expect_value(t, queue_submit(&queue, &chunk), .Invalid)
	testing.expect(t, raw_data(chunk.data) == raw_data(outside) && queue.count == 0 && slot.returned == 0)
	// A live owner remains occupied even if its payload view is malformed.
	other_slot: Pool_Slot
	other := pooled(&other_slot, "next")
	defer destroy(&other)
	testing.expect(t, !move(&chunk, &other))
	testing.expect(t, valid(&other))
	chunk.data = slot.bytes[4:8]
	testing.expect(t, valid(&chunk), "interior payload may borrow the full retained backing")
	testing.expect_value(t, queue_submit(&queue, &chunk), .Accepted)
	testing.expect_value(t, queue.retained_bytes, 16)
}

@(test)
failed_dynamic_adoption_preserves_nonempty_source :: proc(t: ^testing.T) {
	array := make([dynamic]u8, 3, 8)
	original := raw_data(array)
	allocator := array.allocator
	array.allocator = {}
	_, error := take_dynamic(&array)
	testing.expect_value(t, error.kind, .Invalid_Input)
	testing.expect(t, raw_data(array) == original && len(array) == 3 && cap(array) == 8)
	array.allocator = allocator
	delete(array)
}

@(test)
negative_slice_adoption_rejects_without_moving_source :: proc(t: ^testing.T) {
	actual := make([]u8, 4)
	source := transmute([]u8)mem.Raw_Slice{data=raw_data(actual), len=-1}
	owner, error := take_slice(&source)
	testing.expect_value(t, error.kind, .Invalid_Input)
	testing.expect(t, raw_data(source) == raw_data(actual) && len(source) == -1)
	if owner.allocator.procedure != nil {
		// Preserve clean teardown when demonstrating the old erroneous move.
		owner.data=actual; owner.storage=actual; destroy(&owner)
	} else {
		delete(actual)
	}
}
