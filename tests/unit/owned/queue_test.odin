package owned

import "core:mem"
import "core:testing"

Pool_Slot :: struct {
	bytes: [16]u8,
	returned: int,
	available: bool,
	owner: ^Chunk,
}

pooled :: proc(slot: ^Pool_Slot, payload: string, retained := 16) -> Chunk {
	copy(slot.bytes[:], payload)
	storage := slot.bytes[:retained]
	chunk, error := take_custom(&storage, len(payload), return_slot, slot)
	assert(error == nil && storage == nil)
	return chunk
}

@(test)
whole_chunk_backpressure_and_delayed_release :: proc(t: ^testing.T) {
	queue: Queue
	testing.expect_value(t, queue_init(&queue, 2, 16), nil)
	defer queue_destroy(&queue)
	first, second: Pool_Slot
	chunk := pooled(&first, "body")
	other := pooled(&second, "next")
	defer destroy(&chunk)
	defer destroy(&other)
	testing.expect_value(t, queue_submit(&queue, &chunk), .Accepted)
	testing.expect(t, !valid(&chunk), "acceptance clears producer owner")
	original := raw_data(other.data)
	testing.expect_value(t, queue_submit(&queue, &other), .Backpressure)
	testing.expect(t, valid(&other) && raw_data(other.data) == original)
	testing.expect_value(t, queue.retained_bytes, 16)
	// Sending or losing packets does not release retransmission backing. Only
	// the consumer's later ACK/discard policy explicitly releases the front.
	for _ in 0..<8 {
		data, ok := queue_front(&queue)
		testing.expect(t, ok && string(data) == "body")
		testing.expect_value(t, first.returned, 0)
	}
	testing.expect(t, queue_release_front(&queue))
	testing.expect_value(t, first.returned, 1)
	testing.expect_value(t, queue_submit(&queue, &other), .Accepted)
	queue_close(&queue)
	queue_close(&queue)
	testing.expect_value(t, second.returned, 1)
	testing.expect_value(t, queue.retained_bytes, 0)
	testing.expect(t, !queue_release_front(&queue))
	late := pooled(&first, "late")
	testing.expect_value(t, queue_submit(&queue, &late), .Closed)
	testing.expect(t, valid(&late), "closed queue preserves rejected owner")
	destroy(&late)
}

@(test)
zero_byte_chunks_still_consume_slots_and_cancel_once :: proc(t: ^testing.T) {
	queue: Queue
	testing.expect_value(t, queue_init(&queue, 2, 0), nil)
	defer queue_destroy(&queue)
	a, b, c: Pool_Slot
	first := pooled(&a, "", 0)
	second := pooled(&b, "", 0)
	third := pooled(&c, "", 0)
	defer destroy(&first)
	defer destroy(&second)
	defer destroy(&third)
	testing.expect_value(t, queue_submit(&queue, &first), .Accepted)
	testing.expect_value(t, queue_submit(&queue, &second), .Accepted)
	testing.expect_value(t, queue_submit(&queue, &third), .Backpressure)
	testing.expect(t, valid(&third) && len(third.data) == 0 && len(third.storage) == 0 && raw_data(third.storage) == &c.bytes[0])
	empty: Chunk
	testing.expect_value(t, queue_submit(&queue, &empty), .Invalid)
	testing.expect(t, !valid(&empty) && empty.data == nil)
	testing.expect_value(t, queue.count, 2)
	testing.expect_value(t, queue.retained_bytes, 0)
	queue_clear(&queue) // cancellation/reset without closing admission
	queue_clear(&queue)
	testing.expect(t, a.returned == 1 && b.returned == 1 && c.returned == 0)
	testing.expect_value(t, queue_submit(&queue, &third), .Accepted)
	queue_destroy(&queue)
	queue_destroy(&queue)
	testing.expect_value(t, c.returned, 1)
}

@(test)
fifo_wrap_and_byte_admission_are_independent :: proc(t: ^testing.T) {
	queue: Queue
	testing.expect_value(t, queue_init(&queue, 2, 2), nil)
	defer queue_destroy(&queue)
	a, b, c: Pool_Slot
	first := pooled(&a, "a", 1)
	second := pooled(&b, "b", 1)
	third := pooled(&c, "c", 1)
	testing.expect_value(t, queue_submit(&queue, &first), .Accepted)
	testing.expect_value(t, queue_submit(&queue, &second), .Accepted)
	testing.expect(t, queue_release_front(&queue))
	testing.expect_value(t, queue_submit(&queue, &third), .Accepted)
	data, ok := queue_front(&queue)
	testing.expect(t, ok && string(data) == "b")
	testing.expect(t, queue_release_front(&queue))
	data, ok = queue_front(&queue)
	testing.expect(t, ok && string(data) == "c")
	queue_close(&queue)
	testing.expect(t, a.returned == 1 && b.returned == 1 && c.returned == 1)
	testing.expect_value(t, queue.retained_bytes, 0)
}

@(test)
negative_slice_lengths_cannot_be_valid_or_consume_queue_credit :: proc(t: ^testing.T) {
	for shape in ([]struct{data_len, storage_len: int}{
		{-1, 16}, {1, -1}, {-1, -1}, {0, -1},
	}) {
		slot: Pool_Slot
		source := pooled(&slot, "x")
		source.data=transmute([]u8)mem.Raw_Slice{data=raw_data(source.data), len=shape.data_len}
		source.storage=transmute([]u8)mem.Raw_Slice{data=raw_data(source.storage), len=shape.storage_len}
		before := source
		testing.expect(t, !valid(&source))
		queue: Queue
		assert(queue_init(&queue, 1, 16) == nil)
		status := queue_submit(&queue, &source)
		testing.expect_value(t, status, .Invalid)
		testing.expect(t, raw_data(source.data) == raw_data(before.data) && len(source.data) == len(before.data))
		testing.expect(t, raw_data(source.storage) == raw_data(before.storage) && len(source.storage) == len(before.storage))
		testing.expect(t, queue.count == 0 && queue.retained_bytes == 0 && slot.returned == 0)
		// The custom release callback observes the real stack buffer address and
		// does not free based on the deliberately malformed length, even on red.
		queue_destroy(&queue)
		destroy(&source)
	}
}

@(test)
take_front_moves_the_owner_and_return_front_puts_it_back :: proc(t: ^testing.T) {
	queue: Queue
	testing.expect_value(t, queue_init(&queue, 2, 32), nil)
	defer queue_destroy(&queue)
	first, second: Pool_Slot
	a := pooled(&first, "body")
	b := pooled(&second, "next")
	testing.expect_value(t, queue_submit(&queue, &a), .Accepted)
	testing.expect_value(t, queue_submit(&queue, &b), .Accepted)
	taken: Chunk
	testing.expect(t, queue_take_front(&queue, &taken))
	testing.expect(t, valid(&taken) && string(taken.data) == "body")
	testing.expect_value(t, first.returned, 0)
	testing.expect_value(t, queue.count, 1)
	testing.expect_value(t, queue.retained_bytes, 16)
	data, ok := queue_front(&queue)
	testing.expect(t, ok && string(data) == "next")
	// An occupied destination is refused, the queue unchanged.
	testing.expect(t, !queue_take_front(&queue, &taken))
	testing.expect_value(t, queue.count, 1)
	testing.expect_value(t, queue_return_front(&queue, &taken), .Accepted)
	testing.expect(t, !valid(&taken))
	data, ok = queue_front(&queue)
	testing.expect(t, ok && string(data) == "body")
	testing.expect_value(t, queue.retained_bytes, 32)
	// A full queue has no room for another in front.
	c := pooled(&first, "late")
	testing.expect_value(t, queue_return_front(&queue, &c), .Backpressure)
	testing.expect(t, valid(&c))
	destroy(&c)
	testing.expect_value(t, first.returned, 1)
	queue_close(&queue)
	testing.expect_value(t, first.returned, 2)
	testing.expect_value(t, second.returned, 1)
	empty: Chunk
	testing.expect(t, !queue_take_front(&queue, &empty))
}
