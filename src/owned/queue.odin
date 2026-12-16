package owned

import "core:mem"

Queue :: struct {
	slots: []Chunk,
	head, count: int,
	retained_bytes, byte_limit: int,
	allocator: mem.Allocator,
	closed: bool,
}

Submit_Result :: enum { Accepted, Backpressure, Closed, Invalid }

queue_init :: proc(
	queue: ^Queue,
	capacity,
	byte_limit: int,
	allocator := context.allocator,
) -> Error {
	if queue == nil { return .Invalid_Input }
	if len(queue.slots) != 0 { return .Invalid_Input }
	if capacity < 1 { return .Invalid_Input }
	if capacity > max(int) / size_of(Chunk) { return .Invalid_Input }
	if byte_limit < 0 { return .Invalid_Input }
	if allocator.procedure == nil { return .Invalid_Input }

	slots, allocation_error := make([]Chunk, capacity, allocator)

	if allocation_error != nil { return allocation_error }
	if raw_data(slots) == nil { return .Out_Of_Memory }

	queue^ = { slots = slots, byte_limit = byte_limit, allocator = allocator }
	return {}
}

queue_submit :: proc(queue: ^Queue, source: ^Chunk) -> Submit_Result {
	if queue == nil || source == nil { return .Invalid }
	if queue.closed || len(queue.slots) == 0 { return .Closed }
	if !valid(source) { return .Invalid }

	cost := len(source.storage)

	if queue.count == len(queue.slots) || cost > queue.byte_limit - queue.retained_bytes {
		return .Backpressure
	}

	index := (queue.head + queue.count) % len(queue.slots)

	if !move(&queue.slots[index], source) { return .Invalid }

	queue.count += 1
	queue.retained_bytes += cost
	return .Accepted
}

queue_front :: proc(queue: ^Queue) -> (data: []u8, ok: bool) {
	if queue == nil || queue.count == 0 { return nil, false }

	return queue.slots[queue.head].data, true
}

queue_release_front :: proc(queue: ^Queue) -> bool {
	if queue == nil || queue.count == 0 { return false }

	index := queue.head
	chunk := queue.slots[index]
	queue.slots[index] = {}
	queue.head = (index + 1) % len(queue.slots)
	queue.count -= 1
	queue.retained_bytes -= len(chunk.storage)
	destroy(&chunk)
	return true
}

queue_take_front :: proc(queue: ^Queue, destination: ^Chunk) -> bool {
	if queue == nil || queue.count == 0 { return false }

	index := queue.head
	cost := len(queue.slots[index].storage)

	if !move(destination, &queue.slots[index]) { return false }

	queue.head = (index + 1) % len(queue.slots)
	queue.count -= 1
	queue.retained_bytes -= cost
	return true
}

queue_return_front :: proc(queue: ^Queue, source: ^Chunk) -> Submit_Result {
	if queue == nil || source == nil { return .Invalid }
	if queue.closed || len(queue.slots) == 0 { return .Closed }
	if !valid(source) { return .Invalid }

	cost := len(source.storage)

	if queue.count == len(queue.slots) || cost > queue.byte_limit - queue.retained_bytes {
		return .Backpressure
	}

	index := (queue.head + len(queue.slots) - 1) % len(queue.slots)

	if !move(&queue.slots[index], source) { return .Invalid }

	queue.head = index
	queue.count += 1
	queue.retained_bytes += cost
	return .Accepted
}

queue_clear :: proc(queue: ^Queue) {
	if queue == nil { return }

	for queue_release_front(queue) {}
}

queue_close :: proc(queue: ^Queue) {
	if queue == nil { return }

	queue.closed = true
	queue_clear(queue)
}

queue_destroy :: proc(queue: ^Queue) {
	if queue == nil { return }

	queue_close(queue)
	old := queue^
	queue^ = { closed = true }
	if old.allocator.procedure != nil { delete(old.slots, old.allocator) }
}
