package http2

import "core:mem"
import "shared:async/budget"

Receive_Buffer :: struct {
	_head, _tail: ^Receive_Chunk,
	_spare:       ^Receive_Chunk,
	_bytes:       int,
	_allocated:   int,
}

Receive_Chunk :: struct {
	next:       ^Receive_Chunk,
	start, end: int,
	data:       []u8,
}

RECEIVE_CHUNK_UNIT :: 1008
RECEIVE_CHUNK_HEADERS :: budget.SLOT_HEAP_HEADER + size_of(Receive_Chunk)
RECEIVE_CHUNK_MIN :: RECEIVE_CHUNK_UNIT - RECEIVE_CHUNK_HEADERS
RECEIVE_CHUNK_MAX :: 4 * RECEIVE_CHUNK_UNIT - RECEIVE_CHUNK_HEADERS

receive_buffer_slack :: proc(unread, streams: int) -> int {
	header := size_of(Receive_Chunk)

	return (RECEIVE_CHUNK_MAX - 1) * streams +
		(RECEIVE_CHUNK_UNIT - 1) * streams +
		header * (unread / RECEIVE_CHUNK_MIN + 2 * streams)
}

receive_chunk_size :: proc(octets: int) -> int {
	if octets >= RECEIVE_CHUNK_MAX {
		return RECEIVE_CHUNK_MAX
	}

	units := (octets + RECEIVE_CHUNK_HEADERS + RECEIVE_CHUNK_UNIT - 1) / RECEIVE_CHUNK_UNIT

	return units * RECEIVE_CHUNK_UNIT - RECEIVE_CHUNK_HEADERS
}

receive_buffer_reserve :: proc(
	s: ^Connection_State,
	buffer: ^Receive_Buffer,
	octets: int,
) -> Error {
	room := 0

	if buffer._tail != nil {
		room = len(buffer._tail.data) - buffer._tail.end
	}

	last: ^Receive_Chunk
	for chunk := buffer._spare; chunk != nil; chunk = chunk.next {
		room += len(chunk.data)
		last = chunk
	}

	for room < octets {
		size := receive_chunk_size(octets - room)
		total := size_of(Receive_Chunk) + size
		storage, error := connection_bytes(s, total, align_of(Receive_Chunk))

		if error != nil {
			return error
		}

		chunk := cast(^Receive_Chunk)raw_data(storage)
		chunk^ = {
			data = storage[size_of(Receive_Chunk):],
		}

		if last != nil {
			last.next = chunk
		} else {
			buffer._spare = chunk
		}

		last = chunk
		buffer._allocated += total
		room += size
	}

	return {}
}

receive_buffer_append :: proc(buffer: ^Receive_Buffer, data: []u8) {
	left := data

	if tail := buffer._tail; tail != nil {
		n := copy(tail.data[tail.end:], left)
		tail.end += n
		left = left[n:]
	}

	for len(left) > 0 {
		chunk := buffer._spare
		assert(chunk != nil, "receive_buffer_append without room")
		buffer._spare = chunk.next
		chunk.next = nil
		chunk.end = copy(chunk.data, left)
		left = left[chunk.end:]
		if buffer._tail != nil {
			buffer._tail.next = chunk
		} else {
			buffer._head = chunk
		}

		buffer._tail = chunk
	}

	buffer._bytes += len(data)
}

receive_buffer_front :: proc(buffer: ^Receive_Buffer) -> []u8 {
	if buffer._head == nil {
		return nil
	}

	return buffer._head.data[buffer._head.start:buffer._head.end]
}

receive_buffer_advance :: proc(s: ^Connection_State, buffer: ^Receive_Buffer, octets: int) {
	assert(octets >= 0 && octets <= buffer._bytes)
	left := octets
	buffer._bytes -= octets
	for buffer._head != nil {
		chunk := buffer._head
		n := min(left, chunk.end - chunk.start)
		chunk.start += n
		left -= n
		if chunk.start < chunk.end {
			break
		}

		if chunk.next == nil {
			chunk.start, chunk.end = 0, 0
			break
		}

		buffer._head = chunk.next
		receive_chunk_free(s, buffer, chunk)
	}

	assert(left == 0)
}

receive_buffer_clear :: proc(s: ^Connection_State, buffer: ^Receive_Buffer) -> int {
	unread := buffer._bytes
	receive_buffer_destroy(buffer, s._stream_allocator)
	return unread
}

receive_buffer_destroy :: proc(buffer: ^Receive_Buffer, allocator: mem.Allocator) {
	for buffer._head != nil {
		chunk := buffer._head
		buffer._head = chunk.next
		receive_chunk_release(buffer, chunk, allocator)
	}

	for buffer._spare != nil {
		chunk := buffer._spare
		buffer._spare = chunk.next
		receive_chunk_release(buffer, chunk, allocator)
	}

	assert(buffer._allocated == 0)
	buffer^ = {}
}

receive_chunk_free :: proc(s: ^Connection_State, buffer: ^Receive_Buffer, chunk: ^Receive_Chunk) {
	receive_chunk_release(buffer, chunk, s._stream_allocator)
}

receive_chunk_release :: proc(
	buffer: ^Receive_Buffer,
	chunk: ^Receive_Chunk,
	allocator: mem.Allocator,
) {
	total := size_of(Receive_Chunk) + len(chunk.data)
	buffer._allocated -= total
	_ = mem.free_with_size(chunk, total, allocator)
}
