package http2

import "core:mem"

// Received DATA a stream holds until the application reads it, in bytes: the
// payloads of its DATA frames packed into chunks, in arrival order (Go's
// pipe/dataBuffer model). The frame count limits nothing: a frame's payload
// first fills the tail chunk's free room and the rest goes into new chunks,
// each at most RECEIVE_CHUNK_MAX and sized to what it takes in steps of
// RECEIVE_CHUNK_MIN, so a peer sending one-octet frames costs one allocation
// per RECEIVE_CHUNK_MIN octets. A chunk is freed as soon as it is read, except
// the tail: read to its end it is emptied and kept for the next frame, so a
// reader that keeps up allocates nothing per frame.
// The stream's receive window bounds the unread bytes, and the connection
// window their sum (receive_window_effective). What a buffer allocates
// beyond its unread bytes is bounded by receive_buffer_slack.
Receive_Buffer :: struct {
	_head, _tail: ^Receive_Chunk,
	// Chunks receive_buffer_reserve allocated for the next append.
	_spare:       ^Receive_Chunk,
	// Unread octets over all chunks.
	_bytes:       int,
	// Octets allocated for the chunks, their headers included.
	_allocated:   int,
}

@(private)
Receive_Chunk :: struct {
	next:       ^Receive_Chunk,
	// The unread octets are data[start:end].
	start, end: int,
	data:       []u8,
}

// The smallest chunk a stream's buffer allocates, and the unit chunk sizes
// round up to; the largest.
RECEIVE_CHUNK_MIN :: 1024
RECEIVE_CHUNK_MAX :: 4096

// The octets a stream's buffer allocates beyond the unread octets it holds:
// the read part of its head chunk (under RECEIVE_CHUNK_MAX), the free room of
// its tail chunk (under RECEIVE_CHUNK_MIN, or the whole of a kept empty
// chunk, at most RECEIVE_CHUNK_MAX) and a chunk header per chunk.
// Every chunk but the head and the tail is full and holds at least
// RECEIVE_CHUNK_MIN, so a stream holding unread octets has at most
// unread / RECEIVE_CHUNK_MIN + 2 chunks. A connection's buffers together
// allocate at most its unread octets (at most the connection budget) plus
// the slack of every stream that holds a chunk: for a 1 MiB budget and 100
// streams about 1.6 MiB in all.
receive_buffer_slack :: proc(unread, streams: int) -> int {
	header := size_of(Receive_Chunk)

	return (RECEIVE_CHUNK_MAX - 1) * streams + (RECEIVE_CHUNK_MIN - 1) * streams + header * (unread / RECEIVE_CHUNK_MIN + 2 * streams)
}

// Makes room for octets more: the tail chunk's free room, the spare chunks
// and, when that is short, new spare chunks for the rest. receive_buffer_append
// then cannot fail for up to octets.
@(private)
receive_buffer_reserve :: proc(s: ^Connection_State, buffer: ^Receive_Buffer, octets: int) -> Error {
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
		need := octets - room
		size := min(RECEIVE_CHUNK_MAX, (need + RECEIVE_CHUNK_MIN - 1) / RECEIVE_CHUNK_MIN * RECEIVE_CHUNK_MIN)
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

// Appends data after the unread octets; receive_buffer_reserve made room.
@(private)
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

// The unread octets at the front, contiguous: the head chunk's.
@(private)
receive_buffer_front :: proc(buffer: ^Receive_Buffer) -> []u8 {
	if buffer._head == nil {
		return nil
	}

	return buffer._head.data[buffer._head.start:buffer._head.end]
}

// Drops octets from the front and frees every chunk read to its end but the
// tail, which is emptied and kept for the next append.
@(private)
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

// Frees every chunk and returns how many octets were unread.
@(private)
receive_buffer_clear :: proc(s: ^Connection_State, buffer: ^Receive_Buffer) -> int {
	unread := buffer._bytes
	receive_buffer_destroy(buffer, s._allocator)
	return unread
}

// receive_buffer_clear with the allocator the chunks came from.
@(private)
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

@(private)
receive_chunk_free :: proc(s: ^Connection_State, buffer: ^Receive_Buffer, chunk: ^Receive_Chunk) {
	receive_chunk_release(buffer, chunk, s._allocator)
}

@(private)
receive_chunk_release :: proc(buffer: ^Receive_Buffer, chunk: ^Receive_Chunk, allocator: mem.Allocator) {
	total := size_of(Receive_Chunk) + len(chunk.data)
	buffer._allocated -= total
	_ = mem.free_with_size(chunk, total, allocator)
}
