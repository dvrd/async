package http2

import rt "base:runtime"
import "core:log"
import "core:math/rand"
import "core:mem"
import "core:testing"
import "shared:async/budget"

RB_SEED :: 0x079_0006

RB_STREAMS :: 8

RB_STEPS :: 20000

RB_BUDGET :: 1 << 20

@(test)
h2_receive_buffer_allocation_stays_bounded :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	c: Connection
	assert(connection_init(&c, {role = .Server}, {}, allocator) == nil)
	s := c._state
	state := rand.create(RB_SEED)
	generator := rand.default_random_generator(&state)
	buffers: [RB_STREAMS]Receive_Buffer
	written, read: [RB_STREAMS]int
	payload: [16384]u8
	worst := 0
	failed := false
	for step in 0 ..< RB_STEPS {
		i := int(rand.uint32(generator) % RB_STREAMS)
		buffer := &buffers[i]
		total := 0
		for &b in buffers {
			total += b._bytes
		}
		if rand.uint32(generator) % 2 == 0 {
			size := 1 + int(rand.uint32(generator) % 16384)
			if rand.uint32(generator) % 3 != 0 {
				size = 1 + int(rand.uint32(generator) % 600)
			}
			size = min(size, RB_BUDGET - total)
			if size == 0 {
				continue
			}
			for k in 0 ..< size {
				payload[k] = u8(written[i] + k)
			}
			if error := receive_buffer_reserve(s, buffer, size); error != nil {
				testing.expectf(t, false, "seed %x step %d: reserve %v", RB_SEED, step, error)
				failed = true
				break
			}
			receive_buffer_append(buffer, payload[:size])
			written[i] += size
		} else if buffer._bytes > 0 {
			front := receive_buffer_front(buffer)
			n := 1 + int(rand.uint32(generator) % u32(len(front)))
			for k in 0 ..< n {
				if front[k] != u8(read[i] + k) {
					testing.expectf(t, false, "seed %x step %d: stream %d octet %d out of order", RB_SEED, step, i, read[i] + k)
					failed = true
					break
				}
			}
			receive_buffer_advance(s, buffer, n)
			read[i] += n
		}
		unread, allocated, holding := 0, 0, 0
		for &b in buffers {
			unread += b._bytes
			allocated += b._allocated
			if b._allocated > 0 {
				holding += 1
			}
			if b._allocated > b._bytes + receive_buffer_slack(b._bytes, 1) {
				testing.expectf(t, false, "seed %x step %d: %d allocated for %d unread", RB_SEED, step, b._allocated, b._bytes)
				failed = true
			}
		}
		worst = max(worst, allocated - unread)
		if allocated > unread + receive_buffer_slack(unread, holding) {
			testing.expectf(t, false, "seed %x step %d: %d allocated for %d unread in all", RB_SEED, step, allocated, unread)
			failed = true
		}
		if failed {
			break
		}
	}
	log.infof("random frames and reads over %d buffers: at most %d octets allocated beyond the unread", RB_STREAMS, worst)
	for &b in buffers {
		receive_buffer_clear(s, &b)
	}
	assert(connection_destroy(&c) == nil)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
h2_receive_chunks_share_a_block_of_4_kb :: proc(t: ^testing.T) {
	ROOM :: 4096 - budget.SLOT_HEAP_EXTENSION_HEADER
	testing.expect_value(t, RECEIVE_CHUNK_HEADERS + RECEIVE_CHUNK_MIN, ROOM / 4)
	testing.expect_value(t, RECEIVE_CHUNK_HEADERS + RECEIVE_CHUNK_MAX, ROOM)

	for octets in 1 ..= 2 * RECEIVE_CHUNK_MAX {
		size := receive_chunk_size(octets)
		fits := size >= min(octets, RECEIVE_CHUNK_MAX) && size - octets < RECEIVE_CHUNK_UNIT
		whole := (RECEIVE_CHUNK_HEADERS + size) % RECEIVE_CHUNK_UNIT == 0 && size <= RECEIVE_CHUNK_MAX
		testing.expectf(t, fits && whole, "%d octets get a chunk of %d", octets, size)
		if testing.failed(t) do return
	}
}

@(test)
h2_receive_buffer_keeps_its_emptied_tail_chunk :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	c: Connection
	assert(connection_init(&c, {role = .Server}, {}, allocator) == nil)
	s := c._state
	buffer: Receive_Buffer
	before := track.total_allocation_count
	for i in 0 ..< 3 * RECEIVE_CHUNK_MIN {
		octet := [1]u8{u8(i)}
		assert(receive_buffer_reserve(s, &buffer, 1) == nil)
		receive_buffer_append(&buffer, octet[:])
		front := receive_buffer_front(&buffer)
		assert(len(front) == 1 && front[0] == u8(i))
		receive_buffer_advance(s, &buffer, 1)
	}
	testing.expect_value(t, track.total_allocation_count - before, i64(1))
	testing.expect_value(t, buffer._bytes, 0)
	testing.expect(t, buffer._allocated <= size_of(Receive_Chunk) + RECEIVE_CHUNK_MIN)
	testing.expect_value(t, len(receive_buffer_front(&buffer)), 0)
	testing.expect_value(t, receive_buffer_clear(s, &buffer), 0)
	assert(connection_destroy(&c) == nil)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}
