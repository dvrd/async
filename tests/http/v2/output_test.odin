package http2

import rt "base:runtime"
import "core:fmt"
import "core:mem"
import "core:slice"
import "shared:async/owned"
import "core:testing"
import "shared:async/http/hpack"

owned_send_fixture :: proc(n: int) -> (owned.Chunk, bool) {
	chunk, error := owned.allocate(n, rt.heap_allocator())

	for &b in chunk.data {
		b = 'a'
	}

	return chunk, error.kind == .None
}

Test_Send_Tape :: struct {
	bytes: [131072]u8,
	n:     int,
	turn:  int,
}
Test_Send_Frame :: struct {
	kind, flags: u8,
	id:          u32,
	payload:     []u8,
}
test_send_frame :: proc(tape: ^Test_Send_Tape, at: ^int) -> (Test_Send_Frame, bool) {
	if at^ == tape.n {
		return {}, false
	}

	assert(at^ >= 0 && tape.n - at^ >= 9)
	b := tape.bytes[at^:tape.n]
	n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
	assert(n <= len(b) - 9)
	frame := Test_Send_Frame{b[3], b[4], u32(b[5]) << 24 | u32(b[6]) << 16 | u32(b[7]) << 8 | u32(b[8]), b[9:9 + n]}
	at^ += 9 + n

	return frame, true
}
test_send_output :: proc(t: ^testing.T, c: ^Connection, tape: ^Test_Send_Tape) -> bool {
	progress := false

	for _ in 0 ..< 100_000 {
		view, ok := connection_output_front(c)

		if !ok {
			return progress
		}

		repeated, same := connection_output_front(c)
		assert(same && repeated.token == view.token)
		schedule := [4]int{1, 2, 3, 5}
		n := min(schedule[tape.turn % 4], len(view.bytes))
		tape.turn += 1
		assert(n > 0 && tape.n + n <= len(tape.bytes))
		tape.n += copy(tape.bytes[tape.n:], view.bytes[:n])
		assert(connection_output_advance(c, view.token, n).kind == .None)
		testing.expect(t, connection_output_advance(c, view.token, 0).kind != .None)
		progress = true
	}

	assert(false, "output fixture exceeded bound")

	return progress
}
test_send_drain :: proc(t: ^testing.T, c: ^Connection, tape: ^Test_Send_Tape, work: u32 = 1) -> Flush_Result {
	for _ in 0 ..< 32768 {
		result := connection_flush(c, work)
		testing.expect(t, result.work_used <= work && result.error.kind == .None)
		output := test_send_output(t, c, tape)

		if !output && result.status == .Ready {
			return result
		}

		if !output && result.status == .Backpressure && result.reason == .Window {
			return result
		}
	}

	assert(false, "flush fixture exceeded bound")

	return {}
}
test_send_data_bytes :: proc(tape: ^Test_Send_Tape, id: u32) -> int {
	at := 0
	n := 0

	for {
		frame, ok := test_send_frame(tape, &at)

		if !ok {
			break
		}

		if frame.kind == 0 && frame.id == id {
			n += len(frame.payload)
		}
	}

	return n
}

@(test)
h2_partial_output :: proc(t: ^testing.T) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.header_block_bytes, limits.header_list_bytes = 32768, 32768
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	large := make([]u8, 20_000, rt.heap_allocator())
	defer delete(large, rt.heap_allocator())
	for &b in large {b = 'q'}
	base := test_send_fields()
	fields := [6]hpack.Field{base[0], base[1], base[2], base[3], base[4], {"x-large", string(large), true}}
	stream, error := connection_open(&c, fields[:], true, {use_huffman = false, indexing = .Without})
	assert(error.kind == .None)
	view, ok := connection_output_front(&c)
	assert(ok)
	testing.expect(t, len(view.bytes) > 20_000)
	first_byte, last_byte := view.bytes[0], view.bytes[len(view.bytes) - 1]
	// Peer controls arrive while a complete compressed group has a live borrow.
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 6, 0, 0, []u8{0, 1, 2, 3, 4, 5, 6, 7})
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 1, 0, 0, 0, 0})
	received := connection_feed(&c, wire.bytes[:wire.n], 128)
	testing.expect(t, received.error.kind == .None && received.status == .Backpressure)
	unchanged, borrowed := connection_output_front(&c)
	testing.expect(
		t,
		borrowed &&
		unchanged.token == view.token &&
		unchanged.bytes[0] == first_byte &&
		unchanged.bytes[len(unchanged.bytes) - 1] == last_byte,
	)
	assert(connection_output_advance(&c, view.token, 0).kind == .None)
	testing.expect(t, connection_output_advance(&c, view.token, 1).kind != .None)
	for &b in large {b = 'X'}
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frames := 0

	for {
		frame, pending := test_send_frame(&tape, &at)

		if !pending {
			break
		}

		testing.expect(t, frame.id == stream.stream_id && frame.kind == (u8(1) if frames == 0 else 9))
		frames += 1
	}

	testing.expect(t, frames == 2)
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[received.consumed:wire.n])
	testing.expect(t, result.error.kind == .None)
	tape.n += copy(tape.bytes[tape.n:], capture.output[:capture.output_n])
	frame, pending := test_send_frame(&tape, &at)
	testing.expect(t, pending && frame.kind == 6 && frame.flags == 1)
	frame, pending = test_send_frame(&tape, &at)
	testing.expect(t, pending && frame.kind == 4 && frame.flags == 1 && at == tape.n)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_send_window_wakeup :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	// Initial stream windows0. Two blocked streams must reach Window with work1.
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 0})
	fields := test_send_fields("CUSTOM", "1")
	streams: [2]Stream_Handle
	tape: Test_Send_Tape

	for &stream in streams {
		handle, error := connection_open(&c, fields[:], false)
		assert(error.kind == .None)
		stream = handle
		test_send_output(t, &c, &tape)
		source, allocation := owned_send_fixture(1)
		assert(allocation)
		assert(connection_send_data(&c, stream, &source, true).kind == .None)
	}

	// Typical hosts alternate both pumps even when there is no input. An idle
	// Feed must not invalidate every unit of the blocked-stream sweep.
	settled := false

	for _ in 0 ..< 16 {
		idle := connection_feed(&c, nil, 1)
		assert(idle.error.kind == .None)
		flushed := connection_flush(&c, 1)
		assert(flushed.error.kind == .None)
		test_send_output(t, &c, &tape)

		if flushed.status == .Backpressure && flushed.reason == .Window {
			settled = true
			break
		}
	}

	testing.expect(t, settled, "idle Feed prevented bounded blocked-window settlement")
	blocked := test_send_drain(t, &c, &tape)
	testing.expect(t, blocked.status == .Backpressure && blocked.reason == .Window)
	// Wake a stream that the previous blocked sweep has already visited.
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, streams[0].stream_id, []u8{0, 0, 0, 1})
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(result.error.kind == .None)
	test_send_drain(t, &c, &tape)
	testing.expect_value(t, test_send_data_bytes(&tape, streams[0].stream_id), 1)
	testing.expect_value(t, test_send_data_bytes(&tape, streams[1].stream_id), 0)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_send_empty_end_debt :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 1})
	fields := test_send_fields("CUSTOM", "1")
	stream, error := connection_open(&c, fields[:], false)
	assert(error.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	first, first_ok := owned_send_fixture(1)
	assert(first_ok)
	assert(connection_send_data(&c, stream, &first, false).kind == .None)
	test_send_drain(t, &c, &tape)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 4, 0, 0, 0, 0})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None)
	testing.expect_value(t, c._state._runtime[stream.slot]._send_window, i64(-1))
	source, allocation := owned_send_fixture(0)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	test_send_drain(t, &c, &tape)
	at := 0
	ends := 0

	for {
		frame, ok := test_send_frame(&tape, &at)

		if !ok {
			break
		}

		if frame.kind == 0 && frame.flags & 1 != 0 {
			testing.expect(t, len(frame.payload) == 0); ends += 1
		}
	}

	testing.expect_value(t, ends, 1)
	assert(connection_destroy(&c).kind == .None)
}

// The payload sizes of the DATA frames of stream id on tape, at most
// len(sizes) of them, and how many there were.
test_send_data_sizes :: proc(tape: ^Test_Send_Tape, id: u32, sizes: []int) -> int {
	at, n := 0, 0

	for {
		frame, ok := test_send_frame(tape, &at)

		if !ok {
			return n
		}

		if frame.kind == 0 && frame.id == id {
			if n < len(sizes) {
				sizes[n] = len(frame.payload)
			}
			n += 1
		}
	}
}

// Sends one chunk of body bytes, after peer SETTINGS (settings) and, when
// window > 0, a connection WINDOW_UPDATE of window; returns the DATA frame
// sizes the connection wrote, and whether it stopped on its window.
test_send_body_frames :: proc(
	t: ^testing.T,
	body: int,
	settings: []u8,
	window: u32,
	sizes: []int,
) -> (
	count: int,
	blocked: bool,
) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.retained_body_bytes = 1 << 20
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()).kind == .None)
	defer assert(connection_destroy(&c).kind == .None)
	test_send_start(t, &c, .Client, settings)
	if window > 0 {
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 8, 0, 0, []u8{u8(window >> 24), u8(window >> 16), u8(window >> 8), u8(window)})
		capture: Test_Receive_Capture
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error.kind == .None)
	}
	length: [16]u8
	fields := test_send_fields("CUSTOM", fmt.bprint(length[:], body))
	stream, error := connection_open(&c, fields[:], false)
	assert(error.kind == .None)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_send_output(t, &c, tape)
	source, allocation := owned_send_fixture(body)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	result := test_send_drain(t, &c, tape, 1 << 20)
	blocked = result.status == .Backpressure && result.reason == .Window
	count = test_send_data_sizes(tape, stream.stream_id, sizes)

	return
}

// SETTINGS_INITIAL_WINDOW_SIZE 2^31-1, so only the frame size bounds a frame.
TEST_SEND_WIDE :: []u8{0, 4, 0x7f, 0xff, 0xff, 0xff}

@(test)
h2_data_frames_fill_the_default_frame_size :: proc(t: ^testing.T) {
	sizes: [8]int
	count, blocked := test_send_body_frames(t, 40000, TEST_SEND_WIDE, 1 << 20, sizes[:])
	testing.expect(t, !blocked)
	testing.expect_value(t, count, 3)
	testing.expectf(t, slice.equal(sizes[:3], []int{16384, 16384, 7232}), "DATA frames: %v", sizes[:count])
}

@(test)
h2_data_frames_grow_to_a_larger_peer_frame_size :: proc(t: ^testing.T) {
	// The wide window, then SETTINGS_MAX_FRAME_SIZE 65536.
	settings := []u8{0, 4, 0x7f, 0xff, 0xff, 0xff, 0, 5, 0, 1, 0, 0}
	sizes: [8]int
	count, blocked := test_send_body_frames(t, 98304, settings, 1 << 20, sizes[:])
	testing.expect(t, !blocked)
	testing.expect_value(t, count, 2)
	testing.expectf(t, slice.equal(sizes[:2], []int{65536, 32768}), "DATA frames: %v", sizes[:count])
}

@(test)
h2_data_frames_stop_at_a_small_window :: proc(t: ^testing.T) {
	// SETTINGS_INITIAL_WINDOW_SIZE 1000: the stream may send 1000 bytes.
	sizes: [8]int
	count, blocked := test_send_body_frames(t, 40000, []u8{0, 4, 0, 0, 0x03, 0xe8}, 1 << 20, sizes[:])
	testing.expect(t, blocked, "the stream waits for its window")
	testing.expect_value(t, count, 1)
	testing.expect_value(t, sizes[0], 1000)
	// The connection window, at its initial 65535, bounds a frame the same way.
	count, blocked = test_send_body_frames(t, 70000, TEST_SEND_WIDE, 0, sizes[:])
	testing.expect(t, blocked, "the connection waits for its window")
	testing.expect_value(t, count, 4)
	testing.expectf(t, slice.equal(sizes[:4], []int{16384, 16384, 16384, 16383}), "DATA frames: %v", sizes[:count])
}

test_send_count_release :: proc(storage: []u8, user_data: rawptr) {
	(cast(^int)user_data)^ += 1
}

// Two chunks over one buffer, which connection_send_data forbids: stream 3
// queues all 8 bytes and frames 4 (its window), then stream 1 queues the first
// 4 and frames them, so its frame holds its chunk. Resetting stream 3 hands
// its chunk only to its own frame, never to stream 1's (whose chunk it would
// have replaced and leaked): both frames go out with their bytes and each
// chunk is released once.
@(test)
h2_data_frames_hold_only_their_own_stream_chunk :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.control_frames, limits.body_chunks, limits.retained_body_bytes = 8, 4, 1024
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, allocator).kind == .None)
	// SETTINGS_INITIAL_WINDOW_SIZE 4: each stream frames 4 bytes at a time.
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 4})
	short, long := test_send_fields("CUSTOM", "4"), test_send_fields("CUSTOM", "8")
	first, first_error := connection_open(&c, short[:], false)
	assert(first_error.kind == .None)
	second, second_error := connection_open(&c, long[:], false)
	assert(second_error.kind == .None)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_send_output(t, &c, tape)

	buffer := make([]u8, 8, rt.heap_allocator())
	defer delete(buffer, rt.heap_allocator())
	copy(buffer, "01234567")
	releases := 0
	whole, prefix := buffer[:], buffer[:4]
	long_chunk, long_made := owned.take_custom(&whole, 8, test_send_count_release, &releases)
	assert(long_made.kind == .None)
	assert(connection_send_data(&c, second, &long_chunk, true).kind == .None)
	assert(connection_flush(&c, 1 << 20).error.kind == .None)
	short_chunk, short_made := owned.take_custom(&prefix, 4, test_send_count_release, &releases)
	assert(short_made.kind == .None)
	assert(connection_send_data(&c, first, &short_chunk, true).kind == .None)
	assert(connection_flush(&c, 1 << 20).error.kind == .None)
	testing.expect_value(t, releases, 0)

	assert(connection_reset(&c, second, .Cancel).kind == .None)
	for _ in 0 ..< 16 {
		flushed := connection_flush(&c, 1 << 20)
		assert(flushed.error.kind == .None)
		life := connection_lifecycle(&c, 64)
		assert(life.error.kind == .None)
		if !test_send_output(t, &c, tape) && flushed.status != .Yield && life.status != .Yield {
			break
		}
	}
	testing.expect_value(t, releases, 2)
	at := 0
	sent: [2]string
	for {
		frame, ok := test_send_frame(tape, &at)
		if !ok {
			break
		}
		if frame.kind == 0 && len(frame.payload) > 0 {
			sent[0 if frame.id == first.stream_id else 1] = string(frame.payload)
		}
	}
	testing.expect_value(t, sent[0], "0123")
	testing.expect_value(t, sent[1], "0123")
	assert(connection_destroy(&c).kind == .None)
	testing.expect_value(t, releases, 2)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}
