package http2

import rt "base:runtime"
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
