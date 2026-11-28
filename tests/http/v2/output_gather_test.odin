package http2

// Gathered output (connection_output_gather): the queued frames lent as parts
// across frames, and one advance that takes bytes across them.

import rt "base:runtime"
import "core:fmt"
import "core:mem"
import "core:slice"
import "core:testing"
import "shared:async/owned"

// Releases a chunk and notes how many bytes the tape held then, and how many
// the advance that released it took.
Test_Gather_Probe :: struct {
	tape:     ^Test_Send_Tape,
	releases: int,
	at:       int,
	advanced: int,
	last_n:   int,
}

test_gather_release :: proc(storage: []u8, user_data: rawptr) {
	probe := cast(^Test_Gather_Probe)user_data
	probe.releases += 1
	probe.at = probe.tape.n
	probe.advanced = probe.last_n
}

// Writes the queued output through gathered borrows, advancing by the sizes
// of schedule in turn (clamped to what was lent); 0 in schedule takes all.
// Checks that a repeated gather lends the same parts and token, and that a
// spent token and an advance past the borrow are refused.
test_gather_output :: proc(
	t: ^testing.T,
	c: ^Connection,
	tape: ^Test_Send_Tape,
	schedule: []int,
	probe: ^Test_Gather_Probe = nil,
) -> bool {
	progress := false

	for _ in 0 ..< 100_000 {
		parts: [8][]u8
		token, count := connection_output_gather(c, parts[:])

		if count == 0 {
			return progress
		}

		again: [8][]u8
		repeated, same := connection_output_gather(c, again[:])
		assert(repeated == token && same == count)
		lent := 0
		for part, i in parts[:count] {
			assert(len(part) > 0 && raw_data(part) == raw_data(again[i]) && len(part) == len(again[i]))
			lent += len(part)
		}
		testing.expect_value(t, connection_output_advance(c, token, lent + 1).kind, Error_Kind.Invalid_Input)
		want := schedule[tape.turn % len(schedule)]
		n := lent if want == 0 else min(want, lent)
		tape.turn += 1
		assert(tape.n + n <= len(tape.bytes))
		left := n
		for part in parts[:count] {
			k := min(left, len(part))
			tape.n += copy(tape.bytes[tape.n:], part[:k])
			left -= k
		}
		if probe != nil {
			probe.last_n = n
		}
		assert(connection_output_advance(c, token, n).kind == .None)
		testing.expect_value(t, connection_output_advance(c, token, 0).kind, Error_Kind.Invalid_State)
		progress = true
	}

	assert(false, "gathered output fixture exceeded bound")

	return progress
}

// A client connection past its opening exchange, with both windows wide, and
// one stream that announced body bytes; its opening frames are written.
test_gather_start :: proc(t: ^testing.T, c: ^Connection, body: int, allocator: mem.Allocator) -> Stream_Handle {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	// Room for several frames in the output queue.
	limits.retained_body_bytes, limits.control_frames = 1 << 20, 16
	config.limits = limits
	assert(connection_init(c, config, {}, allocator).kind == .None)
	test_send_start(t, c, .Client, TEST_SEND_WIDE)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, 0, []u8{0, 0x10, 0, 0})
	capture: Test_Receive_Capture
	assert(test_receive_drive(t, c, &capture, wire.bytes[:wire.n]).error.kind == .None)
	length: [16]u8
	fields := test_send_fields("CUSTOM", fmt.bprint(length[:], body))
	stream, error := connection_open(c, fields[:], false)
	assert(error.kind == .None)
	opening := new(Test_Send_Tape, rt.heap_allocator())
	defer free(opening, rt.heap_allocator())
	test_send_output(t, c, opening)

	return stream
}

// One stream sends body bytes (one chunk, whose release probe notes) and the
// connection writes everything it queues, through the single view (schedule
// nil) or gathered parts, onto tape. Frames are queued several at a time, so
// a gather spans frames.
test_gather_transfer :: proc(t: ^testing.T, body: int, schedule: []int, tape: ^Test_Send_Tape) -> (probe: Test_Gather_Probe) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	c: Connection
	stream := test_gather_start(t, &c, body, allocator)

	probe.tape = tape
	storage := make([]u8, body, allocator)
	for &b, i in storage {
		b = u8('a' + i % 26)
	}
	whole := storage
	source, made := owned.take_custom(&whole, body, test_gather_release, &probe)
	assert(made.kind == .None)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	for _ in 0 ..< 64 {
		flushed := connection_flush(&c, 1 << 20)
		assert(flushed.error.kind == .None)
		output := test_gather_output(t, &c, tape, schedule, &probe) if schedule != nil else test_send_output(t, &c, tape)
		if !output && flushed.status != .Yield {
			break
		}
	}
	assert(connection_destroy(&c).kind == .None)
	delete(storage, allocator)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)

	return
}

// Gathered parts lend the queued frames in wire order, a DATA frame as its
// header and its payload; written in pieces of every size (within a part,
// across a header and its payload, across frames), they make exactly the
// bytes the single view makes, and the chunk is released once, by the advance
// that completes its last frame.
@(test)
h2_output_gather_writes_what_the_single_view_writes :: proc(t: ^testing.T) {
	BODY :: 40000
	single := new(Test_Send_Tape, rt.heap_allocator())
	defer free(single, rt.heap_allocator())
	reference := test_gather_transfer(t, BODY, nil, single)
	testing.expect_value(t, reference.releases, 1)
	sizes: [8]int
	testing.expect_value(t, test_send_data_sizes(single, 1, sizes[:]), 3)
	testing.expect(t, slice.equal(sizes[:3], []int{16384, 16384, 7232}))
	// Where the last DATA frame ends.
	end, at := 0, 0
	for {
		frame, ok := test_send_frame(single, &at)
		if !ok {
			break
		}
		if frame.kind == 0 && frame.id == 1 {
			end = at
		}
	}
	testing.expect_value(t, reference.at, end)

	schedules := [?][]int{{1}, {2}, {3}, {5}, {9}, {16384}, {0}, {9, 16384, 1, 16393, 5, 0}}
	for schedule in schedules {
		gathered := new(Test_Send_Tape, rt.heap_allocator())
		defer free(gathered, rt.heap_allocator())
		probe := test_gather_transfer(t, BODY, schedule, gathered)
		testing.expectf(
			t,
			gathered.n == single.n && slice.equal(gathered.bytes[:gathered.n], single.bytes[:single.n]),
			"schedule %v: %d bytes, want %d",
			schedule,
			gathered.n,
			single.n,
		)
		testing.expectf(t, probe.releases == 1, "schedule %v: %d releases", schedule, probe.releases)
		// Released by the advance whose bytes reached the end of the last frame.
		testing.expectf(
			t,
			probe.at >= end && probe.at - probe.advanced < end,
			"schedule %v: released at %d (advance %d), the last frame ends at %d",
			schedule,
			probe.at,
			probe.advanced,
			end,
		)
	}
}

// Three queued DATA frames lend six parts: header, payload, header, payload,
// header, payload. Fewer parts cut the borrow at a part; a borrow taken by
// connection_output_front is lent by a gather as that view alone, and an
// advance is bounded by what the borrow lent.
@(test)
h2_output_gather_lends_headers_and_payloads :: proc(t: ^testing.T) {
	c: Connection
	stream := test_gather_start(t, &c, 40000, rt.heap_allocator())
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	assert(connection_flush(&c, 1 << 20).error.kind == .None)

	none: [][]u8
	empty_token, empty := connection_output_gather(&c, none)
	testing.expect(t, empty == 0 && empty_token == {})
	parts: [OUTPUT_GATHER_PARTS + 4][]u8
	token, count := connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 6)
	lengths: [6]int
	for part, i in parts[:min(count, 6)] {
		lengths[i] = len(part)
	}
	testing.expectf(t, lengths == {9, 16384, 9, 16384, 9, 7232}, "parts %v", lengths)
	testing.expect(t, parts[0][3] == 0 && parts[2][3] == 0 && parts[4][3] == 0, "DATA headers")
	// The header of the first frame, then 3 bytes of its payload.
	assert(connection_output_advance(&c, token, 12).kind == .None)
	testing.expect_value(t, connection_output_advance(&c, token, 0).kind, Error_Kind.Invalid_State)

	three: [3][]u8
	token, count = connection_output_gather(&c, three[:])
	testing.expect_value(t, count, 3)
	testing.expect(t, len(three[0]) == 16381 && len(three[1]) == 9 && len(three[2]) == 16384)
	testing.expect_value(t, connection_output_advance(&c, token, 16381 + 9 + 16384 + 1).kind, Error_Kind.Invalid_Input)
	assert(connection_output_advance(&c, token, 0).kind == .None)

	view, borrowed := connection_output_front(&c)
	assert(borrowed && len(view.bytes) == 16381)
	token, count = connection_output_gather(&c, parts[:])
	testing.expect(t, token == view.token && count == 1 && len(parts[0]) == 16381)
	testing.expect_value(t, connection_output_advance(&c, view.token, 16382).kind, Error_Kind.Invalid_Input)
	assert(connection_output_advance(&c, view.token, 16381).kind == .None)

	// The rest in one advance: two frames.
	token, count = connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 4)
	assert(connection_output_advance(&c, token, 9 + 16384 + 9 + 7232).kind == .None)
	token, count = connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 0)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.output_count, 0)
	assert(connection_destroy(&c).kind == .None)
}

// A chunk whose release callback destroys the connection, freed by a gathered
// advance that also completes the frame of another stream queued after it:
// every frame is popped before any disposal runs, so the callback sees a
// consistent connection, nothing touches it afterwards, and the other
// stream's chunk is released too.
@(test)
h2_output_gather_release_may_destroy_the_connection :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.control_frames = 16
	config.limits = limits
	c := new(Connection, allocator)
	assert(connection_init(c, config, {}, allocator).kind == .None)
	test_send_start(t, c, .Client, TEST_SEND_WIDE)
	fields := test_send_fields("CUSTOM", "3")
	first, opened := connection_open(c, fields[:], false)
	assert(opened.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, c, &tape)
	second, opened_second := connection_open(c, fields[:], false)
	assert(opened_second.kind == .None)
	test_send_output(t, c, &tape)
	storage := make([]u8, 80, allocator)
	copy(storage, []u8{'a', 'b', 'c'})
	probe := Test_Send_Reentry {
		c         = c,
		allocator = allocator,
	}
	source, created := owned.take_custom(&storage, 3, test_send_release_connection, &probe)
	assert(created.kind == .None)
	assert(connection_send_data(c, first, &source, true, {release_frees_storage = true}).kind == .None)
	other, made := owned.copy_bounded([]u8{'d', 'e', 'f'}, 3, allocator)
	assert(made.kind == .None)
	assert(connection_send_data(c, second, &other, true).kind == .None)
	// A flush yields once it framed a whole chunk: flush until both are.
	for _ in 0 ..< 8 {
		result := connection_flush(c, 128)
		assert(result.error.kind == .None)
		if result.status != .Yield {
			break
		}
	}
	testing.expect_value(t, probe.calls, 0)
	parts: [OUTPUT_GATHER_PARTS][]u8
	token, count := connection_output_gather(c, parts[:])
	testing.expect_value(t, count, 4)
	total := 0
	for part in parts[:count] {
		total += len(part)
	}
	testing.expect_value(t, total, 2 * (9 + 3))
	assert(connection_output_advance(c, token, total).kind == .None)
	testing.expect(t, probe.c == nil && probe.calls == 1)
	testing.expectf(t, probe.inside_bytes >= 80, "the callback saw %d retained bytes", probe.inside_bytes)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

// A stream reset and a connection abort while gathered parts are lent but not
// written: the borrow holds (a repeated gather lends the same parts), the
// abort waits for it, and after the advance ends it the connection discards
// what is left and releases the chunk once.
@(test)
h2_output_gather_reset_and_abort_while_lent :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	c: Connection
	stream := test_gather_start(t, &c, 40000, allocator)
	releases := 0
	storage := make([]u8, 40000, allocator)
	whole := storage
	source, made := owned.take_custom(&whole, 40000, test_send_count_release, &releases)
	assert(made.kind == .None)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	assert(connection_flush(&c, 1 << 20).error.kind == .None)

	parts: [OUTPUT_GATHER_PARTS][]u8
	token, count := connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 6)
	first := parts[0]
	assert(connection_reset(&c, stream, .Cancel).kind == .None)
	assert(connection_abort(&c).kind == .None)
	blocked := connection_lifecycle(&c, 1)
	testing.expect(t, blocked.status == .Backpressure && blocked.reason == .Output)
	again, same := connection_output_gather(&c, parts[:])
	testing.expect(t, again == token && same == count && raw_data(parts[0]) == raw_data(first))
	testing.expect_value(t, releases, 0)
	// The header and part of the payload went out.
	assert(connection_output_advance(&c, token, 100).kind == .None)
	done := false
	for _ in 0 ..< 512 {
		step := connection_lifecycle(&c, 1)
		assert(step.error.kind == .None)
		if step.status == .Ready && c._state._lifecycle.abort_done {
			done = true
			break
		}
	}
	testing.expect(t, done)
	testing.expect_value(t, releases, 1)
	_, left := connection_output_gather(&c, parts[:])
	testing.expect_value(t, left, 0)
	_ = connection_reap(&c, stream)
	assert(connection_destroy(&c).kind == .None)
	testing.expect_value(t, releases, 1)
	delete(storage, allocator)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

// connection_stream_output reports what connection_stream_output_pending
// folds together: the chunk queued, then the frames cut from it while they
// wait for the wire, then nothing.
@(test)
h2_stream_output_counts_chunks_and_frames :: proc(t: ^testing.T) {
	c: Connection
	stream := test_gather_start(t, &c, 40000, rt.heap_allocator())
	output, ok := connection_stream_output(&c, stream)
	testing.expect(t, ok && output.chunks == 0 && !output.end && output.frames == 0 && output.room && output.lookahead)
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	output, ok = connection_stream_output(&c, stream)
	testing.expect(t, ok && output.chunks == 1 && output.frames == 0)
	pending, known := connection_stream_output_pending(&c, stream)
	testing.expect(t, known && pending)
	assert(connection_flush(&c, 1 << 20).error.kind == .None)
	output, ok = connection_stream_output(&c, stream)
	testing.expectf(t, ok && output.chunks == 0 && !output.end && output.frames == 3, "%v", output)
	pending, known = connection_stream_output_pending(&c, stream)
	testing.expect(t, known && pending)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_gather_output(t, &c, tape, {0})
	output, ok = connection_stream_output(&c, stream)
	testing.expect(t, ok && output.chunks == 0 && !output.end && output.frames == 0 && output.room && output.lookahead)
	pending, known = connection_stream_output_pending(&c, stream)
	testing.expect(t, known && !pending)
	_, unknown := connection_stream_output(&c, {})
	testing.expect(t, !unknown)
	assert(connection_destroy(&c).kind == .None)
}

// connection_output_front while a gather's borrow is live lends the head view
// alone, and an advance is then bounded by that view, not by everything the
// gather lent; a gather after it lends that view again.
@(test)
h2_output_front_after_a_gather_bounds_the_advance :: proc(t: ^testing.T) {
	c: Connection
	stream := test_gather_start(t, &c, 40000, rt.heap_allocator())
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	assert(connection_flush(&c, 1 << 20).error.kind == .None)
	parts: [OUTPUT_GATHER_PARTS][]u8
	token, count := connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 6)
	view, borrowed := connection_output_front(&c)
	testing.expect(t, borrowed && view.token == token && len(view.bytes) == 9)
	testing.expect_value(t, connection_output_advance(&c, token, 10).kind, Error_Kind.Invalid_Input)
	again, same := connection_output_gather(&c, parts[:])
	testing.expect(t, again == token && same == 1 && len(parts[0]) == 9)
	assert(connection_output_advance(&c, token, 9).kind == .None)
	token, count = connection_output_gather(&c, parts[:])
	testing.expect_value(t, count, 5)
	n := 0
	for part in parts[:count] {
		n += len(part)
	}
	assert(connection_output_advance(&c, token, n).kind == .None)
	assert(connection_destroy(&c).kind == .None)
}
