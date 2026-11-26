package http2

import rt "base:runtime"
import "core:testing"
import "shared:async/http/hpack"

@(private = "file")
crossing_config :: proc(role: Role) -> Config {
	limits := DEFAULT_LIMITS
	limits.streams, limits.reserved_streams = 8, 2
	limits.events, limits.control_frames = 32, 16
	limits.pending_settings, limits.pending_pings = 2, 1
	limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 512, 512, 8
	limits.retained_body_bytes, limits.body_chunks = 128, 2
	limits.work_per_feed = 64
	return {role = role, limits = limits, initial_stream_capacity = 8}
}

@(private = "file")
crossing_feed :: proc(c: ^Connection, capture: ^Test_Receive_Capture, wire: []u8, rounds: int = 200) -> (int, Feed_Result) {
	at := 0
	last: Feed_Result
	for _ in 0 ..< rounds {
		last = connection_feed(c, wire[at:], 64)
		at += last.consumed
		_ = test_receive_output(c, capture)
		_ = test_receive_events(c, capture)
		if last.error.kind != .None {
			break
		}
	}
	return at, last
}

// An RST_STREAM from the peer that crosses a local reset is ignored. The local
// reset here still waits for a barrier slot, which only the PING and SETTINGS
// acknowledgements behind that RST_STREAM can free: completing the reset from
// the frame itself would block the input for good.
@(test)
h2_crossing_reset_does_not_block_the_input :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	tape: Test_Send_Tape
	handles: [4]Stream_Handle
	for i in 0 ..< 4 {
		h, e := connection_open(&c, fields[:], true)
		assert(e.kind == .None)
		handles[i] = h
		test_send_output(t, &c, &tape)
	}
	for h in handles {
		assert(connection_reset(&c, h, .Cancel).kind == .None)
	}
	capture: Test_Receive_Capture
	for _ in 0 ..< 400 {
		r := connection_lifecycle(&c, 8)
		assert(r.error.kind == .None)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}
	// Collect barriers written.
	pings: [8][8]u8
	ping_n, settings_n, rst_n := 0, 0, 0
	at := 0
	for at < capture.output_n {
		b := capture.output[at:capture.output_n]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if b[3] == 6 && b[4] & 1 == 0 {
			copy(pings[ping_n][:], b[9:17]); ping_n += 1
		}
		if b[3] == 4 && b[4] & 1 == 0 {
			settings_n += 1
		}
		if b[3] == 3 {
			rst_n += 1
		}
		at += 9 + n
	}
	victim: Stream_Handle
	for h in handles {
		rtm := receive_runtime(c._state, h)
		if !rtm._lifecycle.reset.barrier_queued {
			victim = h
		}
	}
	testing.expect(t, victim != (Stream_Handle{}), "no stream without barrier")
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 3, 0, victim.stream_id, []u8{0, 0, 0, 8})
	for i in 0 ..< ping_n {
		test_receive_frame(&wire, 6, 1, 0, pings[i][:])
	}
	for _ in 0 ..< settings_n {
		test_receive_frame(&wire, 4, 1, 0, nil)
	}
	consumed, last := crossing_feed(&c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, consumed, wire.n)
	testing.expect(t, last.status != .Backpressure, "feed stuck in backpressure with ACKs unread")
	connection_abort(&c)
	for _ in 0 ..< 400 {
		_ = connection_lifecycle(&c, 8)
		_ = test_receive_events(&c, &capture)
	}
	_ = connection_destroy(&c)
}

// DATA with END_STREAM that this endpoint can never hold fails its stream
// while the stream is still open, so the application is told how it ended.
@(test)
h2_unholdable_final_data_is_reported :: proc(t: ^testing.T) {
	config := crossing_config(.Client)
	limits, _ := config.limits.?
	limits.body_chunks = 0
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 4, 1, []u8{0x88})
	test_receive_frame(&wire, 0, 1, 1, []u8{'a', 'b', 'c'})
	_, fed := crossing_feed(&c, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, fed.error.kind, Error_Kind.None)
	for _ in 0 ..< 100 {
		_ = connection_lifecycle(&c, 8)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}
	_ = h
	testing.expect_value(t, capture.terminals, 0)
	testing.expect(t, capture.ends + capture.resets >= 1, "stream finished with neither Stream_End nor Reset event")
	_ = connection_destroy(&c)
}

// A reset whose stream has a field block in flight waits for CONTINUATION.
// Idle feeds in the meantime do not spend their work quota on it.
@(test)
h2_reset_awaiting_continuation_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 0, 1, []u8{0x88}) // HEADERS without END_HEADERS
	_, _ = crossing_feed(&c, &capture, wire.bytes[:wire.n], 20)
	assert(connection_reset(&c, h, .Cancel).kind == .None)
	total: u32
	statuses: [8]Status
	for i in 0 ..< 200 {
		r := connection_feed(&c, nil, 64)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
		if i >= 192 {
			total += r.work_used
			statuses[i - 192] = r.status
		}
	}
	testing.expect(t, total <= 8, "idle feed keeps burning work while waiting for CONTINUATION")

	for status in statuses {
		testing.expect_value(t, status, Status.Need_Input)
	}
	// finish the block and make sure the connection still works
	wire = {}
	test_receive_frame(&wire, 9, 4, 1, nil)
	consumed, last := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && last.error.kind == .None && capture.terminals == 0)
	_ = connection_destroy(&c)
}

// The field block of a PUSH_PROMISE is in flight for its parent too: a reset
// of the parent waits for CONTINUATION like a reset of the promised stream,
// and is no reason for idle turns either.
@(test)
h2_reset_of_promise_parent_awaiting_continuation_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 5, 0, 1, []u8{0, 0, 0, 2, 0x82}) // PUSH_PROMISE without END_HEADERS
	_, _ = crossing_feed(&c, &capture, wire.bytes[:wire.n], 20)
	assert(connection_reset(&c, h, .Cancel).kind == .None)
	total: u32
	for i in 0 ..< 200 {
		r := connection_feed(&c, nil, 64)
		l := connection_lifecycle(&c, 64)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
		if i >= 192 {
			total += r.work_used
			testing.expect_value(t, r.status, Status.Need_Input)
			testing.expect(t, l.status != .Yield)
		}
	}
	// One look at each of the two streams per call, never the whole quota.
	testing.expect(t, total <= 16, "idle feed keeps burning work while waiting for CONTINUATION")
	wire = {}
	test_receive_frame(&wire, 9, 4, 1, []u8{0x87, 0x84, 0x01, 1, 'h'})
	consumed, last := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && last.error.kind == .None && capture.terminals == 0)
	for _ in 0 ..< 50 {
		_ = connection_lifecycle(&c, 64)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}
	testing.expect_value(t, c._state._lifecycle.pending_commands, 0)
	_ = connection_destroy(&c)
}

// A stream that both sides ended while the peer still has a field block open
// on it (one it may not send) waits for CONTINUATION as well.
@(test)
h2_stream_ended_inside_a_field_block_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()).kind == .None)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	// GET with END_STREAM, then a second HEADERS on the stream without END_HEADERS.
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 1, FLAG_END_STREAM, 1, []u8{0x00, 1, 'a'})
	consumed, first := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && first.error.kind == .None)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [1]hpack.Field{{name = ":status", value = "204"}}
	testing.expect_value(t, connection_send_headers(&c, handle, response[:], true).kind, Error_Kind.None)
	total: u32
	for i in 0 ..< 200 {
		r := connection_feed(&c, nil, 64)
		_ = connection_flush(&c, 64)
		l := connection_lifecycle(&c, 64)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
		if i >= 192 {
			total += r.work_used
			testing.expect_value(t, r.status, Status.Need_Input)
			testing.expect(t, l.status != .Yield)
		}
	}
	testing.expect(t, total <= 8, "idle feed keeps burning work while waiting for CONTINUATION")
	wire = {}
	test_receive_frame(&wire, 9, 4, 1, []u8{1, 'b'})
	test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	rest, last := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, rest == wire.n && last.error.kind == .None && capture.terminals == 0)
	_ = connection_destroy(&c)
}

// A local reset still pending when the connection ends completes anyway: the
// lifecycle keeps working and the Reset_Event is published.
@(test)
h2_pending_reset_completes_after_the_connection_ends :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	handle, opened := connection_open(&c, fields[:], false)
	assert(opened.kind == .None)
	assert(connection_reset(&c, handle, .Cancel).kind == .None)
	assert(connection_fail(&c, .Enhance_Your_Calm).kind == .None)
	capture: Test_Receive_Capture
	last: Lifecycle_Result

	for _ in 0 ..< 256 {
		last = connection_lifecycle(&c, 8)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}

	testing.expect_value(t, last.error.kind, Error_Kind.None)
	testing.expect_value(t, capture.resets, 1)
	_ = connection_abort(&c)

	for _ in 0 ..< 256 {
		_ = connection_lifecycle(&c, 8)
		_ = test_receive_events(&c, &capture)
	}

	_ = connection_destroy(&c)
}
