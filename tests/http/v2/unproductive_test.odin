package http2

import rt "base:runtime"
import "core:testing"
import "shared:async/http/v2/hpack"

// Error code of the last GOAWAY in captured output, or -1.
@(private = "file")
test_goaway_code :: proc(capture: ^Test_Receive_Capture) -> (code: int, last_stream: u32) {
	code = -1
	at := 0

	for at + 9 <= capture.output_n {
		wire := capture.output[at:]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])

		if wire[3] == 7 {
			assert(n == 8)
			last_stream = u32(wire[9]) << 24 | u32(wire[10]) << 16 | u32(wire[11]) << 8 | u32(wire[12])
			code = int(wire[13]) << 24 | int(wire[14]) << 16 | int(wire[15]) << 8 | int(wire[16])
		}

		at += 9 + n
	}

	return
}

@(private = "file")
test_unproductive_server :: proc(t: ^testing.T, c: ^Connection, capture: ^Test_Receive_Capture, budget: int) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.unproductive_frames = budget
	config.limits = limits
	assert(connection_init(c, config, {}, rt.heap_allocator()).kind == .None)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	assert(test_receive_drive(t, c, capture, wire.bytes[:wire.n]).error.kind == .None)
}

@(test)
h2_unproductive_frames_spend_a_refillable_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 3)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 3)

	// Frames that answer or advance something are free.
	free: Test_Receive_Wire
	test_receive_frame(&free, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&free, 8, 0, 0, []u8{0, 0, 0, 1})
	test_receive_frame(&free, 8, 0, 0, []u8{0, 0, 0, 1})
	assert(test_receive_drive(t, &c, &capture, free.bytes[:free.n]).error.kind == .None)
	stats, _ = connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 3)

	// PRIORITY, PING, an unknown type: one token each.
	spend: Test_Receive_Wire
	test_receive_frame(&spend, 2, 0, 1, []u8{0, 0, 0, 0, 0})
	test_receive_frame(&spend, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	test_receive_frame(&spend, 0xfa, 0, 0, []u8{1})
	assert(test_receive_drive(t, &c, &capture, spend.bytes[:spend.n]).error.kind == .None)
	stats, _ = connection_stats(&c)
	testing.expect(t, stats.unproductive_left == 0 && capture.terminals == 0)

	// The driver's clock restores tokens, never above the limit.
	testing.expect_value(t, connection_unproductive_refill(&c, -1).kind, Error_Kind.Invalid_Input)
	assert(connection_unproductive_refill(&c, 1).kind == .None)
	one: Test_Receive_Wire
	test_receive_frame(&one, 4, 0, 0, nil)
	assert(test_receive_drive(t, &c, &capture, one.bytes[:one.n]).error.kind == .None)
	assert(connection_unproductive_refill(&c, 1000).kind == .None)
	stats, _ = connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 3)
	assert(connection_unproductive_refill(&c, 0).kind == .None)

	flood: Test_Receive_Wire

	for _ in 0 ..< 4 {
		test_receive_frame(&flood, 2, 0, 1, []u8{0, 0, 0, 0, 0})
	}

	result := test_receive_drive(t, &c, &capture, flood.bytes[:flood.n])
	testing.expect(
		t,
		result.error.scope == .Connection && result.error.code == .Enhance_Your_Calm && capture.terminals == 1,
	)
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_provoked_stream_errors_and_resets_spend_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 2)
	block: [64]u8
	n := test_receive_request(block[:])

	// A zero WINDOW_UPDATE makes the engine reset the stream; a peer RST_STREAM
	// ends one itself. Both are requests the application already started.
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 8, 0, 1, []u8{0, 0, 0, 0})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, block[:n])
	test_receive_frame(&wire, 3, 0, 3, []u8{0, 0, 0, 8})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, result.error.kind == .None && capture.terminals == 0 && capture.headers == 2)
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 0)

	// A reset for a stream that is already closed starts nothing, and still
	// costs a token to read.
	again: Test_Receive_Wire
	test_receive_frame(&again, 3, 0, 3, []u8{0, 0, 0, 8})
	result = test_receive_drive(t, &c, &capture, again.bytes[:again.n])
	testing.expect(t, result.error.code == .Enhance_Your_Calm && capture.terminals == 1)
	code, last := test_goaway_code(&capture)
	testing.expect(t, code == int(Error_Code.Enhance_Your_Calm) && last == 3)
	assert(connection_destroy(&c).kind == .None)

	// Zero keeps the budget off.
	off: Connection
	quiet: Test_Receive_Capture
	test_unproductive_server(t, &off, &quiet, 0)
	many: Test_Receive_Wire

	for _ in 0 ..< 64 {
		test_receive_frame(&many, 2, 0, 1, []u8{0, 0, 0, 0, 0})
	}

	testing.expect(t, test_receive_drive(t, &off, &quiet, many.bytes[:many.n]).error.kind == .None)
	testing.expect_value(t, quiet.terminals, 0)
	assert(connection_destroy(&off).kind == .None)
}

@(test)
h2_connection_fail_sends_goaway_with_the_code :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 0)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error.kind == .None)
	capture.output_n = 0

	testing.expect_value(t, connection_fail(&c, .Enhance_Your_Calm).kind, Error_Kind.None)
	testing.expect_value(t, connection_fail(&c, .Internal_Error).kind, Error_Kind.Closed)
	result := test_receive_drive(t, &c, &capture, nil)
	testing.expect(t, result.error.scope == .Connection && result.error.code == .Enhance_Your_Calm)
	testing.expect(t, capture.terminals == 1 && capture.terminal.code == .Enhance_Your_Calm)
	code, last := test_goaway_code(&capture)
	testing.expect(t, code == int(Error_Code.Enhance_Your_Calm) && last == 1)
	_, opened := connection_open(&c, nil, true)
	testing.expect(t, opened.kind != .None)
	assert(connection_destroy(&c).kind == .None)

	invalid: Connection
	testing.expect_value(t, connection_fail(&invalid, .No_Error).kind, Error_Kind.Invalid_State)
	testing.expect_value(t, connection_unproductive_refill(&invalid, 1).kind, Error_Kind.Invalid_State)
}

// Streams over the concurrency limit are refused one RST_STREAM at a time;
// a peer that keeps opening them is ended instead.
@(test)
h2_refused_streams_spend_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 3)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	// The fixture allows two concurrent streams.
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, block[:n])

	for id in ([]u32{5, 7, 9}) {
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, id, block[:n])
	}

	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error.kind == .None && capture.terminals == 0 && capture.headers == 2)
	testing.expect_value(t, stats.unproductive_left, 0)

	more: Test_Receive_Wire
	test_receive_frame(&more, 1, FLAG_END_HEADERS, 11, block[:n])
	result = test_receive_drive(t, &c, &capture, more.bytes[:more.n])
	testing.expect(t, result.error.code == .Enhance_Your_Calm && capture.terminals == 1 && capture.headers == 2)
	code, _ := test_goaway_code(&capture)
	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
	assert(connection_destroy(&c).kind == .None)
}

// DATA and HEADERS that keep arriving for a stream this endpoint has reset.
// A few are in flight when the reset is sent; an endless run is not.
@(test)
h2_frames_on_a_closed_stream_spend_the_budget :: proc(t: ^testing.T) {
	for kind in ([]u8{0, 1}) {
		c: Connection
		capture: Test_Receive_Capture
		test_unproductive_server(t, &c, &capture, 3)
		block: [64]u8
		n := test_receive_request(block[:])
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error.kind == .None)
		handle, found := stream_map_find(&c._state._streams, 1)
		assert(found && connection_reset(&c, handle, .Cancel).kind == .None)
		payload := []u8{'x', 'y'} if kind == 0 else block[:n]
		flags := u8(0) if kind == 0 else FLAG_END_HEADERS
		late: Test_Receive_Wire

		for _ in 0 ..< 3 {
			test_receive_frame(&late, kind, flags, 1, payload)
		}

		result := test_receive_drive(t, &c, &capture, late.bytes[:late.n])
		stats, _ := connection_stats(&c)
		testing.expectf(t, result.error.kind == .None && capture.terminals == 0, "kind %d ended early: %v", kind, result.error)
		testing.expectf(t, stats.unproductive_left == 0, "kind %d left %d", kind, stats.unproductive_left)

		more: Test_Receive_Wire
		test_receive_frame(&more, kind, flags, 1, payload)
		result = test_receive_drive(t, &c, &capture, more.bytes[:more.n])
		testing.expectf(t, result.error.code == .Enhance_Your_Calm && capture.terminals == 1, "kind %d tolerated", kind)
		assert(connection_destroy(&c).kind == .None)
	}
}

@(private = "file")
PRIORITY_UPDATE_PAYLOAD :: []u8{0, 0, 0, 1, 'u', '=', '1'}

// One request per turn, answered and reaped, so streams never accumulate.
@(private = "file")
test_priority_session :: proc(t: ^testing.T, c: ^Connection, requests: int, signals_per_request: int) -> (ended: bool) {
	block: [64]u8
	n := test_receive_request(block[:], '0')
	response := [1]hpack.Field{{":status", "204", false}}

	for index in 0 ..< requests {
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		id := u32(1 + 2 * index)

		for _ in 0 ..< signals_per_request {
			test_receive_frame(&wire, FRAME_PRIORITY_UPDATE, 0, 0, PRIORITY_UPDATE_PAYLOAD)
		}

		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, block[:n])

		if test_receive_drive(t, c, &capture, wire.bytes[:wire.n]).error.kind != .None || capture.terminals > 0 {
			return true
		}

		handle, found := stream_map_find(&c._state._streams, id)

		if !testing.expectf(t, found && capture.headers == 1, "request %d was not opened", index) {
			return true
		}

		assert(connection_send_headers(c, handle, response[:], true).kind == .None)
		test_lifecycle_pump(t, c, &capture)

		if !testing.expectf(t, connection_reap(c, handle).kind == .None, "request %d was not reaped", index) {
			return true
		}
	}

	return false
}

// RFC 9218: a browser sends PRIORITY_UPDATE with its requests. A long session
// that does so is never charged, on the smallest budget there is.
@(test)
h2_priority_signals_with_requests_are_not_charged :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 1)
	ack: Test_Receive_Wire
	test_receive_frame(&ack, 4, FLAG_ACK, 0, nil)
	assert(test_receive_drive(t, &c, &capture, ack.bytes[:ack.n]).error.kind == .None)
	testing.expect(t, !test_priority_session(t, &c, 1000, 1), "a priority signal per request ended the session")
	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 1)
	assert(connection_destroy(&c).kind == .None)
}

// Without requests to go with them the allowance runs out and they are junk.
@(test)
h2_priority_signals_alone_exhaust_their_allowance :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 2)

	for sent in 0 ..< PRIORITY_UPDATE_INITIAL + 2 {
		wire: Test_Receive_Wire
		test_receive_frame(&wire, FRAME_PRIORITY_UPDATE, 0, 0, PRIORITY_UPDATE_PAYLOAD)
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		testing.expectf(t, result.error.kind == .None && capture.terminals == 0, "ended after %d", sent)
	}

	stats, _ := connection_stats(&c)
	testing.expect_value(t, stats.unproductive_left, 0)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, FRAME_PRIORITY_UPDATE, 0, 0, PRIORITY_UPDATE_PAYLOAD)
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, result.error.code == .Enhance_Your_Calm && capture.terminals == 1)
	assert(connection_destroy(&c).kind == .None)
}


// A wrong-length PRIORITY frame is one unproductive frame: charged when its
// header is read, and not again for the stream error it provokes.
@(test)
h2_malformed_priority_spends_one_token :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 3)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 2, 0, 1, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error.kind == .None && capture.terminals == 0)
	testing.expect_value(t, stats.unproductive_left, 2)
	assert(connection_destroy(&c).kind == .None)
}

// A faulty frame for a stream that finished and was not reaped yet is the
// peer's error on a stream with nothing left to reset; the connection lives.
@(test)
h2_stream_error_on_a_finished_stream_keeps_the_connection :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 8)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error.kind == .None)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [1]hpack.Field{{":status", "204", false}}
	assert(connection_send_headers(&c, handle, response[:], true).kind == .None)
	capture = {}
	test_lifecycle_pump(t, &c, &capture)
	late: Test_Receive_Wire
	test_receive_frame(&late, 8, 0, 1, []u8{0, 0, 0, 0})
	test_receive_frame(&late, 2, 0, 1, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, late.bytes[:late.n])
	code, _ := test_goaway_code(&capture)
	testing.expectf(t, result.error.kind == .None && capture.terminals == 0, "connection ended: %v", result.error)
	testing.expect_value(t, code, -1)
	testing.expect(t, connection_reap(&c, handle).kind == .None)
	assert(connection_destroy(&c).kind == .None)
}

// A stream that was never opened cannot be reset: a faulty WINDOW_UPDATE that
// names one is a connection error, not an RST_STREAM for an idle stream.
@(test)
h2_stream_error_on_an_idle_stream_ends_the_connection :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 8)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, 7, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, result.error.scope == .Connection && result.error.code == .Protocol_Error && capture.terminals == 1)
	assert(connection_destroy(&c).kind == .None)
}

// Frames a peer sends after its own RST_STREAM are faults of that stream: they
// are dropped (field blocks still decoded), and the connection lives.
@(test)
h2_frames_after_the_peers_reset_keep_the_connection :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 8)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 3, 0, 1, []u8{0, 0, 0, 8})
	test_receive_frame(&wire, 8, 0, 1, []u8{0, 0, 0, 1})
	test_receive_frame(&wire, 0, 0, 1, []u8{'x'})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	code, _ := test_goaway_code(&capture)
	testing.expectf(t, result.error.kind == .None && capture.terminals == 0, "connection ended: %v", result.error)
	testing.expect_value(t, code, -1)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.data, 0)
	assert(connection_destroy(&c).kind == .None)
}

// DATA that is nothing but padding makes no request progress and is charged.
@(test)
h2_padding_only_data_spends_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 2)
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 0, 0x8, 1, []u8{0})
	test_receive_frame(&wire, 0, 0x8, 1, []u8{0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	stats, _ := connection_stats(&c)
	testing.expect(t, result.error.kind == .None && capture.terminals == 0)
	testing.expect_value(t, stats.unproductive_left, 0)
	more: Test_Receive_Wire
	test_receive_frame(&more, 0, 0x8, 1, []u8{0})
	result = test_receive_drive(t, &c, &capture, more.bytes[:more.n])
	testing.expect(t, result.error.code == .Enhance_Your_Calm && capture.terminals == 1)
	assert(connection_destroy(&c).kind == .None)
}

// Rapid reset (CVE-2023-44487): DEFAULT_LIMITS alone ends a connection whose
// peer opens streams and cancels them at once. The requests carry
// content-length 0 so END_STREAM is valid and every reset is the peer's.
@(test)
h2_default_limits_stop_a_reset_flood :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	config := Config {
		role                    = .Server,
		limits                  = DEFAULT_LIMITS,
		initial_stream_capacity = 128,
	}
	assert(connection_init(&c, config, {}, rt.heap_allocator()).kind == .None)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error.kind == .None)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	id: u32 = 1
	code := -1

	for _ in 0 ..< 10 {
		batch: Test_Receive_Wire

		for _ in 0 ..< 40 {
			test_receive_frame(&batch, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, block[:n])
			test_receive_frame(&batch, 3, 0, id, []u8{0, 0, 0, 8})
			id += 2
		}

		result := test_receive_drive(t, &c, &capture, batch.bytes[:batch.n])

		if result.error.kind != .None {
			testing.expectf(
				t,
				result.error.scope == .Connection && result.error.code == .Enhance_Your_Calm,
				"flood ended with %v",
				result.error,
			)
		}

		code, _ = test_goaway_code(&capture)

		if code == int(Error_Code.Enhance_Your_Calm) {
			break
		}

		// The host reaps every stream the peer reset, so the stream table
		// never holds the flood back and only the budget can end it.
		for reset := id - 80; reset < id; reset += 2 {
			handle, found := stream_map_find(&c._state._streams, reset)
			testing.expectf(t, found && connection_reap(&c, handle).kind == .None, "stream %d was not reaped", reset)
		}
	}

	testing.expect_value(t, code, int(Error_Code.Enhance_Your_Calm))
	assert(connection_destroy(&c).kind == .None)
}

// Each stream that completes normally returns unproductive_refund tokens,
// never above the limit.
@(test)
h2_completed_streams_refund_the_budget :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 4)
	c._state._config.limits.unproductive_refund = 2
	c._state._inbound._unproductive_left = 0
	c._state._streams._completed += 3
	testing.expect(t, !receive_unproductive_spend(c._state))
	testing.expect_value(t, c._state._inbound._unproductive_left, 3)
	assert(connection_destroy(&c).kind == .None)
}
