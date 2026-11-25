package http2

import rt "base:runtime"
import "core:mem"
import "core:testing"
import scopes "shared:async/sync/budget"

test_lifecycle_pump :: proc(t: ^testing.T, c: ^Connection, capture: ^Test_Receive_Capture, acknowledge: bool = true) {
	at := 0

	for _ in 0 ..< 4096 {
		result := connection_lifecycle(c, 1)
		assert(result.error.kind == .None && result.work_used <= 1)
		_ = test_receive_events(c, capture)
		_ = test_receive_output(c, capture)

		for at < capture.output_n {
			assert(capture.output_n - at >= 9)
			bytes := capture.output[at:capture.output_n]
			n := int(bytes[0]) << 16 | int(bytes[1]) << 8 | int(bytes[2])
			kind, flags := bytes[3], bytes[4]
			assert(len(bytes) >= n + 9)
			at += n + 9

			if acknowledge && (kind == 6 || kind == 4) && flags & 1 == 0 {
				wire: Test_Receive_Wire
				test_receive_frame(&wire, kind, 1, 0, bytes[9:17] if kind == 6 else nil)
				fed := test_receive_drive(t, c, capture, wire.bytes[:wire.n])
				assert(fed.error.kind == .None)
			}
		}

		if result.status == .Ready && !lifecycle_pending(c._state) {
			return
		}
	}

	assert(false, "bounded lifecycle pump stalled")
}

@(test)
h2_lifecycle :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := scopes.create_root({bytes = 4_000_000, streams = 1}, a)
	assert(e == .None)
	config := test_receive_config(.Client)
	config.scope = root
	c: Connection
	assert(connection_init(&c, config, {max_stream_capacity = 2, header_sections = 1}, a).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	handle, opened := connection_open(&c, fields[:], true)
	assert(opened.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	assert(connection_reset(&c, handle, .Cancel).kind == .None && connection_reset(&c, handle, .Cancel).kind == .None)
	testing.expect(t, connection_reset(&c, handle, .Refused_Stream).kind != .None)
	capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &capture)
	testing.expect(t, capture.resets == 1 && capture.not_processed == 0)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(0))
	assert(connection_reap(&c, handle).kind == .None)
	testing.expect(t, connection_reap(&c, handle).kind != .None)
	next, reopened := connection_open(&c, fields[:], true)
	assert(reopened.kind == .None && next.stream_id == 3 && next != handle)
	test_send_output(t, &c, &tape)
	// A cap-one event queue publishes Reset and the factual REFUSED outcome once.
	refusal: Test_Receive_Wire
	test_receive_frame(&refusal, 3, 0, next.stream_id, []u8{0, 0, 0, 7})
	second: Test_Receive_Capture
	received := test_receive_drive(t, &c, &second, refusal.bytes[:refusal.n])
	assert(received.error.kind == .None)
	test_lifecycle_pump(t, &c, &second)
	testing.expect(t, second.resets == 1 && second.not_processed == 1)
	assert(connection_reap(&c, next).kind == .None)
	// Full event capacity must not pin the wire hold after RST and its later
	// barrier can be queued. This exercises command and fact stages separately.
	last, lo := connection_open(&c, fields[:], true)
	assert(lo.kind == .None)
	test_send_output(t, &c, &tape)
	assert(events_enqueue(&c._state._events, Ready_Event{}).kind == .None)
	assert(connection_reset(&c, last, .Cancel).kind == .None)
	released := false

	for _ in 0 ..< 32 {
		step := connection_lifecycle(&c, 1)
		assert(step.error.kind == .None && step.work_used <= 1)
		test_send_output(t, &c, &tape)

		if c._state._output._submission._mandatory_holds == 0 {
			released = true
			break
		}
	}

	testing.expect(t, released && c._state._events._count == 1)
	event, borrowed := connection_poll(&c)
	assert(borrowed)
	assert(connection_event_release(&c, event.token).kind == .None)
	// Abort preserves an outstanding output borrow, then can retire transport
	// backing after release without needing any peer acknowledgment.
	_, settings := connection_submit_settings(&c, nil)
	assert(settings.kind == .None)
	output, has_output := connection_output_front(&c)
	assert(has_output)
	assert(connection_abort(&c).kind == .None)
	blocked := connection_lifecycle(&c, 1)
	testing.expect(t, blocked.status == .Backpressure && blocked.reason == .Output && len(output.bytes) == 9)
	assert(connection_output_advance(&c, output.token, 0).kind == .None)
	done := false

	for _ in 0 ..< 512 {
		step := connection_lifecycle(&c, 1)
		assert(step.error.kind == .None && step.work_used <= 1)

		if step.status == .Ready && c._state._lifecycle.abort_done {
			done = true
			break
		}
	}

	testing.expect(t, done)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(0))
	assert(connection_reap(&c, last).kind == .None)
	assert(connection_destroy(&c).kind == .None)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

// A connection aborted while the application still holds body data it has
// not consumed releases that data's receipt without touching the credit list.
@(test)
h2_abort_with_unconsumed_data :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Server, test_receive_config(.Server))
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:])
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
	capture: Test_Receive_Capture
	capture.hold_data = true
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None && capture.headers == 1 && capture.data == 1)
	assert(connection_abort(&c).kind == .None)

	for _ in 0 ..< 4096 {
		step := connection_lifecycle(&c)
		testing.expect_value(t, step.error.kind, Error_Kind.None)

		if step.status != .Yield {
			break
		}
	}

	testing.expect_value(t, connection_destroy(&c).kind, Error_Kind.None)
}

// Trailers whose publish waited for room in the event queue are dropped when
// the application resets the stream in the meantime: no Headers or Stream_End
// event follows the stream's Reset_Event.
@(test)
h2_no_message_event_follows_a_reset :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Server, test_receive_config(.Server))
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:])
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None && capture.headers == 1 && capture.data == 1)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	assert(events_enqueue(&c._state._events, Ready_Event{}).kind == .None)
	trailers: Test_Receive_Wire
	test_receive_frame(&trailers, 1, 5, 1, []u8{0x00, 1, 'x', 1, 'y'})
	at := 0
	blocked := false

	for _ in 0 ..< 256 {
		result := connection_feed(&c, trailers.bytes[at:trailers.n])
		assert(result.error.kind == .None)
		at += result.consumed
		test_receive_output(&c, &capture)

		if result.status == .Backpressure && result.reason == .Events {
			blocked = true
			break
		}
	}

	assert(blocked && at == trailers.n)
	testing.expect(t, c._state._inbound._block._message_committed)
	assert(connection_reset(&c, handle, .Cancel).kind == .None)
	order: [8]string
	count := 0

	for _ in 0 ..< 256 {
		if view, ok := connection_poll(&c); ok {
			name := "other"
			#partial switch event in view.payload {
			case Reset_Event:
				name = "reset"
			case Headers_Event:
				name = "headers"
			case Stream_End_Event:
				name = "end"
			case Ready_Event:
				name = "ready"
			}
			if count < len(order) {
				order[count] = name
				count += 1
			}
			assert(connection_event_release(&c, view.token).kind == .None)
		}

		for _ in 0 ..< 8 {
			step := connection_lifecycle(&c)
			assert(step.error.kind == .None)
			test_receive_output(&c, &capture)

			if step.status != .Yield {
				break
			}
		}

		if view, ok := connection_poll(&c); ok {
			_ = connection_event_defer(&c, view.token)
			continue
		}

		result := connection_feed(&c, nil)
		assert(result.error.kind == .None)
		test_receive_output(&c, &capture)
	}

	seen_reset := false

	for name in order[:count] {
		if name == "reset" {
			seen_reset = true
		}

		testing.expect(t, !(seen_reset && (name == "headers" || name == "end")), "message event delivered after Reset_Event")
	}

	testing.expect(t, seen_reset)
	_ = connection_abort(&c)
	_ = connection_destroy(&c)
}
