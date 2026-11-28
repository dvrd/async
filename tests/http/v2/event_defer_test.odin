package http2

import rt "base:runtime"
import "core:testing"

@(private = "file")
defer_window_updates :: proc(capture: ^Test_Receive_Capture) -> int {
	count, at := 0, 0

	for at + 9 <= capture.output_n {
		wire := capture.output[at:]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])

		if wire[3] == 8 {
			count += 1
		}

		at += 9 + n
	}

	return count
}

// Feeds until the engine has nothing more to do without the event being taken.
@(private = "file")
defer_settle :: proc(c: ^Connection, capture: ^Test_Receive_Capture, wire: []u8) {
	at := 0

	for _ in 0 ..< 4096 {
		fed := connection_feed(c, wire[at:], 0)
		assert(fed.error.kind == .None)
		at += fed.consumed
		flushed := connection_flush(c, 0)
		assert(flushed.error.kind == .None)
		progress := test_receive_output(c, capture)

		if at == len(wire) && fed.work_used == 0 && flushed.work_used == 0 && !progress {
			return
		}
	}
}

@(test)
h2_deferred_event_is_polled_again_and_keeps_its_credit :: proc(t: ^testing.T) {
	c: Connection
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.events = 8
	config.limits = limits
	assert(connection_init(&c, config, {}, rt.heap_allocator()).kind == .None)
	capture: Test_Receive_Capture
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 0, FLAG_END_STREAM, 1, []u8{'a', 'b', 'c'})
	defer_settle(&c, &capture, wire.bytes[:wire.n])

	// Release everything ahead of the DATA event.
	first: Event_View
	found := false

	for _ in 0 ..< 8 {
		view, ok := connection_poll(&c)

		if !ok {
			break
		}

		if _, is_data := view.payload.(Data_Event); is_data {
			first, found = view, true
			break
		}

		assert(connection_event_release(&c, view.token).kind == .None)
	}

	if !testing.expect(t, found, "no DATA event") {
		assert(connection_destroy(&c).kind == .None)
		return
	}

	// While borrowed, nothing else can be polled.
	_, again := connection_poll(&c)
	testing.expect(t, !again)
	stats, _ := connection_stats(&c)
	testing.expect(t, stats.event_borrowed)
	testing.expect_value(t, connection_event_defer(&c, first.token).kind, Error_Kind.None)
	stats, _ = connection_stats(&c)
	testing.expect(t, !stats.event_borrowed)
	// The borrow is over, so a second defer has nothing to end.
	testing.expect_value(t, connection_event_defer(&c, first.token).kind, Error_Kind.Invalid_State)

	// Deferring returned no flow-control credit, nor held any.
	capture.output_n = 0
	defer_settle(&c, &capture, nil)
	testing.expect_value(t, defer_window_updates(&capture), 0)
	testing.expect_value(t, c._state._inbound._receive_held, i64(0))

	second, polled := connection_poll(&c)
	testing.expect(t, polled && second.token == first.token)
	first_data, _ := first.payload.(Data_Event)
	second_data, is_data := second.payload.(Data_Event)
	testing.expect(t, is_data && second_data.stream == first_data.stream && second_data.octets == 3)

	// Releasing it returns no credit: the octets wait in the stream's buffer
	// until read. Reading them is what returns it: below half the connection
	// window it is held for the next WINDOW_UPDATE (the stream ended, so it
	// needs none).
	assert(connection_event_release(&c, second.token).kind == .None)
	defer_settle(&c, &capture, nil)
	testing.expect_value(t, test_receive_credit_total(&c, &capture, .Server, 0), u64(0))
	body: [8]u8
	got, read := connection_read(&c, second_data.stream, body[:])
	testing.expect(t, read.kind == .None && string(body[:got]) == "abc")
	defer_settle(&c, &capture, nil)
	testing.expect_value(t, test_receive_credit_total(&c, &capture, .Server, 0), u64(3))
	testing.expect_value(t, connection_event_defer(&c, second.token).kind, Error_Kind.Invalid_State)
	invalid: Connection
	testing.expect_value(t, connection_event_defer(&invalid, second.token).kind, Error_Kind.Invalid_State)
	assert(connection_destroy(&c).kind == .None)
}
