package http2

import rt "base:runtime"
import "core:mem"
import scopes "shared:async/sync/budget"
import "core:testing"
import "shared:async/http/hpack"

@(test)
h2_push_state :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := scopes.create_root({bytes = 4_000_000, streams = 2}, a)
	assert(e == .None)
	config := test_receive_config(.Server)
	config.scope = root
	c: Connection
	assert(connection_init(&c, config, {header_sections = 2}, a).kind == .None)
	test_send_start(t, &c, .Server)
	test_local_ack(t, &c)
	// Independent static GET/https/path plus an authority literal.
	request := []u8{0x82, 0x87, 0x84, 0x41, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'}
	incoming: Test_Receive_Wire
	test_receive_frame(&incoming, 1, 5, 1, request)
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, incoming.bytes[:incoming.n])
	assert(received.error.kind == .None && capture.headers == 1)
	parent, present := stream_map_find(&c._state._streams, 1)
	assert(present)
	fields := test_send_fields("HEAD", "0")
	_, unattested := connection_promise(&c, parent, fields[:], {})
	testing.expect(t, unattested.kind != .None)
	child, promised := connection_promise(
		&c,
		parent,
		fields[:],
		{true, true, true},
		{use_huffman = false, indexing = .Without},
	)
	assert(promised.kind == .None && child.stream_id == 2)
	usage, _ := scopes.snapshot(root)
	testing.expect_value(t, usage.used.streams, u64(1))
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, wire := test_send_frame(&tape, &at)
	testing.expect(
		t,
		wire &&
		frame.kind == 5 &&
		frame.id == 1 &&
		frame.flags & 4 != 0 &&
		len(frame.payload) > 4 &&
		frame.payload[3] == 2,
	)
	response := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}
	assert(connection_send_headers(&c, child, response[:], true).kind == .None)
	usage, _ = scopes.snapshot(root)
	testing.expect_value(t, usage.used.streams, u64(2))
	child_capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &child_capture)
	usage, _ = scopes.snapshot(root)
	testing.expect_value(t, usage.used.streams, u64(1))
	assert(connection_reap(&c, child).kind == .None)
	assert(connection_send_headers(&c, parent, response[:], true).kind == .None)
	parent_capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &parent_capture)
	assert(connection_reap(&c, parent).kind == .None && connection_destroy(&c).kind == .None)
	usage, _ = scopes.snapshot(root)
	testing.expect_value(t, usage.used, scopes.Usage{})
	scopes.release_scope(&root)

	// Incoming offer must yield before a coalesced child response. The host's
	// decision returns the child and needs its own explicit policy attestation.
	client_config := test_receive_config(.Client)
	assert(connection_init(&c, client_config, {promise_policy = .Offer, header_sections = 2}, a).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	local_fields := test_send_fields()
	local, opened := connection_open(&c, local_fields[:], true)
	assert(opened.kind == .None)
	test_send_output(t, &c, &tape)
	payload: [64]u8
	payload[3] = 2
	n := copy(payload[4:], request)
	coalesced: Test_Receive_Wire
	test_receive_frame(&coalesced, 5, 4, 1, payload[:4 + n])
	boundary := coalesced.n
	test_receive_frame(&coalesced, 1, 5, 2, []u8{0x88})
	result := connection_feed(&c, coalesced.bytes[:coalesced.n], 1024)
	testing.expect(t, result.error.kind == .None && result.status == .Yield && result.consumed == boundary)
	event, offered := connection_poll(&c)
	assert(offered)
	#partial switch offer in event.payload {case Promise_Event:
		testing.expect(t, offer.parent == local && offer.promised_stream_id == 2); case:
		assert(false)
	}

	owner: Headers_Owner
	assert(connection_headers_take(&c, event.token, &owner).kind == .None)
	_, denied := connection_promise_decide(&c, local, 2, .Accept, {})
	testing.expect(t, denied.kind != .None)
	accepted, decision := connection_promise_decide(&c, local, 2, .Accept, {true, true, true})
	assert(decision.kind == .None && accepted.stream_id == 2)
	_, repeated := connection_promise_decide(&c, local, 2, .Accept, {true, true, true})
	testing.expect(t, repeated.kind != .None)
	assert(headers_owner_destroy(&owner).kind == .None)
	response_capture: Test_Receive_Capture
	rest := test_receive_drive(t, &c, &response_capture, coalesced.bytes[result.consumed:coalesced.n])
	assert(rest.error.kind == .None)
	testing.expect(t, response_capture.headers == 1 && response_capture.ends == 1)
	assert(connection_destroy(&c).kind == .None)
	// Cancel, peer reset and abort terminate a Pending offer as well as its
	// wire state. Otherwise a stale Pending decision permanently prevents reap.
	for mode in 0 ..< 3 {
		assert(connection_init(&c, client_config, {promise_policy = .Offer, header_sections = 2}, a).kind == .None)
		test_send_start(t, &c, .Client)
		test_local_ack(t, &c)
		pending_parent, po := connection_open(&c, local_fields[:], true)
		assert(po.kind == .None)
		test_send_output(t, &c, &tape)
		offer_wire: Test_Receive_Wire
		test_receive_frame(&offer_wire, 5, 4, pending_parent.stream_id, payload[:4 + n])
		offered_input := connection_feed(&c, offer_wire.bytes[:offer_wire.n], 1024)
		assert(offered_input.error.kind == .None && offered_input.consumed == offer_wire.n)
		pending_event, pe := connection_poll(&c)
		assert(pe)
		assert(connection_event_release(&c, pending_event.token).kind == .None)
		pending_child, pc := stream_map_find(&c._state._streams, 2)
		assert(pc)

		if mode == 0 {
			assert(connection_reset(&c, pending_child, .Cancel).kind == .None)
		}

		if mode == 1 {
			reset: Test_Receive_Wire
			test_receive_frame(&reset, 3, 0, 2, []u8{0, 0, 0, 8})
			reset_capture: Test_Receive_Capture
			reset_result := test_receive_drive(t, &c, &reset_capture, reset.bytes[:reset.n])
			assert(reset_result.error.kind == .None)
		}

		if mode == 2 {
			assert(connection_abort(&c).kind == .None)
		}

		if mode < 2 {
			pending_capture: Test_Receive_Capture
			test_lifecycle_pump(t, &c, &pending_capture)
		} else {
			for _ in 0 ..< 1024 {
				step := connection_lifecycle(&c, 1)
				assert(step.error.kind == .None)

				if step.status == .Ready && c._state._lifecycle.abort_done {
					break
				}
			}
		}

		_, late := connection_promise_decide(&c, pending_parent, 2, .Accept, {true, true, true})
		testing.expect(t, late.kind != .None)
		testing.expect(t, connection_reap(&c, pending_child).kind == .None)
		assert(connection_destroy(&c).kind == .None)
	}

	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

// A promised stream holds a send window while it is reserved, and a change of
// SETTINGS_INITIAL_WINDOW_SIZE applies to it like to any other stream
// (RFC 9113 section 6.9.2): its response must not overrun the peer's window.
@(test)
h2_reserved_stream_takes_initial_window_changes :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {header_sections = 2}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Server)
	test_local_ack(t, &c)
	request := []u8{0x82, 0x87, 0x84, 0x41, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'}
	incoming: Test_Receive_Wire
	test_receive_frame(&incoming, 1, 5, 1, request)
	capture: Test_Receive_Capture
	assert(test_receive_drive(t, &c, &capture, incoming.bytes[:incoming.n]).error.kind == .None)
	parent, present := stream_map_find(&c._state._streams, 1)
	assert(present)
	fields := test_send_fields("HEAD", "0")
	child, promised := connection_promise(&c, parent, fields[:], {true, true, true}, {use_huffman = false, indexing = .Without})
	assert(promised.kind == .None)
	runtime := receive_runtime(c._state, child)
	assert(runtime != nil)
	before := runtime._send_window
	settings: Test_Receive_Wire
	test_receive_frame(&settings, 4, 0, 0, []u8{0, 4, 0, 0, 0, 100})
	changed: Test_Receive_Capture
	assert(test_receive_drive(t, &c, &changed, settings.bytes[:settings.n]).error.kind == .None)
	test_lifecycle_pump(t, &c, &changed, false)
	runtime = receive_runtime(c._state, child)
	assert(runtime != nil)
	testing.expect_value(t, runtime._send_window, before - 65535 + 100)
	assert(connection_destroy(&c).kind == .None)
}
