package http2

import rt "base:runtime"
import "core:testing"
import "shared:async/http/hpack"

@(private)
test_local_ack :: proc(t: ^testing.T, c: ^Connection) {
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, 1, 0, nil)
	capture: Test_Receive_Capture
	result := test_receive_drive(t, c, &capture, wire.bytes[:wire.n])
	assert(result.error.kind == .None)
	testing.expect(t, capture.settings == 0 && capture.ready == 0)
}
@(private)
test_control_start :: proc(t: ^testing.T, c: ^Connection, role: Role, config: Config) {
	assert(connection_init(c, config, {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, c, role)
	test_local_ack(t, c)
}
@(private)
test_ping_ack :: proc(t: ^testing.T, c: ^Connection, payload: [8]u8) -> int {
	copy_payload := payload
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 6, 1, 0, copy_payload[:])
	capture: Test_Receive_Capture
	result := test_receive_drive(t, c, &capture, wire.bytes[:wire.n])
	assert(result.error.kind == .None)

	return capture.ping_acks
}

@(test)
h2_local_settings :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Client, test_receive_config(.Client))
	entries := [3]Setting{{.Header_Table_Size, 0}, {Setting_ID(65000), 0xdeadbeef}, {.Header_Table_Size, 128}}
	first, error := connection_submit_settings(&c, entries[:])
	assert(error.kind == .None)

	for &entry in entries {
		entry.value = 0
	}

	observed, observation := connection_barrier_observed(&c, first)
	testing.expect(t, observation.kind == .None && !observed)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, ok := test_send_frame(&tape, &at)
	assert(ok)
	expected := [18]u8{0, 1, 0, 0, 0, 0, 0xfd, 0xe8, 0xde, 0xad, 0xbe, 0xef, 0, 1, 0, 0, 0, 128}
	testing.expect(t, frame.kind == 4 && frame.flags == 0 && frame.id == 0 && len(frame.payload) == 18 && at == tape.n)

	for b, i in frame.payload {
		testing.expect_value(t, b, expected[i])
	}

	second_entries := [1]Setting{{.Header_Table_Size, 64}}
	second, error2 := connection_submit_settings(&c, second_entries[:])
	assert(error2.kind == .None)
	test_send_output(t, &c, &tape)
	before, _ := connection_control_stats(&c)
	_, full := connection_submit_settings(&c, nil)
	testing.expect(t, full.kind != .None)
	after, _ := connection_control_stats(&c)
	testing.expect(t, before.last_issued == after.last_issued && after.settings_pending == 2)
	test_local_ack(t, &c)
	after, _ = connection_control_stats(&c)
	testing.expect(
		t,
		after.settings_pending == 1 &&
		after.acknowledged.header_table_size == 128 &&
		after.advertised.header_table_size == 64,
	)
	observed, observation = connection_barrier_observed(&c, first)
	testing.expect(t, observation.kind == .None && observed)
	observed, observation = connection_barrier_observed(&c, second)
	testing.expect(t, observation.kind == .None && !observed)
	test_local_ack(t, &c)
	after, _ = connection_control_stats(&c)
	testing.expect(t, after.settings_pending == 0 && after.acknowledged.header_table_size == 64)
	observed, observation = connection_barrier_observed(&c, second)
	testing.expect(t, observation.kind == .None && observed)
	checkpoint, seen := connection_peer_checkpoint(&c)
	testing.expect(t, seen && checkpoint.generation == second.generation)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_settings_rejection :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Server, test_receive_config(.Server))
	before, _ := connection_control_stats(&c)

	for entry in ([]Setting {
			{.Enable_Push, 1},
			{.Max_Frame_Size, 32768},
			{.Header_Table_Size, 8192},
			{.Initial_Window_Size, 0x80000000},
		}) {
		values := [1]Setting{entry}
		_, error := connection_submit_settings(&c, values[:])
		testing.expect(t, error.kind != .None)
		after, _ := connection_control_stats(&c)
		testing.expect(t, after.last_issued == before.last_issued && after.settings_pending == 0)
		_, wire := connection_output_front(&c)
		testing.expect(t, !wire)
	}

	// All remaining known IDs are legitimate, including advisory list size and
	// zero concurrency. They are independent from immutable parser/admission caps.
	valid := [4]Setting {
		{.Enable_Push, 0},
		{.Initial_Window_Size, 0},
		{.Max_Concurrent_Streams, 0},
		{.Max_Header_List_Size, 0},
	}

	_, accepted := connection_submit_settings(&c, valid[:])
	assert(accepted.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	test_local_ack(t, &c)
	after, _ := connection_control_stats(&c)
	testing.expect(t, after.acknowledged.initial_window_size == 0 && after.settings_pending == 0)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_settings_hpack :: proc(t: ^testing.T) {
	for mode in ([]u8{0, 1, 2}) {
		config := test_receive_config(.Server)
		limits, _ := config.limits.?
		limits.streams = 4
		config.limits = limits
		config.initial_stream_capacity = 4
		c: Connection
		test_control_start(t, &c, .Server, config)
		values := [2]Setting{{.Header_Table_Size, 0}, {.Header_Table_Size, 128}}
		_, submitted := connection_submit_settings(&c, values[:])
		assert(submitted.kind == .None)
		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		block: [128]u8
		n := test_receive_request(block[:], '0')
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, 5, 1, block[:n])
		capture: Test_Receive_Capture
		old := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		assert(old.error.kind == .None && capture.headers == 1)
		test_local_ack(t, &c)
		wire = {}
		at := 0

		if mode == 1 {
			block[0] = 0x3f
			block[1] = 0x61
			at = 2
		}

		if mode == 2 {
			block[0] = 0x20
			at = 1
		} // Required smallest size0, not merely final128.
		n = test_receive_request(block[at:], '0')
		test_receive_frame(&wire, 1, 5, 3, block[:at + n])
		capture = {}
		result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])

		if mode == 2 {
			testing.expect(t, result.error.kind == .None && capture.headers == 1)
		} else {
			testing.expect(
				t,
				result.error.scope == .Connection && result.error.code == .Compression_Error && capture.terminals == 1,
			)
		}

		assert(connection_destroy(&c).kind == .None)
	}
}

@(test)
h2_local_ping :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Client, test_receive_config(.Client))
	first, error := connection_submit_ping(&c)
	assert(error.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, ok := test_send_frame(&tape, &at)
	assert(ok)
	testing.expect(t, frame.kind == 6 && frame.flags == 0 && len(frame.payload) == 8)

	for b, i in frame.payload {
		testing.expect_value(t, b, first.opaque[i])
	}

	observed, check := connection_barrier_observed(&c, first.barrier)
	testing.expect(t, check.kind == .None && !observed)
	_, full := connection_submit_ping(&c)
	testing.expect(t, full.kind != .None)
	testing.expect_value(t, test_ping_ack(t, &c, [8]u8{255, 255, 255, 255, 255, 255, 255, 255}), 1)
	status, pending := connection_ping_status(&c, first)
	testing.expect(t, pending.kind == .None && status == .Pending)
	testing.expect_value(t, test_ping_ack(t, &c, first.opaque), 1)
	status, pending = connection_ping_status(&c, first)
	testing.expect(t, pending.kind == .None && status == .Acknowledged)
	observed, check = connection_barrier_observed(&c, first.barrier)
	testing.expect(t, check.kind == .None && observed)
	second, error2 := connection_submit_ping(&c)
	assert(error2.kind == .None && second.opaque != first.opaque)
	test_send_output(t, &c, &tape)
	_, stale := connection_ping_status(&c, first)
	testing.expect(t, stale.kind != .None)
	// Duplicate old ACK cannot retire a newer use of the same fixed slot.
	test_ping_ack(t, &c, first.opaque)
	status, pending = connection_ping_status(&c, second)
	testing.expect(t, pending.kind == .None && status == .Pending)
	observed, check = connection_barrier_observed(&c, second.barrier)
	testing.expect(t, check.kind == .None && !observed)
	other_owner := second
	other_owner.barrier.owner_id += 1
	_, invalid := connection_ping_status(&c, other_owner)
	testing.expect(t, invalid.kind != .None)
	test_ping_ack(t, &c, second.opaque)
	stats, _ := connection_control_stats(&c)
	testing.expect_value(t, stats.pings_pending, 0)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_ping_out_of_order :: proc(t: ^testing.T) {
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.pending_pings = 2
	config.limits = limits
	c: Connection
	test_control_start(t, &c, .Client, config)
	first, error := connection_submit_ping(&c)
	assert(error.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	second, error2 := connection_submit_ping(&c)
	assert(error2.kind == .None)
	test_send_output(t, &c, &tape)
	test_ping_ack(t, &c, second.opaque)
	status, queried := connection_ping_status(&c, first)
	testing.expect(t, queried.kind == .None && status == .Pending)
	observed, valid := connection_barrier_observed(&c, first.barrier)
	testing.expect(t, valid.kind == .None && observed)
	checkpoint, seen := connection_peer_checkpoint(&c)
	assert(seen)
	test_ping_ack(t, &c, first.opaque)
	later, seen2 := connection_peer_checkpoint(&c)
	testing.expect(t, seen2 && later == checkpoint)
	stats, _ := connection_control_stats(&c)
	testing.expect_value(t, stats.pings_pending, 0)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_ping_disabled :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.pending_pings = 0
	config.limits = limits
	c: Connection
	test_control_start(t, &c, .Server, config)
	before, _ := connection_control_stats(&c)
	_, denied := connection_submit_ping(&c)
	testing.expect(t, denied.kind != .None)
	after, _ := connection_control_stats(&c)
	testing.expect(t, after.last_issued == before.last_issued && after.pings_capacity == 0)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 6, 0, 0, []u8{0, 1, 2, 3, 4, 5, 6, 7})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None)
	tape: Test_Send_Tape
	tape.n = copy(tape.bytes[:], capture.output[:capture.output_n])
	at := 0
	reply, ok := test_send_frame(&tape, &at)
	testing.expect(t, ok && reply.kind == 6 && reply.flags == 1 && len(reply.payload) == 8 && reply.payload[7] == 7)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_peer_settings_closed_send_window :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	fields := test_send_fields()
	stream, error := connection_open(&c, fields[:], true)
	assert(error.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, stream.stream_id, []u8{0x7f, 0xff, 0, 0})
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 4, 0, 1, 0, 0})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(
		t,
		received.error.kind == .None && capture.terminals == 0,
		"SETTINGS overflowed an inactive closed sending direction",
	)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_settings_frame_policy :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.frame_payload_bytes = 32768
	config.limits = limits
	c: Connection
	test_control_start(t, &c, .Server, config)
	reduced := [1]Setting{{.Max_Frame_Size, 16384}}
	_, submitted := connection_submit_settings(&c, reduced[:])
	assert(submitted.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	// Independent unknown frame, legal20k under the old acknowledged32768 limit.
	large := make([]u8, 20009, rt.heap_allocator())
	defer delete(large, rt.heap_allocator())
	large[1] = 0x4e
	large[2] = 0x20
	large[3] = 0xfe
	capture: Test_Receive_Capture
	old := test_receive_drive(t, &c, &capture, large, 64)
	testing.expect(t, old.error.kind == .None && capture.terminals == 0)
	test_local_ack(t, &c)
	capture = {}
	now := test_receive_drive(t, &c, &capture, large, 64)
	testing.expect(t, now.error.scope == .Connection && now.error.code == .Frame_Size_Error && capture.terminals == 1)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_ping_event_pressure :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Client, test_receive_config(.Client))
	fields := test_send_fields()
	stream, opened := connection_open(&c, fields[:], true)
	assert(opened.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	ping, issued := connection_submit_ping(&c)
	assert(issued.kind == .None)
	test_send_output(t, &c, &tape)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 4, stream.stream_id, []u8{0x88})
	at := 0
	held: Event_View
	has_held := false

	for _ in 0 ..< 512 {
		result := connection_feed(&c, wire.bytes[at:wire.n], 1)
		assert(result.error.kind == .None)
		at += result.consumed
		view, ready := connection_poll(&c)

		if ready {
			assert(at == wire.n)
			held = view
			has_held = true
			break
		}
	}

	assert(has_held)
	// Hold the only event slot while the exact ACK frame is copied.
	ack: Test_Receive_Wire
	opaque := ping.opaque
	test_receive_frame(&ack, 6, 1, 0, opaque[:])
	at = 0
	pressured := false

	for _ in 0 ..< 512 {
		result := connection_feed(&c, ack.bytes[at:ack.n], 1)
		assert(result.error.kind == .None)
		at += result.consumed

		if result.status == .Backpressure && result.reason == .Events {
			pressured = true
			break
		}
	}

	testing.expect(t, pressured && at == ack.n)
	status, valid := connection_ping_status(&c, ping)
	testing.expect(t, valid.kind == .None && status == .Pending)
	observed, check := connection_barrier_observed(&c, ping.barrier)
	testing.expect(t, check.kind == .None && !observed)
	assert(connection_event_release(&c, held.token).kind == .None)
	capture: Test_Receive_Capture
	finished := test_receive_drive(t, &c, &capture, ack.bytes[at:ack.n])
	testing.expect(t, finished.error.kind == .None && capture.ping_acks == 1)
	status, valid = connection_ping_status(&c, ping)
	testing.expect(t, valid.kind == .None && status == .Acknowledged)
	capture = {}
	test_receive_drive(t, &c, &capture, nil)
	testing.expect_value(t, capture.ping_acks, 0)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_settings_split_credit :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Server, test_receive_config(.Server))
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:])
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
	capture := Test_Receive_Capture {
		hold_data = true,
	}

	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None && capture.data == 1)
	values := [1]Setting{{.Initial_Window_Size, 0}}
	barrier, submitted := connection_submit_settings(&c, values[:])
	assert(submitted.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	// Credit returns in batches of half a window: as if earlier DATA had been
	// consumed, the connection holds all but these three octets of a batch,
	// so they complete it and its WINDOW_UPDATE is due at once.
	batch := control_credit_threshold(control_connection_window(c._state))
	c._state._inbound._receive_held = batch - 3
	assert(connection_consume(&c, capture.data_owner.consumption, 3).kind == .None)
	held: Output_View
	has_held := false

	for _ in 0 ..< 128 {
		result := connection_feed(&c, nil, 1)
		assert(result.error.kind == .None)
		view, ready := connection_output_front(&c)

		if ready {
			held = view
			has_held = true
			break
		}
	}

	assert(has_held && len(held.bytes) == 13 && held.bytes[3] == 8 && held.bytes[8] == 0)
	saved: [13]u8
	copy(saved[:], held.bytes)
	// The connection credit occupies the sole output slot. A received ACK must
	// still apply the stream-window reduction before the delayed stream credit.
	ack: Test_Receive_Wire
	test_receive_frame(&ack, 4, 1, 0, nil)
	at := 0
	applied := false

	for _ in 0 ..< 512 {
		result := connection_feed(&c, ack.bytes[at:ack.n], 1)
		assert(result.error.kind == .None)
		at += result.consumed
		state, _ := connection_control_stats(&c)

		if at == ack.n && state.settings_pending == 0 {
			applied = true
			break
		}
	}

	testing.expect(t, applied)
	current, borrowed := connection_output_front(&c)
	testing.expect(t, borrowed && current.token == held.token)

	for b, i in current.bytes {
		testing.expect_value(t, b, saved[i])
	}

	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	testing.expect_value(t, c._state._runtime[handle.slot]._receive_window, i64(-3))
	observed, checked := connection_barrier_observed(&c, barrier)
	testing.expect(t, checked.kind == .None && observed)
	// Record and accept the held connection WU only after receiving the ACK.
	tape.n += copy(tape.bytes[tape.n:], held.bytes)
	assert(connection_output_advance(&c, held.token, len(held.bytes)).kind == .None)
	more: Test_Receive_Capture
	finished := test_receive_drive(t, &c, &more, nil)
	assert(finished.error.kind == .None)
	tape.n += copy(tape.bytes[tape.n:], more.output[:more.output_n])
	credits: Test_Receive_Capture
	credits.output_n = copy(credits.output[:], tape.bytes[:tape.n])
	testing.expect_value(t, test_receive_window_total(&credits, .Server, 0), u64(batch))
	// The stream's window is 0 now, so its threshold is one octet.
	testing.expect_value(t, test_receive_window_total(&credits, .Server, 1), u64(3))
	testing.expect_value(t, c._state._runtime[handle.slot]._receive_window, i64(0))
	testing.expect(t, connection_consume(&c, capture.data_owner.consumption, 1).kind != .None)
	assert(connection_destroy(&c).kind == .None)
	incoming_data_destroy(&capture.data_owner)
}

@(test)
h2_local_settings_concurrency :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.streams = 4
	config.limits = limits
	config.initial_stream_capacity = 4
	c: Connection
	test_control_start(t, &c, .Server, config)
	values := [1]Setting{{.Max_Concurrent_Streams, 1}}
	_, submitted := connection_submit_settings(&c, values[:])
	assert(submitted.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 5, 1, block[:n])
	test_receive_frame(&wire, 1, 5, 3, block[:n])
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None && capture.headers == 2 && capture.resets == 0)
	test_local_ack(t, &c)
	wire = {}
	test_receive_frame(&wire, 1, 5, 5, block[:n])
	capture = {}
	received = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(
		t,
		received.error.kind == .None &&
		capture.headers == 0 &&
		capture.resets == 1 &&
		capture.last_reset == .Refused_Stream,
	)
	stats, _ := stream_map_stats(&c._state._streams)
	testing.expect(t, stats.active == 2 && stats.last_remote_id == 5)
	// A reduced limit does not cancel old streams; complete their responses.
	response := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}

	for id in ([]u32{1, 3}) {
		handle, found := stream_map_find(&c._state._streams, id)
		assert(found)
		assert(connection_send_headers(&c, handle, response[:], true).kind == .None)
		test_send_output(t, &c, &tape)
	}

	wire = {}
	test_receive_frame(&wire, 1, 5, 7, block[:n])
	capture = {}
	received = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(t, received.error.kind == .None && capture.headers == 1 && capture.resets == 0)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_control_generation :: proc(t: ^testing.T) {
	c: Connection
	test_control_start(t, &c, .Client, test_receive_config(.Client))
	before, _ := connection_control_stats(&c)
	c._state._output._submission.last_issued = max(u64)
	_, ping := connection_submit_ping(&c)
	_, settings := connection_submit_settings(&c, nil)
	testing.expect(t, ping.kind != .None && settings.kind != .None)
	stats, _ := connection_control_stats(&c)
	testing.expect(t, stats.last_issued == max(u64) && stats.settings_pending == 0 && stats.pings_pending == 0)
	_, output := connection_output_front(&c)
	testing.expect(t, !output)
	c._state._output._submission.last_issued = before.last_issued
	c._state._output._group = max(u64)
	_, ping = connection_submit_ping(&c)
	_, settings = connection_submit_settings(&c, nil)
	testing.expect(t, ping.kind != .None && settings.kind != .None)
	stats, _ = connection_control_stats(&c)
	testing.expect(
		t,
		stats.last_issued == before.last_issued && stats.settings_pending == 0 && stats.pings_pending == 0,
	)
	_, output = connection_output_front(&c)
	testing.expect(t, !output)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_local_settings_preface_frame_limit :: proc(t: ^testing.T) {
	for role in Role {
		for acknowledge in ([]bool{false, true}) {
			config := test_receive_config(role)
			limits, _ := config.limits.?
			limits.frame_payload_bytes = 32768
			config.limits = limits
			c: Connection
			assert(connection_init(&c, config, {}, rt.heap_allocator()).kind == .None)
			// RFC9113 3.4 requires the peer's own preface SETTINGS before its ACK.
			// It may already have read our initial32768 advertisement. Unknown entries
			// make a valid18000-byte first SETTINGS without changing any parameter.
			prefix := 24 if role == .Server else 0
			wire := make([]u8, prefix + 9 + 18000, rt.heap_allocator())

			if role == .Server {
				copy(wire, transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
			}

			wire[prefix + 1] = 0x46
			wire[prefix + 2] = 0x50
			wire[prefix + 3] = 4

			for at := prefix + 9; at < len(wire); at += 6 {
				wire[at] = 0xfd
				wire[at + 1] = 0xe8
			}

			capture: Test_Receive_Capture
			received := test_receive_drive(t, &c, &capture, wire, 64)
			delete(wire, rt.heap_allocator())
			testing.expect(
				t,
				received.error.kind == .None && capture.settings == 1 && capture.ready == 1 && capture.terminals == 0,
			)

			if acknowledge {
				test_local_ack(t, &c)
			}

			// The exception applies only to the first nonACK SETTINGS, not arbitrary
			// subsequent frames or later advertised values.
			large := make([]u8, 20009, rt.heap_allocator())
			large[1] = 0x4e
			large[2] = 0x20
			large[3] = 0xfe
			capture = {}
			result := test_receive_drive(t, &c, &capture, large, 64)
			delete(large, rt.heap_allocator())

			if acknowledge {
				testing.expect(t, result.error.kind == .None && capture.terminals == 0)
			} else {
				testing.expect(
					t,
					result.error.scope == .Connection &&
					result.error.code == .Frame_Size_Error &&
					capture.terminals == 1,
				)
			}

			assert(connection_destroy(&c).kind == .None)
		}
	}
}
