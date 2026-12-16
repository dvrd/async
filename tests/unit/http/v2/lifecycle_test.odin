package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/owned"
import "shared:async/budget"
import "core:testing"
import "shared:async/http/hpack"
import "core:sync"

@(test)
h2_detached_stream_owners :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 1_000_000, streams = 1})
	assert(re == .None)
	resources: Resources
	assert(resources_init(&resources, root, rt.heap_allocator()) == nil)
	lifetime, le := stream_lifetime_create(&resources)
	assert(le == nil)
	_, denied := stream_lifetime_create(&resources)
	testing.expect_value(t, denied, budget.Scope_Error.Limit_Exceeded)
	limits := hpack.DEFAULT_LIMITS
	limits.encoded_block_bytes, limits.decoded_field_bytes, limits.fields, limits.string_bytes = 128, 128, 4, 128
	pool, pe := detached_pool_create(1, 1, limits, root, resources_allocator(&resources), data_byte_limit = 64)
	assert(pe == nil)
	header, section, he := detached_pool_headers_acquire(pool, lifetime)
	assert(he == nil)
	_, _, full := detached_pool_headers_acquire(pool, lifetime)
	testing.expect(t, full != nil)
	decoder: hpack.Decoder
	assert(hpack.decoder_init(&decoder, limits, 4096, resources_allocator(&resources)) == nil)
	assert(hpack.decoder_begin(&decoder, section) == nil)
	// Busy sections cannot be destroyed underneath the active decoder.
	testing.expect(t, headers_owner_destroy(&header) != nil)
	wire := [3]u8{0x82, 0x86, 0x84}
	result := hpack.decoder_feed(&decoder, wire[:], true, 128)
	testing.expect_value(t, result.status, .Ready)

	for &byte in wire {
		byte = 0
	}

	hpack.decoder_destroy(&decoder)
	fields, ready := headers_owner_fields(&header)
	testing.expect(t, ready && len(fields) == 3 && fields[0].value == "GET")
	chunk, ce := owned.allocate(64, rt.heap_allocator())
	assert(ce == nil)
	chunk.data = chunk.data[:1]
	chunk.data[0] = 42
	data, de := detached_pool_data_acquire(pool, &chunk, lifetime)
	assert(de == nil)
	testing.expect(t, chunk.allocator.procedure == nil)
	spare, se := owned.allocate(1, rt.heap_allocator())
	assert(se == nil)
	pointer := raw_data(spare.storage)
	_, refused := detached_pool_data_acquire(pool, &spare, lifetime)
	testing.expect(t, refused != nil && raw_data(spare.storage) == pointer)
	owned.destroy(&spare)
	// Connection/base scope ownership may retire first; taken header/body
	// owners keep the one stream lease and independent backing alive.
	stream_lifetime_release(&lifetime)
	resources_destroy(&resources)
	detached_pool_release(&pool)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	bytes, live := incoming_data_bytes(&data)
	testing.expect(t, live && len(bytes) == 1 && bytes[0] == 42)
	fields, ready = headers_owner_fields(&header)
	testing.expect(t, ready && fields[1].value == "http")
	assert(headers_owner_destroy(&header) == nil)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	incoming_data_destroy(&data)
	incoming_data_destroy(&data)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}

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

crossing_feed :: proc(c: ^Connection, capture: ^Test_Receive_Capture, wire: []u8, rounds: int = 200) -> (int, Feed_Result) {
	at := 0
	last: Feed_Result
	for _ in 0 ..< rounds {
		last = connection_feed(c, wire[at:], 64)
		at += last.consumed
		_ = test_receive_output(c, capture)
		_ = test_receive_events(c, capture)
		if last.error != nil {
			break
		}
	}
	return at, last
}

// Resets recorded together share a barrier: one PING or SETTINGS queued
// after their RST_STREAMs checkpoints them all, so a burst of resets neither
// runs out of barrier slots (pending_pings + pending_settings) nor holds the
// output back until acknowledgements free one.
@(test)
h2_resets_recorded_together_share_one_barrier :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	tape: Test_Send_Tape
	handles: [6]Stream_Handle
	for i in 0 ..< len(handles) {
		h, e := connection_open(&c, fields[:], true)
		assert(e == nil)
		handles[i] = h
		test_send_output(t, &c, &tape)
	}
	for h in handles {
		assert(connection_reset(&c, h, .Cancel) == nil)
	}
	capture: Test_Receive_Capture
	for _ in 0 ..< 400 {
		r := connection_lifecycle(&c, 8)
		assert(r.error == nil)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}
	barriers, resets, at := 0, 0, 0
	for at < capture.output_n {
		b := capture.output[at:capture.output_n]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if (b[3] == 6 || b[3] == 4) && b[4] & 1 == 0 {
			barriers += 1
		}
		if b[3] == 3 {
			resets += 1
		}
		at += 9 + n
	}
	testing.expect_value(t, resets, len(handles))
	testing.expect_value(t, barriers, 1)
	for h in handles {
		testing.expect(t, receive_runtime(c._state, h)._lifecycle.reset.barrier_queued)
	}
	testing.expect_value(t, c._state._output._submission._mandatory_holds, 0)
	_ = connection_destroy(&c)
}

// Streams that both sides ended are all released by one lifecycle call with
// the work for them: their lifetimes go to one disposal, so each can be
// reaped at once. The lifecycle once stopped at the first stream it
// released, one stream a call, and on a busy connection the closed streams
// held the metadata slots until the engine refused streams within the
// advertised limit.
@(test)
h2_lifecycle_releases_every_ended_stream_in_one_call :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	tape: Test_Send_Tape
	handles: [6]Stream_Handle
	wire: Test_Receive_Wire
	for i in 0 ..< len(handles) {
		h, e := connection_open(&c, fields[:], true)
		assert(e == nil)
		handles[i] = h
		test_send_output(t, &c, &tape)
		// :status 200, END_STREAM | END_HEADERS.
		test_receive_frame(&wire, 1, 5, h.stream_id, []u8{0x88})
	}
	capture: Test_Receive_Capture
	fed := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(fed.error == nil)
	testing.expect_value(t, capture.header_ends, len(handles))
	// The first calls return the streams' receive credit; the call that
	// releases a lifetime releases them all.
	released := 0
	for _ in 0 ..< 8 {
		result := connection_lifecycle(&c, 64)
		assert(result.error == nil)
		for h in handles {
			released += int(receive_runtime(c._state, h)._lifetime == nil)
		}
		if released > 0 {
			break
		}
	}
	testing.expect_value(t, released, len(handles))
	reaped := 0
	for h in handles {
		reaped += int(connection_reap(&c, h) == nil)
	}
	testing.expect_value(t, reaped, len(handles))
	_ = connection_destroy(&c)
}

// Resets recorded one after another each need a checkpoint of their own, and
// a peer that never reads acknowledges neither a PING nor a SETTINGS: once
// every barrier slot is taken, no later reset can queue its checkpoint. Its
// RST_STREAM is on the wire by then, so the hold that kept it ahead of live
// output is released rather than kept for an acknowledgement that may never
// come, and other streams' DATA still flushes. The checkpoint waits for a slot.
@(test)
h2_reset_without_a_barrier_slot_does_not_hold_the_output :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	tape: Test_Send_Tape
	live_fields := test_send_fields("POST", "10")
	live, lo := connection_open(&c, live_fields[:], false)
	assert(lo == nil)
	test_send_output(t, &c, &tape)
	// One PING and two SETTINGS slots (crossing_config): the first three
	// resets each take one, written before the next is recorded so that no
	// barrier covers a later RST_STREAM; the fourth finds none.
	for _ in 0 ..< 4 {
		h, e := connection_open(&c, fields[:], true)
		assert(e == nil)
		test_send_output(t, &c, &tape)
		assert(connection_reset(&c, h, .Cancel) == nil)
		for _ in 0 ..< 64 {
			r := connection_lifecycle(&c, 8)
			assert(r.error == nil)
			f := connection_flush(&c, 64)
			assert(f.error == nil)
			test_send_output(t, &c, &tape)
		}
	}
	testing.expect_value(t, c._state._output._submission._mandatory_holds, 0)
	chunk := owned_test_chunk(1)
	assert(connection_send_data(&c, live, &chunk, false) == nil)
	flushed := connection_flush(&c, 64)
	testing.expect(t, flushed.error == nil && flushed.status != .Backpressure, "the live stream's DATA is framed")
	from := tape.n
	test_send_output(t, &c, &tape)
	data, resets, barriers := 0, 0, 0
	at := 0
	for {
		frame, ok := test_send_frame(&tape, &at)
		if !ok {
			break
		}
		if frame.kind == 3 {
			resets += 1
		}
		if (frame.kind == 6 || frame.kind == 4) && frame.flags & 1 == 0 {
			barriers += 1
		}
		if at > from && frame.kind == 0 && frame.id == live.stream_id {
			data += 1
		}
	}
	testing.expect_value(t, resets, 4)
	testing.expect_value(t, barriers, 3)
	testing.expect_value(t, data, 1)
	_ = connection_destroy(&c)
}

// An RST_STREAM from the peer that crosses a local reset is ignored. The local
// reset here still waits for a barrier slot, which only the PING and SETTINGS
// acknowledgements behind that RST_STREAM can free: completing the reset from
// the frame itself would block the input for good.
@(test)
h2_crossing_reset_does_not_block_the_input :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	tape: Test_Send_Tape
	handles: [4]Stream_Handle
	for i in 0 ..< 4 {
		h, e := connection_open(&c, fields[:], true)
		assert(e == nil)
		handles[i] = h
		test_send_output(t, &c, &tape)
	}
	// One reset at a time: each RST_STREAM follows the barriers before it,
	// so none of those covers it and each needs one of its own.
	capture: Test_Receive_Capture
	for h in handles {
		assert(connection_reset(&c, h, .Cancel) == nil)
		for _ in 0 ..< 100 {
			r := connection_lifecycle(&c, 8)
			assert(r.error == nil)
			_ = test_receive_output(&c, &capture)
			_ = test_receive_events(&c, &capture)
		}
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

// A reset whose stream has a field block in flight waits for CONTINUATION.
// Idle feeds in the meantime do not spend their work quota on it.
@(test)
h2_reset_awaiting_continuation_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 0, 1, []u8{0x88}) // HEADERS without END_HEADERS
	_, _ = crossing_feed(&c, &capture, wire.bytes[:wire.n], 20)
	assert(connection_reset(&c, h, .Cancel) == nil)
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
	testing.expect(t, consumed == wire.n && last.error == nil && capture.terminals == 0)
	_ = connection_destroy(&c)
}

// The field block of a PUSH_PROMISE is in flight for its parent too: a reset
// of the parent waits for CONTINUATION like a reset of the promised stream,
// and is no reason for idle turns either.
@(test)
h2_reset_of_promise_parent_awaiting_continuation_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 5, 0, 1, []u8{0, 0, 0, 2, 0x82}) // PUSH_PROMISE without END_HEADERS
	_, _ = crossing_feed(&c, &capture, wire.bytes[:wire.n], 20)
	assert(connection_reset(&c, h, .Cancel) == nil)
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
	testing.expect(t, consumed == wire.n && last.error == nil && capture.terminals == 0)
	for _ in 0 ..< 50 {
		_ = connection_lifecycle(&c, 64)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}
	testing.expect_value(t, c._state._lifecycle.pending_commands, 0)
	_ = connection_destroy(&c)
}

// A local reset still pending when the connection ends completes anyway: the
// lifecycle keeps working and the Reset_Event is published.
@(test)
h2_pending_reset_completes_after_the_connection_ends :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	handle, opened := connection_open(&c, fields[:], false)
	assert(opened == nil)
	assert(connection_reset(&c, handle, .Cancel) == nil)
	assert(connection_fail(&c, .Enhance_Your_Calm) == nil)
	capture: Test_Receive_Capture
	last: Lifecycle_Result

	for _ in 0 ..< 256 {
		last = connection_lifecycle(&c, 8)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}

	testing.expect_value(t, last.error, nil)
	testing.expect_value(t, capture.resets, 1)
	_ = connection_abort(&c)

	for _ in 0 ..< 256 {
		_ = connection_lifecycle(&c, 8)
		_ = test_receive_events(&c, &capture)
	}

	_ = connection_destroy(&c)
}

@(test)
h2_goaway_state :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	old, oe := connection_submit_ping(&c)
	assert(oe == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	assert(connection_shutdown_begin(&c) == nil && connection_shutdown_begin(&c) == nil)
	fields := test_send_fields()
	_, denied := connection_open(&c, fields[:], true)
	testing.expect_value(t, denied, HTTP2_Error.Closed)
	capture: Test_Receive_Capture

	for _ in 0 ..< 8 {
		step := connection_lifecycle(&c, 1)
		assert(step.error == nil && step.work_used <= 1)
		_ = test_receive_output(&c, &capture)
		_ = test_receive_events(&c, &capture)
	}

	stats, _ := connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Final)
	assert(test_ping_ack(t, &c, old.opaque) == 1)
	stats, _ = connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Final)
	// Find and acknowledge the generated barrier AFTER actual initial GOAWAY.
	at := 0
	fresh: [8]u8
	found := false
	settings_barrier := false

	for at < capture.output_n {
		wire := capture.output[at:]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])

		if wire[3] == 6 && wire[4] & 1 == 0 {
			assert(n == 8)
			copy(fresh[:], wire[9:17])
			found = true
		}

		if wire[3] == 4 && wire[4] & 1 == 0 {
			settings_barrier = true
		}

		at += 9 + n
	}

	testing.expect(t, found && fresh != old.opaque || settings_barrier)

	if settings_barrier {
		test_local_ack(t, &c)
	} else {
		assert(test_ping_ack(t, &c, fresh) == 1)
	}

	capture.output_n = 0
	test_lifecycle_pump(t, &c, &capture)
	stats, _ = connection_shutdown_status(&c)
	testing.expect(
		t,
		stats.phase == .Complete &&
		stats.last_stream_id == 0 &&
		stats.final_wire_watermark > stats.initial_wire_watermark,
	)
	assert(connection_destroy(&c) == nil)

	// GOAWAY yields one factual outcome per newly excluded live local stream.
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	first, fe := connection_open(&c, fields[:], true)
	assert(fe == nil)
	test_send_output(t, &c, &tape)
	second, se := connection_open(&c, fields[:], true)
	assert(se == nil)
	test_send_output(t, &c, &tape)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef})
	outcomes: Test_Receive_Capture
	received := test_receive_drive(t, &c, &outcomes, wire.bytes[:wire.n])
	assert(received.error == nil)
	test_lifecycle_pump(t, &c, &outcomes)
	testing.expect(t, outcomes.not_processed == 1 && outcomes.resets == 0)
	assert(connection_reap(&c, second) == nil)
	duplicate := test_receive_drive(t, &c, &outcomes, wire.bytes[:wire.n])
	assert(duplicate.error == nil)
	test_lifecycle_pump(t, &c, &outcomes)
	testing.expect_value(t, outcomes.not_processed, 1)
	wire = {}
	test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, 0, 0, 0, 0, 0})
	lower := test_receive_drive(t, &c, &outcomes, wire.bytes[:wire.n])
	assert(lower.error == nil)
	test_lifecycle_pump(t, &c, &outcomes)
	testing.expect_value(t, outcomes.not_processed, 2)
	assert(connection_reap(&c, first) == nil && connection_destroy(&c) == nil)
}

// Without the barrier the shutdown sends one GOAWAY with the last stream
// processed and no PING, and completes without any answer from the peer.
@(test)
h2_shutdown_without_barrier :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	defer connection_destroy(&c)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	assert(connection_shutdown_begin(&c, barrier = false) == nil)
	fields := test_send_fields()
	_, denied := connection_open(&c, fields[:], true)
	testing.expect_value(t, denied, HTTP2_Error.Closed)
	capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &capture, false)
	stats, _ := connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Complete)
	testing.expect_value(t, stats.last_stream_id, u32(0))
	goaways, pings := 0, 0
	at := 0
	for at + 9 <= capture.output_n {
		wire := capture.output[at:capture.output_n]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])
		switch wire[3] {
		case 7:
			goaways += 1
			testing.expect_value(t, u32(wire[9]) << 24 | u32(wire[10]) << 16 | u32(wire[11]) << 8 | u32(wire[12]), u32(0))
		case 6:
			pings += 1
		}
		at += 9 + n
	}
	testing.expect_value(t, goaways, 1)
	testing.expect_value(t, pings, 0)
}

@(test)
idle_feed_stops_after_quiescent_shutdown_scan :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	defer connection_destroy(&c)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	_, opened := connection_open(&c, fields[:], true)
	assert(opened == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	assert(connection_shutdown_begin(&c) == nil)
	capture: Test_Receive_Capture

	for _ in 0 ..< 8 {
		_ = connection_lifecycle(&c, 8)
		_ = test_receive_output(&c, &capture)
	}

	before, _ := connection_shutdown_status(&c)
	assert(before.phase == .Final)
	idle := connection_feed(&c, nil, 32768)
	testing.expect(t, idle.error == nil && idle.status == .Need_Input)
	testing.expect(t, idle.work_used < 32, "idle peer-checkpoint wait repeatedly rescanned the lifecycle quota")
	after, _ := connection_shutdown_status(&c)
	testing.expect_value(t, after, before)
}

// What a connection holds while it waits (plan 084): a stream's send queue
// starts with a ring of two slots, grows as it fills and goes back to two when
// the stream record is reaped; a ring that cannot grow is a full queue, never
// a failed stream. A header section takes its storage the first time its pool
// slot is used.

// A tracking allocator that refuses every allocation while refuse is set.
Ring_Budget :: struct {
	track:  mem.Tracking_Allocator,
	refuse: bool,
}

ring_budget_allocator :: proc(b: ^Ring_Budget) -> mem.Allocator {
	return {
		procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
			b := cast(^Ring_Budget)data
			if b.refuse && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
				return nil, .Out_Of_Memory
			}
			inner := mem.tracking_allocator(&b.track)
			return inner.procedure(inner.data, mode, size, alignment, old, old_size, loc)
		},
		data = b,
	}
}

owned_test_chunk :: proc(mark: u8) -> owned.Chunk {
	chunk, error := owned.allocate(10, rt.heap_allocator())
	assert(error == nil)
	chunk.data[0] = mark
	return chunk
}

@(test)
h2_owned_queue_grows_on_demand :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	allocator := ring_budget_allocator(&b)

	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 5, 1000, {}, allocator, on_demand = true), nil)
	testing.expect_value(t, len(q._slots), OWNED_QUEUE_FIRST_SLOTS)
	first := b.track.current_memory_allocated

	// Rings of 2, then 4, then the capacity, 5; a sixth buffer is over it.
	lengths := [5]int{2, 2, 2, 4, 4}
	for i in 0 ..< 5 {
		chunk := owned_test_chunk(u8(i))
		testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)
		testing.expect_value(t, len(q._slots), lengths[i])
		if i == 1 {
			// Take one, so the ring wraps before it grows.
			buffer, ok := owned_queue_take(&q)
			testing.expect(t, ok && buffer.chunk.data[0] == 0)
			owned_buffer_destroy(&buffer)
		}
	}
	chunk := owned_test_chunk(5)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)
	testing.expect_value(t, len(q._slots), 5)
	extra := owned_test_chunk(6)
	testing.expect_value(t, owned_queue_submit(&q, &extra), HTTP2_Error.Limit_Exceeded)
	owned.destroy(&extra)

	// The order survived each move to a longer ring; a queue that holds a
	// buffer keeps its ring.
	testing.expect(t, !owned_queue_trim(&q))
	for want in 1 ..< 6 {
		buffer, ok := owned_queue_take(&q)
		testing.expect(t, ok && buffer.chunk.data[0] == u8(want), "taken in order")
		owned_buffer_destroy(&buffer)
	}
	testing.expect(t, owned_queue_trim(&q))
	testing.expect_value(t, len(q._slots), OWNED_QUEUE_FIRST_SLOTS)
	testing.expect_value(t, b.track.current_memory_allocated, first)

	owned_queue_destroy(&q)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(b.track.bad_free_array), 0)
}

// The allocator refuses the ring's growth: the submit is a full queue
// (.Limit_Exceeded) that leaves the chunk, the queue and the memory as they
// were, and once a buffer left the same chunk goes in; with memory again the
// ring grows. No buffer is lost on the way.
@(test)
h2_owned_queue_refused_growth_is_a_full_queue :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 8, 1000, {}, ring_budget_allocator(&b), on_demand = true), nil)
	for i in 0 ..< 2 {
		chunk := owned_test_chunk(u8(i))
		testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)
	}

	b.refuse = true
	held := b.track.current_memory_allocated
	chunk := owned_test_chunk(2)
	storage := raw_data(chunk.storage)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), HTTP2_Error.Limit_Exceeded)
	testing.expect(t, raw_data(chunk.storage) == storage && q._count == 2 && len(q._slots) == 2, "nothing moved")
	testing.expect_value(t, b.track.current_memory_allocated, held)

	// A buffer leaves (the frame went out): the chunk fits the ring it has.
	buffer, ok := owned_queue_take(&q)
	testing.expect(t, ok && buffer.chunk.data[0] == 0)
	owned_buffer_destroy(&buffer)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)

	// Memory again: the ring grows.
	b.refuse = false
	more := owned_test_chunk(3)
	testing.expect_value(t, owned_queue_submit(&q, &more), nil)
	testing.expect_value(t, len(q._slots), 4)
	for want in 1 ..< 4 {
		taken, taken_ok := owned_queue_take(&q)
		testing.expect(t, taken_ok && taken.chunk.data[0] == u8(want), "taken in order")
		owned_buffer_destroy(&taken)
	}

	// A trim the allocator refuses keeps the longer ring.
	b.refuse = true
	testing.expect(t, !owned_queue_trim(&q))
	testing.expect_value(t, len(q._slots), 4)
	b.refuse = false
	testing.expect(t, owned_queue_trim(&q))
	owned_queue_destroy(&q)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(b.track.bad_free_array), 0)
}

// A first ring the allocator refuses fails the queue's construction, as the
// whole ring's did: the stream record that would hold it is not made.
@(test)
h2_owned_queue_refused_first_ring_fails_the_init :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	b.refuse = true
	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 4, 1000, {}, ring_budget_allocator(&b), on_demand = true), mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, q._self == nil, "no queue")
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
}

@(test)
h2_header_sections_take_storage_on_first_use :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	limits := hpack.Limits {
		encoded_block_bytes = 64,
		decoded_field_bytes = 4096,
		fields              = 16,
		string_bytes        = 64,
		integer_octets      = 11,
	}

	pool, error := detached_pool_create(4, 0, limits, {}, allocator)
	assert(error == nil)
	created := track.current_memory_allocated
	testing.expectf(t, created < 4096, "the pool took %d bytes before any section was used", created)

	first, section, acquired := detached_pool_headers_acquire(pool)
	testing.expect_value(t, acquired, nil)
	testing.expect(t, hpack.section_owns(section))
	one := track.current_memory_allocated
	testing.expectf(t, one - created >= 4096, "the first section took its storage: %d", one - created)
	testing.expect_value(t, headers_owner_destroy(&first), nil)

	// Released and acquired again: the same storage, nothing new.
	again, _, reacquired := detached_pool_headers_acquire(pool)
	testing.expect_value(t, reacquired, nil)
	testing.expect_value(t, track.current_memory_allocated, one)
	testing.expect_value(t, headers_owner_destroy(&again), nil)

	detached_pool_release(&pool)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

// HTTP/2 admits body chunks with the same rule as exchange (budget.admit_chunk).
@(test)
h2_admit_accepts_storage_charged_within_covering_scope :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 100000})
	assert(re == .None)
	defer budget.release_scope(&root)
	child, ce := budget.create_child(root, {bytes = 10000})
	assert(ce == .None)
	defer budget.release_scope(&child)
	chunk, error := owned.allocate(64, rt.heap_allocator())
	assert(error == nil)
	defer owned.destroy(&chunk)
	before, _ := budget.snapshot(root)
	// No release callback, yet already charged within child, which covers root.
	lease, previous, admitted := owned_chunk_admit(root, &chunk, {allocator_scope = child})
	testing.expect_value(t, admitted, nil)
	testing.expect(t, lease == {} && previous == {})
	after, _ := budget.snapshot(root)
	testing.expect_value(t, after.used, before.used)
}

@(test)
h2_admit_accepts_backing_mode_when_nothing_is_charged :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 100000})
	assert(re == .None)
	defer budget.release_scope(&root)
	chunk, error := owned.allocate(64, rt.heap_allocator())
	assert(error == nil)
	defer owned.destroy(&chunk)
	// An unscoped owner charges nothing, so the backing mode is not examined.
	lease, previous, admitted := owned_chunk_admit({}, &chunk, {release_frees_storage = true})
	testing.expect_value(t, admitted, nil)
	testing.expect(t, lease == {} && previous == {})
	// Neither does an empty chunk under a scope.
	empty := owned.Chunk {
		allocator = rt.heap_allocator(),
	}
	lease, previous, admitted = owned_chunk_admit(root, &empty, {release_frees_storage = true})
	testing.expect_value(t, admitted, nil)
	testing.expect(t, lease == {} && previous == {})
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
}

@(test)
h2_admit_rejects_allocator_scope_for_managed_storage :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 100000})
	assert(re == .None)
	defer budget.release_scope(&root)
	binding, be := budget.create(root)
	assert(be == nil)
	defer budget.binding_release(&binding)
	data, de := budget.allocate(binding, 64)
	assert(de == nil)
	chunk, ce := owned.take_slice(&data, budget.allocator(binding))
	assert(ce == nil)
	defer owned.destroy(&chunk)
	before, _ := budget.snapshot(root)
	// A managed allocation carries its own scope and cannot claim another.
	lease, previous, admitted := owned_chunk_admit(root, &chunk, {allocator_scope = root})
	testing.expect_value(t, admitted, HTTP2_Error.Invalid_Input)
	testing.expect(t, lease == {} && previous == {})
	after, _ := budget.snapshot(root)
	testing.expect_value(t, after.used, before.used)
}

Support_Witness_Owner :: struct {
	witness: ^Stream_Retirement,
}

Support_Disposal :: struct {
	backing: mem.Allocator,
	scope:   budget.Scope,
	owner:   ^Support_Witness_Owner,
	monitor: ^Stream_Retirement,
	armed:   bool,
	calls:   int,
}

support_disposal_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	d := cast(^Support_Disposal)data
	if mode == .Free && d.armed {
		d.armed = false
		d.calls += 1
		view, error := budget.snapshot(d.scope)
		assert(error == .None && view.used.streams == 1)
		assert(!stream_retirement_retired(d.monitor))
		owner := d.owner
		d.owner = nil
		stream_retirement_release(&owner.witness)
		free(owner, d.backing)
	}
	return d.backing.procedure(d.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_retirement_witness :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := budget.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a) == nil)
	cell, witness, error := stream_lifetime_create_tracked(&resources, true)
	assert(error == nil)
	testing.expect(
		t,
		stream_lifetime_admitted(cell) && !stream_retirement_retired(witness) && !stream_retirement_retired(nil),
	)
	extra, retained := stream_lifetime_retain(cell)
	assert(retained == nil)
	monitor, watched := stream_retirement_retain(witness)
	assert(watched == nil)
	resources_destroy(&resources)
	stream_lifetime_release(&cell)
	stream_retirement_release(&witness)
	view, _ := budget.snapshot(root)
	testing.expect(t, view.used.streams == 1 && !stream_retirement_retired(monitor))
	stream_lifetime_release(&extra)
	view, _ = budget.snapshot(root)
	testing.expect(t, view.used.streams == 0 && view.used.bytes > 0 && stream_retirement_retired(monitor))
	stream_retirement_release(&monitor)
	stream_retirement_release(&monitor)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	// The physical cell-free callback can dispose the runtime's witness owner.
	// Its separate cell ref keeps the witness safe until lease refund is complete.
	callback_root, cre := budget.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(cre == .None)
	d := Support_Disposal {
		backing = a,
		scope   = callback_root,
	}

	callback_allocator := mem.Allocator{support_disposal_allocator, &d}
	assert(resources_init(&resources, callback_root, callback_allocator) == nil)
	callback_cell, callback_witness, cc := stream_lifetime_create_tracked(&resources, true)
	assert(cc == nil)
	d.owner = new(Support_Witness_Owner, a)
	d.owner.witness = callback_witness
	callback_monitor, cm := stream_retirement_retain(callback_witness)
	assert(cm == nil)
	d.monitor = callback_monitor
	resources_destroy(&resources)
	d.armed = true
	stream_lifetime_release(&callback_cell)
	testing.expect(t, d.calls == 1 && d.owner == nil && stream_retirement_retired(callback_monitor))
	stream_retirement_release(&callback_monitor)
	callback_view, _ := budget.snapshot(callback_root)
	testing.expect_value(t, callback_view.used, budget.Usage{})
	budget.release_scope(&callback_root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_reserved_activation :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := budget.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a) == nil)
	active, ae := stream_lifetime_create(&resources)
	assert(ae == nil)
	reserved, witness, re := stream_lifetime_create_tracked(&resources, false)
	assert(re == nil)
	testing.expect(t, !stream_lifetime_admitted(reserved))
	blocked := stream_lifetime_activate(reserved)
	testing.expect(t, blocked == budget.Scope_Error.Limit_Exceeded && !stream_lifetime_admitted(reserved))
	stream_lifetime_release(&active)
	resources_destroy(&resources)
	testing.expect(t, stream_lifetime_activate(reserved) == nil && stream_lifetime_admitted(reserved))
	count := track.total_allocation_count
	testing.expect(t, stream_lifetime_activate(reserved) != nil && track.total_allocation_count == count)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	stream_lifetime_release(&reserved)
	testing.expect(t, stream_retirement_retired(witness))
	stream_retirement_release(&witness)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	// Closed-scope rejection cannot activate or leak the still-reserved cell.
	assert(resources_init(&resources, root, a) == nil)
	closed, closed_witness, ce := stream_lifetime_create_tracked(&resources, false)
	assert(ce == nil)
	assert(budget.close(root) == .None)
	rejected := stream_lifetime_activate(closed)
	testing.expect(
		t,
		rejected == budget.Scope_Error.Closed && !stream_lifetime_admitted(closed),
	)
	_, _, factory_rejected := stream_lifetime_create_tracked(&resources, false)
	testing.expect(t, factory_rejected == budget.Scope_Error.Closed)
	resources_destroy(&resources)
	stream_lifetime_release(&closed)
	stream_retirement_release(&closed_witness)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	// A binding charged only to an ancestor cannot satisfy child admission.
	// Reject that configuration before any reserved owner can be published.
	parent, pre := budget.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(pre == .None)
	child, ch := budget.create_child(parent, {bytes = 1_000_000, streams = 1})
	assert(ch == .None)
	binding, be := budget.create(parent, {backing = a})
	assert(be == nil)
	testing.expect(t, resources_init(&resources, child, budget.allocator(binding)) == HTTP2_Error.Invalid_Config)
	assert(budget.close(child) == .None)
	child_cell, child_witness, child_error := stream_lifetime_create_tracked(&resources, false)
	testing.expect(t, child_error == .Invalid_State && child_cell == nil && child_witness == nil)
	stream_lifetime_release(&child_cell)
	stream_retirement_release(&child_witness)
	resources_destroy(&resources)
	budget.binding_release(&binding)
	parent_view, _ := budget.snapshot(parent)
	testing.expect_value(t, parent_view.used, budget.Usage{})
	budget.release_scope(&child)
	budget.release_scope(&parent)
	// Scope{} still has a real activation state despite its zero lease.
	assert(resources_init(&resources, {}, a) == nil)
	unscoped, unscoped_witness, ue := stream_lifetime_create_tracked(&resources, false)
	assert(ue == nil)
	resources_destroy(&resources)
	assert(stream_lifetime_activate(unscoped) == nil)
	testing.expect(t, stream_lifetime_admitted(unscoped) && stream_lifetime_activate(unscoped) != nil)
	stream_lifetime_release(&unscoped)
	testing.expect(t, stream_retirement_retired(unscoped_witness))
	stream_retirement_release(&unscoped_witness)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_prepared_activation :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := budget.create_root({bytes = 1_000_000, streams = 1}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a) == nil)
	cell, witness, ce := stream_lifetime_create_tracked(&resources, false)
	assert(ce == nil)
	before := track.total_allocation_count
	first, prepared := stream_lifetime_activation_prepare(cell)
	assert(prepared == nil)
	view, _ := budget.snapshot(root)
	testing.expect(t, view.used.streams == 1 && !stream_lifetime_admitted(cell))
	_, duplicate := stream_lifetime_activation_prepare(cell)
	testing.expect(t, duplicate != nil)
	stream_lifetime_activation_cancel(&first)
	stream_lifetime_activation_cancel(&first)
	view, _ = budget.snapshot(root)
	testing.expect(t, view.used.streams == 0 && !stream_lifetime_admitted(cell))
	second, retry := stream_lifetime_activation_prepare(cell)
	assert(retry == nil)
	stream_lifetime_activation_commit(&second)
	testing.expect(
		t,
		second.cell == nil &&
		!second.active &&
		stream_lifetime_admitted(cell) &&
		track.total_allocation_count == before,
	)
	stream_lifetime_release(&cell)
	testing.expect(t, stream_retirement_retired(witness))
	stream_retirement_release(&witness)
	// Cancellation owns its temporary cell through physical disposal even if the
	// runtime base and Resources are already gone.
	cancelled, cancelled_witness, cc := stream_lifetime_create_tracked(&resources, false)
	assert(cc == nil)
	guard, ge := stream_lifetime_activation_prepare(cancelled)
	assert(ge == nil)
	stream_lifetime_release(&cancelled)
	resources_destroy(&resources)
	testing.expect(t, !stream_retirement_retired(cancelled_witness))
	stream_lifetime_activation_cancel(&guard)
	testing.expect(t, stream_retirement_retired(cancelled_witness))
	stream_retirement_release(&cancelled_witness)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

stream_lifetime_activate :: proc(cell: ^Stream_Lifetime) -> Error {
	guard, error := stream_lifetime_activation_prepare(cell)

	if error != nil {
		return error
	}

	stream_lifetime_activation_commit(&guard)

	return {}
}

stream_lifetime_admitted :: proc(cell: ^Stream_Lifetime) -> bool {
	if cell == nil {
		return false
	}

	sync.mutex_lock(&cell._mu)
	admitted := cell._admitted
	sync.mutex_unlock(&cell._mu)

	return admitted
}

stream_retirement_retain :: proc(source: ^Stream_Retirement) -> (^Stream_Retirement, Error) {
	if source == nil {
		return nil, {}
	}

	sync.mutex_lock(&source._mu)

	if source._references == 0 || source._references == max(u64) {
		sync.mutex_unlock(&source._mu)
		return nil, HTTP2_Error.Limit_Exceeded
	}

	source._references += 1
	sync.mutex_unlock(&source._mu)

	return source, {}
}

test_lifecycle_pump :: proc(t: ^testing.T, c: ^Connection, capture: ^Test_Receive_Capture, acknowledge: bool = true) {
	at := 0

	for _ in 0 ..< 4096 {
		result := connection_lifecycle(c, 1)
		assert(result.error == nil && result.work_used <= 1)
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
				assert(fed.error == nil)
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
	root, e := budget.create_root({bytes = 4_000_000, streams = 1}, a)
	assert(e == .None)
	config := test_receive_config(.Client)
	config.scope = root
	c: Connection
	assert(connection_init(&c, config, {max_stream_capacity = 2, header_sections = 1}, a) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	handle, opened := connection_open(&c, fields[:], true)
	assert(opened == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	assert(connection_reset(&c, handle, .Cancel) == nil && connection_reset(&c, handle, .Cancel) == nil)
	testing.expect(t, connection_reset(&c, handle, .Refused_Stream) != nil)
	capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &capture)
	testing.expect(t, capture.resets == 1 && capture.not_processed == 0)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(0))
	assert(connection_reap(&c, handle) == nil)
	testing.expect(t, connection_reap(&c, handle) != nil)
	next, reopened := connection_open(&c, fields[:], true)
	assert(reopened == nil && next.stream_id == 3 && next != handle)
	test_send_output(t, &c, &tape)
	// A cap-one event queue publishes Reset and the factual REFUSED outcome once.
	refusal: Test_Receive_Wire
	test_receive_frame(&refusal, 3, 0, next.stream_id, []u8{0, 0, 0, 7})
	second: Test_Receive_Capture
	received := test_receive_drive(t, &c, &second, refusal.bytes[:refusal.n])
	assert(received.error == nil)
	test_lifecycle_pump(t, &c, &second)
	testing.expect(t, second.resets == 1 && second.not_processed == 1)
	assert(connection_reap(&c, next) == nil)
	// Full event capacity must not pin the wire hold after RST and its later
	// barrier can be queued. This exercises command and fact stages separately.
	last, lo := connection_open(&c, fields[:], true)
	assert(lo == nil)
	test_send_output(t, &c, &tape)
	assert(events_enqueue(&c._state._events, Ready_Event{}) == nil)
	assert(connection_reset(&c, last, .Cancel) == nil)
	released := false

	for _ in 0 ..< 32 {
		step := connection_lifecycle(&c, 1)
		assert(step.error == nil && step.work_used <= 1)
		test_send_output(t, &c, &tape)

		if c._state._output._submission._mandatory_holds == 0 {
			released = true
			break
		}
	}

	testing.expect(t, released && c._state._events._count == 1)
	event, borrowed := connection_poll(&c)
	assert(borrowed)
	assert(connection_event_release(&c, event.token) == nil)
	// Abort preserves an outstanding output borrow, then can retire transport
	// backing after release without needing any peer acknowledgment.
	_, settings := connection_submit_settings(&c, nil)
	assert(settings == nil)
	output, has_output := connection_output_front(&c)
	assert(has_output)
	assert(connection_abort(&c) == nil)
	blocked := connection_lifecycle(&c, 1)
	testing.expect(t, blocked.status == .Backpressure && blocked.reason == .Output && len(output.bytes) == 9)
	assert(connection_output_advance(&c, output.token, 0) == nil)
	done := false

	for _ in 0 ..< 512 {
		step := connection_lifecycle(&c, 1)
		assert(step.error == nil && step.work_used <= 1)

		if step.status == .Ready && c._state._lifecycle.abort_done {
			done = true
			break
		}
	}

	testing.expect(t, done)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(0))
	assert(connection_reap(&c, last) == nil)
	assert(connection_destroy(&c) == nil)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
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
	assert(received.error == nil && capture.headers == 1 && capture.data == 1)
	assert(connection_abort(&c) == nil)

	for _ in 0 ..< 4096 {
		step := connection_lifecycle(&c)
		testing.expect_value(t, step.error, nil)

		if step.status != .Yield {
			break
		}
	}

	testing.expect_value(t, connection_destroy(&c), nil)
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
	assert(received.error == nil && capture.headers == 1 && capture.data == 1)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	assert(events_enqueue(&c._state._events, Ready_Event{}) == nil)
	trailers: Test_Receive_Wire
	test_receive_frame(&trailers, 1, 5, 1, []u8{0x00, 1, 'x', 1, 'y'})
	at := 0
	blocked := false

	for _ in 0 ..< 256 {
		result := connection_feed(&c, trailers.bytes[at:trailers.n])
		assert(result.error == nil)
		at += result.consumed
		test_receive_output(&c, &capture)

		if result.status == .Backpressure && result.reason == .Events {
			blocked = true
			break
		}
	}

	assert(blocked && at == trailers.n)
	testing.expect(t, c._state._inbound._block._message_committed)
	assert(connection_reset(&c, handle, .Cancel) == nil)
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
			assert(connection_event_release(&c, view.token) == nil)
		}

		for _ in 0 ..< 8 {
			step := connection_lifecycle(&c)
			assert(step.error == nil)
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
		assert(result.error == nil)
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

@(test)
h2_owned_chunk_contract :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000, streams = 1})
	assert(e == .None)
	q: Owned_Queue
	testing.expect_value(t, owned_queue_init(&q, 2, 128, root, rt.heap_allocator()), nil)
	baseline, _ := budget.snapshot(root)
	testing.expect_value(t, baseline.used.streams, u64(0))
	chunk, ce := owned.allocate(96, rt.heap_allocator())
	assert(ce == nil)
	chunk.data = chunk.data[:1]
	testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)
	testing.expect(t, chunk.allocator.procedure == nil)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.bytes, baseline.used.bytes + 96)
	second, se := owned.allocate(33, rt.heap_allocator())
	assert(se == nil)
	pointer := raw_data(second.storage)
	testing.expect_value(t, owned_queue_submit(&q, &second), HTTP2_Error.Limit_Exceeded)
	testing.expect_value(t, raw_data(second.storage), pointer)
	owned.destroy(&second)
	buffer, ok := owned_queue_take(&q)
	testing.expect(t, ok)
	owned_queue_destroy(&q)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used.bytes, u64(96))
	testing.expect_value(t, len(buffer.chunk.data), 1)
	owned_buffer_destroy(&buffer)
	owned_buffer_destroy(&buffer)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	// Explicit zero capacity is a real bound, not a default substitution.
	testing.expect_value(t, owned_queue_init(&q, 0, 0, root, rt.heap_allocator()), nil)
	empty, ee := owned.allocate(0, rt.heap_allocator())
	assert(ee == nil)
	testing.expect_value(t, owned_queue_submit(&q, &empty), HTTP2_Error.Limit_Exceeded)
	owned.destroy(&empty)
	owned_queue_destroy(&q)
	budget.release_scope(&root)
}

@(test)
h2_owned_managed_rebind :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000})
	assert(e == .None)
	a, ea := budget.create_child(root, {bytes = 10000})
	assert(ea == .None)
	b, eb := budget.create_child(root, {bytes = 10000})
	assert(eb == .None)
	binding, be := budget.create(a)
	assert(be == nil)
	allocator := budget.allocator(binding)
	data, de := budget.allocate(binding, 64)
	assert(de == nil)
	chunk, ce := owned.take_slice(&data, allocator)
	assert(ce == nil)
	q: Owned_Queue
	assert(owned_queue_init(&q, 1, 64, b, rt.heap_allocator()) == nil)
	before, _ := budget.snapshot(root)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)
	after, _ := budget.snapshot(root)
	testing.expect_value(t, after.used.bytes, before.used.bytes)
	info, valid := budget.allocation_info(allocator, raw_data(q._slots[0].chunk.storage))
	testing.expect(t, valid && budget.covers(info.scope, b))
	after_a, _ := budget.snapshot(a)
	testing.expect_value(t, after_a.used.bytes, budget.stats(binding).spare_bytes)
	buffer, ok := owned_queue_take(&q)
	assert(ok)
	owned_queue_close(&q)
	testing.expect_value(t, owned_queue_submit(&q, &buffer.chunk), HTTP2_Error.Closed)
	owned_queue_destroy(&q)
	budget.binding_release(&binding)
	budget.release_scope(&a)
	budget.release_scope(&b)
	testing.expect_value(t, len(buffer.chunk.storage), 64)
	owned_buffer_destroy(&buffer)
	final, _ := budget.snapshot(root)
	testing.expect_value(t, final.used, budget.Usage{})
	budget.release_scope(&root)
}

Queue_Disposal :: struct {
	queue:      ^Owned_Queue,
	scope:      budget.Scope,
	calls:      int,
	free_queue: bool,
}

queue_physical_release :: proc(storage: []u8, data: rawptr) {
	state := cast(^Queue_Disposal)data
	state.calls += 1
	view, _ := budget.snapshot(state.scope)
	assert(view.used.bytes >= u64(len(storage)))
	queue := state.queue
	state.queue = nil
	owned_queue_destroy(queue)

	if state.free_queue && queue != nil {
		free(queue, rt.heap_allocator())
	}

	delete(storage, rt.heap_allocator())
}

@(test)
h2_owned_reentrant_disposal :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000})
	assert(e == .None)
	q: Owned_Queue
	assert(owned_queue_init(&q, 2, 128, root, rt.heap_allocator()) == nil)
	state := Queue_Disposal {
		queue = &q,
		scope = root,
	}

	for _ in 0 ..< 2 {
		storage := make([]u8, 64, rt.heap_allocator())
		chunk, ce := owned.take_custom(&storage, 1, queue_physical_release, &state)
		assert(ce == nil)
		testing.expect_value(t, owned_queue_submit(&q, &chunk), HTTP2_Error.Invalid_Input)
		testing.expect_value(t, owned_queue_submit(&q, &chunk, {release_frees_storage = true}), nil)
	}

	testing.expect(t, owned_queue_release(&q))
	testing.expect_value(t, state.calls, 2)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
h2_owned_physical_owner_disposal :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000})
	assert(e == .None)
	queue := new(Owned_Queue, rt.heap_allocator())
	assert(owned_queue_init(queue, 2, 128, root, rt.heap_allocator()) == nil)
	state := Queue_Disposal {
		queue      = queue,
		scope      = root,
		free_queue = true,
	}

	for _ in 0 ..< 2 {
		storage := make([]u8, 64, rt.heap_allocator())
		chunk, ce := owned.take_custom(&storage, 1, queue_physical_release, &state)
		assert(ce == nil)
		assert(owned_queue_submit(queue, &chunk, {release_frees_storage = true}) == nil)
	}

	testing.expect(t, owned_queue_release(queue))
	testing.expect_value(t, state.calls, 2)
	testing.expect(t, state.queue == nil)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
h2_owned_rejection_preserves_provenance :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000})
	assert(e == .None)
	a, ae := budget.create_child(root, {bytes = 10000})
	assert(ae == .None)
	b, be := budget.create_child(root, {bytes = 10000})
	assert(be == .None)
	other_root, fe := budget.create_root({bytes = 100000})
	assert(fe == .None)
	defer budget.release_scope(&root); defer budget.release_scope(&a)
	defer budget.release_scope(&b); defer budget.release_scope(&other_root)
	binding, ce := budget.create(a)
	assert(ce == nil)
	defer budget.binding_release(&binding)
	allocator := budget.allocator(binding)
	bytes, allocation := budget.allocate(binding, 96)
	assert(allocation == nil)
	chunk, adopted := owned.take_slice(&bytes, allocator)
	assert(adopted == nil)
	pointer := raw_data(chunk.storage)
	q: Owned_Queue
	assert(owned_queue_init(&q, 2, 1000, other_root, rt.heap_allocator()) == nil)
	before, _ := budget.snapshot(root)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), budget.Scope_Error.Foreign_Root)
	testing.expect_value(t, raw_data(chunk.storage), pointer)
	after, _ := budget.snapshot(root)
	testing.expect_value(t, after.used, before.used)
	owned_queue_destroy(&q)
	assert(owned_queue_init(&q, 2, 1000, b, rt.heap_allocator()) == nil)
	assert(budget.close(b) == .None)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), budget.Scope_Error.Closed)
	testing.expect_value(t, raw_data(chunk.storage), pointer)
	info, valid := budget.allocation_info(allocator, pointer)
	testing.expect(t, valid && budget.same_scope(info.scope, a))
	owned_queue_destroy(&q)
	// An interior storage view cannot masquerade as an independently charged
	// whole allocation, even if the visible data lies inside the original grant.
	assert(owned_queue_init(&q, 2, 1000, root, rt.heap_allocator()) == nil)
	whole := chunk.storage
	chunk.storage = whole[1:]
	chunk.data = chunk.storage
	testing.expect_value(t, owned_queue_submit(&q, &chunk), HTTP2_Error.Invalid_Input)
	chunk.storage = whole
	chunk.data = whole
	owned.destroy(&chunk)
	owned_queue_destroy(&q)
}

Queue_Grant_Fault :: struct {
	mode:             int,
	actual, reported: []u8,
	frees:            int,
}

queue_grant_fault :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Queue_Grant_Fault)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		if state.mode == 7 {
			return nil, nil
		}

		storage := make([]u8, size + 32, rt.heap_allocator())
		state.actual = storage
		grant := storage[:size]

		switch state.mode {
		case 1, 4:
			grant = storage[:size - 1]
		case 2, 5:
			grant = storage[:size + 1]
		case 6:
			grant = storage[1:size + 1]
		case 8:
			grant = storage[:0]
		case:
		}

		state.reported = grant

		if state.mode < 3 {
			return grant, .Out_Of_Memory
		}

		return grant, nil
	}
	if mode == .Free && old_memory == raw_data(state.reported) && old_memory != nil {
		assert(old_size == len(state.reported))
		state.frees += 1
		delete(state.actual, rt.heap_allocator())
		state.actual = nil
		state.reported = nil
		return nil, nil
	}
	return rt.heap_allocator().procedure(nil, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_owned_constructor_grants :: proc(t: ^testing.T) {
	for managed in ([2]bool{false, true}) {
		for mode in ([8]int{0, 1, 2, 4, 5, 6, 7, 8}) {
			root: budget.Scope

			if managed {
				error: budget.Scope_Error
				root, error = budget.create_root({bytes = 100000})
				assert(error == .None)
			}

			fault := Queue_Grant_Fault {
				mode = mode,
			}

			queue: Owned_Queue
			error := owned_queue_init(&queue, 2, 128, root, {queue_grant_fault, &fault})
			testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
			testing.expect(t, queue._self == nil && queue._resources._self == nil)
			testing.expect(t, raw_data(fault.actual) == nil)

			if mode != 7 {
				testing.expect_value(t, fault.frees, 1)
			}

			if raw_data(fault.actual) != nil {
				delete(fault.actual, rt.heap_allocator())
			}

			if managed {
				view, _ := budget.snapshot(root)
				testing.expect_value(t, view.used, budget.Usage{})
				budget.release_scope(&root)
			}
		}
	}
}

owned_queue_release :: proc(queue: ^Owned_Queue) -> bool {
	buffer, ok := owned_queue_take(queue)

	if ok {
		owned_buffer_destroy(&buffer)
	}

	return ok
}

// Close prevents new submissions; queued buffers remain owned until consumed or
// destroy. This avoids unbounded callback loops and preserves pending I/O leases.
owned_queue_close :: proc(queue: ^Owned_Queue) {
	if queue != nil && queue._self == queue {
		queue._closed = true
	}
}

test_receive_output :: proc(c: ^Connection, capture: ^Test_Receive_Capture) -> bool {
	progress := false

	for {
		view, ok := connection_output_front(c)

		if !ok {
			break
		}

		amount := min(5, len(view.bytes))
		assert(amount > 0 && capture.output_n + amount <= len(capture.output))
		copy(capture.output[capture.output_n:], view.bytes[:amount])
		capture.output_n += amount
		assert(connection_output_advance(c, view.token, amount) == nil)
		progress = true
	}

	return progress
}

test_receive_events :: proc(c: ^Connection, capture: ^Test_Receive_Capture) -> bool {
	progress := false

	for {
		view, ok := connection_poll(c)

		if !ok {
			break
		}

		progress = true
		taken := false

		switch event in view.payload {
		case Ready_Event:
			capture.ready += 1
		case Peer_Settings_Event:
			capture.settings += 1
		case Headers_Event:
			capture.headers += 1
			capture.header_stream = event.stream
			if event.oversized {
				capture.oversized_heads += 1
			}
			if event.end_stream {
				capture.header_ends += 1
			}
			capture.method_n = copy(capture.method[:], transmute([]u8)event.summary.method)
			capture.field_count = len(event.summary.fields)
			capture.never_indexed = 0

			for field in event.summary.fields {
				if field.never_indexed {
					capture.never_indexed += 1
				}
			}

			if capture.hold_headers {
				assert(connection_headers_take(c, view.token, &capture.header_owner) == nil)
				taken = true
			}
		case Data_Event:
			capture.data += 1
			capture.data_stream = event.stream
			if !capture.hold_data {
				assert(capture.body_n + int(event.octets) <= len(capture.body))
				n, read := connection_read(c, event.stream, capture.body[capture.body_n:])
				assert(read == nil)
				capture.body_n += n
			}
		case Reset_Event:
			capture.resets += 1; capture.last_reset = event.code; capture.last_reset_remote = event.remote
		case Terminal_Event:
			capture.terminals += 1; capture.terminal = event.error; capture.terminal_code = event.code
		case Stream_End_Event:
			capture.ends += 1
		case Ping_Ack_Event:
			capture.ping_acks += 1
		case Goaway_Event:
			capture.goaways += 1; capture.last_cutoff = event.last_stream_id
			capture.goaway_debug_n = copy(capture.goaway_debug[:], event.debug)
		case Not_Processed_Event:
			capture.not_processed += 1
		case Promise_Event:
		}

		if !taken {
			assert(connection_event_release(c, view.token) == nil)
		}
	}

	return progress
}

// Minimal reproductions of "checkpoint ACK written before a recorded reset's
// RST_STREAM". Each fails on a tree without lifecycle_resets_before_ack.

Reset_Order_Pair :: struct {
	c:      [2]Connection,
	wire:   [2][dynamic]u8, // everything side k has written
	fed:    [2]int, // how much of the peer's wire side k has consumed
	stream: [2]Stream_Handle,
}

reset_order_take :: proc(p: ^Reset_Order_Pair, k: int, frames: int = 1 << 30) -> int {
	moved := 0
	for moved < frames {
		view, ok := connection_output_front(&p.c[k])
		if !ok {
			break
		}
		append(&p.wire[k], ..view.bytes)
		assert(connection_output_advance(&p.c[k], view.token, len(view.bytes)) == nil)
		moved += 1
	}
	return moved
}

reset_order_events :: proc(p: ^Reset_Order_Pair, k: int) {
	for {
		view, ok := connection_poll(&p.c[k])
		if !ok {
			break
		}
		if event, is_headers := view.payload.(Headers_Event); is_headers {
			p.stream[k] = event.stream
		}
		_, terminal := view.payload.(Terminal_Event)
		assert(!terminal)
		assert(connection_event_release(&p.c[k], view.token) == nil)
	}
}

reset_order_feed :: proc(p: ^Reset_Order_Pair, k: int) -> Feed_Result {
	source := p.wire[1 - k][p.fed[k]:]
	result := connection_feed(&p.c[k], source, 10000)
	assert(result.error == nil)
	p.fed[k] += result.consumed
	return result
}

reset_order_settle :: proc(p: ^Reset_Order_Pair) {
	for _ in 0 ..< 200 {
		for k in 0 ..< 2 {
			assert(connection_flush(&p.c[k], 10000).error == nil)
			assert(connection_lifecycle(&p.c[k], 10000).error == nil)
			reset_order_take(p, k)
			reset_order_feed(p, k)
			reset_order_events(p, k)
			reset_order_take(p, k)
		}
	}
}

// Index of the first frame of the given type (and stream, and ACK flag) that
// side k wrote at or after byte `from`; -1 when there is none.
reset_order_find :: proc(p: ^Reset_Order_Pair, k: int, from: int, kind: u8, stream: u32, ack: bool) -> int {
	at := from
	index := 0
	bytes := p.wire[k][:]
	for at + 9 <= len(bytes) {
		n := int(bytes[at]) << 16 | int(bytes[at + 1]) << 8 | int(bytes[at + 2])
		id := (u32(bytes[at + 5]) << 24 | u32(bytes[at + 6]) << 16 | u32(bytes[at + 7]) << 8 | u32(bytes[at + 8])) & 0x7fffffff
		if bytes[at + 3] == kind && id == stream && (bytes[at + 4] & 1 != 0) == ack {
			return index
		}
		at += 9 + n
		index += 1
	}
	return -1
}

reset_order_start :: proc(p: ^Reset_Order_Pair, control_frames: int) {
	for k in 0 ..< 2 {
		limits := DEFAULT_LIMITS
		limits.control_frames = control_frames
		assert(connection_init(&p.c[k], {role = Role(k), limits = limits}, {}, rt.heap_allocator()) == nil)
		p.wire[k].allocator = rt.heap_allocator()
	}
	reset_order_settle(p)
	fields := [4]hpack.Field{{":method", "POST", false}, {":scheme", "https", false}, {":authority", "example.test", false}, {":path", "/", false}}
	handle, error := connection_open(&p.c[0], fields[:], false)
	assert(error == nil)
	p.stream[0] = handle
	reset_order_settle(p)
	assert(p.stream[1] != (Stream_Handle{}))
}

reset_order_finish :: proc(p: ^Reset_Order_Pair) {
	for k in 0 ..< 2 {
		_ = connection_abort(&p.c[k])
		for _ in 0 ..< 200 {
			_ = connection_lifecycle(&p.c[k], 1000)
			for {
				view, ok := connection_poll(&p.c[k])
				if !ok {
					break
				}
				_ = connection_event_release(&p.c[k], view.token)
			}
		}
		_ = connection_destroy(&p.c[k])
		delete(p.wire[k])
	}
}

// connection_reset, then the peer's PING arrives before any lifecycle turn.
@(test)
h2_pending_reset_is_written_before_a_ping_acknowledgement :: proc(t: ^testing.T) {
	p := new(Reset_Order_Pair, rt.heap_allocator())
	defer free(p, rt.heap_allocator())
	reset_order_start(p, 32)
	from := len(p.wire[1])
	assert(connection_reset(&p.c[1], p.stream[1], .Cancel) == nil)
	_, pinged := connection_submit_ping(&p.c[0])
	assert(pinged == nil)
	reset_order_take(p, 0)
	reset_order_feed(p, 1)
	reset_order_settle(p)
	rst := reset_order_find(p, 1, from, 3, p.stream[1].stream_id, false)
	ack := reset_order_find(p, 1, from, 6, 0, true)
	testing.expect(t, rst >= 0 && ack >= 0, "RST_STREAM and PING ACK both written")
	testing.expectf(t, rst < ack, "RST_STREAM is frame %d, PING ACK is frame %d", rst, ack)
	reset_order_finish(p)
}

// The same with a SETTINGS frame: its ACK is the checkpoint.
@(test)
h2_pending_reset_is_written_before_a_settings_acknowledgement :: proc(t: ^testing.T) {
	p := new(Reset_Order_Pair, rt.heap_allocator())
	defer free(p, rt.heap_allocator())
	reset_order_start(p, 32)
	from := len(p.wire[1])
	assert(connection_reset(&p.c[1], p.stream[1], .Cancel) == nil)
	entries := [1]Setting{{.Max_Concurrent_Streams, 50}}
	_, submitted := connection_submit_settings(&p.c[0], entries[:])
	assert(submitted == nil)
	reset_order_take(p, 0)
	reset_order_feed(p, 1)
	reset_order_settle(p)
	rst := reset_order_find(p, 1, from, 3, p.stream[1].stream_id, false)
	ack := reset_order_find(p, 1, from, 4, 0, true)
	testing.expect(t, rst >= 0 && ack >= 0, "RST_STREAM and SETTINGS ACK both written")
	testing.expectf(t, rst < ack, "RST_STREAM is frame %d, SETTINGS ACK is frame %d", rst, ack)
	reset_order_finish(p)
}

// One control slot, already occupied: the feed reports Control back-pressure
// until the transport takes a frame, and neither the reset nor the ACK is lost.
@(test)
h2_reset_before_acknowledgement_progresses_with_a_full_queue :: proc(t: ^testing.T) {
	p := new(Reset_Order_Pair, rt.heap_allocator())
	defer free(p, rt.heap_allocator())
	reset_order_start(p, 1)
	from := len(p.wire[1])
	// Occupy the server's only slot with its own PING, then reset.
	_, own := connection_submit_ping(&p.c[1])
	assert(own == nil)
	assert(connection_reset(&p.c[1], p.stream[1], .Cancel) == nil)
	_, pinged := connection_submit_ping(&p.c[0])
	assert(pinged == nil)
	reset_order_take(p, 0)
	target := len(p.wire[0])
	blocked := reset_order_feed(p, 1)
	testing.expect_value(t, blocked.status, Status.Backpressure)
	testing.expect_value(t, blocked.reason, Backpressure_Reason.Control)
	// Feed and take one frame at a time: three frames must come out.
	turns := 0
	for ; turns < 16 && p.fed[1] < target; turns += 1 {
		reset_order_take(p, 1, 1)
		reset_order_feed(p, 1)
	}
	testing.expect(t, p.fed[1] == target, "the peer's PING was consumed")
	reset_order_settle(p)
	rst := reset_order_find(p, 1, from, 3, p.stream[1].stream_id, false)
	ack := reset_order_find(p, 1, from, 6, 0, true)
	testing.expect(t, rst >= 0 && ack >= 0, "RST_STREAM and PING ACK both written")
	testing.expectf(t, rst < ack, "RST_STREAM is frame %d, PING ACK is frame %d", rst, ack)
	reset_order_finish(p)
}

test_local_ack :: proc(t: ^testing.T, c: ^Connection) {
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, 1, 0, nil)
	capture: Test_Receive_Capture
	result := test_receive_drive(t, c, &capture, wire.bytes[:wire.n])
	assert(result.error == nil)
	testing.expect(t, capture.settings == 0 && capture.ready == 0)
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
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
	capture.output_n = 0

	testing.expect_value(t, connection_fail(&c, .Enhance_Your_Calm), nil)
	testing.expect_value(t, connection_fail(&c, .Internal_Error), HTTP2_Error.Closed)
	result := test_receive_drive(t, &c, &capture, nil)
	testing.expect(t, result.scope == .Connection && result.error == Error_Code.Enhance_Your_Calm)
	testing.expect(t, capture.terminals == 1 && capture.terminal == Error_Code.Enhance_Your_Calm)
	code, last := test_goaway_code(&capture)
	testing.expect(t, code == int(Error_Code.Enhance_Your_Calm) && last == 1)
	_, opened := connection_open(&c, nil, true)
	testing.expect(t, opened != nil)
	assert(connection_destroy(&c) == nil)

	invalid: Connection
	testing.expect_value(t, connection_fail(&invalid, .No_Error), HTTP2_Error.Invalid_State)
	testing.expect_value(t, connection_unproductive_refill(&invalid, 1), HTTP2_Error.Invalid_State)
}

// Turns of the lifecycle, the flush and the output, with no acknowledgement
// from the peer; the frames written go to capture.
test_lifecycle_unacknowledged :: proc(t: ^testing.T, c: ^Connection, capture: ^Test_Receive_Capture) {
	for _ in 0 ..< 256 {
		result := connection_lifecycle(c, 1)
		assert(result.error == nil)
		flushed := connection_flush(c, 1 << 20)
		assert(flushed.error == nil)
		events := test_receive_events(c, capture)
		output := test_receive_output(c, capture)

		if !events && !output && result.work_used == 0 && flushed.work_used == 0 {
			return
		}
	}
}

// Frames of one type in capture's output; stream any when 0.
test_lifecycle_frames :: proc(capture: ^Test_Receive_Capture, kind: u8, stream: u32 = 0) -> int {
	count, at := 0, 0

	for at + 9 <= capture.output_n {
		wire := capture.output[at:]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])
		id := (u32(wire[5]) & 0x7f) << 24 | u32(wire[6]) << 16 | u32(wire[7]) << 8 | u32(wire[8])

		if wire[3] == kind && (stream == 0 || id == stream) {
			count += 1
		}

		at += 9 + n
	}

	return count
}

// Streams that both sides end (END_STREAM) need no checkpoint: a peer may
// still send WINDOW_UPDATE or RST_STREAM on them, which is ignored at any
// time, and anything else is a fault at any time. So completing many of them
// queues no PING or SETTINGS barrier, holds no output back, and they are
// reaped at once, whether or not the peer answers, and while an upload keeps
// flow-control credit due. Each completion used to take a hold and queue a
// barrier: past pending_pings + pending_settings unanswered barriers the hold
// stayed and every DATA frame waited for the peer's acknowledgements.
@(test)
h2_completed_streams_queue_no_barrier :: proc(t: ^testing.T) {
	COMPLETED :: 12
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.streams = 2 * COMPLETED
	config.limits = limits
	config.initial_stream_capacity = 2 * COMPLETED
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	start: Test_Receive_Wire
	test_receive_preface(&start, .Server)
	test_receive_frame(&start, 4, FLAG_ACK, 0, nil)
	assert(test_receive_drive(t, &c, &capture, start.bytes[:start.n]).error == nil)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	upload_block: [64]u8
	upload_n := test_receive_request(upload_block[:], '9')
	response := [1]hpack.Field{{":status", "204", false}}

	// An upload stays open, its octets read (the capture reads them), so
	// credit is due throughout.
	upload := u32(1)
	opening: Test_Receive_Wire
	test_receive_frame(&opening, 1, FLAG_END_HEADERS, upload, upload_block[:upload_n])
	test_receive_frame(&opening, 0, 0, upload, []u8{'a', 'b', 'c', 'd'})
	opened := test_receive_drive(t, &c, &capture, opening.bytes[:opening.n])
	testing.expectf(t, opened.error == nil, "opening: %v %v", opened.error, opened.scope)
	_, upload_found := stream_map_find(&c._state._streams, upload)
	assert(upload_found && capture.body_n == 4)

	handles: [COMPLETED]Stream_Handle
	for i in 0 ..< COMPLETED {
		id := u32(3 + 2 * i)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, block[:n])
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil)
		handle, found := stream_map_find(&c._state._streams, id)
		assert(found)
		handles[i] = handle
		sent := connection_send_headers(&c, handle, response[:], true)
		if !testing.expectf(t, sent == nil, "response %d: %v", i, sent) {
			break
		}
		test_lifecycle_unacknowledged(t, &c, &capture)
	}

	testing.expect_value(t, test_lifecycle_frames(&capture, 6), 0)
	testing.expect_value(t, c._state._output._submission._mandatory_holds, 0)

	// The next response's DATA goes out without any acknowledgement.
	last := u32(3 + 2 * COMPLETED)
	request: Test_Receive_Wire
	test_receive_frame(&request, 1, FLAG_END_HEADERS | FLAG_END_STREAM, last, block[:n])
	assert(test_receive_drive(t, &c, &capture, request.bytes[:request.n]).error == nil)
	handle, found := stream_map_find(&c._state._streams, last)
	assert(found)
	ok := [1]hpack.Field{{":status", "200", false}}
	assert(connection_send_headers(&c, handle, ok[:], false) == nil)
	body, allocated := owned_send_fixture(16)
	assert(allocated)
	assert(connection_send_data(&c, handle, &body, true) == nil)
	test_lifecycle_unacknowledged(t, &c, &capture)
	testing.expect_value(t, test_lifecycle_frames(&capture, 0, last), 1)

	for h, i in handles {
		testing.expectf(t, connection_reap(&c, h) == nil, "stream %d was not reaped", 3 + 2 * i)
	}

	assert(connection_destroy(&c) == nil)
}

// RFC 9113 section 8.1: RST_STREAM(NO_ERROR) after the peer's END_STREAM
// stops the other direction only; the complete message it sent stays until
// the application reads it. A reset with any other code after END_STREAM
// (a CANCEL from a peer that stops the other direction once it is done)
// cannot take back a message that arrived whole either, so it is kept the
// same way, as Go's transport keeps it. The same reset before END_STREAM
// cuts a message short, and its unread octets go.
@(test)
h2_reset_no_error_after_end_stream_keeps_the_unread_message :: proc(t: ^testing.T) {
	for code in ([2]Error_Code{.No_Error, .Cancel}) {
		for ended in ([2]bool{true, false}) {
			c: Connection
			test_control_start(t, &c, .Server, test_receive_config(.Server))
			wire: Test_Receive_Wire
			block: [128]u8
			n := test_receive_request(block[:])
			test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
			test_receive_frame(&wire, 0, FLAG_END_STREAM if ended else 0, 1, []u8{'a', 'b', 'c'})
			test_receive_frame(&wire, 3, 0, 1, []u8{0, 0, 0, u8(code)})
			capture := Test_Receive_Capture {
				hold_data = true,
			}
			// A kept message holds the stream open until it is read, so the
			// feed may wait on the application.
			received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], pressure = true)
			assert(received.error == nil && received.consumed == wire.n)
			testing.expect_value(t, capture.resets, 1)
			testing.expect_value(t, capture.last_reset, code)
			testing.expect(t, capture.last_reset_remote, "the peer's RST_STREAM was published as this side's")
			handle, found := stream_map_find(&c._state._streams, 1)
			testing.expect(t, found)
			body: [8]u8
			read, error := connection_read(&c, handle, body[:])
			testing.expect_value(t, error, nil)

			if ended {
				testing.expectf(t, string(body[:read]) == "abc", "%v after END_STREAM: the message was dropped (%q)", code, string(body[:read]))
			} else {
				testing.expectf(t, read == 0, "%v before END_STREAM: %d octets kept", code, read)
			}

			test_lifecycle_pump(t, &c, &capture)
			testing.expectf(t, connection_reap(&c, handle) == nil, "%v, ended %v: the stream was not reaped", code, ended)
			testing.expect_value(t, connection_destroy(&c), nil)
		}
	}
}

// A connection error after this side's graceful GOAWAY still sends a GOAWAY
// with the error's code (RFC 9113 sections 5.4.1 and 6.8: GOAWAY may be sent
// again when circumstances change), with a last stream identifier no higher
// than the first one's.
@(test)
h2_connection_error_after_a_graceful_goaway_sends_a_second_goaway :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	test_unproductive_server(t, &c, &capture, 0)
	defer connection_destroy(&c)
	block: [64]u8
	n := test_receive_request(block[:], '0')
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:n])
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n]).error == nil && capture.headers == 1)

	assert(connection_shutdown_begin(&c, barrier = false) == nil)
	graceful: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &graceful, false)
	code, first := test_goaway_code(&graceful)
	testing.expect_value(t, code, int(Error_Code.No_Error))
	testing.expect_value(t, first, u32(1))

	// A PING on a stream is a connection error of type PROTOCOL_ERROR.
	bad: Test_Receive_Wire
	test_receive_frame(&bad, 6, 0, 1, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	failed: Test_Receive_Capture
	result := test_receive_drive(t, &c, &failed, bad.bytes[:bad.n])
	testing.expect(t, result.scope == .Connection && result.error == Error_Code.Protocol_Error)
	last: u32
	code, last = test_goaway_code(&failed)
	testing.expectf(t, code == int(Error_Code.Protocol_Error), "second GOAWAY code %d", code)
	testing.expectf(t, last <= first, "second GOAWAY names %d after %d", last, first)
}

// connection_terminal_code: not ended before the connection fails, then the
// code of the GOAWAY this side queued for it, whether or not the
// Terminal_Event was polled; a local close (connection_fail with NO_ERROR)
// queued NO_ERROR.
@(test)
h2_connection_terminal_code_is_the_code_of_its_goaway :: proc(t: ^testing.T) {
	for code in ([]Error_Code{.Enhance_Your_Calm, .Protocol_Error, .No_Error}) {
		c: Connection
		assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
		test_send_start(t, &c, .Client)
		test_local_ack(t, &c)
		before, ended_before := connection_terminal_code(&c)
		testing.expect(t, !ended_before, "a connection that did not end")
		testing.expect_value(t, before, Error_Code.No_Error)
		assert(connection_fail(&c, code) == nil)
		after, ended := connection_terminal_code(&c)
		testing.expectf(t, ended, "%v: the connection ended", code)
		testing.expect_value(t, after, code)
		_ = connection_abort(&c)
		_ = connection_destroy(&c)
	}
	invalid: Connection
	_, ended := connection_terminal_code(&invalid)
	testing.expect(t, !ended, "an invalid connection")
}

// A call on the connection ends with lifecycle_disposal_finish: with nothing
// deferred it only ends the call; what was deferred (a body chunk here) is
// released once the connection is no longer busy, and leaves none behind.
@(test)
h2_lifecycle_disposal_finish_releases_what_the_call_deferred :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	defer assert(connection_destroy(&c) == nil)
	s := c._state

	c._busy = true
	lifecycle_disposal_finish(&c)
	testing.expect(t, !c._busy, "the call ended")

	chunk, error := owned.allocate(64, rt.heap_allocator())
	assert(error == nil)
	buffer := Owned_Buffer{chunk = chunk}
	c._busy = true
	lifecycle_defer_body(s, &buffer)
	testing.expect(t, !owned.valid(&buffer.chunk), "the disposal took the chunk")
	testing.expect(t, lifecycle_disposal_pending(s), "the chunk waits for the call's end")
	lifecycle_disposal_finish(&c)
	testing.expect(t, !c._busy, "the call ended")
	testing.expect(t, !lifecycle_disposal_pending(s), "the chunk was released")
}

// send_pool_held reads, without the pool's mutex, the chunks and bytes
// send_pool_stats reads under it: a chunk submitted counts in both, and a
// chunk written and given back leaves both.
@(test)
h2_send_pool_held_follows_the_pool :: proc(t: ^testing.T) {
	c: Connection
	stream := test_gather_start(t, &c, 40000, rt.heap_allocator())
	pool := c._state._send._pool
	chunks, bytes := send_pool_held(pool)
	testing.expect(t, chunks == 0 && bytes == 0)
	source, allocation := owned_send_fixture(40000)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true) == nil)
	stats, _ := send_pool_stats(pool)
	chunks, bytes = send_pool_held(pool)
	testing.expect_value(t, chunks, 1)
	testing.expect_value(t, chunks, stats.retained_chunks)
	testing.expect_value(t, bytes, stats.retained_bytes)
	testing.expect(t, bytes >= 40000, "the chunk's bytes")
	assert(connection_flush(&c, 1 << 20).error == nil)
	tape := new(Test_Send_Tape, rt.heap_allocator())
	defer free(tape, rt.heap_allocator())
	test_gather_output(t, &c, tape, {0})
	chunks, bytes = send_pool_held(pool)
	testing.expect(t, chunks == 0 && bytes == 0)
	assert(connection_destroy(&c) == nil)
}

// The lifecycle's sweep walks the closed streams only: with more open
// streams than one call's work, none of them closed, it takes no work and
// asks for no other turn; once one closes, it is the one stream walked.
@(test)
h2_lifecycle_sweep_walks_only_closed_streams :: proc(t: ^testing.T) {
	OPEN :: 40
	c: Connection
	capture: Test_Receive_Capture
	limits := DEFAULT_LIMITS
	limits.streams = OPEN
	config := Config{role = .Server, limits = limits, initial_stream_capacity = OPEN}
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	defer assert(connection_destroy(&c) == nil)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64).error == nil)
	for i in 0 ..< OPEN {
		wire = {}
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, u32(2 * i + 1), []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
		assert(test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64).error == nil)
	}
	stats, _ := stream_map_stats(&c._state._streams)
	testing.expect_value(t, stats.active, OPEN)

	life := connection_lifecycle(&c, 32)
	testing.expect_value(t, life.error, nil)
	testing.expect_value(t, life.work_used, u32(0))
	testing.expect(t, life.status != .Yield, "no other turn asked for")

	handle, found := stream_map_find(&c._state._streams, 21)
	assert(found)
	assert(connection_reset(&c, handle, .Cancel) == nil)
	life = connection_lifecycle(&c, 32)
	testing.expect_value(t, life.error, nil)
	testing.expect(t, life.work_used >= 1 && life.work_used < 32, "the closed stream alone")
}

// Streams that ended and released their lifetimes wait for their reap off
// the sweep's list: the sweep visits none of them. A lifecycle call still
// counts a unit of work for each (up to its budget), as when it visited
// them: that work wakes the output and tells the driver to reap.
@(test)
h2_lifecycle_counts_streams_awaiting_their_reap_without_visiting_them :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	tape: Test_Send_Tape
	handles: [6]Stream_Handle
	wire: Test_Receive_Wire
	for i in 0 ..< len(handles) {
		h, e := connection_open(&c, fields[:], true)
		assert(e == nil)
		handles[i] = h
		test_send_output(t, &c, &tape)
		// :status 200, END_STREAM | END_HEADERS.
		test_receive_frame(&wire, 1, 5, h.stream_id, []u8{0x88})
	}
	capture: Test_Receive_Capture
	fed := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(fed.error == nil)
	for _ in 0 ..< 16 {
		result := connection_lifecycle(&c, 64)
		assert(result.error == nil)
		test_send_output(t, &c, &tape)
	}
	s := c._state
	testing.expect_value(t, s._streams._closed_count, len(handles))
	testing.expect_value(t, s._streams._sweep_count, 0)
	testing.expect_value(t, s._streams._off_sweep, len(handles))
	s._send.wake = false
	idle := connection_lifecycle(&c, 64)
	testing.expect_value(t, idle.work_used, u32(len(handles)))
	testing.expect_value(t, idle.status, Status.Ready)
	testing.expect(t, s._send.wake, "the work wakes the output")
	testing.expect_value(t, s._lifecycle.cursor_id, u32(0))
	budgeted := connection_lifecycle(&c, 4)
	testing.expect_value(t, budgeted.work_used, u32(4))
	for h in handles[:2] {
		testing.expect_value(t, connection_reap(&c, h), nil)
	}
	testing.expect_value(t, connection_lifecycle(&c, 64).work_used, u32(len(handles) - 2))
	for h in handles[2:] {
		testing.expect_value(t, connection_reap(&c, h), nil)
	}
	testing.expect_value(t, s._streams._closed_count, 0)
	testing.expect_value(t, connection_lifecycle(&c, 64).work_used, u32(0))
	_ = connection_destroy(&c)
}

// Streams that both sides ended cleanly retire inline, in the next public
// call: here the flush that frames each response's last DATA, as a server's
// answer to a GET ends its stream. Their lifetimes are released, the sweep
// never visits them, and they reap at once, with no lifecycle call between.
@(test)
h2_cleanly_ended_streams_retire_in_the_flush_that_ends_them :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	ids := [3]u32{1, 3, 5}
	for id in ids {
		// GET with END_STREAM and END_HEADERS.
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	}
	consumed, fed := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && fed.error == nil)
	_ = test_receive_events(&c, &capture)
	handles: [3]Stream_Handle
	response := [1]hpack.Field{{name = ":status", value = "200"}}
	for id, i in ids {
		handle, found := stream_map_find(&c._state._streams, id)
		assert(found)
		handles[i] = handle
		testing.expect_value(t, connection_send_headers(&c, handle, response[:], false), nil)
		body := []u8{'h', 'i'}
		source, made := owned.copy_bounded(body, len(body), rt.heap_allocator())
		assert(made == nil)
		testing.expect_value(t, connection_send_data(&c, handle, &source, true), nil)
		for _ in 0 ..< 4 {
			_ = connection_flush(&c, 64)
			_ = test_receive_output(&c, &capture)
		}
	}
	for _ in 0 ..< 8 {
		flushed := connection_flush(&c, 64)
		assert(flushed.error == nil)
		_ = test_receive_output(&c, &capture)
	}
	testing.expect_value(t, c._state._streams._closed_count, len(ids))
	testing.expect_value(t, c._state._streams._sweep_count, 0)
	for h in handles {
		testing.expect(t, receive_runtime(c._state, h)._lifetime == nil, "released at close")
		testing.expect_value(t, connection_reap(&c, h), nil)
	}
	_ = connection_destroy(&c)
}

// A final DATA frame with END_STREAM closes its stream when the parser
// takes it, before its payload is committed: that waits for room in the
// event queue. With the queue full the parser stops inside the frame and the
// stream's buffer is empty; a lifecycle step then must not take the stream's
// receipts as done, since the payload is still to come and belongs to the
// application.
@(test)
h2_receipts_wait_for_the_rest_of_a_final_data_frame :: proc(t: ^testing.T) {
	config := crossing_config(.Server)
	limits, _ := config.limits.?
	limits.events = 2
	config.limits = limits
	c: Connection
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	capture.hold_data = true
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	// POST with END_HEADERS; its body follows the answer.
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	head, fed := crossing_feed(&c, &capture, wire.bytes[:wire.n], 20)
	testing.expect(t, head == wire.n && fed.error == nil)
	handle, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [1]hpack.Field{{name = ":status", value = "200"}}
	testing.expect_value(t, connection_send_headers(&c, handle, response[:], true), nil)
	for _ in 0 ..< 4 {
		_ = connection_flush(&c, 64)
		_ = test_receive_output(&c, &capture)
	}
	_ = test_receive_events(&c, &capture)
	testing.expect_value(t, c._state._events._count, 0)
	// Requests on two other streams fill the event queue with their heads,
	// unpolled; then the body, 200 octets with END_STREAM.
	wire = {}
	for id in ([?]u32{3, 5}) {
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, id, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	}
	payload: [200]u8
	for &b, i in payload {
		b = u8('a' + i % 26)
	}
	test_receive_frame(&wire, 0, FLAG_END_STREAM, 1, payload[:])
	consumed := 0
	for _ in 0 ..< 20 {
		step := connection_feed(&c, wire.bytes[consumed:wire.n], 64)
		assert(step.error == nil)
		consumed += step.consumed
	}
	testing.expect_value(t, c._state._events._count, 2)
	info, _ := stream_map_get(&c._state._streams, handle)
	testing.expect_value(t, info.state, Stream_State.Closed)
	testing.expect(t, lifecycle_parser_uses(c._state, handle), "the parser is inside the frame")
	runtime := receive_runtime(c._state, handle)
	testing.expect_value(t, runtime._receive_buffer._bytes, 0)
	for _ in 0 ..< 4 {
		_ = connection_lifecycle(&c)
		_ = connection_feed(&c, nil, 64)
	}
	testing.expect(t, !runtime._lifecycle.receipts_done, "the receipts wait for the payload")
	rest, _ := crossing_feed(&c, &capture, wire.bytes[consumed:wire.n], 20)
	testing.expect_value(t, consumed + rest, wire.n)
	body: [256]u8
	n := 0
	for {
		read, error := connection_read(&c, handle, body[n:])
		assert(error == nil)
		if read == 0 {
			break
		}
		n += read
	}
	testing.expect_value(t, n, len(payload))
	testing.expect(t, string(body[:n]) == string(payload[:]), "every octet arrived in order")
	_ = connection_destroy(&c)
}

// Each cleanly ended stream costs inline retirement one visit, from its close
// to its reap, however many calls run while it waits for its frames to be
// written: eight answered streams parked for their frames, then many flushes,
// lifecycles and feeds, then the frames written and every stream reaped.
@(test)
h2_inline_retirement_visits_each_stream_once :: proc(t: ^testing.T) {
	c: Connection
	// A body chunk held for each stream's last DATA.
	config := crossing_config(.Server)
	limits := config.limits.?
	limits.body_chunks = 8
	config.limits = limits
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	ids := [8]u32{1, 3, 5, 7, 9, 11, 13, 15}
	handles := test_answered_gets(t, &c, &capture, ids[:], false)
	s := c._state
	for h in handles[:len(ids)] {
		slot := stream_map_slot(&s._streams, h)
		testing.expect(t, slot != nil && slot.place == .Parked, "each stream waits for its frames")
	}
	testing.expect_value(t, s._lifecycle.retire_visits, u64(len(ids)))
	for _ in 0 ..< 32 {
		assert(connection_flush(&c, 64).error == nil)
		assert(connection_lifecycle(&c, 64).error == nil)
		assert(connection_feed(&c, nil, 64).error == nil)
	}
	testing.expectf(
		t,
		s._lifecycle.retire_visits == u64(len(ids)),
		"%d visits for %d streams while they waited",
		s._lifecycle.retire_visits,
		len(ids),
	)
	test_drain_lifecycle(&c, &capture, false)
	for h in handles[:len(ids)] {
		testing.expect_value(t, connection_reap(&c, h), nil)
	}
	testing.expectf(
		t,
		s._lifecycle.retire_visits == u64(len(ids)),
		"%d visits for %d streams from close to reap",
		s._lifecycle.retire_visits,
		len(ids),
	)
	_ = connection_destroy(&c)
}

// Server streams that received a GET and answered it with a HEADERS that
// ends them (a 204), which closes each when it is queued, its frame written:
// none is retired before the next call that retires.
test_fresh_streams :: proc(t: ^testing.T, c: ^Connection, capture: ^Test_Receive_Capture, count: int) {
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	for i in 0 ..< count {
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, u32(2 * i + 1), []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	}
	consumed, fed := crossing_feed(c, capture, wire.bytes[:wire.n], 400)
	testing.expect(t, consumed == wire.n && fed.error == nil)
	response := [1]hpack.Field{{name = ":status", value = "204"}}
	for i in 0 ..< count {
		handle, found := stream_map_find(&c._state._streams, u32(2 * i + 1))
		assert(found)
		testing.expect_value(t, connection_send_headers(c, handle, response[:], true), nil)
		// Writing the frame takes no lifecycle step: the stream stays fresh.
		capture.output_n = 0
		_ = test_receive_output(c, capture)
	}
}

// The places of a connection's streams, counted.
test_places :: proc(c: ^Connection) -> [Stream_Place]int {
	registry := &c._state._streams
	places: [Stream_Place]int
	for index in registry._index[:registry._occupied] {
		places[registry._slots[index].place] += 1
	}
	return places
}

// More clean streams close at once than the disposal takes in one call: the
// call retires what fits and leaves the rest fresh, and the next lifecycle
// retires them. The test build's check (lifecycle_check_settled) runs at the
// end of every call.
@(test)
h2_inline_retirement_leaves_what_the_disposal_cannot_take_fresh :: proc(t: ^testing.T) {
	COUNT :: 96
	c: Connection
	config := crossing_config(.Server)
	limits := config.limits.?
	limits.streams, limits.events = COUNT, 2 * COUNT
	limits.header_fields, limits.header_list_bytes = 8, 4096
	config.limits = limits
	config.initial_stream_capacity = COUNT
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	test_fresh_streams(t, &c, &capture, COUNT)
	testing.expect_value(t, test_places(&c)[.Fresh], COUNT)
	assert(connection_flush(&c, 64).error == nil)
	first := test_places(&c)
	testing.expectf(t, first[.Fresh] > 0 && first[.Fresh] < COUNT, "%d of %d stay fresh", first[.Fresh], COUNT)
	testing.expect_value(t, first[.Parked] + first[.Settled], COUNT - first[.Fresh])
	testing.expect_value(t, first[.Sweep], 0)
	life := connection_lifecycle(&c, 64)
	assert(life.error == nil)
	testing.expect_value(t, test_places(&c)[.Fresh], 0)
	testing.expect_value(t, test_places(&c)[.Sweep], 0)
	test_drain_lifecycle(&c, &capture, false)
	for i in 0 ..< COUNT {
		handle, found := stream_map_find(&c._state._streams, u32(2 * i + 1))
		assert(found)
		testing.expect_value(t, connection_reap(&c, handle), nil)
	}
	testing.expect_value(t, c._state._streams._closed_count, 0)
	_ = connection_destroy(&c)
}

// An abort leaves a fresh stream fresh: inline retirement takes no step on
// an aborted connection, the abort's sweep visits it with every other
// stream, the abort finishes, and the stream reaps.
@(test)
h2_an_abort_ends_a_fresh_stream :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	test_fresh_streams(t, &c, &capture, 2)
	s := c._state
	testing.expect_value(t, test_places(&c)[.Fresh], 2)
	testing.expect_value(t, connection_abort(&c), nil)
	testing.expect_value(t, lifecycle_retire_closed(s), u32(0))
	test_drain_lifecycle(&c, &capture, false)
	testing.expect(t, s._lifecycle.abort_done, "the abort finished")
	testing.expect_value(t, test_places(&c)[.Fresh], 2)
	for id in ([]u32{1, 3}) {
		handle, found := stream_map_find(&s._streams, id)
		assert(found)
		testing.expect_value(t, connection_reap(&c, handle), nil)
	}
	testing.expect_value(t, s._streams._closed_count, 0)
	_ = connection_destroy(&c)
}

// A server connection that received GETs on ids (with END_STREAM) and
// answered each with HEADERS and a last DATA. written: the flushes' frames
// are taken from the output, so each stream retires and settles; otherwise
// they stay queued, and each stream is parked until they are written.
test_answered_gets :: proc(t: ^testing.T, c: ^Connection, capture: ^Test_Receive_Capture, ids: []u32, written: bool) -> [8]Stream_Handle {
	assert(len(ids) <= 8)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	for id in ids {
		test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, id, []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	}
	consumed, fed := crossing_feed(c, capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && fed.error == nil)
	handles: [8]Stream_Handle
	response := [1]hpack.Field{{name = ":status", value = "200"}}
	for id, i in ids {
		handle, found := stream_map_find(&c._state._streams, id)
		assert(found)
		handles[i] = handle
		testing.expect_value(t, connection_send_headers(c, handle, response[:], false), nil)
		body := []u8{'h', 'i'}
		source, made := owned.copy_bounded(body, len(body), rt.heap_allocator())
		assert(made == nil)
		testing.expect_value(t, connection_send_data(c, handle, &source, true), nil)
		for _ in 0 ..< 4 {
			_ = connection_flush(c, 64)
			if written {
				_ = test_receive_output(c, capture)
			}
		}
	}
	if written {
		for _ in 0 ..< 8 {
			assert(connection_flush(c, 64).error == nil)
			_ = test_receive_output(c, capture)
		}
	}
	return handles
}

// Runs the lifecycle until it has nothing left (at most rounds calls),
// writing the output unless held.
test_drain_lifecycle :: proc(c: ^Connection, capture: ^Test_Receive_Capture, held: bool, rounds := 64) {
	for _ in 0 ..< rounds {
		step := connection_lifecycle(c)
		assert(step.error == nil)
		_ = test_receive_events(c, capture)
		if !held {
			_ = test_receive_output(c, capture)
		}
	}
}

// A graceful shutdown completes once every stream is quiescent, whether or
// not the application reaped them yet: here every stream settled inline, so
// the sweep's list is empty and no visit ever sees them.
@(test)
h2_shutdown_completes_with_only_settled_streams :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	ids := [3]u32{1, 3, 5}
	handles := test_answered_gets(t, &c, &capture, ids[:], true)
	testing.expect_value(t, c._state._streams._sweep_count, 0)
	testing.expect_value(t, c._state._streams._off_sweep, len(ids))
	assert(connection_shutdown_begin(&c, barrier = false) == nil)
	test_drain_lifecycle(&c, &capture, false)
	stats, _ := connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Complete)
	for h in handles[:len(ids)] {
		testing.expect_value(t, connection_reap(&c, h), nil)
	}
	_ = connection_destroy(&c)
}

// A parked stream holds the shutdown until its retirement completes (its
// frames written), and only until then: no reap is needed.
@(test)
h2_shutdown_waits_for_a_parked_streams_retirement :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	ids := [1]u32{1}
	handles := test_answered_gets(t, &c, &capture, ids[:], false)
	slot := stream_map_slot(&c._state._streams, handles[0])
	testing.expect(t, slot != nil && slot.place == .Parked, "the stream waits for its frames, parked")
	assert(connection_shutdown_begin(&c, barrier = false) == nil)
	test_drain_lifecycle(&c, &capture, true)
	stats, _ := connection_shutdown_status(&c)
	testing.expect(t, stats.phase != .Complete, "the shutdown waits for the parked stream")
	test_drain_lifecycle(&c, &capture, false)
	stats, _ = connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Complete)
	testing.expect(t, slot.place == .Parked, "nothing visits the parked stream")
	testing.expect_value(t, connection_reap(&c, handles[0]), nil)
	_ = connection_destroy(&c)
}

// Settled, parked and swept streams together: the shutdown completes once
// the parked one retired and the swept one released what it held.
@(test)
h2_shutdown_completes_with_settled_parked_and_swept_streams :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	settled := [2]u32{1, 3}
	first := test_answered_gets(t, &c, &capture, settled[:], true)
	// Stream 5: answered, its frames held (parked). Stream 7: reset by the
	// peer after its request, so the sweep takes it.
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 5, []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 7, []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 3, 0, 7, []u8{0, 0, 0, 8})
	consumed, fed := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && fed.error == nil)
	parked, found := stream_map_find(&c._state._streams, 5)
	assert(found)
	response := [1]hpack.Field{{name = ":status", value = "200"}}
	testing.expect_value(t, connection_send_headers(&c, parked, response[:], false), nil)
	body := []u8{'h', 'i'}
	source, made := owned.copy_bounded(body, len(body), rt.heap_allocator())
	assert(made == nil)
	testing.expect_value(t, connection_send_data(&c, parked, &source, true), nil)
	for _ in 0 ..< 4 {
		_ = connection_flush(&c, 64)
	}
	slot := stream_map_slot(&c._state._streams, parked)
	testing.expect(t, slot != nil && slot.place == .Parked, "stream 5 is parked")
	assert(connection_shutdown_begin(&c, barrier = false) == nil)
	test_drain_lifecycle(&c, &capture, true)
	stats, _ := connection_shutdown_status(&c)
	testing.expect(t, stats.phase != .Complete, "the shutdown waits for the parked stream")
	test_drain_lifecycle(&c, &capture, false)
	stats, _ = connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Complete)
	for h in first[:len(settled)] {
		testing.expect_value(t, connection_reap(&c, h), nil)
	}
	testing.expect_value(t, connection_reap(&c, parked), nil)
	reset, _ := stream_map_find(&c._state._streams, 7)
	testing.expect_value(t, connection_reap(&c, reset), nil)
	_ = connection_destroy(&c)
}

// Inline retirement keeps the sweep's guards: during a peer SETTINGS
// transaction it takes no step (a stream that closed stays fresh), and it
// takes it once the transaction ended.
@(test)
h2_inline_retirement_waits_for_a_settings_transaction :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, []u8{0x82, 0x87, 0x84, 0x01, 1, 'h'})
	consumed, fed := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && fed.error == nil)
	s := c._state
	handle, found := stream_map_find(&s._streams, 1)
	assert(found)
	// A HEADERS with END_STREAM ends the stream when it is queued.
	response := [1]hpack.Field{{name = ":status", value = "204"}}
	testing.expect_value(t, connection_send_headers(&c, handle, response[:], true), nil)
	slot := stream_map_slot(&s._streams, handle)
	testing.expect(t, slot != nil && slot.place == .Fresh, "closed, and fresh")
	error, _ := control_settings_begin(s, {})
	testing.expect_value(t, error, nil)
	for _ in 0 ..< 4 {
		_ = connection_flush(&c, 64)
	}
	testing.expect_value(t, lifecycle_retire_closed(s), u32(0))
	testing.expect(t, slot.place == .Fresh, "no step while the transaction is open")
	control_settings_cancel(s)
	testing.expect_value(t, lifecycle_retire_closed(s), u32(1))
	testing.expect(t, slot.place == .Parked, "retired once it ended, parked for its frames")
	lifecycle_disposal_finish(&c)
	_ = test_receive_output(&c, &capture)
	testing.expect_value(t, connection_reap(&c, handle), nil)
	_ = connection_destroy(&c)
}

// After connection_abort the streams are lifecycle_abort_stream's: inline
// retirement takes no step, and the abort still ends every stream, the
// parked one included.
@(test)
h2_inline_retirement_leaves_an_aborted_connection_to_its_sweep :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	ids := [1]u32{1}
	handles := test_answered_gets(t, &c, &capture, ids[:], false)
	s := c._state
	slot := stream_map_slot(&s._streams, handles[0])
	testing.expect(t, slot != nil && slot.place == .Parked, "the stream waits for its frames, parked")
	testing.expect_value(t, connection_abort(&c), nil)
	testing.expect_value(t, lifecycle_retire_closed(s), u32(0))
	testing.expect(t, slot.place == .Parked, "no inline step after the abort")
	test_drain_lifecycle(&c, &capture, false)
	testing.expect(t, s._lifecycle.abort_done, "the abort finished")
	testing.expect_value(t, connection_reap(&c, handles[0]), nil)
	_ = connection_destroy(&c)
}
