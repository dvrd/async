package http2

import rt "base:runtime"
import "core:math/rand"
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
	limits.control_frames = 16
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

@(test)
h2_resets_recorded_together_share_one_barrier :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_lifecycle_releases_every_ended_stream_in_one_call :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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
		test_receive_frame(&wire, 1, 5, h.stream_id, []u8{0x88})
	}
	capture: Test_Receive_Capture
	fed := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(fed.error == nil)
	testing.expect_value(t, capture.header_ends, len(handles))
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

@(test)
h2_reset_without_a_barrier_slot_does_not_hold_the_output :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	tape: Test_Send_Tape
	live_fields := test_send_fields("POST", "10")
	live, lo := connection_open(&c, live_fields[:], false)
	assert(lo == nil)
	test_send_output(t, &c, &tape)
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

@(test)
h2_crossing_reset_does_not_block_the_input :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_reset_awaiting_continuation_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 0, 1, []u8{0x88})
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
	wire = {}
	test_receive_frame(&wire, 9, 4, 1, nil)
	consumed, last := crossing_feed(&c, &capture, wire.bytes[:wire.n], 50)
	testing.expect(t, consumed == wire.n && last.error == nil && capture.terminals == 0)
	_ = connection_destroy(&c)
}

@(test)
h2_reset_of_promise_parent_awaiting_continuation_leaves_the_idle_feed_quiet :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	h, e := connection_open(&c, fields[:], true)
	assert(e == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 5, 0, 1, []u8{0, 0, 0, 2, 0x82})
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

@(test)
h2_pending_reset_completes_after_the_connection_ends :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder_2: Event_Recorder
	recorder_attach(&c, &recorder_2)
	defer recorder_destroy(&recorder_2)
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

@(test)
h2_shutdown_without_barrier :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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
	resources: Resources
	testing.expect_value(t, resources_init(&resources, {}, allocator), nil)
	owned_queue_init(&q, 5, 1000, &resources)
	testing.expect_value(t, len(q._slots), OWNED_QUEUE_FIRST_SLOTS)

	lengths := [5]int{2, 2, 2, 4, 4}
	for i in 0 ..< 5 {
		chunk := owned_test_chunk(u8(i))
		testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)
		testing.expect_value(t, len(q._slots), lengths[i])
		moved := mem.check_zero_ptr(&q._first, size_of(q._first))
		testing.expectf(t, moved == (len(q._slots) > OWNED_QUEUE_FIRST_SLOTS), "chunk %v: a chunk lies in one place", i)
		if i == 1 {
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

	testing.expect_value(t, b.track.current_memory_allocated, i64(5 * size_of(Owned_Buffer)))
	for want in 1 ..< 6 {
		buffer, ok := owned_queue_take(&q)
		testing.expect(t, ok && buffer.chunk.data[0] == u8(want), "taken in order")
		owned_buffer_destroy(&buffer)
	}
	owned_queue_destroy(&q)
	resources_destroy(&resources)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(b.track.bad_free_array), 0)
}

@(test)
h2_owned_queue_refused_growth_is_a_full_queue :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	q: Owned_Queue
	resources: Resources
	testing.expect_value(t, resources_init(&resources, {}, ring_budget_allocator(&b)), nil)
	owned_queue_init(&q, 8, 1000, &resources)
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

	buffer, ok := owned_queue_take(&q)
	testing.expect(t, ok && buffer.chunk.data[0] == 0)
	owned_buffer_destroy(&buffer)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)

	b.refuse = false
	more := owned_test_chunk(3)
	testing.expect_value(t, owned_queue_submit(&q, &more), nil)
	testing.expect_value(t, len(q._slots), 4)
	for want in 1 ..< 4 {
		taken, taken_ok := owned_queue_take(&q)
		testing.expect(t, taken_ok && taken.chunk.data[0] == u8(want), "taken in order")
		owned_buffer_destroy(&taken)
	}

	owned_queue_destroy(&q)
	resources_destroy(&resources)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(b.track.bad_free_array), 0)
}

@(test)
h2_owned_queue_holds_its_first_chunks_itself :: proc(t: ^testing.T) {
	b: Ring_Budget
	mem.tracking_allocator_init(&b.track, rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&b.track)
	b.refuse = true
	resources: Resources
	testing.expect_value(t, resources_init(&resources, {}, ring_budget_allocator(&b)), nil)
	q: Owned_Queue
	owned_queue_init(&q, 4, 1000, &resources)

	for i in 0 ..< OWNED_QUEUE_FIRST_SLOTS {
		chunk := owned_test_chunk(u8(i))
		testing.expect_value(t, owned_queue_submit(&q, &chunk), nil)
	}

	third := owned_test_chunk(2)
	testing.expect_value(t, owned_queue_submit(&q, &third), HTTP2_Error.Limit_Exceeded)
	owned.destroy(&third)
	testing.expect_value(t, b.track.current_memory_allocated, i64(0))
	owned_queue_destroy(&q)
	resources_destroy(&resources)
	testing.expect(t, mem.check_zero_ptr(&q, size_of(q)))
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

	again, _, reacquired := detached_pool_headers_acquire(pool)
	testing.expect_value(t, reacquired, nil)
	testing.expect_value(t, track.current_memory_allocated, one)
	testing.expect_value(t, headers_owner_destroy(&again), nil)

	detached_pool_release(&pool)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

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
	lease, previous, admitted := owned_chunk_admit({}, &chunk, {release_frees_storage = true})
	testing.expect_value(t, admitted, nil)
	testing.expect(t, lease == {} && previous == {})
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
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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
	refusal: Test_Receive_Wire
	test_receive_frame(&refusal, 3, 0, next.stream_id, []u8{0, 0, 0, 7})
	second: Test_Receive_Capture
	received := test_receive_drive(t, &c, &second, refusal.bytes[:refusal.n])
	assert(received.error == nil)
	test_lifecycle_pump(t, &c, &second)
	testing.expect(t, second.resets == 1 && second.not_processed == 1)
	assert(connection_reap(&c, next) == nil)
	last, lo := connection_open(&c, fields[:], true)
	assert(lo == nil)
	test_send_output(t, &c, &tape)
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

	testing.expect(t, released)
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

@(test)
h2_a_stream_is_found_by_its_number_until_it_is_reaped :: proc(t: ^testing.T) {
	c: Connection
	config := test_receive_config(.Client)
	limits, _ := config.limits.?
	limits.streams, limits.control_frames = 4, 8
	config.limits = limits
	assert(connection_init(&c, config, {max_stream_capacity = 4, header_sections = 1}, context.allocator) == nil)
	defer assert(connection_destroy(&c) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	handles: [3]Stream_Handle

	assert(connection_reserve_streams(&c, len(handles)) == nil)

	for &handle in handles {
		opened: Error
		handle, opened = connection_open(&c, fields[:], true)
		assert(opened == nil)
	}

	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)

	for handle in handles {
		found, open := connection_stream_find(&c, handle.stream_id)
		testing.expect(t, open && found == handle)
	}

	assert(connection_reset(&c, handles[1], .Cancel) == nil)
	capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &capture)
	_, closed := connection_stream_find(&c, handles[1].stream_id)
	testing.expect(t, closed, "a closed stream is still known")
	assert(connection_reap(&c, handles[1]) == nil)

	for id in ([]u32{handles[1].stream_id, 0, 2, 99}) {
		_, known := connection_stream_find(&c, id)
		testing.expectf(t, !known, "stream %d", id)
	}

	_, still := connection_stream_find(&c, handles[2].stream_id)
	testing.expect(t, still, "the others stay")
	nobody: Connection
	_, any_stream := connection_stream_find(&nobody, 1)
	testing.expect(t, !any_stream)
}

@(test)
h2_abort_with_unconsumed_data :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Server, test_receive_config(.Server))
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

No_Message_Sink :: struct {
	c:         ^Connection,
	handle:    Stream_Handle,
	order:     [8]string,
	count:     int,
	committed: bool,
	reset:     Error,
}

no_message_sink :: proc(user: rawptr, event: ^Event_Payload) {
	s := cast(^No_Message_Sink)user
	name := "other"
	trailers := false

	#partial switch value in event {
	case Reset_Event:
		name = "reset"
	case Headers_Event:
		name = "headers"
		trailers = value.stream == s.handle
	case Stream_End_Event:
		name = "end"
	case Ready_Event:
		name = "ready"
	}

	if s.count < len(s.order) {
		s.order[s.count] = name
		s.count += 1
	}

	if trailers {
		s.committed = s.c._state._inbound._block._message_committed
		s.reset = connection_reset(s.c, s.handle, .Cancel)
	}
}

@(test)
h2_no_message_event_follows_a_reset :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_control_start(t, &c, &recorder, .Server, test_receive_config(.Server))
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
	sink := No_Message_Sink{ c = &c, handle = handle }
	assert(connection_sink(&c, no_message_sink, &sink) == nil)
	trailers: Test_Receive_Wire
	test_receive_frame(&trailers, 1, 5, 1, []u8{0x00, 1, 'x', 1, 'y'})
	at := 0

	for _ in 0 ..< 256 {
		result := connection_feed(&c, trailers.bytes[at:trailers.n])
		assert(result.error == nil)
		at += result.consumed
		test_receive_output(&c, &capture)

		for _ in 0 ..< 8 {
			step := connection_lifecycle(&c)
			assert(step.error == nil)
			test_receive_output(&c, &capture)

			if step.status != .Yield {
				break
			}
		}
	}

	testing.expect_value(t, at, trailers.n)
	testing.expect(t, sink.committed)
	testing.expect_value(t, sink.reset, nil)
	seen_reset := false

	for name in sink.order[:sink.count] {
		if name == "reset" {
			seen_reset = true
		}

		testing.expect(t, !(seen_reset && (name == "headers" || name == "end")), "message event delivered after Reset_Event")
	}

	testing.expect(t, seen_reset)
	_ = connection_abort(&c)
	_ = connection_destroy(&c)
}

owned_test_queue :: proc(
	queue: ^Owned_Queue,
	resources: ^Resources,
	capacity, byte_limit: int,
	scope: budget.Scope,
) {
	assert(resources_init(resources, scope, rt.heap_allocator()) == nil)
	owned_queue_init(queue, capacity, byte_limit, resources)
}

owned_test_queue_end :: proc(queue: ^Owned_Queue, resources: ^Resources) {
	owned_queue_destroy(queue)
	resources_destroy(resources)
}

@(test)
h2_owned_chunk_contract :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000, streams = 1})
	assert(e == .None)
	q: Owned_Queue
	resources: Resources
	owned_test_queue(&q, &resources, 2, 128, root)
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
	owned_test_queue_end(&q, &resources)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used.bytes, u64(96))
	testing.expect_value(t, len(buffer.chunk.data), 1)
	owned_buffer_destroy(&buffer)
	owned_buffer_destroy(&buffer)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	owned_test_queue(&q, &resources, 0, 0, root)
	empty, ee := owned.allocate(0, rt.heap_allocator())
	assert(ee == nil)
	testing.expect_value(t, owned_queue_submit(&q, &empty), HTTP2_Error.Limit_Exceeded)
	owned.destroy(&empty)
	owned_test_queue_end(&q, &resources)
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
	resources: Resources
	owned_test_queue(&q, &resources, 1, 64, b)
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
	owned_test_queue_end(&q, &resources)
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
	resources: Resources
	owned_test_queue(&q, &resources, 2, 128, root)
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
	resources_destroy(&resources)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
h2_owned_physical_owner_disposal :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000})
	assert(e == .None)
	queue := new(Owned_Queue, rt.heap_allocator())
	resources: Resources
	owned_test_queue(queue, &resources, 2, 128, root)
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
	resources_destroy(&resources)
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
	resources: Resources
	owned_test_queue(&q, &resources, 2, 1000, other_root)
	before, _ := budget.snapshot(root)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), budget.Scope_Error.Foreign_Root)
	testing.expect_value(t, raw_data(chunk.storage), pointer)
	after, _ := budget.snapshot(root)
	testing.expect_value(t, after.used, before.used)
	owned_test_queue_end(&q, &resources)
	owned_test_queue(&q, &resources, 2, 1000, b)
	assert(budget.close(b) == .None)
	testing.expect_value(t, owned_queue_submit(&q, &chunk), budget.Scope_Error.Closed)
	testing.expect_value(t, raw_data(chunk.storage), pointer)
	info, valid := budget.allocation_info(allocator, pointer)
	testing.expect(t, valid && budget.same_scope(info.scope, a))
	owned_test_queue_end(&q, &resources)
	owned_test_queue(&q, &resources, 2, 1000, root)
	whole := chunk.storage
	chunk.storage = whole[1:]
	chunk.data = chunk.storage
	testing.expect_value(t, owned_queue_submit(&q, &chunk), HTTP2_Error.Invalid_Input)
	chunk.storage = whole
	chunk.data = whole
	owned.destroy(&chunk)
	owned_test_queue_end(&q, &resources)
}

QUEUE_GRANT_WHOLE :: 3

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
h2_owned_queue_grows_only_into_a_whole_grant :: proc(t: ^testing.T) {
	for managed in ([2]bool{false, true}) {
		for mode in ([8]int{0, 1, 2, 4, 5, 6, 7, 8}) {
			root: budget.Scope

			if managed {
				error: budget.Scope_Error
				root, error = budget.create_root({bytes = 100000})
				assert(error == .None)
			}

			fault := Queue_Grant_Fault {
				mode = QUEUE_GRANT_WHOLE,
			}

			resources: Resources
			testing.expect_value(t, resources_init(&resources, root, {queue_grant_fault, &fault}), nil)
			queue: Owned_Queue
			owned_queue_init(&queue, 8, 1000, &resources)

			for i in 0 ..< OWNED_QUEUE_FIRST_SLOTS {
				chunk := owned_test_chunk(u8(i))
				testing.expect_value(t, owned_queue_submit(&queue, &chunk), nil)
			}

			fault = {
				mode = mode,
			}

			chunk := owned_test_chunk(2)
			testing.expect_value(t, owned_queue_submit(&queue, &chunk), HTTP2_Error.Limit_Exceeded)
			owned.destroy(&chunk)
			testing.expect(t, queue._count == OWNED_QUEUE_FIRST_SLOTS && !owned_queue_grown(&queue))
			testing.expect(t, raw_data(fault.actual) == nil)

			if mode != 7 {
				testing.expect_value(t, fault.frees, 1)
			}

			if raw_data(fault.actual) != nil {
				delete(fault.actual, rt.heap_allocator())
			}

			fault.mode = QUEUE_GRANT_WHOLE
			owned_test_queue_end(&queue, &resources)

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

test_receive_recorder :: proc(c: ^Connection) -> ^Event_Recorder {
	assert(c._state != nil && c._state._sink._sink == recorder_sink)
	return cast(^Event_Recorder)c._state._sink._user
}

test_receive_events :: proc(c: ^Connection, capture: ^Test_Receive_Capture) -> bool {
	progress := false
	recorder := test_receive_recorder(c)

	for {
		payload, ok := recorder_next(recorder)

		if !ok {
			break
		}

		progress = true

		switch event in payload {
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
			capture.header_fields = event.summary.fields
			capture.never_indexed = 0

			for field in event.summary.fields {
				if field.never_indexed {
					capture.never_indexed += 1
				}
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
	}

	return progress
}

Reset_Order_Pair :: struct {
	c:        [2]Connection,
	wire:     [2][dynamic]u8,
	fed:      [2]int,
	stream:   [2]Stream_Handle,
	recorder: [2]Event_Recorder,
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
		payload, ok := recorder_next(&p.recorder[k])
		if !ok {
			break
		}
		if event, is_headers := payload.(Headers_Event); is_headers {
			p.stream[k] = event.stream
		}
		_, terminal := payload.(Terminal_Event)
		assert(!terminal)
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
		recorder_attach(&p.c[k], &p.recorder[k])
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
		}
		_ = connection_destroy(&p.c[k])
		recorder_destroy(&p.recorder[k])
		delete(p.wire[k])
	}
}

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

@(test)
h2_reset_before_acknowledgement_progresses_with_a_full_queue :: proc(t: ^testing.T) {
	p := new(Reset_Order_Pair, rt.heap_allocator())
	defer free(p, rt.heap_allocator())
	reset_order_start(p, 1)
	from := len(p.wire[1])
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
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 0)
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
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_reset_no_error_after_end_stream_keeps_the_unread_message :: proc(t: ^testing.T) {
	for code in ([2]Error_Code{.No_Error, .Cancel}) {
		for ended in ([2]bool{true, false}) {
			c: Connection
			recorder: Event_Recorder
			defer recorder_destroy(&recorder)
			test_control_start(t, &c, &recorder, .Server, test_receive_config(.Server))
			wire: Test_Receive_Wire
			block: [128]u8
			n := test_receive_request(block[:])
			test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
			test_receive_frame(&wire, 0, FLAG_END_STREAM if ended else 0, 1, []u8{'a', 'b', 'c'})
			test_receive_frame(&wire, 3, 0, 1, []u8{0, 0, 0, u8(code)})
			capture := Test_Receive_Capture {
				hold_data = true,
			}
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

@(test)
h2_connection_error_after_a_graceful_goaway_sends_a_second_goaway :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	test_unproductive_server(t, &c, &recorder, &capture, 0)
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

@(test)
h2_connection_terminal_code_is_the_code_of_its_goaway :: proc(t: ^testing.T) {
	for code in ([]Error_Code{.Enhance_Your_Calm, .Protocol_Error, .No_Error}) {
		c: Connection
		assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
		recorder: Event_Recorder
		recorder_attach(&c, &recorder)
		defer recorder_destroy(&recorder)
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

@(test)
h2_send_pool_lends_a_grant_for_each_chunk_it_admits :: proc(t: ^testing.T) {
	resources: Resources
	assert(resources_init(&resources, {}, rt.heap_allocator()) == nil)
	defer resources_destroy(&resources)
	pool, created := send_pool_create(3, 1000, &resources)
	assert(created == nil)
	lifetime, opened := stream_lifetime_create(&resources)
	assert(opened == nil)
	full, open: Owned_Queue
	owned_queue_init(&full, 2, 1000, &resources)
	owned_queue_init(&open, 4, 1000, &resources)
	chunk: owned.Chunk

	for held in 1 ..= 2 {
		chunk, _ = owned.allocate(10, rt.heap_allocator())
		testing.expect_value(t, send_pool_submit(pool, &full, &chunk, lifetime, {}), nil)
		chunks, bytes := send_pool_held(pool)
		testing.expect(t, chunks == held && bytes == 10 * held)
	}

	chunk, _ = owned.allocate(10, rt.heap_allocator())
	refused := send_pool_submit(pool, &full, &chunk, lifetime, {})
	chunks, bytes := send_pool_held(pool)
	testing.expect_value(t, refused, HTTP2_Error.Limit_Exceeded)
	testing.expect(t, chunks == 2 && bytes == 20, "a chunk the queue refused holds nothing")
	testing.expect(t, owned.valid(&chunk), "a refused chunk stays with its caller")

	testing.expect_value(t, send_pool_submit(pool, &open, &chunk, lifetime, {}), nil)
	chunk, _ = owned.allocate(10, rt.heap_allocator())
	refused = send_pool_submit(pool, &open, &chunk, lifetime, {})
	chunks, bytes = send_pool_held(pool)
	testing.expect_value(t, refused, HTTP2_Error.Limit_Exceeded)
	testing.expect(t, chunks == 3 && bytes == 30, "the pool lends no more than its chunks")
	owned.destroy(&chunk)

	owned_queue_destroy(&full)
	owned_queue_destroy(&open)
	chunks, bytes = send_pool_held(pool)
	testing.expect(t, chunks == 0 && bytes == 0)
	stream_lifetime_release(&lifetime)
	send_pool_release(&pool)
}

@(test)
h2_send_pool_held_follows_the_pool :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	defer recorder_destroy(&recorder)
	stream := test_gather_start(t, &c, &recorder, 40000, rt.heap_allocator())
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

@(test)
h2_lifecycle_sweep_walks_only_closed_streams :: proc(t: ^testing.T) {
	OPEN :: 40
	c: Connection
	capture: Test_Receive_Capture
	limits := DEFAULT_LIMITS
	limits.streams = OPEN
	config := Config{role = .Server, limits = limits, initial_stream_capacity = OPEN}
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_lifecycle_counts_streams_awaiting_their_reap_without_visiting_them :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Client), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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
	testing.expect(t, !s._send.wake, "a stream that waits for its reap does not wake the output")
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

@(test)
h2_cleanly_ended_streams_retire_in_the_flush_that_ends_them :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	ids := [3]u32{1, 3, 5}
	for id in ids {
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

@(test)
h2_receipts_wait_for_the_rest_of_a_final_data_frame :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	capture.hold_data = true
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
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
	for _ in 0 ..< 4096 {
		step := connection_feed(&c, wire.bytes[consumed:wire.n], 1)
		assert(step.error == nil)
		consumed += step.consumed
		state, _ := stream_map_get(&c._state._streams, handle)
		if state.state == .Closed && lifecycle_parser_uses(c._state, handle) {
			break
		}
	}
	info, _ := stream_map_get(&c._state._streams, handle)
	testing.expect_value(t, info.state, Stream_State.Closed)
	testing.expect(t, lifecycle_parser_uses(c._state, handle), "the parser is inside the frame")
	runtime := receive_runtime(c._state, handle)
	testing.expect_value(t, runtime._receive_buffer._bytes, 0)
	for _ in 0 ..< 4 {
		_ = connection_lifecycle(&c)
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

@(test)
h2_inline_retirement_visits_each_stream_once :: proc(t: ^testing.T) {
	c: Connection
	config := crossing_config(.Server)
	limits := config.limits.?
	limits.body_chunks = 8
	config.limits = limits
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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
		capture.output_n = 0
		_ = test_receive_output(c, capture)
	}
}

test_places :: proc(c: ^Connection) -> [Stream_Place]int {
	registry := &c._state._streams
	places: [Stream_Place]int
	for index in registry._index[:registry._occupied] {
		places[registry._slots[index].place] += 1
	}
	return places
}

@(test)
h2_inline_retirement_leaves_what_the_disposal_cannot_take_fresh :: proc(t: ^testing.T) {
	COUNT :: 96
	c: Connection
	config := crossing_config(.Server)
	limits := config.limits.?
	limits.streams = COUNT
	limits.header_fields, limits.header_list_bytes = 8, 4096
	config.limits = limits
	config.initial_stream_capacity = COUNT
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	test_fresh_streams(t, &c, &capture, COUNT)
	testing.expect_value(t, test_places(&c)[.Fresh], COUNT)
	assert(connection_flush(&c, 64).error == nil)
	first := test_places(&c)
	testing.expectf(t, first[.Fresh] > 0 && first[.Fresh] < COUNT, "%d of %d stay fresh", first[.Fresh], COUNT)
	testing.expect_value(t, first[.Parked] + first[.Settled], COUNT - first[.Fresh])
	testing.expect_value(t, first[.Sweep], 0)
	for fresh := first[.Fresh]; fresh > 0; {
		life := connection_lifecycle(&c, 64)
		assert(life.error == nil)
		left := test_places(&c)[.Fresh]
		assert(left < fresh, "a turn that takes no ended stream")
		testing.expect(t, left == 0 || life.status == .Yield, "ended streams are left and nobody asks for another turn")
		fresh = left
	}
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

@(test)
h2_an_abort_ends_a_fresh_stream :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_shutdown_completes_with_only_settled_streams :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_shutdown_waits_for_a_parked_streams_retirement :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_shutdown_completes_with_settled_parked_and_swept_streams :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
	capture: Test_Receive_Capture
	settled := [2]u32{1, 3}
	first := test_answered_gets(t, &c, &capture, settled[:], true)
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

@(test)
h2_inline_retirement_waits_for_a_settings_transaction :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_inline_retirement_leaves_an_aborted_connection_to_its_sweep :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, crossing_config(.Server), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	defer recorder_destroy(&recorder)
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

@(test)
h2_lifetime_pairs_come_from_a_block_pool_and_go_back_at_the_last_release :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	a := mem.tracking_allocator(&track)
	region, carved := mem.alloc_bytes(2 * LIFETIME_PAIR_BYTES, budget.BLOCK_ALIGNMENT, a)
	assert(carved == nil)
	pairs: budget.Block_Pool
	testing.expect_value(
		t,
		budget.block_pool_init_fixed(&pairs, region, LIFETIME_PAIR_BYTES, 2, nil),
		budget.Allocator_Error.None,
	)
	resources: Resources
	assert(resources_init(&resources, {}, a) == nil)
	allocated := track.current_memory_allocated

	first, first_witness, first_error := stream_lifetime_create_tracked(&resources, false, &pairs)
	testing.expect_value(t, first_error, nil)
	second, second_witness, second_error := stream_lifetime_create_tracked(&resources, false, &pairs)
	testing.expect_value(t, second_error, nil)
	testing.expect_value(t, track.current_memory_allocated, allocated)
	testing.expect_value(t, budget.block_pool_out(&pairs), 2)
	pair := container_of(first, Lifetime_Pair, "lifetime")
	testing.expect(t, &pair.retirement == first_witness, "the cell and its witness are one pair")

	_, _, refused := stream_lifetime_create_tracked(&resources, false, &pairs)
	testing.expect_value(t, refused, Error(HTTP2_Error.Limit_Exceeded))

	lent, retained := stream_lifetime_retain(second)
	testing.expect_value(t, retained, nil)
	stream_lifetime_release(&first)
	testing.expect_value(t, budget.block_pool_out(&pairs), 2)
	stream_retirement_release(&first_witness)
	testing.expect_value(t, budget.block_pool_out(&pairs), 1)

	again, again_witness, again_error := stream_lifetime_create_tracked(&resources, false, &pairs)
	testing.expect_value(t, again_error, nil)
	testing.expect(t, again == &pair.lifetime, "the pair given back is lent again")
	testing.expect(t, !stream_retirement_retired(again_witness), "a fresh witness")
	stream_lifetime_release(&again)
	stream_retirement_release(&again_witness)

	stream_lifetime_release(&second)
	stream_retirement_release(&second_witness)
	testing.expect_value(t, budget.block_pool_out(&pairs), 1)
	stream_lifetime_release(&lent)
	testing.expect_value(t, budget.block_pool_out(&pairs), 0)
	budget.block_pool_destroy(&pairs)
	mem.free_bytes(region, a)
	resources_destroy(&resources)
	testing.expect_value(t, track.current_memory_allocated, 0)
}

@(test)
h2_lifetime_pool_on_its_own_takes_pairs_as_it_needs_them_and_outlives_its_connection :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	a := mem.tracking_allocator(&track)
	resources: Resources
	assert(resources_init(&resources, {}, a) == nil)
	pool, created := lifetime_pool_create({}, a)
	testing.expect_value(t, created, nil)
	testing.expect_value(t, len(track.allocation_map), 1)
	cells: [LIFETIME_SPARE_PAIRS + 1]^Stream_Lifetime
	witnesses: [LIFETIME_SPARE_PAIRS + 1]^Stream_Retirement
	for i in 0 ..< len(cells) {
		error: Error
		cells[i], witnesses[i], error = stream_lifetime_create_tracked(
			&resources,
			false,
			&pool._own,
			pool,
		)
		testing.expect_value(t, error, nil)
	}
	testing.expect_value(t, lifetime_pool_taken(pool), len(cells))
	held := pool
	lifetime_pool_release(&pool)
	testing.expect(t, pool == nil, "the connection's reference is gone")
	for i in 0 ..< len(cells) {
		stream_lifetime_release(&cells[i])
		stream_retirement_release(&witnesses[i])
		if i == len(cells) - 2 {
			testing.expect_value(t, lifetime_pool_taken(held), 1)
			testing.expect_value(t, held._own.spares, LIFETIME_SPARE_PAIRS)
		}
	}
	resources_destroy(&resources)
	testing.expect_value(t, track.current_memory_allocated, 0)
}

barrier_connection :: proc(t: ^testing.T, c: ^Connection, recorder: ^Event_Recorder, requests, pings: int) -> [4]Stream_Handle {
	limits := DEFAULT_LIMITS
	limits.pending_pings, limits.pending_settings = pings, 1
	assert(connection_init(c, {role = .Server, limits = limits, initial_stream_capacity = 8}, {}, rt.heap_allocator()) == nil)
	recorder_attach(c, recorder)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	for i in 0 ..< requests {
		test_receive_frame(&wire, 1, FLAG_END_HEADERS, u32(2 * i + 1), []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	}
	assert(test_receive_drive(t, c, &capture, wire.bytes[:wire.n], 64).error == nil)
	handles: [4]Stream_Handle
	for i in 0 ..< requests {
		found: bool
		handles[i], found = stream_map_find(&c._state._streams, u32(2 * i + 1))
		assert(found)
	}
	_, settings := connection_submit_settings(c, nil)
	assert(settings == nil)
	_ = test_receive_output(c, &capture)
	return handles
}

barrier_connection_end :: proc(c: ^Connection, recorder: ^Event_Recorder) {
	_ = connection_abort(c)
	for _ in 0 ..< 64 do _ = connection_lifecycle(c, 1000)
	assert(connection_destroy(c) == nil)
	recorder_destroy(recorder)
}

@(test)
h2_a_round_goes_past_a_stream_that_waits :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	handles := barrier_connection(t, &c, &recorder, 2, 1)
	defer barrier_connection_end(&c, &recorder)
	_, ping := connection_submit_ping(&c)
	assert(ping == nil)
	_ = test_receive_output(&c, &capture)

	for handle in handles[:2] {
		assert(connection_reset(&c, handle, .Cancel) == nil)
		result := connection_lifecycle(&c, 64)
		testing.expect_value(t, result.error, nil)
		testing.expect_value(t, result.status, Status.Backpressure)
		testing.expect_value(t, result.reason, Backpressure_Reason.Control)
		_ = test_receive_output(&c, &capture)
		testing.expect_value(t, test_lifecycle_frames(&capture, 3, handle.stream_id), 1)
	}
}

@(test)
h2_a_round_that_moves_nothing_reports_no_work :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	handles := barrier_connection(t, &c, &recorder, 3, 1)
	defer barrier_connection_end(&c, &recorder)

	#reverse for handle in handles[:3] {
		assert(connection_reset(&c, handle, .Cancel) == nil)
		for _ in 0 ..< 16 {
			if connection_lifecycle(&c, 64).status != .Yield do break
		}
		_ = test_receive_output(&c, &capture)
	}

	testing.expect(t, receive_runtime(c._state, handles[2])._lifecycle.reset.barrier_queued, "the first reset has the slot")
	testing.expect(t, !receive_runtime(c._state, handles[0])._lifecycle.reset.barrier_queued, "the last one waits")

	for _ in 0 ..< 3 {
		c._state._send.wake = false
		life := connection_lifecycle(&c, 64)
		testing.expect_value(t, life.status, Status.Backpressure)
		testing.expect_value(t, life.work_used, u32(0))
		testing.expect(t, !c._state._send.wake, "nothing moved, nothing to send")
		fed := connection_feed(&c, nil, 64)
		testing.expect_value(t, fed.status, Status.Backpressure)
		testing.expect_value(t, fed.reason, Backpressure_Reason.Control)
		testing.expect_value(t, fed.work_used, u32(0))
	}
}

@(test)
h2_a_round_takes_what_an_event_started :: proc(t: ^testing.T) {
	Host :: struct {
		c:    ^Connection,
		next: Stream_Handle,
	}
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	handles := barrier_connection(t, &c, &recorder, 2, 1)
	defer barrier_connection_end(&c, &recorder)
	_, ping := connection_submit_ping(&c)
	assert(ping == nil)
	_ = test_receive_output(&c, &capture)
	host := Host{ &c, handles[1] }
	assert(connection_sink(&c, proc(user: rawptr, event: ^Event_Payload) {
		host := cast(^Host)user
		if reset, ok := event.(Reset_Event); ok && reset.stream != host.next {
			assert(connection_reset(host.c, host.next, .Cancel) == nil)
		}
	}, &host) == nil)

	assert(connection_reset(&c, handles[0], .Cancel) == nil)
	first := connection_lifecycle(&c, 64)
	testing.expect_value(t, first.status, Status.Backpressure)
	_ = test_receive_output(&c, &capture)
	testing.expect_value(t, test_lifecycle_frames(&capture, 3, handles[1].stream_id), 1)
	testing.expect_value(t, connection_lifecycle(&c, 64).work_used, u32(0))
}

@(test)
h2_a_released_hold_is_work :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	handles := barrier_connection(t, &c, &recorder, 1, 1)
	defer barrier_connection_end(&c, &recorder)
	_, ping := connection_submit_ping(&c)
	assert(ping == nil)
	_ = test_receive_output(&c, &capture)
	assert(connection_reset(&c, handles[0], .Cancel) == nil)
	submission := &c._state._output._submission
	testing.expect_value(t, submission._mandatory_holds, 1)
	testing.expect(t, connection_frame_refused(&c), "a reset on its way holds other frames back")

	for _ in 0 ..< 32 {
		held := submission._mandatory_holds
		result := connection_lifecycle(&c, 1)
		_ = test_receive_output(&c, &capture)
		if submission._mandatory_holds < held {
			testing.expect_value(t, result.work_used, u32(1))
			break
		}
	}

	testing.expect_value(t, submission._mandatory_holds, 0)
	testing.expect(t, !receive_runtime(c._state, handles[0])._lifecycle.reset.barrier_queued, "without a barrier")
	testing.expect(t, !connection_frame_refused(&c), "frames are taken again")
}

barrier_connection_owed :: proc(t: ^testing.T, c: ^Connection, recorder: ^Event_Recorder, requests: int) -> ([4]Stream_Handle, Ping_Token) {
	handles := barrier_connection(t, c, recorder, requests, 1)
	owed, ping := connection_submit_ping(c)
	assert(ping == nil)
	capture: Test_Receive_Capture
	_ = test_receive_output(c, &capture)
	return handles, owed
}

barrier_answer :: proc(t: ^testing.T, c: ^Connection, stream: Stream_Handle, capture: ^Test_Receive_Capture, loc := #caller_location) {
	testing.expect(t, !connection_frame_refused(c), "frames are taken while the client owes its acknowledgements", loc = loc)
	fields := [1]hpack.Field{{":status", "200", false}}
	testing.expect_value(t, connection_send_headers(c, stream, fields[:], true), nil, loc = loc)
	capture.output_n = 0
	_ = test_receive_output(c, capture)
	testing.expect_value(t, test_lifecycle_frames(capture, 1, stream.stream_id), 1, loc = loc)
}

@(test)
h2_a_shutdown_that_waits_for_a_barrier_slot_holds_nothing_back :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	handles, owed := barrier_connection_owed(t, &c, &recorder, 2)
	defer barrier_connection_end(&c, &recorder)
	submission := &c._state._output._submission
	assert(connection_shutdown_begin(&c) == nil)
	testing.expect(t, connection_frame_refused(&c), "the GOAWAY goes first")
	released := u32(0)

	for submission._mandatory_holds > 0 && released < 8 {
		result := connection_lifecycle(&c, 1)
		testing.expect_value(t, result.work_used, u32(1))
		released += 1
	}

	_ = test_receive_output(&c, &capture)
	testing.expect_value(t, submission._mandatory_holds, 0)
	testing.expect_value(t, test_lifecycle_frames(&capture, 7), 1)
	testing.expect_value(t, test_lifecycle_frames(&capture, 6), 0)
	waiting := connection_lifecycle(&c, 64)
	testing.expect_value(t, waiting.status, Status.Backpressure)
	testing.expect_value(t, waiting.reason, Backpressure_Reason.Control)
	testing.expect_value(t, waiting.work_used, u32(0))
	barrier_answer(t, &c, handles[0], &capture)

	assert(connection_reset(&c, handles[1], .Cancel) == nil)
	for _ in 0 ..< 8 do _ = connection_lifecycle(&c, 64)
	_ = test_receive_output(&c, &capture)
	testing.expect_value(t, test_lifecycle_frames(&capture, 3, handles[1].stream_id), 1)

	stats, _ := connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Barrier)
	assert(test_ping_ack(t, &c, owed.opaque) == 1)
	for _ in 0 ..< 8 do _ = connection_lifecycle(&c, 64)
	stats, _ = connection_shutdown_status(&c)
	testing.expect_value(t, stats.phase, Shutdown_Phase.Final)
}

@(test)
h2_an_abort_ends_the_hold_of_a_shutdown :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	_ = barrier_connection(t, &c, &recorder, 0, 1)
	defer barrier_connection_end(&c, &recorder)
	assert(connection_shutdown_begin(&c) == nil)
	testing.expect_value(t, c._state._output._submission._mandatory_holds, 1)
	assert(connection_abort(&c) == nil)
	testing.expect_value(t, c._state._output._submission._mandatory_holds, 0)
}

@(test)
h2_an_upload_reset_halfway_holds_no_answer_back :: proc(t: ^testing.T) {
	for part in Upload_Part do upload_reset_halfway(t, part)
}

Upload_Part :: enum {
	Half_A_Frame,
	Half_A_Trailer_Block,
}

upload_reset_halfway :: proc(t: ^testing.T, part: Upload_Part) {
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	handles, _ := barrier_connection_owed(t, &c, &recorder, 2)
	defer barrier_connection_end(&c, &recorder)
	wire: Test_Receive_Wire
	body: [100]u8

	switch part {
	case .Half_A_Frame:
		test_receive_frame(&wire, 0, 0, handles[0].stream_id, body[:])
		wire.n -= 50
	case .Half_A_Trailer_Block:
		test_receive_frame(&wire, 1, FLAG_END_STREAM, handles[0].stream_id, {0, 1, 'x', 1, 'y'})
	}

	fed := connection_feed(&c, wire.bytes[:wire.n], 1000)
	assert(fed.error == nil && fed.consumed == wire.n)

	assert(connection_reset(&c, handles[0], .Cancel) == nil)
	for _ in 0 ..< 8 do _ = connection_lifecycle(&c, 64)
	_ = test_receive_output(&c, &capture)
	testing.expect_value(t, test_lifecycle_frames(&capture, 3, handles[0].stream_id), 1)
	testing.expectf(t, c._state._output._submission._mandatory_holds == 0, "%v: a hold is left", part)
	barrier_answer(t, &c, handles[1], &capture)
}

@(test)
h2_a_faulty_frame_waits_for_room_for_its_reset :: proc(t: ^testing.T) {
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	_ = barrier_connection(t, &c, &recorder, 1, 1)
	defer barrier_connection_end(&c, &recorder)
	payload: [8]u8
	for control_enqueue_state(c._state, { length = 8, kind = .Ping }, payload[:]) == nil {}
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, 1, []u8{ 0, 0, 0, 0 })
	faulty := wire.n
	test_receive_frame(&wire, 6, 0, 0, payload[:])

	fed := connection_feed(&c, wire.bytes[:wire.n], 1000)
	testing.expect_value(t, fed.status, Status.Backpressure)
	testing.expect_value(t, fed.reason, Backpressure_Reason.Control)
	testing.expect_value(t, fed.consumed, faulty)
	_ = test_receive_output(&c, &capture)
	rest := wire.bytes[faulty:wire.n]

	for _ in 0 ..< 4 {
		fed = connection_feed(&c, rest, 1000)
		testing.expect_value(t, fed.error, nil)
		rest = rest[fed.consumed:]
		_ = test_receive_output(&c, &capture)
	}

	testing.expect_value(t, len(rest), 0)
	testing.expect_value(t, test_lifecycle_frames(&capture, 3, 1), 1)
}

@(test)
h2_a_faulty_frame_does_not_wait_for_a_barrier_slot :: proc(t: ^testing.T) {
	for work in ([2]u32{ 1, 64 }) {
		faulty_frame_before_acknowledgements(t, work)
	}
}

faulty_frame_before_acknowledgements :: proc(t: ^testing.T, work: u32) {
	c: Connection
	recorder: Event_Recorder
	capture: Test_Receive_Capture
	_ = barrier_connection(t, &c, &recorder, 1, 1)
	defer barrier_connection_end(&c, &recorder)
	token, ping := connection_submit_ping(&c)
	assert(ping == nil)
	_ = test_receive_output(&c, &capture)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, 1, []u8{0, 0, 0, 0})
	test_receive_frame(&wire, 6, FLAG_ACK, 0, token.opaque[:])
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	at := 0

	for _ in 0 ..< 200 {
		fed := connection_feed(&c, wire.bytes[at:wire.n], 1)
		assert(fed.error == nil)
		at += fed.consumed
		_ = connection_lifecycle(&c, work)
		_ = test_receive_output(&c, &capture)
	}

	testing.expect_value(t, at, wire.n)
	testing.expect_value(t, test_lifecycle_frames(&capture, 3, 1), 1)
}

ROUND_SEED :: 0x5eed_0f_0ff1ce
ROUND_SCRIPTS :: 1500
ROUND_STEPS :: 80
ROUND_TURNS :: 1000

Round_Peer :: struct {
	c:         Connection,
	generator: rt.Random_Generator,
	input:     [dynamic]u8,
	fed:       int,
	output:    [dynamic]u8,
	acks:      [dynamic]u8,
	last_id:   u32,
	live:      [dynamic]Stream_Handle,
	reap:      [dynamic]Stream_Handle,
	unread:    [dynamic]Stream_Handle,
	bodies:    [dynamic]Stream_Handle,
	failed:    bool,
}

round_sink :: proc(user: rawptr, event: ^Event_Payload) {
	p := cast(^Round_Peer)user

	#partial switch value in event {
	case Headers_Event:
		append(&p.live, value.stream)
		append(&p.reap, value.stream)
	case Data_Event:
		append(&p.unread, value.stream)
	case Terminal_Event:
		p.failed = true
	}
}

round_pick :: proc(p: ^Round_Peer, n: int) -> int {
	return int(rand.uint32(p.generator) % u32(n))
}

round_send :: proc(p: ^Round_Peer, kind, flags: u8, id: u32, payload: []u8) {
	append(&p.input, 0, 0, u8(len(payload)), kind, flags, 0, 0, u8(id >> 8), u8(id))
	append(&p.input, ..payload)
}

round_read :: proc(p: ^Round_Peer, pieces: int) {
	for _ in 0 ..< pieces {
		view, ok := connection_output_front(&p.c)
		if !ok do break
		append(&p.output, ..view.bytes)
		assert(connection_output_advance(&p.c, view.token, len(view.bytes)) == nil)
	}

	for len(p.output) >= 9 {
		size := int(p.output[1]) << 8 | int(p.output[2])
		if len(p.output) < 9 + size do break
		kind, flags, body := p.output[3], p.output[4], p.output[9:][:size]

		switch {
		case kind == 0 && size > 0:
			append(&p.acks, 0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, u8(size))
			append(&p.acks, 0, 0, 4, 8, 0, 0, 0, p.output[7], p.output[8], 0, 0, 0, u8(size))
		case (kind == 4 || kind == 6) && flags & FLAG_ACK == 0:
			append(&p.acks, 0, 0, u8(size if kind == 6 else 0), kind, FLAG_ACK, 0, 0, 0, 0)
			if kind == 6 do append(&p.acks, ..body)
		}

		remove_range(&p.output, 0, 9 + size)
	}
}

round_acknowledge :: proc(p: ^Round_Peer, all: bool) {
	n := len(p.acks)
	if n > 0 && !all {
		n = 9 + int(p.acks[2])
	}
	append(&p.input, ..p.acks[:n])
	remove_range(&p.acks, 0, n)
}

round_answer :: proc(p: ^Round_Peer, at: int, reset: bool) {
	stream := p.live[at]
	if reset {
		if connection_reset(&p.c, stream, .Cancel) == nil {
			unordered_remove(&p.live, at)
		}
		return
	}
	fields := [1]hpack.Field{{":status", "200", false}}
	refused := connection_frame_refused(&p.c)
	body := round_pick(p, 2) == 0
	error := connection_send_headers(&p.c, stream, fields[:], !body)
	if refused {
		assert(error != nil, "the engine takes a frame it said it refuses")
		return
	}
	assert(error != HTTP2_Error.Limit_Exceeded, "the engine refuses a frame it said it takes")
	unordered_remove(&p.live, at)
	if body && error == nil {
		append(&p.bodies, stream)
	}
}

round_body :: proc(p: ^Round_Peer, at: int, end: bool) {
	stream := p.bodies[at]
	chunk, _ := owned.copy_bounded(make([]u8, 1 + round_pick(p, 60), context.temp_allocator), 60, rt.heap_allocator())
	error := connection_send_data(&p.c, stream, &chunk, end)
	if error != nil do owned.destroy(&chunk)
	if end && error == nil || error != nil && error != HTTP2_Error.Limit_Exceeded {
		unordered_remove(&p.bodies, at)
	}
}

round_step :: proc(p: ^Round_Peer) {
	switch round_pick(p, 15) {
	case 0, 1, 2:
		p.last_id += 2 if p.last_id > 0 else 1
		flags := FLAG_END_HEADERS | (FLAG_END_STREAM if round_pick(p, 2) == 0 else 0)
		round_send(p, 1, flags, p.last_id, {0x83, 0x87, 0x84, 0x01, 1, 'h'})
	case 3:
		if len(p.live) > 0 {
			stream := p.live[round_pick(p, len(p.live))]
			info, open := stream_map_get(&p.c._state._streams, stream)
			if open && info.state == .Open && p.fed == len(p.input) {
				round_send(p, 0, FLAG_END_STREAM if round_pick(p, 2) == 0 else 0, stream.stream_id, {1, 2, 3, 4, 5, 6})
			}
		}
	case 4:
		if len(p.live) > 0 {
			round_send(p, 8, 0, p.live[round_pick(p, len(p.live))].stream_id, {0, 0, 0, 0})
		}
	case 5:
		if len(p.live) > 0 {
			round_send(p, 3, 0, p.live[round_pick(p, len(p.live))].stream_id, {0, 0, 0, 8})
		}
	case 6:
		round_send(p, 6, 0, 0, {1, 2, 3, 4, 5, 6, 7, 8})
	case 7:
		round_read(p, 1 + round_pick(p, 6))
	case 8:
		round_acknowledge(p, round_pick(p, 2) == 0)
	case 9, 10:
		if len(p.live) > 0 {
			round_answer(p, round_pick(p, len(p.live)), round_pick(p, 2) == 0)
		}
	case 11:
		if len(p.unread) > 0 {
			_ = connection_read_drop(&p.c, pop(&p.unread))
		}
	case 12, 13:
		if len(p.bodies) > 0 {
			round_body(p, round_pick(p, len(p.bodies)), round_pick(p, 3) == 0)
		}
	case 14:
		if round_pick(p, 8) == 0 do _ = connection_shutdown_begin(&p.c, barrier = round_pick(p, 4) > 0)
	}
}

round_turn :: proc(p: ^Round_Peer, arrived: int) -> string {
	WORK :: [3]u32{1, 7, 64}
	works := WORK
	work := works[round_pick(p, len(works))]
	_ = connection_unproductive_refill(&p.c, 1000)

	for _ in 0 ..< ROUND_TURNS {
		before, _ := connection_output_status(&p.c)
		fed := connection_feed(&p.c, p.input[p.fed:arrived], work)
		p.fed += fed.consumed
		flushed := connection_flush(&p.c, work)
		life := connection_lifecycle(&p.c, work)
		again := fed.consumed > 0 || fed.status == .Yield && fed.work_used > 0
		again ||= flushed.status == .Yield || life.status == .Yield
		again ||= fed.status == .Backpressure && fed.reason == .Metadata && connection_refuse_growth(&p.c)

		for i := 0; i < len(p.reap); {
			if connection_reap(&p.c, p.reap[i]) == nil {
				unordered_remove(&p.reap, i)
				again = true
				continue
			}
			i += 1
		}

		after, _ := connection_output_status(&p.c)
		if again || after.count != before.count || after.queued != before.queued {
			continue
		}
		if connection_frame_refused(&p.c) && after.count == 0 {
			return "frames are refused with nothing to write"
		}
		if connection_lifecycle(&p.c, 1000).work_used > u32(p.c._state._streams._off_sweep) {
			return "the engine waits with work left"
		}
		return ""
	}

	return "the engine asks for another turn without end"
}

round_script :: proc(t: ^testing.T, p: ^Round_Peer, script: int) -> bool {
	limits := DEFAULT_LIMITS
	limits.streams, limits.reserved_streams = 8, 0
	limits.control_frames = 3 + round_pick(p, 6)
	limits.data_frame_min_bytes = 1
	limits.pending_settings, limits.pending_pings = 1 + round_pick(p, 2), 1 + round_pick(p, 2)
	assert(connection_init(&p.c, {role = .Server, limits = limits, initial_stream_capacity = 16}, {}, rt.heap_allocator()) == nil)
	defer {
		_ = connection_abort(&p.c)
		for _ in 0 ..< 64 do _ = connection_lifecycle(&p.c, 1000)
		assert(connection_destroy(&p.c) == nil)
	}
	assert(connection_sink(&p.c, round_sink, p) == nil)
	append(&p.input, CLIENT_PREFACE)
	round_send(p, 4, 0, 0, {0, 4, 0, 0, 0, 40})

	for step in 0 ..< ROUND_STEPS {
		round_step(p)
		left := len(p.input) - p.fed
		arrived := p.fed + (left if round_pick(p, 3) > 0 else round_pick(p, left + 1))
		if wrong := round_turn(p, arrived); !testing.expectf(t, wrong == "", "script %d, step %d: %s", script, step, wrong) {
			return false
		}
		if !testing.expectf(t, !p.failed, "script %d: the connection failed at step %d: %v", script, step, p.c._state._inbound._terminal) {
			return false
		}
	}

	for _ in 0 ..< 64 {
		for i := len(p.bodies) - 1; i >= 0; i -= 1 do round_body(p, i, true)
		for stream in p.reap {
			info, open := stream_map_get(&p.c._state._streams, stream)
			sent, _ := connection_stream_output(&p.c, stream)
			if open && info.state != .Closed && sent.chunks == 0 && !sent.end do _ = connection_reset(&p.c, stream, .No_Error)
		}
		for len(p.unread) > 0 do _ = connection_read_drop(&p.c, pop(&p.unread))
		round_read(p, 1000)
		round_acknowledge(p, true)
		if wrong := round_turn(p, len(p.input)); !testing.expectf(t, wrong == "", "script %d, at the end: %s", script, wrong) {
			return false
		}
	}

	s := p.c._state
	phase := s._lifecycle.shutdown.phase
	return testing.expectf(
		t,
		!p.failed && s._streams._occupied == 0 && s._lifecycle.pending_commands == 0 &&
		s._output._submission._mandatory_holds == 0 && (phase == .None || phase == .Complete),
		"script %d: %d streams, %d commands, %d holds and the shutdown at %v are left once the peer has read and acknowledged everything",
		script,
		s._streams._occupied,
		s._lifecycle.pending_commands,
		s._output._submission._mandatory_holds,
		phase,
	)
}

@(test)
h2_every_round_ends_and_leaves_nothing_behind :: proc(t: ^testing.T) {
	state := rand.create(ROUND_SEED)
	heap := rt.heap_allocator()

	for script in 0 ..< ROUND_SCRIPTS {
		p := new(Round_Peer, heap)
		p.generator = rand.default_random_generator(&state)
		p.input.allocator, p.output.allocator, p.acks.allocator = heap, heap, heap
		p.live.allocator, p.reap.allocator = heap, heap
		p.unread.allocator, p.bodies.allocator = heap, heap
		held := round_script(t, p, script)
		delete(p.input)
		delete(p.output)
		delete(p.acks)
		delete(p.live)
		delete(p.reap)
		delete(p.unread)
		delete(p.bodies)
		free(p, heap)
		if !held do return
	}
}
