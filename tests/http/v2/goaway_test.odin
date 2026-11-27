package http2

import rt "base:runtime"
import "core:testing"

@(test)
h2_goaway_state :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	old, oe := connection_submit_ping(&c)
	assert(oe.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	assert(connection_shutdown_begin(&c).kind == .None && connection_shutdown_begin(&c).kind == .None)
	fields := test_send_fields()
	_, denied := connection_open(&c, fields[:], true)
	testing.expect_value(t, denied.kind, Error_Kind.Closed)
	capture: Test_Receive_Capture

	for _ in 0 ..< 8 {
		step := connection_lifecycle(&c, 1)
		assert(step.error.kind == .None && step.work_used <= 1)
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
	assert(connection_destroy(&c).kind == .None)

	// GOAWAY yields one factual outcome per newly excluded live local stream.
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	first, fe := connection_open(&c, fields[:], true)
	assert(fe.kind == .None)
	test_send_output(t, &c, &tape)
	second, se := connection_open(&c, fields[:], true)
	assert(se.kind == .None)
	test_send_output(t, &c, &tape)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef})
	outcomes: Test_Receive_Capture
	received := test_receive_drive(t, &c, &outcomes, wire.bytes[:wire.n])
	assert(received.error.kind == .None)
	test_lifecycle_pump(t, &c, &outcomes)
	testing.expect(t, outcomes.not_processed == 1 && outcomes.resets == 0)
	assert(connection_reap(&c, second).kind == .None)
	duplicate := test_receive_drive(t, &c, &outcomes, wire.bytes[:wire.n])
	assert(duplicate.error.kind == .None)
	test_lifecycle_pump(t, &c, &outcomes)
	testing.expect_value(t, outcomes.not_processed, 1)
	wire = {}
	test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, 0, 0, 0, 0, 0})
	lower := test_receive_drive(t, &c, &outcomes, wire.bytes[:wire.n])
	assert(lower.error.kind == .None)
	test_lifecycle_pump(t, &c, &outcomes)
	testing.expect_value(t, outcomes.not_processed, 2)
	assert(connection_reap(&c, first).kind == .None && connection_destroy(&c).kind == .None)
}

// Without the barrier the shutdown sends one GOAWAY with the last stream
// processed and no PING, and completes without any answer from the peer.
@(test)
h2_shutdown_without_barrier :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	defer connection_destroy(&c)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	assert(connection_shutdown_begin(&c, barrier = false).kind == .None)
	fields := test_send_fields()
	_, denied := connection_open(&c, fields[:], true)
	testing.expect_value(t, denied.kind, Error_Kind.Closed)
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
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	defer connection_destroy(&c)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	fields := test_send_fields()
	_, opened := connection_open(&c, fields[:], true)
	assert(opened.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	assert(connection_shutdown_begin(&c).kind == .None)
	capture: Test_Receive_Capture

	for _ in 0 ..< 8 {
		_ = connection_lifecycle(&c, 8)
		_ = test_receive_output(&c, &capture)
	}

	before, _ := connection_shutdown_status(&c)
	assert(before.phase == .Final)
	idle := connection_feed(&c, nil, 32768)
	testing.expect(t, idle.error.kind == .None && idle.status == .Need_Input)
	testing.expect(t, idle.work_used < 32, "idle peer-checkpoint wait repeatedly rescanned the lifecycle quota")
	after, _ := connection_shutdown_status(&c)
	testing.expect_value(t, after, before)
}
