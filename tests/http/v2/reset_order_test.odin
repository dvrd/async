package http2

// Minimal reproductions of "checkpoint ACK written before a recorded reset's
// RST_STREAM". Each fails on a tree without lifecycle_resets_before_ack.

import rt "base:runtime"
import "core:testing"
import "shared:async/http/hpack"

@(private = "file")
Reset_Order_Pair :: struct {
	c:      [2]Connection,
	wire:   [2][dynamic]u8, // everything side k has written
	fed:    [2]int, // how much of the peer's wire side k has consumed
	stream: [2]Stream_Handle,
}

@(private = "file")
reset_order_take :: proc(p: ^Reset_Order_Pair, k: int, frames: int = 1 << 30) -> int {
	moved := 0
	for moved < frames {
		view, ok := connection_output_front(&p.c[k])
		if !ok {
			break
		}
		append(&p.wire[k], ..view.bytes)
		assert(connection_output_advance(&p.c[k], view.token, len(view.bytes)).kind == .None)
		moved += 1
	}
	return moved
}
@(private = "file")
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
		assert(connection_event_release(&p.c[k], view.token).kind == .None)
	}
}
@(private = "file")
reset_order_feed :: proc(p: ^Reset_Order_Pair, k: int) -> Feed_Result {
	source := p.wire[1 - k][p.fed[k]:]
	result := connection_feed(&p.c[k], source, 10000)
	assert(result.error.kind == .None)
	p.fed[k] += result.consumed
	return result
}
@(private = "file")
reset_order_settle :: proc(p: ^Reset_Order_Pair) {
	for _ in 0 ..< 200 {
		for k in 0 ..< 2 {
			assert(connection_flush(&p.c[k], 10000).error.kind == .None)
			assert(connection_lifecycle(&p.c[k], 10000).error.kind == .None)
			reset_order_take(p, k)
			reset_order_feed(p, k)
			reset_order_events(p, k)
			reset_order_take(p, k)
		}
	}
}
// Index of the first frame of the given type (and stream, and ACK flag) that
// side k wrote at or after byte `from`; -1 when there is none.
@(private = "file")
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
@(private = "file")
reset_order_start :: proc(p: ^Reset_Order_Pair, control_frames: int) {
	for k in 0 ..< 2 {
		limits := DEFAULT_LIMITS
		limits.control_frames = control_frames
		assert(connection_init(&p.c[k], {role = Role(k), limits = limits}, {}, rt.heap_allocator()).kind == .None)
		p.wire[k].allocator = rt.heap_allocator()
	}
	reset_order_settle(p)
	fields := [4]hpack.Field{{":method", "POST", false}, {":scheme", "https", false}, {":authority", "example.test", false}, {":path", "/", false}}
	handle, error := connection_open(&p.c[0], fields[:], false)
	assert(error.kind == .None)
	p.stream[0] = handle
	reset_order_settle(p)
	assert(p.stream[1] != (Stream_Handle{}))
}
@(private = "file")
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
	assert(connection_reset(&p.c[1], p.stream[1], .Cancel).kind == .None)
	_, pinged := connection_submit_ping(&p.c[0])
	assert(pinged.kind == .None)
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
	assert(connection_reset(&p.c[1], p.stream[1], .Cancel).kind == .None)
	entries := [1]Setting{{.Max_Concurrent_Streams, 50}}
	_, submitted := connection_submit_settings(&p.c[0], entries[:])
	assert(submitted.kind == .None)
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
	assert(own.kind == .None)
	assert(connection_reset(&p.c[1], p.stream[1], .Cancel).kind == .None)
	_, pinged := connection_submit_ping(&p.c[0])
	assert(pinged.kind == .None)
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
