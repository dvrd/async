package http2

import "core:testing"
import "core:mem"

@(test)
h2_flow_control :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for id in ([3]u32{0, 1, MAX_STREAM_ID}) {
		for increment in ([3]u32{1, 65535, u32(MAX_WINDOW_SIZE)}) {
			next, error := flow_window_update(0, increment, id)
			testing.expect(t, error.kind == .None && next == i64(increment))
		}

		unchanged, zero := flow_window_update(123, 0, id)
		testing.expect(t, unchanged == 123 && zero.kind == .Protocol_Violation && zero.code == .Protocol_Error)
		testing.expect_value(t, zero.scope, Error_Scope.Connection if id == 0 else .Stream)
		_, overflow := flow_window_update(MAX_WINDOW_SIZE, 1, id)
		testing.expect(t, overflow.code == .Flow_Control_Error && overflow.stream_id == id)
		testing.expect_value(t, overflow.scope, Error_Scope.Connection if id == 0 else .Stream)
		_, invalid := flow_window_update(0, 0x80000000, id)
		testing.expect(t, invalid.kind == .Invalid_Input && invalid.scope == .Local)
	}

	debt, error := flow_window_update(-100, 60, 7)
	testing.expect(t, error.kind == .None && debt == -40)
	debt, error = flow_window_update(debt, 41, 7)
	testing.expect(t, error.kind == .None && debt == 1)

	for invalid in ([4]struct {
			window: i64,
			id:     u32,
		}{{-1, 0}, {MAX_WINDOW_SIZE + 1, 1}, {-MAX_WINDOW_SIZE - 1, 1}, {0, MAX_STREAM_ID + 1}}) {
		_, e := flow_window_update(invalid.window, 1, invalid.id)
		testing.expect_value(t, e.kind, .Invalid_State)
	}

	for c in ([7]struct {
			connection, stream: i64,
			limit, expected:    u32,
		} {
			{65535, 65535, 16384, 16384},
			{65535, 3, 16384, 3},
			{2, 65535, 16384, 2},
			{0, 65535, 16384, 0},
			{65535, 0, 16384, 0},
			{65535, -44, 16384, 0},
			{MAX_WINDOW_SIZE, MAX_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_FRAME_SIZE},
		}) {
		n, e := flow_send_available(c.connection, c.stream, c.limit)
		testing.expect(t, e.kind == .None && n == c.expected)
	}

	connection, blocked, other := i64(100), i64(-20), i64(50)
	testing.expect_value(t, flow_send_consume(&connection, &blocked, 1).kind, .Limit_Exceeded)
	testing.expect(t, connection == 100 && blocked == -20)
	testing.expect_value(t, flow_send_consume(&connection, &blocked, 0).kind, .None)
	testing.expect(t, connection == 100 && blocked == -20)
	// A blocked stream has no shared scheduler state to monopolize another.
	testing.expect_value(t, flow_send_consume(&connection, &other, 50).kind, .None)
	testing.expect(t, connection == 50 && other == 0 && blocked == -20)
	testing.expect_value(t, flow_send_consume(&connection, &connection, 1).kind, .Overlapping_Buffers)
	partial: [16]u8
	testing.expect_value(
		t,
		flow_send_consume(cast(^i64)&partial[0], cast(^i64)&partial[4], 1).kind,
		.Overlapping_Buffers,
	)
	testing.expect(t, partial == [16]u8{})
	testing.expect_value(t, flow_send_consume(nil, &other, 1).kind, .Invalid_Input)
	testing.expect_value(t, flow_send_consume(&connection, &other, MAX_FRAME_SIZE + 1).kind, .Invalid_Input)
	_, large := flow_send_available(1, 1, MAX_FRAME_SIZE + 1)
	testing.expect_value(t, large.kind, .Invalid_Input)
	// Actual decoded padded DATA has a three-byte data slice but seven flow
	// bytes: Pad Length + three data + three padding, no frame-header charge.
	wire := [16]u8{0, 0, 7, 0, 8, 0, 0, 0, 1, 3, 97, 98, 99, 0, 0, 0}
	view, result := frame_decode(wire[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect_value(t, result.error.kind, .None)
	data, de := data_payload_decode(view)
	testing.expect(t, de.kind == .None && len(data.data) == 3 && data.flow_bytes == 7)
	charged, ce := flow_receive_consume(10, data.flow_bytes, 0)
	testing.expect(t, ce.kind == .None && charged == 3)
	_, se := flow_receive_consume(2, data.flow_bytes, 1)
	testing.expect(t, se.scope == .Stream && se.code == .Flow_Control_Error && charged == 3)
	// Connection charge stays committed despite the stream failure. Discarded
	// DATA uses the same connection-only operation.
	_, conerr := flow_receive_consume(6, data.flow_bytes, 0)
	testing.expect(t, conerr.scope == .Connection && conerr.code == .Flow_Control_Error)
	empty, ee := flow_receive_consume(-3, 0, 1)
	testing.expect(t, ee.kind == .None && empty == -3)
	_, bad := flow_receive_consume(1, MAX_FRAME_SIZE + 1, 1)
	testing.expect_value(t, bad.kind, .Invalid_Input)
}
