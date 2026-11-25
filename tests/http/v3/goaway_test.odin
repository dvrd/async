package http3
import "core:testing"

@(test)
goaway_role_ids_monotonic_and_exact_payload :: proc(t: ^testing.T) {
	state: Goaway_State
	raw: [8]u8
	n, _ := varint_encode(raw[:], GOAWAY_SERVER_MAX)
	testing.expect_value(t, goaway_receive(&state, .Server, raw[:n]).kind, .None)
	n, _ = varint_encode(raw[:], 8)
	testing.expect_value(t, goaway_receive(&state, .Server, raw[:n]).kind, .None)
	testing.expect_value(t, goaway_receive(&state, .Server, raw[:n]).kind, .None)
	n, _ = varint_encode(raw[:], 12)
	testing.expect_value(t, goaway_receive(&state, .Server, raw[:n]).code, .H3_Id_Error)
	testing.expect_value(t, state.received_id, u64(8))
	n, _ = varint_encode(raw[:], 1)
	_, e := goaway_decode(raw[:n], .Server)
	testing.expect_value(t, e.code, .H3_Id_Error)
	_, e = goaway_decode(raw[:n], .Client)
	testing.expect_value(t, e.kind, .None)
	_, e = goaway_decode(nil, .Client)
	testing.expect_value(t, e.code, .H3_Frame_Error)
	raw[0] = 0
	raw[1] = 0
	_, e = goaway_decode(raw[:2], .Client)
	testing.expect_value(t, e.code, .H3_Frame_Error)
}
@(test)
goaway_queue_survives_output_pressure_without_overwrite :: proc(t: ^testing.T) {
	state: Goaway_State
	out: Out_Stream
	for &b in out.data {b = 77}; out.n = len(out.data)
	testing.expect_value(t, goaway_queue(&state, .Server, 8).kind, .None)
	testing.expect(t, goaway_write_pending(&state, .Server, &out) && state.pending && out.data[0] == 77)
	out.sent = out.n
	testing.expect(
		t,
		goaway_write_pending(&state, .Server, &out) && !state.pending && state.sent && state.sent_id == 8,
	)
	f, n, e := frame_decode(out.data[:out.n], 64)
	testing.expect(t, e.kind == .None && n == out.n && f.type == FRAME_GOAWAY)
	id, de := goaway_decode(f.payload, .Server)
	testing.expect(t, de.kind == .None && id == 8)
	testing.expect_value(t, goaway_queue(&state, .Server, 12).code, .H3_Id_Error)
	testing.expect_value(t, goaway_queue(&state, .Server, 0).kind, .None)
}
