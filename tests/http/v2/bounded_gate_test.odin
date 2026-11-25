package http2

import "core:testing"

// Ready plus a positive consume is acceptance. An oversize length is a frame
// error even when the payload is absent; a short buffer is Need_Input, not a frame.
@(private)
h2_gate_accepted :: proc(result: Decode_Result) -> bool {
	return result.error.kind == .None && result.status == .Ready && result.consumed > 0
}

@(private)
h2_gate_put :: proc(dst: []u8, length: u32, kind: u8, flags: u8, id: u32) {
	dst[0], dst[1], dst[2] = u8(length >> 16), u8(length >> 8), u8(length)
	dst[3], dst[4] = kind, flags
	dst[5], dst[6], dst[7], dst[8] = u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id)
}

@(test)
h2_bounded_frame_gate :: proc(t: ^testing.T) {
	h2_gate_rejects_oversize_and_truncated(t)
	h2_gate_bounded_round_trip(t)
}

@(private)
h2_gate_rejects_oversize_and_truncated :: proc(t: ^testing.T) {
	header: [9]u8
	h2_gate_put(header[:], INITIAL_MAX_FRAME_SIZE + 1, u8(Frame_Type.Data), 0, 1)
	view, result := frame_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result), "oversize DATA frame accepted")
	testing.expect(t, result.consumed == 0 && result.status != .Need_Input)
	testing.expect(t, result.error.kind == .Protocol_Violation && result.error.code == .Frame_Size_Error)
	testing.expect_value(t, len(view.payload), 0)
	_, limited := frame_header_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, limited.error.code == .Frame_Size_Error && limited.consumed == 0)

	h2_gate_put(header[:], MAX_FRAME_SIZE, u8(Frame_Type.Data), 0, 1)
	_, result = frame_decode(header[:], MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result), "truncated maximum DATA frame accepted")
	testing.expect(t, result.status == .Need_Input && result.consumed == 0 && result.error.kind == .None)
	_, result = frame_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, result.error.code == .Frame_Size_Error && result.consumed == 0 && result.status != .Need_Input)

	ping: [17]u8
	h2_gate_put(ping[:], 8, u8(Frame_Type.Ping), 0, 0)

	for n in 0 ..< len(ping) {
		_, result = frame_decode(ping[:n], INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, !h2_gate_accepted(result), "truncated PING accepted")
		testing.expect(t, result.status == .Need_Input && result.consumed == 0 && result.error.kind == .None)
	}

	h2_gate_put(ping[:], 9, u8(Frame_Type.Ping), 0, 0)
	_, result = frame_decode(ping[:9], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result) && result.status != .Need_Input, "oversize PING accepted")
	testing.expect(t, result.error.code == .Frame_Size_Error && result.consumed == 0)

	h2_gate_put(header[:], 0, u8(Frame_Type.Data), 0, 0)
	_, result = frame_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result) && result.error.code == .Protocol_Error && result.consumed == 0)

	encoded: [9]u8
	for &b in encoded {
		b = 0xa5
	}
	before := encoded
	n, err := frame_header_encode(encoded[:], {length = MAX_FRAME_SIZE + 1, kind = .Data, stream_id = 1})
	testing.expect(t, err.kind == .Invalid_Input && n == 0, "oversize header encode accepted")
	testing.expect_value(t, encoded, before)
	n, err = frame_header_encode(encoded[:8], {length = 0, kind = .Data, stream_id = 1})
	testing.expect(t, err.kind == .Destination_Undersized && n == 0)
	testing.expect_value(t, encoded, before)

	scratch: [1]u8
	body := ([^]u8)(&scratch[0])[:int(MAX_FRAME_SIZE) + 1]
	out: [16]u8
	for &b in out {
		b = 0xa5
	}
	out_before := out
	n, err = data_frame_encode(out[:], 1, {data = body})
	testing.expect(t, err.kind == .Limit_Exceeded && n == 0, "oversize DATA encode accepted")
	testing.expect_value(t, out, out_before)
}

@(private)
h2_gate_bounded_round_trip :: proc(t: ^testing.T) {
	payload := [?]u8{'a', 'b', 'c'}
	dst: [32]u8
	for &b in dst {
		b = 0xa5
	}
	n, err := data_frame_encode(dst[:], 1, {data = payload[:], end_stream = true})
	testing.expect(t, err.kind == .None && n == FRAME_HEADER_SIZE + len(payload) && n <= len(dst))
	view, result := frame_decode(dst[:n], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, h2_gate_accepted(result) && result.consumed == n)
	decoded, decoded_err := data_payload_decode(view)
	testing.expect(t, decoded_err.kind == .None && decoded.end_stream && string(decoded.data) == "abc")

	for &b in dst {
		b = 0xa5
	}
	before := dst
	n, err = data_frame_encode(dst[:8], 1, {data = payload[:]})
	testing.expect(t, err.kind == .Destination_Undersized && n == 0)
	testing.expect_value(t, dst, before)

	n, err = settings_frame_encode(dst[:], nil, true)
	testing.expect(t, err.kind == .None && n == FRAME_HEADER_SIZE)
	_, result = frame_decode(dst[:n], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, h2_gate_accepted(result) && result.consumed == n)

	n, err = ping_frame_encode(dst[:], {opaque = {1, 2, 3, 4, 5, 6, 7, 8}})
	testing.expect(t, err.kind == .None && n == FRAME_HEADER_SIZE + 8)
	_, result = frame_decode(dst[:n - 1], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result) && result.status == .Need_Input && result.consumed == 0)
	_, result = frame_decode(dst[:n], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, h2_gate_accepted(result) && result.consumed == n)
}
