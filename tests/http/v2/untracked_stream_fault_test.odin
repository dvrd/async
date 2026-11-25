package http2

import rt "base:runtime"
import "core:testing"

// Stream errors on streams this endpoint does not track: an idle stream cannot
// be reset (RFC 9113 section 6.4), and a closed one is not reset twice.

@(private = "file")
untracked_count :: proc(capture: ^Test_Receive_Capture, kind: u8) -> (count: int, code: u32) {
	at := 0
	for at + 9 <= capture.output_n {
		n := int(capture.output[at]) << 16 | int(capture.output[at + 1]) << 8 | int(capture.output[at + 2])
		if capture.output[at + 3] == kind {
			count += 1
			if kind == 3 {
				code = frame_u32(capture.output[:], at + 9)
			} else if kind == 7 {
				code = frame_u32(capture.output[:], at + 13)
			}
		}
		at += 9 + n
	}
	return
}
@(private = "file")
untracked_server :: proc(t: ^testing.T, c: ^Connection, capture: ^Test_Receive_Capture) {
	limits := DEFAULT_LIMITS
	limits.streams = 1
	assert(connection_init(c, {role = .Server, limits = limits}, {}, rt.heap_allocator()).kind == .None)
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 4, FLAG_ACK, 0, nil)
	assert(test_receive_drive(t, c, capture, wire.bytes[:wire.n], 64).error.kind == .None)
}

@(test)
h2_malformed_priority_on_an_idle_stream_is_a_connection_error :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	untracked_server(t, &c, &capture)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 2, 0, 5, []u8{0, 0, 0, 0}) // PRIORITY of four octets
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error.code, Error_Code.Frame_Size_Error)
	resets, _ := untracked_count(&capture, 3)
	goaways, code := untracked_count(&capture, 7)
	testing.expect_value(t, resets, 0)
	testing.expect_value(t, goaways, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Frame_Size_Error)
	_ = connection_destroy(&c)
}

@(test)
h2_malformed_priority_on_an_open_stream_resets_it :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	untracked_server(t, &c, &capture)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 2, 0, 1, []u8{0, 0, 0, 0})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	resets, code := untracked_count(&capture, 3)
	goaways, _ := untracked_count(&capture, 7)
	testing.expect_value(t, resets, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Frame_Size_Error)
	testing.expect_value(t, goaways, 0)
	_ = connection_destroy(&c)
}

@(test)
h2_faulty_frames_on_a_refused_stream_are_not_reset_again :: proc(t: ^testing.T) {
	c: Connection
	capture: Test_Receive_Capture
	untracked_server(t, &c, &capture)
	wire: Test_Receive_Wire
	// Stream 1 takes the only slot; stream 3 is refused and never tracked.
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 3, []u8{0x83, 0x87, 0x84, 0x01, 1, 'h'})
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	resets, code := untracked_count(&capture, 3)
	testing.expect_value(t, resets, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Refused_Stream)
	_, found := stream_map_find(&c._state._streams, 3)
	testing.expect(t, !found)

	// WINDOW_UPDATE with a zero increment, a short PRIORITY: both are stream
	// errors, and both name a stream that was already reset.
	wire = {}
	test_receive_frame(&wire, 8, 0, 3, []u8{0, 0, 0, 0})
	test_receive_frame(&wire, 2, 0, 3, []u8{0, 0, 0, 0})
	test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
	result = test_receive_drive(t, &c, &capture, wire.bytes[:wire.n], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	resets, _ = untracked_count(&capture, 3)
	goaways, _ := untracked_count(&capture, 7)
	testing.expect_value(t, resets, 1)
	testing.expect_value(t, goaways, 0)
	testing.expect_value(t, capture.terminals, 0)
	_ = connection_destroy(&c)
}
