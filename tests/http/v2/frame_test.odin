package http2

import "core:bytes"
import "core:encoding/hex"
import "core:mem"
import "core:testing"

// Numeric fixtures follow RFC9113 section6 frame layouts. SETTINGS is the
// unchanged public Surf/system libcurl8.7.1+nghttp2 frame captured by the owned
// TLS peer in native133/evidence/protocol-parity/receipt.json, not this encoder.
@(private)
FRAME_TEST_WIRES := [?]string {
	"000003000100000001616263",
	"00000101040000000188",
	"00000502ff0000000380000001ff",
	"00000403ff00000005deadbeef",
	"000012040000000000000300000064000400a00000000200000000",
	"0000050504000000018000000282",
	"0000080601000000000001020304050607",
	"00000a07ff0000000080000007ffffffffdead",
	"00000408ff00000000ffffffff",
	"0000020904000000018287",
	"000003feff80000009657874",
	"000000000100000001",
	"00000004ff00000000",
	"00000100080000000100",
}
@(private)
frame_test_bytes :: proc(text: string, buffer: []u8) -> []u8 {
	decoded, valid := hex.decode_into_buffer(transmute([]u8)text, buffer)
	assert(valid)

	return decoded
}

@(test)
h2_frame_conformance :: proc(t: ^testing.T) {
	frame_test_vectors(t)
	frame_test_errors(t)
	frame_test_maximum(t)
}

@(private)
frame_test_vectors :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for text, index in FRAME_TEST_WIRES {
		buffer: [128]u8
		wire := frame_test_bytes(text, buffer[:])
		before := buffer

		for cut in 0 ..< len(wire) {
			_, short := frame_decode(wire[:cut], INITIAL_MAX_FRAME_SIZE)
			testing.expect(t, short.status == .Need_Input && short.consumed == 0 && short.error.kind == .None)
		}

		frame, decoded := frame_decode(wire, INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, decoded.status == .Ready && decoded.consumed == len(wire) && decoded.error.kind == .None)
		testing.expect_value(t, int(frame.header.length), len(wire) - 9)
		if index < 10 {
			testing.expect_value(t, u8(frame.header.kind), u8(index))
		}
		if len(frame.payload) > 0 {
			testing.expect(t, bytes.alias(frame.payload, wire))
		}
		// Additional complete data must not be read or consumed by one decode.
		copy(buffer[len(wire):], []u8{0xff, 0xee})
		_, with_tail := frame_decode(buffer[:len(wire) + 2], INITIAL_MAX_FRAME_SIZE)
		testing.expect_value(t, with_tail.consumed, len(wire))
		copy(buffer[:], before[:])
		output: [9]u8
		size, error := frame_header_encode(output[:], frame.header)
		testing.expect(t, size == 9 && error.kind == .None)
		expected: [9]u8
		copy(expected[:], wire[:9])
		expected[5] &= 0x7f
		testing.expect_value(t, output, expected)

		for cut in 0 ..< 9 {
			for &value in output {
				value = 0xa5
			}
			previous := output
			_, rejected := frame_header_encode(output[:cut], frame.header)
			testing.expect_value(t, rejected.kind, .Destination_Undersized)
			testing.expect_value(t, output, previous)
		}

		testing.expect_value(t, buffer, before)
	}
}

@(private)
frame_test_errors :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for sample in ([]struct {
			wire:  string,
			scope: Error_Scope,
			code:  Error_Code,
		} {
			{"000000000000000000", .Connection, .Protocol_Error},
			{"000000010800000001", .Connection, .Frame_Size_Error},
			{"000004012000000001", .Connection, .Frame_Size_Error},
			{"000004020000000001", .Stream, .Frame_Size_Error},
			{"000004020000000000", .Connection, .Protocol_Error},
			{"000003030000000001", .Connection, .Frame_Size_Error},
			{"000000030000000000", .Connection, .Protocol_Error},
			{"000001040000000000", .Connection, .Frame_Size_Error},
			{"000006040100000000", .Connection, .Frame_Size_Error},
			{"000000040000000001", .Connection, .Protocol_Error},
			{"000003050000000001", .Connection, .Frame_Size_Error},
			{"000008060000000001", .Connection, .Protocol_Error},
			{"000007060000000000", .Connection, .Frame_Size_Error},
			{"000007070000000000", .Connection, .Frame_Size_Error},
			{"000003080000000001", .Connection, .Frame_Size_Error},
			{"000000090000000000", .Connection, .Protocol_Error},
			{"004001fe0000000001", .Connection, .Frame_Size_Error},
		}) {
		buffer: [16]u8
		wire := frame_test_bytes(sample.wire, buffer[:])
		_, result := frame_header_decode(wire, INITIAL_MAX_FRAME_SIZE)
		testing.expect(
			t,
			result.error.kind == .Protocol_Violation &&
			result.error.scope == sample.scope &&
			result.error.code == sample.code,
		)
		testing.expect_value(t, result.consumed, 0)
		_, result = frame_decode(wire, INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, result.error.scope == sample.scope && result.error.code == sample.code)
		if sample.scope == .Stream {
			testing.expect_value(t, result.error.stream_id, u32(1))
		}
	}

	for maximum in ([3]u32{0, INITIAL_MAX_FRAME_SIZE - 1, MAX_FRAME_SIZE + 1}) {
		_, result := frame_header_decode(nil, maximum)
		testing.expect(t, result.error.kind == .Invalid_Config && result.error.scope == .Local && result.consumed == 0)
	}

	for header in ([]Frame_Header {
			{kind = .Data},
			{kind = .Ping, length = 7},
			{kind = Frame_Type(255), length = MAX_FRAME_SIZE + 1},
			{kind = Frame_Type(255), stream_id = MAX_STREAM_ID + 1},
		}) {
		output: [9]u8
		for &value in output {
			value = 0xa5
		}
		before := output
		_, error := frame_header_encode(output[:], header)
		testing.expect(t, error.kind == .Invalid_Input && error.scope == .Local)
		testing.expect_value(t, output, before)
	}
}

@(private)
frame_test_maximum :: proc(t: ^testing.T) {
	wire := make([]u8, FRAME_HEADER_SIZE + int(MAX_FRAME_SIZE) + 1)
	defer delete(wire)
	wire[0], wire[1], wire[2], wire[3] = 255, 255, 255, 254
	wire[5], wire[8] = 0x80, 1
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for cut in ([4]int{0, 8, 9, len(wire) - 2}) {
		_, result := frame_decode(wire[:cut], MAX_FRAME_SIZE)
		testing.expect(t, result.status == .Need_Input && result.consumed == 0 && result.error.kind == .None)
	}

	view, result := frame_decode(wire, MAX_FRAME_SIZE)
	testing.expect(t, result.error.kind == .None && result.consumed == len(wire) - 1)
	testing.expect_value(t, len(view.payload), int(MAX_FRAME_SIZE))
	testing.expect_value(t, view.header.stream_id, u32(1))
	testing.expect(t, bytes.alias(view.payload, wire))
	_, limited := frame_decode(wire, INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, limited.error.kind == .Protocol_Violation && limited.error.code == .Frame_Size_Error)
}
