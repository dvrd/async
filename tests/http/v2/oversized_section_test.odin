package http2

import rt "base:runtime"
import "core:testing"
import "shared:async/http/hpack"

// A field section larger than this endpoint's header list limit fails its own
// stream (RFC 9113 section 10.5.1). The block is still decoded, so entries it
// adds to the dynamic table stay usable by the next field section.

@(private = "file")
oversized_frame :: proc(dst: ^[dynamic]u8, kind, flags: u8, id: u32, payload: []u8) {
	n := len(payload)
	append(dst, u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
	append(dst, ..payload)
}
@(private = "file")
oversized_literal :: proc(dst: ^[dynamic]u8, first: u8, name, value: string) {
	append(dst, first, u8(len(name)))
	append(dst, name)
	if len(value) < 127 {
		append(dst, u8(len(value)))
	} else {
		rest := len(value) - 127
		append(dst, 127)
		for rest >= 128 {
			append(dst, u8(rest & 0x7f) | 0x80)
			rest >>= 7
		}
		append(dst, u8(rest))
	}
	append(dst, value)
}
@(private = "file")
oversized_rst :: proc(capture: ^Test_Receive_Capture, role: Role) -> (count: int, id: u32, code: u32, goaways: int) {
	at := 0
	if role == .Client {
		at = len(CLIENT_PREFACE)
	}
	for at + 9 <= capture.output_n {
		n := int(capture.output[at]) << 16 | int(capture.output[at + 1]) << 8 | int(capture.output[at + 2])
		kind := capture.output[at + 3]
		if kind == 3 {
			count += 1
			id = frame_u32(capture.output[:], at + 5)
			code = frame_u32(capture.output[:], at + 9)
		} else if kind == 7 {
			goaways += 1
		}
		at += 9 + n
	}
	return
}
@(private = "file")
oversized_config :: proc(role: Role) -> Config {
	config := connection_fixture_config(role)
	limits, _ := config.limits.?
	limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 32768, 8192, 16
	limits.events, limits.control_frames = 8, 8
	limits.streams = 32
	config.limits = limits
	config.initial_stream_capacity = 32
	return config
}

@(test)
h2_oversized_request_section_resets_its_stream_and_keeps_hpack :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Server), {}, heap).kind == .None)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	big := make([]u8, 9000, heap)
	defer delete(big, heap)
	for &b in big {
		b = 'a'
	}
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)

	// GET with x-keep (indexed), a 9000 octet value, then x-after (indexed).
	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x82, 0x87, 0x84)
	oversized_literal(&block, 0x40, "x-keep", "one")
	oversized_literal(&block, 0x00, "x-big", string(big))
	oversized_literal(&block, 0x40, "x-after", "two")
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block[:])
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	count, id, code, goaways := oversized_rst(&capture, .Server)
	testing.expect_value(t, count, 1)
	testing.expect_value(t, id, 1)
	testing.expect_value(t, Error_Code(code), Error_Code.Enhance_Your_Calm)
	testing.expect_value(t, goaways, 0)
	testing.expect_value(t, capture.headers, 0)
	testing.expect_value(t, capture.terminals, 0)

	// The next request names both entries the dropped section added:
	// 62 is x-after, 63 is x-keep.
	clear(&wire)
	clear(&block)
	// Index 1 names :authority.
	append(&block, 0x82, 0x87, 0x84, 0x01, 11)
	append(&block, "example.com")
	append(&block, 0xbe, 0xbf)
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, block[:])
	capture.hold_headers = true
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.terminals, 0)
	fields, ready := headers_owner_fields(&capture.header_owner)
	testing.expect(t, ready)
	after, keep := false, false
	for field in fields {
		after |= field.name == "x-after" && field.value == "two"
		keep |= field.name == "x-keep" && field.value == "one"
	}
	testing.expect(t, after && keep)
	_ = headers_owner_destroy(&capture.header_owner)
	_, _, _, goaways = oversized_rst(&capture, .Server)
	testing.expect_value(t, goaways, 0)
	testing.expect_value(t, connection_destroy(&c).kind, Error_Kind.None)
}

@(test)
h2_oversized_section_in_continuation_and_too_many_fields :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Server), {}, heap).kind == .None)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)

	// Seventeen fields against a limit of sixteen, split over CONTINUATION.
	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x82, 0x87, 0x84)
	for _ in 0 ..< 14 {
		oversized_literal(&block, 0x40, "x-n", "v")
	}
	half := len(block) / 2
	oversized_frame(&wire, 1, FLAG_END_STREAM, 1, block[:half])
	oversized_frame(&wire, 9, FLAG_END_HEADERS, 1, block[half:])
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	count, id, code, goaways := oversized_rst(&capture, .Server)
	testing.expect(t, count == 1 && id == 1 && Error_Code(code) == .Enhance_Your_Calm && goaways == 0)
	testing.expect_value(t, capture.headers, 0)

	// A request that fits is still served, with the table the block left.
	clear(&wire)
	clear(&block)
	append(&block, 0x82, 0x87, 0x84, 0x01, 11)
	append(&block, "example.com")
	append(&block, 0xbe)
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, 3, block[:])
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.field_count, 5)
	testing.expect_value(t, capture.terminals, 0)
	testing.expect_value(t, connection_destroy(&c).kind, Error_Kind.None)
}

@(test)
h2_oversized_response_section_resets_its_stream :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	assert(connection_init(&c, oversized_config(.Client), {}, heap).kind == .None)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	big := make([]u8, 9000, heap)
	defer delete(big, heap)
	for &b in big {
		b = 'b'
	}
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	fields := [4]hpack.Field {
		{name = ":method", value = "GET"},
		{name = ":scheme", value = "https"},
		{name = ":path", value = "/"},
		{name = ":authority", value = "example.com"},
	}
	first, opened := connection_open(&c, fields[:], true)
	assert(opened.kind == .None)
	second, opened2 := connection_open(&c, fields[:], true)
	assert(opened2.kind == .None)
	for _ in 0 ..< 64 {
		connection_flush(&c, 1024)
		test_receive_output(&c, &capture)
	}

	clear(&wire)
	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x88)
	oversized_literal(&block, 0x40, "x-keep", "one")
	oversized_literal(&block, 0x00, "x-big", string(big))
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, first.stream_id, block[:])
	clear(&block)
	append(&block, 0x88, 0xbe)
	oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, second.stream_id, block[:])
	result = test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	count, id, code, goaways := oversized_rst(&capture, .Client)
	testing.expect(t, count == 1 && id == first.stream_id && Error_Code(code) == .Enhance_Your_Calm && goaways == 0)
	testing.expect_value(t, capture.resets, 1)
	testing.expect_value(t, capture.last_reset, Error_Code.Enhance_Your_Calm)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.field_count, 2)
	testing.expect_value(t, capture.terminals, 0)
	testing.expect_value(t, connection_destroy(&c).kind, Error_Kind.None)
}

@(test)
h2_oversized_sections_spend_the_unproductive_budget :: proc(t: ^testing.T) {
	heap := rt.heap_allocator()
	c: Connection
	capture: Test_Receive_Capture
	config := oversized_config(.Server)
	limits, _ := config.limits.?
	limits.unproductive_frames = 6
	config.limits = limits
	assert(connection_init(&c, config, {}, heap).kind == .None)
	wire := make([dynamic]u8, heap)
	defer delete(wire)
	big := make([]u8, 9000, heap)
	defer delete(big, heap)
	for &b in big {
		b = 'a'
	}
	append(&wire, CLIENT_PREFACE)
	oversized_frame(&wire, 4, 0, 0, nil)
	oversized_frame(&wire, 4, FLAG_ACK, 0, nil)
	result := test_receive_drive(t, &c, &capture, wire[:], 64)
	testing.expect_value(t, result.error.kind, Error_Kind.None)
	block := make([dynamic]u8, heap)
	defer delete(block)
	append(&block, 0x82, 0x87, 0x84)
	oversized_literal(&block, 0x00, "x-big", string(big))
	ended := false
	for i in 0 ..< 16 {
		clear(&wire)
		capture.output_n = 0
		oversized_frame(&wire, 1, FLAG_END_HEADERS | FLAG_END_STREAM, u32(1 + 2 * i), block[:])
		result = test_receive_drive(t, &c, &capture, wire[:], 64)
		if result.error.kind != .None {
			testing.expect_value(t, result.error.code, Error_Code.Enhance_Your_Calm)
			// Six sections were dropped on their streams; the seventh ends it.
			testing.expect_value(t, i, 6)
			ended = true
			break
		}
	}
	testing.expect(t, ended)
	testing.expect_value(t, connection_destroy(&c).kind, Error_Kind.None)
}
