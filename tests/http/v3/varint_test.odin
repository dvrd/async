package http3

import "core:encoding/hex"
import "core:mem"
import "core:testing"

@(private)
codec_hex :: proc(text: string, dst: []u8) -> []u8 {
	decoded, ok := hex.decode_into_buffer(transmute([]u8)text, dst)
	assert(ok)

	return decoded
}

@(private)
codec_guard :: proc() -> mem.Allocator {
	return mem.panic_allocator()
}

@(test)
h3_varint_rfc9000 :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	cases := [?]struct {
		value: u64,
		hex:   string,
	}{{37, "25"}, {15293, "7bbd"}, {494878333, "9d7f3e7d"}, {151288809941952652, "c2197c5eff14e88c"}}
	for item in cases {
		raw: [8]u8
		wire := codec_hex(item.hex, raw[:])
		encoded: [8]u8
		for &b in encoded {
			b = 0xa5
		}
		size, encoded_error := varint_encode(encoded[:], item.value)
		testing.expect(t, encoded_error.kind == .None && size == len(wire))
		testing.expect(t, string(encoded[:size]) == string(wire))
		value, consumed, decoded := varint_decode(wire)
		testing.expect(t, decoded.kind == .None && consumed == len(wire) && value == item.value)

		for cut in 0 ..< len(wire) {
			_, short_n, short := varint_decode(wire[:cut])
			testing.expect(t, short.kind == .Need_Input && short_n == 0)
		}
	}

	nonminimal := [2]u8{0x40, 0x25}
	value, consumed, decoded := varint_decode(nonminimal[:])
	testing.expect(t, decoded.kind == .None && value == 37 && consumed == 2)
	truncated := [1]u8{0x40}
	_, consumed, decoded = varint_decode(truncated[:])
	testing.expect(t, decoded.kind == .Need_Input && consumed == 0)

	short: [1]u8 = {0xa5}
	before := short
	size, rejected := varint_encode(short[:], 15293)
	testing.expect(t, size == 0 && rejected.kind == .Destination_Undersized)
	testing.expect(t, short == before)
	_, overflow := varint_encode(short[:], MAX_VARINT + 1)
	testing.expect(t, overflow.kind == .Integer_Overflow && short == before)
}
