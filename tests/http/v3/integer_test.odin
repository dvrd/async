package http3

import hpack "shared:async/http/v2/hpack"
import "core:testing"

@(test)
qpack_integer_wire_matches_hpack :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	buffer: [16]u8
	reference: [16]u8

	for round in 0 ..< 4000 {
		state = state * 6364136223846793005 + 1442695040888963407
		value := state >> u64(round % 64)

		if value > MAX_VARINT {
			value &= MAX_VARINT
		}

		prefix := u8(round % 8) + 1
		size, size_error := integer_encoded_size(value, prefix)
		want_size, _ := hpack.integer_encoded_size(value, prefix)
		testing.expect(t, size_error.kind == .None && size == want_size)

		written, error := integer_encode(buffer[:], value, prefix, 0)
		want_written, _ := hpack.integer_encode(reference[:], value, prefix, 0)
		testing.expect(t, error.kind == .None && written == want_written)
		testing.expect(t, string(buffer[:written]) == string(reference[:written]))

		decoded, consumed, decode_error := integer_decode(buffer[:written], prefix, MAX_VARINT, MAX_INTEGER_OCTETS)
		testing.expect(t, decode_error.kind == .None && consumed == written && decoded == value)

		for cut in 0 ..< written {
			_, short_consumed, short := integer_decode(buffer[:cut], prefix, MAX_VARINT, MAX_INTEGER_OCTETS)
			testing.expect(t, short.kind == .Need_Input && short_consumed == 0)
		}
	}
}

@(test)
qpack_integer_error_kinds :: proc(t: ^testing.T) {
	dst: [16]u8

	_, size_error := integer_encoded_size(MAX_VARINT + 1, 5)
	testing.expect_value(t, size_error.kind, Error_Kind.Integer_Overflow)
	_, encode_error := integer_encode(dst[:], MAX_VARINT + 1, 5, 0)
	testing.expect_value(t, encode_error.kind, Error_Kind.Integer_Overflow)
	_, bad_prefix := integer_encoded_size(1, 9)
	testing.expect_value(t, bad_prefix.kind, Error_Kind.Invalid_Config)
	_, bad_leading := integer_encode(dst[:], 1, 5, 0x01)
	testing.expect_value(t, bad_leading.kind, Error_Kind.Invalid_Config)
	_, undersized := integer_encode(dst[:1], 1000, 5, 0)
	testing.expect_value(t, undersized.kind, Error_Kind.Destination_Undersized)

	// 2^62 is one past the QPACK bound: it exceeds max_value, so it reports
	// Limit_Exceeded, and only a true 64-bit overflow reports Integer_Overflow.
	size, _ := hpack.integer_encode(dst[:], MAX_VARINT + 1, 8, 0)
	_, consumed, above := integer_decode(dst[:size], 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect(t, above.kind == .Limit_Exceeded && consumed == 0)
	overlong := [11]u8{0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f}
	_, _, overflow := integer_decode(overlong[:], 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect_value(t, overflow.kind, Error_Kind.Integer_Overflow)

	_, _, wide := integer_decode(dst[:1], 8, MAX_VARINT + 1, MAX_INTEGER_OCTETS)
	testing.expect_value(t, wide.kind, Error_Kind.Invalid_Config)
	_, _, octets := integer_decode(dst[:1], 8, MAX_VARINT, MAX_INTEGER_OCTETS + 1)
	testing.expect_value(t, octets.kind, Error_Kind.Invalid_Config)
	value, _, many := integer_decode({0x05}, 8, MAX_VARINT, MAX_INTEGER_OCTETS)
	testing.expect(t, many.kind == .None && value == 5)
}
