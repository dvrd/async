package hpack
import "core:bytes"
import "core:crypto/sha2"
import "core:mem"
import "core:testing"

// Reference-only fixture generation uses installed Go vendor HPACK via a
// temporary go -overlay test; no installed source is changed or copied here.
// Source/command/version manifests: http293/evidence/hpack-primitives/.
// Published RFC7541 vectors are also independently checked by exact bytes.
@(rodata, private)
HPACK_TEST_INTEGERS := [?]struct {
	prefix: u8,
	value:  u64,
	wire:   string,
} {
	{1, 0, "00"},
	{1, 1, "0100"},
	{1, 2, "0101"},
	{1, 30, "011d"},
	{1, 31, "011e"},
	{1, 32, "011f"},
	{1, 126, "017d"},
	{1, 127, "017e"},
	{1, 128, "017f"},
	{1, 254, "01fd01"},
	{1, 255, "01fe01"},
	{1, 256, "01ff01"},
	{1, 1337, "01b80a"},
	{1, 16384, "01ff7f"},
	{1, 4294967295, "01feffffff0f"},
	{1, 9223372036854775807, "01feffffffffffffff7f"},
	{1, 18446744073709551615, "01feffffffffffffffff01"},
	{2, 0, "00"},
	{2, 1, "01"},
	{2, 2, "02"},
	{2, 30, "031b"},
	{2, 31, "031c"},
	{2, 32, "031d"},
	{2, 126, "037b"},
	{2, 127, "037c"},
	{2, 128, "037d"},
	{2, 254, "03fb01"},
	{2, 255, "03fc01"},
	{2, 256, "03fd01"},
	{2, 1337, "03b60a"},
	{2, 16384, "03fd7f"},
	{2, 4294967295, "03fcffffff0f"},
	{2, 9223372036854775807, "03fcffffffffffffff7f"},
	{2, 18446744073709551615, "03fcffffffffffffffff01"},
	{3, 0, "00"},
	{3, 1, "01"},
	{3, 2, "02"},
	{3, 30, "0717"},
	{3, 31, "0718"},
	{3, 32, "0719"},
	{3, 126, "0777"},
	{3, 127, "0778"},
	{3, 128, "0779"},
	{3, 254, "07f701"},
	{3, 255, "07f801"},
	{3, 256, "07f901"},
	{3, 1337, "07b20a"},
	{3, 16384, "07f97f"},
	{3, 4294967295, "07f8ffffff0f"},
	{3, 9223372036854775807, "07f8ffffffffffffff7f"},
	{3, 18446744073709551615, "07f8ffffffffffffffff01"},
	{4, 0, "00"},
	{4, 1, "01"},
	{4, 2, "02"},
	{4, 30, "0f0f"},
	{4, 31, "0f10"},
	{4, 32, "0f11"},
	{4, 126, "0f6f"},
	{4, 127, "0f70"},
	{4, 128, "0f71"},
	{4, 254, "0fef01"},
	{4, 255, "0ff001"},
	{4, 256, "0ff101"},
	{4, 1337, "0faa0a"},
	{4, 16384, "0ff17f"},
	{4, 4294967295, "0ff0ffffff0f"},
	{4, 9223372036854775807, "0ff0ffffffffffffff7f"},
	{4, 18446744073709551615, "0ff0ffffffffffffffff01"},
	{5, 0, "00"},
	{5, 1, "01"},
	{5, 2, "02"},
	{5, 30, "1e"},
	{5, 31, "1f00"},
	{5, 32, "1f01"},
	{5, 126, "1f5f"},
	{5, 127, "1f60"},
	{5, 128, "1f61"},
	{5, 254, "1fdf01"},
	{5, 255, "1fe001"},
	{5, 256, "1fe101"},
	{5, 1337, "1f9a0a"},
	{5, 16384, "1fe17f"},
	{5, 4294967295, "1fe0ffffff0f"},
	{5, 9223372036854775807, "1fe0ffffffffffffff7f"},
	{5, 18446744073709551615, "1fe0ffffffffffffffff01"},
	{6, 0, "00"},
	{6, 1, "01"},
	{6, 2, "02"},
	{6, 30, "1e"},
	{6, 31, "1f"},
	{6, 32, "20"},
	{6, 126, "3f3f"},
	{6, 127, "3f40"},
	{6, 128, "3f41"},
	{6, 254, "3fbf01"},
	{6, 255, "3fc001"},
	{6, 256, "3fc101"},
	{6, 1337, "3ffa09"},
	{6, 16384, "3fc17f"},
	{6, 4294967295, "3fc0ffffff0f"},
	{6, 9223372036854775807, "3fc0ffffffffffffff7f"},
	{6, 18446744073709551615, "3fc0ffffffffffffffff01"},
	{7, 0, "00"},
	{7, 1, "01"},
	{7, 2, "02"},
	{7, 30, "1e"},
	{7, 31, "1f"},
	{7, 32, "20"},
	{7, 126, "7e"},
	{7, 127, "7f00"},
	{7, 128, "7f01"},
	{7, 254, "7f7f"},
	{7, 255, "7f8001"},
	{7, 256, "7f8101"},
	{7, 1337, "7fba09"},
	{7, 16384, "7f817f"},
	{7, 4294967295, "7f80ffffff0f"},
	{7, 9223372036854775807, "7f80ffffffffffffff7f"},
	{7, 18446744073709551615, "7f80ffffffffffffffff01"},
	{8, 0, "00"},
	{8, 1, "01"},
	{8, 2, "02"},
	{8, 30, "1e"},
	{8, 31, "1f"},
	{8, 32, "20"},
	{8, 126, "7e"},
	{8, 127, "7f"},
	{8, 128, "80"},
	{8, 254, "fe"},
	{8, 255, "ff00"},
	{8, 256, "ff01"},
	{8, 1337, "ffba08"},
	{8, 16384, "ff817e"},
	{8, 4294967295, "ff80feffff0f"},
	{8, 9223372036854775807, "ff80feffffffffffff7f"},
	{8, 18446744073709551615, "ff80feffffffffffffff01"},
}

@(rodata, private)
HPACK_TEST_HUFFMAN := [?]struct {
	plain, wire: string,
} {
	{"00", "ffc7"},
	{"01", "ffffb1"},
	{"02", "fffffe2f"},
	{"03", "fffffe3f"},
	{"04", "fffffe4f"},
	{"05", "fffffe5f"},
	{"06", "fffffe6f"},
	{"07", "fffffe7f"},
	{"08", "fffffe8f"},
	{"09", "ffffea"},
	{"0a", "fffffff3"},
	{"0b", "fffffe9f"},
	{"0c", "fffffeaf"},
	{"0d", "fffffff7"},
	{"0e", "fffffebf"},
	{"0f", "fffffecf"},
	{"10", "fffffedf"},
	{"11", "fffffeef"},
	{"12", "fffffeff"},
	{"13", "ffffff0f"},
	{"14", "ffffff1f"},
	{"15", "ffffff2f"},
	{"16", "fffffffb"},
	{"17", "ffffff3f"},
	{"18", "ffffff4f"},
	{"19", "ffffff5f"},
	{"1a", "ffffff6f"},
	{"1b", "ffffff7f"},
	{"1c", "ffffff8f"},
	{"1d", "ffffff9f"},
	{"1e", "ffffffaf"},
	{"1f", "ffffffbf"},
	{"20", "53"},
	{"21", "fe3f"},
	{"22", "fe7f"},
	{"23", "ffaf"},
	{"24", "ffcf"},
	{"25", "57"},
	{"26", "f8"},
	{"27", "ff5f"},
	{"28", "febf"},
	{"29", "feff"},
	{"2a", "f9"},
	{"2b", "ff7f"},
	{"2c", "fa"},
	{"2d", "5b"},
	{"2e", "5f"},
	{"2f", "63"},
	{"30", "07"},
	{"31", "0f"},
	{"32", "17"},
	{"33", "67"},
	{"34", "6b"},
	{"35", "6f"},
	{"36", "73"},
	{"37", "77"},
	{"38", "7b"},
	{"39", "7f"},
	{"3a", "b9"},
	{"3b", "fb"},
	{"3c", "fff9"},
	{"3d", "83"},
	{"3e", "ffbf"},
	{"3f", "ff3f"},
	{"40", "ffd7"},
	{"41", "87"},
	{"42", "bb"},
	{"43", "bd"},
	{"44", "bf"},
	{"45", "c1"},
	{"46", "c3"},
	{"47", "c5"},
	{"48", "c7"},
	{"49", "c9"},
	{"4a", "cb"},
	{"4b", "cd"},
	{"4c", "cf"},
	{"4d", "d1"},
	{"4e", "d3"},
	{"4f", "d5"},
	{"50", "d7"},
	{"51", "d9"},
	{"52", "db"},
	{"53", "dd"},
	{"54", "df"},
	{"55", "e1"},
	{"56", "e3"},
	{"57", "e5"},
	{"58", "fc"},
	{"59", "e7"},
	{"5a", "fd"},
	{"5b", "ffdf"},
	{"5c", "fffe1f"},
	{"5d", "ffe7"},
	{"5e", "fff3"},
	{"5f", "8b"},
	{"60", "fffb"},
	{"61", "1f"},
	{"62", "8f"},
	{"63", "27"},
	{"64", "93"},
	{"65", "2f"},
	{"66", "97"},
	{"67", "9b"},
	{"68", "9f"},
	{"69", "37"},
	{"6a", "e9"},
	{"6b", "eb"},
	{"6c", "a3"},
	{"6d", "a7"},
	{"6e", "ab"},
	{"6f", "3f"},
	{"70", "af"},
	{"71", "ed"},
	{"72", "b3"},
	{"73", "47"},
	{"74", "4f"},
	{"75", "b7"},
	{"76", "ef"},
	{"77", "f1"},
	{"78", "f3"},
	{"79", "f5"},
	{"7a", "f7"},
	{"7b", "fffd"},
	{"7c", "ff9f"},
	{"7d", "fff7"},
	{"7e", "ffef"},
	{"7f", "ffffffcf"},
	{"80", "fffe6f"},
	{"81", "ffff4b"},
	{"82", "fffe7f"},
	{"83", "fffe8f"},
	{"84", "ffff4f"},
	{"85", "ffff53"},
	{"86", "ffff57"},
	{"87", "ffffb3"},
	{"88", "ffff5b"},
	{"89", "ffffb5"},
	{"8a", "ffffb7"},
	{"8b", "ffffb9"},
	{"8c", "ffffbb"},
	{"8d", "ffffbd"},
	{"8e", "ffffeb"},
	{"8f", "ffffbf"},
	{"90", "ffffec"},
	{"91", "ffffed"},
	{"92", "ffff5f"},
	{"93", "ffffc1"},
	{"94", "ffffee"},
	{"95", "ffffc3"},
	{"96", "ffffc5"},
	{"97", "ffffc7"},
	{"98", "ffffc9"},
	{"99", "fffee7"},
	{"9a", "ffff63"},
	{"9b", "ffffcb"},
	{"9c", "ffff67"},
	{"9d", "ffffcd"},
	{"9e", "ffffcf"},
	{"9f", "ffffef"},
	{"a0", "ffff6b"},
	{"a1", "fffeef"},
	{"a2", "fffe9f"},
	{"a3", "ffff6f"},
	{"a4", "ffff73"},
	{"a5", "ffffd1"},
	{"a6", "ffffd3"},
	{"a7", "fffef7"},
	{"a8", "ffffd5"},
	{"a9", "ffff77"},
	{"aa", "ffff7b"},
	{"ab", "fffff0"},
	{"ac", "fffeff"},
	{"ad", "ffff7f"},
	{"ae", "ffffd7"},
	{"af", "ffffd9"},
	{"b0", "ffff07"},
	{"b1", "ffff0f"},
	{"b2", "ffff83"},
	{"b3", "ffff17"},
	{"b4", "ffffdb"},
	{"b5", "ffff87"},
	{"b6", "ffffdd"},
	{"b7", "ffffdf"},
	{"b8", "fffeaf"},
	{"b9", "ffff8b"},
	{"ba", "ffff8f"},
	{"bb", "ffff93"},
	{"bc", "ffffe1"},
	{"bd", "ffff97"},
	{"be", "ffff9b"},
	{"bf", "ffffe3"},
	{"c0", "fffff83f"},
	{"c1", "fffff87f"},
	{"c2", "fffebf"},
	{"c3", "fffe3f"},
	{"c4", "ffff9f"},
	{"c5", "ffffe5"},
	{"c6", "ffffa3"},
	{"c7", "fffff67f"},
	{"c8", "fffff8bf"},
	{"c9", "fffff8ff"},
	{"ca", "fffff93f"},
	{"cb", "fffffbdf"},
	{"cc", "fffffbff"},
	{"cd", "fffff97f"},
	{"ce", "fffff1"},
	{"cf", "fffff6ff"},
	{"d0", "fffe5f"},
	{"d1", "ffff1f"},
	{"d2", "fffff9bf"},
	{"d3", "fffffc1f"},
	{"d4", "fffffc3f"},
	{"d5", "fffff9ff"},
	{"d6", "fffffc5f"},
	{"d7", "fffff2"},
	{"d8", "ffff27"},
	{"d9", "ffff2f"},
	{"da", "fffffa3f"},
	{"db", "fffffa7f"},
	{"dc", "ffffffdf"},
	{"dd", "fffffc7f"},
	{"de", "fffffc9f"},
	{"df", "fffffcbf"},
	{"e0", "fffecf"},
	{"e1", "fffff3"},
	{"e2", "fffedf"},
	{"e3", "ffff37"},
	{"e4", "ffffa7"},
	{"e5", "ffff3f"},
	{"e6", "ffff47"},
	{"e7", "ffffe7"},
	{"e8", "ffffab"},
	{"e9", "ffffaf"},
	{"ea", "fffff77f"},
	{"eb", "fffff7ff"},
	{"ec", "fffff4"},
	{"ed", "fffff5"},
	{"ee", "fffffabf"},
	{"ef", "ffffe9"},
	{"f0", "fffffaff"},
	{"f1", "fffffcdf"},
	{"f2", "fffffb3f"},
	{"f3", "fffffb7f"},
	{"f4", "fffffcff"},
	{"f5", "fffffd1f"},
	{"f6", "fffffd3f"},
	{"f7", "fffffd5f"},
	{"f8", "fffffd7f"},
	{"f9", "ffffffef"},
	{"fa", "fffffd9f"},
	{"fb", "fffffdbf"},
	{"fc", "fffffddf"},
	{"fd", "fffffdff"},
	{"fe", "fffffe1f"},
	{"ff", "fffffbbf"},
	{
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
		"ffc7fffd8fffffe2fffffe3fffffe4fffffe5fffffe6fffffe7fffffe8ffffeafffffff3fffffa7fffffabffffffdfffffebfffffecfffffedfffffeefffffefffffff0ffffff1ffffff2fffffffbfffffcffffffd3fffffd7fffffdbfffffdffffffe3fffffe7fffffebfffffed4fe3f9ffaffcabf1febfafefe7fdfd2cbb00089969b71d79fb9f7fff20ffbff3ff50ddbd7f061c58f265cd9f469d5af66dddbf871e5f9cff7ff7fffc3ff9ffe45fff4719242cb34e6e9d68a6a3d7dac426defe3cfaf7fffbfe7ffbffdffffffcfffe6ffff4bfff9ffffa3fffd3ffff53fffd5ffffb3fffeb7fffdaffffb7ffff73fffeeffffdeffffebffffbfffffd9ffffdbfffebffffe0ffffeeffffc3ffff8bffff1ffffe4fffee7fffb1ffff97fffd9ffffcdffff9fffffbffffdafffeeffff4ffffb7fffee7fffe8ffffd3fffdeffffd5fffeeffffbdffffe1fffdfffff7fffff5ffffecffff07fff87fffe0ffff17fffedffff87ffff77fffeffffeaffff8bfffe3ffff93ffff87fffcbffff37ffff1fffff83ffffe1fffebfffe3ffff3fffff2ffffa3ffffd9fffff17ffffc7fffff27ffffdefffffbffffff2fffff8fffffb7fff97fff8fffffe6fffffc1fffff87ffffe7fffffc5ffffe5fffe4ffff2fffffd1fffff4ffffffefffffe3fffffc9fffff97fffb3ffffcffffb7fffcdffff4ffff9ffffd1ffffcffffeaffffafffffddffffeffffff4fffff5fffffabffffa7ffffd7fffff9bffffecfffffb7fffff3fffffe8fffffd3fffffabfffff5fffffff7ffffecfffffdbfffffbbfffff7ffffff0fffffbbf",
	},
	{"", ""},
	{"7777772e6578616d706c652e636f6d", "f1e3c2e5f23a6ba0ab90f4ff"},
	{"6e6f2d6361636865", "a8eb10649cbf"},
	{"637573746f6d2d6b6579", "25a849e95ba97d7f"},
	{"637573746f6d2d76616c7565", "25a849e95bb8e8b4bf"},
	{"333032", "6402"},
	{"70726976617465", "aec3771a4b"},
	{"4d6f6e2c203231204f637420323031332032303a31333a323120474d54", "d07abe941054d444a8200595040b8166e082a62d1bff"},
}

HPACK_TEST_SHORT_DIGEST :: "2858e976bbe22a64b22426c00e487aeba4ac31cdef746c528ed82308869fd155"

// Hex fixture conversion is allocation-free; expected numerical values come
// from RFC7541 or an independent installed Go HPACK implementation, not a
// round-trip through the implementation under test.
hpack_test_hex :: proc(dst: []u8, text: string) -> []u8 {
	assert(len(text) % 2 == 0 && len(dst) >= len(text) / 2)

	for i in 0 ..< len(text) / 2 {
		value := u8(0)

		for c in text[2 * i:2 * i + 2] {
			value = (value << 4) | u8(c - '0' if c <= '9' else c - 'a' + 10)
		}

		dst[i] = value
	}

	return dst[:len(text) / 2]
}
hpack_test_clean_error :: proc(t: ^testing.T, value: u64, n: int, e: Error, want: Error_Kind) {
	testing.expect(t, value == 0 && n == 0 && e.kind == want)
}
hpack_test_integer_vectors :: proc(t: ^testing.T) {
	for sample in HPACK_TEST_INTEGERS {
		expected_storage, output: [16]u8
		expected := hpack_test_hex(expected_storage[:], sample.wire)
		size, se := integer_encoded_size(sample.value, sample.prefix)
		testing.expect(t, se.kind == .None && size == len(expected))
		encoded, encode_error := integer_encode(output[:], sample.value, sample.prefix, 0)
		testing.expect(t, encode_error.kind == .None && encoded == size && bytes.equal(output[:encoded], expected))
		value, consumed, de := integer_decode(expected, sample.prefix, max(u64))
		testing.expect(t, de.kind == .None && consumed == size && value == sample.value)

		for cut in 0 ..< len(expected) {
			v, c, error := integer_decode(expected[:cut], sample.prefix, max(u64))
			hpack_test_clean_error(t, v, c, error, .Need_Input)
		}

		for leading in 0 ..= 255 {
			mask := (u64(1) << uint(sample.prefix)) - 1
			old := output
			n, e := integer_encode(output[:], sample.value, sample.prefix, u8(leading))

			if u64(leading) & mask != 0 {
				testing.expect(t, n == 0 && e.kind == .Invalid_Config && output == old)
			} else {
				testing.expect(t, e.kind == .None && n == size && output[0] == (expected[0] | u8(leading)))
				v, c, error := integer_decode(output[:n], sample.prefix, max(u64))
				testing.expect(t, error.kind == .None && c == n && v == sample.value)
			}
		}

		for cap in 0 ..< size {
			old := output
			n, e := integer_encode(output[:cap], sample.value, sample.prefix, 0)
			testing.expect(t, n == 0 && e.kind == .Destination_Undersized && output == old)
		}
	}

	// RFC7541 AppendixC.1; also independently checked against Go fixtures.
	n, e := integer_encoded_size(1337, 5)
	testing.expect(t, n == 3 && e.kind == .None)
	wire := [3]u8{0x1f, 0x9a, 0x0a}
	v, c, de := integer_decode(wire[:], 5, 1337)
	testing.expect(t, de.kind == .None && v == 1337 && c == 3)
	v, c, de = integer_decode(wire[:], 5, 1336)
	hpack_test_clean_error(t, v, c, de, .Limit_Exceeded)
}

hpack_test_integer_errors :: proc(t: ^testing.T) {
	out: [16]u8

	for &b in out {
		b = 0xa5
	}

	old := out

	for width in ([2]u8{0, 9}) {
		_, e := integer_encoded_size(0, width)
		testing.expect_value(t, e.kind, .Invalid_Config)
		_, ee := integer_encode(out[:], 0, width, 0)
		testing.expect(t, ee.kind == .Invalid_Config && out == old)
		v, c, de := integer_decode(nil, width, 0)
		hpack_test_clean_error(t, v, c, de, .Invalid_Config)
	}

	for cap in ([2]u8{0, 12}) {
		v, c, e := integer_decode(nil, 7, max(u64), cap)
		hpack_test_clean_error(t, v, c, e, .Invalid_Config)
	}

	zero := [1]u8{0}
	v, c, e := integer_decode(zero[:], 7, 0)
	testing.expect(t, v == 0 && c == 1 && e.kind == .None)
	one := [1]u8{1}
	v, c, e = integer_decode(one[:], 7, 0)
	hpack_test_clean_error(t, v, c, e, .Limit_Exceeded)
	incomplete := [1]u8{0x7f}
	v, c, e = integer_decode(incomplete[:], 7, max(u64), 1)
	hpack_test_clean_error(t, v, c, e, .Limit_Exceeded)
	// Overflow rather than modulo reduction at the final63-bit group.
	overflow := [11]u8{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2}
	v, c, e = integer_decode(overflow[:], 8, max(u64))
	hpack_test_clean_error(t, v, c, e, .Integer_Overflow)
	// Redundant zero groups are legal within the finite octet cap.
	overlong: [12]u8
	overlong[0] = 0xff

	for i in 1 ..< 10 {
		overlong[i] = 0x80
	}

	v, c, e = integer_decode(overlong[:11], 8, max(u64))
	testing.expect(t, v == 255 && c == 11 && e.kind == .None)
	overlong[10] = 0x80
	v, c, e = integer_decode(overlong[:], 8, max(u64))
	hpack_test_clean_error(t, v, c, e, .Limit_Exceeded)
}

hpack_test_huffman_vectors :: proc(t: ^testing.T) {
	for sample in HPACK_TEST_HUFFMAN {
		source_buf, wire_buf, encoded, decoded: [1024]u8
		source := hpack_test_hex(source_buf[:], sample.plain)
		wire := hpack_test_hex(wire_buf[:], sample.wire)
		size, se := huffman_encoded_size(source, 1024)
		testing.expect(t, se.kind == .None && size == len(wire))
		n, e := huffman_encode(encoded[:], source, 1024)
		testing.expect(t, e.kind == .None && n == size && bytes.equal(encoded[:n], wire))
		written, de := huffman_decode(decoded[:], wire, 1024)
		testing.expect(t, de.kind == .None && written == len(source) && bytes.equal(decoded[:written], source))
	}

	// Every table symbol is a leaf of its exact normative bit path. Encoder
	// takes octets only: EOS256 is verified as data, then rejected in decoding.
	for code, symbol in HUFFMAN_CODES {
		node := i16(0)

		for step in 0 ..< int(code.width) {
			node = HUFFMAN_NODES[node].child[(code.bits >> uint(int(code.width) - 1 - step)) & 1]
			testing.expect(t, node >= 0)
		}

		testing.expect_value(t, int(HUFFMAN_NODES[node].symbol), symbol)
	}

	eos := [4]u8{0xff, 0xff, 0xff, 0xff}
	dst: [16]u8
	_, e := huffman_decode(dst[:], eos[:], 16)
	testing.expect_value(t, e.kind, .Invalid_Huffman)
}

// Exhaust every one-/two-octet input against independently computed Go
// classification+decoded bytes. Digest framing is width,wire,status,u16len,plain.
hpack_test_huffman_short_oracle :: proc(t: ^testing.T) {
	hash: sha2.Context_256
	sha2.init_256(&hash)
	valid, invalid: [2]int

	for width in 1 ..= 2 {
		for value in 0 ..< (1 << uint(width * 8)) {
			wire: [2]u8

			if width == 1 {
				wire[0] = u8(value)
			} else {
				wire[0], wire[1] = u8(value >> 8), u8(value)
			}

			decoded: [8]u8

			for &b in decoded {
				b = 0xa5
			}

			old := decoded
			n, e := huffman_decode(decoded[:], wire[:width], 8)
			status := u8(0)

			if e.kind == .None {
				status = 1
				valid[width - 1] += 1
			} else {
				invalid[width - 1] += 1
				testing.expect(t, e.kind == .Invalid_Huffman && n == 0 && decoded == old)
			}

			header := [1]u8{u8(width)}
			sha2.update(&hash, header[:])
			sha2.update(&hash, wire[:width])
			marker := [3]u8{status, u8(n >> 8), u8(n)}
			sha2.update(&hash, marker[:])
			sha2.update(&hash, decoded[:n])
		}
	}

	digest, expected: [32]u8
	sha2.final(&hash, digest[:])
	_ = hpack_test_hex(expected[:], HPACK_TEST_SHORT_DIGEST)
	testing.expect_value(t, digest, expected)
	testing.expect_value(t, valid, [2]int{74, 14717})
	testing.expect_value(t, invalid, [2]int{182, 50819})
}

hpack_test_huffman_errors :: proc(t: ^testing.T) {
	source := [1]u8{'a'}
	encoded := [1]u8{0x1f}
	dst: [64]u8
	for &b in dst {b = 0xa5}; old := dst

	for sample in ([][4]u8{{0xff, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}, {0x18, 0, 0, 0}, {0x1f, 0xff, 0, 0}}) {
		wire := sample
		size := 1

		if wire[1] == 0xff {
			size = 2
		}

		if wire[3] == 0xff {
			size = 4
		}

		n, e := huffman_decode(dst[:], wire[:size], 64)
		testing.expect(t, n == 0 && e.kind == .Invalid_Huffman && dst == old)
	}

	n, e := huffman_encode(dst[:], source[:], 0)
	testing.expect(t, n == 0 && e.kind == .Limit_Exceeded && dst == old)
	n, e = huffman_decode(dst[:], encoded[:], 0)
	testing.expect(t, n == 0 && e.kind == .Limit_Exceeded && dst == old)
	n, e = huffman_decode(dst[:0], encoded[:], 1)
	testing.expect(t, n == 0 && e.kind == .Destination_Undersized && dst == old)
	n, e = huffman_encode(dst[:0], source[:], 1)
	testing.expect(t, n == 0 && e.kind == .Destination_Undersized && dst == old)
	n, e = huffman_decode(dst[:], nil, MAX_STRING_BYTES + 1)
	testing.expect(t, n == 0 && e.kind == .Invalid_Config && dst == old)
	n, e = huffman_encode(dst[:], nil, MAX_STRING_BYTES + 1)
	testing.expect(t, n == 0 && e.kind == .Invalid_Config && dst == old)
	n, e = huffman_encode(nil, nil, 0)
	testing.expect(t, n == 0 && e.kind == .None)
	n, e = huffman_decode(nil, nil, 0)
	testing.expect(t, n == 0 && e.kind == .None)
	// Both directions reject exact and partial aliases without touching inputs.
	for offset in 0 ..< 2 {
		storage: [8]u8
		storage[1] = 'a'
		before := storage
		n, e = huffman_encode(storage[offset:], storage[1:2], 1)
		if offset == 0 { 	// one-byte output at0 is disjoint, valid
			testing.expect_value(t, e.kind, .None)
		} else {
			testing.expect(t, e.kind == .Overlapping_Buffers && n == 0 && storage == before)
		}
	}

	partial: [8]u8
	partial[1] = 0
	before_partial := partial
	n, e = huffman_encode(partial[:2], partial[1:2], 1)
	testing.expect(t, n == 0 && e.kind == .Overlapping_Buffers && partial == before_partial)
	storage := [8]u8{0x1f, 0, 0, 0, 0, 0, 0, 0}
	before := storage
	n, e = huffman_decode(storage[:], storage[:1], 1)
	testing.expect(t, n == 0 && e.kind == .Overlapping_Buffers && storage == before)
	// Expanded output overlaps the source only at its second byte.
	double := [8]u8{0, 0, 0x18, 0xff, 0, 0, 0, 0}
	before_double := double
	n, e = huffman_decode(double[1:], double[2:4], 2)
	testing.expect(t, n == 0 && e.kind == .Overlapping_Buffers && double == before_double)
}

hpack_test_strings :: proc(t: ^testing.T) {
	samples := []string{"", "www.example.com", "custom-key", "custom-header", "password", "secret", "\x00\xff\r\n"}

	for value in samples {
		for use_huffman in ([2]bool{false, true}) {
			wire, out: [256]u8
			size, e := string_encode(wire[:], value, use_huffman)
			testing.expect_value(t, e.kind, .None)
			decoded, consumed, de := string_decode(out[:], wire[:size])
			testing.expect(t, de.kind == .None && consumed == size && decoded == value)

			if len(decoded) > 0 {
				testing.expect_value(t, raw_data(decoded), raw_data(out[:]))
			}

			for cut in 0 ..< size {
				old := out
				v, n, ce := string_decode(out[:], wire[:cut])
				testing.expect(t, v == "" && n == 0 && ce.kind == .Need_Input && out == old)
			}

			// Subsequent input is not consumed or changed.
			wire[size], wire[size + 1] = 0xfa, 0xce
			old_wire := wire
			v, n, tail := string_decode(out[:], wire[:size + 2])
			testing.expect(t, tail.kind == .None && n == size && v == value && wire == old_wire)
		}
	}

	// RFC7541 C.4.1 authority string, with H flag/encoded length.
	wire: [64]u8
	encoded := hpack_test_hex(wire[:], "8cf1e3c2e5f23a6ba0ab90f4ff")
	out: [64]u8
	value, n, e := string_decode(out[:], encoded)
	testing.expect(t, e.kind == .None && n == 13 && value == "www.example.com")
}

hpack_test_string_errors :: proc(t: ^testing.T) {
	storage: [128]u8
	copy(storage[1:], []u8{'a', 'b', 'c'})
	before := storage

	for use_huffman in ([2]bool{false, true}) {
		n, e := string_encode(storage[:], string(storage[1:4]), use_huffman)
		testing.expect(t, n == 0 && e.kind == .Overlapping_Buffers && storage == before)
	}

	wire := [8]u8{1, 'a', 0xfa, 0xce, 0, 0, 0, 0}
	old_wire := wire
	// Output aliases prefix, value, or trailing unconsumed input: reject all.
	for offset in 0 ..< 4 {
		v, n, e := string_decode(wire[offset:], wire[:4])
		testing.expect(t, v == "" && n == 0 && e.kind == .Overlapping_Buffers && wire == old_wire)
	}

	dst: [32]u8

	for &b in dst {
		b = 0xa5
	}

	old := dst
	limits := DEFAULT_LIMITS
	limits.string_bytes = 0
	n, e := string_encode(dst[:], "a", false, limits)
	testing.expect(t, n == 0 && e.kind == .Limit_Exceeded && dst == old)
	v, c, de := string_decode(dst[:], wire[:2], limits)
	testing.expect(t, v == "" && c == 0 && de.kind == .Limit_Exceeded && dst == old)
	limits = DEFAULT_LIMITS
	limits.encoded_block_bytes = 0
	n, e = string_encode(dst[:], "", false, limits)
	testing.expect(t, n == 0 && e.kind == .Limit_Exceeded && dst == old)
	empty := [1]u8{0}
	v, c, de = string_decode(dst[:], empty[:], limits)
	testing.expect(t, v == "" && c == 0 && de.kind == .Limit_Exceeded && dst == old)
	limits = DEFAULT_LIMITS
	limits.integer_octets = 1
	long: [128]u8
	n, e = string_encode(dst[:], string(long[:]), false, limits)
	testing.expect(t, n == 0 && e.kind == .Limit_Exceeded && dst == old)
	short := [2]u8{0x7f, 0}
	v, c, de = string_decode(dst[:], short[:], limits)
	testing.expect(t, v == "" && c == 0 && de.kind == .Limit_Exceeded && dst == old)
	n, e = string_encode(dst[:0], "a", false)
	testing.expect(t, n == 0 && e.kind == .Destination_Undersized && dst == old)
	v, c, de = string_decode(dst[:0], wire[:2])
	testing.expect(t, v == "" && c == 0 && de.kind == .Destination_Undersized && dst == old)
	malformed := [5]u8{0x84, 0xff, 0xff, 0xff, 0xff}
	v, c, de = string_decode(dst[:], malformed[:])
	testing.expect(t, v == "" && c == 0 && de.kind == .Invalid_Huffman && dst == old)
	limits = DEFAULT_LIMITS
	limits.integer_octets = 0
	n, e = string_encode(dst[:], "a", false, limits)
	testing.expect(t, n == 0 && e.kind == .Invalid_Config && dst == old)
	v, c, de = string_decode(dst[:], nil, limits)
	testing.expect(t, v == "" && c == 0 && de.kind == .Invalid_Config && dst == old)
}

hpack_test_hard_caps :: proc(t: ^testing.T, allocator: mem.Allocator) {
	source := make([]u8, int(MAX_STRING_BYTES) + 1, allocator)
	defer delete(source, allocator)
	wire := make([]u8, int(MAX_ENCODED_BLOCK_BYTES) + 1, allocator)
	defer delete(wire, allocator)
	decoded := make([]u8, int(MAX_STRING_BYTES), allocator)
	defer delete(decoded, allocator)

	for &b in source {
		b = 'a'
	}

	n, e := huffman_encode(wire, source, MAX_STRING_BYTES)
	testing.expect(t, n == 0 && e.kind == .Limit_Exceeded)
	n, e = huffman_decode(decoded, wire, MAX_STRING_BYTES)
	testing.expect(t, n == 0 && e.kind == .Limit_Exceeded)
	n, e = huffman_encode(wire, source[:len(source) - 1], MAX_STRING_BYTES)
	testing.expect(t, e.kind == .None && n == int(MAX_STRING_BYTES) * 5 / 8)
	count, de := huffman_decode(decoded, wire[:n], MAX_STRING_BYTES)
	testing.expect(t, de.kind == .None && count == len(decoded) && bytes.equal(decoded, source[:len(decoded)]))

	for &b in source {
		b = 0
	}

	hash: sha2.Context_256
	sha2.init_256(&hash)
	sha2.update(&hash, wire)
	before_hash: [32]u8
	sha2.final(&hash, before_hash[:])
	_, over := huffman_encode(wire, source[:len(source) - 1], MAX_STRING_BYTES)
	sha2.init_256(&hash)
	sha2.update(&hash, wire)
	after_hash: [32]u8
	sha2.final(&hash, after_hash[:])
	testing.expect(t, over.kind == .Limit_Exceeded && before_hash == after_hash)
}

@(test)
hpack_primitives_conformance :: proc(t: ^testing.T) {
	saved := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	defer context = saved
	hpack_test_integer_vectors(t)
	hpack_test_integer_errors(t)
	hpack_test_huffman_vectors(t)
	hpack_test_huffman_short_oracle(t)
	hpack_test_huffman_errors(t)
	hpack_test_strings(t)
	hpack_test_string_errors(t)
	// Fixture backing is explicit outside the tested ambient allocator.
	hpack_test_hard_caps(t, saved.allocator)
}
