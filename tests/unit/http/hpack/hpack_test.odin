package hpack

import "core:bytes"
import "core:crypto/sha2"
import "core:mem"
import "core:testing"
import rt "base:runtime"

@(rodata)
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

@(rodata)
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

hpack_test_clean_error :: proc(t: ^testing.T, value: u64, n: int, e: Error, want: HPACK_Error) {
	testing.expect(t, value == 0 && n == 0 && e == want)
}

hpack_test_integer_vectors :: proc(t: ^testing.T) {
	for sample in HPACK_TEST_INTEGERS {
		expected_storage, output: [16]u8
		expected := hpack_test_hex(expected_storage[:], sample.wire)
		size, se := integer_encoded_size(sample.value, sample.prefix)
		testing.expect(t, se == nil && size == len(expected))
		encoded, encode_error := integer_encode(output[:], sample.value, sample.prefix, 0)
		testing.expect(t, encode_error == nil && encoded == size && bytes.equal(output[:encoded], expected))
		value, consumed, de := integer_decode(expected, sample.prefix, max(u64))
		testing.expect(t, de == nil && consumed == size && value == sample.value)

		for cut in 0 ..< len(expected) {
			v, c, error := integer_decode(expected[:cut], sample.prefix, max(u64))
			hpack_test_clean_error(t, v, c, error, .Need_Input)
		}

		for leading in 0 ..= 255 {
			mask := (u64(1) << uint(sample.prefix)) - 1
			old := output
			n, e := integer_encode(output[:], sample.value, sample.prefix, u8(leading))

			if u64(leading) & mask != 0 {
				testing.expect(t, n == 0 && e == .Invalid_Config && output == old)
			} else {
				testing.expect(t, e == nil && n == size && output[0] == (expected[0] | u8(leading)))
				v, c, error := integer_decode(output[:n], sample.prefix, max(u64))
				testing.expect(t, error == nil && c == n && v == sample.value)
			}
		}

		for cap in 0 ..< size {
			old := output
			n, e := integer_encode(output[:cap], sample.value, sample.prefix, 0)
			testing.expect(t, n == 0 && e == .Destination_Undersized && output == old)
		}
	}

	n, e := integer_encoded_size(1337, 5)
	testing.expect(t, n == 3 && e == nil)
	wire := [3]u8{0x1f, 0x9a, 0x0a}
	v, c, de := integer_decode(wire[:], 5, 1337)
	testing.expect(t, de == nil && v == 1337 && c == 3)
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
		testing.expect_value(t, e, .Invalid_Config)
		_, ee := integer_encode(out[:], 0, width, 0)
		testing.expect(t, ee == .Invalid_Config && out == old)
		v, c, de := integer_decode(nil, width, 0)
		hpack_test_clean_error(t, v, c, de, .Invalid_Config)
	}

	for cap in ([2]u8{0, 12}) {
		v, c, e := integer_decode(nil, 7, max(u64), cap)
		hpack_test_clean_error(t, v, c, e, .Invalid_Config)
	}

	zero := [1]u8{0}
	v, c, e := integer_decode(zero[:], 7, 0)
	testing.expect(t, v == 0 && c == 1 && e == nil)
	one := [1]u8{1}
	v, c, e = integer_decode(one[:], 7, 0)
	hpack_test_clean_error(t, v, c, e, .Limit_Exceeded)
	incomplete := [1]u8{0x7f}
	v, c, e = integer_decode(incomplete[:], 7, max(u64), 1)
	hpack_test_clean_error(t, v, c, e, .Limit_Exceeded)
	overflow := [11]u8{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2}
	v, c, e = integer_decode(overflow[:], 8, max(u64))
	hpack_test_clean_error(t, v, c, e, .Integer_Overflow)
	overlong: [12]u8
	overlong[0] = 0xff

	for i in 1 ..< 10 {
		overlong[i] = 0x80
	}

	v, c, e = integer_decode(overlong[:11], 8, max(u64))
	testing.expect(t, v == 255 && c == 11 && e == nil)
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
		testing.expect(t, se == nil && size == len(wire))
		n, e := huffman_encode(encoded[:], source, 1024)
		testing.expect(t, e == nil && n == size && bytes.equal(encoded[:n], wire))
		written, de := huffman_decode(decoded[:], wire, 1024)
		testing.expect(t, de == nil && written == len(source) && bytes.equal(decoded[:written], source))
	}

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
	testing.expect_value(t, e, .Invalid_Huffman)
}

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

			if e == nil {
				status = 1
				valid[width - 1] += 1
			} else {
				invalid[width - 1] += 1
				testing.expect(t, e == .Invalid_Huffman && n == 0 && decoded == old)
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
		testing.expect(t, n == 0 && e == .Invalid_Huffman && dst == old)
	}

	n, e := huffman_encode(dst[:], source[:], 0)
	testing.expect(t, n == 0 && e == .Limit_Exceeded && dst == old)
	n, e = huffman_decode(dst[:], encoded[:], 0)
	testing.expect(t, n == 0 && e == .Limit_Exceeded && dst == old)
	n, e = huffman_decode(dst[:0], encoded[:], 1)
	testing.expect(t, n == 0 && e == .Destination_Undersized && dst == old)
	n, e = huffman_encode(dst[:0], source[:], 1)
	testing.expect(t, n == 0 && e == .Destination_Undersized && dst == old)
	n, e = huffman_decode(dst[:], nil, MAX_STRING_BYTES + 1)
	testing.expect(t, n == 0 && e == .Invalid_Config && dst == old)
	n, e = huffman_encode(dst[:], nil, MAX_STRING_BYTES + 1)
	testing.expect(t, n == 0 && e == .Invalid_Config && dst == old)
	n, e = huffman_encode(nil, nil, 0)
	testing.expect(t, n == 0 && e == nil)
	n, e = huffman_decode(nil, nil, 0)
	testing.expect(t, n == 0 && e == nil)
	for offset in 0 ..< 2 {
		storage: [8]u8
		storage[1] = 'a'
		before := storage
		n, e = huffman_encode(storage[offset:], storage[1:2], 1)
		if offset == 0 {
			testing.expect_value(t, e, nil)
		} else {
			testing.expect(t, e == .Overlapping_Buffers && n == 0 && storage == before)
		}
	}

	partial: [8]u8
	partial[1] = 0
	before_partial := partial
	n, e = huffman_encode(partial[:2], partial[1:2], 1)
	testing.expect(t, n == 0 && e == .Overlapping_Buffers && partial == before_partial)
	storage := [8]u8{0x1f, 0, 0, 0, 0, 0, 0, 0}
	before := storage
	n, e = huffman_decode(storage[:], storage[:1], 1)
	testing.expect(t, n == 0 && e == .Overlapping_Buffers && storage == before)
	double := [8]u8{0, 0, 0x18, 0xff, 0, 0, 0, 0}
	before_double := double
	n, e = huffman_decode(double[1:], double[2:4], 2)
	testing.expect(t, n == 0 && e == .Overlapping_Buffers && double == before_double)
}

hpack_test_strings :: proc(t: ^testing.T) {
	samples := []string{"", "www.example.com", "custom-key", "custom-header", "password", "secret", "\x00\xff\r\n"}

	for value in samples {
		for use_huffman in ([2]bool{false, true}) {
			wire, out: [256]u8
			size, e := string_encode(wire[:], value, use_huffman)
			testing.expect_value(t, e, nil)
			decoded, consumed, de := string_decode(out[:], wire[:size])
			testing.expect(t, de == nil && consumed == size && decoded == value)

			if len(decoded) > 0 {
				testing.expect_value(t, raw_data(decoded), raw_data(out[:]))
			}

			for cut in 0 ..< size {
				old := out
				v, n, ce := string_decode(out[:], wire[:cut])
				testing.expect(t, v == "" && n == 0 && ce == .Need_Input && out == old)
			}

			wire[size], wire[size + 1] = 0xfa, 0xce
			old_wire := wire
			v, n, tail := string_decode(out[:], wire[:size + 2])
			testing.expect(t, tail == nil && n == size && v == value && wire == old_wire)
		}
	}

	wire: [64]u8
	encoded := hpack_test_hex(wire[:], "8cf1e3c2e5f23a6ba0ab90f4ff")
	out: [64]u8
	value, n, e := string_decode(out[:], encoded)
	testing.expect(t, e == nil && n == 13 && value == "www.example.com")
}

hpack_test_string_errors :: proc(t: ^testing.T) {
	storage: [128]u8
	copy(storage[1:], []u8{'a', 'b', 'c'})
	before := storage

	for use_huffman in ([2]bool{false, true}) {
		n, e := string_encode(storage[:], string(storage[1:4]), use_huffman)
		testing.expect(t, n == 0 && e == .Overlapping_Buffers && storage == before)
	}

	wire := [8]u8{1, 'a', 0xfa, 0xce, 0, 0, 0, 0}
	old_wire := wire
	for offset in 0 ..< 4 {
		v, n, e := string_decode(wire[offset:], wire[:4])
		testing.expect(t, v == "" && n == 0 && e == .Overlapping_Buffers && wire == old_wire)
	}

	dst: [32]u8

	for &b in dst {
		b = 0xa5
	}

	old := dst
	limits := DEFAULT_LIMITS
	limits.string_bytes = 0
	n, e := string_encode(dst[:], "a", false, limits)
	testing.expect(t, n == 0 && e == .Limit_Exceeded && dst == old)
	v, c, de := string_decode(dst[:], wire[:2], limits)
	testing.expect(t, v == "" && c == 0 && de == .Limit_Exceeded && dst == old)
	limits = DEFAULT_LIMITS
	limits.encoded_block_bytes = 0
	n, e = string_encode(dst[:], "", false, limits)
	testing.expect(t, n == 0 && e == .Limit_Exceeded && dst == old)
	empty := [1]u8{0}
	v, c, de = string_decode(dst[:], empty[:], limits)
	testing.expect(t, v == "" && c == 0 && de == .Limit_Exceeded && dst == old)
	limits = DEFAULT_LIMITS
	limits.integer_octets = 1
	long: [128]u8
	n, e = string_encode(dst[:], string(long[:]), false, limits)
	testing.expect(t, n == 0 && e == .Limit_Exceeded && dst == old)
	short := [2]u8{0x7f, 0}
	v, c, de = string_decode(dst[:], short[:], limits)
	testing.expect(t, v == "" && c == 0 && de == .Limit_Exceeded && dst == old)
	n, e = string_encode(dst[:0], "a", false)
	testing.expect(t, n == 0 && e == .Destination_Undersized && dst == old)
	v, c, de = string_decode(dst[:0], wire[:2])
	testing.expect(t, v == "" && c == 0 && de == .Destination_Undersized && dst == old)
	malformed := [5]u8{0x84, 0xff, 0xff, 0xff, 0xff}
	v, c, de = string_decode(dst[:], malformed[:])
	testing.expect(t, v == "" && c == 0 && de == .Invalid_Huffman && dst == old)
	limits = DEFAULT_LIMITS
	limits.integer_octets = 0
	n, e = string_encode(dst[:], "a", false, limits)
	testing.expect(t, n == 0 && e == .Invalid_Config && dst == old)
	v, c, de = string_decode(dst[:], nil, limits)
	testing.expect(t, v == "" && c == 0 && de == .Invalid_Config && dst == old)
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
	testing.expect(t, n == 0 && e == .Limit_Exceeded)
	n, e = huffman_decode(decoded, wire, MAX_STRING_BYTES)
	testing.expect(t, n == 0 && e == .Limit_Exceeded)
	n, e = huffman_encode(wire, source[:len(source) - 1], MAX_STRING_BYTES)
	testing.expect(t, e == nil && n == int(MAX_STRING_BYTES) * 5 / 8)
	count, de := huffman_decode(decoded, wire[:n], MAX_STRING_BYTES)
	testing.expect(t, de == nil && count == len(decoded) && bytes.equal(decoded, source[:len(decoded)]))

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
	testing.expect(t, over == .Limit_Exceeded && before_hash == after_hash)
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
	hpack_test_hard_caps(t, saved.allocator)
}

huffman_reference :: proc(src: []u8, limit: u32, out: []u8) -> (count: int, kind: HPACK_Error) {
	node := i16(0)
	decoded := 0
	tail_bits := 0

	for octet in src {
		for bit_index in 0 ..< 8 {
			bit := (octet >> uint(7 - bit_index)) & 1
			node = HUFFMAN_NODES[node].child[bit]

			if node < 0 {
				return 0, .Invalid_Huffman
			}

			tail_bits += 1
			symbol := HUFFMAN_NODES[node].symbol

			if symbol < 0 {
				continue
			}

			if symbol == 256 {
				return 0, .Invalid_Huffman
			}

			if decoded < len(out) {
				out[decoded] = u8(symbol)
			}

			decoded += 1

			if u64(decoded) > u64(limit) {
				return 0, .Limit_Exceeded
			}

			node = 0
			tail_bits = 0
		}
	}

	if tail_bits > 7 {
		return 0, .Invalid_Huffman
	}

	if tail_bits > 0 {
		padding := (u8(1) << uint(tail_bits)) - 1

		if src[len(src) - 1] & padding != padding {
			return 0, .Invalid_Huffman
		}
	}

	return decoded, .None
}

huffman_compare :: proc(t: ^testing.T, src: []u8, limits: []u32) -> bool {
	reference: [512]u8
	actual: [512]u8

	for limit in limits {
		want_count, want_kind := huffman_reference(src, limit, reference[:])
		got_count, got_error := huffman_decoded_size(src, limit)

		if want_count != got_count || want_kind != got_error {
			testing.expectf(
				t,
				false,
				"size mismatch src=%v limit=%d want=(%d,%v) got=(%d,%v)",
				src,
				limit,
				want_count,
				want_kind,
				got_count,
				got_error,
			)
			return false
		}

		if want_kind == .None {
			huffman_decode_write(actual[:want_count], src)

			if string(actual[:want_count]) != string(reference[:want_count]) {
				testing.expectf(t, false, "write mismatch src=%v", src)
				return false
			}
		}
	}

	return true
}

@(test)
huffman_decoder_matches_bitwise_reference_exhaustive_short :: proc(t: ^testing.T) {
	limits := [?]u32{0, 1, 2, 3, MAX_STRING_BYTES}
	src: [3]u8

	for a in 0 ..< 256 {
		src[0] = u8(a)
		if !huffman_compare(t, src[:1], limits[:]) {
			return
		}

		for b in 0 ..< 256 {
			src[1] = u8(b)
			if !huffman_compare(t, src[:2], limits[:]) {
				return
			}
		}
	}

	for a in 0 ..< 256 {
		for b := 0; b < 256; b += 1 {
			for c := 0; c < 256; c += 7 {
				src = {u8(a), u8(b), u8(c)}
				if !huffman_compare(t, src[:], limits[:]) {
					return
				}
			}
		}
	}

	src = {0xff, 0xff, 0xff}
	huffman_compare(t, src[:], limits[:])
}

@(test)
huffman_decoder_matches_bitwise_reference_random_and_adversarial :: proc(t: ^testing.T) {
	state := u64(0x2545f4914f6cdd1d)
	next :: proc(state: ^u64) -> u64 {
		state^ ~= state^ << 13
		state^ ~= state^ >> 7
		state^ ~= state^ << 17
		return state^
	}

	src: [96]u8
	encoded: [256]u8
	plain: [64]u8

	for round in 0 ..< 200_000 {
		length := int(next(&state) % 40)
		mode := round % 5

		switch mode {
		case 0:
			for i in 0 ..< length {
				src[i] = u8(next(&state))
			}
		case 1:
			for i in 0 ..< length {
				src[i] = 0xff if next(&state) % 8 != 0 else u8(next(&state))
			}
		case 2:
			count := int(next(&state) % 30)

			for i in 0 ..< count {
				plain[i] = u8(next(&state))
			}

			size, _ := huffman_encoded_size(plain[:count], MAX_STRING_BYTES)
			huffman_encode_write(encoded[:size], plain[:count])
			length = size
			copy(src[:], encoded[:size])

			if length > 0 && next(&state) % 2 == 0 {
				src[next(&state) % u64(length)] ~= u8(1) << (next(&state) % 8)
			}

			if next(&state) % 4 == 0 && length > 0 {
				length -= 1
			}
		case 3:
			count := int(next(&state) % 20)

			for i in 0 ..< count {
				plain[i] = u8(32 + next(&state) % 90)
			}

			size, _ := huffman_encoded_size(plain[:count], MAX_STRING_BYTES)
			huffman_encode_write(encoded[:size], plain[:count])
			copy(src[:], encoded[:size])
			length = size

			if length < len(src) {
				src[length] = u8(next(&state))
				length += 1
			}
		case:
			octet := u8(next(&state))

			for i in 0 ..< length {
				src[i] = octet
			}
		}

		reference: [512]u8
		count, kind := huffman_reference(src[:length], MAX_STRING_BYTES, reference[:])
		limits := [?]u32{0, 1, u32(max(count - 1, 0)), u32(count), u32(count + 1), MAX_STRING_BYTES}
		if !huffman_compare(t, src[:length], limits[:]) {
			return
		}
		_ = kind
	}
}

@(test)
huffman_decode_round_trips_every_octet :: proc(t: ^testing.T) {
	plain: [256]u8
	encoded: [1024]u8
	decoded: [256]u8

	for i in 0 ..< 256 {
		plain[i] = u8(i)
	}

	size, size_error := huffman_encoded_size(plain[:], MAX_STRING_BYTES)
	testing.expect_value(t, size_error, HPACK_Error.None)
	written, encode_error := huffman_encode(encoded[:size], plain[:], MAX_STRING_BYTES)
	testing.expect(t, encode_error == nil && written == size)
	count, decode_error := huffman_decode(decoded[:], encoded[:size], MAX_STRING_BYTES)
	testing.expect(t, decode_error == nil && count == 256)
	testing.expect(t, string(decoded[:]) == string(plain[:]))
}

block_test_fields :: proc(t: ^testing.T, actual, expected: []Field) {
	testing.expect_value(t, len(actual), len(expected))

	for field, i in actual {
		if i >= len(expected) {
			break
		}; testing.expect_value(t, field, expected[i])
	}
}

block_test_decode :: proc(d: ^Decoder, s: ^Field_Section, wire: []u8, budget: u32 = 64) -> Block_Result {
	if error := decoder_begin(d, s); error != nil {
		return {status = .Failed, error = error}
	}

	at := 0
	result: Block_Result

	for {
		result = decoder_feed(d, wire[at:], true, budget)
		at += result.consumed

		if result.status != .Yield {
			break
		}
	}

	return result
}

@(test)
hpack_block_limits :: proc(t: ^testing.T) {
	block_test_updates(t)
	block_test_malformed(t)
	block_test_transaction(t)
	block_test_ownership(t)
	block_test_allocations(t)
	block_test_grants(t)
	block_test_reuse_and_maximum(t)
	block_test_reentrant_disposal(t)
}

block_test_updates :: proc(t: ^testing.T) {
	d: Decoder
	e: Encoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer encoder_destroy(&e)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for size in ([]u32{128, 0, 256}) {
		testing.expect_value(t, encoder_set_allowed(&e, size), nil)
		testing.expect_value(t, decoder_set_allowed(&d, size), nil)
	}

	output: [128]u8
	n, error := encoder_encode(&e, output[:], nil, false)
	testing.expect_value(t, error, nil)
	testing.expect(t, bytes.equal(output[:n], []u8{0x20, 0x3f, 0xe1, 0x01}))
	testing.expect_value(t, block_test_decode(&d, &s, output[:n], 1).status, .Ready)
	testing.expect_value(t, section_reset(&s), nil)
	testing.expect_value(t, decoder_set_allowed(&d, 4096), nil)
	testing.expect_value(t, block_test_decode(&d, &s, []u8{0x82}).status, .Ready)
	testing.expect_value(t, section_reset(&s), nil)
	testing.expect_value(t, decoder_set_allowed(&d, 0), nil)
	testing.expect_value(t, block_test_decode(&d, &s, nil).error, .Invalid_Table_Update)
	testing.expect_value(t, decoder_begin(&d, &s), .Poisoned)
	limits := DEFAULT_LIMITS
	limits.table_bytes = 0
	other: Decoder
	testing.expect_value(t, decoder_init(&other, limits, 4096, rt.heap_allocator()), .Invalid_Config)
	testing.expect_value(t, decoder_init(&other, limits, 0, rt.heap_allocator()), nil)
	decoder_destroy(&other)
}

block_test_malformed :: proc(t: ^testing.T) {
	for vector in ([]struct {
			wire: []u8,
			kind: HPACK_Error,
		} {
			{[]u8{0x80}, .Invalid_Index},
			{[]u8{0xbe}, .Invalid_Index},
			{[]u8{0xff}, .Invalid_Input},
			{[]u8{0x40}, .Invalid_Input},
			{[]u8{0x00, 1, 'x'}, .Invalid_Input},
			{[]u8{0x00, 1, 'x', 0x81, 0xff}, .Invalid_Huffman},
			{[]u8{0x82, 0x20}, .Invalid_Table_Update},
			{[]u8{0x20, 0x20, 0x20}, .Invalid_Table_Update},
			{[]u8{0x3f, 0xe2, 0x1f}, .Invalid_Table_Update},
		}) {
		d: Decoder
		s: Field_Section
		testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
		testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
		result := block_test_decode(&d, &s, vector.wire, 1)
		testing.expect_value(t, result.status, .Failed)
		testing.expect_value(t, result.error, vector.kind)
		_, published := section_fields(&s)
		testing.expect(t, !published)
		testing.expect_value(t, decoder_feed(&d, nil, true, 1).error, .Poisoned)
		decoder_destroy(&d)
		section_destroy(&s)
	}

	for wire in ([]([]u8){[]u8{0x3f, 0xe1, 1}, []u8{0x82}, nil}) {
		d: Decoder
		s: Field_Section
		_ = decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator())
		_ = section_init(&s, DEFAULT_LIMITS, rt.heap_allocator())
		_ = decoder_set_allowed(&d, 0)
		_ = decoder_set_allowed(&d, 256)
		testing.expect_value(t, block_test_decode(&d, &s, wire).error, .Invalid_Table_Update)
		decoder_destroy(&d)
		section_destroy(&s)
	}

	for mode in 0 ..< 5 {
		limits := DEFAULT_LIMITS

		switch mode {
		case 0:
			limits.fields = 0; case 1:
			limits.decoded_field_bytes = 41; case 2:
			limits.string_bytes = 2; case 3:
			limits.encoded_block_bytes = 0; case 4:
			limits.integer_octets = 1
		}

		d: Decoder
		s: Field_Section
		_ = decoder_init(&d, limits, 4096, rt.heap_allocator())
		_ = section_init(&s, limits, rt.heap_allocator())
		wire := []u8{0x82}

		if mode == 2 {
			wire = []u8{0x02, 3, 'G', 'E', 'T'}
		}

		if mode == 4 {
			wire = []u8{0xff, 0x00}
		}

		result := block_test_decode(&d, &s, wire)

		if mode <= 2 {
			testing.expect_value(t, result.status, Block_Status.Ready)
			testing.expect(t, result.oversized)
			fields, ready := section_fields(&s)
			testing.expect(t, ready && len(fields) == 0)
			testing.expect_value(t, section_reset(&s), nil)
			testing.expect_value(t, decoder_begin(&d, &s), nil)
			decoder_abort(&d)
		} else {
			testing.expect_value(t, result.error, .Limit_Exceeded)
		}

		decoder_destroy(&d)
		section_destroy(&s)
	}
}

block_test_transaction :: proc(t: ^testing.T) {
	e: Encoder
	testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer encoder_destroy(&e)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	fields := []Field{{name = "x", value = "one"}}
	output: [32]u8

	for &octet in output {
		octet = 0xaa
	}

	_, error := encoder_encode(&e, output[:1], fields, false)
	testing.expect_value(t, error, .Destination_Undersized)
	n, success := encoder_encode(&e, output[:], fields, false)
	testing.expect_value(t, success, nil)
	testing.expect(t, bytes.equal(output[:n], []u8{0x40, 1, 'x', 3, 'o', 'n', 'e'}))
	n, success = encoder_encode(&e, output[:], fields, false)
	testing.expect_value(t, success, nil)
	testing.expect(t, bytes.equal(output[:n], []u8{0xbe}))
	fields[0].never_indexed = true
	n, success = encoder_encode(&e, output[:], fields, false)
	testing.expect_value(t, success, nil)
	testing.expect(t, bytes.equal(output[:n], []u8{0x1f, 0x2f, 3, 'o', 'n', 'e'}))
	alias: [8]u8
	alias[0] = 'x'
	alias[1] = 'v'
	snapshot := alias
	_, error = encoder_encode(&e, alias[:], []Field{{name = string(alias[:1]), value = "v"}}, false)
	testing.expect_value(t, error, .Overlapping_Buffers)
	testing.expect_value(t, alias, snapshot)
	testing.expect_value(t, encoder_set_allowed(&e, 0), nil)
	_, error = encoder_encode(&e, output[:0], nil, false)
	testing.expect_value(t, error, .Destination_Undersized)
	n, success = encoder_encode(&e, output[:], nil, false)
	testing.expect_value(t, success, nil)
	testing.expect(t, bytes.equal(output[:n], []u8{0x20}))
	_, error = encoder_encode(&e, mem.byte_slice(raw_data(fields), len(fields) * size_of(Field)), fields, false)
	testing.expect_value(t, error, .Overlapping_Buffers)
	n, success = encoder_encode(
		&e,
		output[:],
		[]Field{{name = "\x00\xff", value = "\x01\x80", never_indexed = true}},
		false,
		.Without,
	)
	testing.expect_value(t, success, nil)
	testing.expect(t, bytes.equal(output[:n], []u8{0x10, 2, 0, 0xff, 2, 1, 0x80}))
}

block_test_ownership :: proc(t: ^testing.T) {
	d: Decoder
	a, b: Field_Section
	_ = decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator())
	_ = section_init(&a, DEFAULT_LIMITS, rt.heap_allocator())
	_ = section_init(&b, DEFAULT_LIMITS, rt.heap_allocator())
	defer section_destroy(&a); defer section_destroy(&b)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	testing.expect_value(t, block_test_decode(&d, &a, []u8{0x40, 1, 'x', 3, 'o', 'l', 'd'}).status, .Ready)
	av, ok := section_fields(&a)
	testing.expect(t, ok)
	testing.expect_value(t, block_test_decode(&d, &b, []u8{0x20, 0x40, 1, 'y', 3, 'n', 'e', 'w'}).status, .Ready)
	decoder_destroy(&d)
	block_test_fields(t, av, []Field{{name = "x", value = "old"}})
	bv, bok := section_fields(&b)
	testing.expect(t, bok)
	block_test_fields(t, bv, []Field{{name = "y", value = "new"}})
	_ = section_reset(&a)
	_ = decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator())
	_ = decoder_begin(&d, &a)
	testing.expect_value(t, section_reset(&a), .Invalid_Input)
	section_destroy(&a)
	testing.expect_value(t, decoder_feed(&d, []u8{0x82}, false, 0).status, .Yield)
	testing.expect_value(t, decoder_set_allowed(&d, 0), .Invalid_Input)
	decoder_abort(&d)
	testing.expect_value(t, decoder_begin(&d, &a), .Poisoned)
	decoder_destroy(&d)
	testing.expect_value(t, section_reset(&a), nil)
}

block_test_allocations :: proc(t: ^testing.T) {
	for constructor in 0 ..< 3 {
		allocation_points := [3]int{0, 0, 2}
		points := allocation_points[constructor]

		for failure in 1 ..= points {
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			state := Block_Test_Fail {
				backing = mem.tracking_allocator(&track),
				fail_at = failure,
			}

			allocator := mem.Allocator {
				procedure = block_test_fail_allocator,
				data      = &state,
			}

			e: Encoder
			d: Decoder
			s: Field_Section
			error: Error

			switch constructor {
			case 0:
				error = encoder_init(&e, DEFAULT_LIMITS, 4096, allocator); case 1:
				error = decoder_init(&d, DEFAULT_LIMITS, 4096, allocator); case 2:
				error = section_init(&s, DEFAULT_LIMITS, allocator)
			}

			_, from_allocator := error.(mem.Allocator_Error)
			testing.expect(t, from_allocator)
			testing.expect_value(t, track.current_memory_allocated, i64(0))
			encoder_destroy(&e)
			decoder_destroy(&d)
			section_destroy(&s)
			testing.expect_value(t, len(track.bad_free_array), 0)
			mem.tracking_allocator_destroy(&track)
		}
	}
}

Block_Test_Fail :: struct {
	backing:              mem.Allocator,
	allocations, fail_at: int,
}

block_test_fail_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Block_Test_Fail)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.allocations += 1

		if state.allocations == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

Block_Test_Grant :: struct {
	backing:              mem.Allocator,
	calls, fail_at, mode: int,
	grant, raw_grant:     []u8,
}

block_test_grant_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Block_Test_Grant)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1

		if state.calls == state.fail_at {
			if state.mode == 1 {
				return nil, nil
			}

			requested := size

			if state.mode == 2 {
				requested = size / 2
			}

			if state.mode == 3 {
				requested = size + 1
			}

			if state.mode == 4 {
				requested = size + alignment
			}

			grant, error := state.backing.procedure(
				state.backing.data,
				mode,
				requested,
				alignment,
				old_memory,
				old_size,
				location,
			)
			assert(error == nil)
			state.raw_grant = grant

			if state.mode == 4 {
				grant = grant[1:1 + size]
			}

			state.grant = grant

			if state.mode == 0 {
				return grant, .Out_Of_Memory
			}

			return grant, nil
		}
	}
	if mode == .Free && raw_data(state.grant) != nil && old_memory == raw_data(state.grant) {
		assert(old_size == len(state.grant))
		raw := state.raw_grant
		state.grant, state.raw_grant = nil, nil
		return state.backing.procedure(state.backing.data, mode, size, alignment, raw_data(raw), len(raw), location)
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

block_test_grants :: proc(t: ^testing.T) {
	for constructor in 0 ..< 3 {
		allocation_points := [3]int{0, 0, 2}
		points := allocation_points[constructor]

		for point in 1 ..= points {
			for mode in 0 ..< 5 {
				typed := constructor == 2 && point == 2

				if mode == 4 && !typed {
					continue
				}

				track: mem.Tracking_Allocator
				mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
				state := Block_Test_Grant {
					backing = mem.tracking_allocator(&track),
					fail_at = point,
					mode    = mode,
				}

				allocator := mem.Allocator {
					procedure = block_test_grant_allocator,
					data      = &state,
				}

				e: Encoder
				d: Decoder
				s: Field_Section
				error: Error

				switch constructor {
				case 0:
					error = encoder_init(&e, DEFAULT_LIMITS, 4096, allocator); case 1:
					error = decoder_init(&d, DEFAULT_LIMITS, 4096, allocator); case 2:
					error = section_init(&s, DEFAULT_LIMITS, allocator)
				}

				testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
				testing.expect_value(t, track.current_memory_allocated, i64(0))
				encoder_destroy(&e)
				decoder_destroy(&d)
				section_destroy(&s)
				testing.expect_value(t, len(track.bad_free_array), 0)
				mem.tracking_allocator_destroy(&track)
			}
		}
	}
}

block_test_reuse_and_maximum :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	backing := mem.tracking_allocator(&track)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = backing,
		array_allocator = backing,
		block_size = 4096,
		out_band_size = 2048,
	)
	allocator := mem.dynamic_arena_allocator(&arena)
	e: Encoder
	d: Decoder
	s: Field_Section
	limits := DEFAULT_LIMITS
	limits.table_bytes = 256
	limits.encoded_block_bytes = 512
	limits.decoded_field_bytes = 512
	limits.fields = 8
	testing.expect_value(t, encoder_init(&e, limits, 256, allocator), nil)
	testing.expect_value(t, decoder_init(&d, limits, 256, allocator), nil)
	testing.expect_value(t, section_init(&s, limits, allocator), nil)
	physical, allocations := track.current_memory_allocated, track.total_allocation_count
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	output: [512]u8

	for i in 0 ..< 4096 {
		field := Field {
			name          = "entry",
			value         = "bounded-backing",
			never_indexed = i % 2 == 0,
		}

		n, error := encoder_encode(&e, output[:], []Field{field}, i % 3 == 0)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, block_test_decode(&d, &s, output[:n], 7).status, .Ready)
		actual, ok := section_fields(&s)
		testing.expect(t, ok)
		block_test_fields(t, actual, []Field{field})
		testing.expect_value(t, section_reset(&s), nil)
	}

	context = previous
	testing.expect_value(t, track.current_memory_allocated, physical)
	testing.expect_value(t, track.total_allocation_count, allocations)
	encoder_destroy(&e)
	decoder_destroy(&d)
	section_destroy(&s)
	testing.expect_value(t, track.current_memory_allocated, physical)
	mem.dynamic_arena_destroy(&arena)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	limits = {
		table_bytes         = 0,
		encoded_block_bytes = MAX_ENCODED_BLOCK_BYTES,
		decoded_field_bytes = MAX_DECODED_FIELD_BYTES,
		fields              = 1,
		string_bytes        = MAX_STRING_BYTES,
		integer_octets      = 11,
	}

	value := make([]u8, int(MAX_DECODED_FIELD_BYTES) - 32, backing)
	wire := make([]u8, int(MAX_ENCODED_BLOCK_BYTES), backing)

	for &octet, i in value {
		octet = u8(i % 251)
	}

	testing.expect_value(t, encoder_init(&e, limits, 0, backing), nil)
	testing.expect_value(t, decoder_init(&d, limits, 0, backing), nil)
	testing.expect_value(t, section_init(&s, limits, backing), nil)
	n, error := encoder_encode(&e, wire, []Field{{value = string(value)}}, false, .Without)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, block_test_decode(&d, &s, wire[:n], 8192).status, .Ready)
	actual, ok := section_fields(&s)
	testing.expect(t, ok)
	block_test_fields(t, actual, []Field{{value = string(value)}})
	encoder_destroy(&e)
	decoder_destroy(&d)
	section_destroy(&s)
	delete(value, backing)
	delete(wire, backing)
	limits = {
		integer_octets = 11,
	}

	testing.expect_value(t, encoder_init(&e, limits, 0, {}), nil)
	testing.expect_value(t, decoder_init(&d, limits, 0, {}), nil)
	testing.expect_value(t, section_init(&s, limits, {}), nil)
	n, error = encoder_encode(&e, nil, nil, false)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, block_test_decode(&d, &s, nil, 0).status, .Ready)
	encoder_destroy(&e)
	decoder_destroy(&d)
	section_destroy(&s)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

Block_Test_Reentry :: struct {
	backing:   mem.Allocator,
	owner:     rawptr,
	kind:      int,
	reentered: bool,
}

block_test_reentry_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Block_Test_Reentry)data
	if mode == .Free && !state.reentered {
		state.reentered = true

		switch state.kind {
		case 0:
			encoder_destroy(cast(^Encoder)state.owner); case 1:
			decoder_destroy(cast(^Decoder)state.owner); case 2:
			section_destroy(cast(^Field_Section)state.owner)
		}

		free(state.owner, state.backing)
		state.owner = nil
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

block_test_reentrant_disposal :: proc(t: ^testing.T) {
	for kind in 0 ..< 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		state := Block_Test_Reentry {
			backing = mem.tracking_allocator(&track),
			kind    = kind,
		}

		allocator := mem.Allocator {
			procedure = block_test_reentry_allocator,
			data      = &state,
		}

		switch kind {
		case 0:
			owner := new(Encoder, state.backing)
			state.owner = owner
			testing.expect_value(t, encoder_init(owner, DEFAULT_LIMITS, 4096, allocator), nil)
			block: [64]u8
			_, encoded := encoder_encode(owner, block[:], []Field{{name = "x-a", value = "1"}}, false)
			testing.expect_value(t, encoded, nil)
			encoder_destroy(owner)
		case 1:
			owner := new(Decoder, state.backing)
			state.owner = owner
			testing.expect_value(t, decoder_init(owner, DEFAULT_LIMITS, 4096, allocator), nil)
			section: Field_Section
			testing.expect_value(t, section_init(&section, DEFAULT_LIMITS, rt.heap_allocator()), nil)
			defer section_destroy(&section)
			testing.expect_value(t, decoder_begin(owner, &section), nil)
			testing.expect_value(t, decoder_feed(owner, []u8{0x40}, false, 1).status, Block_Status.Need_Input)
			decoder_destroy(owner)
		case 2:
			owner := new(Field_Section, state.backing)
			state.owner = owner
			testing.expect_value(t, section_init(owner, DEFAULT_LIMITS, allocator), nil)
			section_destroy(owner)
		}

		testing.expect(t, state.reentered && state.owner == nil)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
hpack_discard_mode_copy_is_bounded :: proc(t: ^testing.T) {
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)

	first := make([dynamic]u8, 0, 4005)
	defer delete(first)
	append(&first, 0x40, 0x7f, 0xa1, 0x1e)
	for _ in 0 ..< 4000 {
		append(&first, 'a')
	}
	append(&first, 0x00)
	testing.expect_value(t, block_test_decode(&d, &s, first[:]).status, .Ready)
	testing.expect_value(t, section_reset(&s), nil)

	second := make([dynamic]u8, 0, 129 + 2 * 20_000)
	defer delete(second)
	for _ in 0 ..< 129 {
		append(&second, 0x82)
	}
	for _ in 0 ..< 20_000 {
		append(&second, 0x7e, 0x00)
	}
	testing.expect(t, len(second) <= int(DEFAULT_LIMITS.encoded_block_bytes))
	result := block_test_decode(&d, &s, second[:])
	testing.expect_value(t, result.status, .Failed)
	testing.expect_value(t, result.error, .Limit_Exceeded)
}

@(test)
hpack_discard_retry_charges_once :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	limits.decoded_field_bytes = 64
	limits.table_bytes = 80
	limits.copied_bytes = 88
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, limits, 80, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, limits, rt.heap_allocator()), nil)
	defer section_destroy(&s)

	block := make([dynamic]u8, 0, 47)
	defer delete(block)
	append(&block, 0x40, 0x0a)
	append(&block, ..transmute([]u8)string("x-abcdefgh"))
	append(&block, 0x22)
	for _ in 0 ..< 34 {
		append(&block, 'v')
	}
	first := block_test_decode(&d, &s, block[:])
	testing.expect_value(t, first.status, Block_Status.Ready)
	testing.expect(t, first.oversized, "the fields were dropped")
	testing.expect_value(t, d._copied, u64(88))
	testing.expect_value(t, d._table._count, 1)
	testing.expect_value(t, section_reset(&s), nil)

	second := block_test_decode(&d, &s, []u8{0x82})
	testing.expect_value(t, second.status, Block_Status.Ready)
}

@(test)
hpack_discard_mode_with_a_table_larger_than_the_section :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	limits.table_bytes = 131072
	limits.decoded_field_bytes = 65536
	limits.string_bytes = 65536
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, limits, 131072, rt.heap_allocator()), nil)
	testing.expect_value(t, section_init(&s, limits, rt.heap_allocator()), nil)
	block := make([]u8, int(limits.fields) + 1)
	for &octet in block {
		octet = 0x82
	}
	result := block_test_decode(&d, &s, block)
	testing.expect_value(t, result.status, Block_Status.Ready)
	testing.expect(t, result.oversized, "the fields were dropped")
	fields, ready := section_fields(&s)
	testing.expect(t, ready && len(fields) == 0)
	testing.expect_value(t, section_reset(&s), nil)
	second := block_test_decode(&d, &s, []u8{0x82})
	testing.expect_value(t, second.status, Block_Status.Ready)
	fields, ready = section_fields(&s)
	testing.expect(t, ready && len(fields) == 1)
	delete(block)
	decoder_destroy(&d)
	section_destroy(&s)

	literal := make([dynamic]u8, 0, 128)
	defer delete(literal)
	append(&literal, 0x40, 0x0a)
	append(&literal, ..transmute([]u8)string("x-abcdefgh"))
	append(&literal, 0x64)
	for _ in 0 ..< 100 {
		append(&literal, 'v')
	}

	for table in ([]u32{200, 80}) {
		small := DEFAULT_LIMITS
		small.decoded_field_bytes = 64
		small.table_bytes = table
		testing.expect_value(t, decoder_init(&d, small, table, rt.heap_allocator()), nil)
		testing.expect_value(t, section_init(&s, small, rt.heap_allocator()), nil)
		outcome := block_test_decode(&d, &s, literal[:])

		if table == 200 {
			testing.expect_value(t, outcome.status, Block_Status.Failed)
			testing.expect_value(t, outcome.error, .Limit_Exceeded)
		} else {
			testing.expect_value(t, outcome.status, Block_Status.Ready)
			testing.expect(t, outcome.oversized)
			testing.expect_value(t, d._table._count, 0)
			testing.expect_value(t, section_reset(&s), nil)
			testing.expect_value(t, block_test_decode(&d, &s, []u8{0x82}).status, Block_Status.Ready)
		}

		decoder_destroy(&d)
		section_destroy(&s)
	}
}

FUZZ_ROUNDS :: 100_000

fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

fuzz_mutate :: proc(state: ^u64, wire: []u8, storage: []u8) -> []u8 {
	count := min(len(wire), len(storage))
	copy(storage[:count], wire[:count])
	length := count

	for _ in 0 ..< int(fuzz_next(state) % 4) {
		switch fuzz_next(state) % 4 {
		case 0:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] ~= u8(1) << (fuzz_next(state) % 8)
			}
		case 1:
			if length < len(storage) {
				at := int(fuzz_next(state) % u64(length + 1))
				copy(storage[at + 1:length + 1], storage[at:length])
				storage[at] = u8(fuzz_next(state))
				length += 1
			}
		case 2:
			if length > 0 {
				length -= 1 + int(fuzz_next(state) % u64(length))
			}
		case:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = u8(fuzz_next(state))
			}
		}
	}

	return storage[:length]
}

@(test)
hpack_block_decoder_survives_mutated_and_random_blocks :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	limits := Limits {
		table_bytes         = 1024,
		encoded_block_bytes = 512,
		decoded_field_bytes = 1024,
		fields              = 16,
		string_bytes        = 128,
		integer_octets      = MAX_INTEGER_OCTETS,
	}

	names := [?]string{"x-empty", ":method", ":path", "content-type", "x-a", "cookie", "accept-encoding"}
	values := [?]string{"", "GET", "/", "text/html", "gzip, br", "a=b; c=d", "0123456789abcdef"}

	encoded: [512]u8
	mutated: [640]u8

	ready, failed := 0, 0

	for round in 0 ..< FUZZ_ROUNDS {
		decoder: Decoder
		encoder: Encoder
		section: Field_Section
		testing.expect_value(t, decoder_init(&decoder, limits, 1024, rt.heap_allocator()), nil)
		testing.expect_value(t, encoder_init(&encoder, limits, 1024, rt.heap_allocator()), nil)
		testing.expect_value(t, section_init(&section, limits, rt.heap_allocator()), nil)

		fields: [6]Field
		count := int(fuzz_next(&state) % u64(len(fields) + 1))

		for i in 0 ..< count {
			fields[i] = {
				name          = names[fuzz_next(&state) % u64(len(names))],
				value         = values[fuzz_next(&state) % u64(len(values))],
				never_indexed = fuzz_next(&state) % 8 == 0,
			}
		}

		wire: []u8
		if round % 5 == 4 {
			noise := int(fuzz_next(&state) % 48)
			for i in 0 ..< noise {
				encoded[i] = u8(fuzz_next(&state))
			}
			wire = encoded[:noise]
		} else {
			size, error := encoder_encode(&encoder, encoded[:], fields[:count], fuzz_next(&state) % 2 == 0)
			testing.expect_value(t, error, nil)
			wire = fuzz_mutate(&state, encoded[:size], mutated[:])
		}

		testing.expect_value(t, decoder_begin(&decoder, &section), nil)

		at := 0
		result: Block_Result
		for _ in 0 ..< 10_000 {
			result = decoder_feed(&decoder, wire[at:], true, 1 + u32(fuzz_next(&state) % 16))
			at += result.consumed
			testing.expect(t, at <= len(wire), "the decoder consumed more than it was given")
			if result.status != .Yield || at > len(wire) {
				break
			}
		}
		testing.expect(t, result.status != .Yield, "the decoder never finished")

		failed += 1 if result.status == .Failed else 0

		if result.status == .Ready {
			ready += 1
			decoded, ok := section_fields(&section)
			testing.expect(t, ok && len(decoded) <= int(limits.fields), "a ready section holds more fields than allowed")
		}

		section_destroy(&section)
		encoder_destroy(&encoder)
		decoder_destroy(&decoder)
	}

	testing.expectf(t, ready > FUZZ_ROUNDS / 10 && failed > FUZZ_ROUNDS / 10, "the mutations should reach both outcomes: %d ready, %d failed", ready, failed)
}

Block_Vector :: struct {
	section: string,
	wire:    []u8,
	fields:  []Field,
	initial: u32,
	huffman: bool,
}

RFC_BLOCK_VECTORS :: [?]Block_Vector {
	{
		section = "C.2.1",
		wire = []u8 {
			0x40,
			0x0a,
			0x63,
			0x75,
			0x73,
			0x74,
			0x6f,
			0x6d,
			0x2d,
			0x6b,
			0x65,
			0x79,
			0x0d,
			0x63,
			0x75,
			0x73,
			0x74,
			0x6f,
			0x6d,
			0x2d,
			0x68,
			0x65,
			0x61,
			0x64,
			0x65,
			0x72,
		},
		fields = []Field{{name = "custom-key", value = "custom-header", never_indexed = false}},
		initial = 4096,
		huffman = false,
	},
	{
		section = "C.2.2",
		wire = []u8{0x04, 0x0c, 0x2f, 0x73, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2f, 0x70, 0x61, 0x74, 0x68},
		fields = []Field{{name = ":path", value = "/sample/path", never_indexed = false}},
		initial = 4096,
		huffman = false,
	},
	{
		section = "C.2.3",
		wire = []u8 {
			0x10,
			0x08,
			0x70,
			0x61,
			0x73,
			0x73,
			0x77,
			0x6f,
			0x72,
			0x64,
			0x06,
			0x73,
			0x65,
			0x63,
			0x72,
			0x65,
			0x74,
		},
		fields = []Field{{name = "password", value = "secret", never_indexed = true}},
		initial = 4096,
		huffman = false,
	},
	{
		section = "C.2.4",
		wire = []u8{0x82},
		fields = []Field{{name = ":method", value = "GET", never_indexed = false}},
		initial = 4096,
		huffman = false,
	},
	{
		section = "C.3.1",
		wire = []u8 {
			0x82,
			0x86,
			0x84,
			0x41,
			0x0f,
			0x77,
			0x77,
			0x77,
			0x2e,
			0x65,
			0x78,
			0x61,
			0x6d,
			0x70,
			0x6c,
			0x65,
			0x2e,
			0x63,
			0x6f,
			0x6d,
		},
		fields = []Field {
			{name = ":method", value = "GET", never_indexed = false},
			{name = ":scheme", value = "http", never_indexed = false},
			{name = ":path", value = "/", never_indexed = false},
			{name = ":authority", value = "www.example.com", never_indexed = false},
		},
		initial = 4096,
		huffman = false,
	},
	{
		section = "C.3.2",
		wire = []u8{0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 0x6e, 0x6f, 0x2d, 0x63, 0x61, 0x63, 0x68, 0x65},
		fields = []Field {
			{name = ":method", value = "GET", never_indexed = false},
			{name = ":scheme", value = "http", never_indexed = false},
			{name = ":path", value = "/", never_indexed = false},
			{name = ":authority", value = "www.example.com", never_indexed = false},
			{name = "cache-control", value = "no-cache", never_indexed = false},
		},
		initial = 4096,
		huffman = false,
	},
	{
		section = "C.3.3",
		wire = []u8 {
			0x82,
			0x87,
			0x85,
			0xbf,
			0x40,
			0x0a,
			0x63,
			0x75,
			0x73,
			0x74,
			0x6f,
			0x6d,
			0x2d,
			0x6b,
			0x65,
			0x79,
			0x0c,
			0x63,
			0x75,
			0x73,
			0x74,
			0x6f,
			0x6d,
			0x2d,
			0x76,
			0x61,
			0x6c,
			0x75,
			0x65,
		},
		fields = []Field {
			{name = ":method", value = "GET", never_indexed = false},
			{name = ":scheme", value = "https", never_indexed = false},
			{name = ":path", value = "/index.html", never_indexed = false},
			{name = ":authority", value = "www.example.com", never_indexed = false},
			{name = "custom-key", value = "custom-value", never_indexed = false},
		},
		initial = 4096,
		huffman = false,
	},
	{
		section = "C.4.1",
		wire = []u8 {
			0x82,
			0x86,
			0x84,
			0x41,
			0x8c,
			0xf1,
			0xe3,
			0xc2,
			0xe5,
			0xf2,
			0x3a,
			0x6b,
			0xa0,
			0xab,
			0x90,
			0xf4,
			0xff,
		},
		fields = []Field {
			{name = ":method", value = "GET", never_indexed = false},
			{name = ":scheme", value = "http", never_indexed = false},
			{name = ":path", value = "/", never_indexed = false},
			{name = ":authority", value = "www.example.com", never_indexed = false},
		},
		initial = 4096,
		huffman = true,
	},
	{
		section = "C.4.2",
		wire = []u8{0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf},
		fields = []Field {
			{name = ":method", value = "GET", never_indexed = false},
			{name = ":scheme", value = "http", never_indexed = false},
			{name = ":path", value = "/", never_indexed = false},
			{name = ":authority", value = "www.example.com", never_indexed = false},
			{name = "cache-control", value = "no-cache", never_indexed = false},
		},
		initial = 4096,
		huffman = true,
	},
	{
		section = "C.4.3",
		wire = []u8 {
			0x82,
			0x87,
			0x85,
			0xbf,
			0x40,
			0x88,
			0x25,
			0xa8,
			0x49,
			0xe9,
			0x5b,
			0xa9,
			0x7d,
			0x7f,
			0x89,
			0x25,
			0xa8,
			0x49,
			0xe9,
			0x5b,
			0xb8,
			0xe8,
			0xb4,
			0xbf,
		},
		fields = []Field {
			{name = ":method", value = "GET", never_indexed = false},
			{name = ":scheme", value = "https", never_indexed = false},
			{name = ":path", value = "/index.html", never_indexed = false},
			{name = ":authority", value = "www.example.com", never_indexed = false},
			{name = "custom-key", value = "custom-value", never_indexed = false},
		},
		initial = 4096,
		huffman = true,
	},
	{
		section = "C.5.1",
		wire = []u8 {
			0x48,
			0x03,
			0x33,
			0x30,
			0x32,
			0x58,
			0x07,
			0x70,
			0x72,
			0x69,
			0x76,
			0x61,
			0x74,
			0x65,
			0x61,
			0x1d,
			0x4d,
			0x6f,
			0x6e,
			0x2c,
			0x20,
			0x32,
			0x31,
			0x20,
			0x4f,
			0x63,
			0x74,
			0x20,
			0x32,
			0x30,
			0x31,
			0x33,
			0x20,
			0x32,
			0x30,
			0x3a,
			0x31,
			0x33,
			0x3a,
			0x32,
			0x31,
			0x20,
			0x47,
			0x4d,
			0x54,
			0x6e,
			0x17,
			0x68,
			0x74,
			0x74,
			0x70,
			0x73,
			0x3a,
			0x2f,
			0x2f,
			0x77,
			0x77,
			0x77,
			0x2e,
			0x65,
			0x78,
			0x61,
			0x6d,
			0x70,
			0x6c,
			0x65,
			0x2e,
			0x63,
			0x6f,
			0x6d,
		},
		fields = []Field {
			{name = ":status", value = "302", never_indexed = false},
			{name = "cache-control", value = "private", never_indexed = false},
			{name = "date", value = "Mon, 21 Oct 2013 20:13:21 GMT", never_indexed = false},
			{name = "location", value = "https://www.example.com", never_indexed = false},
		},
		initial = 256,
		huffman = false,
	},
	{
		section = "C.5.2",
		wire = []u8{0x48, 0x03, 0x33, 0x30, 0x37, 0xc1, 0xc0, 0xbf},
		fields = []Field {
			{name = ":status", value = "307", never_indexed = false},
			{name = "cache-control", value = "private", never_indexed = false},
			{name = "date", value = "Mon, 21 Oct 2013 20:13:21 GMT", never_indexed = false},
			{name = "location", value = "https://www.example.com", never_indexed = false},
		},
		initial = 256,
		huffman = false,
	},
	{
		section = "C.5.3",
		wire = []u8 {
			0x88,
			0xc1,
			0x61,
			0x1d,
			0x4d,
			0x6f,
			0x6e,
			0x2c,
			0x20,
			0x32,
			0x31,
			0x20,
			0x4f,
			0x63,
			0x74,
			0x20,
			0x32,
			0x30,
			0x31,
			0x33,
			0x20,
			0x32,
			0x30,
			0x3a,
			0x31,
			0x33,
			0x3a,
			0x32,
			0x32,
			0x20,
			0x47,
			0x4d,
			0x54,
			0xc0,
			0x5a,
			0x04,
			0x67,
			0x7a,
			0x69,
			0x70,
			0x77,
			0x38,
			0x66,
			0x6f,
			0x6f,
			0x3d,
			0x41,
			0x53,
			0x44,
			0x4a,
			0x4b,
			0x48,
			0x51,
			0x4b,
			0x42,
			0x5a,
			0x58,
			0x4f,
			0x51,
			0x57,
			0x45,
			0x4f,
			0x50,
			0x49,
			0x55,
			0x41,
			0x58,
			0x51,
			0x57,
			0x45,
			0x4f,
			0x49,
			0x55,
			0x3b,
			0x20,
			0x6d,
			0x61,
			0x78,
			0x2d,
			0x61,
			0x67,
			0x65,
			0x3d,
			0x33,
			0x36,
			0x30,
			0x30,
			0x3b,
			0x20,
			0x76,
			0x65,
			0x72,
			0x73,
			0x69,
			0x6f,
			0x6e,
			0x3d,
			0x31,
		},
		fields = []Field {
			{name = ":status", value = "200", never_indexed = false},
			{name = "cache-control", value = "private", never_indexed = false},
			{name = "date", value = "Mon, 21 Oct 2013 20:13:22 GMT", never_indexed = false},
			{name = "location", value = "https://www.example.com", never_indexed = false},
			{name = "content-encoding", value = "gzip", never_indexed = false},
			{
				name = "set-cookie",
				value = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
				never_indexed = false,
			},
		},
		initial = 256,
		huffman = false,
	},
	{
		section = "C.6.1",
		wire = []u8 {
			0x48,
			0x82,
			0x64,
			0x02,
			0x58,
			0x85,
			0xae,
			0xc3,
			0x77,
			0x1a,
			0x4b,
			0x61,
			0x96,
			0xd0,
			0x7a,
			0xbe,
			0x94,
			0x10,
			0x54,
			0xd4,
			0x44,
			0xa8,
			0x20,
			0x05,
			0x95,
			0x04,
			0x0b,
			0x81,
			0x66,
			0xe0,
			0x82,
			0xa6,
			0x2d,
			0x1b,
			0xff,
			0x6e,
			0x91,
			0x9d,
			0x29,
			0xad,
			0x17,
			0x18,
			0x63,
			0xc7,
			0x8f,
			0x0b,
			0x97,
			0xc8,
			0xe9,
			0xae,
			0x82,
			0xae,
			0x43,
			0xd3,
		},
		fields = []Field {
			{name = ":status", value = "302", never_indexed = false},
			{name = "cache-control", value = "private", never_indexed = false},
			{name = "date", value = "Mon, 21 Oct 2013 20:13:21 GMT", never_indexed = false},
			{name = "location", value = "https://www.example.com", never_indexed = false},
		},
		initial = 256,
		huffman = true,
	},
	{
		section = "C.6.2",
		wire = []u8{0x48, 0x83, 0x64, 0x0e, 0xff, 0xc1, 0xc0, 0xbf},
		fields = []Field {
			{name = ":status", value = "307", never_indexed = false},
			{name = "cache-control", value = "private", never_indexed = false},
			{name = "date", value = "Mon, 21 Oct 2013 20:13:21 GMT", never_indexed = false},
			{name = "location", value = "https://www.example.com", never_indexed = false},
		},
		initial = 256,
		huffman = true,
	},
	{
		section = "C.6.3",
		wire = []u8 {
			0x88,
			0xc1,
			0x61,
			0x96,
			0xd0,
			0x7a,
			0xbe,
			0x94,
			0x10,
			0x54,
			0xd4,
			0x44,
			0xa8,
			0x20,
			0x05,
			0x95,
			0x04,
			0x0b,
			0x81,
			0x66,
			0xe0,
			0x84,
			0xa6,
			0x2d,
			0x1b,
			0xff,
			0xc0,
			0x5a,
			0x83,
			0x9b,
			0xd9,
			0xab,
			0x77,
			0xad,
			0x94,
			0xe7,
			0x82,
			0x1d,
			0xd7,
			0xf2,
			0xe6,
			0xc7,
			0xb3,
			0x35,
			0xdf,
			0xdf,
			0xcd,
			0x5b,
			0x39,
			0x60,
			0xd5,
			0xaf,
			0x27,
			0x08,
			0x7f,
			0x36,
			0x72,
			0xc1,
			0xab,
			0x27,
			0x0f,
			0xb5,
			0x29,
			0x1f,
			0x95,
			0x87,
			0x31,
			0x60,
			0x65,
			0xc0,
			0x03,
			0xed,
			0x4e,
			0xe5,
			0xb1,
			0x06,
			0x3d,
			0x50,
			0x07,
		},
		fields = []Field {
			{name = ":status", value = "200", never_indexed = false},
			{name = "cache-control", value = "private", never_indexed = false},
			{name = "date", value = "Mon, 21 Oct 2013 20:13:22 GMT", never_indexed = false},
			{name = "location", value = "https://www.example.com", never_indexed = false},
			{name = "content-encoding", value = "gzip", never_indexed = false},
			{
				name = "set-cookie",
				value = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
				never_indexed = false,
			},
		},
		initial = 256,
		huffman = true,
	},
}

@(test)
hpack_rfc7541_vectors :: proc(t: ^testing.T) {
	hash: sha2.Context_256
	sha2.init_256(&hash)
	sha2.update(&hash, #load("../../../tests/testdata/hpack/rfc7541.json", []u8))
	digest: [32]u8
	sha2.final(&hash, digest[:])
	expected := [32]u8 {
		0x7e,
		0xf2,
		0x91,
		0x4c,
		0x8a,
		0x9e,
		0xce,
		0x7a,
		0x40,
		0xfb,
		0x4c,
		0xef,
		0xfe,
		0xff,
		0x1f,
		0x59,
		0x60,
		0x5e,
		0xa5,
		0x81,
		0x2a,
		0x1d,
		0x5d,
		0xe4,
		0x61,
		0xd,
		0xe1,
		0x92,
		0xe9,
		0x5f,
		0x51,
		0x79,
	}

	testing.expect_value(t, digest, expected)
	decoder: Decoder
	encoder: Encoder
	section: Field_Section
	testing.expect_value(t, section_init(&section, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&section)
	defer decoder_destroy(&decoder); defer encoder_destroy(&encoder)

	for vector, i in RFC_BLOCK_VECTORS {
		if i <= 4 || (i - 4) % 3 == 0 {
			decoder_destroy(&decoder)
			encoder_destroy(&encoder)
			testing.expect_value(
				t,
				decoder_init(&decoder, DEFAULT_LIMITS, vector.initial, rt.heap_allocator()),
				nil,
			)
			testing.expect_value(
				t,
				encoder_init(&encoder, DEFAULT_LIMITS, vector.initial, rt.heap_allocator()),
				nil,
			)
		}

		context.allocator = mem.panic_allocator()
		context.temp_allocator = mem.panic_allocator()
		testing.expect_value(t, section_reset(&section), nil)
		testing.expect_value(t, decoder_begin(&decoder, &section), nil)
		for byte, j in vector.wire {
			input := [1]u8{byte}
			result := decoder_feed(&decoder, input[:], j == len(vector.wire) - 1, 1)
			testing.expect_value(t, result.consumed, 1)
			testing.expect_value(t, result.work_used, u32(1))
			testing.expect_value(t, result.error, nil)
			testing.expect_value(t, result.status, .Yield if j == len(vector.wire) - 1 else .Need_Input)
		}

		result := decoder_feed(&decoder, nil, true, 1)

		for result.status == .Yield {
			testing.expect_value(t, result.work_used, u32(1))
			result = decoder_feed(&decoder, nil, true, 1)
		}

		testing.expect_value(t, result.status, .Ready)
		testing.expect_value(t, result.error, nil)
		actual, ok := section_fields(&section)
		testing.expect(t, ok)
		block_test_fields(t, actual, vector.fields)
		output: [512]u8
		indexing := Indexing.Without if vector.section == "C.2.2" else Indexing.Incremental
		size, error := encoder_encode(&encoder, output[:], vector.fields, vector.huffman, indexing)
		testing.expect_value(t, error, nil)
		testing.expect(t, bytes.equal(output[:size], vector.wire), vector.section)
	}
}

@(test)
hpack_encoder_find_with_dynamic_entries :: proc(t: ^testing.T) {
	table: Table
	testing.expect_value(t, table_init(&table, 4096, rt.heap_allocator()), HPACK_Error.None)
	defer table_destroy(&table)
	inserted := [?]Field {
		{"x-a", "1", false},
		{":method", "PATCH", false},
		{"x-a", "2", false},
		{"cookie", "k=v", false},
		{"x-b", "", false},
	}

	for field in inserted {
		testing.expect_value(t, table_insert(&table, field), HPACK_Error.None)
	}

	probes := [?]Field {
		{"x-a", "1", false},
		{"x-a", "2", false},
		{"x-a", "3", false},
		{":method", "PATCH", false},
		{":method", "GET", false},
		{"cookie", "k=v", false},
		{"cookie", "", false},
		{"x-b", "", false},
		{"x-c", "", false},
		{"", "", false},
	}

	block := Encoder_Block {
		table = &table,
		kept  = table._count,
	}

	for field in probes {
		want_full, want_name := find_reference(&table, field)
		got_full, got_name := encoder_find(&block, field)
		testing.expectf(
			t,
			want_full == got_full && want_name == got_name,
			"%q=%q want (%d,%d) got (%d,%d)",
			field.name,
			field.value,
			want_full,
			want_name,
			got_full,
			got_name,
		)
	}
}

@(test)
hpack_block_ring_roundtrip_random :: proc(t: ^testing.T) {
	pool: [1024]u8
	random := Ring_Random{0x9e3779b97f4a7c15}

	for &octet in pool {
		octet = 'a' + u8(ring_random(&random, 4))
	}

	for capacity in ([3]u32{64, 160, 1024}) {
		limits := DEFAULT_LIMITS
		limits.table_bytes = capacity
		limits.encoded_block_bytes = 4096
		limits.decoded_field_bytes = 4096
		limits.fields = 16
		limits.string_bytes = 256
		e: Encoder
		d: Decoder
		s: Field_Section
		testing.expect_value(t, encoder_init(&e, limits, capacity, rt.heap_allocator()), nil)
		testing.expect_value(t, decoder_init(&d, limits, capacity, rt.heap_allocator()), nil)
		testing.expect_value(t, section_init(&s, limits, rt.heap_allocator()), nil)
		wire: [4096]u8
		fields, previous: [8]Field
		indexed := 0

		rounds: for round in 0 ..< 3000 {
			count := ring_random(&random, len(fields) + 1)

			for &field in fields[:count] {
				name_size := 1 + ring_random(&random, 2)
				value_size := ring_random(&random, 24)

				if ring_random(&random, 20) == 0 {
					value_size = ring_random(&random, 200)
				}

				name_at := ring_random(&random, len(pool) - name_size)
				value_at := ring_random(&random, len(pool) - value_size)
				field = {
					name          = string(pool[name_at:name_at + name_size]),
					value         = string(pool[value_at:value_at + value_size]),
					never_indexed = ring_random(&random, 16) == 0,
				}

				if ring_random(&random, 3) == 0 {
					field = previous[ring_random(&random, len(previous))]
				}
			}

			if ring_random(&random, 12) == 0 {
				size := u32(ring_random(&random, int(capacity) + 1))

				if ring_random(&random, 4) == 0 {
					size = 0
				}

				testing.expect_value(t, encoder_set_allowed(&e, size), nil)
				testing.expect_value(t, decoder_set_allowed(&d, size), nil)
			}

			huffman := ring_random(&random, 2) == 0
			indexing := Indexing.Incremental

			if ring_random(&random, 8) == 0 {
				indexing = .Without
			}

			if ring_random(&random, 6) == 0 {
				_, error := encoder_encode(&e, nil, fields[:count], huffman, indexing)
				testing.expect(t, error == .Destination_Undersized || count == 0 && !e._pending)
			}

			if indexing == .Incremental && count > 0 && !fields[0].never_indexed {
				full, _ := table_find(&e._table, fields[0])
				indexed += int(full != 0)
			}

			written, error := encoder_encode(&e, wire[:], fields[:count], huffman, indexing)
			testing.expect_value(t, error, nil)
			result := block_test_decode(&d, &s, wire[:written], 7)
			testing.expect_value(t, result.status, .Ready)
			decoded, _ := section_fields(&s)
			block_test_fields(t, decoded, fields[:count])
			testing.expect_value(t, section_reset(&s), nil)
			previous = fields
			same := e._table._count == d._table._count && e._table._logical == d._table._logical
			same &&= e._table._maximum == d._table._maximum
			same &&= encoder_entries_lead(&e._table, &d._table)
			testing.expectf(t, same, "capacity %d round %d: tables differ", capacity, round)

			if !same || result.status != .Ready {
				break rounds
			}
		}

		testing.expect(t, indexed > 0)
		section_destroy(&s)
		decoder_destroy(&d)
		encoder_destroy(&e)
	}
}

@(test)
hpack_one_large_entry_referenced_many_times_is_dropped :: proc(t: ^testing.T) {
	VALUE :: 4000
	limits := DEFAULT_LIMITS
	limits.fields = MAX_FIELDS
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, limits, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, limits, rt.heap_allocator()), nil)
	defer section_destroy(&s)

	block := make([dynamic]u8, 0, 6000)
	defer delete(block)
	append(&block, 0x40 | 32, 0x7f)
	rest := VALUE - 127
	for rest >= 128 {
		append(&block, u8(rest % 128) | 0x80)
		rest /= 128
	}
	append(&block, u8(rest))
	for index in 0 ..< VALUE {
		append(&block, 'a' + u8(index % 26))
	}
	for _ in 0 ..< 1000 {
		append(&block, 0x80 | 62)
	}
	testing.expect(t, len(block) <= int(limits.encoded_block_bytes))

	first := block_test_decode(&d, &s, block[:])
	testing.expect_value(t, first.status, Block_Status.Ready)
	testing.expect_value(t, first.error, nil)
	testing.expect(t, first.oversized, "the section was not dropped")
	fields, ready := section_fields(&s)
	testing.expect(t, ready && len(fields) == 0)
	testing.expect(t, d._copied <= decoder_copy_budget(limits), "copied past the budget")
	testing.expect_value(t, d._table._count, 1)
	testing.expect_value(t, section_reset(&s), nil)

	second := block_test_decode(&d, &s, []u8{0x80 | 62})
	testing.expect_value(t, second.status, Block_Status.Ready)
	testing.expect(t, !second.oversized)
	fields, ready = section_fields(&s)
	testing.expect(t, ready && len(fields) == 1)
	if len(fields) == 1 {
		testing.expect_value(t, fields[0].name, "cookie")
		testing.expect_value(t, len(fields[0].value), VALUE)
		testing.expect(t, fields[0].value[:3] == "abc")
	}
}

@(test)
encoder_block_that_fills_its_bound_exactly_encodes :: proc(t: ^testing.T) {
	value := make([]u8, 1000)
	defer delete(value)

	for &b in value {
		b = 'v'
	}

	fields := []Field{{name = "x-a", value = string(value)}}
	exact: int
	{
		e: Encoder
		testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
		output: [2048]u8
		n, error := encoder_encode(&e, output[:], fields, false, .Without)
		testing.expect_value(t, error, nil)
		exact = n
		encoder_destroy(&e)
	}

	limits := DEFAULT_LIMITS
	limits.encoded_block_bytes = u32(exact)
	e: Encoder
	testing.expect_value(t, encoder_init(&e, limits, 4096, rt.heap_allocator()), nil)
	defer encoder_destroy(&e)
	output: [2048]u8
	n, error := encoder_encode(&e, output[:], fields, false, .Without)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, n, exact)
	limits.encoded_block_bytes = u32(exact - 1)
	short: Encoder
	testing.expect_value(t, encoder_init(&short, limits, 4096, rt.heap_allocator()), nil)
	defer encoder_destroy(&short)
	_, refused := encoder_encode(&short, output[:], fields, false, .Without)
	testing.expect_value(t, refused, Error(HPACK_Error.Limit_Exceeded))
}

@(test)
decoder_wire_growth_refused_is_an_allocation_failure :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	state := Block_Test_Fail {
		backing = mem.tracking_allocator(&track),
	}
	allocator := mem.Allocator {
		procedure = block_test_fail_allocator,
		data      = &state,
	}
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, allocator), nil)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	testing.expect_value(t, decoder_begin(&d, &s), nil)
	fragment: [STAGE_INITIAL]u8
	testing.expect_value(t, decoder_feed(&d, fragment[:], false, u32(len(fragment))).status, .Need_Input)
	state.fail_at = state.allocations + 1
	result := decoder_feed(&d, fragment[:1], false, 1)
	testing.expect_value(t, result.status, Block_Status.Failed)
	testing.expect_value(t, result.error, Error(mem.Allocator_Error.Out_Of_Memory))
	decoder_destroy(&d)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
decoder_wire_grows_in_steps_and_goes_back_after_the_block :: proc(t: ^testing.T) {
	block: [3600]u8

	for &octet in block {
		octet = 0x82
	}

	steps := [][2]int{{STAGE_INITIAL, 512}, {600, 1536}, {1537, 3584}, {3585, 7680}}

	for count in 1 ..= len(steps) {
		d: Decoder
		s: Field_Section
		testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
		defer decoder_destroy(&d)
		testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
		defer section_destroy(&s)
		testing.expect_value(t, decoder_begin(&d, &s), nil)
		at := 0

		for step in steps[:count] {
			fed := decoder_feed(&d, block[at:step[0]], false, 4096)
			testing.expectf(t, fed.status == .Need_Input, "at %d: %v", step[0], fed)
			testing.expect_value(t, len(d._wire), step[1])
			at = step[0]
		}

		decoder_abort(&d)
		testing.expect_value(t, section_reset(&s), nil)
		decoder_wire_settle(&d)
		testing.expect_value(t, len(d._wire), STAGE_INITIAL if count == 1 else 0)
	}
}

@(test)
decoder_table_growth_refused_is_an_allocation_failure :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	state := Block_Test_Fail {
		backing = mem.tracking_allocator(&track),
	}
	allocator := mem.Allocator {
		procedure = block_test_fail_allocator,
		data      = &state,
	}
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, allocator), nil)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	block := []u8{0x40, 3, 'x', '-', 'a', 1, 'b'}
	state.fail_at = state.allocations + 1
	result := block_test_decode(&d, &s, block)
	testing.expect_value(t, result.status, Block_Status.Failed)
	testing.expect_value(t, result.error, Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect_value(t, decoder_begin(&d, &s), Error(HPACK_Error.Poisoned))
	decoder_destroy(&d)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
hpack_encoder_sends_content_length_without_indexing :: proc(t: ^testing.T) {
	e: Encoder
	testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, context.allocator), nil)
	defer encoder_destroy(&e)
	fields := []Field{{":status", "200", false}, {"content-length", "13", false}}
	want := []u8{0x88, 0x0f, 0x0d, 2, '1', '3'}
	out: [64]u8
	for block in 0 ..< 2 {
		n, error := encoder_encode(&e, out[:], fields, false)
		testing.expect_value(t, error, nil)
		testing.expectf(t, string(out[:n]) == string(want), "block %d: %x", block, out[:n])
		testing.expect_value(t, e._table._count, 0)
	}

	never := []Field{{"content-length", "7", true}}
	n, error := encoder_encode(&e, out[:], never, false)
	testing.expect_value(t, error, nil)
	never_want := []u8{0x1f, 0x0d, 1, '7'}
	testing.expectf(t, string(out[:n]) == string(never_want), "never indexed: %x", out[:n])

	d: Decoder
	sec: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, context.allocator), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&sec, DEFAULT_LIMITS, context.allocator), nil)
	defer section_destroy(&sec)
	testing.expect_value(t, block_test_decode(&d, &sec, want).status, Block_Status.Ready)
	decoded, ok := section_fields(&sec)
	testing.expect(t, ok && len(decoded) == 2, "decoded")
	if len(decoded) == 2 {
		testing.expect_value(t, decoded[1].name, "content-length")
		testing.expect_value(t, decoded[1].value, "13")
	}
}

@(test)
hpack_decoded_fields_carry_their_tokens :: proc(t: ^testing.T) {
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	first := [?]u8{
		0x82,
		0x41, 3, 'a', '.', 'b',
		0x40, 14, 'c', 'o', 'n', 't', 'e', 'n', 't', '-', 'l', 'e', 'n', 'g', 't', 'h', 1, '2',
		0x40, 3, 'x', '-', 'y', 1, 'z',
	}
	testing.expect_value(t, block_test_decode(&d, &s, first[:]).status, Block_Status.Ready)
	tokens, ok := section_tokens(&s)
	testing.expect(t, ok, "the section is ready")
	testing.expect_value(t, len(tokens), 4)
	want := [4]u8{2, 1, 28, FIELD_TOKEN_NONE}
	for token, i in tokens {
		testing.expectf(t, token == want[i], "field %d: token %d, want %d", i, token, want[i])
	}
	testing.expect_value(t, d._lookups, u64(2))
	testing.expect_value(t, section_reset(&s), nil)

	second := []u8{0xbe, 0xbf, 0xc0}
	testing.expect_value(t, block_test_decode(&d, &s, second).status, Block_Status.Ready)
	tokens, ok = section_tokens(&s)
	testing.expect(t, ok, "the section is ready")
	again := [3]u8{FIELD_TOKEN_NONE, 28, 1}
	for token, i in tokens {
		testing.expectf(t, token == again[i], "field %d: token %d, want %d", i, token, again[i])
	}
	testing.expect_value(t, d._lookups, u64(2))
}

@(test)
hpack_field_token_names_the_first_static_entry :: proc(t: ^testing.T) {
	for entry, i in HPACK_STATIC_TABLE {
		token := field_token(entry.name)
		testing.expect_value(t, token, HPACK_STATIC_TOKENS[i])
		testing.expect_value(t, HPACK_STATIC_TABLE[token - 1].name, entry.name)
	}
	testing.expect_value(t, field_token("Content-Length"), FIELD_TOKEN_NONE)
	testing.expect_value(t, field_token(":protocol"), FIELD_TOKEN_NONE)
	testing.expect_value(t, field_token(""), FIELD_TOKEN_NONE)
}

@(test)
hpack_indexed_fields_copy_each_octet_at_most_once :: proc(t: ^testing.T) {
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	first := [?]u8{0x41, 3, 'a', '.', 'b', 0x40, 3, 'x', '-', 'y', 1, 'z'}
	testing.expect_value(t, block_test_decode(&d, &s, first[:]).status, Block_Status.Ready)
	testing.expect_value(t, s._used, len("a.b") + len("x-yz"))
	testing.expect_value(t, s._size, len(":authoritya.b") + len("x-yz"))
	fields, _ := section_fields(&s)
	testing.expect(t, raw_data(fields[0].name) == raw_data(HPACK_STATIC_TABLE[0].name))
	testing.expect_value(t, section_reset(&s), nil)

	second := []u8{0x82, 0x84, 0xbe, 0xbf}
	copied := d._copied
	testing.expect_value(t, block_test_decode(&d, &s, second).status, Block_Status.Ready)
	fields, _ = section_fields(&s)
	testing.expect_value(t, len(fields), 4)
	want := [4]Field{{":method", "GET", false}, {":path", "/", false}, {"x-y", "z", false}, {":authority", "a.b", false}}
	for field, i in fields {
		testing.expect_value(t, field, want[i])
	}
	testing.expect(t, raw_data(fields[0].name) == raw_data(HPACK_STATIC_TABLE[1].name))
	testing.expect(t, raw_data(fields[1].value) == raw_data(HPACK_STATIC_TABLE[3].value))
	testing.expect_value(t, s._used, len("x-yz") + len(":authoritya.b"))
	testing.expect_value(t, s._size, len(":methodGET:path/") + s._used)
	testing.expect_value(t, d._copied, u64(s._used))
	testing.expect(t, copied != d._copied)
}

@(test)
hpack_section_well_formed_follows_its_fields :: proc(t: ^testing.T) {
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	Case :: struct {
		block:       []u8,
		well_formed: bool,
	}
	cases := []Case {
		{{0x82, 0x84}, true},
		{{0x40, 3, 'x', '-', 'y', 1, 'z'}, true},
		{{0x00, 3, 'X', '-', 'y', 1, 'z'}, false},
		{{0x40, 3, 'x', '-', 'b', 2, 'z', ' '}, false},
		{{0x0f, 0x0b, 1, 0x01}, false},
		{{0x00, 1, ':', 1, 'z'}, false},
		{{0x00, 0, 1, 'z'}, false},
		{{0x82, 0xbf}, true},
		{{0x82, 0xbe}, false},
		{{0x00 | 0x0f, 0x2f, 1, 'v'}, true},
	}
	for c, n in cases {
		result := block_test_decode(&d, &s, c.block)
		testing.expectf(t, result.status == .Ready, "case %d: %v", n, result.status)
		testing.expectf(t, section_well_formed(&s) == c.well_formed, "case %d", n)
		testing.expect_value(t, section_reset(&s), nil)
	}
	testing.expect(t, !section_well_formed(&s), "a section that is not ready vouches for nothing")
}

@(test)
hpack_unheld_huffman_string_is_checked :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	limits.decoded_field_bytes = 8
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, limits, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, limits, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	bad := [?]u8{0x00, 1, 'v', 0x80 | 11, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x00}
	result := block_test_decode(&d, &s, bad[:])
	testing.expect_value(t, result.status, Block_Status.Failed)
	testing.expect_value(t, result.error, HPACK_Error.Invalid_Huffman)

	good_d: Decoder
	testing.expect_value(t, decoder_init(&good_d, limits, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&good_d)
	testing.expect_value(t, section_reset(&s), nil)
	good := bad
	good[len(good) - 1] = 0x07
	result = block_test_decode(&good_d, &s, good[:])
	testing.expect_value(t, result.status, Block_Status.Ready)
	testing.expect(t, result.oversized, "too long for the section")
}

@(test)
hpack_whole_block_is_read_in_place :: proc(t: ^testing.T) {
	d: Decoder
	s: Field_Section
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer section_destroy(&s)

	block := [?]u8{0x82, 0x87, 0x84, 0x41, 3, 'a', '.', 'b'}
	testing.expect_value(t, decoder_begin(&d, &s), nil)
	whole := decoder_feed(&d, block[:], true, 64)
	testing.expect_value(t, whole.status, Block_Status.Ready)
	testing.expect_value(t, whole.consumed, len(block))
	testing.expect_value(t, whole.work_used, u32(len(block) + 4))
	testing.expect(t, d._input == nil, "the input is not kept")
	testing.expect_value(t, len(d._wire), 0)
	testing.expect_value(t, section_reset(&s), nil)

	again := [?]u8{0x82, 0x87, 0x84, 0xbe}
	testing.expect_value(t, decoder_begin(&d, &s), nil)
	first := decoder_feed(&d, again[:], true, u32(len(again) + 2))
	testing.expect_value(t, first.status, Block_Status.Yield)
	testing.expect_value(t, first.consumed, len(again))
	testing.expect(t, d._input == nil, "the input is not kept")
	again = {}
	rest := decoder_feed(&d, nil, true, 64)
	testing.expect_value(t, rest.status, Block_Status.Ready)
	fields, _ := section_fields(&s)
	want := [4]Field{{":method", "GET", false}, {":scheme", "https", false}, {":path", "/", false}, {":authority", "a.b", false}}
	testing.expect_value(t, len(fields), 4)
	for field, i in fields {
		testing.expect_value(t, field, want[i])
	}
}

@(test)
hpack_encoder_writes_straight_into_dst :: proc(t: ^testing.T) {
	e: Encoder
	testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, mem.panic_allocator()), nil)
	defer encoder_destroy(&e)
	value: [2048]u8
	for &octet in value {
		octet = 'v'
	}
	fields := []Field{{name = "x-long", value = string(value[:])}}
	out: [2100]u8
	n, error := encoder_encode(&e, out[:], fields, false, .Without)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, n, 1 + 1 + 6 + 3 + 2048)
	testing.expect_value(t, out[n - 1], u8('v'))
	_, short := encoder_encode(&e, out[:100], fields, false, .Without)
	testing.expect_value(t, short, HPACK_Error.Destination_Undersized)

	limits := DEFAULT_LIMITS
	limits.encoded_block_bytes = 64
	small: Encoder
	testing.expect_value(t, encoder_init(&small, limits, 4096, mem.panic_allocator()), nil)
	defer encoder_destroy(&small)
	_, past := encoder_encode(&small, out[:], fields, false, .Without)
	testing.expect_value(t, past, HPACK_Error.Limit_Exceeded)
}

@(test)
hpack_encoder_keeps_its_newest_entries :: proc(t: ^testing.T) {
	e: Encoder
	d: Decoder
	s: Field_Section
	testing.expect_value(t, encoder_init(&e, DEFAULT_LIMITS, 4096, context.allocator), nil)
	defer encoder_destroy(&e)
	testing.expect_value(t, decoder_init(&d, DEFAULT_LIMITS, 4096, context.allocator), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, DEFAULT_LIMITS, context.allocator), nil)
	defer section_destroy(&s)
	names: [40][8]u8
	out: [256]u8
	for round in 0 ..< 2 {
		for i in (8 if round == 1 else 0) ..< 40 {
			names[i] = {'x', '-', u8('a' + i / 26), u8('a' + i % 26), 0, 0, 0, 0}
			name := string(names[i][:4])
			n, error := encoder_encode(&e, out[:], []Field{{name = name, value = "1"}}, false)
			testing.expect_value(t, error, nil)
			testing.expect(t, e._table._count <= ENCODER_MAX_ENTRIES, "the table keeps its bound")
			testing.expect_value(t, block_test_decode(&d, &s, out[:n]).status, Block_Status.Ready)
			fields, ok := section_fields(&s)
			testing.expect(t, ok && len(fields) == 1, "decoded")
			if len(fields) == 1 {
				testing.expect_value(t, fields[0].name, name)
				testing.expect_value(t, fields[0].value, "1")
			}
			testing.expect_value(t, section_reset(&s), nil)
			if round == 1 {
				testing.expect_value(t, n, 1)
			}
		}
	}
	testing.expect_value(t, e._table._count, ENCODER_MAX_ENTRIES)
	testing.expect(t, d._table._count > ENCODER_MAX_ENTRIES, "the decoder keeps more")
}

Full_Ring_Peer :: struct {
	e: Encoder,
	d: Decoder,
	s: Field_Section,
}

full_ring_send :: proc(t: ^testing.T, peer: ^Full_Ring_Peer, fields: []Field, label: string) {
	small: [247]u8
	big: [8192]u8
	written, error := encoder_encode(&peer.e, small[:], fields)
	block := small[:written]

	if error == .Destination_Undersized {
		written, error = encoder_encode(&peer.e, big[:], fields)
		block = big[:written]
	}

	testing.expectf(t, error == nil, "%s: encode %v", label, error)
	result := block_test_decode(&peer.d, &peer.s, block, 7)
	testing.expectf(t, result.status == .Ready, "%s: decode %v", label, result.status)
	decoded, _ := section_fields(&peer.s)
	block_test_fields(t, decoded, fields)
	testing.expect_value(t, section_reset(&peer.s), nil)
	testing.expectf(t, encoder_entries_lead(&peer.e._table, &peer.d._table), "%s: the tables differ", label)
}

encoder_entries_lead :: proc(sender, receiver: ^Table) -> bool {
	scratch: [2][4096]u8

	if sender._count > receiver._count {
		return false
	}

	for position in 0 ..< sender._count {
		index := STATIC_TABLE_SIZE + 1 + u64(position)
		sent, sent_ok := table_get(sender, index, scratch[0][:])
		received, received_ok := table_get(receiver, index, scratch[1][:])

		if !sent_ok || !received_ok || sent != received {
			return false
		}
	}

	return true
}

@(test)
hpack_encoder_restores_and_commits_a_ring_that_is_exactly_full :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	limits.fields = 64
	peer: Full_Ring_Peer
	testing.expect_value(t, encoder_init(&peer.e, limits, 4096, rt.heap_allocator()), nil)
	testing.expect_value(t, decoder_init(&peer.d, limits, 4096, rt.heap_allocator()), nil)
	testing.expect_value(t, section_init(&peer.s, limits, rt.heap_allocator()), nil)
	defer encoder_destroy(&peer.e)
	defer decoder_destroy(&peer.d)
	defer section_destroy(&peer.s)
	values: [2][ENCODER_MAX_ENTRIES][20]u8
	fields: [ENCODER_MAX_ENTRIES]Field

	for &value, i in values[0] {
		copy(value[:], "user-000000000000000")
		value[18], value[19] = '0' + u8(i / 10), '0' + u8(i % 10)
		full_ring_send(t, &peer, {{name = "x-id", value = string(value[:])}}, "warm")
	}

	testing.expect_value(t, peer.e._table._count, ENCODER_MAX_ENTRIES)
	testing.expect_value(t, peer.e._table._used, len(peer.e._table._storage))
	filler: [600]u8

	for &octet, i in filler {
		octet = 'A' + u8(i % 26)
	}

	retried := []Field{{name = "x-id", value = "user-VICTIMS-VICTIMS"}, {name = "x-filler", value = string(filler[:])}}
	full_ring_send(t, &peer, retried, "retried")
	full_ring_send(t, &peer, retried[:1], "after the retry")

	for &value, i in values[1] {
		copy(value[:], "next-000000000000000")
		value[18], value[19] = '0' + u8(i / 10), '0' + u8(i % 10)
		fields[i] = {name = "x-id", value = string(value[:])}
	}

	full_ring_send(t, &peer, fields[:], "every entry replaced")
	full_ring_send(t, &peer, retried, "retried after the replacement")

	for i in 0 ..< ENCODER_MAX_ENTRIES {
		full_ring_send(t, &peer, {{name = "x-id", value = string(values[0][i][:])}}, "the first values again")
	}
}

@(test)
hpack_encoder_writes_a_field_it_cannot_keep_and_forgets_nothing :: proc(t: ^testing.T) {
	peer: Full_Ring_Peer
	testing.expect_value(t, encoder_init(&peer.e, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	testing.expect_value(t, decoder_init(&peer.d, DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	testing.expect_value(t, section_init(&peer.s, DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer encoder_destroy(&peer.e)
	defer decoder_destroy(&peer.d)
	defer section_destroy(&peer.s)
	text: [4096]u8

	for &octet, i in text {
		octet = 'a' + u8(i % 26)
	}

	small := []Field{{name = "x-id", value = "one"}}
	full_ring_send(t, &peer, small, "the small field")

	for size in ([]int{ENCODER_MAX_OCTETS - 5, 4000, 4096}) {
		full_ring_send(t, &peer, {{name = "x-long", value = string(text[:size])}}, "a field too long to keep")
		testing.expect_value(t, peer.e._table._count, 1)
		testing.expect_value(t, peer.d._table._count, 1)
	}

	again: [8]u8
	written, error := encoder_encode(&peer.e, again[:], small)
	testing.expect(t, error == nil && written == 1, "the small field is still one octet")

	for step, i in ([][2]int{{ENCODER_MAX_OCTETS - 6, 1}, {1300, 1}, {1310, 2}, {1314, 2}, {1000, 3}}) {
		full_ring_send(t, &peer, {{name = "x-long", value = string(text[i:][:step[0]])}}, "a field that fits")
		testing.expect_value(t, peer.e._table._count, step[1])
		testing.expect(t, len(peer.e._table._storage) <= ENCODER_MAX_OCTETS, "the storage fits its block")
	}
}

Encoder_Many_Values :: struct {
	texts:  [64][24]u8,
	fields: [64]Field,
}

encoder_many_values :: proc(many: ^Encoder_Many_Values, random: ^Ring_Random, count: int) -> []Field {
	names := [?]string{"x-a", "x-b", "x-longer-name", "cookie", "date", "etag"}

	for i in 0 ..< count {
		size := 1 + ring_random(random, len(many.texts[i]) - 1)

		for &octet in many.texts[i][:size] {
			octet = 'a' + u8(ring_random(random, 3))
		}

		many.fields[i] = {
			name          = names[ring_random(random, len(names))],
			value         = string(many.texts[i][:size]),
			never_indexed = ring_random(random, 12) == 0,
		}

		if i > 0 && ring_random(random, 4) == 0 {
			many.fields[i] = many.fields[ring_random(random, i)]
		}
	}

	return many.fields[:count]
}

encoder_many_peer_init :: proc(t: ^testing.T, peer: ^Full_Ring_Peer, capacity: u32, allocator: mem.Allocator) {
	limits := DEFAULT_LIMITS
	limits.table_bytes = capacity
	limits.fields = 64
	testing.expect_value(t, encoder_init(&peer.e, limits, capacity, allocator), nil)
	testing.expect_value(t, decoder_init(&peer.d, limits, capacity, rt.heap_allocator()), nil)
	testing.expect_value(t, section_init(&peer.s, limits, rt.heap_allocator()), nil)
}

encoder_many_peer_destroy :: proc(peer: ^Full_Ring_Peer) {
	encoder_destroy(&peer.e)
	decoder_destroy(&peer.d)
	section_destroy(&peer.s)
}

encoder_many_send :: proc(t: ^testing.T, peer: ^Full_Ring_Peer, fields: []Field, wire: []u8, round: int) -> int {
	written, error := encoder_encode(&peer.e, wire, fields, round % 2 == 0)
	testing.expectf(t, error == nil, "round %d: encode %v", round, error)
	result := block_test_decode(&peer.d, &peer.s, wire[:written], 7)
	testing.expectf(t, result.status == .Ready, "round %d: decode %v", round, result.status)
	decoded, _ := section_fields(&peer.s)
	block_test_fields(t, decoded, fields)
	testing.expect_value(t, section_reset(&peer.s), nil)
	testing.expectf(t, encoder_entries_lead(&peer.e._table, &peer.d._table), "round %d: the tables differ", round)
	return written
}

@(test)
encoder_indexes_more_fields_in_a_block_than_its_table_holds :: proc(t: ^testing.T) {
	random := Ring_Random{0x51ed270b0f3d6a29}
	many: Encoder_Many_Values
	wire: [8192]u8

	for capacity in ([4]u32{40, 200, 700, 4096}) {
		peer: Full_Ring_Peer
		encoder_many_peer_init(t, &peer, capacity, rt.heap_allocator())
		full := false

		for round in 0 ..< 600 {
			fields := encoder_many_values(&many, &random, 1 + ring_random(&random, len(many.fields)))

			if ring_random(&random, 10) == 0 {
				size := u32(ring_random(&random, int(capacity) + 1))
				testing.expect_value(t, encoder_set_allowed(&peer.e, size), nil)
				testing.expect_value(t, encoder_set_allowed(&peer.e, capacity), nil)
				testing.expect_value(t, decoder_set_allowed(&peer.d, size), nil)
				testing.expect_value(t, decoder_set_allowed(&peer.d, capacity), nil)
			}

			encoder_many_send(t, &peer, fields, wire[:], round)
			full ||= peer.e._table._count == ENCODER_MAX_ENTRIES
		}

		testing.expect_value(t, full, capacity == 4096)
		encoder_many_peer_destroy(&peer)
	}
}

@(test)
encoder_that_ran_out_of_room_has_changed_nothing :: proc(t: ^testing.T) {
	random := Ring_Random{0x3c6ef372fe94f82b}
	many: Encoder_Many_Values
	wire: [8192]u8
	peer: Full_Ring_Peer
	encoder_many_peer_init(t, &peer, 700, rt.heap_allocator())
	defer encoder_many_peer_destroy(&peer)
	short := 0

	for round in 0 ..< 400 {
		fields := encoder_many_values(&many, &random, 1 + ring_random(&random, 24))

		if ring_random(&random, 5) == 0 {
			testing.expect_value(t, encoder_set_allowed(&peer.e, u32(ring_random(&random, 700))), nil)
			testing.expect_value(t, encoder_set_allowed(&peer.e, 700), nil)
		}

		before := peer.e
		storage := bytes.clone(peer.e._table._storage)
		entries := make([]Table_Entry, len(peer.e._table._entries))
		copy(entries, peer.e._table._entries)
		_, error := encoder_encode(&peer.e, wire[:ring_random(&random, 40)], fields, round % 2 == 0)

		if error != nil {
			short += 1
			testing.expect_value(t, error, HPACK_Error.Destination_Undersized)
			testing.expect(t, mem.compare(mem.ptr_to_bytes(&before), mem.ptr_to_bytes(&peer.e)) == 0, "the record")
			testing.expect(t, bytes.equal(storage, peer.e._table._storage), "the strings")
			testing.expect(
				t,
				mem.compare(mem.slice_to_bytes(entries), mem.slice_to_bytes(peer.e._table._entries)) == 0,
				"the entries",
			)
			encoder_many_send(t, &peer, fields, wire[:], round)
		} else {
			testing.expect_value(t, encoder_set_allowed(&peer.e, 0), nil)
			encoder_many_send(t, &peer, nil, wire[:], round)
			testing.expect_value(t, encoder_set_allowed(&peer.e, 700), nil)
		}

		delete(entries)
		delete(storage)
	}

	testing.expect(t, short > 300, "most of the buffers were too short")
}

Encoder_Scarce :: struct {
	backing: mem.Allocator,
	random:  Ring_Random,
	refused: int,
	granted: int,
	never:   bool,
}

encoder_scarce_allocator :: proc(scarce: ^Encoder_Scarce) -> mem.Allocator {
	return {
		procedure = proc(
			data: rawptr,
			mode: mem.Allocator_Mode,
			size, alignment: int,
			old: rawptr,
			old_size: int,
			location := #caller_location,
		) -> (
			[]u8,
			mem.Allocator_Error,
		) {
			scarce := (^Encoder_Scarce)(data)

			if mode == .Alloc || mode == .Alloc_Non_Zeroed {
				if scarce.never || ring_random(&scarce.random, 2) == 0 {
					scarce.refused += 1
					return nil, .Out_Of_Memory
				}

				scarce.granted += 1
			}

			return scarce.backing.procedure(scarce.backing.data, mode, size, alignment, old, old_size, location)
		},
		data      = scarce,
	}
}

@(test)
encoder_without_memory_for_its_table_loses_only_the_compression :: proc(t: ^testing.T) {
	many: Encoder_Many_Values
	wire: [8192]u8

	for never in ([2]bool{true, false}) {
		random := Ring_Random{0x1f83d9abfb41bd6b}
		refused, granted := 0, 0

		for _ in 0 ..< 60 {
			scarce := Encoder_Scarce {
				backing = context.allocator,
				random  = {random.state},
				never   = never,
			}
			peer: Full_Ring_Peer
			encoder_many_peer_init(t, &peer, 4096, encoder_scarce_allocator(&scarce))

			for round in 0 ..< 12 {
				fields := encoder_many_values(&many, &random, 1 + ring_random(&random, 40))
				encoder_many_send(t, &peer, fields, wire[:], round)
				testing.expect(t, !never || peer.e._table._count == 0, "nothing is kept without memory")
			}

			encoder_many_peer_destroy(&peer)
			refused += scarce.refused
			granted += scarce.granted
		}

		testing.expect(t, refused > 0 && (granted > 0) == !never)
	}
}
