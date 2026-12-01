package http2

import "core:testing"

@(test)
ascii_classes_take_bytes_and_runes :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		testing.expectf(t, is_alpha(u8(c)) == alpha, "is_alpha(%d)", c)
		testing.expectf(t, is_alpha(rune(c)) == alpha, "is_alpha(rune %d)", c)
		testing.expectf(t, is_digit(u8(c)) == digit, "is_digit(%d)", c)
		testing.expectf(t, is_digit(rune(c)) == digit, "is_digit(rune %d)", c)
		testing.expectf(t, is_alphanumeric(u8(c)) == (alpha || digit), "is_alphanumeric(%d)", c)
		testing.expectf(t, is_alphanumeric(rune(c)) == (alpha || digit), "is_alphanumeric(rune %d)", c)
	}
}

@(test)
ascii_classes_never_narrow_runes_to_bytes :: proc(t: ^testing.T) {
	// Each rune's low byte is an ASCII letter or digit: U+0141 'A', U+0161
	// 'a', U+0130 '0', U+0F39 '9'. None of them is one.
	for r in ([]rune{0x141, 0x161, 0x130, 0xF39, 'é', 'ß', 0x663, 0xFF21, 0x10FFFF}) {
		testing.expectf(t, !is_alpha(r), "is_alpha(%U)", r)
		testing.expectf(t, !is_digit(r), "is_digit(%U)", r)
		testing.expectf(t, !is_alphanumeric(r), "is_alphanumeric(%U)", r)
	}
}

@(test)
ascii_blank_is_space_or_horizontal_tab :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		testing.expectf(t, is_blank(u8(c)) == (c == ' ' || c == '\t'), "is_blank(%d)", c)
	}

	for b in ([]u8{'\r', '\n', 0x0b, 0x0c, 0xa0, 0x00}) {
		testing.expectf(t, !is_blank(b), "is_blank(%d)", b)
	}
}
