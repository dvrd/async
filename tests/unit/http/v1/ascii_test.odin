package v1

import "core:testing"

@(test)
ascii_digit_takes_bytes_and_runes :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		want := c >= '0' && c <= '9'
		testing.expectf(t, is_digit(u8(c)) == want, "is_digit(%d)", c)
		testing.expectf(t, is_digit(rune(c)) == want, "is_digit(rune %d)", c)
	}

	// A rune is never narrowed to its low byte: U+0130 and U+0F39 end in
	// '0' and '9', and U+0663 is an Arabic-Indic digit, not an ASCII one.
	for r in ([]rune{0x130, 0xF39, 0x663, 0xFF10, 0x1D7CE, 0x10FFFF}) {
		testing.expectf(t, !is_digit(r), "is_digit(%U)", r)
	}
}

@(test)
ascii_blank_is_space_or_horizontal_tab :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		want := c == ' ' || c == '\t'
		testing.expectf(t, is_blank(u8(c)) == want, "is_blank(%d)", c)
	}

	// RFC 9110 OWS never includes the line terminators, vertical tab or
	// form feed, nor a non-breaking space.
	for b in ([]u8{'\r', '\n', 0x0b, 0x0c, 0xa0, 0x00}) {
		testing.expectf(t, !is_blank(b), "is_blank(%d)", b)
	}
}
