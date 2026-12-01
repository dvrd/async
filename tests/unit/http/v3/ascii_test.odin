package http3

import "core:testing"

@(test)
is_digit_accepts_only_ascii_digits :: proc(t: ^testing.T) {
	for c in u8(0) ..= 255 {
		testing.expectf(t, is_digit(c) == (c >= '0' && c <= '9'), "byte %x", c)
	}

	for r in "0123456789" {
		testing.expectf(t, is_digit(r), "rune %v", r)
	}

	for r in "/:aZ \x00" {
		testing.expectf(t, !is_digit(r), "rune %v", r)
	}
}

// A code point whose low byte is an ASCII digit is not a digit: it is never
// narrowed into a byte.
@(test)
is_digit_does_not_narrow_runes :: proc(t: ^testing.T) {
	for r in ([]rune{0x130, 0x131, 0x139, 0x1030, 0x10039}) {
		testing.expectf(t, !is_digit(r), "rune %x", r)
	}

	// Digits of other scripts are not ASCII digits.
	for r in "٣३３" {
		testing.expectf(t, !is_digit(r), "rune %x", r)
	}
}
