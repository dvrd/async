package http

import "core:testing"

@(test)
ascii_classes_take_bytes_and_runes :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		b := u8(c)
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		testing.expectf(t, is_alpha(b) == alpha, "is_alpha(%d)", c)
		testing.expectf(t, is_alpha(rune(c)) == alpha, "is_alpha(rune %d)", c)
		testing.expectf(t, is_digit(b) == digit, "is_digit(%d)", c)
		testing.expectf(t, is_digit(rune(c)) == digit, "is_digit(rune %d)", c)
		testing.expectf(t, is_alphanumeric(b) == (alpha || digit), "is_alphanumeric(%d)", c)
	}
}

@(test)
ascii_classes_never_narrow_runes_to_bytes :: proc(t: ^testing.T) {
	// A rune whose low byte is an ASCII letter or digit is not one: 'Ł' is
	// U+0141 ('A' + 0x100) and U+0130 narrows to '0'.
	for r in ([]rune{0x141, 0x130, 0x161, 'é', 'ß', '٣', 0x1F600, 0x10FFFF}) {
		testing.expectf(t, !is_alpha(r), "is_alpha(%U)", r)
		testing.expectf(t, !is_digit(r), "is_digit(%U)", r)
		testing.expectf(t, !is_alphanumeric(r), "is_alphanumeric(%U)", r)
		testing.expectf(t, !is_token_char(r), "is_token_char(%U)", r)
		testing.expectf(t, is_authority_forbidden(r), "is_authority_forbidden(%U)", r)
	}
}

@(test)
ascii_token_char_is_rfc_9110_tchar :: proc(t: ^testing.T) {
	SPECIALS :: "!#$%&'*+-.^_`|~"
	for c in 0 ..< 128 {
		r := rune(c)
		special := false
		for s in SPECIALS {
			special ||= s == r
		}
		want := special || is_alphanumeric(r)
		testing.expectf(t, is_token_char(r) == want, "is_token_char(%q)", r)
	}

	// Delimiters, controls and space are never token characters.
	for r in "\"(),/:;<=>?@[\\]{} \t\x00\x7f" {
		testing.expectf(t, !is_token_char(r), "is_token_char(%q)", r)
	}
}

@(test)
ascii_authority_refuses_userinfo_escapes_and_controls :: proc(t: ^testing.T) {
	for r in "@#\\% \t\r\n\x00\x7f" {
		testing.expectf(t, is_authority_forbidden(r), "is_authority_forbidden(%q)", r)
	}

	for r in "example.com:443[::1]-_~!$&'()*+,;=" {
		testing.expectf(t, !is_authority_forbidden(r), "is_authority_forbidden(%q)", r)
	}

	testing.expect(t, is_authority_forbidden(rune(32)))
	testing.expect(t, !is_authority_forbidden(rune(33)))
	testing.expect(t, !is_authority_forbidden(rune(126)))
	testing.expect(t, is_authority_forbidden(rune(127)))
}

@(test)
ascii_target_refuses_fragment_backslash_and_controls :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		b := u8(c)
		want := c <= 32 || c >= 127 || b == '#' || b == '\\'
		testing.expectf(t, is_target_forbidden(b) == want, "is_target_forbidden(%d)", c)
	}

	// A request target keeps what an authority refuses: '@' and '%'.
	testing.expect(t, !is_target_forbidden('@'))
	testing.expect(t, !is_target_forbidden('%'))
	testing.expect(t, !is_target_forbidden('?'))
	testing.expect(t, !is_target_forbidden('/'))
}
