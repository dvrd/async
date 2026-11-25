package http2

// Accept bytes and string-loop runes without narrowing non-ASCII code points
// into bytes.
@(private)
is_alpha :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

@(private)
is_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= '0' && r <= '9'
}

@(private)
is_alphanumeric :: proc(c: $T) -> bool where T == u8 || T == rune {
	return is_alpha(c) || is_digit(c)
}

// RFC 9110 section 5.6.3 optional/bad whitespace: SP or HTAB.
@(private)
is_blank :: proc(c: u8) -> bool {
	return c == ' ' || c == '\t'
}
