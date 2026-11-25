package v1

// Accept bytes and string-loop runes without narrowing non-ASCII code points
// into bytes.
@(private)
is_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= '0' && r <= '9'
}

// RFC 9110 section 5.6.3 optional/bad whitespace: SP or HTAB.
@(private)
is_blank :: proc(c: u8) -> bool {
	return c == ' ' || c == '\t'
}
