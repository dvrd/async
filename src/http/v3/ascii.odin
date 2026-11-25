package http3

// Accept bytes and string-loop runes without narrowing non-ASCII code points
// into bytes.
@(private)
is_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= '0' && r <= '9'
}
