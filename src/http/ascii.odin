package http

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

// RFC 9110 section 5.6.2 tchar.
@(private)
is_token_char :: proc(c: rune) -> bool {
	if is_alphanumeric(c) {
		return true
	}

	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}

	return false
}

// Bytes this profile never accepts in an authority: userinfo, fragment,
// backslash and percent escapes.
@(private)
is_authority_forbidden :: proc(c: rune) -> bool {
	switch c {
	case '@', '#', '\\', '%':
		return true
	}

	return c <= 32 || c >= 127
}

@(private)
is_target_forbidden :: proc(c: u8) -> bool {
	return c <= 32 || c >= 127 || c == '#' || c == '\\'
}
