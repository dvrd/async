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

// ascii_equal_fold reports whether a and b are equal under ASCII case
// folding. Wire tokens (field names, codings, Connection and Upgrade members,
// schemes) compare this way: strings.equal_fold folds Unicode as well, so
// "chunKed" (KELVIN SIGN) would equal "chunked" while an ASCII-only peer
// reads an unknown coding, and the two would disagree on framing.
ascii_equal_fold :: proc(a, b: string) -> bool {
	if len(a) != len(b) {
		return false
	}

	for i in 0 ..< len(a) {
		x, y := a[i], b[i]

		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}

		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}

		if x != y {
			return false
		}
	}

	return true
}

// trim_ows removes RFC 9110 section 5.6.3 optional whitespace (SP and HTAB)
// from both ends of value. strings.trim_space also strips Unicode spaces such
// as U+00A0, which a field value may carry as obs-text and which is not OWS.
trim_ows :: proc(value: string) -> string {
	start, end := 0, len(value)

	for start < end && (value[start] == ' ' || value[start] == '\t') {
		start += 1
	}

	for end > start && (value[end - 1] == ' ' || value[end - 1] == '\t') {
		end -= 1
	}

	return value[start:end]
}
