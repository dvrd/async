package http

is_alpha :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

is_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= '0' && r <= '9'
}

is_alphanumeric :: proc(c: $T) -> bool where T == u8 || T == rune {
	return is_alpha(c) || is_digit(c)
}

is_blank :: proc(c: u8) -> bool {
	return c == ' ' || c == '\t'
}

is_token_char :: proc(c: rune) -> bool {
	return c >= 0 && c < 0x80 && token_octets[c]
}

@(rodata)
token_octets := [256]bool {
	'0' ..= '9' = true,
	'a' ..= 'z' = true,
	'A' ..= 'Z' = true,
	'!'         = true,
	'#'         = true,
	'$'         = true,
	'%'         = true,
	'&'         = true,
	'\''        = true,
	'*'         = true,
	'+'         = true,
	'-'         = true,
	'.'         = true,
	'^'         = true,
	'_'         = true,
	'`'         = true,
	'|'         = true,
	'~'         = true,
}

is_authority_forbidden :: proc(c: rune) -> bool {
	switch c {
	case '@', '#', '\\', '%':
		return true
	}

	return c <= 32 || c >= 127
}

is_target_forbidden :: proc(c: u8) -> bool {
	return c <= 32 || c >= 127 || c == '#' || c == '\\'
}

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
