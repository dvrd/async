package http

import "core:net"

Field_Authority :: struct {
	host, port, userinfo: string,
	explicit_port, ip6:   bool,
}

field_scheme_valid :: proc(s: string) -> bool {
	if len(s) == 0 || !is_alpha(s[0]) {
		return false
	}

	for i in 1 ..< len(s) {
		c := s[i]

		if !(is_alphanumeric(c) || c == '+' || c == '-' || c == '.') {
			return false
		}
	}

	return true
}

field_uri_piece_valid :: proc(s: string, path_and_query: bool, userinfo := false) -> bool {
	i := 0

	for i < len(s) {
		c := s[i]

		if c == '%' {
			if len(s) - i < 3 || hex_digit(s[i + 1]) < 0 || hex_digit(s[i + 2]) < 0 {
				return false
			}

			i += 3
			continue
		}

		if field_unreserved(c) {
			i += 1
			continue
		}

		switch c {
		case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=':
		case ':':
			if !path_and_query && !userinfo {
				return false
			}
		case '/', '?', '@':
			if !path_and_query {
				return false
			}
		case:
			return false
		}

		i += 1
	}

	return true
}

field_authority_parse :: proc(
	s: string,
	require_port, allow_userinfo, allow_empty_host: bool,
) -> (
	authority: Field_Authority,
	ok: bool,
) {
	if len(s) == 0 {
		return {}, allow_empty_host && !require_port
	}

	rest := s
	userinfo_seen := false

	for i in 0 ..< len(s) {
		if s[i] != '@' {
			continue
		}

		if !allow_userinfo || userinfo_seen || !field_uri_piece_valid(s[:i], false, true) {
			return {}, false
		}

		authority.userinfo = s[:i]
		rest = s[i + 1:]
		userinfo_seen = true
	}

	if len(rest) == 0 {
		return authority, allow_empty_host && !require_port
	}

	if rest[0] == '[' {
		close := -1

		for i in 1 ..< len(rest) {
			if rest[i] == ']' {
				close = i
				break
			}
		}

		if close < 0 {
			return {}, false
		}

		authority.host = rest[:close + 1]
		authority.ip6 = true

		if _, valid := net.parse_ip6_address(authority.host[1:close]);
		   !valid && !field_ip_future(rest[1:close]) {
			return {}, false
		}

		tail := rest[close + 1:]

		if len(tail) > 0 {
			if tail[0] != ':' {
				return {}, false
			}

			authority.explicit_port = true
			authority.port = tail[1:]
		}

	} else {
		colon := -1

		for i in 0 ..< len(rest) {
			if rest[i] != ':' {
				continue
			}

			if colon >= 0 {
				return {}, false
			}

			colon = i
		}

		authority.host = rest

		if colon >= 0 {
			authority.host = rest[:colon]
			authority.port = rest[colon + 1:]
			authority.explicit_port = true
		}

		if len(authority.host) == 0 && !allow_empty_host { return {}, false }
		if !field_uri_piece_valid(authority.host, false) { return {}, false }
	}

	if require_port && len(authority.port) == 0 {
		return {}, false
	}

	if authority.explicit_port && len(authority.port) == 0 {
		return {}, false
	}

	value := 0

	for i in 0 ..< len(authority.port) {
		if !is_digit(authority.port[i]) {
			return {}, false
		}

		value = min(value * 10 + int(authority.port[i] - '0'), 65536)
	}

	if authority.explicit_port && (value == 0 || value > 65535) {
		return {}, false
	}

	return authority, true
}

field_authority_equal :: proc(a, b: Field_Authority, scheme: string) -> bool {
	ha, hb := a.host, b.host

	if a.ip6 {
		ha = ha[1:len(ha) - 1]
	}

	if b.ip6 {
		hb = hb[1:len(hb) - 1]
	}

	ip_a, ok_a := net.parse_ip6_address(ha)
	ip_b, ok_b := net.parse_ip6_address(hb)

	if ok_a && ok_b {
		if ip_a != ip_b {
			return false
		}

	} else {
		i, j := 0, 0

		for i < len(a.host) && j < len(b.host) {
			if field_normalized_byte(a.host, &i) != field_normalized_byte(b.host, &j) {
				return false
			}
		}

		if i != len(a.host) || j != len(b.host) {
			return false
		}
	}

	return field_port_normal(a.port, scheme) == field_port_normal(b.port, scheme)
}

field_unreserved :: proc(c: u8) -> bool {
	return is_alphanumeric(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

field_lower :: proc(c: u8) -> u8 {
	return c + 32 if c >= 'A' && c <= 'Z' else c
}

field_ip_future :: proc(h: string) -> bool {
	if len(h) < 4 || field_lower(h[0]) != 'v' {
		return false
	}

	dot := -1

	for i in 1 ..< len(h) {
		if h[i] == '.' {
			dot = i
			break
		}

		if hex_digit(h[i]) < 0 {
			return false
		}
	}

	if dot < 2 || dot == len(h) - 1 || !field_uri_piece_valid(h[dot + 1:], false, true) {
		return false
	}

	for i in dot + 1 ..< len(h) {
		if h[i] == '%' {
			return false
		}
	}

	return true
}

field_normalized_byte :: proc(s: string, i: ^int) -> u8 {
	c := s[i^]
	i^ += 1

	if c == '%' && len(s) - i^ >= 2 {
		high, low := hex_digit(s[i^]), hex_digit(s[i^ + 1])

		if high >= 0 && low >= 0 && field_unreserved(u8(high * 16 + low)) {
			i^ += 2
			c = u8(high * 16 + low)
		}
	}

	return field_lower(c)
}

field_port_normal :: proc(port, scheme: string) -> string {
	p := port

	if len(p) == 0 {
		if ascii_equal_fold(scheme, "http") {
			p = "80"
		} else if ascii_equal_fold(scheme, "https") {
			p = "443"
		}
	}

	for len(p) > 1 && p[0] == '0' {
		p = p[1:]
	}

	return p
}
