package http

import "core:net"

// The pseudo-header syntax that HTTP/2 and HTTP/3 requests share (RFC 9113
// section 8.3.1, RFC 9114 section 4.3.1): the :scheme, :path and :authority
// grammar of RFC 3986 and the comparison of :authority with Host. Syntax only,
// but for the port: an empty one or port 0 names no service and is refused, as
// HTTP/1's Host and url_parse refuse it. Scheme selection, DNS, the port's
// upper bound and origin trust are the host's policy.

// The parts of a URI authority, borrowed from the parsed string. host keeps
// the brackets of an IP literal (ip6).
Field_Authority :: struct {
	host, port, userinfo: string,
	explicit_port, ip6:   bool,
}

// RFC 3986 scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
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

// True when s is made of unreserved characters, sub-delims and complete
// percent escapes, plus ':' '@' '/' '?' for a path (path_and_query) or ':' for
// userinfo. A fragment, space or control byte never passes.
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

// Parses s as an RFC 3986 authority. require_port demands a non-empty port (a
// CONNECT target), allow_userinfo admits "userinfo@" (never for http or
// https), allow_empty_host admits an empty host (a scheme without a
// mandatory authority). The port is digits only. A colon with no port after it
// ("a:", "[::1]:") and port 0 in any number of digits ("a:0", "a:00") are
// refused: they name no service, and HTTP/1 answers both 400. So is a port
// above 65535, leading zeros or not: no TCP or UDP port has that number.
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

		if _, valid := net.parse_ip6_address(authority.host[1:close]); !valid && !field_ip_future(rest[1:close]) {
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

		if len(authority.host) == 0 && !allow_empty_host || !field_uri_piece_valid(authority.host, false) {
			return {}, false
		}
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

// True when a and b name the same host and port under scheme: hosts compare
// case-insensitively after decoding escaped unreserved bytes, IPv6 literals
// by address, and an absent port is the scheme's default (80, 443).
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

@(private)
field_unreserved :: proc(c: u8) -> bool {
	return is_alphanumeric(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

@(private)
field_lower :: proc(c: u8) -> u8 {
	return c + 32 if c >= 'A' && c <= 'Z' else c
}

// IPvFuture: "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" ), a URI
// literal independent of local IP support.
@(private)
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

@(private)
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

@(private)
field_port_normal :: proc(port, scheme: string) -> string {
	p := port

	if len(p) == 0 {
		if field_scheme_is(scheme, "http") {
			p = "80"
		} else if field_scheme_is(scheme, "https") {
			p = "443"
		}
	}

	for len(p) > 1 && p[0] == '0' {
		p = p[1:]
	}

	return p
}

@(private)
field_scheme_is :: proc(scheme, want: string) -> bool {
	if len(scheme) != len(want) {
		return false
	}

	for i in 0 ..< len(scheme) {
		if field_lower(scheme[i]) != want[i] {
			return false
		}
	}

	return true
}
