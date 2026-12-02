package http

import "core:testing"

// RFC 3986 scheme: a letter, then letters, digits, "+", "-" or ".".
@(test)
field_scheme_valid_follows_rfc3986 :: proc(t: ^testing.T) {
	for scheme in ([]string{"https", "HTTP", "custom+v1", "a.b-c"}) {
		testing.expectf(t, field_scheme_valid(scheme), "%q is a scheme", scheme)
	}

	for scheme in ([]string{"", "1https", "http s", "ht_tp", "h:"}) {
		testing.expectf(t, !field_scheme_valid(scheme), "%q is not a scheme", scheme)
	}
}

// A path admits "/", "?", ":" and "@" and complete escapes; an authority part
// admits none of "/", "?", "@", and ":" only in userinfo.
@(test)
field_uri_piece_valid_separates_path_and_authority :: proc(t: ^testing.T) {
	testing.expect(t, field_uri_piece_valid("/a%2Fb?q=%FF&x=1:@", true))
	testing.expect(t, field_uri_piece_valid("user:pass", false, true))

	for path in ([]string{"/a b", "/a#fragment", "/a%", "/a%G0", "/a\x7f", "/a\\b"}) {
		testing.expectf(t, !field_uri_piece_valid(path, true), "%q is not a path", path)
	}

	for host in ([]string{"a/b", "a?b", "a@b", "a:b"}) {
		testing.expectf(t, !field_uri_piece_valid(host, false), "%q is not a host", host)
	}
}

@(test)
field_authority_parse_splits_and_refuses :: proc(t: ^testing.T) {
	a, ok := field_authority_parse("Example.org:8443", false, false, false)
	testing.expect(t, ok && a.host == "Example.org" && a.port == "8443" && a.explicit_port && !a.ip6)
	a, ok = field_authority_parse("[2001:db8::1]:443", true, false, false)
	testing.expect(t, ok && a.host == "[2001:db8::1]" && a.port == "443" && a.ip6)
	a, ok = field_authority_parse("u:p@host", false, true, false)
	testing.expect(t, ok && a.userinfo == "u:p" && a.host == "host")
	_, ok = field_authority_parse("[v1.example]", false, false, false)
	testing.expect(t, ok)
	_, ok = field_authority_parse("", false, false, true)
	testing.expect(t, ok)
	a, ok = field_authority_parse("example.org:080", false, false, false)
	testing.expect(t, ok && a.port == "080", "a port with leading zeros that is not 0 stays valid")
	// '_' and '~' are reg-name characters; 65535 is the last port.
	a, ok = field_authority_parse("_srv.my_host~1.example:65535", false, false, false)
	testing.expect(t, ok && a.host == "_srv.my_host~1.example" && a.port == "65535")
	for refused in ([]string{"a:65536", "a:0065536", "a:99999999999999999999", "[::1]:70000", "[fe80::1%25eth0]", "[fe80::1%eth0]"}) {
		_, ok = field_authority_parse(refused, false, false, false)
		testing.expectf(t, !ok, "%q parsed", refused)
	}

	Refused :: struct {
		text:                                      string,
		require_port, allow_userinfo, allow_empty: bool,
	}

	for sample in ([]Refused {
			{"", false, false, false},
			{"user@example.org", false, false, false},
			{"a@b@c", false, true, false},
			{"exa mple.org", false, false, false},
			{"[garbage]", false, false, false},
			{"[::1", false, false, false},
			{"[::1]x", false, false, false},
			{"a:b:c", false, false, false},
			{"a:xyz", false, false, false},
			{"a%GG", false, false, false},
			{"a/evil", false, false, false},
			{":443", false, false, false},
			{"example.org", true, false, false},
			{"example.org:", true, false, false},
			// An empty port and port 0 name no service, whatever the flags.
			{"example.org:", false, false, false},
			{"example.org:0", false, false, false},
			{"example.org:00", false, false, false},
			{"example.org:0", true, false, false},
			{"[::1]:", false, false, false},
			{"[::1]:0", false, false, false},
			{"u@h:", false, true, true},
			{":0", false, false, true},
		}) {
		_, refused := field_authority_parse(sample.text, sample.require_port, sample.allow_userinfo, sample.allow_empty)
		testing.expectf(t, !refused, "%q is refused", sample.text)
	}
}

// Host and :authority are equal when they name the same host and port: case
// and escaped unreserved bytes do not matter, IPv6 literals compare as
// addresses, and an absent port is the scheme's default.
@(test)
field_authority_equal_normalises :: proc(t: ^testing.T) {
	Pair :: struct {
		a, b, scheme: string,
		equal:        bool,
	}

	for pair in ([]Pair {
			{"Ex%61mple.org", "example.ORG:00443", "https", true},
			{"[2001:0db8::1]", "[2001:db8:0:0:0:0:0:1]:443", "https", true},
			{"example.org:443", "example.org", "https", true},
			{"example.org:80", "example.org", "http", true},
			{"example.org:80", "example.org", "https", false},
			{"example.org", "evil.org", "https", false},
			{"example.org", "example.org.", "https", false},
			{"[::1]", "[::2]", "https", false},
		}) {
		a, a_ok := field_authority_parse(pair.a, false, false, false)
		b, b_ok := field_authority_parse(pair.b, false, false, false)
		testing.expect(t, a_ok && b_ok)
		testing.expectf(t, field_authority_equal(a, b, pair.scheme) == pair.equal, "%q vs %q", pair.a, pair.b)
	}
}
