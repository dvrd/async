package http

import "core:log"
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

// Whether inner is a substring of outer's memory (an empty inner always is).
authority_part_inside :: proc(inner, outer: string) -> bool {
	if len(inner) == 0 do return true
	start := uintptr(raw_data(inner))
	base := uintptr(raw_data(outer))
	return start >= base && start + uintptr(len(inner)) <= base + uintptr(len(outer))
}

// Fixed seed, bounded rounds: valid authorities (reg-names, IPv4 and IPv6
// literals, userinfo, ports), then flipped, inserted, overwritten and
// truncated copies, each parsed under all eight flag combinations. The
// parser must return false, or host, port and userinfo as substrings of the
// input, a port of digits from 1 to 65535, a bracketed host for an IP
// literal, and the parts the flags allow; every seed must parse under at
// least one combination.
@(test)
field_authority_parse_survives_mutated_and_random_authorities :: proc(t: ^testing.T) {
	state := u64(0x7f4a7c159e3779b9)
	seeds := [?]string {
		"Example.org:8443",
		"[2001:db8::1]:443",
		"u:p@host",
		"[v1.example]",
		"example.org:080",
		"_srv.my_host~1.example:65535",
		"127.0.0.1:80",
		"user@[::1]:9",
		"a%41b.example",
		"[::ffff:192.0.2.1]",
	}
	storage: [96]u8
	accepted := 0

	for seed in seeds {
		parsed := 0
		for flags in 0 ..< 8 {
			_, ok := field_authority_parse(seed, flags & 1 != 0, flags & 2 != 0, flags & 4 != 0)
			if ok do parsed += 1
		}
		testing.expectf(t, parsed > 0, "seed %q parses under no flags", seed)
	}

	for round in 0 ..< FUZZ_ROUNDS {
		value := fuzz_mutate(&state, seeds[round % len(seeds)], storage[:])

		for flags in 0 ..< 8 {
			require_port, allow_userinfo, allow_empty_host := flags & 1 != 0, flags & 2 != 0, flags & 4 != 0
			authority, ok := field_authority_parse(value, require_port, allow_userinfo, allow_empty_host)
			if !ok do continue
			accepted += 1
			testing.expect(t, authority_part_inside(authority.host, value))
			testing.expect(t, authority_part_inside(authority.port, value))
			testing.expect(t, authority_part_inside(authority.userinfo, value))
			testing.expect(t, allow_userinfo || len(authority.userinfo) == 0)
			testing.expect(t, !require_port || len(authority.port) > 0)
			testing.expect(t, allow_empty_host || len(authority.host) > 0)
			testing.expect_value(t, authority.explicit_port, len(authority.port) > 0)

			if authority.ip6 {
				testing.expect(t, len(authority.host) >= 2 && authority.host[0] == '[' && authority.host[len(authority.host) - 1] == ']')
			}

			port := 0
			for i in 0 ..< len(authority.port) {
				digit := authority.port[i]
				testing.expect(t, digit >= '0' && digit <= '9')
				port = min(port * 10 + int(digit - '0'), 65536)
			}

			testing.expect(t, !authority.explicit_port || (port >= 1 && port <= 65535))
		}
	}

	log.infof("field_authority_parse: %d of %d parses accepted", accepted, 8 * FUZZ_ROUNDS)
}
