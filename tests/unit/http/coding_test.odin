package http

import "core:testing"

@(test)
accept_encoding_parses_q_values_aliases_and_wildcards :: proc(t: ^testing.T) {
	for item in ([]struct {
			value:                        string,
			gzip, brotli, identity, star: int,
			valid:                        bool,
		} {
			{"gzip", 1000, -1, -1, -1, true},
			{"gzip, br", 1000, 1000, -1, -1, true},
			{"GZIP;Q=0.5, Br;q=1", 500, 1000, -1, -1, true},
			{"x-gzip;q=0.25", 250, -1, -1, -1, true},
			{"gzip;q=0.8, x-gzip;q=0.1", 800, -1, -1, -1, true},
			{"br;q=0.123", -1, 123, -1, -1, true},
			{"br;q=0., gzip;q=1.", 1000, 0, -1, -1, true},
			{"br;q=1.000", -1, 1000, -1, -1, true},
			{"*;q=0.3", -1, -1, -1, 300, true},
			{"identity;q=0, *;q=0", -1, -1, 0, 0, true},
			{" ,, gzip ;\tq=0.7 ,", 700, -1, -1, -1, true},
			{"deflate, compress", -1, -1, -1, -1, true},
			{"", -1, -1, -1, -1, true},
			{"br;q=1.5", -1, -1, -1, -1, false},
			{"br;q=1.001", -1, -1, -1, -1, false},
			{"br;q=0.1234", -1, -1, -1, -1, false},
			{"br;q=2", -1, -1, -1, -1, false},
			{"br;q=", -1, -1, -1, -1, false},
			{"br;level=1", -1, -1, -1, -1, false},
			{"br;", -1, -1, -1, -1, false},
			{"br;q=0.5x", -1, -1, -1, -1, false},
			{"gzip/1", -1, -1, -1, -1, false},
			{"gzip, @", -1, -1, -1, -1, false},
		}) {
		choice := accept_encoding_from_value(item.value)
		testing.expectf(t, choice.present, "%q: present", item.value)
		testing.expectf(t, choice.valid == item.valid, "%q: valid %v", item.value, choice.valid)
		testing.expectf(
			t,
			choice.gzip == item.gzip &&
			choice.brotli == item.brotli &&
			choice.identity == item.identity &&
			choice.star == item.star,
			"%q: got %v",
			item.value,
			choice,
		)
	}
}

@(test)
accept_encoding_negotiation_prefers_brotli_on_ties_and_honours_refusals :: proc(t: ^testing.T) {
	both := bit_set[Content_Coding]{.Gzip, .Brotli}
	for item in ([]struct {
			value:   string,
			offered: bit_set[Content_Coding],
			want:    Content_Coding,
		} {
			{"gzip, br", both, .Brotli},
			{"gzip;q=1, br;q=0.9", both, .Gzip},
			{"gzip;q=0.5, br;q=0.5", both, .Brotli},
			{"gzip, br", {.Gzip}, .Gzip},
			{"br", {.Gzip}, .Identity},
			{"gzip, br", {}, .Identity},
			{"x-gzip", both, .Gzip},
			{"*", both, .Brotli},
			{"*;q=0.5, br;q=0.2", both, .Gzip},
			{"*;q=0, gzip", both, .Gzip},
			{"br;q=0, gzip;q=0", both, .Identity},
			{"identity;q=0.9, gzip;q=0.5", both, .Identity},
			{"identity;q=0.5, gzip;q=0.5", both, .Gzip},
			{"identity;q=0", both, .Identity},
			{"deflate", both, .Identity},
			{"", both, .Identity},
			{"br;q=1.5, gzip", both, .Identity},
		}) {
		got := accept_encoding_negotiate(accept_encoding_from_value(item.value), item.offered)
		testing.expectf(t, got == item.want, "%q offered %v: got %v, want %v", item.value, item.offered, got, item.want)
	}
	testing.expect_value(t, accept_encoding_negotiate({}), Content_Coding.Identity)
}

@(test)
accept_encoding_from_headers_joins_every_field :: proc(t: ^testing.T) {
	absent := accept_encoding_from_headers({{"Content-Type", "text/plain"}})
	testing.expect(t, !absent.present && absent.valid)
	testing.expect_value(t, accept_encoding_negotiate(absent), Content_Coding.Identity)

	joined := accept_encoding_from_headers({{"accept-encoding", "gzip;q=0.4"}, {"Host", "x"}, {"ACCEPT-ENCODING", "br;q=0.3, gzip"}})
	testing.expect(t, joined.present && joined.valid)
	testing.expect_value(t, joined.gzip, 400)
	testing.expect_value(t, joined.brotli, 300)
	testing.expect_value(t, accept_encoding_negotiate(joined), Content_Coding.Gzip)

	broken := accept_encoding_from_headers({{"Accept-Encoding", "br"}, {"Accept-Encoding", "gzip;q=7"}})
	testing.expect(t, broken.present && !broken.valid)
	testing.expect_value(t, accept_encoding_negotiate(broken), Content_Coding.Identity)
}

@(test)
content_encoding_names_one_known_coding :: proc(t: ^testing.T) {
	for item in ([]struct {
			value:  string,
			coding: Content_Coding,
			ok:     bool,
		} {
			{"gzip", .Gzip, true},
			{" X-GZIP\t", .Gzip, true},
			{"br", .Brotli, true},
			{"BR", .Brotli, true},
			{"identity", .Identity, true},
			{"deflate", .Identity, false},
			{"gzip, br", .Identity, false},
			{"", .Identity, false},
			{"gzip;q=1", .Identity, false},
		}) {
		coding, ok := content_encoding_parse(item.value)
		testing.expectf(t, coding == item.coding && ok == item.ok, "%q: got %v %v", item.value, coding, ok)
	}
	testing.expect_value(t, content_coding_token(.Identity), "identity")
	testing.expect_value(t, content_coding_token(.Gzip), "gzip")
	testing.expect_value(t, content_coding_token(.Brotli), "br")
	for coding in Content_Coding {
		parsed, ok := content_encoding_parse(content_coding_token(coding))
		testing.expect(t, ok && parsed == coding)
	}
}

// Fixed seed, bounded rounds: valid Accept-Encoding values, then flipped,
// inserted, overwritten and truncated copies. The parser and the negotiation
// built on it must return a coding the caller offered, never panic, and keep
// every q-value within 0..1000.
CODING_FUZZ_ROUNDS :: 300_000

@(test)
accept_encoding_parse_survives_mutated_values :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	seeds := [?]string {
		"gzip, br",
		"gzip;q=0.5, br;q=1.0, identity;q=0",
		"*;q=0.001, gzip",
		"br;q=0.000, gzip;q=1",
		"x-gzip, identity",
		"deflate, gzip;q=0.8, *;q=0.1",
		"",
	}
	storage: [96]u8
	valid := 0

	for round in 0 ..< CODING_FUZZ_ROUNDS {
		value := fuzz_mutate(&state, seeds[round % len(seeds)], storage[:])
		choice := accept_encoding_from_value(value)
		testing.expect(t, choice.present, "a parsed value is present")

		if !choice.valid {
			testing.expect_value(t, accept_encoding_negotiate(choice), Content_Coding.Identity)
			continue
		}

		valid += 1
		for q in ([?]int{choice.gzip, choice.brotli, choice.identity, choice.star}) {
			testing.expect(t, q >= -1 && q <= 1000, "a q-value out of range")
		}

		for offered in ([?]bit_set[Content_Coding]{{}, {.Gzip}, {.Brotli}, {.Gzip, .Brotli}}) {
			chosen := accept_encoding_negotiate(choice, offered)
			testing.expect(t, chosen == .Identity || chosen in offered, "negotiated a coding that was not offered")
		}

		headers := [2]Header{{"Accept-Encoding", value}, {"accept-encoding", "gzip"}}
		_ = accept_encoding_from_headers(headers[:])
		_, _ = content_encoding_parse(value)
	}

	testing.expectf(t, valid > CODING_FUZZ_ROUNDS / 20, "too few mutated values stayed valid: %d", valid)
}

// The request fields that steer a client's automatic decoding: a caller's
// Accept-Encoding and a Range field, either case.
@(test)
request_coding_fields_finds_accept_and_range :: proc(t: ^testing.T) {
	for item in ([]struct {
			headers:               []Header,
			caller_accept, ranged: bool,
		} {
			{nil, false, false},
			{{{"X-A", "1"}}, false, false},
			{{{"accept-encoding", "br"}}, true, false},
			{{{"Accept-Encoding", ""}}, true, false},
			{{{"RANGE", "bytes=0-1"}}, false, true},
			{{{"Range", "bytes=0-1"}, {"Accept-Encoding", "gzip"}}, true, true},
			{{{"Accept-Encodings", "gzip"}, {"Ranges", "x"}}, false, false},
		}) {
		accept, ranged := request_coding_fields(item.headers)
		testing.expectf(t, accept == item.caller_accept && ranged == item.ranged, "%v: %v %v", item.headers, accept, ranged)
	}
}
