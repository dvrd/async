package http

import "core:testing"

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
