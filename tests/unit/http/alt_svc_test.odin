package http

import "core:testing"

@(test)
alt_svc_parse_reads_alternatives_and_parameters :: proc(t: ^testing.T) {
	out: [4]Alt_Svc
	count, clear, error := alt_svc_parse(`h3=":443"; ma=3600, h3-29="alt.example:8443";persist=1 , h2="[::1]:443"`, out[:])
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect(t, !clear)
	testing.expect_value(t, count, 3)
	testing.expect_value(t, out[0], Alt_Svc{protocol = "h3", host = "", port = 443, max_age = 3600})
	testing.expect_value(
		t,
		out[1],
		Alt_Svc{protocol = "h3-29", host = "alt.example", port = 8443, max_age = ALT_SVC_DEFAULT_MAX_AGE, persist = true},
	)
	testing.expect_value(t, out[2], Alt_Svc{protocol = "h2", host = "::1", port = 443, max_age = 86400})

	// Unknown parameters, quoted parameter values, upper-case names, an
	// overflowing ma and empty list elements.
	count, clear, error = alt_svc_parse(` , h3=":8443"; v="1,2"; MA=99999999999; Persist=0 ,`, out[:])
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect_value(t, count, 1)
	testing.expect_value(t, out[0], Alt_Svc{protocol = "h3", port = 8443, max_age = max(u32)})
}

@(test)
alt_svc_parse_reports_clear_and_drops_alternatives_past_out :: proc(t: ^testing.T) {
	count, clear, error := alt_svc_parse(" clear ", nil)
	testing.expect(t, clear && count == 0 && error.kind == .None)

	one: [1]Alt_Svc
	count, clear, error = alt_svc_parse(`h3=":443", h3=":444"`, one[:])
	testing.expect(t, !clear && count == 1 && error.kind == .None)
	testing.expect_value(t, one[0].port, 443)

	// Alternatives past out are still validated.
	count, clear, error = alt_svc_parse(`h3=":443", h3=":0"`, one[:])
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Header)
	testing.expect_value(t, count, 0)
}

@(test)
alt_svc_parse_refuses_malformed_values :: proc(t: ^testing.T) {
	out: [2]Alt_Svc
	for value in ([]string {
			"",
			" , ",
			"Clear",
			"clear, h3=\":443\"",
			"h3",
			"h3=",
			"h3=:443",
			"h3=\":443",
			"h3=\"443\"",
			"h3=\":\"",
			"h3=\":65536\"",
			"h3=\":0\"",
			"h3=\":4a3\"",
			"h3=\"a\\b:443\"",
			"h3=\"a b:443\"",
			"h3=\"[::1:443\"",
			"h3=\"[]:443\"",
			"=\":443\"",
			"h3=\":443\" h2=\":443\"",
			"h3=\":443\"; ma",
			"h3=\":443\"; ma=",
			"h3=\":443\"; ma=-1",
			"h3=\":443\"; ma=1h",
			"h3=\":443\"; =1",
			"h3=\":443\"; v=\"unterminated",
		}) {
		count, clear, error := alt_svc_parse(value, out[:])
		testing.expectf(t, error.kind == .Invalid_Header && count == 0 && !clear, "%q: %v %v %v", value, count, clear, error.kind)
	}
}

// Fixed seed, bounded rounds: valid field values, then flipped, inserted,
// overwritten and truncated copies, and strings of the parsers' own
// punctuation. The parsers must return an error or a value within bounds.
FUZZ_ROUNDS :: 300_000

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(private)
fuzz_mutate :: proc(state: ^u64, value: string, storage: []u8) -> string {
	length := min(len(value), len(storage))
	copy(storage[:length], value[:length])

	for _ in 0 ..< int(fuzz_next(state) % 4) {
		punctuation := [16]u8{'"', '=', ';', ',', ':', '[', ']', '\\', '\t', ' ', '.', '*', 'q', '0', '1', 0}
		switch fuzz_next(state) % 5 {
		case 0:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] ~= u8(1) << (fuzz_next(state) % 8)
			}
		case 1:
			if length < len(storage) {
				at := int(fuzz_next(state) % u64(length + 1))
				copy(storage[at + 1:length + 1], storage[at:length])
				storage[at] = punctuation[fuzz_next(state) % 16]
				length += 1
			}
		case 2:
			if length > 0 {
				length -= 1 + int(fuzz_next(state) % u64(min(length, 6)))
			}
		case 3:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = punctuation[fuzz_next(state) % 16]
			}
		case:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = u8(fuzz_next(state))
			}
		}
	}

	return string(storage[:length])
}

@(test)
alt_svc_parse_survives_mutated_values :: proc(t: ^testing.T) {
	state := u64(0x2545f4914f6cdd1d)
	seeds := [?]string {
		`h3=":443"; ma=3600, h3-29="alt.example:8443";persist=1 , h2="[::1]:443"`,
		` , h3=":8443"; v="1,2"; MA=99999999999; Persist=0 ,`,
		`clear`,
		`h3=":443"`,
		`h3="a.example:1"; ma=0, h3="b.example:65535"; ma=4294967295`,
		`h3%2D29=":443"; quoted="a\"b\\c"`,
	}
	storage: [160]u8
	out: [3]Alt_Svc
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		value := fuzz_mutate(&state, seeds[round % len(seeds)], storage[:])
		count, clear, error := alt_svc_parse(value, out[:])

		if error.kind != .None {
			testing.expect(t, count == 0 && !clear, "an error with a result")
			continue
		}

		accepted += 1
		testing.expect(t, count >= 0 && count <= len(out), "more alternatives than the output holds")
		testing.expect(t, !clear || count == 0, "clear with alternatives")

		for entry in out[:count] {
			testing.expect(t, entry.protocol != "", "an alternative without a protocol")
			testing.expect(t, entry.port > 0 && entry.port <= 65535, "a port out of range")
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 20, "too few mutated values stayed valid: %d", accepted)
}
