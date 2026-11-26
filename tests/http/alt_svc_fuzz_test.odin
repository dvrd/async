package http

import "core:testing"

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
