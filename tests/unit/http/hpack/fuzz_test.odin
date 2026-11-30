package hpack

import rt "base:runtime"
import "core:testing"

// Fixed seed, bounded rounds: valid blocks from the encoder, then flipped,
// inserted and truncated copies, and raw noise, decoded against small limits.
// The decoder must return an error or a section within its limits, and never
// consume more than it was given.
FUZZ_ROUNDS :: 100_000

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(private)
fuzz_mutate :: proc(state: ^u64, wire: []u8, storage: []u8) -> []u8 {
	count := min(len(wire), len(storage))
	copy(storage[:count], wire[:count])
	length := count

	for _ in 0 ..< int(fuzz_next(state) % 4) {
		switch fuzz_next(state) % 4 {
		case 0:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] ~= u8(1) << (fuzz_next(state) % 8)
			}
		case 1:
			if length < len(storage) {
				at := int(fuzz_next(state) % u64(length + 1))
				copy(storage[at + 1:length + 1], storage[at:length])
				storage[at] = u8(fuzz_next(state))
				length += 1
			}
		case 2:
			if length > 0 {
				length -= 1 + int(fuzz_next(state) % u64(length))
			}
		case:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = u8(fuzz_next(state))
			}
		}
	}

	return storage[:length]
}

@(test)
hpack_block_decoder_survives_mutated_and_random_blocks :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	limits := Limits {
		table_bytes         = 1024,
		encoded_block_bytes = 512,
		decoded_field_bytes = 1024,
		fields              = 16,
		string_bytes        = 128,
		integer_octets      = MAX_INTEGER_OCTETS,
	}

	names := [?]string{"x-empty", ":method", ":path", "content-type", "x-a", "cookie", "accept-encoding"}
	values := [?]string{"", "GET", "/", "text/html", "gzip, br", "a=b; c=d", "0123456789abcdef"}

	encoded: [512]u8
	mutated: [640]u8

	ready, failed := 0, 0

	for round in 0 ..< FUZZ_ROUNDS {
		decoder: Decoder
		encoder: Encoder
		section: Field_Section
		testing.expect_value(t, decoder_init(&decoder, limits, 1024, rt.heap_allocator()).kind, Error_Kind.None)
		testing.expect_value(t, encoder_init(&encoder, limits, 1024, rt.heap_allocator()).kind, Error_Kind.None)
		testing.expect_value(t, section_init(&section, limits, rt.heap_allocator()).kind, Error_Kind.None)

		fields: [6]Field
		count := int(fuzz_next(&state) % u64(len(fields) + 1))

		for i in 0 ..< count {
			fields[i] = {
				name          = names[fuzz_next(&state) % u64(len(names))],
				value         = values[fuzz_next(&state) % u64(len(values))],
				never_indexed = fuzz_next(&state) % 8 == 0,
			}
		}

		wire: []u8
		if round % 5 == 4 {
			noise := int(fuzz_next(&state) % 48)
			for i in 0 ..< noise {
				encoded[i] = u8(fuzz_next(&state))
			}
			wire = encoded[:noise]
		} else {
			size, error := encoder_encode(&encoder, encoded[:], fields[:count], fuzz_next(&state) % 2 == 0)
			testing.expect_value(t, error.kind, Error_Kind.None)
			wire = fuzz_mutate(&state, encoded[:size], mutated[:])
		}

		testing.expect_value(t, decoder_begin(&decoder, &section).kind, Error_Kind.None)

		at := 0
		result: Block_Result
		for _ in 0 ..< 10_000 {
			result = decoder_feed(&decoder, wire[at:], true, 1 + u32(fuzz_next(&state) % 16))
			at += result.consumed
			testing.expect(t, at <= len(wire), "the decoder consumed more than it was given")
			if result.status != .Yield || at > len(wire) {
				break
			}
		}
		testing.expect(t, result.status != .Yield, "the decoder never finished")

		failed += 1 if result.status == .Failed else 0

		if result.status == .Ready {
			ready += 1
			decoded, ok := section_fields(&section)
			testing.expect(t, ok && len(decoded) <= int(limits.fields), "a ready section holds more fields than allowed")
		}

		section_destroy(&section)
		encoder_destroy(&encoder)
		decoder_destroy(&decoder)
	}

	testing.expectf(t, ready > FUZZ_ROUNDS / 10 && failed > FUZZ_ROUNDS / 10, "the mutations should reach both outcomes: %d ready, %d failed", ready, failed)
}
