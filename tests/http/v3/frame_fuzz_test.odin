package http3

import "core:testing"

// Fixed seed, bounded rounds: frames and SETTINGS payloads from the matching
// encoders, then flipped, inserted, overwritten and truncated copies, and raw
// noise. The decoders must return an error or a value within bounds, and never
// consume more than they were given.
FRAME_FUZZ_ROUNDS :: 300_000

@(test)
frame_decoders_survive_mutated_and_random_input :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	state := u64(0x9e3779b97f4a7c15)
	types := [?]u64{0x0, 0x1, 0x3, 0x4, 0x5, 0x7, 0xd, 0x21, 0x40, 0x1f * 3 + 0x21, 1 << 20}
	ids := [?]u64{0x1, 0x6, 0x7, 0x8, 0x9, 0x33, 0x2, 0x5, 1 << 20}

	payload: [96]u8
	wire: [128]u8
	mutated: [160]u8
	settings: [4]Setting
	accepted_frames, accepted_settings := 0, 0

	for round in 0 ..< FRAME_FUZZ_ROUNDS {
		// A SETTINGS payload from the encoder, or arbitrary bytes.
		count := int(fuzz_next(&state) % u64(len(settings) + 1))
		for i in 0 ..< count {
			settings[i] = {ids[fuzz_next(&state) % u64(len(ids))], fuzz_next(&state) % 5000}
		}
		size, _ := settings_encode(payload[:], settings[:count])
		type := types[fuzz_next(&state) % u64(len(types))]

		if round % 3 == 0 {
			size = int(fuzz_next(&state) % 24)
			for i in 0 ..< size {
				payload[i] = u8(fuzz_next(&state))
			}
		} else if type != 0x4 {
			size = int(fuzz_next(&state) % 24)
		}

		framed, encoded := frame_encode(wire[:], type, payload[:size])
		if encoded.kind != .None {
			continue
		}

		input := fuzz_mutate(&state, wire[:framed], mutated[:])
		limit := u64(1) + fuzz_next(&state) % 64

		frame, consumed, error := frame_decode(input, limit)
		if error.kind == .None {
			accepted_frames += 1
			testing.expect(t, consumed > 0 && consumed <= len(input), "consumed outside the input")
			testing.expect(t, u64(len(frame.payload)) <= limit, "a payload over the limit")
			testing.expect(t, consumed >= len(frame.payload), "a payload larger than its frame")
		} else {
			testing.expect_value(t, consumed, 0)
		}

		// The SETTINGS payload decoder on the mutated bytes, whole or not.
		body := input[min(len(input), int(fuzz_next(&state) % 4)):]
		decoded: [MAX_SETTINGS]Setting
		got, settings_error := settings_decode(body, decoded[:])
		if settings_error.kind == .None {
			accepted_settings += 1
			testing.expect(t, got >= 0 && got <= MAX_SETTINGS, "more settings than allowed")
			_, _ = settings_apply(decoded[:got])
		} else {
			testing.expect_value(t, got, 0)
		}

		// Varints and the unidirectional stream preamble.
		value, taken, varint_error := varint_decode(input)
		testing.expect(t, taken >= 0 && taken <= len(input), "a varint consumed outside the input")
		testing.expect(t, varint_error.kind != .None || (taken > 0 && value < 1 << 62), "a varint out of range")
		_, _, preamble, preamble_error := uni_preamble(input)
		testing.expect(t, preamble >= 0 && preamble <= len(input), "a preamble consumed outside the input")
		_ = preamble_error
	}

	testing.expectf(
		t,
		accepted_frames > FRAME_FUZZ_ROUNDS / 10 && accepted_settings > FRAME_FUZZ_ROUNDS / 20,
		"the mutations should keep some input valid: %d frames, %d settings",
		accepted_frames,
		accepted_settings,
	)
}
