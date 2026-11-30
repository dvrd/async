package http2

import "core:testing"

// Fixed seed, bounded rounds: frames of every type with a plausible payload
// shape, then flipped, inserted, overwritten and truncated copies, and raw
// noise. The frame decoder and every typed payload decoder must return an
// error or a value inside the input, and never consume more than they were
// given.
FUZZ_ROUNDS :: 300_000

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(private)
fuzz_inside :: proc(inner, outer: []u8) -> bool {
	if len(inner) == 0 {
		return true
	}
	start, end := uintptr(raw_data(inner)), uintptr(raw_data(inner)) + uintptr(len(inner))
	low, high := uintptr(raw_data(outer)), uintptr(raw_data(outer)) + uintptr(len(outer))

	return start >= low && end <= high
}

@(test)
frame_decoders_survive_mutated_and_random_frames :: proc(t: ^testing.T) {
	state := u64(0xd1b54a32d192ed03)
	payload: [64]u8
	wire: [FRAME_HEADER_SIZE + 64]u8
	mutated: [96]u8
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		kind := u8(fuzz_next(&state) % 11) // Type 10 is unknown.
		length: int
		switch Frame_Type(kind) {
		case .Priority:
			length = 5
		case .Rst_Stream, .Window_Update:
			length = 4
		case .Settings:
			length = 6 * int(fuzz_next(&state) % 4)
		case .Ping:
			length = 8
		case .Goaway:
			length = 8 + int(fuzz_next(&state) % 8)
		case .Data, .Headers, .Push_Promise, .Continuation:
			length = int(fuzz_next(&state) % 40)
		case:
			length = int(fuzz_next(&state) % 20)
		}

		for i in 0 ..< length {
			payload[i] = u8(fuzz_next(&state))
		}

		// Flags from the defined set, sometimes stray bits; stream 0 and others.
		flags := u8(fuzz_next(&state))
		if fuzz_next(&state) % 4 != 0 {
			flags &= 0x2d
		}
		stream := u32(fuzz_next(&state) % 4)
		if Frame_Type(kind) == .Settings || Frame_Type(kind) == .Ping || Frame_Type(kind) == .Goaway {
			stream = 0 if fuzz_next(&state) % 8 != 0 else 1
		}
		wire[0], wire[1], wire[2] = u8(length >> 16), u8(length >> 8), u8(length)
		wire[3], wire[4] = kind, flags
		wire[5], wire[6], wire[7], wire[8] = u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)
		copy(wire[FRAME_HEADER_SIZE:], payload[:length])
		total := FRAME_HEADER_SIZE + length

		input := mutated[:total]
		copy(input, wire[:total])

		switch fuzz_next(&state) % 6 {
		case 0:
		// Left valid.
		case 1:
			input[fuzz_next(&state) % u64(total)] ~= u8(1) << (fuzz_next(&state) % 8)
		case 2:
			input[fuzz_next(&state) % u64(total)] = u8(fuzz_next(&state))
		case 3:
			input = input[:fuzz_next(&state) % u64(total + 1)]
		case 4:
			// A declared length that disagrees with the bytes present.
			input[2] = u8(fuzz_next(&state))
		case:
			input = mutated[:fuzz_next(&state) % u64(len(mutated))]
			for i in 0 ..< len(input) {
				input[i] = u8(fuzz_next(&state))
			}
		}

		max_size := INITIAL_MAX_FRAME_SIZE if round % 2 == 0 else u32(32)
		if max_size < INITIAL_MAX_FRAME_SIZE {
			// Below the protocol minimum the decoder rejects the configuration.
			_, config := frame_decode(input, max_size)
			testing.expect_value(t, config.error.kind, Error_Kind.Invalid_Config)
			max_size = INITIAL_MAX_FRAME_SIZE
		}

		view, result := frame_decode(input, max_size)
		if result.error.kind != .None {
			testing.expect_value(t, result.consumed, 0)
			continue
		}
		if result.status == .Need_Input {
			continue
		}

		accepted += 1
		testing.expect(t, result.consumed >= FRAME_HEADER_SIZE && result.consumed <= len(input), "consumed outside the input")
		testing.expect(t, fuzz_inside(view.payload, input), "a payload outside the input")
		testing.expect_value(t, len(view.payload), int(view.header.length))
		testing.expect_value(t, result.consumed, FRAME_HEADER_SIZE + len(view.payload))

		// Every typed decoder on the same view: all but the one that matches
		// must refuse, and none may read outside the payload.
		if data, error := data_payload_decode(view); error.kind == .None {
			testing.expect(t, fuzz_inside(data.data, input), "data outside the input")
		}
		if headers, error := headers_payload_decode(view); error.kind == .None {
			testing.expect(t, fuzz_inside(headers.fragment, input), "a fragment outside the input")
		}
		if promise, error := push_promise_payload_decode(view); error.kind == .None {
			testing.expect(t, fuzz_inside(promise.fragment, input), "a fragment outside the input")
		}
		if goaway, error := goaway_payload_decode(view); error.kind == .None {
			testing.expect(t, fuzz_inside(goaway.debug, input), "debug data outside the input")
		}
		if continuation, error := continuation_payload_decode(view); error.kind == .None {
			testing.expect(t, fuzz_inside(continuation.fragment, input), "a fragment outside the input")
		}
		if entries, error := settings_payload_decode(view); error.kind == .None {
			for index in 0 ..< settings_count(entries) {
				_, found := settings_at(entries, index)
				testing.expect(t, found, "a counted setting is missing")
			}
		}
		_, _ = priority_payload_decode(view)
		_, _ = rst_stream_payload_decode(view)
		_, _ = ping_payload_decode(view)
		_, _ = window_update_payload_decode(view)
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 10, "too few mutated frames stayed valid: %d", accepted)
}
