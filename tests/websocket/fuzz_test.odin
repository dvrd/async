package websocket

import "core:testing"

// Fixed seed, bounded rounds: frame headers written by frame_encode, then
// flipped, overwritten and truncated copies and raw noise. The decoder must
// return an error (consuming nothing) or a header within the protocol bounds,
// and never consume more than it was given.
FUZZ_ROUNDS :: 200_000

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(test)
frame_header_decoder_survives_mutated_and_random_headers :: proc(t: ^testing.T) {
	state := u64(0xd1b54a32d192ed03)
	opcodes := [?]Opcode{.Continuation, .Text, .Binary, .Close, .Ping, .Pong}
	lengths := [?]int{0, 1, 125, 126, 127, 300, 65535, 65536, 70_000}
	payload := make([]u8, 70_000)
	defer delete(payload)
	payload[0], payload[1] = 0x03, 0xe8 // Close status 1000.
	wire := make([]u8, MAX_FRAME_HEADER_SIZE + 70_000)
	defer delete(wire)
	mutated: [32]u8
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		opcode := opcodes[fuzz_next(&state) % u64(len(opcodes))]
		fin := fuzz_next(&state) % 4 != 0
		masked := fuzz_next(&state) % 2 == 0
		length := lengths[fuzz_next(&state) % u64(len(lengths))]
		if length > 300 && round % 64 != 0 {
			length = 126 + int(fuzz_next(&state) % 175)
		}
		if int(opcode) >= 8 {
			fin = true
			length = min(length, 125)
		}
		if opcode == .Close && length == 1 {
			length = 0
		}
		mask := [4]u8{u8(fuzz_next(&state)), u8(fuzz_next(&state)), u8(fuzz_next(&state)), u8(fuzz_next(&state))}

		size := length
		written, encode_error := frame_encode(wire, fin, opcode, payload[:size], mask, masked)
		testing.expect_value(t, encode_error, Frame_Error.None)

		header_size := written - size
		input := mutated[:min(header_size, len(mutated))]
		copy(input, wire[:len(input)])

		switch fuzz_next(&state) % 5 {
		case 0:
			// Valid header: it must round trip.
			{
				header, consumed, error := frame_header_decode(wire[:header_size], masked)
				testing.expect_value(t, error, Frame_Error.None)
				testing.expect_value(t, consumed, header_size)
				testing.expect_value(t, header.payload_length, u64(length))
				testing.expect_value(t, header.opcode, opcode)
				testing.expect_value(t, header.fin, fin)
				testing.expect_value(t, header.masked, masked)
			}
		case 1:
			input[fuzz_next(&state) % u64(len(input))] ~= u8(1) << (fuzz_next(&state) % 8)
		case 2:
			input[fuzz_next(&state) % u64(len(input))] = u8(fuzz_next(&state))
		case 3:
			input = input[:fuzz_next(&state) % u64(len(input) + 1)]
		case:
			for i in 0 ..< len(input) {
				input[i] = u8(fuzz_next(&state))
			}
			input = input[:fuzz_next(&state) % u64(len(input) + 1)]
		}

		for expect_masked in ([2]bool{false, true}) {
			header, consumed, error := frame_header_decode(input, expect_masked)

			if error != .None {
				testing.expect_value(t, consumed, 0)
				continue
			}

			accepted += 1
			testing.expect(t, consumed >= 2 && consumed <= len(input), "consumed outside the input")
			testing.expect(t, consumed <= MAX_FRAME_HEADER_SIZE, "a header longer than the maximum")
			testing.expect(t, header.payload_length < 1 << 63, "a length with the top bit set")
			testing.expect(t, header.masked == expect_masked, "the masking does not match the role")
			testing.expect(t, frame_opcode_valid(header.opcode), "an invalid opcode was accepted")

			if int(header.opcode) >= 8 {
				testing.expect(t, header.fin && header.payload_length <= 125, "a malformed control frame was accepted")
			}
		}

		// Close payloads of any shape never panic.
		if round % 8 == 0 {
			count := int(fuzz_next(&state) % 12)
			noise: [12]u8
			for i in 0 ..< count {
				noise[i] = u8(fuzz_next(&state))
			}
			_ = close_payload_validate(noise[:count])
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 10, "too few mutated headers stayed valid: %d", accepted)
}
