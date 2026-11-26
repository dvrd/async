package http3

import "core:testing"

// Fixed seed, bounded rounds: field sections, encoder-stream instructions and
// decoder-stream instructions from the matching QPACK encoder, then flipped,
// inserted, overwritten and truncated copies, and raw noise. The decoders must
// return an error or a result within the supplied buffers, consume at most
// what they were given, and allocate nothing.
QPACK_FUZZ_ROUNDS :: 40_000

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(private)
fuzz_mutate :: proc(state: ^u64, wire: []u8, storage: []u8) -> []u8 {
	length := min(len(wire), len(storage))
	copy(storage[:length], wire[:length])

	switch fuzz_next(state) % 8 {
	case 0:
		// Raw noise.
		length = int(fuzz_next(state) % u64(min(len(storage), 40)))
		for i in 0 ..< length {
			storage[i] = u8(fuzz_next(state))
		}
		return storage[:length]
	case 1:
		// Left valid.
		return storage[:length]
	}

	for _ in 0 ..< 1 + int(fuzz_next(state) % 3) {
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
				length -= 1 + int(fuzz_next(state) % u64(min(length, 6)))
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
qpack_decoders_survive_mutated_and_random_input :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	state := u64(0x2545f4914f6cdd1d)
	names := [?]string{":path", ":authority", "content-type", "x-custom", "cookie", "accept-encoding", "x-a"}
	values := [?]string{"/", "/index.html", "www.example.com", "text/html", "a=b", "gzip, br", "0123456789abcdef", ""}

	scratch: [256]u8
	stream: [256]u8
	mutated: [320]u8
	accepted_sections, accepted_instructions := 0, 0

	for round in 0 ..< QPACK_FUZZ_ROUNDS {
		enc: Encoder
		dec, peer: Decoder
		ee, de, pe: [8]Entry
		es, ds, ps: [512]u8
		er: [8]Section_Ref
		db, pb: [4]Blocked_Stream
		testing.expect(t, qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 220, 4).kind == .None)
		testing.expect(t, decoder_init(&peer, pe[:], ps[:], pb[:], 220, nil, DEFAULT_LIMITS).kind == .None)

		// The encoder stream: capacity, then inserts, applied to the first
		// decoder as written.
		used := 0
		n, error := encoder_set_capacity(&enc, stream[used:], 220)
		testing.expect_value(t, error.kind, Error_Kind.None)
		used += n

		for _ in 0 ..< int(fuzz_next(&state) % 4) {
			name := names[fuzz_next(&state) % u64(len(names))]
			value := values[fuzz_next(&state) % u64(len(values))]
			n, error = encoder_insert(&enc, stream[used:], scratch[:], name, value)
			if error.kind == .None {
				used += n
			}
		}
		testing.expect(t, qpack_feed(&dec.table, stream[:used], scratch[:], dec.limits).kind == .None)

		// A field section against that table.
		fields: [6]Field
		count := int(fuzz_next(&state) % u64(len(fields) + 1))
		for i in 0 ..< count {
			fields[i] = {
				name          = names[fuzz_next(&state) % u64(len(names))],
				value         = values[fuzz_next(&state) % u64(len(values))],
				never_indexed = fuzz_next(&state) % 8 == 0,
			}
		}
		section: [256]u8
		size, encoded := block_encode(&enc, u64(round % 4), section[:], fields[:count])
		testing.expect_value(t, encoded.kind, Error_Kind.None)

		wire := fuzz_mutate(&state, section[:size], mutated[:])
		decoded_fields: [8]Field
		storage: [192]u8
		got, stored, consumed, _, decoded := block_decode(
			&dec,
			u64(round % 4),
			wire,
			decoded_fields[:],
			storage[:],
			fuzz_next(&state) % 8 != 0,
		)

		if decoded.kind == .None {
			accepted_sections += 1
			testing.expect(t, consumed == len(wire), "a section was accepted without being consumed")
			testing.expect(t, got <= len(decoded_fields) && stored <= len(storage), "outside the supplied buffers")
		} else {
			testing.expect_value(t, consumed, 0)
		}

		// Mutated encoder-stream instructions against an independent table.
		instructions := fuzz_mutate(&state, stream[:used], mutated[:])
		rest := instructions
		for len(rest) > 0 {
			taken, applied := encoder_stream_decode(&peer.table, rest, scratch[:], peer.limits, true)
			testing.expect(t, taken >= 0 && taken <= len(rest), "consumed outside the instruction")
			if applied.kind != .None || taken == 0 {
				break
			}
			accepted_instructions += 1
			rest = rest[taken:]
		}

		// Mutated decoder-stream instructions against the encoder.
		ack: [16]u8
		ack_size, _ := ack_encode(ack[:], u64(round % 4))
		if round % 3 == 1 {
			ack_size, _ = increment_encode(ack[:], 1 + fuzz_next(&state) % 4)
		} else if round % 3 == 2 {
			ack_size, _ = cancel_encode(ack[:], u64(round % 4))
		}
		feedback := fuzz_mutate(&state, ack[:ack_size], mutated[:])
		taken, applied := decoder_instruction(&enc, feedback, true)
		testing.expect(t, taken >= 0 && taken <= len(feedback), "consumed outside the instruction")
		testing.expect(t, applied.kind == .None || taken == 0, "an error that consumed input")
	}

	testing.expectf(
		t,
		accepted_sections > QPACK_FUZZ_ROUNDS / 10 && accepted_instructions > QPACK_FUZZ_ROUNDS / 10,
		"the mutations should keep some input valid: %d sections, %d instructions",
		accepted_sections,
		accepted_instructions,
	)
}
