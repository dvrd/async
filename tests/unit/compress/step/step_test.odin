package compress_step

import "core:bytes"
import "core:compress/deflate"
import "core:mem"
import "core:testing"
import "core:time"

// Deterministic inputs that exercise literals, short and long matches, runs,
// incompressible data and the stored-block size boundaries.
deflate_sample :: proc(kind, size: int, allocator := context.allocator) -> []u8 {
	data := make([]u8, size, allocator)
	state := u32(0x9e3779b9) + u32(kind) * 7919

	next :: proc(state: ^u32) -> u32 {
		state^ ~= state^ << 13
		state^ ~= state^ >> 17
		state^ ~= state^ << 5

		return state^
	}

	pattern := "abcabcabd"
	words := [?]string{"stream", "window", "header", "value", "return", "import", "package", " ", "\n", "{", "}", "0123"}

	for index := 0; index < size; {
		switch kind {
		case 0:
			data[index] = u8(next(&state))
			index += 1
		case 1:
			word := words[next(&state) % len(words)]
			index += copy(data[index:], word)
		case 2:
			data[index] = pattern[index % 9]
			index += 1
		case 3:
			data[index] = 0
			index += 1
		case:
			// Mostly text with occasional noise and far back-references.
			if next(&state) % 16 == 0 || index < 64 {
				data[index] = u8(next(&state))
				index += 1
			} else {
				from := int(next(&state)) % index
				count := min(int(next(&state) % 300) + 3, size - index, index - from)
				copy(data[index:][:count], data[from:][:count])
				index += count
			}
		}
	}

	return data
}

DEFLATE_SAMPLE_KINDS :: 5

DEFLATE_ENCODER_LEVELS :: [?]deflate.Deflate_Level{.Stored, .Level_1, .Level_2, .Level_3, .Level_4, .Level_5, .Level_6, .Level_7, .Level_8, .Level_9, .Level_10}

DEFLATE_ENCODER_FORMATS :: [?]deflate.Format{.Raw, .Zlib, .Gzip}

deflate_encoder_one_shot :: proc(format: deflate.Format, output: ^[dynamic]u8, input: []u8, level: deflate.Deflate_Level) -> deflate.Error {
	#partial switch format {
	case .Raw:  return deflate.compress_raw(output, input, level)
	case .Zlib: return deflate.compress_zlib(output, input, level)
	}
	return deflate.compress_gzip(output, input, level)
}

deflate_encoder_inflate :: proc(format: deflate.Format, output: ^[dynamic]u8, input: []u8) -> deflate.Error {
	#partial switch format {
	case .Raw:  return deflate.decompress_raw(output, input)
	case .Zlib: return deflate.decompress_zlib(output, input)
	}
	return deflate.decompress_gzip(output, input)
}

// Writes `plain` in pieces of `write_size` and pulls in pieces of `pull_size`.
deflate_encoder_drive :: proc(e: ^Deflate_Encoder, plain: []u8, write_size, pull_size: int, packed: ^[dynamic]u8) {
	pull := make([]u8, pull_size)
	defer delete(pull)

	for offset := 0; offset < len(plain); {
		end := min(offset + write_size, len(plain))
		offset += deflate_encoder_write(e, plain[offset:end])
		append(packed, ..pull[:deflate_encoder_pull(e, pull)])
		if deflate_encoder_error(e) != nil {
			return
		}
	}
	for !deflate_encoder_finish(e) {
		if deflate_encoder_error(e) != nil {
			return
		}
		append(packed, ..pull[:deflate_encoder_pull(e, pull)])
	}
	for deflate_encoder_pending(e) > 0 {
		append(packed, ..pull[:deflate_encoder_pull(e, pull)])
	}
}

deflate_encoder_expect_round_trip :: proc(t: ^testing.T, e: ^Deflate_Encoder, plain: []u8, format: deflate.Format, level: deflate.Deflate_Level, write_size, pull_size: int, loc := #caller_location) {
	packed: [dynamic]u8
	defer delete(packed)

	testing.expect_value(t, deflate_encoder_reset(e, format, level), nil, loc = loc)
	deflate_encoder_drive(e, plain, write_size, pull_size, &packed)
	testing.expectf(t, e.finished && !e.overflow && deflate_encoder_error(e) == nil, "%v %v size=%d: not finished", format, level, len(plain), loc = loc)

	// The encoder is the one-shot compressor fed in pieces: same bytes out.
	reference: [dynamic]u8
	defer delete(reference)

	reference_error := deflate_encoder_one_shot(format, &reference, plain, level)
	testing.expectf(t, reference_error == nil, "%v %v size=%d: one-shot failed: %v", format, level, len(plain), reference_error, loc = loc)
	testing.expectf(t, bytes.equal(packed[:], reference[:]), "%v %v size=%d write=%d: encoder differs from the one-shot output", format, level, len(plain), write_size, loc = loc)

	unpacked: [dynamic]u8
	defer delete(unpacked)

	inflate_error := deflate_encoder_inflate(format, &unpacked, packed[:])
	testing.expectf(t, inflate_error == nil, "%v %v size=%d: inflate failed: %v", format, level, len(plain), inflate_error, loc = loc)
	testing.expectf(t, bytes.equal(unpacked[:], plain), "%v %v size=%d: round trip differs", format, level, len(plain), loc = loc)
}

@(test)
deflate_encoder_round_trips_every_level_and_format :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect_value(t, deflate_encoder_init(&e, .Gzip), nil)
	defer deflate_encoder_destroy(&e)

	// Around the block size, the look-ahead a block waits for, and the window slide.
	sizes := [?]int{0, 1, 2, 3, 4, 257, 258, 259, 1000, 32768, 65535, 65536, 65542, 65543, 65544}
	write_size := 1

	for kind in 0 ..< DEFLATE_SAMPLE_KINDS {
		for size in sizes {
			plain := deflate_sample(kind, size)
			defer delete(plain)

			for format in DEFLATE_ENCODER_FORMATS {
				for level in DEFLATE_ENCODER_LEVELS {
					write_size = write_size % 4099 + 17
					deflate_encoder_expect_round_trip(t, &e, plain, format, level, write_size, 313)
				}
			}
		}
	}
}

@(test)
deflate_encoder_round_trips_several_blocks :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect_value(t, deflate_encoder_init(&e, .Gzip), nil)
	defer deflate_encoder_destroy(&e)

	// Incompressible input makes the largest blocks the buffer has to hold.
	for kind in ([?]int{0, 4}) {
		for size in ([?]int{131070, 131071, 200000, 400000}) {
			plain := deflate_sample(kind, size)
			defer delete(plain)

			for format in DEFLATE_ENCODER_FORMATS {
				for level in DEFLATE_ENCODER_LEVELS {
					deflate_encoder_expect_round_trip(t, &e, plain, format, level, 70001, 4096)
				}
			}
		}
	}
}

@(test)
deflate_encoder_takes_one_byte_in_and_gives_one_byte_out :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect_value(t, deflate_encoder_init(&e, .Gzip), nil)
	defer deflate_encoder_destroy(&e)

	for kind in 0 ..< DEFLATE_SAMPLE_KINDS {
		plain := deflate_sample(kind, 6000)
		defer delete(plain)

		for format in DEFLATE_ENCODER_FORMATS {
			for level in DEFLATE_ENCODER_LEVELS {
				deflate_encoder_expect_round_trip(t, &e, plain, format, level, 1, 1)
			}
		}
	}

	plain := deflate_sample(4, 140000)
	defer delete(plain)

	deflate_encoder_expect_round_trip(t, &e, plain, .Gzip, .Level_6, 1, 1)
}

// After a flush the receiver can decode everything written so far.
@(test)
deflate_encoder_flush_makes_the_written_input_decodable :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect_value(t, deflate_encoder_init(&e, .Raw), nil)
	defer deflate_encoder_destroy(&e)

	decoder := new(Inflate_Decoder)
	defer free(decoder)

	plain := deflate_sample(4, 200000)
	defer delete(plain)

	buffer := make([]u8, 4096)
	defer delete(buffer)
	window := make([]u8, 65536)
	defer delete(window)

	for level in DEFLATE_ENCODER_LEVELS {
		unpacked: [dynamic]u8
		defer delete(unpacked)

		testing.expect_value(t, deflate_encoder_reset(&e, .Raw, level), nil)
		testing.expect_value(t, inflate_decoder_init(decoder, 1 << 30, 1 << 30), Decode_Error.None)

		// Feeds the decoder what the encoder has to give; it must never see the end.
		drain :: proc(t: ^testing.T, e: ^Deflate_Encoder, decoder: ^Inflate_Decoder, buffer, window: []u8, unpacked: ^[dynamic]u8, final: bool) -> (done: bool) {
			for deflate_encoder_pending(e) > 0 || final {
				packed := buffer[:deflate_encoder_pull(e, buffer)]
				last := final && deflate_encoder_pending(e) == 0
				for {
					r := inflate_decoder_step(decoder, packed, window, last, DECODE_MAX_WORK)
					if !testing.expect_value(t, r.err, Decode_Error.None) {
						return true
					}
					append(unpacked, ..window[:r.produced])
					packed = packed[r.consumed:]
					if r.status == .Done {
						return true
					}
					if r.status == .Need_Input {
						break
					}
				}
				if last {
					break
				}
			}
			return false
		}

		offset, piece := 0, 0
		for offset < len(plain) {
			piece = piece % 9973 + 1
			end := min(offset + piece, len(plain))
			for offset < end {
				offset += deflate_encoder_write(&e, plain[offset:end])
				testing.expect(t, !drain(t, &e, decoder, buffer, window, &unpacked, false))
			}
			for !deflate_encoder_flush(&e) {
				testing.expect(t, !drain(t, &e, decoder, buffer, window, &unpacked, false))
			}
			testing.expect(t, !drain(t, &e, decoder, buffer, window, &unpacked, false))
			if !testing.expectf(t, bytes.equal(unpacked[:], plain[:offset]), "%v: %d of %d bytes decodable after a flush at %d", level, len(unpacked), offset, offset) {
				return
			}
		}
		for !deflate_encoder_finish(&e) {
			testing.expect(t, !drain(t, &e, decoder, buffer, window, &unpacked, false))
		}
		testing.expect(t, drain(t, &e, decoder, buffer, window, &unpacked, true))
		testing.expect(t, bytes.equal(unpacked[:], plain))
	}
}

@(test)
deflate_encoder_waits_for_its_output_to_be_pulled :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect_value(t, deflate_encoder_init(&e, .Raw, .Level_1), nil)
	defer deflate_encoder_destroy(&e)

	plain := deflate_sample(0, 300000)
	defer delete(plain)

	// Incompressible input fills the buffer; nothing more is taken until it drains.
	consumed, peak := 0, 0
	for deflate_encoder_pending(&e) == 0 && consumed < len(plain) {
		consumed += deflate_encoder_write(&e, plain[consumed:])
	}
	testing.expect(t, deflate_encoder_pending(&e) > 0 && consumed < len(plain))
	testing.expect(t, !deflate_encoder_accepts_input(&e))
	testing.expect_value(t, deflate_encoder_write(&e, plain[consumed:]), 0)
	testing.expect(t, !deflate_encoder_flush(&e) && !deflate_encoder_finish(&e))
	testing.expect_value(t, deflate_encoder_error(&e), nil)

	packed: [dynamic]u8
	defer delete(packed)
	buffer: [1000]u8
	for consumed < len(plain) || !deflate_encoder_finish(&e) {
		peak = max(peak, deflate_encoder_pending(&e))
		for deflate_encoder_pending(&e) > 0 {
			append(&packed, ..buffer[:deflate_encoder_pull(&e, buffer[:])])
		}
		consumed += deflate_encoder_write(&e, plain[consumed:])
	}
	peak = max(peak, deflate_encoder_pending(&e))
	for deflate_encoder_pending(&e) > 0 {
		append(&packed, ..buffer[:deflate_encoder_pull(&e, buffer[:])])
	}
	// The buffer between writer and caller never needed more than it has.
	testing.expect(t, peak > 0 && peak <= len(e.sink))
	unpacked: [dynamic]u8
	defer delete(unpacked)
	testing.expect_value(t, deflate.decompress_raw(&unpacked, packed[:]), nil)
	testing.expect(t, bytes.equal(unpacked[:], plain))
}

@(test)
deflate_encoder_output_ceiling_fails_the_stream :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect_value(t, deflate_encoder_init(&e, .Gzip, .Level_6), nil)
	defer deflate_encoder_destroy(&e)

	small := deflate_sample(1, 5000)
	defer delete(small)

	exact: [dynamic]u8
	defer delete(exact)
	deflate_encoder_drive(&e, small, 700, 512, &exact)
	testing.expect(t, e.finished && len(exact) > 0)

	// Exactly enough is enough; one byte less fails, and the failure stays.
	for ceiling in ([2]int{len(exact), len(exact) - 1}) {
		packed: [dynamic]u8
		defer delete(packed)
		testing.expect_value(t, deflate_encoder_reset(&e, .Gzip, .Level_6, ceiling), nil)
		deflate_encoder_drive(&e, small, 700, 512, &packed)
		if ceiling == len(exact) {
			testing.expect(t, e.finished && !e.overflow && bytes.equal(packed[:], exact[:]))
			continue
		}
		testing.expect(t, !e.finished && e.overflow && deflate_encoder_error(&e) != nil)
		testing.expect_value(t, deflate_encoder_write(&e, small), 0)
		testing.expect(t, !deflate_encoder_finish(&e) && !deflate_encoder_flush(&e))
		testing.expect(t, len(packed) < len(exact))
	}

	// A reset clears the failure.
	packed: [dynamic]u8
	defer delete(packed)
	testing.expect_value(t, deflate_encoder_reset(&e, .Gzip, .Level_6), nil)
	deflate_encoder_drive(&e, small, 700, 512, &packed)
	testing.expect(t, e.finished && bytes.equal(packed[:], exact[:]))
}

@(test)
deflate_encoder_allocates_once_and_rejects_what_it_cannot_do :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect(t, deflate_encoder_init(&e, .Raw64) != nil)
	testing.expect(t, e.memory == nil && !deflate_encoder_accepts_input(&e))
	testing.expect(t, deflate_encoder_reset(&e, .Gzip) != nil)

	testing.expect_value(t, deflate_encoder_init(&e, .Gzip), nil)
	defer deflate_encoder_destroy(&e)
	testing.expect(t, deflate_encoder_reset(&e, .Gzip, .Level_6, -1) != nil)
	testing.expect(t, deflate_encoder_reset(&e, .Raw64) != nil)

	plain := deflate_sample(4, 150000)
	defer delete(plain)
	packed := make([dynamic]u8, 0, 2 * len(plain))
	defer delete(packed)
	pull: [4096]u8

	// Every stream after init runs without an allocator.
	previous := context.allocator
	context.allocator = mem.panic_allocator()
	for format in DEFLATE_ENCODER_FORMATS {
		for level in ([?]deflate.Deflate_Level{.Stored, .Level_1, .Level_6, .Level_10}) {
			clear(&packed)
			testing.expect_value(t, deflate_encoder_reset(&e, format, level), nil)
			for offset := 0; offset < len(plain); {
				offset += deflate_encoder_write(&e, plain[offset:min(offset + 9000, len(plain))])
				for deflate_encoder_pending(&e) > 0 {
					n := deflate_encoder_pull(&e, pull[:])
					(^mem.Raw_Dynamic_Array)(&packed).len += n
					copy(packed[len(packed) - n:], pull[:n])
				}
			}
			for !deflate_encoder_finish(&e) || deflate_encoder_pending(&e) > 0 {
				n := deflate_encoder_pull(&e, pull[:])
				(^mem.Raw_Dynamic_Array)(&packed).len += n
				copy(packed[len(packed) - n:], pull[:n])
			}
			testing.expect(t, e.finished && deflate_encoder_error(&e) == nil)
			context.allocator = previous
			unpacked: [dynamic]u8
			testing.expect_value(t, deflate_encoder_inflate(format, &unpacked, packed[:]), nil)
			testing.expect(t, bytes.equal(unpacked[:], plain))
			delete(unpacked)
			context.allocator = mem.panic_allocator()
		}
	}
	context.allocator = previous
}

// Fixed gzip members written by `tests/testdata/compress/vectors/generate.odin`;
// `check.sh` beside it decodes the same files with the system gzip.
@(test)
deflate_vectors_decode_to_their_payload :: proc(t: ^testing.T) {
	payload := #load("../../../tests/testdata/compress/payload.bin")
	vectors := [?][]u8{
		#load("../../../tests/testdata/compress/vectors/stream-level-1.gz"),
		#load("../../../tests/testdata/compress/vectors/stream-level-6.gz"),
		#load("../../../tests/testdata/compress/vectors/stream-level-10.gz"),
		#load("../../../tests/testdata/compress/vectors/stream-flushed.gz"),
		#load("../../../tests/testdata/compress/vectors/optimal.gz"),
	}

	decoder := new(Gzip_Decoder)
	defer free(decoder)

	for vector, index in vectors {
		unpacked: [dynamic]u8
		defer delete(unpacked)

		inflate_error := deflate.decompress_gzip(&unpacked, vector)
		testing.expectf(t, inflate_error == nil, "vector %d: inflate failed: %v", index, inflate_error)
		testing.expectf(t, bytes.equal(unpacked[:], payload), "vector %d: inflate differs from the payload", index)

		// One byte at a time in and out through the resumable decoder.
		config := Gzip_Decoder_Config{u64(len(vector)), u64(len(payload)), 8192, 1}
		testing.expect_value(t, inflate_gzip_decoder_init(decoder, config), Decode_Error.None)

		at, produced := 0, 0
		done := false
		output: [1]u8

		for _ in 0 ..< 4 * len(payload) {
			end := min(at + 1, len(vector))
			r := inflate_gzip_decoder_step(decoder, vector[at:end], output[:], end == len(vector))
			at += r.consumed

			if r.err != .None || (r.produced == 1 && (produced == len(payload) || output[0] != payload[produced])) {
				testing.expectf(t, false, "vector %d: resumable decode failed at %d: %v", index, produced, r.err)
				break
			}

			produced += r.produced

			if r.status == .Done {
				done = true
				break
			}
		}

		testing.expectf(t, done && at == len(vector) && produced == len(payload), "vector %d: resumable decode stopped at %d of %d", index, produced, len(payload))
	}
}

@(test)
deflate_encoder_reports_finished_and_overflow_through_accessors :: proc(t: ^testing.T) {
	e: Deflate_Encoder
	testing.expect_value(t, deflate_encoder_init(&e, .Gzip, .Level_6), nil)
	defer deflate_encoder_destroy(&e)

	plain := deflate_sample(1, 5000)
	defer delete(plain)
	testing.expect(t, !deflate_encoder_finished(&e) && !deflate_encoder_overflow(&e))
	packed: [dynamic]u8
	defer delete(packed)
	buffer: [512]u8
	for offset := 0; offset < len(plain); {
		offset += deflate_encoder_write(&e, plain[offset:])
		append(&packed, ..buffer[:deflate_encoder_pull(&e, buffer[:])])
	}
	testing.expect(t, !deflate_encoder_finished(&e), "not finished before finish")
	for !deflate_encoder_finish(&e) {
		append(&packed, ..buffer[:deflate_encoder_pull(&e, buffer[:])])
	}
	// Finished while the trailer may still wait to be pulled.
	testing.expect(t, deflate_encoder_finished(&e) && !deflate_encoder_overflow(&e))
	for deflate_encoder_pending(&e) > 0 {
		append(&packed, ..buffer[:deflate_encoder_pull(&e, buffer[:])])
	}
	testing.expect(t, deflate_encoder_finished(&e))
	unpacked: [dynamic]u8
	defer delete(unpacked)
	testing.expect_value(t, deflate_encoder_inflate(.Gzip, &unpacked, packed[:]), nil)
	testing.expect(t, bytes.equal(unpacked[:], plain))

	// A ceiling below the stream's size fails it and the failure stays.
	testing.expect_value(t, deflate_encoder_reset(&e, .Gzip, .Level_6, 16), nil)
	testing.expect(t, !deflate_encoder_finished(&e) && !deflate_encoder_overflow(&e))
	clear(&packed)
	deflate_encoder_drive(&e, plain, 700, 512, &packed)
	testing.expect(t, deflate_encoder_overflow(&e) && !deflate_encoder_finished(&e))
	testing.expect(t, !deflate_encoder_finish(&e) && deflate_encoder_overflow(&e))

	testing.expect_value(t, deflate_encoder_reset(&e, .Gzip, .Level_6), nil)
	testing.expect(t, !deflate_encoder_finished(&e) && !deflate_encoder_overflow(&e))
}

payload := #load("../../../tests/testdata/compress/payload.bin")

small := #load("../../../tests/testdata/compress/small.bin")

dynamic_gzip := #load("../../../tests/testdata/compress/dynamic.gz")

small_gzip := #load("../../../tests/testdata/compress/small.gz")

optional_gzip := #load("../../../tests/testdata/compress/optional.gz")

empty_gzip := #load("../../../tests/testdata/compress/empty.gz")

// Input partitions, output capacity and work budgets vary independently.
// Compare every successful output span against independent reference bytes.
drive_gzip :: proc(encoded, expected: []u8, input_size, output_size, work: int,
	config: Gzip_Decoder_Config) -> Decode_Error {
	d: Gzip_Decoder
	if e := inflate_gzip_decoder_init(&d, config); e != .None {return e}
	at, produced := 0, 0
	output: [8192]u8
	for _ in 0..<2_000_000 {
		end := min(at+input_size, len(encoded))
		r := inflate_gzip_decoder_step(&d, encoded[at:end], output[:output_size], end == len(encoded), work)
		if r.consumed < 0 || r.consumed > end-at || r.produced < 0 ||
			r.produced > output_size || r.work < 0 || r.work > work {return .Invalid_State}
		at += r.consumed
		if r.err != .None {return r.err}
		if r.produced > len(expected)-produced {return .Decoded_Limit}
		if !bytes.equal(output[:r.produced], expected[produced:produced+r.produced]) {return .Malformed}
		produced += r.produced
		if r.status == .Done {
			if at != len(encoded) || produced != len(expected) ||
				d.encoded_bytes != u64(at) || d.decoded_bytes != u64(produced) {return .Invalid_State}
			return .None
		}
		if r.status == .Need_Input && r.consumed != end-(at-r.consumed) {return .Invalid_State}
		if r.consumed == 0 && r.produced == 0 && r.work == 0 {return .Invalid_State}
	}
	return .Invalid_State
}

limits :: proc(encoded, decoded: int, members: u32 = 1, header: u32 = 8192) -> Gzip_Decoder_Config {
	return {u64(encoded), u64(decoded), header, members}
}

@(test)
gzip_independent_vectors_partition_output_and_work :: proc(t: ^testing.T) {
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	defer context = previous
	for vector in ([]struct{wire, plain: []u8}{
		{dynamic_gzip, payload}, {small_gzip, small},
		{optional_gzip, small}, {empty_gzip, nil},
	}) {
		for input_size in ([3]int{1, 7, len(vector.wire)}) {
			for output_size in ([3]int{1, 31, 8192}) {
				for work in ([3]int{1, 17, 4096}) {
					e := drive_gzip(vector.wire, vector.plain, input_size, output_size, work,
						limits(len(vector.wire), len(vector.plain)))
					testing.expect_value(t, e, .None)
				}
			}
		}
	}
}

@(test)
raw_stored_fixed_dynamic_and_precise_trailer_boundary :: proc(t: ^testing.T) {
	for wire in ([]([]u8){#load("../../../tests/testdata/compress/stored.deflate"),
		#load("../../../tests/testdata/compress/fixed.deflate"), #load("../../../tests/testdata/compress/dynamic.deflate")}) {
		for input_size in ([2]int{1, len(wire)}) {
			d: Inflate_Decoder
			testing.expect_value(t, inflate_decoder_init(&d, u64(len(wire)), u64(len(payload))), .None)
			at, produced := 0, 0
			output: [113]u8
			finished := false
			for _ in 0..<2_000_000 {
				end := min(at+input_size, len(wire))
				r := inflate_decoder_step(&d, wire[at:end], output[:], end == len(wire), 7)
				testing.expect(t, r.work <= 7 && r.consumed <= end-at && r.produced <= len(output))
				if r.err != .None {testing.expect_value(t, r.err, .None); break}
				at += r.consumed
				if r.produced > len(payload)-produced {testing.expect(t, false); break}
				testing.expect(t, bytes.equal(output[:r.produced], payload[produced:produced+r.produced]))
				produced += r.produced
				if r.status == .Done {finished = true; break}
			}
			testing.expect(t, finished && at == len(wire) && produced == len(payload))
		}
	}
	// DEFLATE must leave the following gzip trailer bytes unread.
	d: Inflate_Decoder
	_ = inflate_decoder_init(&d, u64(len(small_gzip)), u64(len(small)))
	output: [128]u8
	r := inflate_decoder_step(&d, small_gzip[10:], output[:], true)
	testing.expect(t, r.err == .None && r.status == .Done)
	testing.expect_value(t, r.consumed, len(small_gzip)-18)
}

@(test)
gzip_limits_metadata_members_and_zero_remaining_credit :: proc(t: ^testing.T) {
	concat := #load("../../../tests/testdata/compress/concat.gz")
	for test in ([]struct{wire, plain: []u8, config: Gzip_Decoder_Config, error: Decode_Error}{
		{small_gzip, small, limits(len(small_gzip)-1, len(small)), .Encoded_Limit},
		{small_gzip, small, limits(len(small_gzip), len(small)-1), .Decoded_Limit},
		{optional_gzip, small, limits(len(optional_gzip), len(small), 1, 12), .Metadata_Limit},
		{concat, small, limits(len(concat), len(small), 1), .Member_Limit},
		{concat, small, limits(len(concat), len(small), 2), .None},
		{#load("../../../tests/testdata/compress/trailing.gz"), small, limits(1000, 1000), .Trailing_Data},
		{empty_gzip, nil, limits(len(empty_gzip), 0), .None},
	}) {
		testing.expect_value(t, drive_gzip(test.wire, test.plain, 1, 17, 1, test.config), test.error)
	}
}

@(test)
gzip_corrupt_trailers_headers_and_every_truncation :: proc(t: ^testing.T) {
	for test in ([]struct{wire: []u8, error: Decode_Error}{
		{#load("../../../tests/testdata/compress/bad_crc.gz"), .Checksum_Mismatch},
		{#load("../../../tests/testdata/compress/bad_size.gz"), .Size_Mismatch},
		{#load("../../../tests/testdata/compress/bad_header_crc.gz"), .Checksum_Mismatch},
		{#load("../../../tests/testdata/compress/bad_flags.gz"), .Malformed},
	}) {
		testing.expect_value(t, drive_gzip(test.wire, small, 1, 3, 1, limits(1000, 1000)), test.error)
	}
	for n in 0..<len(optional_gzip) {
		testing.expect_value(t, drive_gzip(optional_gzip[:n], small, 1, 17, 1, limits(1000, 1000)), .Truncated)
	}
	d: Inflate_Decoder
	_ = inflate_decoder_init(&d, 1, 10)
	bad := [1]u8{7} // RFC1951 reserved BTYPE=11.
	output: [8]u8
	r := inflate_decoder_step(&d, bad[:], output[:], true, 1)
	testing.expect_value(t, r.err, .Malformed)
}

@(test)
gzip_argument_atomicity_sticky_failure_and_terminal_state :: proc(t: ^testing.T) {
	d: Gzip_Decoder
	_ = inflate_gzip_decoder_init(&d)
	before := d
	buffer: [64]u8
	copy(buffer[:], small_gzip)
	bytes_before := buffer
	r := inflate_gzip_decoder_step(&d, buffer[:20], buffer[4:24], false)
	testing.expect_value(t, r.err, .Overlapping_Buffers)
	testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
	testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
	for budget in ([3]int{-1, 0, DECODE_MAX_WORK+1}) {
		r = inflate_gzip_decoder_step(&d, small_gzip, buffer[:], true, budget)
		testing.expect_value(t, r.err, .Invalid_Config)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
	}
	r = inflate_gzip_decoder_step(&d, small_gzip[:1], buffer[:], true)
	testing.expect_value(t, r.err, .Truncated)
	r = inflate_gzip_decoder_step(&d, small_gzip, buffer[:], false)
	testing.expect_value(t, r.err, .Truncated)
	_ = inflate_gzip_decoder_init(&d)
	r = inflate_gzip_decoder_step(&d, small_gzip, buffer[:], false)
	testing.expect(t, r.err == .None && r.status == .Need_Input)
	r = inflate_gzip_decoder_step(&d, nil, buffer[:], true)
	testing.expect(t, r.err == .None && r.status == .Done)
	r = inflate_gzip_decoder_step(&d, nil, buffer[:], true)
	testing.expect(t, r.err == .None && r.status == .Done)
	garbage := [1]u8{0}
	r = inflate_gzip_decoder_step(&d, garbage[:], buffer[:], true)
	testing.expect_value(t, r.err, .Trailing_Data)
}

// The step decoder against streams from `core:compress/deflate`, with every
// buffer boundary moved around. Input, output and work budget change on each
// step, so the fast loop is entered and left at arbitrary points of a stream.

@(private = "file")
GUARD :: 64

@(private = "file")
random :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

// Sizes with a long tail: mostly small, sometimes far larger than a match.
@(private = "file")
random_size :: proc(state: ^u64, limit: int) -> int {
	switch random(state) % 8 {
	case 0:
		return 0
	case 1:
		return 1
	case 2, 3:
		return int(random(state) % 16)
	case 4, 5:
		return int(random(state) % 600)
	}
	return int(random(state) % u64(limit))
}

@(private = "file")
Corpus :: enum {
	Words, // text-like: literals and short matches
	Runs, // long runs: distances below eight, overlapping copies
	Noise, // incompressible: stored blocks and literal-only blocks
	Far, // repeats near the far edge of the window
}

@(private = "file")
make_corpus :: proc(kind: Corpus, size: int, seed: u64) -> []u8 {
	state := seed
	plain := make([]u8, size)
	switch kind {
	case .Words:
		words := [?]string {
			"the ",
			"stream ",
			"decoder ",
			"window ",
			"of ",
			"bytes ",
			"and ",
			"output ",
			"match ",
			"literal ",
			"a ",
			"table ",
			"\n",
		}
		for at := 0; at < size; {
			at += copy(plain[at:], words[random(&state) % len(words)])
			if random(&state) % 9 == 0 && at < size {
				plain[at] = u8('0' + random(&state) % 10)
				at += 1
			}
		}
	case .Runs:
		for at := 0; at < size; {
			period := 1 + int(random(&state) % 7)
			length := 1 + int(random(&state) % 900)
			for i in 0 ..< min(length, size - at) {
				plain[at + i] = u8('a' + (i % period) + int(random(&state) % 2) * 0)
			}
			at += length
			if at < size {
				plain[at] = u8(random(&state))
				at += 1
			}
		}
	case .Noise:
		for &v in plain {v = u8(random(&state))}
	case .Far:
		block := 31_000 + int(seed % 1500)
		for &v, i in plain {
			v = u8(random(&state)) if i < block else plain[i - block]
			if i >= block && random(&state) % 211 == 0 {
				v = u8(random(&state))
			}
		}
	}
	return plain
}

// One decode with random step sizes. `tail` bytes follow the stream and must be
// left unread. Returns the error, or .None once the output equals `plain` and the
// stream ended exactly where it should.
@(private = "file")
drive_raw :: proc(
	t: ^testing.T,
	wire, plain: []u8,
	tail: int,
	state: ^u64,
	arena: []u8,
	max_encoded := u64(1) << 40,
	max_decoded := u64(1) << 40,
	corrupt := false,
) -> Decode_Error {
	d := new(Inflate_Decoder)
	defer free(d)
	testing.expect_value(t, inflate_decoder_init(d, max_encoded, max_decoded), Decode_Error.None)
	for &v in arena {v = 0xa5}
	room := len(arena) - 2 * GUARD
	at, produced := 0, 0
	stream := len(wire) - tail
	declared := false
	for round := 0; round < 4_000_000; round += 1 {
		in_n := min(random_size(state, 5000), len(wire) - at)
		if declared {
			// The final input was announced: every later step gets all of the rest.
			in_n = len(wire) - at
		}
		out_n := min(random_size(state, 70_000), room)
		work := 1 + random_size(state, DECODE_MAX_WORK)
		final := at + in_n == len(wire)
		declared = final
		output := arena[GUARD:][:out_n]
		r := inflate_decoder_step(d, wire[at:][:in_n], output, final, work)
		if r.consumed < 0 || r.consumed > in_n || r.produced < 0 || r.produced > out_n || r.work < 0 || r.work > work {
			testing.expectf(t, false, "step out of bounds: %v for in %d out %d work %d", r, in_n, out_n, work)
			return .Invalid_State
		}
		// Nothing outside the output slice is ever written.
		for v in arena[:GUARD] {
			if v != 0xa5 {
				testing.expect(t, false, "wrote before the output")
				return .Invalid_State
			}
		}
		for v in arena[GUARD + out_n:][:GUARD] {
			if v != 0xa5 {
				testing.expect(t, false, "wrote past the output")
				return .Invalid_State
			}
		}
		at += r.consumed
		if r.err != .None {
			return r.err
		}
		if !corrupt {
			if r.produced > len(plain) - produced || !bytes.equal(output[:r.produced], plain[produced:][:r.produced]) {
				testing.expectf(t, false, "output differs after %d bytes", produced)
				return .Invalid_State
			}
		}
		for &v in output {v = 0xa5}
		produced += r.produced
		switch r.status {
		case .Done:
			if !corrupt {
				testing.expect_value(t, at, stream)
				testing.expect_value(t, produced, len(plain))
				testing.expect(t, d.encoded_bytes == u64(at) && d.decoded_bytes == u64(produced))
			}
			return .None
		case .Need_Input:
			if r.consumed != in_n {
				testing.expect(t, false, "Need_Input with input left")
				return .Invalid_State
			}
			if final {
				testing.expect(t, false, "Need_Input after final input")
				return .Invalid_State
			}
		case .Need_Output:
			if r.produced != out_n {
				testing.expect(t, false, "Need_Output with room left")
				return .Invalid_State
			}
		case .Progress:
		}
	}
	testing.expect(t, false, "decoder did not finish")
	return .Invalid_State
}

@(test)
step_inflate_matches_deflate_across_random_step_boundaries :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Minute)
	arena := make([]u8, 70_000 + 2 * GUARD)
	defer delete(arena)
	state := u64(0x2545f4914f6cdd1d)
	levels := [?]deflate.Deflate_Level{.Stored, .Level_1, .Default, .Best}
	for kind in Corpus {
		plain := make_corpus(kind, 400_000 + int(kind) * 12_345, 0x9e3779b97f4a7c15 + u64(kind))
		defer delete(plain)
		for level in levels {
			wire: [dynamic]u8
			defer delete(wire)
			if !testing.expect(t, deflate.compress_raw(&wire, plain, level) == nil) {
				return
			}
			// Bytes that follow the stream belong to someone else.
			tail := 16
			for i in 0 ..< tail {append(&wire, u8(0xf0 + i))}
			stream := len(wire) - tail
			for _ in 0 ..< 3 {
				e := drive_raw(t, wire[:], plain, tail, &state, arena)
				if !testing.expectf(t, e == .None, "%v at %v: %v", kind, level, e) {
					return
				}
			}
			// Each ceiling is exact: enough is enough, one byte less is refused.
			testing.expect_value(
				t,
				drive_raw(t, wire[:], plain, tail, &state, arena, u64(stream), u64(len(plain))),
				Decode_Error.None,
			)
			testing.expect_value(
				t,
				drive_raw(t, wire[:], plain, tail, &state, arena, u64(stream), u64(len(plain) - 1)),
				Decode_Error.Decoded_Limit,
			)
			testing.expect_value(
				t,
				drive_raw(t, wire[:], plain, tail, &state, arena, u64(stream - 1), u64(len(plain))),
				Decode_Error.Encoded_Limit,
			)
			// A stream cut anywhere is truncated, never complete and never wrong.
			for _ in 0 ..< 12 {
				cut := int(random(&state) % u64(stream))
				testing.expect_value(t, drive_raw(t, wire[:cut], plain, 0, &state, arena), Decode_Error.Truncated)
			}
		}
	}
}

@(test)
step_inflate_survives_corrupt_streams_within_its_buffers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Minute)
	arena := make([]u8, 70_000 + 2 * GUARD)
	defer delete(arena)
	state := u64(0x1b873593a5a5a5a5)
	for kind in Corpus {
		plain := make_corpus(kind, 120_000, 77 + u64(kind))
		defer delete(plain)
		wire: [dynamic]u8
		defer delete(wire)
		if !testing.expect(t, deflate.compress_raw(&wire, plain, .Default) == nil) {
			return
		}
		damaged := make([]u8, len(wire))
		defer delete(damaged)
		rejected := 0
		for _ in 0 ..< 250 {
			copy(damaged, wire[:])
			for _ in 0 ..< 1 + int(random(&state) % 4) {
				damaged[random(&state) % u64(len(damaged))] ~= u8(1) << (random(&state) % 8)
			}
			// Any outcome is acceptable except leaving its buffers or not ending;
			// the decoded-byte ceiling bounds what a damaged stream can produce.
			e := drive_raw(t, damaged, plain, 0, &state, arena, u64(len(damaged)), u64(4 * len(plain)), true)
			if e != .None {
				rejected += 1
				testing.expect(
					t,
					e == .Malformed || e == .Truncated || e == .Decoded_Limit || e == .Encoded_Limit,
					"unexpected error kind",
				)
			}
		}
		// Noise is stored, so a flipped bit is usually just a different byte.
		testing.expect(t, kind == .Noise || rejected > 0)
	}
}

@(test)
step_gzip_matches_deflate_for_large_bodies :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Minute)
	state := u64(0x7f4a7c159e3779b9)
	output := make([]u8, 65_536)
	defer delete(output)
	for kind in Corpus {
		plain := make_corpus(kind, 700_000, 1234 + u64(kind))
		defer delete(plain)
		wire: [dynamic]u8
		defer delete(wire)
		if !testing.expect(t, deflate.compress_gzip(&wire, plain) == nil) {
			return
		}
		d := new(Gzip_Decoder)
		defer free(d)
		testing.expect_value(
			t,
			inflate_gzip_decoder_init(d, {u64(len(wire)), u64(len(plain)), 8192, 1}),
			Decode_Error.None,
		)
		at, produced := 0, 0
		done := false
		for _ in 0 ..< 2_000_000 {
			in_n := min(1 + int(random(&state) % 1500), len(wire) - at)
			r := inflate_gzip_decoder_step(
				d,
				wire[at:][:in_n],
				output,
				at + in_n == len(wire),
				DECODE_MAX_WORK,
			)
			if !testing.expect_value(t, r.err, Decode_Error.None) {
				return
			}
			if !testing.expect(t, bytes.equal(output[:r.produced], plain[produced:][:r.produced])) {
				return
			}
			at += r.consumed
			produced += r.produced
			if r.status == .Done {
				done = true
				break
			}
		}
		testing.expect(t, done && at == len(wire) && produced == len(plain))
	}
}

// These streams were assembled by an independent Python bitwriter and rejected
// by Python zlib; raw-invalid-manifest.json records each rejection and hash.
@(test)
malformed_raw_trees_symbols_and_distances_are_bounded :: proc(t: ^testing.T) {
	for wire in ([]([]u8){
		#load("../../../tests/testdata/compress/raw-invalid-stored-complement.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-literal-286.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-literal-287.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-distance-before-history.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-distance-30.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-distance-31.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-empty-code-tree.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-oversubscribed-code-tree.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-incomplete-code-tree.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-repeat-16-first.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-repeat-overflow.deflate"),
		#load("../../../tests/testdata/compress/raw-invalid-missing-end-code.deflate"),
	}) {
		for partition in ([2]int{1, len(wire)}) {
			d: Inflate_Decoder
			_ = inflate_decoder_init(&d, u64(len(wire)), 1024)
			at := 0
			detected := false
			output: [8]u8
			for _ in 0..<4096 {
				end := min(at+partition, len(wire))
				r := inflate_decoder_step(&d, wire[at:end], output[:], end == len(wire), 1)
				testing.expect(t, r.work <= 1 && r.consumed <= end-at && r.produced <= len(output))
				at += r.consumed
				if r.err != .None {
					testing.expect_value(t, r.err, .Malformed)
					sticky := inflate_decoder_step(&d, nil, nil, false, 1)
					testing.expect_value(t, sticky.err, .Malformed)
					detected = true
					break
				}
				if r.status == .Done {break}
			}
			testing.expect(t, detected)
		}
	}
}

@(test)
zero_output_resumes_literal_and_history_copy_without_loss :: proc(t: ^testing.T) {
	for vector in ([]struct{wire, plain: []u8}{
		{small_gzip, small}, {dynamic_gzip, payload},
	}) {
		d: Gzip_Decoder
		_ = inflate_gzip_decoder_init(&d, limits(len(vector.wire), len(vector.plain)))
		at, produced, stalls := 0, 0, 0
		finished := false
		output: [17]u8
		for _ in 0..<20000 {
			paused := inflate_gzip_decoder_step(&d, vector.wire[at:], nil, true)
			at += paused.consumed
			testing.expect(t, paused.err == .None && paused.produced == 0)
			if paused.status == .Done {finished = true; break}
			testing.expect_value(t, paused.status, .Need_Output)
			stalls += 1
			r := inflate_gzip_decoder_step(&d, vector.wire[at:], output[:], true)
			at += r.consumed
			testing.expect_value(t, r.err, .None)
			if r.produced > len(vector.plain)-produced {testing.expect(t, false); break}
			testing.expect(t, bytes.equal(output[:r.produced], vector.plain[produced:produced+r.produced]))
			produced += r.produced
			if r.status == .Done {finished = true; break}
		}
		testing.expect(t, finished && stalls > 0 && at == len(vector.wire) && produced == len(vector.plain))
	}
	// Zero destination capacity cannot hide a decoded-limit violation.
	d: Gzip_Decoder
	_ = inflate_gzip_decoder_init(&d, limits(len(small_gzip), 0))
	r := inflate_gzip_decoder_step(&d, small_gzip, nil, true)
	testing.expect(t, r.err == .Decoded_Limit && r.produced == 0 && d.decoded_bytes == 0)
	_ = inflate_gzip_decoder_init(&d, limits(len(empty_gzip), 0))
	r = inflate_gzip_decoder_step(&d, empty_gzip, nil, true)
	testing.expect(t, r.err == .None && r.status == .Done && d.decoded_bytes == 0)
}

@(test)
configuration_rejection_alias_directions_and_reinitialization_are_atomic :: proc(t: ^testing.T) {
	d: Gzip_Decoder
	_ = inflate_gzip_decoder_init(&d)
	before := d
	for config in ([]Gzip_Decoder_Config{
		{1000, 1000, 9, 1}, {1000, 1000, (1<<20)+1, 1},
		{1000, 1000, 8192, 0}, {1000, 1000, 8192, 1025},
	}) {
		testing.expect_value(t, inflate_gzip_decoder_init(&d, config), .Invalid_Config)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
	}
	buffer: [64]u8
	for &b in buffer {b = 0xa5}
	bytes_before := buffer
	for reverse in ([2]bool{false, true}) {
		input, output := buffer[:20], buffer[4:24]
		if reverse {input, output = output, input}
		r := inflate_gzip_decoder_step(&d, input, output, false)
		testing.expect_value(t, r.err, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
		testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
		raw: Inflate_Decoder
		_ = inflate_decoder_init(&raw, 1000, 1000)
		raw_before := raw
		rr := inflate_decoder_step(&raw, input, output, false)
		testing.expect_value(t, rr.err, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(mem.byte_slice(&raw, size_of(raw)), mem.byte_slice(&raw_before, size_of(raw_before))))
		testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
	}
	failed := inflate_gzip_decoder_step(&d, small_gzip[:1], buffer[:], true)
	testing.expect_value(t, failed.err, .Truncated)
	testing.expect_value(t, inflate_gzip_decoder_init(&d), .None)
	complete := inflate_gzip_decoder_step(&d, small_gzip, buffer[:], true)
	testing.expect(t, complete.err == .None && complete.status == .Done)
	testing.expect(t, bytes.equal(buffer[:complete.produced], small))
}
