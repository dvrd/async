package async_e2e

import "base:runtime"
import "core:testing"
import async "shared:async"

// Text with repeats and some noise, so each coding has work to do.
coding_sample :: proc(size: int) -> []u8 {
	words := [?]string{"alpha ", "beta ", "gamma ", "delta ", "epsilon\n"}
	data := make([]u8, size, runtime.heap_allocator())
	state: u32 = 0x9e37_79b9
	at := 0
	for at < size {
		state ~= state << 13
		state ~= state >> 17
		state ~= state << 5
		if state % 7 == 0 {
			data[at] = u8(state >> 8)
			at += 1
			continue
		}
		at += copy(data[at:], words[int(state % u32(len(words)))])
	}
	return data
}

// Encodes input through a Body_Encoder in uneven writes and small pulls.
coding_encode :: proc(t: ^testing.T, coding: async.Coding, input: []u8) -> [dynamic]u8 {
	output := make([dynamic]u8, runtime.heap_allocator())
	e: async.Body_Encoder
	if !testing.expect(t, async.body_encoder_init(&e, {coding = coding, gzip_level = 4}) == nil) {
		return output
	}
	defer async.body_encoder_destroy(&e)
	buffer: [333]u8
	offset := 0
	for _ in 0 ..< 1_000_000 {
		if async.body_encoder_failure(&e) != nil {
			testing.expectf(t, false, "%v encoder failed", coding)
			return output
		}
		if offset < len(input) {
			offset += async.body_encoder_write(&e, input[offset:min(len(input), offset + 5000)])
		} else if async.body_encoder_finish(&e) == nil && async.body_encoder_pending(&e) == 0 {
			break
		}
		count := async.body_encoder_pull(&e, buffer[:])
		append(&output, ..buffer[:count])
	}
	testing.expect(t, async.body_encoder_finished(&e))
	return output
}

// Decodes encoded through a Body_Decoder in small steps. Returns what was
// produced and the first error.
coding_decode :: proc(
	t: ^testing.T,
	coding: async.Coding,
	encoded: []u8,
	max_decoded: i64 = 0,
) -> (
	[dynamic]u8,
	async.Coding_Decode_Error,
) {
	output := make([dynamic]u8, runtime.heap_allocator())
	d: async.Body_Decoder
	if !testing.expect(t, async.body_decoder_init(&d, {coding = coding, max_decoded_bytes = max_decoded}) == nil) {
		return output, .Invalid_State
	}
	defer async.body_decoder_destroy(&d)
	buffer: [1000]u8
	offset := 0
	for _ in 0 ..< 1_000_000 {
		end := min(len(encoded), offset + 700)
		r := async.body_decoder_step(&d, encoded[offset:end], buffer[:], end == len(encoded), 512)
		offset += r.consumed
		append(&output, ..buffer[:r.produced])
		if r.err != .None {
			return output, r.err
		}
		if r.status == .Done {
			testing.expect_value(t, offset, len(encoded))
			return output, .None
		}
	}
	testing.expectf(t, false, "%v decoder made no progress", coding)
	return output, .Invalid_State
}

// gzip and brotli bodies round trip through Body_Encoder and Body_Decoder.
@(test)
body_round_trips_through_encoder_and_decoder :: proc(t: ^testing.T) {
	input := coding_sample(200_000)
	defer delete(input, runtime.heap_allocator())
	for coding in ([]async.Coding{.Gzip, .Brotli}) {
		encoded := coding_encode(t, coding, input)
		defer delete(encoded)
		testing.expectf(t, len(encoded) > 0 && len(encoded) < len(input), "%v: %d encoded bytes", coding, len(encoded))
		decoded, error := coding_decode(t, coding, encoded[:])
		defer delete(decoded)
		testing.expect_value(t, error, async.Coding_Decode_Error.None)
		testing.expectf(t, string(decoded[:]) == string(input), "%v round trip differs", coding)
	}
}

// A body from coding_encode_smaller decodes to its input.
@(test)
encode_smaller_decodes_through_body_decoder :: proc(t: ^testing.T) {
	input := coding_sample(50_000)
	defer delete(input, runtime.heap_allocator())
	for coding in ([]async.Coding{.Gzip, .Brotli}) {
		for best in ([]bool{false, true}) {
			encoded, encode_error := async.coding_encode_smaller(coding, input, runtime.heap_allocator(), best)
			testing.expect_value(t, encode_error, nil)
			defer delete(encoded, runtime.heap_allocator())
			testing.expect(t, encoded != nil)
			decoded, error := coding_decode(t, coding, encoded)
			defer delete(decoded)
			testing.expect_value(t, error, async.Coding_Decode_Error.None)
			testing.expectf(t, string(decoded[:]) == string(input), "%v best=%v differs", coding, best)
		}
	}
}

// A decoder stops at its size limit: a small body that expands past it fails
// with Decoded_Limit, having produced no more than the limit.
@(test)
body_decoder_stops_at_its_size_limit :: proc(t: ^testing.T) {
	zeros := make([]u8, 1 << 20, runtime.heap_allocator())
	defer delete(zeros, runtime.heap_allocator())
	LIMIT :: 10_000
	for coding in ([]async.Coding{.Gzip, .Brotli}) {
		encoded := coding_encode(t, coding, zeros)
		defer delete(encoded)
		testing.expectf(t, len(encoded) < 4096, "%v: %d encoded bytes", coding, len(encoded))
		decoded, error := coding_decode(t, coding, encoded[:], LIMIT)
		defer delete(decoded)
		testing.expect_value(t, error, async.Coding_Decode_Error.Decoded_Limit)
		testing.expectf(t, len(decoded) <= LIMIT, "%v produced %d bytes", coding, len(decoded))
	}
}
