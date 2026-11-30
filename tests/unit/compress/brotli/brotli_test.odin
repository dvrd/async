package compress_brotli

import "core:bytes"
import core_compress "core:compress"
import "core:mem"
import "core:testing"

// Deterministic inputs that exercise literals, short and long matches, runs,
// incompressible data and the stored-block size boundaries. A copy of the
// one in tests/unit/compress/step/step_test.odin, which builds apart.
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

brotli_decode :: proc(data: []u8) -> (plain: []u8, err: Error) {
	output: [dynamic]u8
	err = decompress(&output, data)

	return output[:], err
}

// Stream from the reference test data: several meta-blocks and block switches.
BROTLI_REFERENCE_TEXT :: "ukko nooa, ukko nooa oli kunnon mies, kun han meni saunaan, pisti laukun naulaan, ukko nooa, ukko nooa oli kunnon mies."

BROTLI_REFERENCE_STREAM := [?]u8 {
	0x1b, 0x76, 0x00, 0x00, 0x14, 0x4a, 0xac, 0x9b, 0x7a, 0xbd, 0xe1, 0x97, 0x9d, 0x7f, 0x8e, 0xc2, 0x82, 0x36, 0x0e, 0x9c,
	0xe0, 0x90, 0x03, 0xf7, 0x8b, 0x9e, 0x38, 0xe6, 0xb6, 0x00, 0xab, 0xc3, 0xca, 0xa0, 0xc2, 0xda, 0x66, 0x36, 0xdc, 0xcd,
	0x80, 0x8d, 0x2e, 0x21, 0xd7, 0x6e, 0xe3, 0xea, 0x4c, 0xb8, 0xf0, 0xd2, 0xb8, 0xc7, 0xc2, 0x70, 0x4d, 0x3a, 0xf0, 0x69,
	0x7e, 0xa1, 0xb8, 0x45, 0x73, 0xab, 0xc4, 0x57, 0x1e,
}

// Reference encoder output that leans on the static dictionary and its transforms.
BROTLI_DICTIONARY_TEXT :: "The quick brown fox jumps over the lazy dog. Information about the international development of language and government."

BROTLI_DICTIONARY_STREAM := [?]u8 {
	0xa1, 0xb8, 0x03, 0x00, 0x62, 0x91, 0x3c, 0xae, 0x7d, 0x2d, 0x46, 0xa1, 0x1d, 0xfa, 0x92, 0xaa, 0x0c, 0x2d, 0xc9, 0xcc,
	0xd8, 0x1a, 0xe4, 0x0c, 0x4f, 0x4f, 0x85, 0xbd, 0x35, 0x88, 0xcb, 0x5c, 0x5e, 0x0f, 0xb8, 0xf8, 0x30, 0xe1, 0xa9, 0xc1,
	0x26, 0xd8, 0x01, 0x5b, 0x23, 0x0c, 0xd8, 0x41, 0xc4, 0x29, 0x52, 0xe3, 0x82, 0xc3, 0xf8, 0xf7, 0x69, 0x13, 0xbe, 0x93,
	0x5b, 0xa2, 0x6b, 0xdd, 0xb2, 0x00, 0x00,
}

@(test)
brotli_decodes_reference_streams :: proc(t: ^testing.T) {
	text, text_error := brotli_decode(BROTLI_REFERENCE_STREAM[:])
	defer delete(text)

	testing.expect_value(t, text_error, nil)
	testing.expect_value(t, string(text), BROTLI_REFERENCE_TEXT)

	words, words_error := brotli_decode(BROTLI_DICTIONARY_STREAM[:])
	defer delete(words)

	testing.expect_value(t, words_error, nil)
	testing.expect_value(t, string(words), BROTLI_DICTIONARY_TEXT)

	empty, empty_error := brotli_decode([]u8{0x06})
	defer delete(empty)

	testing.expect_value(t, empty_error, nil)
	testing.expect_value(t, len(empty), 0)
}

@(test)
brotli_decode_rejects_damaged_streams :: proc(t: ^testing.T) {
	data := deflate_sample(1, 20000)
	defer delete(data)

	packed, encode_error := brotli_encode(data, .Default)
	defer delete(packed)

	testing.expect_value(t, encode_error, nil)

	for size in 0 ..< len(packed) {
		plain, decode_error := brotli_decode(packed[:size])
		delete(plain)

		testing.expectf(t, decode_error != nil, "a %d byte prefix decoded", size)
	}

	trailing := make([]u8, len(packed) + 1)
	defer delete(trailing)

	copy(trailing, packed)

	extra, trailing_error := brotli_decode(trailing)
	delete(extra)

	testing.expect_value(t, trailing_error, Error(E_Brotli.Trailing_Data))
}

@(test)
brotli_stream_encoder_round_trips :: proc(t: ^testing.T) {
	e := new(Stream_Encoder)
	defer free(e)

	sizes := [?]int{0, 1, 5, 4096, STREAM_BLOCK, STREAM_BLOCK + 1, 200_000}
	chunks := [?]int{1, 7, 4096, 1 << 20}

	for kind in 0 ..< 3 {
		for size in sizes {
			sample := deflate_sample(kind, size)
			defer delete(sample)

			packed := make([]u8, stream_bound(size))
			defer delete(packed)

			stream_reset(e)
			written, ok := stream_encode_into(e, sample, packed)
			testing.expectf(t, ok, "stream encode failed: kind %d size %d", kind, size)

			unpacked, err := brotli_decode(packed[:written])
			defer delete(unpacked)

			testing.expectf(t, err == nil, "stream decode failed: kind %d size %d: %v", kind, size, err)
			testing.expectf(t, bytes.equal(unpacked, sample), "stream mismatch: kind %d size %d", kind, size)

			// Any partition of input and output yields the same stream.
			for chunk in chunks {
				if size > 20_000 && chunk == 1 {
					continue
				}

				pieces := make([dynamic]u8)
				defer delete(pieces)

				scratch: [97]u8
				stream_reset(e)

				for offset := 0; offset < size; {
					offset += stream_write(e, sample[offset:min(offset + chunk, size)])

					for count := stream_pull(e, scratch[:]); count > 0; count = stream_pull(e, scratch[:]) {
						append(&pieces, ..scratch[:count])
					}
				}

				for !stream_finish(e) {
					count := stream_pull(e, scratch[:])
					testing.expect(t, count > 0, "stream finish stalled")
					append(&pieces, ..scratch[:count])

					if count == 0 {
						break
					}
				}

				for count := stream_pull(e, scratch[:]); count > 0; count = stream_pull(e, scratch[:]) {
					append(&pieces, ..scratch[:count])
				}

				testing.expectf(t, bytes.equal(pieces[:], packed[:written]), "partition changed the stream: size %d chunk %d", size, chunk)
			}
		}
	}
}

@(test)
brotli_stream_encoder_respects_output_limit :: proc(t: ^testing.T) {
	e := new(Stream_Encoder)
	defer free(e)

	sample := deflate_sample(2, 100_000)
	defer delete(sample)

	packed := make([]u8, stream_bound(len(sample)))
	defer delete(packed)

	stream_reset(e)
	written, ok := stream_encode_into(e, sample, packed)
	testing.expect(t, ok)

	stream_reset(e, written)
	_, ok = stream_encode_into(e, sample, packed)
	testing.expect(t, ok, "exact limit must fit")

	stream_reset(e, written - 1)
	_, ok = stream_encode_into(e, sample, packed)
	testing.expect(t, !ok, "limit below the stream size must fail")

	_, ok = stream_encode_into(e, sample, packed[:written - 1])
	testing.expect(t, !ok, "short destination must fail")
}

@(test)
brotli_decompress_honours_its_limits :: proc(t: ^testing.T) {
	data := deflate_sample(1, 150000)
	defer delete(data)

	packed, encode_error := brotli_encode(data, .Default)
	defer delete(packed)

	testing.expect_value(t, encode_error, nil)

	Limit :: struct {
		expected: int,
		limit:    int,
		err:      Error,
	}

	limits := [?]Limit {
		{-1, core_compress.COMPRESS_OUTPUT_ALLOCATE_MAX, nil},
		{len(data), core_compress.COMPRESS_OUTPUT_ALLOCATE_MAX, nil},
		{len(data) + 1, core_compress.COMPRESS_OUTPUT_ALLOCATE_MAX, nil},
		{-1, len(data), nil},
		{len(data) - 1, core_compress.COMPRESS_OUTPUT_ALLOCATE_MAX, core_compress.General_Error.Output_Too_Short},
		{-1, len(data) - 1, core_compress.General_Error.Output_Too_Short},
		{-1, len(data) / 2, core_compress.General_Error.Output_Too_Short},
		{-1, 0, core_compress.General_Error.Output_Too_Short},
		{len(data), len(data) - 1, core_compress.General_Error.Output_Too_Short},
		{-1, -1, core_compress.General_Error.Incompatible_Options},
	}

	output: [dynamic]u8
	defer delete(output)

	for limit in limits {
		append(&output, "stale")
		err := decompress(&output, packed, limit.expected, limit.limit)

		testing.expectf(t, err == limit.err, "expected %d limit %d: %v", limit.expected, limit.limit, err)

		if limit.limit < 0 {
			// Refused before the output is touched.
			clear(&output)
			continue
		}

		testing.expectf(t, len(output) <= limit.limit, "expected %d limit %d: %d bytes out", limit.expected, limit.limit, len(output))

		if err == nil {
			testing.expectf(t, bytes.equal(output[:], data), "expected %d limit %d: output differs", limit.expected, limit.limit)
		}
	}

	testing.expect_value(t, decompress_from_bytes(nil, packed), Error(core_compress.General_Error.Incompatible_Options))
}

@(test)
brotli_decompress_reads_a_stream_context :: proc(t: ^testing.T) {
	data := deflate_sample(1, 400000)
	defer delete(data)

	for level in ([?]Level{.Fastest, .Default}) {
		packed, encode_error := brotli_encode(data, level)
		defer delete(packed)

		testing.expect_value(t, encode_error, nil)

		reader: bytes.Reader
		output: [dynamic]u8
		defer delete(output)

		// A backing smaller than the stream: the window is refilled many times.
		backing: [300]u8
		z := core_compress.init_context(bytes.reader_init(&reader, packed), &output, buffer = backing[:])
		defer core_compress.destroy_context(&z)

		testing.expect_value(t, decompress(&z), nil)
		testing.expect_value(t, z.bytes_written, i64(len(data)))
		testing.expect(t, bytes.equal(output[:], data))

		// One byte short, and one byte more.
		bytes.reader_init(&reader, packed[:len(packed) - 1])
		z = core_compress.init_context(bytes.reader_to_stream(&reader), &output, buffer = backing[:])
		testing.expect(t, decompress(&z) != nil)

		longer := make([]u8, len(packed) + 1)
		defer delete(longer)

		copy(longer, packed)
		bytes.reader_init(&reader, longer)
		z = core_compress.init_context(bytes.reader_to_stream(&reader), &output, buffer = backing[:])
		testing.expect_value(t, decompress(&z), Error(E_Brotli.Trailing_Data))
	}

}

// RFC 7932 section 9.2 VarLenUInt8 for 255: 1, width 7, 255 - 128.
put_var_255 :: proc(w: ^Test_Bit_Writer) {
	put_bits(w, 1, 1)
	put_bits(w, 7, 3)
	put_bits(w, 127, 7)
}

// A one-symbol simple prefix code whose symbol takes `width` bits.
put_single_symbol_code :: proc(w: ^Test_Bit_Writer, width: uint) {
	put_bits(w, 1, 2)
	put_bits(w, 0, 2)
	put_bits(w, 0, width)
}

// A compressed meta-block header that declares 256 block types of each
// category and 256 literal and distance trees: about 100 bytes that ask for
// 256 * (630 + 1080 + 1080) table entries before a single symbol is decoded.
put_tree_count_bomb :: proc(w: ^Test_Bit_Writer) {
	// WBITS 16, ISLAST 0, MNIBBLES 4, MLEN - 1 = 0, ISUNCOMPRESSED 0.
	put_bits(w, 0, 1)
	put_bits(w, 0, 1)
	put_bits(w, 0, 2)
	put_bits(w, 0, 16)
	put_bits(w, 0, 1)

	// Literal, command and distance block types: 256 each, one-symbol type
	// code (alphabet 258, 9-bit symbols), one-symbol count code (alphabet 26,
	// 5-bit symbols), first block count 1.
	for _ in 0 ..< 3 {
		put_var_255(w)
		put_single_symbol_code(w, 9)
		put_single_symbol_code(w, 5)
		put_bits(w, 0, 2)
	}

	// NPOSTFIX 0, NDIRECT 0, then a context mode per literal block type.
	put_bits(w, 0, 2)
	put_bits(w, 0, 4)

	for _ in 0 ..< 256 {
		put_bits(w, 0, 2)
	}

	// Literal, then distance context map: 256 trees, no run lengths, a
	// one-symbol code (every value takes no bits), no inverse move-to-front.
	for _ in 0 ..< 2 {
		put_var_255(w)
		put_bits(w, 0, 1)
		put_single_symbol_code(w, 8)
		put_bits(w, 0, 1)
	}

	put_padding(w)
}

@(test)
brotli_declared_length_does_not_preallocate :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	tracked := mem.tracking_allocator(&track)

	w: Test_Bit_Writer
	defer delete(w.bytes)

	// WBITS 22, ISLAST 0, MNIBBLES 6, MLEN - 1 = 16 MiB - 1, ISUNCOMPRESSED 0,
	// then nothing: the stream ends before the first prefix code.
	put_bits(&w, 1, 1)
	put_bits(&w, 5, 3)
	put_bits(&w, 0, 1)
	put_bits(&w, 2, 2)
	put_bits(&w, 1 << 24 - 1, 24)
	put_bits(&w, 0, 1)
	put_padding(&w)

	output := make([dynamic]u8, tracked)
	err := decompress(&output, w.bytes[:], allocator = tracked)
	delete(output)

	testing.expect(t, err != nil)
	testing.expectf(t, track.peak_memory_allocated < 2 << 20, "peak %d bytes for %d input bytes", track.peak_memory_allocated, len(w.bytes))
}

@(test)
brotli_tree_counts_are_bounded :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	tracked := mem.tracking_allocator(&track)

	w: Test_Bit_Writer
	defer delete(w.bytes)

	put_tree_count_bomb(&w)

	output := make([dynamic]u8, tracked)
	err := decompress(&output, w.bytes[:], allocator = tracked)
	delete(output)

	testing.expect_value(t, err, Error(E_Brotli.Table_Limit))
	testing.expectf(t, track.peak_memory_allocated < 1 << 20, "peak %d bytes for %d input bytes", track.peak_memory_allocated, len(w.bytes))
}

@(test)
brotli_stream_encoder_reports_pending_finished_and_overflow :: proc(t: ^testing.T) {
	e := new(Stream_Encoder)
	defer free(e)

	sample := deflate_sample(1, 3 * STREAM_BLOCK)
	defer delete(sample)

	stream_reset(e)
	testing.expect_value(t, stream_pending(e), 0)
	testing.expect(t, !stream_finished(e) && !stream_overflow(e))

	packed := make([dynamic]u8)
	defer delete(packed)
	scratch: [97]u8
	saw_pending := false
	for offset := 0; offset < len(sample); {
		offset += stream_write(e, sample[offset:])
		pending := stream_pending(e)
		saw_pending ||= pending > 0
		count := stream_pull(e, scratch[:])
		testing.expect_value(t, count, min(pending, len(scratch)))
		testing.expect_value(t, stream_pending(e), pending - count)
		append(&packed, ..scratch[:count])
	}
	testing.expect(t, saw_pending, "full blocks produce output before finish")
	testing.expect(t, !stream_finished(e))
	for !stream_finish(e) {
		testing.expect(t, stream_pending(e) > 0, "finish waits only for pending output")
		append(&packed, ..scratch[:stream_pull(e, scratch[:])])
	}
	// The last meta-block is pending after a successful finish.
	testing.expect(t, stream_finished(e) && !stream_overflow(e))
	testing.expect(t, stream_pending(e) > 0)
	for stream_pending(e) > 0 {
		append(&packed, ..scratch[:stream_pull(e, scratch[:])])
	}
	unpacked, err := brotli_decode(packed[:])
	defer delete(unpacked)
	testing.expect(t, err == nil && bytes.equal(unpacked, sample))

	// A ceiling below the stream's size fails it until the next reset.
	stream_reset(e, 8)
	output := make([]u8, stream_bound(len(sample)))
	defer delete(output)
	_, ok := stream_encode_into(e, sample, output)
	testing.expect(t, !ok)
	testing.expect(t, stream_overflow(e) && !stream_finished(e))
	testing.expect(t, !stream_finish(e) && stream_write(e, sample) == 0)
	stream_reset(e)
	testing.expect(t, !stream_overflow(e) && !stream_finished(e))
	testing.expect_value(t, stream_pending(e), 0)
}
