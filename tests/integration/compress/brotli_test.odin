package test_core_compress

import "base:runtime"
import "core:bytes"
import "core:compress"
import "core:mem"
import "core:testing"
import "shared:async/compress/brotli"

brotli_decode :: proc(data: []u8) -> (plain: []u8, err: brotli.Error) {
	output: [dynamic]u8
	err = brotli.decompress(&output, data)

	return output[:], err
}

brotli_encode :: proc(data: []u8, level: brotli.Level) -> (packed: []u8, err: brotli.Error) {
	output: [dynamic]u8
	err = brotli.compress(&output, data, level)

	return output[:], err
}

BROTLI_LEVELS := [?]brotli.Level{.Fastest, .Fast, .Default, .Best, .Optimal}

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
brotli_encode_round_trips_every_level :: proc(t: ^testing.T) {
	sizes := [?]int{0, 1, 2, 3, 4, 5, 17, 258, 4096, 65535, 65536, 65537, 200000}

	for kind in 0 ..< 5 {
		for size in sizes {
			data := deflate_sample(kind, size)
			defer delete(data)

			for level in BROTLI_LEVELS {
				packed, encode_error := brotli_encode(data, level)
				defer delete(packed)

				testing.expect_value(t, encode_error, nil)

				plain, decode_error := brotli_decode(packed)
				defer delete(plain)

				testing.expect_value(t, decode_error, nil)
				testing.expectf(t, bytes.equal(plain, data), "kind %d size %d level %v did not round trip", kind, size, level)
			}
		}
	}
}

@(test)
brotli_encode_uses_the_static_dictionary :: proc(t: ^testing.T) {
	text := BROTLI_DICTIONARY_TEXT
	packed, encode_error := brotli_encode(transmute([]u8)text, .Best)
	defer delete(packed)

	testing.expect_value(t, encode_error, nil)
	testing.expectf(t, len(packed) < len(text) * 3 / 4, "%d bytes for %d of dictionary text", len(packed), len(text))

	plain, decode_error := brotli_decode(packed)
	defer delete(plain)

	testing.expect_value(t, decode_error, nil)
	testing.expect_value(t, string(plain), text)
}

@(test)
brotli_encode_levels_order_by_size :: proc(t: ^testing.T) {
	data := deflate_sample(1, 300000)
	defer delete(data)

	previous := max(int) / 2

	for level in BROTLI_LEVELS {
		packed, encode_error := brotli_encode(data, level)
		defer delete(packed)

		testing.expect_value(t, encode_error, nil)
		testing.expectf(t, len(packed) <= previous + previous / 50, "level %v grew to %d from %d", level, len(packed), previous)
		previous = len(packed)
	}

	random := deflate_sample(0, 100000)
	defer delete(random)

	stored, stored_error := brotli_encode(random, .Default)
	defer delete(stored)

	testing.expect_value(t, stored_error, nil)
	testing.expect(t, len(stored) <= len(random) + 16, "incompressible data must be stored")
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

	testing.expect_value(t, trailing_error, brotli.Error(brotli.E_Brotli.Trailing_Data))
}

@(test)
brotli_stream_encoder_round_trips :: proc(t: ^testing.T) {
	e := new(brotli.Stream_Encoder)
	defer free(e)

	sizes := [?]int{0, 1, 5, 4096, brotli.STREAM_BLOCK, brotli.STREAM_BLOCK + 1, 200_000}
	chunks := [?]int{1, 7, 4096, 1 << 20}

	for kind in 0 ..< 3 {
		for size in sizes {
			sample := deflate_sample(kind, size)
			defer delete(sample)

			packed := make([]u8, brotli.stream_bound(size))
			defer delete(packed)

			brotli.stream_reset(e)
			written, ok := brotli.stream_encode_into(e, sample, packed)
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
				brotli.stream_reset(e)

				for offset := 0; offset < size; {
					offset += brotli.stream_write(e, sample[offset:min(offset + chunk, size)])

					for count := brotli.stream_pull(e, scratch[:]); count > 0; count = brotli.stream_pull(e, scratch[:]) {
						append(&pieces, ..scratch[:count])
					}
				}

				for !brotli.stream_finish(e) {
					count := brotli.stream_pull(e, scratch[:])
					testing.expect(t, count > 0, "stream finish stalled")
					append(&pieces, ..scratch[:count])

					if count == 0 {
						break
					}
				}

				for count := brotli.stream_pull(e, scratch[:]); count > 0; count = brotli.stream_pull(e, scratch[:]) {
					append(&pieces, ..scratch[:count])
				}

				testing.expectf(t, bytes.equal(pieces[:], packed[:written]), "partition changed the stream: size %d chunk %d", size, chunk)
			}
		}
	}
}

@(test)
brotli_stream_encoder_respects_output_limit :: proc(t: ^testing.T) {
	e := new(brotli.Stream_Encoder)
	defer free(e)

	sample := deflate_sample(2, 100_000)
	defer delete(sample)

	packed := make([]u8, brotli.stream_bound(len(sample)))
	defer delete(packed)

	brotli.stream_reset(e)
	written, ok := brotli.stream_encode_into(e, sample, packed)
	testing.expect(t, ok)

	brotli.stream_reset(e, written)
	_, ok = brotli.stream_encode_into(e, sample, packed)
	testing.expect(t, ok, "exact limit must fit")

	brotli.stream_reset(e, written - 1)
	_, ok = brotli.stream_encode_into(e, sample, packed)
	testing.expect(t, !ok, "limit below the stream size must fail")

	_, ok = brotli.stream_encode_into(e, sample, packed[:written - 1])
	testing.expect(t, !ok, "short destination must fail")
}

@(test)
brotli_round_trips_across_meta_blocks :: proc(t: ^testing.T) {
	// Every meta-block has its own prefix codes; nothing may leak from one
	// to the next.
	sample := #load(ODIN_ROOT + "core/unicode/tables.odin")

	for level in 0 ..= 11 {
		for meta_block_max in ([?]int{1 << 12, 1 << 16, 1 << 18}) {
			packed: [dynamic]u8
			defer delete(packed)

			encode_error := brotli.compress_meta_blocks(&packed, sample, brotli.Level(level), meta_block_max)

			testing.expectf(t, encode_error == nil, "encode failed: level %d block %d: %v", level, meta_block_max, encode_error)

			unpacked, err := brotli_decode(packed[:])
			defer delete(unpacked)

			testing.expectf(t, err == nil, "decode failed: level %d block %d: %v", level, meta_block_max, err)
			testing.expectf(t, bytes.equal(unpacked, sample), "mismatch: level %d block %d", level, meta_block_max)
		}
	}
}

@(test)
brotli_compress_to_slice_matches_every_level :: proc(t: ^testing.T) {
	sizes := [?]int{0, 1, 5, 4096, 65537, 300000, 600000}
	state := new(brotli.Brotli)
	defer free(state)

	for kind in 0 ..< 5 {
		for size in sizes {
			data := deflate_sample(kind, size)
			defer delete(data)

			// Bytes past the bound that no level may write.
			GUARD :: 64
			bound := brotli.compress_bound(size)
			guarded := make([]u8, bound + GUARD)
			defer delete(guarded)

			output := guarded[:bound]

			for &value in guarded[bound:] {
				value = 0xa5
			}

			for level in 0 ..= 11 {
				if level >= 10 && size > 300000 {
					continue
				}

				packed, encode_error := brotli_encode(data, brotli.Level(level))
				defer delete(packed)

				testing.expect_value(t, encode_error, nil)
				testing.expectf(t, len(packed) <= bound - brotli.COMPRESS_SLACK, "kind %d size %d level %d: %d bytes past the bound", kind, size, level, len(packed))

				written: int
				slice_error: brotli.Error

				if brotli.Level(level) <= brotli.PLAIN_LEVEL_MAX {
					// These levels work from the state alone.
					context.allocator = runtime.panic_allocator()
					written, slice_error = brotli.compress(state, output, data, brotli.Level(level))
				} else {
					written, slice_error = brotli.compress(state, output, data, brotli.Level(level))
				}

				testing.expect_value(t, slice_error, nil)
				testing.expectf(t, bytes.equal(output[:written], packed), "kind %d size %d level %d: slice and dynamic differ", kind, size, level)

				for value in guarded[bound:] {
					testing.expectf(t, value == 0xa5, "kind %d size %d level %d: wrote past the output", kind, size, level)
				}
			}
		}
	}
}

@(test)
brotli_compress_checks_its_arguments :: proc(t: ^testing.T) {
	data := deflate_sample(1, 1000)
	defer delete(data)

	state := new(brotli.Brotli)
	defer free(state)

	bound := brotli.compress_bound(len(data))
	output := make([]u8, bound)
	defer delete(output)

	testing.expect_value(t, brotli.compress_bound(-1), -1)
	testing.expect_value(t, brotli.compress_bound(brotli.COMPRESS_INPUT_MAX + 1), -1)

	_, short_error := brotli.compress(state, output[:bound - 1], data, .Fast)
	testing.expect_value(t, short_error, brotli.Error(compress.General_Error.Output_Too_Short))

	_, state_error := brotli.compress(nil, output, data, .Fast)
	testing.expect_value(t, state_error, brotli.Error(compress.General_Error.Incompatible_Options))

	testing.expect_value(t, brotli.compress_to_dynamic(nil, data), brotli.Error(compress.General_Error.Incompatible_Options))

	// The output is overwritten, not appended to.
	packed: [dynamic]u8
	defer delete(packed)

	append(&packed, "stale")
	testing.expect_value(t, brotli.compress(&packed, data, .Fast), nil)

	written, slice_error := brotli.compress(state, output, data, .Fast)
	testing.expect_value(t, slice_error, nil)
	testing.expect(t, bytes.equal(packed[:], output[:written]))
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
		err:      brotli.Error,
	}

	limits := [?]Limit {
		{-1, compress.COMPRESS_OUTPUT_ALLOCATE_MAX, nil},
		{len(data), compress.COMPRESS_OUTPUT_ALLOCATE_MAX, nil},
		{len(data) + 1, compress.COMPRESS_OUTPUT_ALLOCATE_MAX, nil},
		{-1, len(data), nil},
		{len(data) - 1, compress.COMPRESS_OUTPUT_ALLOCATE_MAX, compress.General_Error.Output_Too_Short},
		{-1, len(data) - 1, compress.General_Error.Output_Too_Short},
		{-1, len(data) / 2, compress.General_Error.Output_Too_Short},
		{-1, 0, compress.General_Error.Output_Too_Short},
		{len(data), len(data) - 1, compress.General_Error.Output_Too_Short},
		{-1, -1, compress.General_Error.Incompatible_Options},
	}

	output: [dynamic]u8
	defer delete(output)

	for limit in limits {
		append(&output, "stale")
		err := brotli.decompress(&output, packed, limit.expected, limit.limit)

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

	testing.expect_value(t, brotli.decompress_from_bytes(nil, packed), brotli.Error(compress.General_Error.Incompatible_Options))
}

@(test)
brotli_decompress_reads_a_stream_context :: proc(t: ^testing.T) {
	data := deflate_sample(1, 400000)
	defer delete(data)

	for level in ([?]brotli.Level{.Fastest, .Default}) {
		packed, encode_error := brotli_encode(data, level)
		defer delete(packed)

		testing.expect_value(t, encode_error, nil)

		reader: bytes.Reader
		output: [dynamic]u8
		defer delete(output)

		// A backing smaller than the stream: the window is refilled many times.
		backing: [300]u8
		z := compress.init_context(bytes.reader_init(&reader, packed), &output, buffer = backing[:])
		defer compress.destroy_context(&z)

		testing.expect_value(t, brotli.decompress(&z), nil)
		testing.expect_value(t, z.bytes_written, i64(len(data)))
		testing.expect(t, bytes.equal(output[:], data))

		// One byte short, and one byte more.
		bytes.reader_init(&reader, packed[:len(packed) - 1])
		z = compress.init_context(bytes.reader_to_stream(&reader), &output, buffer = backing[:])
		testing.expect(t, brotli.decompress(&z) != nil)

		longer := make([]u8, len(packed) + 1)
		defer delete(longer)

		copy(longer, packed)
		bytes.reader_init(&reader, longer)
		z = compress.init_context(bytes.reader_to_stream(&reader), &output, buffer = backing[:])
		testing.expect_value(t, brotli.decompress(&z), brotli.Error(brotli.E_Brotli.Trailing_Data))
	}

}

// Real files from this repository: text and binary, from a few hundred bytes to 2 MiB.
Corpus_File :: struct {
	name: string,
	data: []u8,
	text: bool,
}

BROTLI_CORPUS := [?]Corpus_File {
	{name = "LICENSE", data = #load(ODIN_ROOT + "LICENSE"), text = true},
	{name = "ODIN_COMMIT", data = #load("../../../ODIN_COMMIT"), text = true},
	{name = "docs/naming.md", data = #load("../../../docs/naming.md"), text = true},
	{name = "api/async.txt", data = #load("../../../api/async.txt"), text = true},
	{name = "tests/testdata/compress/payload.bin", data = #load("../../../tests/testdata/compress/payload.bin"), text = false},
	{name = "core/unicode/tables.odin", data = #load(ODIN_ROOT + "core/unicode/tables.odin"), text = true},
	{name = "src/compress/brotli/dictionary.bin", data = #load("../../../src/compress/brotli/dictionary.bin"), text = false},
	// No tracked file is near 2 MiB: the last entry is built by brotli_corpus_init from the sources below.
	{name = "concatenated tracked sources", data = nil, text = true},
}

BROTLI_CORPUS_LARGE := [?][]u8 {
	#load("../../../src/compress/brotli/dictionary_index.odin"),
	#load("../../../tests/unit/tls/server_test.odin"),
	#load("../../../src/http/v3/client.odin"),
	#load("../../../src/tls/server.odin"),
	#load("../../../src/http2_server.odin"),
	#load("../../../src/compress/brotli/encode.odin"),
	#load("../../../src/tls/handshake.odin"),
	#load("../../../src/http/v3/server.odin"),
	#load("../../../src/websocket.odin"),
	#load("../../../src/quic/conn/conn.odin"),
	#load("../../../src/http/v3/application.odin"),
	#load("../../../tests/unit/quic/packet_test.odin"),
	#load("../../../tests/unit/quic/handshake_test.odin"),
	#load("../../../src/http/v2/lifecycle.odin"),
	#load("../../../src/http/v2/receive.odin"),
	#load("../../../src/http/v3/qpack.odin"),
	#load("../../../tests/integration/quic/sim/conn_test.odin"),
	#load("../../../src/compress/brotli/match.odin"),
	#load("../../../tests/unit/tls/tls12_test.odin"),
	#load("../../../src/tls/client.odin"),
	#load("../../../docs/migration.md"),
	#load("../../../docs/errors.md"),
	#load("../../../docs/configs.md"),
}

@(init)
brotli_corpus_init :: proc "contextless" () {
	context = runtime.default_context()

	total := 0
	for part in BROTLI_CORPUS_LARGE {
		total += len(part)
	}

	joined := make([]u8, total)
	offset := 0
	for part in BROTLI_CORPUS_LARGE {
		copy(joined[offset:], part)
		offset += len(part)
	}

	BROTLI_CORPUS[len(BROTLI_CORPUS) - 1].data = joined
}

// Above this size Optimal is too slow for the test budget.
BROTLI_CORPUS_OPTIMAL_LIMIT :: 1 << 20

@(test)
brotli_corpus_round_trips_every_level :: proc(t: ^testing.T) {
	for file in BROTLI_CORPUS {
		for level in BROTLI_LEVELS {
			if level == .Optimal && len(file.data) > BROTLI_CORPUS_OPTIMAL_LIMIT {
				continue
			}

			packed, encode_error := brotli_encode(file.data, level)
			defer delete(packed)

			testing.expectf(t, encode_error == nil, "%s level %v: encode error %v", file.name, level, encode_error)

			plain, decode_error := brotli_decode(packed)
			defer delete(plain)

			testing.expectf(t, decode_error == nil, "%s level %v: decode error %v", file.name, level, decode_error)
			testing.expectf(t, bytes.equal(plain, file.data), "%s level %v did not round trip", file.name, level)

			if file.text && level >= .Default {
				testing.expectf(t, len(packed) < len(file.data), "%s level %v: %d bytes packed from %d", file.name, level, len(packed), len(file.data))
			}
		}
	}
}

@(test)
brotli_corpus_levels_stay_monotonic :: proc(t: ^testing.T) {
	data := BROTLI_CORPUS[len(BROTLI_CORPUS) - 1].data

	previous := max(int) / 2

	for level in BROTLI_LEVELS {
		if level == .Optimal {
			continue
		}

		packed, encode_error := brotli_encode(data, level)
		defer delete(packed)

		testing.expect_value(t, encode_error, nil)
		testing.expectf(t, len(packed) <= previous + previous / 50, "level %v grew to %d from %d", level, len(packed), previous)
		previous = len(packed)
	}
}

// Hand-assembled streams the reference encoder never emits.
Bit_Writer :: struct {
	bytes:  [dynamic]u8,
	accum:  u64,
	count:  uint,
}

put_bits :: proc(w: ^Bit_Writer, value: u64, width: uint) {
	w.accum |= value << w.count
	w.count += width

	for w.count >= 8 {
		append(&w.bytes, u8(w.accum))
		w.accum >>= 8
		w.count -= 8
	}
}

put_padding :: proc(w: ^Bit_Writer) {
	if w.count > 0 {
		put_bits(w, 0, 8 - w.count)
	}
}

// RFC 7932 section 9.2 VarLenUInt8 for 255: 1, width 7, 255 - 128.
put_var_255 :: proc(w: ^Bit_Writer) {
	put_bits(w, 1, 1)
	put_bits(w, 7, 3)
	put_bits(w, 127, 7)
}

// A one-symbol simple prefix code whose symbol takes `width` bits.
put_single_symbol_code :: proc(w: ^Bit_Writer, width: uint) {
	put_bits(w, 1, 2)
	put_bits(w, 0, 2)
	put_bits(w, 0, width)
}

// A compressed meta-block header that declares 256 block types of each
// category and 256 literal and distance trees: about 100 bytes that ask for
// 256 * (630 + 1080 + 1080) table entries before a single symbol is decoded.
put_tree_count_bomb :: proc(w: ^Bit_Writer) {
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

	w: Bit_Writer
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
	err := brotli.decompress(&output, w.bytes[:], allocator = tracked)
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

	w: Bit_Writer
	defer delete(w.bytes)

	put_tree_count_bomb(&w)

	output := make([dynamic]u8, tracked)
	err := brotli.decompress(&output, w.bytes[:], allocator = tracked)
	delete(output)

	testing.expect_value(t, err, brotli.Error(brotli.E_Brotli.Table_Limit))
	testing.expectf(t, track.peak_memory_allocated < 1 << 20, "peak %d bytes for %d input bytes", track.peak_memory_allocated, len(w.bytes))
}

@(test)
brotli_stream_encoder_reports_pending_finished_and_overflow :: proc(t: ^testing.T) {
	e := new(brotli.Stream_Encoder)
	defer free(e)

	sample := deflate_sample(1, 3 * brotli.STREAM_BLOCK)
	defer delete(sample)

	brotli.stream_reset(e)
	testing.expect_value(t, brotli.stream_pending(e), 0)
	testing.expect(t, !brotli.stream_finished(e) && !brotli.stream_overflow(e))

	packed := make([dynamic]u8)
	defer delete(packed)
	scratch: [97]u8
	saw_pending := false
	for offset := 0; offset < len(sample); {
		offset += brotli.stream_write(e, sample[offset:])
		pending := brotli.stream_pending(e)
		saw_pending ||= pending > 0
		count := brotli.stream_pull(e, scratch[:])
		testing.expect_value(t, count, min(pending, len(scratch)))
		testing.expect_value(t, brotli.stream_pending(e), pending - count)
		append(&packed, ..scratch[:count])
	}
	testing.expect(t, saw_pending, "full blocks produce output before finish")
	testing.expect(t, !brotli.stream_finished(e))
	for !brotli.stream_finish(e) {
		testing.expect(t, brotli.stream_pending(e) > 0, "finish waits only for pending output")
		append(&packed, ..scratch[:brotli.stream_pull(e, scratch[:])])
	}
	// The last meta-block is pending after a successful finish.
	testing.expect(t, brotli.stream_finished(e) && !brotli.stream_overflow(e))
	testing.expect(t, brotli.stream_pending(e) > 0)
	for brotli.stream_pending(e) > 0 {
		append(&packed, ..scratch[:brotli.stream_pull(e, scratch[:])])
	}
	unpacked, err := brotli_decode(packed[:])
	defer delete(unpacked)
	testing.expect(t, err == nil && bytes.equal(unpacked, sample))

	// A ceiling below the stream's size fails it until the next reset.
	brotli.stream_reset(e, 8)
	output := make([]u8, brotli.stream_bound(len(sample)))
	defer delete(output)
	_, ok := brotli.stream_encode_into(e, sample, output)
	testing.expect(t, !ok)
	testing.expect(t, brotli.stream_overflow(e) && !brotli.stream_finished(e))
	testing.expect(t, !brotli.stream_finish(e) && brotli.stream_write(e, sample) == 0)
	brotli.stream_reset(e)
	testing.expect(t, !brotli.stream_overflow(e) && !brotli.stream_finished(e))
	testing.expect_value(t, brotli.stream_pending(e), 0)
}
