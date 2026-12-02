package async_compress

import "core:bytes"
import core_compress "core:compress"
import "core:mem"
import "core:testing"

brotli_decode :: proc(data: []u8) -> (plain: []u8, err: Error) {
	output: [dynamic]u8
	err = brotli_decompress(&output, data)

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

// A stream cut at any byte is short, never malformed: the one-shot decoder
// agrees with brotli_decoder_step (.Truncated) on the cause, so a caller can
// tell "more bytes needed" from "corrupt".
@(test)
brotli_decompress_reports_every_truncation_as_short :: proc(t: ^testing.T) {
	vectors := brotli_vectors()
	defer delete(vectors)

	append(&vectors, Brotli_Vector{"reference", BROTLI_REFERENCE_STREAM[:], nil, 0})
	append(&vectors, Brotli_Vector{"dictionary", BROTLI_DICTIONARY_STREAM[:], nil, 0})
	append(&vectors, Brotli_Vector{"trees256", BROTLI_TREES256, nil, 0})

	output: [dynamic]u8
	defer delete(output)

	for vector in vectors {
		stride := max(1, len(vector.wire) / 400)

		for cut := 0; cut < len(vector.wire); cut += stride {
			err := brotli_decompress(&output, vector.wire[:cut])

			testing.expectf(t, err == Error(E_General.Stream_Too_Short), "%s cut %d of %d: %v", vector.name, cut, len(vector.wire), err)
		}

		err := brotli_decompress(&output, vector.wire[:len(vector.wire) - 1])
		testing.expectf(t, err == Error(E_General.Stream_Too_Short), "%s without last byte: %v", vector.name, err)
	}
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
		// Zero is the default limit, as in core:compress.
		{-1, 0, nil},
		{len(data) - 1, 0, core_compress.General_Error.Output_Too_Short},
		{len(data), len(data) - 1, core_compress.General_Error.Output_Too_Short},
		{-1, -1, core_compress.General_Error.Incompatible_Options},
	}

	output: [dynamic]u8
	defer delete(output)

	for limit in limits {
		clear(&output)
		append(&output, "stale")
		err := brotli_decompress(&output, packed, limit.expected, limit.limit)

		testing.expectf(t, err == limit.err, "expected %d limit %d: %v", limit.expected, limit.limit, err)

		if limit.limit < 0 {
			// Refused before the output is touched.
			clear(&output)
			continue
		}

		bound := limit.limit if limit.limit > 0 else BROTLI_DEFAULT_MAX_OUTPUT_SIZE
		testing.expectf(t, len(output) <= bound, "expected %d limit %d: %d bytes out", limit.expected, limit.limit, len(output))

		if err == nil {
			testing.expectf(t, bytes.equal(output[:], data), "expected %d limit %d: output differs", limit.expected, limit.limit)
		}
	}

	testing.expect_value(t, brotli_decompress_from_bytes(nil, packed), Error(core_compress.General_Error.Incompatible_Options))

	// max_table_bytes follows the same convention: zero is the default and a
	// negative value is refused before the output is touched.
	clear(&output)
	append(&output, "stale")
	testing.expect_value(t, brotli_decompress(&output, packed, max_table_bytes = -1), Error(core_compress.General_Error.Incompatible_Options))
	testing.expect_value(t, string(output[:]), "stale")
	testing.expect_value(t, brotli_decompress(&output, packed, max_table_bytes = 0), nil)
	testing.expect(t, bytes.equal(output[:], data))
}

@(test)
brotli_decompress_reads_a_stream_context :: proc(t: ^testing.T) {
	data := deflate_sample(1, 400000)
	defer delete(data)

	for level in ([?]Brotli_Level{.Fastest, .Default}) {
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

		testing.expect_value(t, brotli_decompress(&z), nil)
		testing.expect_value(t, z.bytes_written, i64(len(data)))
		testing.expect(t, bytes.equal(output[:], data))

		// One byte short, and one byte more.
		bytes.reader_init(&reader, packed[:len(packed) - 1])
		z = core_compress.init_context(bytes.reader_to_stream(&reader), &output, buffer = backing[:])
		testing.expect(t, brotli_decompress(&z) != nil)

		longer := make([]u8, len(packed) + 1)
		defer delete(longer)

		copy(longer, packed)
		bytes.reader_init(&reader, longer)
		z = core_compress.init_context(bytes.reader_to_stream(&reader), &output, buffer = backing[:])
		testing.expect_value(t, brotli_decompress(&z), Error(E_Brotli.Trailing_Data))
	}

}

// RFC 7932 section 9.2 VarLenUInt8 for 255: 1, width 7, 255 - 128.
put_var_255 :: proc(w: ^Test_Bit_Writer) {
	put_bits(w, 1, 1)
	put_bits(w, 7, 3)
	put_bits(w, 127, 7)
}

// A one-symbol simple prefix code whose symbol takes `width` bits.
put_single_symbol_code :: proc(w: ^Test_Bit_Writer, width: uint, symbol: u64 = 0) {
	put_bits(w, 1, 2)
	put_bits(w, 0, 2)
	put_bits(w, symbol, width)
}

// A valid stream of one compressed meta-block that declares 256 block types
// of each category and 256 literal and distance trees, the most RFC 7932
// allows, every tree a one-symbol code, and decodes to the byte 't'. The
// reference `brotli` CLI (1.2.1) accepts it (`brotli -t`) and decodes the
// same byte. put_tree_count_stream writes the same bytes.
BROTLI_TREES256 := #load("../../tests/testdata/compress/trees256.br")

// A compressed meta-block header that declares 256 block types of each
// category and 256 literal and distance trees: about 100 bytes that ask for
// 256 * (630 + 1080 + 1080) table entries before a single symbol is decoded,
// then nothing.
put_tree_count_bomb :: proc(w: ^Test_Bit_Writer) {
	put_tree_count_header(w)
	put_padding(w)
}

// The header of put_tree_count_bomb followed by its 768 one-symbol trees
// (literals 't', the command "insert 1, copy 2", distance code 0), the one
// command and literal of its MLEN 1, which take no bits, and an empty last
// meta-block: BROTLI_TREES256.
put_tree_count_stream :: proc(w: ^Test_Bit_Writer) {
	put_tree_count_header(w)

	for _ in 0 ..< 256 {
		put_single_symbol_code(w, 8, 't')
	}

	for _ in 0 ..< 256 {
		put_single_symbol_code(w, 10, 8)
	}

	for _ in 0 ..< 256 {
		put_single_symbol_code(w, 6)
	}

	put_last_empty(w)
}

put_tree_count_header :: proc(w: ^Test_Bit_Writer) {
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
	err := brotli_decompress(&output, w.bytes[:], allocator = tracked)
	delete(output)

	testing.expect(t, err != nil)
	testing.expectf(t, track.peak_memory_allocated < 2 << 20, "peak %d bytes for %d input bytes", track.peak_memory_allocated, len(w.bytes))
}

// The default admits the most trees a meta-block can declare, so the header
// of 256 trees of each kind is taken (and the stream fails for ending there)
// at the cost of their tables; a lower max_table_bytes refuses it before
// anything is allocated for them.
@(test)
brotli_tree_counts_are_bounded :: proc(t: ^testing.T) {
	w: Test_Bit_Writer
	defer delete(w.bytes)

	put_tree_count_bomb(&w)

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	output := make([dynamic]u8, mem.tracking_allocator(&track))
	err := brotli_decompress(&output, w.bytes[:], allocator = mem.tracking_allocator(&track))
	delete(output)

	testing.expect_value(t, err, Error(E_General.Stream_Too_Short))
	testing.expectf(t, track.peak_memory_allocated < 4 << 20, "peak %d bytes for %d input bytes", track.peak_memory_allocated, len(w.bytes))

	bounded: mem.Tracking_Allocator
	mem.tracking_allocator_init(&bounded, context.allocator)
	defer mem.tracking_allocator_destroy(&bounded)

	output = make([dynamic]u8, mem.tracking_allocator(&bounded))
	err = brotli_decompress(&output, w.bytes[:], allocator = mem.tracking_allocator(&bounded), max_table_bytes = 512 << 10)
	delete(output)

	testing.expect_value(t, err, Error(E_Brotli.Table_Limit))
	testing.expectf(t, bounded.peak_memory_allocated < 1 << 20, "peak %d bytes for %d input bytes", bounded.peak_memory_allocated, len(w.bytes))
}

// A valid stream that declares 256 trees of each kind, the RFC 7932 maximum
// and what the reference encoder emits on a few megabytes of mixed input,
// decodes with the default; the default is exact, and a lower bound refuses
// the stream at its header.
@(test)
brotli_decodes_the_most_trees_a_meta_block_declares :: proc(t: ^testing.T) {
	w: Test_Bit_Writer
	defer delete(w.bytes)

	put_tree_count_stream(&w)
	testing.expect(t, bytes.equal(w.bytes[:], BROTLI_TREES256), "the fixture is the hand-assembled stream")
	testing.expect_value(t, BROTLI_DEFAULT_MAX_TABLE_BYTES, 2_856_960)

	output: [dynamic]u8
	defer delete(output)

	testing.expect_value(t, brotli_decompress(&output, BROTLI_TREES256), nil)
	testing.expect_value(t, string(output[:]), "t")

	testing.expect_value(t, brotli_decompress(&output, BROTLI_TREES256, max_table_bytes = BROTLI_DEFAULT_MAX_TABLE_BYTES - 1), Error(E_Brotli.Table_Limit))
	testing.expect_value(t, len(output), 0)
	testing.expect_value(t, brotli_decompress(&output, BROTLI_TREES256, max_table_bytes = 512 << 10), Error(E_Brotli.Table_Limit))
}
