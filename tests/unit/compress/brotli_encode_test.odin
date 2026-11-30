package async_compress

import "base:runtime"
import "core:bytes"
import core_compress "core:compress"
import "core:testing"

brotli_encode :: proc(data: []u8, level: Brotli_Level) -> (packed: []u8, err: Brotli_Any_Error) {
	output: [dynamic]u8
	err = brotli_compress(&output, data, level)

	return output[:], err
}

BROTLI_LEVELS := [?]Brotli_Level{.Fastest, .Fast, .Default, .Best, .Optimal}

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
brotli_round_trips_across_meta_blocks :: proc(t: ^testing.T) {
	// Every meta-block has its own prefix codes; nothing may leak from one
	// to the next.
	sample := #load(ODIN_ROOT + "core/unicode/tables.odin")

	for level in 0 ..= 11 {
		for meta_block_max in ([?]int{1 << 12, 1 << 16, 1 << 18}) {
			packed: [dynamic]u8
			defer delete(packed)

			encode_error := compress_meta_blocks(&packed, sample, Brotli_Level(level), meta_block_max)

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
	state := new(Brotli)
	defer free(state)

	for kind in 0 ..< 5 {
		for size in sizes {
			data := deflate_sample(kind, size)
			defer delete(data)

			// Bytes past the bound that no level may write.
			GUARD :: 64
			bound := brotli_compress_bound(size)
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

				packed, encode_error := brotli_encode(data, Brotli_Level(level))
				defer delete(packed)

				testing.expect_value(t, encode_error, nil)
				testing.expectf(t, len(packed) <= bound - BROTLI_COMPRESS_SLACK, "kind %d size %d level %d: %d bytes past the bound", kind, size, level, len(packed))

				written: int
				slice_error: Brotli_Any_Error

				if Brotli_Level(level) <= PLAIN_LEVEL_MAX {
					// These levels work from the state alone.
					context.allocator = runtime.panic_allocator()
					written, slice_error = brotli_compress(state, output, data, Brotli_Level(level))
				} else {
					written, slice_error = brotli_compress(state, output, data, Brotli_Level(level))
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

	state := new(Brotli)
	defer free(state)

	bound := brotli_compress_bound(len(data))
	output := make([]u8, bound)
	defer delete(output)

	testing.expect_value(t, brotli_compress_bound(-1), -1)
	testing.expect_value(t, brotli_compress_bound(BROTLI_COMPRESS_INPUT_MAX + 1), -1)

	_, short_error := brotli_compress(state, output[:bound - 1], data, .Fast)
	testing.expect_value(t, short_error, Brotli_Any_Error(core_compress.General_Error.Output_Too_Short))

	_, state_error := brotli_compress(nil, output, data, .Fast)
	testing.expect_value(t, state_error, Brotli_Any_Error(core_compress.General_Error.Incompatible_Options))

	testing.expect_value(t, brotli_compress_to_dynamic(nil, data), Brotli_Any_Error(core_compress.General_Error.Incompatible_Options))

	// The output is overwritten, not appended to.
	packed: [dynamic]u8
	defer delete(packed)

	append(&packed, "stale")
	testing.expect_value(t, brotli_compress(&packed, data, .Fast), nil)

	written, slice_error := brotli_compress(state, output, data, .Fast)
	testing.expect_value(t, slice_error, nil)
	testing.expect(t, bytes.equal(packed[:], output[:written]))
}

// Real files from this repository: text and binary, from a few hundred bytes to 2 MiB.
Corpus_File :: struct {
	name: string,
	data: []u8,
	text: bool,
}

BROTLI_CORPUS := [?]Corpus_File {
	{name = "LICENSE", data = #load(ODIN_ROOT + "LICENSE"), text = true},
	{name = "ODIN_COMMIT", data = #load("../../ODIN_COMMIT"), text = true},
	{name = "docs/naming.md", data = #load("../../docs/naming.md"), text = true},
	{name = "api/async.txt", data = #load("../../api/async.txt"), text = true},
	{name = "tests/testdata/compress/payload.bin", data = #load("../../tests/testdata/compress/payload.bin"), text = false},
	{name = "core/unicode/tables.odin", data = #load(ODIN_ROOT + "core/unicode/tables.odin"), text = true},
	{name = "src/compress/dictionary.bin", data = #load("../../src/compress/dictionary.bin"), text = false},
	// No tracked file is near 2 MiB: the last entry is built by brotli_corpus_init from the sources below.
	{name = "concatenated tracked sources", data = nil, text = true},
}

BROTLI_CORPUS_LARGE := [?][]u8 {
	#load("../../src/compress/dictionary_index.odin"),
	#load("../../tests/unit/tls/server_test.odin"),
	#load("../../src/http/v3/client.odin"),
	#load("../../src/tls/server.odin"),
	#load("../../src/http2_server.odin"),
	#load("../../src/compress/brotli_encode.odin"),
	#load("../../src/tls/handshake.odin"),
	#load("../../src/http/v3/server.odin"),
	#load("../../src/websocket.odin"),
	#load("../../src/quic/connection.odin"),
	#load("../../src/http/v3/application.odin"),
	#load("../../tests/unit/quic/packet_test.odin"),
	#load("../../tests/unit/quic/handshake_test.odin"),
	#load("../../src/http/v2/lifecycle.odin"),
	#load("../../src/http/v2/receive.odin"),
	#load("../../src/http/v3/qpack.odin"),
	#load("../../tests/integration/quic/connection_test.odin"),
	#load("../../src/compress/brotli_match.odin"),
	#load("../../tests/unit/tls/tls12_test.odin"),
	#load("../../src/tls/client.odin"),
	#load("../../docs/migration.md"),
	#load("../../docs/errors.md"),
	#load("../../docs/configs.md"),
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
