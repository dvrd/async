package async_compress

import "base:runtime"
import "core:bytes"
import core_compress "core:compress"
import "core:mem"
import "core:testing"

brotli_encode :: proc(data: []u8, level: Brotli_Level) -> (packed: []u8, err: Error) {
	output: [dynamic]u8
	err = brotli_compress(&output, data, level)

	return output[:], err
}

BROTLI_LEVELS := [?]Brotli_Level{.Fastest, .Fast, .Default, .Best, .Optimal}

@(test)
brotli_encode_round_trips_every_level :: proc(t: ^testing.T) {
	sizes := [?]int{0, 1, 2, 3, 4, 5, 17, 258, 4096, 65535, 65536, 65537, 200000}
	levels := [?]Brotli_Level{.Fastest, .Fast, .Default, .Best, Brotli_Level(10), .Optimal}

	for kind in 0 ..< 5 {
		for size in sizes {
			data := deflate_sample(kind, size)
			defer delete(data)

			for level in levels {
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
				slice_error: Error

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
	testing.expect_value(t, short_error, Error(core_compress.General_Error.Output_Too_Short))

	_, state_error := brotli_compress(nil, output, data, .Fast)
	testing.expect_value(t, state_error, Error(core_compress.General_Error.Incompatible_Options))

	testing.expect_value(t, brotli_compress_to_dynamic(nil, data), Error(core_compress.General_Error.Incompatible_Options))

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
	#load("../../src/compress/brotli_dictionary.odin"),
	#load("../../tests/unit/tls/server_test.odin"),
	#load("../../src/http/v3/client.odin"),
	#load("../../src/tls/server.odin"),
	#load("../../src/http2_server.odin"),
	#load("../../src/compress/brotli_compress.odin"),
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
	#load("../../src/compress/brotli_match_finder.odin"),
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

// Tests that take minutes: -define:BROTLI_LONG_TESTS=true runs them.
BROTLI_LONG_TESTS :: #config(BROTLI_LONG_TESTS, false)
BROTLI_OPTIMAL_LEVELS := [?]Brotli_Level{Brotli_Level(10), .Optimal}

// Input that makes the optimal levels store many matches. Two parts, again
// and again: 64 KiB of random 'a' and 'b', where a position meets matches of
// many lengths, then records R[:k] ++ [separator] for k from 330 down to 250
// and R[:330] last. R's octets are 0x80 and up and every separator below, so
// the positions of the last record meet older records with ever longer
// prefixes on the way down their tree.
brotli_adversarial_sample :: proc(size: int, allocator := context.allocator) -> []u8 {
	data := make([]u8, size, allocator)
	state := u64(0x9e3779b97f4a7c15)
	record: [330]u8
	index := 0

	for index < size {
		for _ in 0 ..< 1 << 16 {
			if index == size {
				break
			}

			data[index] = 'a' + u8(random(&state) & 1)
			index += 1
		}

		for &value in record {
			value = 0x80 | u8(random(&state) & 0x7f)
		}

		for length := 330; length >= 249 && index < size; length -= 1 {
			// The last record is the whole of R.
			whole := record[:330 if length == 249 else length]
			index += copy(data[index:], whole)

			if index < size {
				data[index] = u8(random(&state) & 0x7f)
				index += 1
			}
		}
	}

	return data
}

brotli_expect_round_trip :: proc(t: ^testing.T, data: []u8, level: Brotli_Level, name: string) {
	packed, encode_error := brotli_encode(data, level)
	defer delete(packed)

	testing.expectf(t, encode_error == nil, "%s level %d: encode error %v", name, int(level), encode_error)

	plain, decode_error := brotli_decode(packed)
	defer delete(plain)

	testing.expectf(t, decode_error == nil, "%s level %d: decode error %v", name, int(level), decode_error)
	testing.expectf(t, bytes.equal(plain, data), "%s level %d did not round trip", name, int(level))
}

@(test)
brotli_optimal_levels_round_trip_several_sub_blocks :: proc(t: ^testing.T) {
	// One meta-block parsed in two sub-blocks whose commands are joined.
	data := BROTLI_CORPUS[len(BROTLI_CORPUS) - 1].data[:OPTIMAL_BLOCK + OPTIMAL_BLOCK / 2]

	for level in BROTLI_OPTIMAL_LEVELS {
		brotli_expect_round_trip(t, data, level, "one and a half sub-blocks")
	}
}

@(test)
brotli_optimal_levels_round_trip_adversarial_input :: proc(t: ^testing.T) {
	size := 1 << 20 if BROTLI_LONG_TESTS else 1 << 18
	data := brotli_adversarial_sample(size)
	defer delete(data)

	for level in BROTLI_OPTIMAL_LEVELS {
		brotli_expect_round_trip(t, data, level, "adversarial")
	}
}

@(test)
brotli_optimal_levels_past_the_window :: proc(t: ^testing.T) {
	when !BROTLI_LONG_TESTS {
		return
	}

	// The window clamps at 24 bits: the tail repeats the head from further
	// back than any distance may reach.
	head :: 1 << 16
	size := 1 << 24 + head
	data := make([]u8, size)
	defer delete(data)

	state := u64(0x2545f4914f6cdd1d)
	text := BROTLI_CORPUS[len(BROTLI_CORPUS) - 1].data

	for &value in data[:head] {
		value = u8(random(&state))
	}

	for index in head ..< size - head {
		data[index] = text[index % len(text)]
	}

	copy(data[size - head:], data[:head])

	for level in ([?]Brotli_Level{.Best, Brotli_Level(10), .Optimal}) {
		brotli_expect_round_trip(t, data, level, "past the window")
	}
}

@(test)
brotli_split_signals_are_bounded_per_window :: proc(t: ^testing.T) {
	text := BROTLI_CORPUS[len(BROTLI_CORPUS) - 1].data[:1 << 20]
	literals := make([]u16, len(text))
	defer delete(literals)

	for value, index in text {
		literals[index] = u16(value)
	}

	split: Split
	defer delete(split.types)
	defer delete(split.lengths)

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	e: Brotli_Encoder
	brotli_encoder_begin(&e, text, Brotli_Level(10))
	e.allocator = mem.tracking_allocator(&track)

	testing.expect_value(t, split_stream(&e, literals, LITERAL_ALPHABET, .Literal, &split), nil)
	testing.expect(t, split.count > 1)

	// One octet of ids per symbol, a window of signals for 100 histograms
	// (13 octets a symbol) and under half a mebibyte of histograms and
	// clustering.
	bound := len(literals) + SPLIT_SIGNAL_WINDOW * 13 + 1 << 19
	testing.expectf(t, track.peak_memory_allocated <= i64(bound), "peak %d over %d", track.peak_memory_allocated, bound)
}

// The measured peaks of encoding 1 MiB, as coding_encode_smaller does, at
// level 11 (its best) and level 4 (its quick level), with 5 % of room. Level
// 11's is the worse of the adversarial input and corpus text (118.9 and 118.3
// MiB): the optimal parser's tables, 64 octets per input octet (a Node of 32;
// a cost, a literal sum and the forest's two children of 8 each; a match
// start and a literal cost of 4 each) and 0.5 MiB of tree roots; its match
// cache, reserved for OPTIMAL_MATCHES_PER_BYTE matches of 12 octets per octet
// (48 MiB); and about 6 MiB of commands, symbol streams, split signals,
// output and prefix-code scratch.
BROTLI_BEST_PEAK_MEASURED :: 124_625_779
BROTLI_QUICK_PEAK_MEASURED :: 6_710_989

@(test)
brotli_best_stays_within_its_memory_bound :: proc(t: ^testing.T) {
	adversarial := brotli_adversarial_sample(1 << 20)
	defer delete(adversarial)

	inputs := [?][]u8{adversarial, BROTLI_CORPUS[len(BROTLI_CORPUS) - 1].data[:1 << 20]}
	levels := [?]Brotli_Level{.Optimal, Brotli_Level(4)}
	bounds := [?]i64{BROTLI_BEST_PEAK_MEASURED * 105 / 100, BROTLI_QUICK_PEAK_MEASURED * 105 / 100}

	for input, index in inputs {
		for level, which in levels {
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, context.allocator)
			defer mem.tracking_allocator_destroy(&track)

			packed: [dynamic]u8
			testing.expect_value(t, brotli_compress(&packed, input, level, mem.tracking_allocator(&track)), nil)
			delete(packed)

			testing.expectf(t, track.peak_memory_allocated <= bounds[which], "input %d level %d: peak %d over %d", index, int(level), track.peak_memory_allocated, bounds[which])
		}
	}
}

// Refuses the allocation numbered fail_at, counted from one, and passes every
// other request to backing.
Brotli_Failing_Allocator :: struct {
	backing:        mem.Allocator,
	count, fail_at: int,
}

brotli_failing_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := (^Brotli_Failing_Allocator)(data)

	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		state.count += 1

		if state.count == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}

	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

// Whether the literals of `data` split into several block types at `level`,
// so that gather weighs that split against none.
brotli_literals_split :: proc(t: ^testing.T, data: []u8, level: Brotli_Level) -> bool {
	e: Brotli_Encoder
	brotli_encoder_begin(&e, data, level)
	e.allocator = context.allocator
	e.huffman = new(Huffman_Scratch)
	defer free(e.huffman)
	defer delete(e.commands)

	block, block_error := block_make(context.allocator)
	defer block_destroy(block, context.allocator)

	optimal, optimal_error := optimal_make(&e, len(data), context.allocator)
	defer optimal_destroy(optimal, context.allocator)

	testing.expect_value(t, block_error, nil)
	testing.expect_value(t, optimal_error, nil)
	testing.expect_value(t, parse_optimal(&e, optimal, block, 0, len(data)), nil)
	testing.expect_value(t, gather_splits(&e, block, 0, len(data)), nil)

	return block.splits[.Literal].count > 1
}

@(test)
brotli_compress_frees_everything_when_an_allocation_fails :: proc(t: ^testing.T) {
	// Text then noise: the optimal levels split the literals in two.
	noise := deflate_sample(0, 4096)
	defer delete(noise)

	input := make([]u8, 8192)
	defer delete(input)

	copy(input, BROTLI_CORPUS[2].data[:4096])
	copy(input[4096:], noise)

	for level in BROTLI_OPTIMAL_LEVELS {
		testing.expectf(t, brotli_literals_split(t, input, level), "level %d: the literals did not split", int(level))
	}

	// Levels 0, 4 and 6 build no optimal parser: the controls.
	for level in ([?]Brotli_Level{.Fastest, Brotli_Level(4), .Default, Brotli_Level(10), .Optimal}) {
		for fail_at := 1; ; fail_at += 1 {
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, context.allocator)
			track.bad_free_callback = mem.tracking_allocator_bad_free_callback_add_to_array

			failing := Brotli_Failing_Allocator{backing = mem.tracking_allocator(&track), fail_at = fail_at}
			packed: [dynamic]u8
			err := brotli_compress(&packed, input, level, mem.Allocator{brotli_failing_allocate, &failing})
			delete(packed)

			leaked := len(track.allocation_map)
			bad_frees := len(track.bad_free_array)
			mem.tracking_allocator_destroy(&track)

			testing.expectf(t, leaked == 0, "level %d, allocation %d refused: %d allocations leaked", int(level), fail_at, leaked)
			testing.expectf(t, bad_frees == 0, "level %d, allocation %d refused: %d bad frees", int(level), fail_at, bad_frees)

			if failing.count < fail_at {
				testing.expect_value(t, err, nil)

				break
			}

			testing.expectf(t, err == Error(runtime.Allocator_Error.Out_Of_Memory), "level %d, allocation %d refused: %v", int(level), fail_at, err)
		}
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
