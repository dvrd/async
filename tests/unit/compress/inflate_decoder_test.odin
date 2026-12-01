package async_compress

import "core:bytes"
import "core:compress/deflate"
import "core:testing"
import "core:time"

@(test)
raw_stored_fixed_dynamic_and_precise_trailer_boundary :: proc(t: ^testing.T) {
	for wire in ([]([]u8){#load("../../tests/testdata/compress/stored.deflate"),
		#load("../../tests/testdata/compress/fixed.deflate"), #load("../../tests/testdata/compress/dynamic.deflate")}) {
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

Corpus :: enum {
	Words, // text-like: literals and short matches
	Runs, // long runs: distances below eight, overlapping copies
	Noise, // incompressible: stored blocks and literal-only blocks
	Far, // repeats near the far edge of the window
}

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

// These streams were assembled by an independent Python bitwriter and rejected
// by Python zlib; raw-invalid-manifest.json records each rejection and hash.
@(test)
malformed_raw_trees_symbols_and_distances_are_bounded :: proc(t: ^testing.T) {
	for wire in ([]([]u8){
		#load("../../tests/testdata/compress/raw-invalid-stored-complement.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-literal-286.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-literal-287.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-distance-before-history.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-distance-30.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-distance-31.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-empty-code-tree.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-oversubscribed-code-tree.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-incomplete-code-tree.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-repeat-16-first.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-repeat-overflow.deflate"),
		#load("../../tests/testdata/compress/raw-invalid-missing-end-code.deflate"),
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

@(private = "file")
Test_Bits :: struct {
	bytes: [dynamic]u8,
	count: uint,
}

@(private = "file")
test_bits_put :: proc(w: ^Test_Bits, value: u32, n: uint) {
	for i in 0 ..< n {
		if w.count % 8 == 0 {
			append(&w.bytes, 0)
		}
		w.bytes[len(w.bytes) - 1] |= u8((value >> i) & 1) << (w.count % 8)
		w.count += 1
	}
}

// A Huffman code goes out from its most significant bit.
@(private = "file")
test_bits_code :: proc(w: ^Test_Bits, code: u32, n: uint) {
	for i := int(n) - 1; i >= 0; i -= 1 {
		test_bits_put(w, (code >> uint(i)) & 1, 1)
	}
}

// One dynamic block: 'a' (code 0), end (10) and length 3 (11) for literals,
// and a distance code with the single one-bit code 0 (distance 1), which
// leaves the code 1 a hole. `hole` follows the length with that hole and ends
// the input; otherwise the distance and the end code follow.
@(private = "file")
single_distance_code_stream :: proc(hole: bool) -> [dynamic]u8 {
	w: Test_Bits
	test_bits_put(&w, 1, 1) // BFINAL
	test_bits_put(&w, 2, 2) // dynamic
	test_bits_put(&w, 258 - 257, 5)
	test_bits_put(&w, 1 - 1, 5)
	test_bits_put(&w, 18 - 4, 4)
	// Code-length code lengths in RFC 1951 order: 18, 0, 2 and 1 take two bits.
	for symbol in ([]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1}) {
		test_bits_put(&w, 2 if symbol == 18 || symbol == 0 || symbol == 2 || symbol == 1 else 0, 3)
	}
	// Code-length codes: 0 is 00, 1 is 01, 2 is 10, 18 is 11.
	test_bits_code(&w, 3, 2); test_bits_put(&w, 97 - 11, 7) // literals 0..96 unused
	test_bits_code(&w, 1, 2) // 'a': 1
	test_bits_code(&w, 3, 2); test_bits_put(&w, 138 - 11, 7)
	test_bits_code(&w, 3, 2); test_bits_put(&w, 20 - 11, 7) // literals 98..255 unused
	test_bits_code(&w, 2, 2) // end: 2
	test_bits_code(&w, 2, 2) // length 3: 2
	test_bits_code(&w, 1, 2) // distance 1: 1
	test_bits_code(&w, 0, 1) // 'a'
	test_bits_code(&w, 3, 2) // length 3
	if hole {
		test_bits_code(&w, 1, 1)
	} else {
		test_bits_code(&w, 0, 1)
		test_bits_code(&w, 2, 2)
	}
	return w.bytes
}

@(test)
a_hole_of_an_incomplete_distance_code_is_malformed_however_few_bits_remain :: proc(t: ^testing.T) {
	for hole in ([]bool{false, true}) {
		wire := single_distance_code_stream(hole)
		defer delete(wire)
		for partition in ([2]int{1, len(wire)}) {
			d: Inflate_Decoder
			_ = inflate_decoder_init(&d, u64(len(wire)), 1024)
			at, produced := 0, 0
			output: [16]u8
			err := Decode_Error.None
			done := false
			for _ in 0 ..< 4096 {
				end := min(at + partition, len(wire))
				r := inflate_decoder_step(&d, wire[at:end], output[produced:], end == len(wire), 64)
				at += r.consumed
				produced += r.produced
				if r.err != .None {err = r.err; break}
				if r.status == .Done {done = true; break}
			}
			if hole {
				testing.expectf(t, err == .Malformed, "partition %d: %v, not Malformed", partition, err)
			} else {
				testing.expectf(t, done && err == .None, "partition %d: %v", partition, err)
				testing.expect(t, string(output[:produced]) == "aaaa")
			}
		}
	}
}
