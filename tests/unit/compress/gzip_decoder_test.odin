package async_compress

import "core:bytes"
import "core:compress/deflate"
import "core:mem"
import "core:testing"
import "core:time"

// Fixed gzip members written by `tests/testdata/compress/vectors/generate.odin`;
// `check.sh` beside it decodes the same files with the system gzip.
@(test)
deflate_vectors_decode_to_their_payload :: proc(t: ^testing.T) {
	payload := #load("../../tests/testdata/compress/payload.bin")
	vectors := [?][]u8{
		#load("../../tests/testdata/compress/vectors/stream-level-1.gz"),
		#load("../../tests/testdata/compress/vectors/stream-level-6.gz"),
		#load("../../tests/testdata/compress/vectors/stream-level-10.gz"),
		#load("../../tests/testdata/compress/vectors/stream-flushed.gz"),
		#load("../../tests/testdata/compress/vectors/optimal.gz"),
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

payload := #load("../../tests/testdata/compress/payload.bin")

small := #load("../../tests/testdata/compress/small.bin")

dynamic_gzip := #load("../../tests/testdata/compress/dynamic.gz")

small_gzip := #load("../../tests/testdata/compress/small.gz")

optional_gzip := #load("../../tests/testdata/compress/optional.gz")

empty_gzip := #load("../../tests/testdata/compress/empty.gz")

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
gzip_limits_metadata_members_and_zero_remaining_credit :: proc(t: ^testing.T) {
	concat := #load("../../tests/testdata/compress/concat.gz")
	for test in ([]struct{wire, plain: []u8, config: Gzip_Decoder_Config, error: Decode_Error}{
		{small_gzip, small, limits(len(small_gzip)-1, len(small)), .Encoded_Limit},
		{small_gzip, small, limits(len(small_gzip), len(small)-1), .Decoded_Limit},
		{optional_gzip, small, limits(len(optional_gzip), len(small), 1, 12), .Metadata_Limit},
		{concat, small, limits(len(concat), len(small), 1), .Member_Limit},
		{concat, small, limits(len(concat), len(small), 2), .None},
		{concat, small, limits(len(concat), len(small), GZIP_DECODER_DEFAULT_CONFIG.max_members), .None},
		{#load("../../tests/testdata/compress/trailing.gz"), small, limits(1000, 1000), .Trailing_Data},
		{empty_gzip, nil, limits(len(empty_gzip), 0), .None},
	}) {
		testing.expect_value(t, drive_gzip(test.wire, test.plain, 1, 17, 1, test.config), test.error)
	}
}

// The default config takes a stream of several members, each with content,
// and returns their concatenation (RFC 1952 section 2.2, as Go's gzip.Reader
// does by default); it refused the second member with .Member_Limit before.
// An explicit max_members of 1 still refuses it.
@(test)
gzip_default_config_decodes_a_two_member_stream :: proc(t: ^testing.T) {
	testing.expect_value(t, GZIP_DECODER_DEFAULT_CONFIG.max_members, u32(GZIP_DECODER_MEMBERS_MAX))
	wire := make([]u8, 2 * len(small_gzip))
	defer delete(wire)
	plain := make([]u8, 2 * len(small))
	defer delete(plain)
	copy(wire, small_gzip)
	copy(wire[len(small_gzip):], small_gzip)
	copy(plain, small)
	copy(plain[len(small):], small)
	for input_size in ([]int{1, 7, len(wire)}) {
		testing.expect_value(t, drive_gzip(wire, plain, input_size, 17, 4096, GZIP_DECODER_DEFAULT_CONFIG), Decode_Error.None)
	}
	one := GZIP_DECODER_DEFAULT_CONFIG
	one.max_members = 1
	testing.expect_value(t, drive_gzip(wire, plain, 7, 17, 4096, one), Decode_Error.Member_Limit)
}

@(test)
gzip_corrupt_trailers_headers_and_every_truncation :: proc(t: ^testing.T) {
	for test in ([]struct{wire: []u8, error: Decode_Error}{
		{#load("../../tests/testdata/compress/bad_crc.gz"), .Checksum_Mismatch},
		{#load("../../tests/testdata/compress/bad_size.gz"), .Size_Mismatch},
		{#load("../../tests/testdata/compress/bad_header_crc.gz"), .Checksum_Mismatch},
		{#load("../../tests/testdata/compress/bad_flags.gz"), .Malformed},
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

@(private = "file")
random :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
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
