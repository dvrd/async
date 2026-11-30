package incremental_test

import "core:bytes"
import "core:compress"
import "core:compress/deflate"
import "core:mem"
import "core:strings"
import "core:testing"
import "core:time"
import "shared:async/compress/brotli"
import "shared:async/compress/step"

payload := #load("../../../testdata/compress/payload.bin")
small := #load("../../../testdata/compress/small.bin")
dynamic_gzip := #load("../../../testdata/compress/dynamic.gz")
small_gzip := #load("../../../testdata/compress/small.gz")
optional_gzip := #load("../../../testdata/compress/optional.gz")
empty_gzip := #load("../../../testdata/compress/empty.gz")

// Input partitions, output capacity and work budgets vary independently.
// Compare every successful output span against independent reference bytes.
drive_gzip :: proc(encoded, expected: []u8, input_size, output_size, work: int,
	config: step.Gzip_Decoder_Config) -> step.Decode_Error {
	d: step.Gzip_Decoder
	if e := step.inflate_gzip_decoder_init(&d, config); e != .None {return e}
	at, produced := 0, 0
	output: [8192]u8
	for _ in 0..<2_000_000 {
		end := min(at+input_size, len(encoded))
		r := step.inflate_gzip_decoder_step(&d, encoded[at:end], output[:output_size], end == len(encoded), work)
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

limits :: proc(encoded, decoded: int, members: u32 = 1, header: u32 = 8192) -> step.Gzip_Decoder_Config {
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
	for wire in ([]([]u8){#load("../../../testdata/compress/stored.deflate"),
		#load("../../../testdata/compress/fixed.deflate"), #load("../../../testdata/compress/dynamic.deflate")}) {
		for input_size in ([2]int{1, len(wire)}) {
			d: step.Inflate_Decoder
			testing.expect_value(t, step.inflate_decoder_init(&d, u64(len(wire)), u64(len(payload))), .None)
			at, produced := 0, 0
			output: [113]u8
			finished := false
			for _ in 0..<2_000_000 {
				end := min(at+input_size, len(wire))
				r := step.inflate_decoder_step(&d, wire[at:end], output[:], end == len(wire), 7)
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
	d: step.Inflate_Decoder
	_ = step.inflate_decoder_init(&d, u64(len(small_gzip)), u64(len(small)))
	output: [128]u8
	r := step.inflate_decoder_step(&d, small_gzip[10:], output[:], true)
	testing.expect(t, r.err == .None && r.status == .Done)
	testing.expect_value(t, r.consumed, len(small_gzip)-18)
}

@(test)
gzip_limits_metadata_members_and_zero_remaining_credit :: proc(t: ^testing.T) {
	concat := #load("../../../testdata/compress/concat.gz")
	for test in ([]struct{wire, plain: []u8, config: step.Gzip_Decoder_Config, error: step.Decode_Error}{
		{small_gzip, small, limits(len(small_gzip)-1, len(small)), .Encoded_Limit},
		{small_gzip, small, limits(len(small_gzip), len(small)-1), .Decoded_Limit},
		{optional_gzip, small, limits(len(optional_gzip), len(small), 1, 12), .Metadata_Limit},
		{concat, small, limits(len(concat), len(small), 1), .Member_Limit},
		{concat, small, limits(len(concat), len(small), 2), .None},
		{#load("../../../testdata/compress/trailing.gz"), small, limits(1000, 1000), .Trailing_Data},
		{empty_gzip, nil, limits(len(empty_gzip), 0), .None},
	}) {
		testing.expect_value(t, drive_gzip(test.wire, test.plain, 1, 17, 1, test.config), test.error)
	}
}

@(test)
gzip_corrupt_trailers_headers_and_every_truncation :: proc(t: ^testing.T) {
	for test in ([]struct{wire: []u8, error: step.Decode_Error}{
		{#load("../../../testdata/compress/bad_crc.gz"), .Checksum_Mismatch},
		{#load("../../../testdata/compress/bad_size.gz"), .Size_Mismatch},
		{#load("../../../testdata/compress/bad_header_crc.gz"), .Checksum_Mismatch},
		{#load("../../../testdata/compress/bad_flags.gz"), .Malformed},
	}) {
		testing.expect_value(t, drive_gzip(test.wire, small, 1, 3, 1, limits(1000, 1000)), test.error)
	}
	for n in 0..<len(optional_gzip) {
		testing.expect_value(t, drive_gzip(optional_gzip[:n], small, 1, 17, 1, limits(1000, 1000)), .Truncated)
	}
	d: step.Inflate_Decoder
	_ = step.inflate_decoder_init(&d, 1, 10)
	bad := [1]u8{7} // RFC1951 reserved BTYPE=11.
	output: [8]u8
	r := step.inflate_decoder_step(&d, bad[:], output[:], true, 1)
	testing.expect_value(t, r.err, .Malformed)
}

@(test)
gzip_argument_atomicity_sticky_failure_and_terminal_state :: proc(t: ^testing.T) {
	d: step.Gzip_Decoder
	_ = step.inflate_gzip_decoder_init(&d)
	before := d
	buffer: [64]u8
	copy(buffer[:], small_gzip)
	bytes_before := buffer
	r := step.inflate_gzip_decoder_step(&d, buffer[:20], buffer[4:24], false)
	testing.expect_value(t, r.err, .Overlapping_Buffers)
	testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
	testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
	for budget in ([3]int{-1, 0, step.DECODE_MAX_WORK+1}) {
		r = step.inflate_gzip_decoder_step(&d, small_gzip, buffer[:], true, budget)
		testing.expect_value(t, r.err, .Invalid_Config)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
	}
	r = step.inflate_gzip_decoder_step(&d, small_gzip[:1], buffer[:], true)
	testing.expect_value(t, r.err, .Truncated)
	r = step.inflate_gzip_decoder_step(&d, small_gzip, buffer[:], false)
	testing.expect_value(t, r.err, .Truncated)
	_ = step.inflate_gzip_decoder_init(&d)
	r = step.inflate_gzip_decoder_step(&d, small_gzip, buffer[:], false)
	testing.expect(t, r.err == .None && r.status == .Need_Input)
	r = step.inflate_gzip_decoder_step(&d, nil, buffer[:], true)
	testing.expect(t, r.err == .None && r.status == .Done)
	r = step.inflate_gzip_decoder_step(&d, nil, buffer[:], true)
	testing.expect(t, r.err == .None && r.status == .Done)
	garbage := [1]u8{0}
	r = step.inflate_gzip_decoder_step(&d, garbage[:], buffer[:], true)
	testing.expect_value(t, r.err, .Trailing_Data)
}

// Streams were produced by the reference `brotli` CLI (generate/main.go)
// at qualities 0, 1, 5, 9, 11 and lgwin 10, 16, 22 from six inputs.
BROTLI_VECTORS := #load_directory("../../../testdata/compress/brotli")

Brotli_Run :: struct {
	err:        step.Decode_Error,
	output:     [dynamic]u8,
	violations: int,
	steps:      int,
	work:       int,
}

Brotli_Vector :: struct {
	name:  string,
	wire:  []u8,
	plain: []u8,
	lgwin: int,
}

brotli_plain :: proc(stem: string) -> []u8 {
	for file in BROTLI_VECTORS {
		if strings.has_suffix(file.name, ".bin") && file.name[:len(file.name) - 4] == stem {
			return file.data
		}
	}

	return nil
}

brotli_vectors :: proc(allocator := context.allocator) -> (vectors: [dynamic]Brotli_Vector) {
	vectors.allocator = allocator

	for file in BROTLI_VECTORS {
		if !strings.has_suffix(file.name, ".br") {
			continue
		}

		stem := file.name[:strings.index(file.name, ".q")]
		lgwin := brotli_wbits(file.data)

		append(&vectors, Brotli_Vector{file.name, file.data, brotli_plain(stem), lgwin})
	}

	return
}

// WBITS of the stream header (RFC 7932 section 9.1); encoders may raise the requested lgwin.
brotli_wbits :: proc(wire: []u8) -> int {
	first := int(wire[0])

	switch {
	case first & 1 == 0:
		return 16
	case first >> 1 & 7 != 0:
		return 17 + first >> 1 & 7
	case first >> 4 & 7 == 0:
		return 17
	}

	return 8 + first >> 4 & 7
}

brotli_window_size :: proc(lgwin: int) -> int {
	return 1 << uint(lgwin) - 16
}

// Feeds `wire` in `input_size` pieces (final_input on the last) into
// `output_size` byte output slices and records every contract violation.
run_brotli :: proc(
	wire: []u8,
	input_size, output_size, work: int,
	window: []u8,
	max_encoded, max_decoded: u64,
	allocator := context.allocator,
) -> (
	run: Brotli_Run,
) {
	run.output.allocator = allocator

	d: brotli.Decoder
	run.err = brotli.decoder_init(&d, window, max_encoded, max_decoded, allocator)
	defer brotli.decoder_destroy(&d)

	if run.err != .None {
		return
	}

	output := make([]u8, output_size, allocator)
	defer delete(output, allocator)

	at := 0

	for _ in 0 ..< 8_000_000 {
		end := min(at + input_size, len(wire))
		r := brotli.decoder_step(&d, wire[at:end], output, end == len(wire), work)
		run.steps += 1
		run.work += r.work

		if r.consumed < 0 || r.consumed > end - at || r.produced < 0 || r.produced > output_size || r.work < 0 || r.work > work {
			run.violations += 1
			run.err = .Invalid_State
			return
		}

		append(&run.output, ..output[:r.produced])
		at += r.consumed

		if r.err != .None {
			run.err = r.err
			return
		}

		if r.status == .Done {
			if at != len(wire) || d.encoded_bytes != u64(at) || d.decoded_bytes != u64(len(run.output)) {
				run.violations += 1
			}

			run.err = .None
			return
		}

		if r.status == .Need_Input && at != end {
			run.violations += 1
		}

		if r.consumed == 0 && r.produced == 0 && r.work == 0 {
			run.violations += 1
		}
	}

	run.violations += 1
	run.err = .Invalid_State
	return
}

brotli_limits :: proc(wire, plain: []u8) -> (u64, u64) {
	return u64(len(wire)), u64(len(plain))
}

@(test)
brotli_reference_vectors_across_input_and_output_partitions :: proc(t: ^testing.T) {
	vectors := brotli_vectors()
	defer delete(vectors)

	testing.expect(t, len(vectors) >= 90)

	for vector in vectors {
		window := make([]u8, brotli_window_size(vector.lgwin))
		defer delete(window)

		enc, dec := brotli_limits(vector.wire, vector.plain)

		for input_size in ([5]int{1, 2, 7, 4096, 1 << 30}) {
			for output_size in ([4]int{1, 3, 4096, 1 << 20}) {
				run := run_brotli(vector.wire, input_size, output_size, step.DECODE_MAX_WORK, window, enc, dec)
				defer delete(run.output)

				testing.expectf(t, run.err == .None && run.violations == 0, "%s in=%d out=%d: %v violations %d", vector.name, input_size, output_size, run.err, run.violations)
				testing.expectf(t, bytes.equal(run.output[:], vector.plain), "%s in=%d out=%d: output differs", vector.name, input_size, output_size)
			}
		}
	}
}

@(test)
brotli_incremental_equals_one_shot_load :: proc(t: ^testing.T) {
	vectors := brotli_vectors()
	defer delete(vectors)

	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	for vector in vectors {
		buffer: [dynamic]u8
		defer delete(buffer)

		testing.expect_value(t, brotli.decompress(&buffer, vector.wire), nil)

		enc, dec := brotli_limits(vector.wire, vector.plain)
		run := run_brotli(vector.wire, 4096, 4096, step.DECODE_MAX_WORK, window, enc, dec)
		defer delete(run.output)

		testing.expect_value(t, run.err, step.Decode_Error.None)
		testing.expectf(t, bytes.equal(run.output[:], buffer[:]), "%s: incremental differs from brotli.decompress", vector.name)
	}
}

@(test)
brotli_work_budget_is_respected_and_makes_progress :: proc(t: ^testing.T) {
	vectors := brotli_vectors()
	defer delete(vectors)

	for vector in vectors {
		if len(vector.plain) > 70000 && !strings.contains(vector.name, ".q5.") {
			continue
		}

		window := make([]u8, brotli_window_size(vector.lgwin))
		defer delete(window)

		enc, dec := brotli_limits(vector.wire, vector.plain)

		for work in ([3]int{1, 3, 17}) {
			for sizes in ([2][2]int{{1, 1}, {13, 29}}) {
				run := run_brotli(vector.wire, sizes[0], sizes[1], work, window, enc, dec)
				defer delete(run.output)

				testing.expectf(t, run.err == .None && run.violations == 0, "%s work=%d: %v violations %d", vector.name, work, run.err, run.violations)
				testing.expectf(t, bytes.equal(run.output[:], vector.plain), "%s work=%d: output differs", vector.name, work)
			}
		}
	}
}

@(test)
brotli_every_truncation_is_truncated :: proc(t: ^testing.T) {
	vectors := brotli_vectors()
	defer delete(vectors)

	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	for vector in vectors {
		stride := max(1, len(vector.wire) / 100)

		for cut := 0; cut < len(vector.wire); cut += stride {
			run := run_brotli(vector.wire[:cut], 4096, 4096, step.DECODE_MAX_WORK, window, 1 << 30, 1 << 30)
			defer delete(run.output)

			testing.expectf(t, run.err == .Truncated && run.violations == 0, "%s cut %d: %v", vector.name, cut, run.err)
			testing.expectf(t, bytes.equal(run.output[:], vector.plain[:len(run.output)]), "%s cut %d: provisional output differs", vector.name, cut)
		}

		run := run_brotli(vector.wire[:len(vector.wire) - 1], 1, 4096, step.DECODE_MAX_WORK, window, 1 << 30, 1 << 30)
		defer delete(run.output)

		testing.expectf(t, run.err == .Truncated, "%s without last byte: %v", vector.name, run.err)
	}
}

@(test)
brotli_trailing_bytes_and_bad_padding_are_rejected :: proc(t: ^testing.T) {
	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	vectors := brotli_vectors()
	defer delete(vectors)

	for vector in vectors {
		if len(vector.plain) > 70000 || !strings.contains(vector.name, ".w16.") {
			continue
		}

		for extra in ([3][]u8{{0}, {0xff}, {0x06, 0x00, 0x00}}) {
			wire := make([]u8, len(vector.wire) + len(extra))
			defer delete(wire)

			copy(wire, vector.wire)
			copy(wire[len(vector.wire):], extra)

			for input_size in ([3]int{1, 5, 1 << 30}) {
				run := run_brotli(wire, input_size, 4096, step.DECODE_MAX_WORK, window, 1 << 30, 1 << 30)
				defer delete(run.output)

				testing.expectf(t, run.err == .Trailing_Data, "%s extra %v in=%d: %v", vector.name, extra, input_size, run.err)
			}
		}
	}

	// 0x06 is the empty stream: WBITS 16, ISLAST, ISLASTEMPTY, five zero padding bits.
	for pad in ([5]u8{0x86, 0x46, 0x26, 0x16, 0x0e}) {
		run := run_brotli([]u8{pad}, 1, 8, step.DECODE_MAX_WORK, window, 8, 8)
		defer delete(run.output)

		testing.expect_value(t, run.err, step.Decode_Error.Malformed)
	}

	run := run_brotli([]u8{0x06}, 1, 8, step.DECODE_MAX_WORK, window, 8, 8)
	defer delete(run.output)

	testing.expect_value(t, run.err, step.Decode_Error.None)
	testing.expect_value(t, len(run.output), 0)
}

@(test)
brotli_encoded_and_decoded_limits_are_exact :: proc(t: ^testing.T) {
	vectors := brotli_vectors()
	defer delete(vectors)

	for vector in vectors {
		if len(vector.plain) > 70000 || !strings.contains(vector.name, ".q5.w16") {
			continue
		}

		window := make([]u8, brotli_window_size(vector.lgwin))
		defer delete(window)

		enc, dec := brotli_limits(vector.wire, vector.plain)

		for input_size in ([2]int{1, 1 << 30}) {
			exact := run_brotli(vector.wire, input_size, 64, step.DECODE_MAX_WORK, window, enc, dec)
			defer delete(exact.output)

			testing.expect_value(t, exact.err, step.Decode_Error.None)

			short_wire := run_brotli(vector.wire, input_size, 64, step.DECODE_MAX_WORK, window, enc - 1, dec)
			defer delete(short_wire.output)

			testing.expectf(t, short_wire.err == .Encoded_Limit, "%s encoded limit: %v", vector.name, short_wire.err)

			if len(vector.plain) > 0 {
				short_plain := run_brotli(vector.wire, input_size, 64, step.DECODE_MAX_WORK, window, enc, dec - 1)
				defer delete(short_plain.output)

				testing.expectf(t, short_plain.err == .Decoded_Limit, "%s decoded limit: %v", vector.name, short_plain.err)
				testing.expect(t, len(short_plain.output) <= int(dec) - 1)
			}
		}
	}

	// A zero decoded limit lets the empty stream finish and fails any output
	// even when the destination has no room.
	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	d: brotli.Decoder
	defer brotli.decoder_destroy(&d)

	text := brotli_plain("text")
	wire: []u8

	for vector in vectors {
		if vector.name == "text.q5.w16.br" {
			wire = vector.wire
		}
	}

	testing.expect(t, len(text) > 0 && len(wire) > 0)
	testing.expect_value(t, brotli.decoder_init(&d, window, u64(len(wire)), 0), step.Decode_Error.None)

	r := brotli.decoder_step(&d, wire, nil, true)
	testing.expect_value(t, r.err, step.Decode_Error.Decoded_Limit)
	testing.expect_value(t, r.produced, 0)

	testing.expect_value(t, brotli.decoder_init(&d, window, 1, 0), step.Decode_Error.None)

	r = brotli.decoder_step(&d, []u8{0x06}, nil, true)
	testing.expect_value(t, r.err, step.Decode_Error.None)
	testing.expect_value(t, r.status, step.Decode_Status.Done)
}

@(test)
brotli_window_that_does_not_fit_is_invalid_config :: proc(t: ^testing.T) {
	vectors := brotli_vectors()
	defer delete(vectors)

	for vector in vectors {
		if vector.name != "text.q5.w22.br" && vector.name != "text.q5.w16.br" {
			continue
		}

		small := make([]u8, brotli.DECODER_WINDOW_MIN)
		defer delete(small)

		run := run_brotli(vector.wire, 1, 64, step.DECODE_MAX_WORK, small, 1 << 20, 1 << 20)
		defer delete(run.output)

		testing.expect_value(t, run.err, step.Decode_Error.Invalid_Config)
		testing.expect_value(t, len(run.output), 0)

		exact := make([]u8, brotli_window_size(vector.lgwin))
		defer delete(exact)

		run2 := run_brotli(vector.wire, 1, 64, step.DECODE_MAX_WORK, exact, 1 << 20, 1 << 20)
		defer delete(run2.output)

		testing.expect_value(t, run2.err, step.Decode_Error.None)

		// One byte short of the history the declared WBITS needs.
		short := exact[:len(exact) - 1]
		run3 := run_brotli(vector.wire, 1, 64, step.DECODE_MAX_WORK, short, 1 << 20, 1 << 20)
		defer delete(run3.output)

		testing.expect_value(t, run3.err, step.Decode_Error.Invalid_Config)
	}

	d: brotli.Decoder
	tiny: [brotli.DECODER_WINDOW_MIN - 1]u8
	testing.expect_value(t, brotli.decoder_init(&d, tiny[:], 1, 1), step.Decode_Error.Invalid_Config)
	testing.expect_value(t, brotli.decoder_init(nil, tiny[:], 1, 1), step.Decode_Error.Invalid_State)
}

// Hand-assembled meta-blocks the reference encoder never emits.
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

put_stored :: proc(w: ^Bit_Writer, data: []u8) {
	put_bits(w, 0, 1)
	put_bits(w, 0, 2)
	put_bits(w, u64(len(data) - 1), 16)
	put_bits(w, 1, 1)
	put_padding(w)

	for value in data {
		put_bits(w, u64(value), 8)
	}
}

put_metadata :: proc(w: ^Bit_Writer, data: []u8, size_bytes: uint) {
	put_bits(w, 0, 1)
	put_bits(w, 3, 2)
	put_bits(w, 0, 1)
	put_bits(w, u64(size_bytes), 2)

	if size_bytes > 0 {
		put_bits(w, u64(len(data) - 1), 8 * size_bytes)
	}

	put_padding(w)

	for value in data {
		put_bits(w, u64(value), 8)
	}
}

put_last_empty :: proc(w: ^Bit_Writer) {
	put_bits(w, 1, 1)
	put_bits(w, 1, 1)
	put_padding(w)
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
brotli_tree_counts_are_bounded :: proc(t: ^testing.T) {
	window := make([]u8, brotli_window_size(16))
	defer delete(window)

	w: Bit_Writer
	defer delete(w.bytes)

	put_tree_count_bomb(&w)

	for input_size in ([2]int{1, 1 << 30}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)

		run := run_brotli(w.bytes[:], input_size, 64, step.DECODE_MAX_WORK, window, u64(len(w.bytes)), 1 << 20, mem.tracking_allocator(&track))
		delete(run.output)

		testing.expect_value(t, run.err, step.Decode_Error.Memory_Limit)
		testing.expect_value(t, run.violations, 0)
		testing.expectf(t, track.peak_memory_allocated < 1 << 20, "input %d: peak %d bytes for %d input bytes", input_size, track.peak_memory_allocated, len(w.bytes))
	}
}

@(test)
brotli_metadata_and_uncompressed_meta_blocks :: proc(t: ^testing.T) {
	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	a := []u8{'a', 'b', 'c'}
	b := make([]u8, 300)
	defer delete(b)

	for &value, index in b {
		value = u8(index * 7)
	}

	w: Bit_Writer
	defer delete(w.bytes)

	// WBITS 16 (one 0 bit), then mixed meta-blocks.
	put_bits(&w, 0, 1)
	put_metadata(&w, a, 1)
	put_stored(&w, a)
	put_metadata(&w, b, 2)
	put_stored(&w, b)
	put_metadata(&w, nil, 0)
	put_stored(&w, a)
	put_last_empty(&w)

	expected: [dynamic]u8
	defer delete(expected)

	append(&expected, ..a)
	append(&expected, ..b)
	append(&expected, ..a)

	buffer: [dynamic]u8
	defer delete(buffer)

	testing.expect_value(t, brotli.decompress(&buffer, w.bytes[:]), nil)
	testing.expect(t, bytes.equal(buffer[:], expected[:]))

	for input_size in ([4]int{1, 3, 100, 1 << 30}) {
		for output_size in ([3]int{1, 5, 4096}) {
			for work in ([2]int{1, step.DECODE_MAX_WORK}) {
				run := run_brotli(w.bytes[:], input_size, output_size, work, window, u64(len(w.bytes)), u64(len(expected)))
				defer delete(run.output)

				testing.expect_value(t, run.err, step.Decode_Error.None)
				testing.expect_value(t, run.violations, 0)
				testing.expect(t, bytes.equal(run.output[:], expected[:]))
			}
		}
	}

	// Non-zero padding before stored data and before metadata, reserved bit,
	// non-minimal metadata length.
	for variant in 0 ..< 4 {
		bad: Bit_Writer
		defer delete(bad.bytes)

		put_bits(&bad, 0, 1)

		switch variant {
		case 0:
			put_bits(&bad, 0, 1)
			put_bits(&bad, 0, 2)
			put_bits(&bad, 2, 16)
			put_bits(&bad, 1, 1)
			put_bits(&bad, 1, 1)
			put_padding(&bad)
			put_bits(&bad, 0x1234, 24)
		case 1:
			put_bits(&bad, 0, 1)
			put_bits(&bad, 3, 2)
			put_bits(&bad, 0, 1)
			put_bits(&bad, 0, 2)
			put_bits(&bad, 1, 1)
			put_padding(&bad)
		case 2:
			put_bits(&bad, 0, 1)
			put_bits(&bad, 3, 2)
			put_bits(&bad, 1, 1)
			put_bits(&bad, 0, 2)
			put_padding(&bad)
		case 3:
			put_bits(&bad, 0, 1)
			put_bits(&bad, 3, 2)
			put_bits(&bad, 0, 1)
			put_bits(&bad, 2, 2)
			put_bits(&bad, 5, 16)
			put_padding(&bad)
		}

		put_last_empty(&bad)

		for input_size in ([2]int{1, 1 << 30}) {
			run := run_brotli(bad.bytes[:], input_size, 16, step.DECODE_MAX_WORK, window, 1 << 20, 1 << 20)
			defer delete(run.output)

			testing.expectf(t, run.err == .Malformed, "variant %d: %v", variant, run.err)
		}
	}
}

@(test)
brotli_claimed_lengths_do_not_amplify_work :: proc(t: ^testing.T) {
	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	for kind in 0 ..< 2 {
		w: Bit_Writer
		defer delete(w.bytes)

		put_bits(&w, 0, 1)

		if kind == 0 {
			// Metadata claiming 16 MiB with a few bytes behind it.
			put_bits(&w, 0, 1)
			put_bits(&w, 3, 2)
			put_bits(&w, 0, 1)
			put_bits(&w, 3, 2)
			put_bits(&w, 0xffffff, 24)
			put_padding(&w)
		} else {
			// Uncompressed meta-block claiming 64 KiB.
			put_bits(&w, 0, 1)
			put_bits(&w, 0, 2)
			put_bits(&w, 0xffff, 16)
			put_bits(&w, 1, 1)
			put_padding(&w)
		}

		for _ in 0 ..< 5 {
			put_bits(&w, 0, 8)
		}

		run := run_brotli(w.bytes[:], 1 << 20, 1 << 20, step.DECODE_MAX_WORK, window, 1 << 30, 1 << 30)
		defer delete(run.output)

		testing.expect_value(t, run.err, step.Decode_Error.Truncated)
		testing.expect(t, run.work < 64)
		testing.expect(t, run.steps < 8)
	}
}

// Every single-bit flip of a short stream: no crash, no hang, partition
// independence, and the same verdict and bytes as the one-shot decoder.
brotli_check_bit_flips :: proc(t: ^testing.T, wire: []u8, window: []u8, name: string) {
	flipped := make([]u8, len(wire))
	defer delete(flipped)

	for bit in 0 ..< len(wire) * 8 {
		copy(flipped, wire)
		flipped[bit / 8] ~= 1 << uint(bit % 8)

		whole := run_brotli(flipped, 1 << 30, 8192, step.DECODE_MAX_WORK, window, 1 << 30, 1 << 26)
		defer delete(whole.output)

		bytewise := run_brotli(flipped, 1, 7, 5, window, 1 << 30, 1 << 26)
		defer delete(bytewise.output)

		testing.expectf(t, whole.violations == 0 && bytewise.violations == 0, "%s bit %d: contract violation", name, bit)
		testing.expectf(t, whole.err == bytewise.err, "%s bit %d: %v vs %v", name, bit, whole.err, bytewise.err)
		testing.expectf(t, bytes.equal(whole.output[:], bytewise.output[:]), "%s bit %d: partitions differ", name, bit)

		buffer: [dynamic]u8
		defer delete(buffer)

		one_shot := brotli.decompress(&buffer, flipped)

		testing.expectf(t, (whole.err == .None) == (one_shot == nil), "%s bit %d: incremental %v, one-shot %v", name, bit, whole.err, one_shot)

		if whole.err == .None && one_shot == nil {
			testing.expectf(t, bytes.equal(whole.output[:], buffer[:]), "%s bit %d: output differs from one-shot", name, bit)
		}
	}
}

@(test)
brotli_single_bit_flips_never_crash_or_hang :: proc(t: ^testing.T) {
	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	vectors := brotli_vectors()
	defer delete(vectors)

	covered := 0

	for vector in vectors {
		switch vector.name {
		case "one.q11.w16.br", "empty.q5.w10.br", "repeat.q11.w16.br", "binary.q11.w16.br", "binary.q5.w10.br", "text.q11.w10.br":
			brotli_check_bit_flips(t, vector.wire, window, vector.name)
			covered += 1
		}
	}

	testing.expect_value(t, covered, 6)
}

@(test)
brotli_arguments_are_atomic_and_errors_are_sticky :: proc(t: ^testing.T) {
	window := make([]u8, brotli.DECODER_WINDOW_MAX)
	defer delete(window)

	vectors := brotli_vectors()
	defer delete(vectors)

	wire: []u8

	for vector in vectors {
		if vector.name == "text.q5.w16.br" {
			wire = vector.wire
		}
	}

	d: brotli.Decoder
	defer brotli.decoder_destroy(&d)

	testing.expect_value(t, brotli.decoder_init(&d, window, 1 << 20, 1 << 20), step.Decode_Error.None)

	buffer: [64]u8
	copy(buffer[:], wire)
	before_buffer := buffer
	before := d

	r := brotli.decoder_step(&d, buffer[:20], buffer[4:24], false)
	testing.expect_value(t, r.err, step.Decode_Error.Overlapping_Buffers)
	r = brotli.decoder_step(&d, window[:20], window[4:24], false)
	testing.expect_value(t, r.err, step.Decode_Error.Overlapping_Buffers)
	r = brotli.decoder_step(&d, wire, window[100:200], false)
	testing.expect_value(t, r.err, step.Decode_Error.Overlapping_Buffers)

	for budget in ([3]int{-1, 0, step.DECODE_MAX_WORK + 1}) {
		r = brotli.decoder_step(&d, wire, buffer[:], true, budget)
		testing.expect_value(t, r.err, step.Decode_Error.Invalid_Config)
	}

	testing.expect(t, bytes.equal(buffer[:], before_buffer[:]))
	testing.expect(t, bytes.equal((cast([^]u8)&d)[:size_of(d)], (cast([^]u8)&before)[:size_of(before)]))

	// final_input cannot be withdrawn; a failed stream stays failed.
	r = brotli.decoder_step(&d, wire[:1], buffer[:], true)
	testing.expect_value(t, r.err, step.Decode_Error.Truncated)
	r = brotli.decoder_step(&d, wire, buffer[:], true)
	testing.expect_value(t, r.err, step.Decode_Error.Truncated)

	testing.expect_value(t, brotli.decoder_init(&d, window, 1 << 20, 1 << 20), step.Decode_Error.None)

	out: [8192]u8
	r = brotli.decoder_step(&d, wire, out[:1], true)
	testing.expect(t, r.err == .None)
	r = brotli.decoder_step(&d, wire[r.consumed:], out[:], false)
	testing.expect_value(t, r.err, step.Decode_Error.Invalid_State)

	// Reinitialization keeps working after a failure and after completion.
	for _ in 0 ..< 2 {
		testing.expect_value(t, brotli.decoder_init(&d, window, 1 << 20, 1 << 20), step.Decode_Error.None)

		total := 0
		status := step.Decode_Status.Progress

		for status != .Done {
			r = brotli.decoder_step(&d, wire[total:], out[:], true)
			testing.expect_value(t, r.err, step.Decode_Error.None)
			total += r.consumed
			status = r.status

			if r.err != .None {
				break
			}
		}

		testing.expect_value(t, total, len(wire))

		garbage := [1]u8{0}
		r = brotli.decoder_step(&d, nil, out[:], true)
		testing.expect_value(t, r.status, step.Decode_Status.Done)
		r = brotli.decoder_step(&d, garbage[:], out[:], true)
		testing.expect_value(t, r.err, step.Decode_Error.Trailing_Data)
	}

	// Without final_input a finished stream waits for the end of the entity.
	testing.expect_value(t, brotli.decoder_init(&d, window, 1 << 20, 1 << 20), step.Decode_Error.None)

	r = brotli.decoder_step(&d, []u8{0x06}, out[:], false)
	testing.expect_value(t, r.err, step.Decode_Error.None)
	testing.expect_value(t, r.status, step.Decode_Status.Need_Input)
	r = brotli.decoder_step(&d, nil, out[:], true)
	testing.expect_value(t, r.status, step.Decode_Status.Done)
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
) -> step.Decode_Error {
	d := new(step.Inflate_Decoder)
	defer free(d)
	testing.expect_value(t, step.inflate_decoder_init(d, max_encoded, max_decoded), step.Decode_Error.None)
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
		work := 1 + random_size(state, step.DECODE_MAX_WORK)
		final := at + in_n == len(wire)
		declared = final
		output := arena[GUARD:][:out_n]
		r := step.inflate_decoder_step(d, wire[at:][:in_n], output, final, work)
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
				step.Decode_Error.None,
			)
			testing.expect_value(
				t,
				drive_raw(t, wire[:], plain, tail, &state, arena, u64(stream), u64(len(plain) - 1)),
				step.Decode_Error.Decoded_Limit,
			)
			testing.expect_value(
				t,
				drive_raw(t, wire[:], plain, tail, &state, arena, u64(stream - 1), u64(len(plain))),
				step.Decode_Error.Encoded_Limit,
			)
			// A stream cut anywhere is truncated, never complete and never wrong.
			for _ in 0 ..< 12 {
				cut := int(random(&state) % u64(stream))
				testing.expect_value(t, drive_raw(t, wire[:cut], plain, 0, &state, arena), step.Decode_Error.Truncated)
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
		d := new(step.Gzip_Decoder)
		defer free(d)
		testing.expect_value(
			t,
			step.inflate_gzip_decoder_init(d, {u64(len(wire)), u64(len(plain)), 8192, 1}),
			step.Decode_Error.None,
		)
		at, produced := 0, 0
		done := false
		for _ in 0 ..< 2_000_000 {
			in_n := min(1 + int(random(&state) % 1500), len(wire) - at)
			r := step.inflate_gzip_decoder_step(
				d,
				wire[at:][:in_n],
				output,
				at + in_n == len(wire),
				step.DECODE_MAX_WORK,
			)
			if !testing.expect_value(t, r.err, step.Decode_Error.None) {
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
		#load("../../../testdata/compress/raw-invalid-stored-complement.deflate"),
		#load("../../../testdata/compress/raw-invalid-literal-286.deflate"),
		#load("../../../testdata/compress/raw-invalid-literal-287.deflate"),
		#load("../../../testdata/compress/raw-invalid-distance-before-history.deflate"),
		#load("../../../testdata/compress/raw-invalid-distance-30.deflate"),
		#load("../../../testdata/compress/raw-invalid-distance-31.deflate"),
		#load("../../../testdata/compress/raw-invalid-empty-code-tree.deflate"),
		#load("../../../testdata/compress/raw-invalid-oversubscribed-code-tree.deflate"),
		#load("../../../testdata/compress/raw-invalid-incomplete-code-tree.deflate"),
		#load("../../../testdata/compress/raw-invalid-repeat-16-first.deflate"),
		#load("../../../testdata/compress/raw-invalid-repeat-overflow.deflate"),
		#load("../../../testdata/compress/raw-invalid-missing-end-code.deflate"),
	}) {
		for partition in ([2]int{1, len(wire)}) {
			d: step.Inflate_Decoder
			_ = step.inflate_decoder_init(&d, u64(len(wire)), 1024)
			at := 0
			detected := false
			output: [8]u8
			for _ in 0..<4096 {
				end := min(at+partition, len(wire))
				r := step.inflate_decoder_step(&d, wire[at:end], output[:], end == len(wire), 1)
				testing.expect(t, r.work <= 1 && r.consumed <= end-at && r.produced <= len(output))
				at += r.consumed
				if r.err != .None {
					testing.expect_value(t, r.err, .Malformed)
					sticky := step.inflate_decoder_step(&d, nil, nil, false, 1)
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
		d: step.Gzip_Decoder
		_ = step.inflate_gzip_decoder_init(&d, limits(len(vector.wire), len(vector.plain)))
		at, produced, stalls := 0, 0, 0
		finished := false
		output: [17]u8
		for _ in 0..<20000 {
			paused := step.inflate_gzip_decoder_step(&d, vector.wire[at:], nil, true)
			at += paused.consumed
			testing.expect(t, paused.err == .None && paused.produced == 0)
			if paused.status == .Done {finished = true; break}
			testing.expect_value(t, paused.status, .Need_Output)
			stalls += 1
			r := step.inflate_gzip_decoder_step(&d, vector.wire[at:], output[:], true)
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
	d: step.Gzip_Decoder
	_ = step.inflate_gzip_decoder_init(&d, limits(len(small_gzip), 0))
	r := step.inflate_gzip_decoder_step(&d, small_gzip, nil, true)
	testing.expect(t, r.err == .Decoded_Limit && r.produced == 0 && d.decoded_bytes == 0)
	_ = step.inflate_gzip_decoder_init(&d, limits(len(empty_gzip), 0))
	r = step.inflate_gzip_decoder_step(&d, empty_gzip, nil, true)
	testing.expect(t, r.err == .None && r.status == .Done && d.decoded_bytes == 0)
}

@(test)
configuration_rejection_alias_directions_and_reinitialization_are_atomic :: proc(t: ^testing.T) {
	d: step.Gzip_Decoder
	_ = step.inflate_gzip_decoder_init(&d)
	before := d
	for config in ([]step.Gzip_Decoder_Config{
		{1000, 1000, 9, 1}, {1000, 1000, (1<<20)+1, 1},
		{1000, 1000, 8192, 0}, {1000, 1000, 8192, 1025},
	}) {
		testing.expect_value(t, step.inflate_gzip_decoder_init(&d, config), .Invalid_Config)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
	}
	buffer: [64]u8
	for &b in buffer {b = 0xa5}
	bytes_before := buffer
	for reverse in ([2]bool{false, true}) {
		input, output := buffer[:20], buffer[4:24]
		if reverse {input, output = output, input}
		r := step.inflate_gzip_decoder_step(&d, input, output, false)
		testing.expect_value(t, r.err, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
		testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
		raw: step.Inflate_Decoder
		_ = step.inflate_decoder_init(&raw, 1000, 1000)
		raw_before := raw
		rr := step.inflate_decoder_step(&raw, input, output, false)
		testing.expect_value(t, rr.err, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(mem.byte_slice(&raw, size_of(raw)), mem.byte_slice(&raw_before, size_of(raw_before))))
		testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
	}
	failed := step.inflate_gzip_decoder_step(&d, small_gzip[:1], buffer[:], true)
	testing.expect_value(t, failed.err, .Truncated)
	testing.expect_value(t, step.inflate_gzip_decoder_init(&d), .None)
	complete := step.inflate_gzip_decoder_step(&d, small_gzip, buffer[:], true)
	testing.expect(t, complete.err == .None && complete.status == .Done)
	testing.expect(t, bytes.equal(buffer[:complete.produced], small))
}
