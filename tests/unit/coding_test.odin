package async

import "base:runtime"
import "core:mem"
import "core:testing"
import compress_api "compress"
import http_api "http"

@(test)
coding_negotiate_follows_accept_encoding :: proc(t: ^testing.T) {
	testing.expect_value(t, coding_negotiate(""), Coding.Identity)
	testing.expect_value(t, coding_negotiate("gzip"), Coding.Gzip)
	testing.expect_value(t, coding_negotiate("gzip, br"), Coding.Brotli)
	testing.expect_value(t, coding_negotiate("br;q=0.5, gzip"), Coding.Gzip)
	testing.expect_value(t, coding_negotiate("x-gzip"), Coding.Gzip)
	testing.expect_value(t, coding_negotiate("*"), Coding.Brotli)
	testing.expect_value(t, coding_negotiate("*", {.Gzip}), Coding.Gzip)
	testing.expect_value(t, coding_negotiate("br", {.Gzip}), Coding.Identity)
	testing.expect_value(t, coding_negotiate("gzip;q=0"), Coding.Identity)
	testing.expect_value(t, coding_negotiate("gzip;q=2"), Coding.Identity)
	testing.expect_value(t, coding_token(.Brotli), "br")
	testing.expect_value(t, coding_token(.Gzip), "gzip")
	_ = http_api.content_coding_token == coding_token
}

@(test)
coding_encode_smaller_returns_only_a_smaller_body :: proc(t: ^testing.T) {
	allocator := runtime.heap_allocator()
	pattern := "abcdefgh"
	text: [4096]u8
	for &b, i in text {
		b = pattern[i % len(pattern)]
	}
	for coding in ([]Coding{.Gzip, .Brotli}) {
		for best in ([]bool{false, true}) {
			encoded, error := coding_encode_smaller(coding, text[:], allocator, best)
			testing.expect_value(t, error, nil)
			testing.expectf(t, encoded != nil && len(encoded) < len(text), "%v best=%v: %d bytes", coding, best, len(encoded))
			delete(encoded, allocator)
		}
	}

	// A few bytes never shrink.
	for unencoded in ([]Coding{.Gzip, .Brotli}) {
		bytes: []u8 = {0x9a}
		encoded, error := coding_encode_smaller(unencoded, bytes, allocator)
		testing.expect(t, encoded == nil, "a byte never shrinks")
		testing.expect_value(t, error, nil)
	}

	encoded, error := coding_encode_smaller(.Gzip, text[:4], allocator)
	testing.expect(t, encoded == nil)
	testing.expect_value(t, error, nil)
	encoded, error = coding_encode_smaller(.Identity, text[:], allocator)
	testing.expect(t, encoded == nil)
	testing.expect_value(t, error, nil)
	encoded, error = coding_encode_smaller(.Gzip, nil, allocator)
	testing.expect(t, encoded == nil)
	testing.expect_value(t, error, nil)
	large := make([]u8, CODING_ONE_SHOT_MAX_INPUT + 1, allocator)
	defer delete(large, allocator)
	encoded, error = coding_encode_smaller(.Gzip, large, allocator)
	testing.expect(t, encoded == nil)
	testing.expect_value(t, error, nil)
}

@(test)
coding_encode_smaller_refuses_a_zero_allocator :: proc(t: ^testing.T) {
	text: [64]u8
	encoded, error := coding_encode_smaller(.Gzip, text[:], {})
	testing.expect(t, encoded == nil)
	testing.expect_value(t, error, Error(General_Error.Invalid_Config))
}

@(test)
coding_encode_smaller_reports_the_allocator_that_refused_its_scratch :: proc(t: ^testing.T) {
	allocator := mem.Allocator{coding_test_refusing_allocator, nil}
	text: [4096]u8
	for coding in ([]Coding{.Gzip, .Brotli}) {
		encoded, error := coding_encode_smaller(coding, text[:], allocator)
		testing.expect(t, encoded == nil)
		testing.expect_value(t, error, Error(mem.Allocator_Error.Out_Of_Memory))
	}
}

coding_test_refusing_allocator :: proc(
	_: rawptr,
	_: mem.Allocator_Mode,
	_, _: int,
	_: rawptr,
	_: int,
	_ := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	return nil, .Out_Of_Memory
}

// The codec's scratch comes from the caller's allocator too, so a gauged or
// budgeted allocator counts all of the encoding, and only the result is left
// when the call returns.
@(test)
coding_encode_smaller_takes_its_scratch_from_the_allocator :: proc(t: ^testing.T) {
	pattern := "abcdefgh"
	text: [4096]u8
	for &b, i in text {
		b = pattern[i % len(pattern)]
	}
	for coding in ([]Coding{.Gzip, .Brotli}) {
		tracking: mem.Tracking_Allocator
		mem.tracking_allocator_init(&tracking, runtime.heap_allocator())
		defer mem.tracking_allocator_destroy(&tracking)
		allocator := mem.tracking_allocator(&tracking)
		encoded, error := coding_encode_smaller(coding, text[:], allocator)
		testing.expect_value(t, error, nil)
		testing.expectf(t, encoded != nil, "%v encoded", coding)
		testing.expectf(t, tracking.peak_memory_allocated >= 64 * 1024, "%v: the scratch was charged (peak %d)", coding, tracking.peak_memory_allocated)
		testing.expectf(t, tracking.current_memory_allocated == i64(len(encoded)), "%v: only the result is held (%d)", coding, tracking.current_memory_allocated)
		delete(encoded, allocator)
	}
}

@(test)
body_encoder_init_checks_its_config :: proc(t: ^testing.T) {
	e: Body_Encoder
	testing.expect_value(t, body_encoder_init(&e, {coding = .Identity}), General_Error.Invalid_Config)
	testing.expect_value(t, body_encoder_init(&e, {coding = .Gzip, max_output = -1}), General_Error.Invalid_Config)
	testing.expect_value(t, body_encoder_init(&e, {coding = .Gzip, gzip_level = 11}), General_Error.Invalid_Config)
	testing.expect(t, e == {})
	testing.expect_value(t, body_encoder_failure(&e), .Not_Initialized)
	testing.expect_value(t, body_encoder_write(&e, {1, 2, 3}), 0)
	testing.expect_value(t, body_encoder_finish(&e), .Not_Initialized)

	for coding in ([]Coding{.Gzip, .Brotli}) {
		testing.expect(t, body_encoder_init(&e, {coding = coding, gzip_level = 1}) == nil)
		testing.expect_value(t, body_encoder_failure(&e), nil)
		testing.expect(t, !body_encoder_finished(&e))
		testing.expect_value(t, body_encoder_pending(&e), 0)
		body_encoder_destroy(&e)
		testing.expect(t, e == {})
		body_encoder_destroy(&e)
	}
}

// A Coding_Limit admits max_encoders at once: past it body_encoder_init is
// .Capacity and coding_encode_smaller encodes nothing; a destroyed encoder
// gives its place back. A negative maximum is refused.
@(test)
coding_limit_refuses_encoders_past_its_maximum :: proc(t: ^testing.T) {
	pattern := "abcdefgh"
	text: [4096]u8
	for &b, i in text {
		b = pattern[i % len(pattern)]
	}
	allocator := runtime.heap_allocator()
	limit := Coding_Limit {
		max_encoders = 2,
	}
	first, second, third: Body_Encoder
	testing.expect_value(t, body_encoder_init(&first, {coding = .Gzip, limit = &limit}), nil)
	testing.expect_value(t, body_encoder_init(&second, {coding = .Brotli, limit = &limit}), nil)
	testing.expect_value(t, coding_limit_active(&limit), 2)
	testing.expect_value(t, body_encoder_init(&third, {coding = .Gzip, limit = &limit}), Error(.Capacity))
	testing.expect(t, third == {})
	refused, refusal := coding_encode_smaller(.Gzip, text[:], allocator, limit = &limit)
	testing.expect(t, refused == nil, "a one-shot encode past the limit encodes nothing")
	testing.expect_value(t, refusal, Error(.Capacity))
	testing.expect_value(t, coding_limit_active(&limit), 2)

	body_encoder_destroy(&first)
	testing.expect_value(t, coding_limit_active(&limit), 1)
	encoded, encoding := coding_encode_smaller(.Gzip, text[:], allocator, limit = &limit)
	testing.expect_value(t, encoding, nil)
	testing.expect(t, encoded != nil, "a one-shot encode under the limit encodes")
	delete(encoded, allocator)
	testing.expect_value(t, coding_limit_active(&limit), 1)
	testing.expect_value(t, body_encoder_init(&third, {coding = .Gzip, limit = &limit}), nil)
	body_encoder_destroy(&second)
	body_encoder_destroy(&third)
	testing.expect_value(t, coding_limit_active(&limit), 0)

	// Zero is the default maximum.
	unset: Coding_Limit
	encoders: [CODING_DEFAULT_MAX_ENCODERS + 1]Body_Encoder
	for &e in encoders[:CODING_DEFAULT_MAX_ENCODERS] {
		testing.expect_value(t, body_encoder_init(&e, {coding = .Brotli, limit = &unset}), nil)
	}
	testing.expect_value(t, body_encoder_init(&encoders[CODING_DEFAULT_MAX_ENCODERS], {coding = .Brotli, limit = &unset}), Error(.Capacity))
	for &e in encoders {
		body_encoder_destroy(&e)
	}
	testing.expect_value(t, coding_limit_active(&unset), 0)

	negative := Coding_Limit {
		max_encoders = -1,
	}
	testing.expect_value(t, body_encoder_init(&first, {coding = .Gzip, limit = &negative}), Error(General_Error.Invalid_Config))
	invalid, invalid_error := coding_encode_smaller(.Gzip, text[:], allocator, limit = &negative)
	testing.expect(t, invalid == nil)
	testing.expect_value(t, invalid_error, Error(General_Error.Invalid_Config))
	testing.expect_value(t, coding_limit_active(&negative), 0)
}

// One-shot Brotli at the best level took 119 MiB for 1 MiB of input. The best
// level now stops at CODING_BROTLI_BEST_MAX_INPUT, so no call at its defaults
// takes more than CODING_MAX_CALL_BYTES, on incompressible input, its worst
// case, as on text: at the largest input, at the best level's largest and
// just past it.
@(test)
coding_encode_smaller_stays_within_the_call_cap :: proc(t: ^testing.T) {
	noise := make([]u8, CODING_ONE_SHOT_MAX_INPUT, runtime.heap_allocator())
	defer delete(noise, runtime.heap_allocator())
	x: u32 = 88172645
	for &b in noise {
		x ~= x << 13
		x ~= x >> 17
		x ~= x << 5
		b = u8(x)
	}
	text := make([]u8, CODING_ONE_SHOT_MAX_INPUT, runtime.heap_allocator())
	defer delete(text, runtime.heap_allocator())
	for &b, i in text {
		b = noise[(i / 7) % 4096] % 26 + 'a'
	}
	sizes := [?]int{CODING_BROTLI_BEST_MAX_INPUT, CODING_BROTLI_BEST_MAX_INPUT + 1, CODING_ONE_SHOT_MAX_INPUT}
	for input in ([][]u8{noise, text}) {
		for size in sizes {
			for coding in ([]Coding{.Brotli, .Gzip}) {
				for best in ([]bool{true, false}) {
					tracking: mem.Tracking_Allocator
					mem.tracking_allocator_init(&tracking, runtime.heap_allocator())
					allocator := mem.tracking_allocator(&tracking)
					encoded, error := coding_encode_smaller(coding, input[:size], allocator, best)
					testing.expect_value(t, error, nil)
					testing.expectf(
						t,
						tracking.peak_memory_allocated <= CODING_MAX_CALL_BYTES,
						"%v best=%v on %d bytes took %d, past %d",
						coding,
						best,
						size,
						tracking.peak_memory_allocated,
						CODING_MAX_CALL_BYTES,
					)
					delete(encoded, allocator)
					mem.tracking_allocator_destroy(&tracking)
				}
			}
		}
	}
}

// A Brotli Body_Decoder counts against a Coding_Limit as an encoder does:
// its window and tables are the heaviest codec state. Gzip and identity
// decoders hold about 46 KiB and are not counted.
@(test)
coding_limit_counts_brotli_decoders :: proc(t: ^testing.T) {
	limit := Coding_Limit {
		max_encoders = 2,
	}
	encoder: Body_Encoder
	first, second, gzip: Body_Decoder
	testing.expect_value(t, body_encoder_init(&encoder, {coding = .Gzip, limit = &limit}), nil)
	testing.expect_value(t, body_decoder_init(&first, {coding = .Brotli, limit = &limit}), nil)
	testing.expect_value(t, coding_limit_active(&limit), 2)
	testing.expect_value(t, body_decoder_init(&second, {coding = .Brotli, limit = &limit}), Error(.Capacity))
	testing.expect(t, second._brotli == nil && !second._initialized)
	testing.expect_value(t, body_decoder_init(&gzip, {coding = .Gzip, limit = &limit}), nil)
	testing.expect_value(t, coding_limit_active(&limit), 2)
	body_decoder_destroy(&first)
	testing.expect_value(t, coding_limit_active(&limit), 1)
	testing.expect_value(t, body_decoder_init(&second, {coding = .Brotli, limit = &limit}), nil)
	body_decoder_destroy(&second)
	body_decoder_destroy(&gzip)
	body_encoder_destroy(&encoder)
	testing.expect_value(t, coding_limit_active(&limit), 0)
}

// A counted Brotli decoder takes at most CODING_MAX_CALL_BYTES, so a
// limit's max_encoders x CODING_MAX_CALL_BYTES bounds what its codecs hold
// whatever their settings: a stream declaring 24 bits under the largest
// brotli_window, or 22 bits with max_table_bytes past the rest, fails its
// first step with .Memory_Limit before anything is allocated for it. An
// uncounted decoder takes both.
@(test)
coding_limit_holds_a_counted_decoder_to_the_call_cap :: proc(t: ^testing.T) {
	allocator := runtime.heap_allocator()
	text := #load("../tests/testdata/compress/brotli/text.bin")
	wide := #load("../tests/testdata/compress/brotli/text.q5.w24.br")
	usual := #load("../tests/testdata/compress/brotli/text.q5.w22.br")
	limit: Coding_Limit
	tables := 13 * mem.Megabyte
	rows := []struct {
		stream:  []u8,
		window:  int,
		tables:  int,
	} {
		{wide, BODY_DECODER_MAX_BROTLI_WINDOW, 0},
		{usual, 0, tables},
	}
	for row in rows {
		d: Body_Decoder
		testing.expect(t, body_decoder_init(&d, {coding = .Brotli, brotli_window = row.window, max_table_bytes = row.tables, limit = &limit}) == nil)
		output, result := coding_decode_all(&d, row.stream, allocator)
		testing.expect_value(t, result.err, Coding_Decode_Error.Memory_Limit)
		testing.expect(t, d._window == nil, "nothing allocated past the cap")
		delete(output, allocator)
		body_decoder_destroy(&d)

		testing.expect(t, body_decoder_init(&d, {coding = .Brotli, brotli_window = row.window, max_table_bytes = row.tables}) == nil)
		output, result = coding_decode_all(&d, row.stream, allocator)
		testing.expect(t, result.err == .None && string(output) == string(text), "an uncounted decoder takes it")
		delete(output, allocator)
		body_decoder_destroy(&d)
	}
	testing.expect_value(t, coding_limit_active(&limit), 0)
}

// A lease keeps a limit busy, its owner's cue to wait, without taking a place:
// a borrower between codecs holds no place, and the limit's places stay free
// for codecs. A nil limit takes no lease.
@(test)
coding_limit_lease_keeps_it_busy_without_a_place :: proc(t: ^testing.T) {
	limit := Coding_Limit {
		max_encoders = 1,
	}
	testing.expect(t, !coding_limit_busy(&limit))
	held := coding_limit_hold(&limit)
	testing.expect(t, held == &limit && coding_limit_busy(&limit), "a lease keeps it busy")
	testing.expect_value(t, coding_limit_active(&limit), 0)
	e: Body_Encoder
	testing.expect_value(t, body_encoder_init(&e, {coding = .Gzip, limit = held}), nil)
	body_encoder_destroy(&e)
	coding_limit_drop(held)
	testing.expect(t, !coding_limit_busy(&limit), "free once the lease is dropped")
	testing.expect(t, coding_limit_hold(nil) == nil)
	coding_limit_drop(nil)
}

// A codec created with a nil limit counts against coding_server_limit, which
// the server sets to its own limit while it runs a handler: a handler that
// passes no limit is capped all the same. Without it a nil limit is no cap.
@(test)
coding_nil_limit_is_the_server_limit :: proc(t: ^testing.T) {
	text: [4096]u8
	for &b, i in text {
		b = u8('a' + i % 8)
	}
	server := Coding_Limit {
		max_encoders = 1,
	}
	coding_server_limit = &server
	defer coding_server_limit = nil
	held: Body_Encoder
	testing.expect_value(t, body_encoder_init(&held, {coding = .Gzip}), nil)
	testing.expect_value(t, coding_limit_active(&server), 1)
	other: Body_Encoder
	testing.expect_value(t, body_encoder_init(&other, {coding = .Brotli}), Error(.Capacity))
	decoder: Body_Decoder
	testing.expect_value(t, body_decoder_init(&decoder, {coding = .Brotli}), Error(.Capacity))
	refused, refusal := coding_encode_smaller(.Gzip, text[:], runtime.heap_allocator())
	testing.expect(t, refused == nil)
	testing.expect_value(t, refusal, Error(.Capacity))
	body_encoder_destroy(&held)
	testing.expect_value(t, coding_limit_active(&server), 0)

	uncounted: Body_Decoder
	testing.expect_value(t, body_decoder_init(&uncounted, {coding = .Brotli, uncounted = true}), nil)
	testing.expect_value(t, coding_limit_active(&server), 0)
	body_decoder_destroy(&uncounted)
	coding_server_limit = nil
	testing.expect_value(t, body_decoder_init(&decoder, {coding = .Brotli}), nil)
	testing.expect_value(t, coding_limit_active(&server), 0)
	body_decoder_destroy(&decoder)
}

// An allocator that answers an allocation with no memory and no error.
coding_test_nil_allocator :: proc(
	_: rawptr,
	_: mem.Allocator_Mode,
	_, _: int,
	_: rawptr,
	_: int,
	_ := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	return nil, nil
}

// An allocation that gives no memory fails the init with .Out_Of_Memory, even
// when the allocator named no error, and leaves the coder zero.
@(test)
body_coder_init_reports_an_allocation_without_memory :: proc(t: ^testing.T) {
	allocator := mem.Allocator{coding_test_nil_allocator, nil}
	for coding in ([]Coding{.Gzip, .Brotli}) {
		e: Body_Encoder
		testing.expect_value(t, body_encoder_init(&e, {coding = coding, allocator = allocator}), mem.Allocator_Error.Out_Of_Memory)
		testing.expect(t, e == {})
		d: Body_Decoder
		testing.expect_value(t, body_decoder_init(&d, {coding = coding, allocator = allocator}), mem.Allocator_Error.Out_Of_Memory)
	}
}

// A second init of a live encoder or decoder is refused and keeps its state,
// which would otherwise leak; destroy makes it initializable again.
@(test)
body_codec_init_refuses_live_state :: proc(t: ^testing.T) {
	for coding in ([]Coding{.Gzip, .Brotli}) {
		e: Body_Encoder
		testing.expect(t, body_encoder_init(&e, {coding = coding}) == nil)
		live := e
		testing.expect_value(t, body_encoder_init(&e, {coding = .Gzip}), General_Error.Already_Initialized)
		testing.expect_value(t, body_encoder_init(&e, {coding = .Identity}), General_Error.Already_Initialized)
		testing.expectf(t, e == live, "%v: the live encoder is kept", coding)
		body_encoder_destroy(&e)
		testing.expect(t, body_encoder_init(&e, {coding = coding}) == nil)
		body_encoder_destroy(&e)
	}
	for coding in ([]Coding{.Identity, .Gzip, .Brotli}) {
		d: Body_Decoder
		testing.expect(t, body_decoder_init(&d, {coding = coding, brotli_window = compress_api.BROTLI_DECODER_WINDOW_MIN}) == nil)
		live := d
		testing.expect_value(t, body_decoder_init(&d, {coding = .Gzip}), General_Error.Already_Initialized)
		kept := d._initialized && d._coding == coding && d._gzip == live._gzip && d._brotli == live._brotli && raw_data(d._window) == raw_data(live._window)
		testing.expectf(t, kept, "%v: the live decoder is kept", coding)
		body_decoder_destroy(&d)
		testing.expect(t, body_decoder_init(&d, {coding = coding, brotli_window = compress_api.BROTLI_DECODER_WINDOW_MIN}) == nil)
		body_decoder_destroy(&d)
	}
}

// An encoder whose output passes max_output fails and takes no more input.
@(test)
body_encoder_fails_past_max_output :: proc(t: ^testing.T) {
	noise: [64 * 1024]u8
	state: u32 = 0x2545_f491
	for &b in noise {
		state ~= state << 13
		state ~= state >> 17
		state ~= state << 5
		b = u8(state)
	}
	sink: [512]u8
	for coding in ([]Coding{.Gzip, .Brotli}) {
		e: Body_Encoder
		testing.expect(t, body_encoder_init(&e, {coding = coding, max_output = 1024}) == nil)
		offset := 0
		for _ in 0 ..< 10_000 {
			if body_encoder_failure(&e) != nil do break
			if offset < len(noise) {
				offset += body_encoder_write(&e, noise[offset:])
			} else if body_encoder_finish(&e) == nil && body_encoder_pending(&e) == 0 {
				break
			}
			_ = body_encoder_pull(&e, sink[:])
		}
		// Passing max_output is a bound reached (docs/errors.md, row 7).
		testing.expectf(t, body_encoder_failure(&e) == .Capacity, "%v: %v", coding, body_encoder_failure(&e))
		testing.expect(t, !body_encoder_finished(&e))
		testing.expect_value(t, body_encoder_write(&e, noise[:16]), 0)
		testing.expect_value(t, body_encoder_finish(&e), .Capacity)
		body_encoder_destroy(&e)
	}
}

@(test)
body_decoder_init_checks_its_config :: proc(t: ^testing.T) {
	d: Body_Decoder
	testing.expect_value(t, body_decoder_init(&d, {coding = .Brotli, brotli_window = compress_api.BROTLI_DECODER_WINDOW_MIN - 1}), General_Error.Invalid_Config)
	testing.expect_value(t, body_decoder_init(&d, {coding = .Brotli, brotli_window = compress_api.BROTLI_DECODER_WINDOW_MAX + 1}), General_Error.Invalid_Config)
	unused: Coding_Limit
	testing.expect_value(t, body_decoder_init(&d, {coding = .Brotli, limit = &unused, uncounted = true}), General_Error.Invalid_Config)
	testing.expect_value(t, body_decoder_init(&d, {coding = .Brotli, max_table_bytes = -1}), General_Error.Invalid_Config)
	testing.expect(t, !d._initialized && d._gzip == nil && d._brotli == nil && d._window == nil)
	testing.expect_value(t, body_decoder_step(&d, nil, nil, true).err, Coding_Decode_Error.Invalid_State)

	for coding in ([]Coding{.Identity, .Gzip, .Brotli}) {
		testing.expect(t, body_decoder_init(&d, {coding = coding, brotli_window = compress_api.BROTLI_DECODER_WINDOW_MIN}) == nil)
		testing.expect_value(t, d._max_decoded, u64(BODY_DECODER_DEFAULT_LIMIT))
		testing.expect_value(t, d._max_table, BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES)
		body_decoder_destroy(&d)
		testing.expect(t, !d._initialized && d._gzip == nil && d._brotli == nil && d._window == nil)
		body_decoder_destroy(&d)
	}
}

// Identity copies through the smaller of the two limits and names it.
@(test)
body_decoder_identity_copies_within_its_limits :: proc(t: ^testing.T) {
	input := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	output: [8]u8
	d: Body_Decoder
	testing.expect(t, body_decoder_init(&d, {coding = .Identity, max_decoded_bytes = 6}) == nil)
	r := body_decoder_step(&d, input[:4], output[:], false)
	testing.expect(t, r.err == .None && r.consumed == 4 && r.produced == 4 && r.status == .Need_Input)
	r = body_decoder_step(&d, input[4:], output[4:5], false)
	testing.expect(t, r.err == .None && r.consumed == 1 && r.status == .Need_Output)
	r = body_decoder_step(&d, input[5:], output[5:], true)
	testing.expect(t, r.consumed == 1 && r.err == .Decoded_Limit)
	testing.expect_value(t, body_decoder_step(&d, input[6:], output[6:], true).err, Coding_Decode_Error.Decoded_Limit)
	testing.expect_value(t, output, [8]u8{1, 2, 3, 4, 5, 6, 0, 0})
	body_decoder_destroy(&d)

	testing.expect(t, body_decoder_init(&d, {coding = .Identity, max_encoded_bytes = 2}) == nil)
	testing.expect_value(t, body_decoder_step(&d, input[:], output[:], true).err, Coding_Decode_Error.Encoded_Limit)
	body_decoder_destroy(&d)

	testing.expect(t, body_decoder_init(&d, {coding = .Identity}) == nil)
	r = body_decoder_step(&d, input[:], output[:], true)
	testing.expect(t, r.err == .None && r.status == .Done && r.produced == 8)
	testing.expect_value(t, body_decoder_step(&d, input[:], input[2:], true).err, Coding_Decode_Error.Overlapping_Buffers)
	testing.expect_value(t, body_decoder_step(&d, input[:1], output[:], true).err, Coding_Decode_Error.Trailing_Data)
	body_decoder_destroy(&d)
}

// A negative limit is refused and leaves the decoder untouched; the gzip
// level's zero is the named default.
@(test)
body_decoder_refuses_negative_limits :: proc(t: ^testing.T) {
	d: Body_Decoder
	testing.expect_value(t, body_decoder_init(&d, {coding = .Gzip, max_encoded_bytes = -1}), General_Error.Invalid_Config)
	testing.expect_value(t, body_decoder_init(&d, {coding = .Identity, max_decoded_bytes = -1}), General_Error.Invalid_Config)
	testing.expect(t, !d._initialized)
	testing.expect_value(t, CODING_DEFAULT_GZIP_LEVEL, 6)
}

// Decodes all of input in one final step into a fresh buffer.
coding_decode_all :: proc(d: ^Body_Decoder, input: []u8, allocator: mem.Allocator) -> ([]u8, Coding_Decode_Result) {
	output := make([]u8, 1 << 16, allocator)
	consumed, produced := 0, 0
	result: Coding_Decode_Result
	for _ in 0 ..< 1 << 16 {
		result = body_decoder_step(d, input[consumed:], output[produced:], true, compress_api.DECODE_MAX_WORK)
		consumed += result.consumed
		produced += result.produced
		if result.err != .None || result.status == .Done {
			break
		}
	}
	return output[:produced], result
}

// A gzip body of several members decodes to their concatenation (RFC 1952
// section 2.2, section 1.4: a compliant decompressor accepts any conforming
// file); past BODY_DECODER_GZIP_MEMBERS it fails .Member_Limit, the limits
// count all members, and a byte that starts no member is .Trailing_Data.
@(test)
body_decoder_gzip_takes_several_members :: proc(t: ^testing.T) {
	allocator := runtime.heap_allocator()
	FIRST :: "the first member of a gzip body, "
	SECOND :: "and the second member of the same body."
	a, _ := coding_encode_smaller(.Gzip, transmute([]u8)string(FIRST + FIRST + FIRST), allocator)
	b, _ := coding_encode_smaller(.Gzip, transmute([]u8)string(SECOND + SECOND + SECOND), allocator)
	defer delete(a, allocator)
	defer delete(b, allocator)
	testing.expect(t, a != nil && b != nil)
	body := make([dynamic]u8, allocator)
	defer delete(body)
	append(&body, ..a)
	append(&body, ..b)

	d: Body_Decoder
	testing.expect(t, body_decoder_init(&d, {coding = .Gzip}) == nil)
	output, result := coding_decode_all(&d, body[:], allocator)
	testing.expect(t, result.err == .None && result.status == .Done, "two members decode")
	testing.expect_value(t, string(output), FIRST + FIRST + FIRST + SECOND + SECOND + SECOND)
	delete(output, allocator)
	body_decoder_destroy(&d)

	// The decoded limit counts both members.
	testing.expect(t, body_decoder_init(&d, {coding = .Gzip, max_decoded_bytes = i64(len(FIRST) * 3 + 1)}) == nil)
	output, result = coding_decode_all(&d, body[:], allocator)
	testing.expect_value(t, result.err, Coding_Decode_Error.Decoded_Limit)
	delete(output, allocator)
	body_decoder_destroy(&d)

	// A byte after the last member that starts no member.
	append(&body, 0x00)
	testing.expect(t, body_decoder_init(&d, {coding = .Gzip}) == nil)
	output, result = coding_decode_all(&d, body[:], allocator)
	testing.expect_value(t, result.err, Coding_Decode_Error.Trailing_Data)
	delete(output, allocator)
	body_decoder_destroy(&d)

	// The member ceiling, with empty members.
	empty := #load("../tests/testdata/compress/empty.gz")
	many := make([dynamic]u8, allocator)
	defer delete(many)
	for _ in 0 ..< BODY_DECODER_GZIP_MEMBERS {
		append(&many, ..empty)
	}
	testing.expect(t, body_decoder_init(&d, {coding = .Gzip}) == nil)
	output, result = coding_decode_all(&d, many[:], allocator)
	testing.expect(t, result.err == .None && result.status == .Done, "the ceiling's count of members decodes")
	delete(output, allocator)
	body_decoder_destroy(&d)
	append(&many, ..empty)
	testing.expect(t, body_decoder_init(&d, {coding = .Gzip}) == nil)
	output, result = coding_decode_all(&d, many[:], allocator)
	testing.expect_value(t, result.err, Coding_Decode_Error.Member_Limit)
	delete(output, allocator)
	body_decoder_destroy(&d)
}

// A brotli meta-block may declare 256 trees of each kind (RFC 7932 sections
// 7.3 and 9.2), and the reference encoder does on a few megabytes of mixed
// input: the default table bound takes such a stream, and a host that lowers
// max_table_bytes refuses it with .Memory_Limit before its tables are
// allocated.
@(test)
body_decoder_brotli_takes_the_most_trees :: proc(t: ^testing.T) {
	allocator := runtime.heap_allocator()
	trees := #load("../tests/testdata/compress/trees256.br")
	testing.expect_value(t, BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES, 2_856_960)

	d: Body_Decoder
	testing.expect(t, body_decoder_init(&d, {coding = .Brotli}) == nil)
	output, result := coding_decode_all(&d, trees, allocator)
	testing.expect(t, result.err == .None && result.status == .Done, "the stream of 256 trees of each kind decodes")
	testing.expect_value(t, string(output), "t")
	delete(output, allocator)
	body_decoder_destroy(&d)

	testing.expect(t, body_decoder_init(&d, {coding = .Brotli, max_table_bytes = 512 << 10}) == nil)
	output, result = coding_decode_all(&d, trees, allocator)
	testing.expect_value(t, result.err, Coding_Decode_Error.Memory_Limit)
	testing.expect_value(t, len(output), 0)
	delete(output, allocator)
	body_decoder_destroy(&d)
}

// A brotli stream may declare any window up to WBITS 24 (RFC 7932 section
// 9.1), and a compliant decoder takes it (section 1.4): the largest history
// decodes the lgwin 24 vectors. The default history is the largest whose
// decoder fits CODING_MAX_CALL_BYTES, 23 bits: it decodes the reference
// encoder's 22-bit default and refuses 24 bits, which took 19,673,168 bytes
// per decoder. The decoder allocates only what the stream declares, and a
// stream declaring more than brotli_window fails with .Invalid_Config before
// anything is allocated.
@(test)
body_decoder_brotli_takes_the_largest_window :: proc(t: ^testing.T) {
	allocator := runtime.heap_allocator()
	text := #load("../tests/testdata/compress/brotli/text.bin")
	wide := #load("../tests/testdata/compress/brotli/text.q5.w24.br")
	usual := #load("../tests/testdata/compress/brotli/text.q5.w22.br")
	narrow := #load("../tests/testdata/compress/brotli/text.q5.w16.br")
	testing.expect_value(t, BODY_DECODER_MAX_BROTLI_WINDOW, compress_api.BROTLI_DECODER_WINDOW_MAX)
	testing.expect_value(t, BODY_DECODER_DEFAULT_BROTLI_WINDOW, 1 << 23 - 16)
	heaviest := BODY_DECODER_DEFAULT_BROTLI_WINDOW + BODY_DECODER_DEFAULT_BROTLI_TABLE_BYTES + size_of(compress_api.Brotli_Decoder)
	testing.expectf(t, heaviest <= CODING_MAX_CALL_BYTES, "a default decoder takes at most the call cap (%d)", heaviest)

	d: Body_Decoder
	testing.expect(t, body_decoder_init(&d, {coding = .Brotli}) == nil)
	output, result := coding_decode_all(&d, wide, allocator)
	testing.expect_value(t, result.err, Coding_Decode_Error.Invalid_Config)
	testing.expect(t, d._window == nil, "the default refuses lgwin 24 before allocating it")
	delete(output, allocator)
	body_decoder_destroy(&d)

	testing.expect(t, body_decoder_init(&d, {coding = .Brotli}) == nil)
	output, result = coding_decode_all(&d, usual, allocator)
	testing.expect(t, result.err == .None && string(output) == string(text), "the default decodes lgwin 22")
	testing.expect_value(t, len(d._window), 1 << 22 - 16)
	delete(output, allocator)
	body_decoder_destroy(&d)

	testing.expect(t, body_decoder_init(&d, {coding = .Brotli, brotli_window = BODY_DECODER_MAX_BROTLI_WINDOW}) == nil)
	testing.expect(t, d._window == nil, "no history before the stream's first byte")
	output, result = coding_decode_all(&d, wide, allocator)
	testing.expect(t, result.err == .None && result.status == .Done, "the lgwin 24 stream decodes")
	testing.expect(t, string(output) == string(text), "the lgwin 24 stream decodes to its input")
	testing.expect_value(t, len(d._window), 1 << 24 - 16)
	delete(output, allocator)
	body_decoder_destroy(&d)

	testing.expect(t, body_decoder_init(&d, {coding = .Brotli}) == nil)
	output, result = coding_decode_all(&d, narrow, allocator)
	testing.expect(t, result.err == .None && string(output) == string(text), "the lgwin 16 stream decodes")
	testing.expect_value(t, len(d._window), 1 << 16 - 16)
	delete(output, allocator)
	body_decoder_destroy(&d)

	testing.expect(t, body_decoder_init(&d, {coding = .Brotli, brotli_window = 1 << 22 - 16}) == nil)
	output, result = coding_decode_all(&d, wide, allocator)
	testing.expect_value(t, result.err, Coding_Decode_Error.Invalid_Config)
	testing.expect(t, d._window == nil, "nothing allocated for a window above the ceiling")
	testing.expect_value(t, body_decoder_step(&d, wide, output, true).err, Coding_Decode_Error.Invalid_Config)
	delete(output, allocator)
	body_decoder_destroy(&d)

	// Without input the decoder waits, and an empty final body is the
	// stream's own error.
	testing.expect(t, body_decoder_init(&d, {coding = .Brotli}) == nil)
	scratch: [16]u8
	testing.expect_value(t, body_decoder_step(&d, nil, scratch[:], false).status, Coding_Decode_Status.Need_Input)
	testing.expect(t, d._window == nil)
	testing.expect_value(t, body_decoder_step(&d, nil, scratch[:], true).err, Coding_Decode_Error.Truncated)
	body_decoder_destroy(&d)
}
