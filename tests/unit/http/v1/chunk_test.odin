package v1

import http "shared:async/http"
import "core:mem"
import "core:strings"
import "core:testing"
import "core:fmt"

@(test)
chunk_extensions_remain_strict :: proc(t: ^testing.T) {
	// chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
	// (RFC 9112 section 7.1.1); unknown extensions are ignored.
	for valid in ([]string{"0", "ff", "a;name=value", "A;name=\"quoted value\"", "5 ; one ; two ; three;four;five", "6; hello=\"cool world\"", "5\t;\ta"}) {
		_, e := chunk_size_decode(valid)
		testing.expectf(t, e == nil, "%q: %v", valid, e)
	}

	// The RFC bounds the size, not its digits: leading zeros are any number.
	for sample in ([]struct {
			line: string,
			size: u64,
		}{{"0000000000000000000000000001", 1}, {"00000000000000000000ff", 255}, {"0000000000000000000000", 0}}) {
		size, e := chunk_size_decode(sample.line)
		testing.expectf(t, e == nil && size == sample.size, "%q: %d %v", sample.line, size, e)
	}

	for invalid in ([]string{"", "-1", "10000000000000000", "a;", "a;bad=\"unterminated", "a;name=bad value"}) {
		_, e := chunk_size_decode(invalid)
		testing.expect_value(t, e, .Invalid_Chunk)
	}
}

// Chunk size lines, the last chunk and trailers decode back through the chunk
// decoder.
@(test)
chunk_encode_round_trips_through_the_decoder :: proc(t: ^testing.T) {
	wire: [256]u8
	n := 0
	for piece in ([]string{"hello", ", ", "chunked world"}) {
		size, error := chunk_size_encode(wire[n:], u64(len(piece)))
		testing.expect_value(t, error, nil)
		n += size
		n += copy(wire[n:], piece)
		n += copy(wire[n:], "\r\n")
	}
	trailers := []http.Header{{"X-Checksum", "abc"}, {"X-Count", "3"}}
	last, error := chunk_last_encode(wire[n:], trailers)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, last, chunk_last_size(trailers))
	n += last
	testing.expect_value(
		t,
		string(wire[:n]),
		"5\r\nhello\r\n2\r\n, \r\nd\r\nchunked world\r\n0\r\nX-Checksum: abc\r\nX-Count: 3\r\n\r\n",
	)

	decoder: Chunk_Decoder
	testing.expect_value(t, chunk_decoder_init(&decoder, 1024), nil)
	body: [64]u8
	consumed, written, done, failure := chunk_decoder_feed(&decoder, wire[:n], body[:])
	testing.expect_value(t, failure, nil)
	testing.expect(t, done)
	testing.expect_value(t, consumed, n)
	testing.expect_value(t, string(body[:written]), "hello, chunked world")

	plain, plain_error := chunk_last_encode(wire[:])
	testing.expect_value(t, plain_error, nil)
	testing.expect_value(t, string(wire[:plain]), "0\r\n\r\n")

	size, sized := chunk_size_encode(wire[:], max(u64))
	testing.expect_value(t, sized, nil)
	testing.expect_value(t, size, CHUNK_SIZE_LINE_MAX)
	testing.expect_value(t, string(wire[:size]), "ffffffffffffffff\r\n")
	_, zero := chunk_size_encode(wire[:], 0)
	testing.expect_value(t, zero, http.HTTP_Error.Invalid_Config)
	_, short := chunk_size_encode(wire[:2], 0x100)
	testing.expect_value(t, short, http.HTTP_Error.Destination_Undersized)
	_, short_last := chunk_last_encode(wire[:4])
	testing.expect_value(t, short_last, http.HTTP_Error.Destination_Undersized)
}

// An obs-fold in the trailer section continues the previous field's value
// (RFC 9112 section 5.2), as the response head decoder reads one, so a client
// keeps a response whose trailers an old server or intermediary folded.
@(test)
chunk_trailer_obs_fold_continues_the_previous_value :: proc(t: ^testing.T) {
	for wire in ([]string {
			"0\r\nX-Checksum: abc\r\n def\r\n\r\n",
			"0\r\nX-A: a\r\n\tb\r\n  c\r\nX-B: d\r\n\r\n",
		}) {
		decoder: Chunk_Decoder
		testing.expect_value(t, chunk_decoder_init(&decoder, 1024), nil)
		body: [8]u8
		consumed, _, done, failure := chunk_decoder_feed(&decoder, transmute([]u8)wire, body[:])
		testing.expectf(t, failure == nil && done && consumed == len(wire), "%q: %v", wire, failure)
	}
}

// Request trailers are checked as headers, and the fields that frame, route
// or authenticate a message are refused as reserved, within the decoder's
// bounds.
@(test)
request_trailers_validate_refuses_what_the_decoder_would :: proc(t: ^testing.T) {
	testing.expect_value(t, request_trailers_validate(nil), nil)
	testing.expect_value(t, request_trailers_validate({{"X-Checksum", "abc"}}), nil)
	testing.expect_value(t, request_trailers_validate({{"Bad Name", "x"}}), http.HTTP_Error.Invalid_Header)
	testing.expect_value(t, request_trailers_validate({{"X-A", "line\r\nbreak"}}), http.HTTP_Error.Invalid_Header)
	for name in ([]string{"Content-Length", "transfer-encoding", "Host", "Connection", "Trailer", "Authorization", "Proxy-Authorization", "TE", "Cache-Control"}) {
		testing.expectf(t, request_trailers_validate({{name, "1"}}) == .Reserved_Header, "%s accepted", name)
	}
	many := make([]http.Header, CHUNK_TRAILER_COUNT_LIMIT + 1, context.temp_allocator)
	for &field in many {
		field = {"X-A", "b"}
	}
	testing.expect_value(t, request_trailers_validate(many[:CHUNK_TRAILER_COUNT_LIMIT]), nil)
	testing.expect_value(t, request_trailers_validate(many), http.HTTP_Error.Header_Limit)
	// A field line of CHUNK_LINE_LIMIT bytes fits, one byte more does not.
	line := strings.repeat("v", CHUNK_LINE_LIMIT - len("X-N: \r\n"), context.temp_allocator)
	testing.expect_value(t, request_trailers_validate({{"X-N", line}}), nil)
	testing.expect_value(t, request_trailers_validate({{"X-NN", line}}), http.HTTP_Error.Header_Oversized)
	dst: [64]u8
	_, refused := chunk_last_encode(dst[:], {{"Host", "x"}})
	testing.expect_value(t, refused, http.HTTP_Error.Reserved_Header)

	// The largest section the encoder accepts, the decoder accepts too: seven
	// full lines and one two bytes shorter fill CHUNK_TRAILER_LIMIT with the
	// closing CRLF; one byte more is refused.
	trailers := make([]http.Header, 8, context.temp_allocator)
	for &field in trailers {
		field = {"X-N", line}
	}
	trailers[7].value = line[2:]
	testing.expect_value(t, request_trailers_validate(trailers), nil)
	over := make([]http.Header, 8, context.temp_allocator)
	copy(over, trailers)
	over[7].value = line[1:]
	testing.expect_value(t, request_trailers_validate(over), http.HTTP_Error.Header_Oversized)
	wire := make([]u8, chunk_last_size(trailers), context.temp_allocator)
	n, encoded := chunk_last_encode(wire, trailers)
	testing.expect_value(t, encoded, nil)
	decoder: Chunk_Decoder
	_ = chunk_decoder_init(&decoder, 16)
	body: [1]u8
	consumed, _, done, failure := chunk_decoder_feed(&decoder, wire[:n], body[:])
	testing.expect_value(t, failure, nil)
	testing.expect(t, done)
	testing.expect_value(t, consumed, n)
}

@(test)
chunk_stream_every_partition_and_output_backpressure :: proc(t: ^testing.T) {
	wire := transmute([]u8)string("3;name=\"a,b\"\r\nabc\r\n2\r\nde\r\n0\r\nX-Checksum: test\r\n\r\nNEXT")

	for split in 0 ..= len(wire) - 4 {
		state: Chunk_Decoder
		assert(chunk_decoder_init(&state, 5) == nil)
		body: [5]u8
		at, out := 0, 0
		done := false

		for fragment in ([][2]int{{0, split}, {split, len(wire)}}) {
			start := fragment[0]

			for start < fragment[1] && !done {
				n, w, finished, e := chunk_decoder_feed(
					&state,
					wire[start:fragment[1]],
					body[out:min(out + 1, len(body))],
				)
				testing.expect_value(t, e, nil)
				assert(n + w > 0 || finished)
				start += n
				at += n
				out += w
				done = finished
			}
		}

		testing.expect(t, done)
		testing.expect_value(t, string(body[:]), "abcde")
		testing.expect_value(t, string(wire[at:]), "NEXT")
		testing.expect_value(t, chunk_decoder_finish(&state), nil)
	}

	old := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	state: Chunk_Decoder
	chunk_decoder_init(&state, 5)
	body: [5]u8
	n, w, done, e := chunk_decoder_feed(&state, wire, body[:])
	context = old
	testing.expect(t, e == nil && done && n == len(wire) - 4 && w == 5)
}

@(test)
chunk_stream_invalid_eof_and_sticky_error :: proc(t: ^testing.T) {
	for sample in ([]struct {
			wire: string,
			kind: http.HTTP_Error,
		} {
			{"z\r\n", .Invalid_Chunk},
			{"1\na\r\n0\r\n\r\n", .Invalid_Chunk},
			{"1\r\naXX", .Invalid_Chunk},
			{"1;=x\r\n", .Invalid_Chunk},
			{"10000000000000000\r\n", .Invalid_Chunk},
			{"6\r\n", .Body_Oversized},
			{"3\r\nabc\r\n3\r\n", .Body_Oversized},
			{"0\r\nContent-Length: 1\r\n\r\n", .Invalid_Trailer},
			{"0\r\nCookie: spoof\r\n\r\n", .Invalid_Trailer},
			// Whitespace on the first line of the section folds no field.
			{"0\r\n folded\r\n\r\n", .Invalid_Trailer},
			// A folded line is value octets.
			{"0\r\nX: a\r\n \x7fb\r\n\r\n", .Invalid_Trailer},
			// A trailer line is a field line (RFC 9112 section 7.1.2): one
			// without a colon, or a value with DEL or NUL, is refused.
			{"0\r\nbadtrailer\r\n\r\n", .Invalid_Trailer},
			{"0\r\nX: abc\x7fxyz\r\n\r\n", .Invalid_Trailer},
			{"0\r\nX: a\x00b\r\n\r\n", .Invalid_Trailer},
			// A chunk line, data and the last line end in CRLF, never in a
			// lone CR or LF (RFC 9112 section 7.1).
			{"1\r\r\na\r\n", .Invalid_Chunk},
			{"1\r\na\n0\r\n\r\n", .Invalid_Chunk},
			{"1\r\na\r0\r\n\r\n", .Invalid_Chunk},
			{"1;\na\r\n", .Invalid_Chunk},
			{"1;a\rb\r\n", .Invalid_Chunk},
			{"1;a=\"b\rc\"\r\n", .Invalid_Chunk},
			{"0\r\n\n", .Invalid_Chunk},
			{"0\r\nX: y\n\r\n", .Invalid_Chunk},
		}) {
		state: Chunk_Decoder
		chunk_decoder_init(&state, 5)
		body: [5]u8
		_, _, _, e := chunk_decoder_feed(&state, transmute([]u8)sample.wire, body[:])
		testing.expect_value(t, e, sample.kind)
		_, _, _, again := chunk_decoder_feed(&state, []u8{1}, body[:])
		testing.expect_value(t, again, sample.kind)
	}

	for wire in ([]string{"", "1", "1\r", "1\r\n", "1\r\na", "1\r\na\r", "1\r\na\r\n", "0\r\n", "0\r\nX: value\r\n"}) {
		state: Chunk_Decoder
		chunk_decoder_init(&state, 5)
		body: [5]u8
		_, _, _, e := chunk_decoder_feed(&state, transmute([]u8)wire, body[:])
		testing.expect_value(t, e, nil)
		testing.expect_value(t, chunk_decoder_finish(&state), .Unexpected_EOF)
	}
}

@(test)
chunk_stream_exact_limits_and_framed_opt_in :: proc(t: ^testing.T) {
	for sample in ([]struct {
			wire: string,
			kind: http.HTTP_Error,
		} {
			{fmt.tprintf("0;x=%s\r\n\r\n", strings.repeat("x", CHUNK_LINE_LIMIT - 6, context.temp_allocator)), .None},
			{
				fmt.tprintf("0;x=%s\r\n\r\n", strings.repeat("x", CHUNK_LINE_LIMIT - 5, context.temp_allocator)),
				.Header_Oversized,
			},
			{
				fmt.tprintf(
					"0\r\n%s\r\n",
					strings.repeat("X: y\r\n", CHUNK_TRAILER_COUNT_LIMIT, context.temp_allocator),
				),
				.None,
			},
			{
				fmt.tprintf(
					"0\r\n%s\r\n",
					strings.repeat("X: y\r\n", CHUNK_TRAILER_COUNT_LIMIT + 1, context.temp_allocator),
				),
				.Header_Limit,
			},
			{
				fmt.tprintf("%s0\r\n\r\n", strings.repeat("1\r\na\r\n", CHUNK_COUNT_LIMIT, context.temp_allocator)),
				.None,
			},
			{
				fmt.tprintf(
					"%s0\r\n\r\n",
					strings.repeat("1\r\na\r\n", CHUNK_TINY_LIMIT + 1, context.temp_allocator),
				),
				.Header_Limit,
			},
		}) {
		state: Chunk_Decoder
		chunk_decoder_init(&state, CHUNK_TINY_LIMIT + 1)
		body: [CHUNK_TINY_LIMIT + 1]u8
		_, _, done, e := chunk_decoder_feed(&state, transmute([]u8)sample.wire, body[:])
		testing.expect_value(t, e, sample.kind)
		if e == nil {
			testing.expect(t, done)
		}
	}

	for sample in ([]struct {
			fields: string,
			status: http.HTTP_Status,
		} {
			{"Transfer-Encoding: chunked\r\n", .None},
			{"Transfer-Encoding: Chunked\r\n", .None},
			{"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", .Bad_Request},
			{"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", .Bad_Request},
			{"Transfer-Encoding: gzip, chunked\r\n", .Not_Implemented},
			{"Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n", .None},
			{"Transfer-Encoding: chunked\r\nExpect: 100-continue, other\r\n", .Expectation_Failed},
		}) {
		headers: [128]http.Header
		wire := fmt.tprintf("POST / HTTP/1.1\r\nHost: localhost\r\n%s\r\n", sample.fields)
		head, status := request_head_decode_framed(wire, headers[:])
		testing.expect_value(t, status, sample.status)
		if status == .None {
			testing.expect(t, head.chunked && !head.has_content_length)
			_, old := request_head_decode(wire, headers[:])
			testing.expect_value(t, old, .Not_Implemented)
		}
	}
}

@(test)
chunk_stream_aggregate_metadata_and_trailer_caps :: proc(t: ^testing.T) {
	// 64 octets of content earn four octets of framing over the base
	// allowance. The trailer section, here the last CRLF, has a bound of its
	// own and is not framing.
	for extra in ([]int{0, 5}) {
		full_line := fmt.tprintf("1;x=%s\r\na\r\n", strings.repeat("x", 1016, context.temp_allocator))
		wire := fmt.tprintf(
			"%s1;x=%s\r\na\r\n0\r\n\r\n",
			strings.repeat(full_line, 63, context.temp_allocator),
			strings.repeat("x", 1013 + extra, context.temp_allocator),
		)
		state: Chunk_Decoder
		chunk_decoder_init(&state, 64)
		body: [64]u8
		_, _, done, e := chunk_decoder_feed(&state, transmute([]u8)wire, body[:])
		testing.expect_value(t, e, http.HTTP_Error.None if extra == 0 else .Header_Oversized)
		testing.expect_value(t, done, extra == 0)
		trailer := fmt.tprintf("X: %s\r\n", strings.repeat("y", 1019, context.temp_allocator))
		trailers := fmt.tprintf(
			"0\r\n%sX: %s\r\n\r\n",
			strings.repeat(trailer, 7, context.temp_allocator),
			strings.repeat("y", 1017 + extra, context.temp_allocator),
		)
		chunk_decoder_init(&state, 0)
		_, _, done, e = chunk_decoder_feed(&state, transmute([]u8)trailers, nil)
		testing.expect_value(t, e, http.HTTP_Error.None if extra == 0 else .Header_Oversized)
		testing.expect_value(t, done, extra == 0)
	}
}

// The trailer section follows the bounds the decoder was given (the head's,
// in a server or client): a field line may be as long as the section, and
// breaking a bound marks trailers_oversized, which a server answers 431.
@(test)
chunk_trailer_bounds_follow_the_configuration :: proc(t: ^testing.T) {
	long := fmt.tprintf("0\r\nX-Long: %s\r\nX-B: 1\r\n\r\n", strings.repeat("v", 20000, context.temp_allocator))
	state: Chunk_Decoder
	testing.expect_value(t, chunk_decoder_init(&state, 0, 32 * 1024, 64), nil)
	_, _, done, e := chunk_decoder_feed(&state, transmute([]u8)long, nil)
	testing.expect(t, done && e == nil, "a 20 KB trailer line within a 32 KiB bound")

	chunk_decoder_init(&state, 0)
	_, _, done, e = chunk_decoder_feed(&state, transmute([]u8)long, nil)
	testing.expect(t, !done && e == .Header_Oversized && state.trailers_oversized)

	many := fmt.tprintf("0\r\n%s\r\n", strings.repeat("A: b\r\n", 3, context.temp_allocator))
	chunk_decoder_init(&state, 0, CHUNK_TRAILER_LIMIT, 2)
	_, _, done, e = chunk_decoder_feed(&state, transmute([]u8)many, nil)
	testing.expect(t, !done && e == .Header_Limit && state.trailers_oversized)
	chunk_decoder_init(&state, 0, CHUNK_TRAILER_LIMIT, 3)
	_, _, done, e = chunk_decoder_feed(&state, transmute([]u8)many, nil)
	testing.expect(t, done && e == nil)

	// Fed one octet at a time, as a trickling peer sends it.
	chunk_decoder_init(&state, 0)
	wire := "0\r\nX-A: 1\r\nx-b:\t two \r\n\r\n"
	for i in 0 ..< len(wire) {
		consumed: int
		consumed, _, done, e = chunk_decoder_feed(&state, transmute([]u8)wire[i:i + 1], nil)
		testing.expect(t, consumed == 1 && e == nil)
	}
	testing.expect(t, done)

	for bad in ([]string{"0\r\nNo-Colon\r\n\r\n", "0\r\n: v\r\n\r\n", "0\r\nA b: v\r\n\r\n", "0\r\nA: v\x01\r\n\r\n", "0\r\nA: v\n\r\n", "0\r\nContent-Length: 1\r\n\r\n"}) {
		chunk_decoder_init(&state, 0)
		_, _, done, e = chunk_decoder_feed(&state, transmute([]u8)bad, nil)
		testing.expectf(t, !done && e != nil && !state.trailers_oversized, "%q: %v", bad, e)
	}
	for limits in ([][2]int{{0, 1}, {1, 0}, {http.MAX_RECEIVED_HEADER_SIZE + 1, 1}, {1, http.MAX_RECEIVED_HEADERS + 1}}) {
		testing.expect_value(t, chunk_decoder_init(&state, 0, limits[0], limits[1]), http.HTTP_Error.Invalid_Config)
	}
}

// One-octet chunks a body may be cut into: the base allowance and what the
// octets they carry earn.
@(private = "file")
CHUNK_TINY_LIMIT :: CHUNK_COUNT_LIMIT + CHUNK_COUNT_LIMIT / CHUNK_FAIR_SIZE

// A body within its size limit is not refused for the number of ordinary
// chunks it arrives in.
@(test)
chunk_count_scales_with_the_body :: proc(t: ^testing.T) {
	state: Chunk_Decoder
	chunk_decoder_init(&state, 8 << 20)
	wire: [1024 + 7]u8
	copy(wire[:], "400\r\n")
	copy(wire[5 + 1024:], "\r\n")
	body: [1024]u8

	for index in 0 ..< 8192 {
		consumed, written, done, e := chunk_decoder_feed(&state, wire[:], body[:])

		if !testing.expectf(t, e == nil && consumed == len(wire) && written == 1024 && !done, "chunk %d: %v", index, e) {
			return
		}
	}

	_, _, done, e := chunk_decoder_feed(&state, transmute([]u8)string("0\r\n\r\n"), body[:])
	testing.expect(t, e == nil && done)
}

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(test)
chunk_decoder_survives_mutated_bodies :: proc(t: ^testing.T) {
	state := u64(0xd1b54a32d192ed03)
	seeds := [?]string {
		"5\r\nhello\r\n0\r\n\r\n",
		"3;ext=1\r\nabc\r\n4\r\nwxyz\r\n0\r\nTrailer-A: b\r\n\r\n",
		"a\r\n0123456789\r\n0\r\n\r\nGET / HTTP/1.1\r\n",
		"1\r\nx\r\n1\r\ny\r\n1\r\nz\r\n0\r\n\r\n",
		"0\r\n\r\n",
	}
	storage: [256]u8
	output: [64]u8
	finished := 0

	for round in 0 ..< FUZZ_ROUNDS {
		wire := fuzz_mutate(&state, seeds[round % len(seeds)], storage[:])
		decoder: Chunk_Decoder
		limit := u64(1 + fuzz_next(&state) % 48)
		testing.expect_value(t, chunk_decoder_init(&decoder, limit), nil)

		// Feed in random fragments with a destination of random size.
		at, written := 0, 0
		for step in 0 ..< 512 {
			fragment := min(len(wire) - at, 1 + int(fuzz_next(&state) % 12))
			room := min(len(output) - written, int(fuzz_next(&state) % 8))
			consumed, count, done, err := chunk_decoder_feed(&decoder, wire[at:at + fragment], output[written:written + room])

			testing.expect(t, consumed >= 0 && consumed <= fragment, "consumed outside the fragment")
			testing.expect(t, count >= 0 && count <= room, "wrote outside the destination")
			at += consumed
			written += count

			if err != nil {
				break
			}
			if done {
				finished += 1
				testing.expect(t, u64(written) <= limit, "decoded more than the body limit")
				break
			}
			if consumed == 0 && count == 0 && (room > 0 || fragment == 0) {
				break
			}
			if at >= len(wire) && fragment == 0 {
				break
			}
		}

		testing.expect(t, u64(written) <= limit, "decoded more than the body limit")
	}

	testing.expectf(t, finished > FUZZ_ROUNDS / 20, "too few mutated bodies finished: %d", finished)
}

// Trailer values go out without the SP and HTAB at either end (RFC 9110
// section 5.5), and chunk_last_size counts what is written.
@(test)
chunk_last_encode_trims_padded_trailer_values :: proc(t: ^testing.T) {
	wire: [128]u8
	trailers := []http.Header{{"X-Checksum", " abc\t"}, {"X-Empty", " \t "}}
	n, error := chunk_last_encode(wire[:], trailers)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, n, chunk_last_size(trailers))
	testing.expect_value(t, string(wire[:n]), "0\r\nX-Checksum: abc\r\nX-Empty: \r\n\r\n")
	_, fits := chunk_last_encode(wire[:n], trailers)
	testing.expect_value(t, fits, nil)
	testing.expect_value(t, request_trailers_validate({{"X", " a\x00 "}}), http.HTTP_Error.Invalid_Header)
}
