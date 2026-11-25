package v1

import http "shared:async/http"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:testing"

@(test)
chunk_stream_every_partition_and_output_backpressure :: proc(t: ^testing.T) {
	wire := transmute([]u8)string("3;name=\"a,b\"\r\nabc\r\n2\r\nde\r\n0\r\nX-Checksum: test\r\n\r\nNEXT")

	for split in 0 ..= len(wire) - 4 {
		state: Chunk_Decoder
		assert(chunk_decoder_init(&state, 5).kind == .None)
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
				testing.expect_value(t, e.kind, .None)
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
		testing.expect_value(t, chunk_decoder_finish(&state).kind, .None)
	}

	old := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	state: Chunk_Decoder
	chunk_decoder_init(&state, 5)
	body: [5]u8
	n, w, done, e := chunk_decoder_feed(&state, wire, body[:])
	context = old
	testing.expect(t, e.kind == .None && done && n == len(wire) - 4 && w == 5)
}

@(test)
chunk_stream_invalid_eof_and_sticky_error :: proc(t: ^testing.T) {
	for sample in ([]struct {
			wire: string,
			kind: http.Error_Kind,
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
			{"0\r\n folded\r\n\r\n", .Invalid_Trailer},
		}) {
		state: Chunk_Decoder
		chunk_decoder_init(&state, 5)
		body: [5]u8
		_, _, _, e := chunk_decoder_feed(&state, transmute([]u8)sample.wire, body[:])
		testing.expect_value(t, e.kind, sample.kind)
		_, _, _, again := chunk_decoder_feed(&state, []u8{1}, body[:])
		testing.expect_value(t, again.kind, sample.kind)
	}

	for wire in ([]string{"", "1", "1\r", "1\r\n", "1\r\na", "1\r\na\r", "1\r\na\r\n", "0\r\n", "0\r\nX: value\r\n"}) {
		state: Chunk_Decoder
		chunk_decoder_init(&state, 5)
		body: [5]u8
		_, _, _, e := chunk_decoder_feed(&state, transmute([]u8)wire, body[:])
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, chunk_decoder_finish(&state).kind, .Unexpected_EOF)
	}
}

@(test)
chunk_stream_exact_limits_and_framed_opt_in :: proc(t: ^testing.T) {
	for sample in ([]struct {
			wire: string,
			kind: http.Error_Kind,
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
		testing.expect_value(t, e.kind, sample.kind)
		if e.kind == .None {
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
	// 64 octets of content earn four octets of framing over the base allowance.
	for extra in ([]int{0, 5}) {
		full_line := fmt.tprintf("1;x=%s\r\na\r\n", strings.repeat("x", 1016, context.temp_allocator))
		wire := fmt.tprintf(
			"%s1;x=%s\r\na\r\n0\r\n\r\n",
			strings.repeat(full_line, 63, context.temp_allocator),
			strings.repeat("x", 1011 + extra, context.temp_allocator),
		)
		state: Chunk_Decoder
		chunk_decoder_init(&state, 64)
		body: [64]u8
		_, _, done, e := chunk_decoder_feed(&state, transmute([]u8)wire, body[:])
		testing.expect_value(t, e.kind, .None if extra == 0 else .Header_Oversized)
		testing.expect_value(t, done, extra == 0)
		trailer := fmt.tprintf("X: %s\r\n", strings.repeat("y", 1019, context.temp_allocator))
		trailers := fmt.tprintf(
			"0\r\n%sX: %s\r\n\r\n",
			strings.repeat(trailer, 7, context.temp_allocator),
			strings.repeat("y", 1017 + extra, context.temp_allocator),
		)
		chunk_decoder_init(&state, 0)
		_, _, done, e = chunk_decoder_feed(&state, transmute([]u8)trailers, nil)
		testing.expect_value(t, e.kind, .None if extra == 0 else .Header_Oversized)
		testing.expect_value(t, done, extra == 0)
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

		if !testing.expectf(t, e.kind == .None && consumed == len(wire) && written == 1024 && !done, "chunk %d: %v", index, e) {
			return
		}
	}

	_, _, done, e := chunk_decoder_feed(&state, transmute([]u8)string("0\r\n\r\n"), body[:])
	testing.expect(t, e.kind == .None && done)
}
