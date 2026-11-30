package v1

import http "shared:async/http"
import "core:strings"
import "core:testing"

// A chunked request head carries Transfer-Encoding: chunked in place of
// Content-Length; a method without a body and a buffered body are refused.
@(test)
request_encode_chunked_writes_transfer_encoding :: proc(t: ^testing.T) {
	request := http.Request {
		method  = .POST,
		url     = "http://example.test/up",
		headers = {{"X-A", "b"}},
	}
	dst: [512]u8
	n, error := request_encode_chunked(dst[:], request, .Keep_Alive, {})
	testing.expect_value(t, error.kind, http.Error_Kind.None)
	testing.expect_value(
		t,
		string(dst[:n]),
		"POST /up HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nAccept-Encoding: identity\r\n" +
		"Transfer-Encoding: chunked\r\nX-A: b\r\n\r\n",
	)

	// The size it reports to a short destination is the head's exact size.
	_, short := request_encode_chunked(dst[:n - 1], request, .Keep_Alive, {})
	testing.expect_value(t, short.kind, http.Error_Kind.Destination_Undersized)

	get := http.Request {
		method = .GET,
		url    = "http://example.test/",
	}
	_, refused := request_encode_chunked(dst[:], get, .Keep_Alive, {})
	testing.expect_value(t, refused.kind, http.Error_Kind.Invalid_Method)

	buffered := request
	buffered.body = {1}
	_, refused = request_encode_chunked(dst[:], buffered, .Keep_Alive, {})
	testing.expect_value(t, refused.kind, http.Error_Kind.Invalid_Content_Length)

	reserved := request
	reserved.headers = {{"Transfer-Encoding", "chunked"}}
	_, refused = request_encode_chunked(dst[:], reserved, .Keep_Alive, {})
	testing.expect_value(t, refused.kind, http.Error_Kind.Reserved_Header)

	// The head over MAX_HEADER_SIZE is refused once Transfer-Encoding is
	// counted: 121 bytes around the value with Content-Length: 0, 9 more with
	// Transfer-Encoding: chunked.
	long := request
	long.headers = {{"X-Long", strings.repeat("v", http.MAX_HEADER_SIZE - 125, context.temp_allocator)}}
	big := make([]u8, http.MAX_HEADER_SIZE + 64, context.temp_allocator)
	_, fixed := request_encode_profile(big, long, .Keep_Alive, {}, 0)
	_, oversized := request_encode_chunked(big, long, .Keep_Alive, {})
	testing.expect_value(t, fixed.kind, http.Error_Kind.None)
	testing.expect_value(t, oversized.kind, http.Error_Kind.Header_Oversized)
}

// Chunk size lines, the last chunk and trailers decode back through the chunk
// decoder.
@(test)
chunk_encode_round_trips_through_the_decoder :: proc(t: ^testing.T) {
	wire: [256]u8
	n := 0
	for piece in ([]string{"hello", ", ", "chunked world"}) {
		size, error := chunk_size_encode(wire[n:], u64(len(piece)))
		testing.expect_value(t, error.kind, http.Error_Kind.None)
		n += size
		n += copy(wire[n:], piece)
		n += copy(wire[n:], "\r\n")
	}
	trailers := []http.Header{{"X-Checksum", "abc"}, {"X-Count", "3"}}
	last, error := chunk_last_encode(wire[n:], trailers)
	testing.expect_value(t, error.kind, http.Error_Kind.None)
	testing.expect_value(t, last, chunk_last_size(trailers))
	n += last
	testing.expect_value(
		t,
		string(wire[:n]),
		"5\r\nhello\r\n2\r\n, \r\nd\r\nchunked world\r\n0\r\nX-Checksum: abc\r\nX-Count: 3\r\n\r\n",
	)

	decoder: Chunk_Decoder
	testing.expect_value(t, chunk_decoder_init(&decoder, 1024).kind, http.Error_Kind.None)
	body: [64]u8
	consumed, written, done, failure := chunk_decoder_feed(&decoder, wire[:n], body[:])
	testing.expect_value(t, failure.kind, http.Error_Kind.None)
	testing.expect(t, done)
	testing.expect_value(t, consumed, n)
	testing.expect_value(t, string(body[:written]), "hello, chunked world")

	plain, plain_error := chunk_last_encode(wire[:])
	testing.expect_value(t, plain_error.kind, http.Error_Kind.None)
	testing.expect_value(t, string(wire[:plain]), "0\r\n\r\n")

	size, sized := chunk_size_encode(wire[:], max(u64))
	testing.expect_value(t, sized.kind, http.Error_Kind.None)
	testing.expect_value(t, size, CHUNK_SIZE_LINE_MAX)
	testing.expect_value(t, string(wire[:size]), "ffffffffffffffff\r\n")
	_, zero := chunk_size_encode(wire[:], 0)
	testing.expect_value(t, zero.kind, http.Error_Kind.Invalid_Config)
	_, short := chunk_size_encode(wire[:2], 0x100)
	testing.expect_value(t, short.kind, http.Error_Kind.Destination_Undersized)
	_, short_last := chunk_last_encode(wire[:4])
	testing.expect_value(t, short_last.kind, http.Error_Kind.Destination_Undersized)
}

// Request trailers are checked as headers, and the fields that frame, route
// or authenticate a message are refused as reserved, within the decoder's
// bounds.
@(test)
request_trailers_validate_refuses_what_the_decoder_would :: proc(t: ^testing.T) {
	testing.expect_value(t, request_trailers_validate(nil).kind, http.Error_Kind.None)
	testing.expect_value(t, request_trailers_validate({{"X-Checksum", "abc"}}).kind, http.Error_Kind.None)
	testing.expect_value(t, request_trailers_validate({{"Bad Name", "x"}}).kind, http.Error_Kind.Invalid_Header)
	testing.expect_value(t, request_trailers_validate({{"X-A", "line\r\nbreak"}}).kind, http.Error_Kind.Invalid_Header)
	for name in ([]string{"Content-Length", "transfer-encoding", "Host", "Connection", "Trailer", "Authorization"}) {
		testing.expectf(t, request_trailers_validate({{name, "1"}}).kind == .Reserved_Header, "%s accepted", name)
	}
	many := make([]http.Header, CHUNK_TRAILER_COUNT_LIMIT + 1, context.temp_allocator)
	for &field in many {
		field = {"X-A", "b"}
	}
	testing.expect_value(t, request_trailers_validate(many[:CHUNK_TRAILER_COUNT_LIMIT]).kind, http.Error_Kind.None)
	testing.expect_value(t, request_trailers_validate(many).kind, http.Error_Kind.Header_Limit)
	// A field line of CHUNK_LINE_LIMIT bytes fits, one byte more does not.
	line := strings.repeat("v", CHUNK_LINE_LIMIT - len("X-N: \r\n"), context.temp_allocator)
	testing.expect_value(t, request_trailers_validate({{"X-N", line}}).kind, http.Error_Kind.None)
	testing.expect_value(t, request_trailers_validate({{"X-NN", line}}).kind, http.Error_Kind.Header_Oversized)
	dst: [64]u8
	_, refused := chunk_last_encode(dst[:], {{"Host", "x"}})
	testing.expect_value(t, refused.kind, http.Error_Kind.Reserved_Header)

	// The largest section the encoder accepts, the decoder accepts too: seven
	// full lines and one two bytes shorter fill CHUNK_TRAILER_LIMIT with the
	// closing CRLF; one byte more is refused.
	trailers := make([]http.Header, 8, context.temp_allocator)
	for &field in trailers {
		field = {"X-N", line}
	}
	trailers[7].value = line[2:]
	testing.expect_value(t, request_trailers_validate(trailers).kind, http.Error_Kind.None)
	over := make([]http.Header, 8, context.temp_allocator)
	copy(over, trailers)
	over[7].value = line[1:]
	testing.expect_value(t, request_trailers_validate(over).kind, http.Error_Kind.Header_Oversized)
	wire := make([]u8, chunk_last_size(trailers), context.temp_allocator)
	n, encoded := chunk_last_encode(wire, trailers)
	testing.expect_value(t, encoded.kind, http.Error_Kind.None)
	decoder: Chunk_Decoder
	_ = chunk_decoder_init(&decoder, 16)
	body: [1]u8
	consumed, _, done, failure := chunk_decoder_feed(&decoder, wire[:n], body[:])
	testing.expect_value(t, failure.kind, http.Error_Kind.None)
	testing.expect(t, done)
	testing.expect_value(t, consumed, n)
}
