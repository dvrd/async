package v1

import http "shared:async/http"
import "core:testing"

// A frame is accepted only when decode completes it. Truncation stays incomplete
// or fails closed; an oversize length is an error, never a successful head/chunk.
@(test)
h1_bounded_frame_gate :: proc(t: ^testing.T) {
	h1_gate_response_frames(t)
	h1_gate_request_frames(t)
	h1_gate_chunk_frames(t)
}

@(private)
h1_gate_response_frames :: proc(t: ^testing.T) {
	partial := transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n")
	_, consumed, err := response_header_decode(partial)
	testing.expect(t, err.kind == .Header_Incomplete && consumed == 0, "truncated response head accepted")

	oversize: [http.MAX_HEADER_SIZE + 1]u8
	for &c in oversize {
		c = 'x'
	}
	oversize[len(oversize) - 4] = '\r'
	oversize[len(oversize) - 3] = '\n'
	oversize[len(oversize) - 2] = '\r'
	oversize[len(oversize) - 1] = '\n'
	_, consumed, err = response_header_decode(oversize[:])
	testing.expect(t, err.kind == .Header_Oversized && consumed == 0, "oversize response head accepted")

	open: [http.MAX_HEADER_SIZE]u8
	for &c in open {
		c = 'y'
	}
	_, consumed, err = response_header_decode(open[:])
	testing.expect(t, err.kind == .Header_Oversized && consumed == 0, "cap-sized unterminated response head accepted")

	malformed := transmute([]u8)string("HTTP/1.1 99 X\r\n\r\n")
	_, consumed, err = response_header_decode(malformed)
	testing.expect(t, err.kind == .Invalid_Status && consumed == 0, "malformed status accepted")

	ok := transmute([]u8)string("HTTP/1.1 204 No Content\r\n\r\n")
	head: Response_Head
	head, consumed, err = response_header_decode(ok)
	testing.expect(t, err.kind == .None && consumed == len(ok) && head.status == 204 && head.framing == .None)

	encoded: [128]u8
	for &b in encoded {
		b = 0xa5
	}
	n, encode_err := response_head_encode(encoded[:8], {status = 204, content_length = -1})
	testing.expect(t, encode_err.kind == .Destination_Undersized && n == 0, "short response encode wrote bytes")
	n, encode_err = response_head_encode(encoded[:], {status = 204, content_length = -1})
	testing.expect(t, encode_err.kind == .None && n > 0 && n <= len(encoded))

	huge_value: [http.MAX_HEADER_SIZE]u8
	for &c in huge_value {
		c = 'v'
	}
	huge := http.Response_Head {
		status         = 200,
		content_length = 0,
		headers        = []http.Header{{name = "X-Pad", value = string(huge_value[:])}},
	}

	scratch: [32]u8
	for &b in scratch {
		b = 0xa5
	}
	before := scratch
	n, encode_err = response_head_encode(scratch[:], huge)
	testing.expect(t, encode_err.kind == .Header_Oversized && n == 0, "oversize response encode accepted")
	testing.expect_value(t, scratch, before)
}

@(private)
h1_gate_request_frames :: proc(t: ^testing.T) {
	storage: [8]http.Header
	truncated := "GET / HTTP/1.1\r\nHost: example.test\r\n"
	head, status := request_head_decode(truncated, storage[:])
	testing.expect(t, status != .None && head.method == "", "truncated request head accepted")

	raw: [http.MAX_HEADER_SIZE]u8
	for &c in raw {
		c = 'A'
	}
	head, status = request_head_decode(string(raw[:]), storage[:])
	testing.expect(
		t,
		status == .Request_Header_Fields_Too_Large && head.method == "",
		"oversize request head accepted",
	)

	head, status = request_head_decode("GET /index HTTP/1.1\r\nHost: example.test\r\n\r\n", storage[:])
	testing.expect(t, status == .None && head.method == "GET" && head.path == "/index" && !head.chunked)

	malformed, malformed_status := request_head_decode("GET / HTTP/1.x\r\nHost: example.test\r\n\r\n", storage[:])
	testing.expect(t, malformed_status != .None && malformed.method == "", "malformed request version accepted")

	request := http.Request {
		method = .GET,
		url    = "https://example.test/index",
	}

	dst: [http.MAX_HEADER_SIZE]u8
	for &b in dst {
		b = 0xa5
	}
	n, err := request_encode(dst[:16], request)
	testing.expect(t, err.kind == .Destination_Undersized && n == 0, "short request encode wrote bytes")
	n, err = request_encode(dst[:], request)
	testing.expect(t, err.kind == .None && n > 0 && n <= len(dst))

	pad: [http.MAX_HEADER_SIZE]u8
	for &c in pad {
		c = 'h'
	}
	request.headers = []http.Header{{name = "X-Pad", value = string(pad[:])}}
	small: [32]u8
	for &b in small {
		b = 0xa5
	}
	before := small
	n, err = request_encode(small[:], request)
	testing.expect(t, err.kind == .Header_Oversized && n == 0, "oversize request encode accepted")
	testing.expect_value(t, small, before)
}

@(private)
h1_gate_chunk_frames :: proc(t: ^testing.T) {
	state: Chunk_Decoder
	testing.expect_value(t, chunk_decoder_init(&state, http.MAX_BODY_SIZE + 1).kind, .Invalid_Config)

	body: [8]u8
	for &b in body {
		b = 0xa5
	}
	before := body
	testing.expect_value(t, chunk_decoder_init(&state, 4).kind, .None)
	consumed, written, done, err := chunk_decoder_feed(&state, transmute([]u8)string("5\r\nHELLO\r\n"), body[:])
	testing.expect(t, err.kind == .Body_Oversized && !done && written == 0, "oversize chunk accepted")
	testing.expect(t, consumed > 0)
	testing.expect_value(t, body, before)

	testing.expect_value(t, chunk_decoder_init(&state, 8).kind, .None)
	_, _, done, err = chunk_decoder_feed(&state, transmute([]u8)string("5\r\nab"), body[:])
	testing.expect(t, err.kind == .None && !done, "truncated chunk completed")
	testing.expect_value(t, chunk_decoder_finish(&state).kind, .Unexpected_EOF)

	line: [CHUNK_LINE_LIMIT + 1]u8
	for &c in line {
		c = '1'
	}
	testing.expect_value(t, chunk_decoder_init(&state, 8).kind, .None)
	_, _, done, err = chunk_decoder_feed(&state, line[:], body[:])
	testing.expect(t, err.kind == .Header_Oversized && !done, "oversize chunk-size line accepted")

	testing.expect_value(t, chunk_decoder_init(&state, 8).kind, .None)
	_, _, done, err = chunk_decoder_feed(&state, transmute([]u8)string("zz\r\n"), body[:])
	testing.expect(t, err.kind == .Invalid_Chunk && !done, "malformed chunk accepted")

	wire := transmute([]u8)string("4\r\nwiki\r\n0\r\n\r\nNEXT")
	testing.expect_value(t, chunk_decoder_init(&state, 4).kind, .None)
	for &b in body {
		b = 0
	}
	consumed, written, done, err = chunk_decoder_feed(&state, wire, body[:])
	testing.expect(t, err.kind == .None && done && written == 4 && string(body[:written]) == "wiki")
	testing.expect_value(t, string(wire[consumed:]), "NEXT")
	testing.expect_value(t, chunk_decoder_finish(&state).kind, .None)
}
