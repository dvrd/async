package v1

import http "shared:async/http"
import "core:bytes"
import "core:mem"
import "core:testing"

@(test)
content_encoding_literal_wire_and_legacy :: proc(t: ^testing.T) {
	request := http.Request {
		method = .PUT,
		url    = "https://example.test/upload",
	}

	buffer: [256]u8
	n, error := request_encode_content(buffer[:], request, .Keep_Alive, .Gzip, 123)
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"PUT /upload HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n" +
		"Accept-Encoding: gzip, identity\r\nContent-Length: 123\r\n\r\n",
	)

	for profile in ([2]Request_Profile{.Close, .Keep_Alive}) {
		legacy, explicit: [256]u8
		a, e := request_encode_content(legacy[:], request, profile, .Identity, 123)
		b, f := request_encode_content(explicit[:], request, profile, .Identity, 123)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, f.kind, .None)
		testing.expect(t, a == b && bytes.equal(legacy[:a], explicit[:b]))
	}

	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	defer context = previous
	_, allocation_free := request_encode_content(buffer[:], request, .Close, .Gzip)
	testing.expect_value(t, allocation_free.kind, .None)
}

@(test)
content_encoding_bounds_and_atomic_rejection :: proc(t: ^testing.T) {
	request := http.Request {
		url = "http://example.test",
	}

	buffer: [http.MAX_HEADER_SIZE]u8
	n, error := request_encode_content(buffer[:], request, .Keep_Alive, .Gzip)
	testing.expect_value(t, error.kind, .None)
	exact, exact_error := request_encode_content(buffer[:n], request, .Keep_Alive, .Gzip)
	testing.expect(t, exact == n && exact_error.kind == .None)

	for test in ([]struct {
			coding: Request_Accept_Encoding,
			size:   int,
			kind:   http.Error_Kind,
		}{{.Gzip, n - 1, .Destination_Undersized}, {cast(Request_Accept_Encoding)99, len(buffer), .Invalid_Config}}) {
		for &b in buffer {
			b = 0xa5
		}
		before := buffer
		count, invalid := request_encode_content(buffer[:test.size], request, .Keep_Alive, test.coding)
		testing.expect_value(t, count, 0)
		testing.expect_value(t, invalid.kind, test.kind)
		testing.expect(t, bytes.equal(buffer[:], before[:]))
	}

	// The longer coding field must count toward the total header cap too.
	value: [http.MAX_HEADER_SIZE]u8

	for &b in value {
		b = 'x'
	}

	request.headers = {{"X", string(value[:])}}
	_, oversized := request_encode_content(buffer[:], request, .Close, .Gzip)
	testing.expect_value(t, oversized.kind, .Header_Oversized)
	request.headers = nil
	base, base_error := request_encode_content(buffer[:], request, .Close, .Identity)
	testing.expect_value(t, base_error.kind, .None)
	request.headers = {{"X", string(value[:http.MAX_HEADER_SIZE - base - 5])}}
	full, fits := request_encode_content(buffer[:], request, .Close, .Identity)
	testing.expect(t, fits.kind == .None && full == http.MAX_HEADER_SIZE)
	before := buffer
	count, coding_overflow := request_encode_content(buffer[:], request, .Close, .Gzip)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, coding_overflow.kind, .Header_Oversized)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
}

@(test)
content_encoding_reserved_headers_and_aliases :: proc(t: ^testing.T) {
	buffer: [256]u8

	for name in ([]string{"Accept-Encoding", "accept-encoding"}) {
		for &b in buffer {
			b = 'x'
		}

		before := buffer
		n, error := request_encode_content(
			buffer[:],
			{url = "http://example.test", headers = {{name, "br"}}},
			.Close,
			.Gzip,
		)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, error.kind, .Reserved_Header)
		testing.expect(t, bytes.equal(buffer[:], before[:]))
	}

	url := "http://example.test"
	copy(buffer[:], transmute([]u8)url)
	before := buffer
	n, error := request_encode_content(buffer[:], {url = string(buffer[:len(url)])}, .Close, .Gzip)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, error.kind, .Overlapping_Buffers)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
}
