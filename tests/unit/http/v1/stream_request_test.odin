package v1

import http "shared:async/http"
import "core:strings"
import "core:testing"

@(test)
stream_length_override_encodes_without_buffering_body :: proc(t: ^testing.T) {
	buffer: [http.MAX_HEADER_SIZE]u8
	request := http.Request {
		method = .PUT,
		url    = "https://example.com/upload",
	}

	count, error := request_encode(buffer[:], request, 1099511627776)
	testing.expect_value(t, error.kind, .None)
	testing.expect(t, strings.contains(string(buffer[:count]), "Content-Length: 1099511627776\r\n"))
	testing.expect(t, len(request.body) == 0)

	for method in ([]http.Method{.POST, .PATCH, .PUT, .DELETE, .OPTIONS}) {
		request.method = method
		_, error = request_encode(buffer[:], request, 0)
		testing.expect_value(t, error.kind, .None)
	}
}

@(test)
stream_length_validation_never_creates_ambiguous_framing :: proc(t: ^testing.T) {
	buffer: [http.MAX_HEADER_SIZE]u8
	buffer[0] = 'x'

	for sample in ([]struct {
			request: http.Request,
			length:  i64,
			kind:    http.Error_Kind,
		} {
			{{method = .PUT, url = "https://example.com/"}, -2, .Invalid_Content_Length},
			{{method = .PUT, url = "https://example.com/", body = []u8{'x'}}, 1, .Invalid_Content_Length},
			{{method = .POST, url = "https://example.com/", body = []u8{'x'}}, 0, .Invalid_Content_Length},
			{{method = .GET, url = "https://example.com/"}, 1, .Invalid_Method},
			{{method = .HEAD, url = "https://example.com/"}, 1, .Invalid_Method},
		}) {
		count, error := request_encode(buffer[:], sample.request, sample.length)
		testing.expect(t, count == 0 && error.kind == sample.kind && buffer[0] == 'x')
	}
}

@(test)
buffered_default_keeps_existing_request_bytes :: proc(t: ^testing.T) {
	request := http.Request {
		method = .POST,
		url    = "https://example.com/upload",
		body   = []u8{'a', 'b'},
	}

	buffer, explicit: [http.MAX_HEADER_SIZE]u8
	count, error := request_encode(buffer[:], request)
	testing.expect_value(t, error.kind, .None)
	explicit_count, explicit_error := request_encode(explicit[:], request, -1)
	testing.expect(t, explicit_error.kind == .None && string(buffer[:count]) == string(explicit[:explicit_count]))
	testing.expect_value(
		t,
		string(buffer[:count]),
		"POST /upload HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: 2\r\n\r\n",
	)
	large := make([]u8, http.MAX_HEADER_SIZE + 1)
	defer delete(large)

	for &b in large {
		b = 'a'
	}

	request.body = nil
	request.headers = []http.Header{{string(large), "v"}}
	_, error = request_encode(buffer[:], request, 1)
	testing.expect_value(t, error.kind, .Header_Oversized)
}
