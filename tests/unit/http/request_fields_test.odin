package http

import "core:testing"

// Pseudo-headers come first, in the order :method, :scheme, :authority, :path;
// content-length follows them, then the caller's fields.
@(test)
request_fields_orders_pseudo_headers_first :: proc(t: ^testing.T) {
	scratch: [256]u8
	out: [16]Header
	request := Request {
		method  = .POST,
		url     = "https://example.com:8443/upload?x=1",
		headers = {{"Accept", "*/*"}, {"X-Trace", "abc"}},
	}
	count, error := request_fields(request, scratch[:], out[:], 5)
	testing.expect_value(t, error, nil)
	want := []Header {
		{":method", "POST"},
		{":scheme", "https"},
		{":authority", "example.com:8443"},
		{":path", "/upload?x=1"},
		{"content-length", "5"},
		{"accept", "*/*"},
		{"x-trace", "abc"},
	}
	testing.expect_value(t, count, len(want))
	for field, i in want {
		if i < count {
			testing.expect_value(t, out[i], field)
		}
	}
}

// Names are lowercased into scratch; values are the caller's.
@(test)
request_fields_lowercases_names :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	request := Request {
		method  = .GET,
		url     = "http://localhost/",
		headers = {{"X-MiXeD-Case", "Value"}},
	}
	count, error := request_fields(request, scratch[:], out[:])
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 5)
	testing.expect_value(t, out[4], Header{"x-mixed-case", "Value"})
}

// Cleartext with prior knowledge: an http URL maps to :scheme http, and an
// uppercase scheme is lowercased.
@(test)
request_fields_allows_the_http_scheme :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	for url, i in ([]string{"http://127.0.0.1:8080/a", "HTTP://127.0.0.1:8080/a", "HTTPS://h/a"}) {
		count, error := request_fields({method = .GET, url = url}, scratch[:], out[:])
		testing.expectf(t, error == nil && count == 4, "%s: %v %d", url, error, count)
		testing.expect_value(t, out[1].value, "https" if i == 2 else "http")
	}
}

// An empty target is "/", a bare query gets its slash.
@(test)
request_fields_normalizes_the_path :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	count, error := request_fields({method = .GET, url = "https://h"}, scratch[:], out[:])
	testing.expect(t, error == nil && count == 4)
	testing.expect_value(t, out[3], Header{":path", "/"})
	count, error = request_fields({method = .GET, url = "https://h?q=1"}, scratch[:], out[:])
	testing.expect(t, error == nil && count == 4)
	testing.expect_value(t, out[3], Header{":path", "/?q=1"})
}

// The connection-specific fields are refused in any case, host and
// content-length are dropped.
@(test)
request_fields_refuses_forbidden_names :: proc(t: ^testing.T) {
	scratch: [128]u8
	out: [8]Header
	for name in ([]string{"Connection", "keep-alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade", "TE"}) {
		request := Request {
			method  = .GET,
			url     = "https://h/",
			headers = {{name, "x"}},
		}
		_, error := request_fields(request, scratch[:], out[:])
		testing.expectf(t, error == .Reserved_Header, "%s: %v", name, error)
	}
	request := Request {
		method  = .GET,
		url     = "https://h/",
		headers = {{"Host", "other"}, {"Content-Length", "9"}, {"Accept", "x"}},
	}
	count, error := request_fields(request, scratch[:], out[:])
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 5)
	testing.expect_value(t, out[2], Header{":authority", "h"})
	testing.expect_value(t, out[4], Header{"accept", "x"})
}

// te is allowed with the single value trailers (RFC 9113 section 8.2.2).
@(test)
request_fields_allows_te_trailers :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	request := Request {
		method  = .GET,
		url     = "https://h/",
		headers = {{"TE", "Trailers"}},
	}
	count, error := request_fields(request, scratch[:], out[:])
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 5)
	testing.expect_value(t, out[4], Header{"te", "Trailers"})
	request.headers = {{"te", "gzip, trailers"}}
	_, error = request_fields(request, scratch[:], out[:])
	testing.expect_value(t, error, HTTP_Error.Reserved_Header)
}

// content-length: emitted when positive, 0 for a method that allows a body,
// never for GET or HEAD, which refuse a positive length.
@(test)
request_fields_content_length_rules :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	count, error := request_fields({method = .POST, url = "https://h/"}, scratch[:], out[:], 0)
	testing.expect(t, error == nil && count == 5)
	testing.expect_value(t, out[4], Header{"content-length", "0"})
	count, error = request_fields({method = .POST, url = "https://h/"}, scratch[:], out[:])
	testing.expect(t, error == nil && count == 4)
	count, error = request_fields({method = .GET, url = "https://h/"}, scratch[:], out[:], 0)
	testing.expect(t, error == nil && count == 4)
	_, error = request_fields({method = .GET, url = "https://h/"}, scratch[:], out[:], 3)
	testing.expect_value(t, error, HTTP_Error.Invalid_Content_Length)
	_, error = request_fields({method = .HEAD, url = "https://h/"}, scratch[:], out[:], 1)
	testing.expect_value(t, error, HTTP_Error.Invalid_Content_Length)
	_, error = request_fields({method = .PUT, url = "https://h/"}, scratch[:], out[:], -2)
	testing.expect_value(t, error, HTTP_Error.Invalid_Content_Length)
}

// An extended CONNECT: method CONNECT and :protocol after the pseudo-headers.
@(test)
request_fields_extended_connect :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	count, error := request_fields({method = .GET, url = "https://h/chat"}, scratch[:], out[:], -1, "websocket")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, count, 5)
	testing.expect_value(t, out[0], Header{":method", "CONNECT"})
	testing.expect_value(t, out[3], Header{":path", "/chat"})
	testing.expect_value(t, out[4], Header{":protocol", "websocket"})
	_, error = request_fields({url = "https://h/"}, scratch[:], out[:], -1, "web socket")
	testing.expect_value(t, error, HTTP_Error.Invalid_Header)
	_, error = request_fields({url = "https://h/"}, scratch[:], out[:], 0, "websocket")
	testing.expect_value(t, error, HTTP_Error.Invalid_Content_Length)
}

@(test)
request_fields_reports_each_error :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	_, error := request_fields({method = .GET, url = "ftp://h/"}, scratch[:], out[:])
	testing.expect_value(t, error, HTTP_Error.Invalid_URL)
	_, error = request_fields({method = Method(99), url = "https://h/"}, scratch[:], out[:])
	testing.expect_value(t, error, HTTP_Error.Invalid_Method)
	_, error = request_fields({method = .GET, url = "https://h/", headers = {{"bad name", "x"}}}, scratch[:], out[:])
	testing.expect_value(t, error, HTTP_Error.Invalid_Header)
	_, error = request_fields({method = .GET, url = "https://h/", headers = {{"x", "a\r\nb"}}}, scratch[:], out[:])
	testing.expect_value(t, error, HTTP_Error.Invalid_Header)
	// Trimming leaves the other control bytes refused.
	_, error = request_fields({method = .GET, url = "https://h/", headers = {{"x", " a\x00 "}}}, scratch[:], out[:])
	testing.expect_value(t, error, HTTP_Error.Invalid_Header)
	_, error = request_fields({method = .GET, url = "https://h/", headers = {{"x", "a b"}, {"y", ""}}}, scratch[:], out[:])
	testing.expect_value(t, error, nil)
	_, error = request_fields({method = .GET, url = "https://h/"}, scratch[:], out[:3])
	testing.expect_value(t, error, HTTP_Error.Header_Limit)
	_, error = request_fields({method = .GET, url = "https://h/", headers = {{"x-long-name", "v"}}}, scratch[:4], out[:])
	testing.expect_value(t, error, HTTP_Error.Destination_Undersized)
}

// HTTP/2 and HTTP/3 field values carry no leading or trailing SP or HTAB
// (RFC 9113 section 8.2.1, RFC 9114 section 4.2): they are not part of the
// value (RFC 9110 section 5.5), so request_fields sends the value without
// them, a subslice of the caller's.
@(test)
request_fields_trims_padded_values :: proc(t: ^testing.T) {
	scratch: [128]u8
	out: [16]Header
	for item in ([]struct {
			value, sent: string,
		}{{" x", "x"}, {"x ", "x"}, {"\tx", "x"}, {"x\t", "x"}, {" \t a b \t ", "a b"}, {" ", ""}, {"\t\t", ""}, {"a b", "a b"}}) {
		request := Request {
			method  = .GET,
			url     = "https://h/",
			headers = {{"X-Padded", item.value}},
		}
		count, error := request_fields(request, scratch[:], out[:])
		testing.expectf(t, error == nil, "%q: %v", item.value, error)
		if error != nil {
			continue
		}
		testing.expect_value(t, out[count - 1].name, "x-padded")
		testing.expectf(t, out[count - 1].value == item.sent, "%q sent as %q", item.value, out[count - 1].value)
	}
	// te stays allowed with a padded trailers value, and goes out trimmed.
	count, error := request_fields({method = .GET, url = "https://h/", headers = {{"TE", " trailers\t"}}}, scratch[:], out[:])
	testing.expect_value(t, error, nil)
	testing.expect_value(t, out[count - 1].value, "trailers")
}

// An IPv6 literal keeps its brackets in :authority (RFC 3986 section
// 3.2.2), with or without a port.
@(test)
request_fields_keeps_an_ipv6_authority_bracketed :: proc(t: ^testing.T) {
	scratch: [64]u8
	out: [8]Header
	for sample in ([][2]string{{"https://[::1]:8443/", "[::1]:8443"}, {"http://[2001:db8::1]/a", "[2001:db8::1]"}}) {
		count, error := request_fields({method = .GET, url = sample[0]}, scratch[:], out[:])
		testing.expectf(t, error == nil && count == 4, "%s: %v %d", sample[0], error, count)
		testing.expect_value(t, out[2], Header{":authority", sample[1]})
	}
}
