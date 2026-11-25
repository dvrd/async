package v1

import http "shared:async/http"
import "core:bytes"
import "core:mem"
import "core:strconv"
import "core:testing"

@(test)
persistence_request_literal_profiles_and_legacy :: proc(t: ^testing.T) {
	cases := []struct {
		request:        http.Request,
		length:         i64,
		prefix, suffix: string,
	} {
		{{method = .GET, url = "http://example.test"}, -1, "GET / HTTP/1.1\r\nHost: example.test\r\n", "\r\n"},
		{
			{method = .HEAD, url = "https://example.test/a?q=1"},
			-1,
			"HEAD /a?q=1 HTTP/1.1\r\nHost: example.test\r\n",
			"\r\n",
		},
		{
			{method = .POST, url = "http://example.test", body = []u8{'a', 'b', 'c'}},
			-1,
			"POST / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 3\r\n\r\n",
		},
		{
			{method = .PUT, url = "http://example.test"},
			7,
			"PUT / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 7\r\n\r\n",
		},
		{
			{method = .PATCH, url = "http://example.test"},
			0,
			"PATCH / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 0\r\n\r\n",
		},
		{
			{method = .DELETE, url = "http://example.test"},
			-1,
			"DELETE / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 0\r\n\r\n",
		},
		{
			{method = .OPTIONS, url = "http://example.test", headers = {{"X-Literal", "yes"}}},
			-1,
			"OPTIONS / HTTP/1.1\r\nHost: example.test\r\n",
			"Content-Length: 0\r\nX-Literal: yes\r\n\r\n",
		},
	}

	for sample in cases {
		for profile in ([2]Request_Profile{.Close, .Keep_Alive}) {
			wire, expected: [512]u8
			line := "Connection: close\r\nAccept-Encoding: identity\r\n"

			if profile == .Keep_Alive {
				line = "Connection: keep-alive\r\nAccept-Encoding: identity\r\n"
			}

			want := 0

			for part in ([3]string{sample.prefix, line, sample.suffix}) {
				want += copy(expected[want:], transmute([]u8)part)
			}

			n, error := request_encode_content(wire[:], sample.request, profile, .Identity, sample.length)
			testing.expect_value(t, error.kind, .None)
			testing.expect_value(t, n, want)
			testing.expect(t, bytes.equal(wire[:n], expected[:want]))

			if profile == .Close {
				old: [512]u8
				count, legacy := request_encode(old[:], sample.request, sample.length)
				testing.expect_value(t, legacy.kind, .None)
				testing.expect(t, count == want && bytes.equal(old[:count], expected[:want]))
			}
		}
	}
}

@(test)
persistence_request_rejections_are_atomic :: proc(t: ^testing.T) {
	cases := []struct {
		request: http.Request,
		profile: Request_Profile,
		length:  i64,
		kind:    http.Error_Kind,
	} {
		{{method = .GET, url = "http://example.test"}, cast(Request_Profile)99, -1, .Invalid_Config},
		{{method = cast(http.Method)99, url = "http://example.test"}, .Keep_Alive, -1, .Invalid_Method},
		{{method = .POST, url = "http://example.test"}, .Keep_Alive, -2, .Invalid_Content_Length},
		{{method = .GET, url = "http://example.test"}, .Keep_Alive, 1, .Invalid_Method},
		{{method = .POST, url = "http://example.test", body = []u8{'x'}}, .Keep_Alive, 1, .Invalid_Content_Length},
		{
			{method = .GET, url = "http://example.test", headers = {{"Connection", "close"}}},
			.Keep_Alive,
			-1,
			.Reserved_Header,
		},
		{
			{method = .GET, url = "http://example.test", headers = {{"X", "one"}, {"x", "two"}}},
			.Keep_Alive,
			-1,
			.Invalid_Header,
		},
		{
			{method = .GET, url = "http://example.test", headers = {{"X", "bad\r\nvalue"}}},
			.Keep_Alive,
			-1,
			.Invalid_Header,
		},
	}

	for sample in cases {
		wire: [512]u8

		for &b in wire {
			b = 0xa5
		}

		before := wire
		n, error := request_encode_content(wire[:], sample.request, sample.profile, .Identity, sample.length)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, error.kind, sample.kind)
		testing.expect(t, bytes.equal(wire[:], before[:]))
	}

	for alias_kind in 0 ..< 4 {
		wire: [512]u8

		for &b in wire {
			b = 'x'
		}

		request := http.Request {
			method = .GET,
			url    = "http://example.test",
		}

		switch alias_kind {
		case 0:
			url := "http://example.test"; copy(wire[:], transmute([]u8)url); request.url = string(wire[:len(url)])
		case 1:
			request.headers = {{string(wire[:4]), "yes"}}
		case 2:
			request.headers = {{"X-Test", string(wire[:4])}}
		case 3:
			request.method = .POST; request.body = wire[:4]
		}

		before := wire
		n, error := request_encode_content(wire[:], request, .Keep_Alive, .Identity)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, error.kind, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(wire[:], before[:]))
	}

	// Source descriptors are borrowed too: destination must not overwrite the
	// Header array before its names/values are serialized.
	descriptors: [32]http.Header
	descriptors[0] = {"X-Literal", "yes"}
	before_descriptors := descriptors
	aliased := mem.slice_to_bytes(descriptors[:])
	n, metadata_error := request_encode_content(
		aliased,
		{method = .GET, url = "http://example.test", headers = descriptors[:1]},
		.Keep_Alive,
		.Identity,
	)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, metadata_error.kind, .Overlapping_Buffers)
	testing.expect(t, bytes.equal(aliased, mem.slice_to_bytes(before_descriptors[:])))
}

@(test)
persistence_request_exact_capacity_and_header_caps :: proc(t: ^testing.T) {
	request := http.Request {
		method = .GET,
		url    = "http://example.test",
	}

	wire: [http.MAX_HEADER_SIZE]u8
	n, error := request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect_value(t, error.kind, .None)
	exact, e := request_encode_content(wire[:n], request, .Keep_Alive, .Identity)
	testing.expect(t, e.kind == .None && exact == n)

	for &b in wire {
		b = 0xa5
	}

	before := wire
	count, e2 := request_encode_content(wire[:n - 1], request, .Keep_Alive, .Identity)
	testing.expect(t, count == 0 && e2.kind == .Destination_Undersized && bytes.equal(wire[:], before[:]))
	large: [http.MAX_HEADER_SIZE]u8

	for &b in large {
		b = 'x'
	}

	request.headers = {{"X", string(large[:])}}
	count, e2 = request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect(t, count == 0 && e2.kind == .Header_Oversized && bytes.equal(wire[:], before[:]))
	fields: [http.MAX_HEADERS - 4]http.Header
	names: [http.MAX_HEADERS - 4][8]u8

	for &field, index in fields {
		names[index][0] = 'X'
		digits := strconv.write_int(names[index][1:], i64(index), 10)
		field = {string(names[index][:len(digits) + 1]), "v"}
	}

	request.headers = fields[:http.MAX_HEADERS - 5]
	_, e = request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect_value(t, e.kind, .None)

	for &b in wire {
		b = 0xa5
	}

	before = wire
	request.headers = fields[:]
	count, e2 = request_encode_content(wire[:], request, .Keep_Alive, .Identity)
	testing.expect(t, count == 0 && e2.kind == .Header_Limit && bytes.equal(wire[:], before[:]))
}

@(test)
persistence_response_literal_reuse_matrix :: proc(t: ^testing.T) {
	cases := []struct {
		wire, method: string,
		reuse:        bool,
	} {
		{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "GET", true},
		{"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", "GET", false},
		{"HTTP/1.0 200 OK\r\nConnection: Keep-Alive\r\nContent-Length: 0\r\n\r\n", "GET", true},
		{"HTTP/1.1 200 OK\r\nConnection: , , keep-alive,, \t\r\nContent-Length: 0\r\n\r\n", "GET", true},
		{"HTTP/1.0 200 OK\r\nConnection: , , \t\r\nContent-Length: 0\r\n\r\n", "GET", false},
		{"HTTP/1.1 200 OK\r\nConnection: \r\nContent-Length: 0\r\n\r\n", "GET", true},
		{"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\n", "HEAD", true},
		{"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", "HEAD", false},
		{"HTTP/1.1 200 OK\r\n\r\n", "head", false},
		{"HTTP/1.1 200 OK\r\nConnection: extension, Keep-Alive\r\nContent-Length: 0\r\n\r\n", "GET", true},
		{"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\ncOnNeCtIoN: cLoSe\r\nContent-Length: 0\r\n\r\n", "GET", false},
		{"HTTP/1.0 200 OK\r\nConnection: close, keep-alive\r\nContent-Length: 0\r\n\r\n", "GET", false},
		{"HTTP/1.1 200 OK\r\n\r\n", "GET", false},
		{"HTTP/1.1 200 OK\r\n\r\n", "HEAD", true},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "GET", true},
		{"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n", "GET", false},
		{"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n", "HEAD", false},
		{"HTTP/1.1 204 No Content\r\n\r\n", "GET", true},
		{"HTTP/1.1 304 Not Modified\r\n\r\n", "GET", true},
		{"HTTP/1.1 100 Continue\r\n\r\n", "GET", false},
		{"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", "GET", false},
		{"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n", "GET", false},
		{"HTTP/1.1 200 Connected\r\nContent-Length: 0\r\n\r\n", "CONNECT", false},
		{"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", "CONNECT", true},
		{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "CUSTOM", true},
	}

	for sample in cases {
		head, n, error := response_header_decode(transmute([]u8)sample.wire)
		testing.expect(t, error.kind == .None && n == len(sample.wire))
		allowed, e := response_reuse_allowed(&head, sample.method)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, allowed, sample.reuse)
	}
}

@(test)
persistence_response_invalid_and_borrowed_views :: proc(t: ^testing.T) {
	source := "HTTP/1.1 200 OK\r\nX-Test: owned-by-source\r\nContent-Length: 2\r\n\r\nxyTAIL"
	wire: [256]u8
	n := copy(wire[:], transmute([]u8)source)
	head, consumed, error := response_header_decode(wire[:n])
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, string(wire[consumed:n]), "xyTAIL")
	testing.expect(t, raw_data(head.version) == raw_data(wire[:]) && head.version == "HTTP/1.1")
	testing.expect_value(t, head.headers[0].value, "owned-by-source")
	wire[7] = '0'
	testing.expect_value(t, head.version, "HTTP/1.0")
	reusable, e := response_reuse_allowed(&head, "GET")
	testing.expect(t, e.kind == .None && !reusable)

	for at in 0 ..< consumed {
		_, _, partial := response_header_decode(wire[:at])
		testing.expect(t, partial.kind != .None)
	}

	for bad in ([]string {
			"HTTP/2.0 200 OK\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
		}) {
		_, _, bad_error := response_header_decode(transmute([]u8)bad)
		testing.expect(t, bad_error.kind != .None)
	}

	head, _, error = response_header_decode(transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	testing.expect_value(t, error.kind, .None)

	for method in ([]string{"", "bad method", "G\x00ET"}) {
		reuse, invalid := response_reuse_allowed(&head, method)
		testing.expect(t, !reuse && invalid.kind != .None)
	}

	_, invalid := response_reuse_allowed(nil, "GET")
	testing.expect(t, invalid.kind != .None)
	head.version = "HTTP/9.9"
	_, invalid = response_reuse_allowed(&head, "GET")
	testing.expect(t, invalid.kind != .None)
}

@(test)
persistence_allocation_free_and_connection_token_validation :: proc(t: ^testing.T) {
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	defer context = previous
	wire: [512]u8
	_, error := request_encode_content(wire[:], {method = .GET, url = "http://example.test"}, .Keep_Alive, .Identity)
	testing.expect_value(t, error.kind, .None)

	for value in ([]string {
			"bad token",
			"\"close\"",
			"clo/se",
			"close;foo",
			"keep-alive=1",
			"close, bad token",
			"keep-alive, clo\x00se",
		}) {
		head := Response_Head {
			status       = 200,
			version      = "HTTP/1.1",
			framing      = .Length,
			header_count = 1,
		}
		head.headers[0] = {"Connection", value}
		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expect(t, !allowed && e.kind != .None)
	}

	for count in ([]int{-1, http.MAX_HEADERS + 1}) {
		head := Response_Head {
			status       = 200,
			version      = "HTTP/1.1",
			framing      = .Length,
			header_count = count,
		}

		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expect(t, !allowed && e.kind != .None)
	}

	for status in ([]int{99, 600}) {
		head := Response_Head {
			status  = status,
			version = "HTTP/1.1",
			framing = .Length,
		}

		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expect(t, !allowed && e.kind != .None)
	}

	malformed := Response_Head {
		status  = 200,
		version = "HTTP/1.1",
		framing = cast(Framing)99,
	}

	allowed_frame, frame_error := response_reuse_allowed(&malformed, "GET")
	testing.expect(t, !allowed_frame && frame_error.kind != .None)
	malformed = Response_Head {
		status       = 200,
		version      = "HTTP/1.1",
		framing      = .Length,
		header_count = 1,
	}

	malformed.headers[0] = {"bad name", "yes"}
	allowed_frame, frame_error = response_reuse_allowed(&malformed, "GET")
	testing.expect(t, !allowed_frame && frame_error.kind != .None)
	head, _, decode := response_header_decode(
		transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: extension, keep-alive\r\n\r\n"),
	)
	testing.expect_value(t, decode.kind, .None)
	allowed, e := response_reuse_allowed(&head, "GET")
	testing.expect(t, allowed && e.kind == .None)
}
