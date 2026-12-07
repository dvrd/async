package v1

import http "shared:async/http"
import "core:bytes"
import "core:mem"
import "core:testing"
import "core:strings"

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
		// A 204 ends at its head; a Content-Length of 0 changes nothing.
		{"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", "GET", true},
		{"HTTP/1.1 304 Not Modified\r\n\r\n", "GET", true},
		{"HTTP/1.1 100 Continue\r\n\r\n", "GET", false},
		{"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", "GET", false},
		{"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n", "GET", false},
		{"HTTP/1.1 200 Connected\r\nContent-Length: 0\r\n\r\n", "CONNECT", false},
		{"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", "CONNECT", true},
		{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "CUSTOM", true},
		{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", "GET", false},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\n", "GET", false},
	}

	for sample in cases {
		head, n, error := response_header_decode(transmute([]u8)sample.wire)
		testing.expect(t, error == nil && n == len(sample.wire))
		allowed, e := response_reuse_allowed(&head, sample.method)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, allowed, sample.reuse)
	}
}

@(test)
persistence_response_invalid_and_borrowed_views :: proc(t: ^testing.T) {
	source := "HTTP/1.1 200 OK\r\nX-Test: owned-by-source\r\nContent-Length: 2\r\n\r\nxyTAIL"
	wire: [256]u8
	n := copy(wire[:], transmute([]u8)source)
	head, consumed, error := response_header_decode(wire[:n])
	testing.expect_value(t, error, nil)
	testing.expect_value(t, string(wire[consumed:n]), "xyTAIL")
	testing.expect(t, raw_data(head.version) == raw_data(wire[:]) && head.version == "HTTP/1.1")
	testing.expect_value(t, head.headers[0].value, "owned-by-source")
	wire[7] = '0'
	testing.expect_value(t, head.version, "HTTP/1.0")
	reusable, e := response_reuse_allowed(&head, "GET")
	testing.expect(t, e == nil && !reusable)

	for at in 0 ..< consumed {
		_, _, partial := response_header_decode(wire[:at])
		testing.expect(t, partial != nil)
	}

	for bad in ([]string {
			"HTTP/2.0 200 OK\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
		}) {
		_, _, bad_error := response_header_decode(transmute([]u8)bad)
		testing.expect(t, bad_error != nil)
	}

	head, _, error = response_header_decode(transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	testing.expect_value(t, error, nil)

	for method in ([]string{"", "bad method", "G\x00ET"}) {
		reuse, invalid := response_reuse_allowed(&head, method)
		testing.expect(t, !reuse && invalid != nil)
	}

	_, invalid := response_reuse_allowed(nil, "GET")
	testing.expect(t, invalid != nil)
	head.version = "HTTP/9.9"
	_, invalid = response_reuse_allowed(&head, "GET")
	testing.expect(t, invalid != nil)
}

@(test)
persistence_allocation_free_and_connection_token_validation :: proc(t: ^testing.T) {
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	defer context = previous
	wire: [512]u8
	_, error := request_encode_content(wire[:], {method = .GET, url = "http://example.test"}, .Keep_Alive, .Identity)
	testing.expect_value(t, error, nil)

	// A member that is not a token is a persistence signal the client cannot
	// read: the response stands and the connection closes after it (RFC 9110
	// section 5.6.1). A value that is no field value at all stays an error.
	for value in ([]string {
			"bad token",
			"\"close\"",
			"clo/se",
			"close;foo",
			"keep-alive=1",
			"close, bad token",
			"keep-alive, @invalid",
			"jndi{ldap127",
		}) {
		head := Response_Head {
			status       = 200,
			version      = "HTTP/1.1",
			framing      = .Length,
			header_count = 1,
		}
		head.headers[0] = {"Connection", value}
		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expectf(t, !allowed && e == nil, "%q: %v %v", value, allowed, e)
	}
	{
		head := Response_Head {
			status       = 200,
			version      = "HTTP/1.1",
			framing      = .Length,
			header_count = 1,
		}
		head.headers[0] = {"Connection", "keep-alive, clo\x00se"}
		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expect(t, !allowed && e != nil)
	}

	for count in ([]int{-1, http.MAX_HEADERS + 1}) {
		head := Response_Head {
			status       = 200,
			version      = "HTTP/1.1",
			framing      = .Length,
			header_count = count,
		}

		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expect(t, !allowed && e != nil)
	}

	// 600-999 is a final response a client treats as a 5xx (RFC 9110
	// section 15); below 100 and above 999 is no status.
	for status in ([]int{600, 999}) {
		head := Response_Head {
			status  = status,
			version = "HTTP/1.1",
			framing = .Length,
		}

		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expect(t, allowed && e == nil)
	}

	for status in ([]int{99, 1000}) {
		head := Response_Head {
			status  = status,
			version = "HTTP/1.1",
			framing = .Length,
		}

		allowed, e := response_reuse_allowed(&head, "GET")
		testing.expect(t, !allowed && e != nil)
	}

	malformed := Response_Head {
		status  = 200,
		version = "HTTP/1.1",
		framing = cast(Framing)99,
	}

	allowed_frame, frame_error := response_reuse_allowed(&malformed, "GET")
	testing.expect(t, !allowed_frame && frame_error != nil)
	malformed = Response_Head {
		status       = 200,
		version      = "HTTP/1.1",
		framing      = .Length,
		header_count = 1,
	}

	malformed.headers[0] = {"bad name", "yes"}
	allowed_frame, frame_error = response_reuse_allowed(&malformed, "GET")
	testing.expect(t, !allowed_frame && frame_error != nil)
	head, _, decode := response_header_decode(
		transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: extension, keep-alive\r\n\r\n"),
	)
	testing.expect_value(t, decode, nil)
	allowed, e := response_reuse_allowed(&head, "GET")
	testing.expect(t, allowed && e == nil)
}

@(test)
server_profiles_preserve_golden_wire_and_original_encoder :: proc(t: ^testing.T) {
	for sample in ([]struct {
			head:    http.Response_Head,
			profile: Response_Profile,
			method:  http.Method,
			wire:    string,
		} {
			{
				{status = 200, headers = {{"X-Test", "yes"}}, content_length = 3},
				.Close,
				.GET,
				"HTTP/1.1 200 OK\r\nX-Test: yes\r\nContent-Length: 3\r\nConnection: close\r\n\r\n",
			},
			{
				{status = 200, content_length = 3},
				.Keep_Alive,
				.HEAD,
				"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\n",
			},
			{{status = 200, content_length = -1}, .Close, .GET, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"},
			{
				{
					status = 101,
					headers = {{"Upgrade", "websocket"}, {"Sec-WebSocket-Accept", "test"}},
					content_length = 0,
				},
				.Upgrade,
				.GET,
				"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: test\r\nConnection: Upgrade\r\n\r\n",
			},
			{
				{status = 204, content_length = 0},
				.Keep_Alive,
				.GET,
				"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
			},
			{
				{status = 304, content_length = 0},
				.Close,
				.GET,
				"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
			},
		}) {
		buffer: [512]u8
		n, error := response_head_encode_profile(buffer[:], sample.head, sample.profile, sample.method)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, string(buffer[:n]), sample.wire)
	}

	buffer: [512]u8
	n, error := response_head_encode(buffer[:], {status = 200, headers = {{"X-Test", "yes"}}, content_length = 3})
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\nX-Test: yes\r\n\r\n",
	)
}

@(test)
server_profile_rejections_leave_destination_unchanged :: proc(t: ^testing.T) {
	for sample in ([]struct {
			head:    http.Response_Head,
			profile: Response_Profile,
			method:  http.Method,
			kind:    http.HTTP_Error,
		} {
			{{status = 200, content_length = -1}, .Keep_Alive, .GET, .Invalid_Config},
			{{status = 200, content_length = 0}, .Upgrade, .GET, .Invalid_Config},
			{{status = 101, content_length = 0}, .Upgrade, .GET, .Invalid_Header},
			{{status = 101, headers = {{"Upgrade", ""}}, content_length = 0}, .Upgrade, .GET, .Invalid_Header},
			{{status = 101, headers = {{"Upgrade", " \t "}}, content_length = 0}, .Upgrade, .GET, .Invalid_Header},
			{{status = 101, content_length = 0}, .Close, .GET, .Invalid_Config},
			{{status = 101, content_length = 0}, .Keep_Alive, .GET, .Invalid_Config},
			{{status = 200, content_length = 0}, cast(Response_Profile)99, .GET, .Invalid_Config},
			{{status = 99, content_length = 0}, .Close, .GET, .Invalid_Status},
			{{status = 204, content_length = 1}, .Close, .GET, .Invalid_Content_Length},
			{{status = 200, content_length = -2}, .Close, .GET, .Invalid_Content_Length},
			{{status = 200, content_length = 0}, .Close, cast(http.Method)99, .Invalid_Method},
			{{status = 200, headers = {{"bad name", "value"}}, content_length = 0}, .Close, .GET, .Invalid_Header},
			{
				{status = 200, headers = {{"X-Test", "bad\r\nvalue"}}, content_length = 0},
				.Close,
				.GET,
				.Invalid_Header,
			},
			{{status = 200, headers = {{"Upgrade", "websocket"}}, content_length = 0}, .Close, .GET, .Reserved_Header},
		}) {
		buffer: [512]u8
		for &b in buffer {
			b = 42
		}
		before := buffer
		n, error := response_head_encode_profile(buffer[:], sample.head, sample.profile, sample.method)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, error, sample.kind)
		testing.expect(t, bytes.equal(buffer[:], before[:]))
	}

	for field in ([?]string {
			"content-length",
			"TRANSFER-ENCODING",
			"Connection",
			"Keep-Alive",
			"Proxy-Connection",
			"Trailer",
			"TE",
		}) {
		buffer: [256]u8
		for &b in buffer {
			b = 42
		}
		before := buffer
		n, error := response_head_encode_profile(
			buffer[:],
			{status = 101, headers = {{field, "x"}}, content_length = 0},
			.Upgrade,
		)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, error, .Reserved_Header)
		testing.expect(t, bytes.equal(buffer[:], before[:]))
	}
}

@(test)
server_profile_bounds_and_aliasing_are_preflight_checks :: proc(t: ^testing.T) {
	buffer: [8192]u8
	head := http.Response_Head {
		status         = 200,
		content_length = 0,
	}

	n, error := response_head_encode_profile(buffer[:], head, .Close)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, n, 57)
	fit, fit_error := response_head_encode_profile(buffer[:n], head, .Close, max_bytes = n)
	testing.expect_value(t, fit_error, nil)
	testing.expect_value(t, fit, n)
	for &b in buffer {
		b = 42
	}
	before := buffer
	_, error = response_head_encode_profile(buffer[:n - 1], head, .Close)
	testing.expect_value(t, error, .Destination_Undersized)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
	_, error = response_head_encode_profile(buffer[:], head, .Close, max_bytes = n - 1)
	testing.expect_value(t, error, .Header_Oversized)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
	_, error = response_head_encode_profile(buffer[:], head, .Close, max_bytes = -1)
	testing.expect_value(t, error, .Invalid_Config)
	_, error = response_head_encode_profile(buffer[:], head, .Close, max_bytes = http.MAX_HEADER_SIZE + 1)
	testing.expect_value(t, error, .Invalid_Config)

	for alias_name in ([?]bool{true, false}) {
		name, value := "X-Test", "yes"

		if alias_name {
			name = string(buffer[:4])
		} else {
			value = string(buffer[:4])
		}

		_, error = response_head_encode_profile(
			buffer[:],
			{status = 200, headers = {{name, value}}, content_length = 0},
			.Close,
		)
		testing.expect_value(t, error, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(buffer[:], before[:]))
	}

	// Historical server lists are byte bounded, not newly limited to128 fields.
	fields: [129]http.Header
	for &field in fields {
		field = {"X", "y"}
	}
	_, error = response_head_encode_profile(
		buffer[:],
		{status = 200, headers = fields[:], content_length = 0},
		.Close,
		max_bytes = 8192,
	)
	testing.expect_value(t, error, nil)
	large: [8192]u8
	for &b in large {
		b = 'x'
	}
	for &b in buffer {
		b = 42
	}
	before = buffer
	_, error = response_head_encode_profile(
		buffer[:],
		{status = 200, headers = {{"X", string(large[:])}}, content_length = 0},
		.Close,
		max_bytes = 8192,
	)
	testing.expect_value(t, error, .Header_Oversized)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
}

@(test)
response_field_faults_name_the_refused_field :: proc(t: ^testing.T) {
	for sample in ([?]struct {
			field:   http.Header,
			profile: Response_Profile,
			length:  i64,
			fault:   Response_Field_Fault,
		} {
			{{"X-Test", "ok"}, .Close, 0, .None},
			{{"bad name", "x"}, .Close, 0, .Invalid_Name},
			{{"X-Test", "bad\nvalue"}, .Close, 0, .Invalid_Value},
			{{"X-Test", "bad\x00value"}, .Close, 0, .Invalid_Value},
			{{"X-Test", "bad\x7fvalue"}, .Close, 0, .Invalid_Value},
			{{"X-Test", "bad\rvalue"}, .Close, 0, .Invalid_Value},
			{{"X-Test", "bad\r\nSet-Cookie: x"}, .Close, 0, .Invalid_Value},
			{{"X-Test", "a b\tc caf\xe9"}, .Close, 0, .None},
			{{"", "x"}, .Close, 0, .Invalid_Name},
			{{"X-Te\x00st", "x"}, .Close, 0, .Invalid_Name},
			{{"X-Te\x7fst", "x"}, .Close, 0, .Invalid_Name},
			{{"X-Test:", "x"}, .Close, 0, .Invalid_Name},
			{{"X-Test\r\nY", "x"}, .Close, 0, .Invalid_Name},
			{{"connection", "close"}, .Close, 0, .Reserved},
			{{"TE", "trailers"}, .Keep_Alive, 0, .Reserved},
			{{"Content-Length", "12"}, .Keep_Alive, 12, .None},
			{{"content-length", "012"}, .Keep_Alive, 12, .None},
			{{"Content-Length", "13"}, .Keep_Alive, 12, .Content_Length_Mismatch},
			{{"Content-Length", "+12"}, .Keep_Alive, 12, .Content_Length_Mismatch},
			{{"Content-Length", ""}, .Keep_Alive, 0, .Content_Length_Mismatch},
			{{"Content-Length", "12"}, .Close, -1, .Content_Length_Mismatch},
			{{"Upgrade", "websocket"}, .Close, 0, .Upgrade_Outside_101},
			{{"Upgrade", " "}, .Upgrade, 0, .Upgrade_Empty},
			{{"Upgrade", "websocket"}, .Upgrade, 0, .None},
		}) {
		testing.expectf(
			t,
			response_field_fault(sample.field, sample.profile, sample.length) == sample.fault,
			"%v: want %v",
			sample.field,
			sample.fault,
		)
	}

	index, fault := response_fields_fault({{"A", "1"}, {"Trailer", "x"}, {"bad name", "x"}}, .Close, 0)
	testing.expect(t, index == 1 && fault == .Reserved)
	index, fault = response_fields_fault({{"A", "1"}}, .Close, 0)
	testing.expect(t, index == -1 && fault == .None)
}

@(test)
matching_content_length_field_is_written_once :: proc(t: ^testing.T) {
	buffer: [256]u8
	n, error := response_head_encode_profile(
		buffer[:],
		{status = 200, headers = {{"X-A", "1"}, {"content-length", "5"}}, content_length = 5},
		.Keep_Alive,
	)
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n",
	)

	// A body-forbidden status drops the restated length instead of sending it.
	n, error = response_head_encode_profile(
		buffer[:],
		{status = 204, headers = {{"Content-Length", "0"}}, content_length = 0},
		.Keep_Alive,
	)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, string(buffer[:n]), "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")

	n, error = response_head_encode_profile(
		buffer[:],
		{status = 200, headers = {{"Content-Length", "6"}}, content_length = 5},
		.Keep_Alive,
	)
	testing.expect(t, n == 0 && error == .Reserved_Header)

	// The exact byte limit excludes the skipped field.
	n, error = response_head_encode_profile(
		buffer[:],
		{status = 200, headers = {{"Content-Length", "5"}}, content_length = 5},
		.Close,
		max_bytes = len("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"),
	)
	testing.expect(t, error == nil && n > 0)
}

// RFC 9110 section 8.6: a 304 and the answer to HEAD may carry the length of
// the representation they do not send.
@(test)
representation_length_is_accepted_on_304_and_head :: proc(t: ^testing.T) {
	buffer: [256]u8
	n, error := response_head_encode_profile(
		buffer[:],
		{status = 304, headers = {{"ETag", "\"a\""}, {"Content-Length", "1234"}}, content_length = 0},
		.Keep_Alive,
	)
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\nContent-Length: 1234\r\nConnection: keep-alive\r\n\r\n",
	)

	// HEAD: the handler's length replaces the declared one instead of joining it.
	n, error = response_head_encode_profile(
		buffer[:],
		{status = 200, headers = {{"content-length", "1234"}}, content_length = 0},
		.Keep_Alive,
		.HEAD,
	)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, string(buffer[:n]), "HTTP/1.1 200 OK\r\ncontent-length: 1234\r\nConnection: keep-alive\r\n\r\n")

	// Without one, HEAD still states the declared length.
	n, error = response_head_encode_profile(buffer[:], {status = 200, content_length = 7}, .Keep_Alive, .HEAD)
	testing.expect_value(t, string(buffer[:n]), "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\n")

	for sample in ([?]struct {
			head:   http.Response_Head,
			method: http.Method,
		} {
			// Still a mismatch where the response has a body of its own.
			{{status = 200, headers = {{"Content-Length", "1234"}}, content_length = 0}, .GET},
			// Not a number, stated twice, or on a status that forbids the field.
			{{status = 304, headers = {{"Content-Length", "12x"}}, content_length = 0}, .GET},
			{{status = 304, headers = {{"Content-Length", "1"}, {"content-length", "2"}}, content_length = 0}, .GET},
			{{status = 204, headers = {{"Content-Length", "5"}}, content_length = 0}, .HEAD},
		}) {
		n, error = response_head_encode_profile(buffer[:], sample.head, .Keep_Alive, sample.method)
		testing.expectf(t, n == 0 && error == .Reserved_Header, "%v accepted", sample.head.headers)
	}

	testing.expect_value(t, response_field_fault({"Content-Length", "9"}, .Close, 0, true), Response_Field_Fault.None)
	index, fault := response_fields_fault({{"Content-Length", "1"}, {"Content-Length", "1"}}, .Close, 0, true)
	testing.expect(t, index == 1 && fault == .Content_Length_Mismatch)
}

// A 426 names the protocols it requires in Upgrade and lists Upgrade in
// Connection (RFC 9110 sections 15.5.22 and 7.8), under any profile.
@(test)
response_426_carries_upgrade :: proc(t: ^testing.T) {
	buffer: [256]u8
	fields := []http.Header{{"Upgrade", "h2c"}}
	n, error := response_head_encode_profile(buffer[:], {status = 426, headers = fields, content_length = 0}, .Close, .GET)
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"HTTP/1.1 426 Upgrade Required\r\nUpgrade: h2c\r\nContent-Length: 0\r\nConnection: close, Upgrade\r\n\r\n",
	)
	n, error = response_head_encode_profile(buffer[:], {status = 426, headers = fields, content_length = 0}, .Keep_Alive, .GET)
	testing.expect(t, error == nil && strings.contains(string(buffer[:n]), "Connection: keep-alive, Upgrade\r\n"))
	_, error = response_head_encode_profile(buffer[:], {status = 426, content_length = 0}, .Close, .GET)
	testing.expect_value(t, error, http.HTTP_Error.Invalid_Header)
	_, error = response_head_encode_profile(buffer[:], {status = 400, headers = fields, content_length = 0}, .Close, .GET)
	testing.expect_value(t, error, http.HTTP_Error.Reserved_Header)
	testing.expect_value(t, response_field_fault({"Upgrade", "h2c"}, .Close, 0, false, 426), Response_Field_Fault.None)
	testing.expect_value(t, response_field_fault({"Upgrade", " "}, .Close, 0, false, 426), Response_Field_Fault.Upgrade_Empty)

	n, error = response_head_encode(buffer[:], {status = 426, headers = fields, content_length = 0})
	testing.expect(t, error == nil && strings.contains(string(buffer[:n]), "Connection: close, Upgrade\r\n"))
	testing.expect(t, strings.contains(string(buffer[:n]), "Upgrade: h2c\r\n"))
	_, error = response_head_encode(buffer[:], {status = 426, content_length = 0})
	testing.expect_value(t, error, http.HTTP_Error.Invalid_Header)
	_, error = response_head_encode(buffer[:], {status = 200, headers = fields, content_length = 0})
	testing.expect_value(t, error, http.HTTP_Error.Reserved_Header)
}

@(test)
stream_response_framing_is_explicit_and_bounded :: proc(t: ^testing.T) {
	buffer: [4096]u8

	for profile in ([]Response_Profile{.Close, .Keep_Alive}) {
		for method in ([]http.Method{.GET, .HEAD}) {
			for length in ([]i64{-1, 0, 4096}) {
				n, e := response_stream_head_encode(
					buffer[:],
					{status = 200, content_length = length},
					profile,
					method,
				)
				testing.expect_value(t, e, nil)
				text := string(buffer[:n])
				testing.expect_value(
					t,
					strings.contains(text, "Transfer-Encoding: chunked\r\n"),
					length < 0 && method != .HEAD,
				)
				testing.expect_value(t, strings.contains(text, "Content-Length:"), length >= 0)
				_, e = response_stream_head_encode(
					buffer[:n - 1],
					{status = 200, content_length = length},
					profile,
					method,
				)
				testing.expect_value(t, e, .Destination_Undersized)
			}
		}
	}

	for status in ([]int{204, 304}) {
		n, e := response_stream_head_encode(buffer[:], {status = status, content_length = -1}, .Keep_Alive)
		testing.expect_value(t, e, nil)
		testing.expect(t, !strings.contains(string(buffer[:n]), "Transfer-Encoding:"))
		testing.expect(t, !strings.contains(string(buffer[:n]), "Content-Length:"))
	}

	_, e := response_head_encode_profile(buffer[:], {status = 200, content_length = -1}, .Keep_Alive)
	testing.expect_value(t, e, .Invalid_Config)

	for field in ([]http.Header{{"Content-Length", "1"}, {"Transfer-Encoding", "chunked"}, {"Connection", "close"}}) {
		buffer[0] = 42
		_, e = response_stream_head_encode(
			buffer[:],
			{status = 200, content_length = -1, headers = {field}},
			.Keep_Alive,
		)
		testing.expect_value(t, e, .Reserved_Header)
		testing.expect_value(t, buffer[0], u8(42))
	}
}

// SP and HTAB at either end of a field value are not part of it (RFC 9110
// section 5.5): the encoder writes each value without them, so a handler's
// padded value goes out as HTTP/2 and HTTP/3 send it. Other control bytes
// stay refused.
@(test)
server_profile_trims_padded_field_values :: proc(t: ^testing.T) {
	buffer: [512]u8
	head := http.Response_Head {
		status         = 200,
		content_length = 2,
		headers        = {{"X-A", " a"}, {"X-B", "b\t"}, {"X-C", " \tc d \t"}, {"X-E", "  "}, {"Content-Length", " 2 "}},
	}
	n, error := response_head_encode_profile(buffer[:], head, .Keep_Alive)
	testing.expect_value(t, error, nil)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"HTTP/1.1 200 OK\r\nX-A: a\r\nX-B: b\r\nX-C: c d\r\nX-E: \r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n",
	)
	// The bound counts the trimmed value.
	fit, fit_error := response_head_encode_profile(buffer[:n], head, .Keep_Alive, max_bytes = n)
	testing.expect_value(t, fit_error, nil)
	testing.expect_value(t, fit, n)

	streamed, stream_error := response_stream_head_encode(buffer[:], {status = 200, content_length = -1, headers = {{"X-A", "\ta "}}}, .Keep_Alive)
	testing.expect_value(t, stream_error, nil)
	testing.expect(t, strings.contains(string(buffer[:streamed]), "\r\nX-A: a\r\n"))

	upgraded, upgrade_error := response_head_encode_profile(buffer[:], {status = 101, content_length = -1, headers = {{"Upgrade", " websocket "}}}, .Upgrade)
	testing.expect_value(t, upgrade_error, nil)
	testing.expect(t, strings.contains(string(buffer[:upgraded]), "\r\nUpgrade: websocket\r\n"))

	for value in ([]string{" a\r\n", "\x00 ", " a\x7f", "\nX"}) {
		_, refused := response_head_encode_profile(buffer[:], {status = 200, content_length = 0, headers = {{"X-A", value}}}, .Close)
		testing.expectf(t, refused == http.HTTP_Error.Invalid_Header, "%q: %v", value, refused)
	}
	testing.expect_value(t, response_field_fault({"Content-Length", "\t7 "}, .Close, 7), Response_Field_Fault.None)
	testing.expect_value(t, response_field_fault({"Upgrade", " \t "}, .Upgrade, -1), Response_Field_Fault.Upgrade_Empty)
	testing.expect_value(t, response_field_fault({"X", " \r "}, .Close, -1), Response_Field_Fault.Invalid_Value)
}

// date goes out as the Date field right after the status line of a final
// response (RFC 9110 section 6.6.1); a 101 carries none, a handler's own Date
// field replaces it, and a value that is no field value is refused.
@(test)
response_encoders_write_the_date_field :: proc(t: ^testing.T) {
	DATE :: "Sun, 06 Nov 1994 08:49:37 GMT"
	dst: [256]u8
	n, e := response_head_encode_profile(dst[:], {status = 200, content_length = 2}, .Keep_Alive, date = DATE)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(dst[:n]), "HTTP/1.1 200 OK\r\nDate: " + DATE + "\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n")
	n, e = response_stream_head_encode(dst[:], {status = 404, content_length = -1}, .Close, date = DATE)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(dst[:n]), "HTTP/1.1 404 Not Found\r\nDate: " + DATE + "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
	n, e = response_head_encode_profile(dst[:], {status = 101, content_length = -1, headers = {{"Upgrade", "x"}}}, .Upgrade, date = DATE)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(dst[:n]), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n")
	n, e = response_head_encode_profile(dst[:], {status = 200, content_length = 0, headers = {{"date", "Mon, 07 Nov 1994 08:49:37 GMT"}}}, .Close, date = DATE)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(dst[:n]), "HTTP/1.1 200 OK\r\ndate: Mon, 07 Nov 1994 08:49:37 GMT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	_, e = response_head_encode_profile(dst[:], {status = 200, content_length = 0}, .Close, date = "a\r\nb")
	testing.expect_value(t, e, http.Error(.Invalid_Header))
	// The date counts toward max_bytes.
	plain, _ := response_head_encode_profile(dst[:], {status = 200, content_length = 0}, .Close)
	_, e = response_head_encode_profile(dst[:], {status = 200, content_length = 0}, .Close, max_bytes = plain, date = DATE)
	testing.expect_value(t, e, http.Error(.Header_Oversized))
}

// A status without a reason phrase in status_text keeps the SP before the
// empty reason (RFC 9112 section 4); a 205 carries no content (RFC 9110
// section 15.3.6).
@(test)
response_encoders_status_without_reason_and_205 :: proc(t: ^testing.T) {
	dst: [256]u8
	n, e := response_head_encode_profile(dst[:], {status = 428, content_length = 0}, .Close)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(dst[:n]), "HTTP/1.1 428 \r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	_, e = response_head_encode_profile(dst[:], {status = 205, content_length = 3}, .Close)
	testing.expect_value(t, e, http.Error(.Invalid_Content_Length))
	n, e = response_head_encode_profile(dst[:], {status = 205, content_length = 0}, .Close)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, string(dst[:n]), "HTTP/1.1 205 \r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}
