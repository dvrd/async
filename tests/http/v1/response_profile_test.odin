package v1

import http "shared:async/http"
import "core:bytes"
import "core:strings"
import "core:testing"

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
		testing.expect_value(t, error.kind, .None)
		testing.expect_value(t, string(buffer[:n]), sample.wire)
	}

	buffer: [512]u8
	n, error := response_head_encode(buffer[:], {status = 200, headers = {{"X-Test", "yes"}}, content_length = 3})
	testing.expect_value(t, error.kind, .None)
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
			kind:    http.Error_Kind,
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
		testing.expect_value(t, error.kind, sample.kind)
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
		testing.expect_value(t, error.kind, .Reserved_Header)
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
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, n, 57)
	fit, fit_error := response_head_encode_profile(buffer[:n], head, .Close, max_bytes = n)
	testing.expect_value(t, fit_error.kind, .None)
	testing.expect_value(t, fit, n)
	for &b in buffer {
		b = 42
	}
	before := buffer
	_, error = response_head_encode_profile(buffer[:n - 1], head, .Close)
	testing.expect_value(t, error.kind, .Destination_Undersized)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
	_, error = response_head_encode_profile(buffer[:], head, .Close, max_bytes = n - 1)
	testing.expect_value(t, error.kind, .Header_Oversized)
	testing.expect(t, bytes.equal(buffer[:], before[:]))
	_, error = response_head_encode_profile(buffer[:], head, .Close, max_bytes = -1)
	testing.expect_value(t, error.kind, .Invalid_Config)
	_, error = response_head_encode_profile(buffer[:], head, .Close, max_bytes = http.MAX_HEADER_SIZE + 1)
	testing.expect_value(t, error.kind, .Invalid_Config)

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
		testing.expect_value(t, error.kind, .Overlapping_Buffers)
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
	testing.expect_value(t, error.kind, .None)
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
	testing.expect_value(t, error.kind, .Header_Oversized)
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
	testing.expect_value(t, error.kind, http.Error_Kind.None)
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
	testing.expect_value(t, error.kind, http.Error_Kind.None)
	testing.expect_value(t, string(buffer[:n]), "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")

	n, error = response_head_encode_profile(
		buffer[:],
		{status = 200, headers = {{"Content-Length", "6"}}, content_length = 5},
		.Keep_Alive,
	)
	testing.expect(t, n == 0 && error.kind == .Reserved_Header)

	// The exact byte limit excludes the skipped field.
	n, error = response_head_encode_profile(
		buffer[:],
		{status = 200, headers = {{"Content-Length", "5"}}, content_length = 5},
		.Close,
		max_bytes = len("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"),
	)
	testing.expect(t, error.kind == .None && n > 0)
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
	testing.expect_value(t, error.kind, http.Error_Kind.None)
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
	testing.expect_value(t, error.kind, http.Error_Kind.None)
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
		testing.expectf(t, n == 0 && error.kind == .Reserved_Header, "%v accepted", sample.head.headers)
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
	testing.expect_value(t, error.kind, http.Error_Kind.None)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"HTTP/1.1 426 Upgrade Required\r\nUpgrade: h2c\r\nContent-Length: 0\r\nConnection: close, Upgrade\r\n\r\n",
	)
	n, error = response_head_encode_profile(buffer[:], {status = 426, headers = fields, content_length = 0}, .Keep_Alive, .GET)
	testing.expect(t, error.kind == .None && strings.contains(string(buffer[:n]), "Connection: keep-alive, Upgrade\r\n"))
	_, error = response_head_encode_profile(buffer[:], {status = 426, content_length = 0}, .Close, .GET)
	testing.expect_value(t, error.kind, http.Error_Kind.Invalid_Header)
	_, error = response_head_encode_profile(buffer[:], {status = 400, headers = fields, content_length = 0}, .Close, .GET)
	testing.expect_value(t, error.kind, http.Error_Kind.Reserved_Header)
	testing.expect_value(t, response_field_fault({"Upgrade", "h2c"}, .Close, 0, false, 426), Response_Field_Fault.None)
	testing.expect_value(t, response_field_fault({"Upgrade", " "}, .Close, 0, false, 426), Response_Field_Fault.Upgrade_Empty)

	n, error = response_head_encode(buffer[:], {status = 426, headers = fields, content_length = 0})
	testing.expect(t, error.kind == .None && strings.contains(string(buffer[:n]), "Connection: close, Upgrade\r\n"))
	testing.expect(t, strings.contains(string(buffer[:n]), "Upgrade: h2c\r\n"))
	_, error = response_head_encode(buffer[:], {status = 426, content_length = 0})
	testing.expect_value(t, error.kind, http.Error_Kind.Invalid_Header)
	_, error = response_head_encode(buffer[:], {status = 200, headers = fields, content_length = 0})
	testing.expect_value(t, error.kind, http.Error_Kind.Reserved_Header)
}

// Every head response_head_encode accepts is one the decoder reads: the field
// lines the encoder adds count toward the decoder's limit. (The profile
// encoders are bounded by octets only, by design.)
@(test)
response_head_encode_stays_within_the_decoders_field_limit :: proc(t: ^testing.T) {
	fields: [http.MAX_HEADERS]http.Header

	for &field in fields {
		field = {"x", "v"}
	}

	buffer: [4096]u8

	for count in ([]int{http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS, http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS + 1}) {
		accepted := count == http.MAX_HEADERS - RESPONSE_GENERATED_FIELDS
		head := http.Response_Head{status = 200, headers = fields[:count], content_length = 5}
		n, error := response_head_encode(buffer[:], head)
		testing.expect_value(t, error.kind, http.Error_Kind.None if accepted else http.Error_Kind.Header_Limit)

		if accepted {
			_, _, decoded := response_header_decode(buffer[:n])
			testing.expect_value(t, decoded.kind, http.Error_Kind.None)
		}
	}
}
