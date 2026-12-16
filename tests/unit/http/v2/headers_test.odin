package http2

import "core:mem"
import rt "base:runtime"
import "core:testing"
import "shared:async/http/hpack"
import "shared:async/budget"
import "shared:async/http"

@(test)
h2_headers_requests :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	// RFC9113 8.8.1 example with split cookie preserving never-indexed.
	fields := [8]hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/resource", false},
		{"host", "EXAMPLE.org:443", false},
		{"accept", "image/jpeg", false},
		{"cookie", "a=b", true},
		{"cookie", "c=d", false},
	}

	summary, e := headers_validate(fields[:], .Request)
	testing.expect_value(t, e, nil)
	testing.expect(t, raw_data(summary.fields) == raw_data(fields[:]))
	testing.expect_value(t, summary.fields[6].never_indexed, true)

	for method in ([5]string{"MKACTIVITY", "Foo!#$%&'*+-.^_`|~09", "OPTIONS", "get", "CONNECTX"}) {
		fields[0].value = method; _, error := headers_validate(fields[:], .Request)
		testing.expect_value(t, error, nil)
	}

	fields[0].value = "OPTIONS"; fields[3].value = "*"
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e, nil)
	fields[0].value = "GET"; fields[3].value = "/a%2Fb?q=%FF&x=1"
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e, nil)
	fields[1].value = "custom+v1"; fields[3].value = "/path?q=ok"; fields[4].value = "example.org"
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e, nil)
	fields[3].value = ""
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e, nil)
	fields[1].value = "https"; fields[3].value = "/"

	for pair in ([5][2]string {
			{"Ex%61mple.org", "example.ORG:00443"},
			{"[2001:0db8::1]", "[2001:db8:0:0:0:0:0:1]:443"},
			{"example.org:443", "example.org"},
			{"example.org:0443", "EXAMPLE.ORG"},
			{"[v1.example]", "[V1.EXAMPLE]:443"},
		}) {
		fields[2].value = pair[0]; fields[4].value = pair[1]
		_, error := headers_validate(fields[:], .Request); testing.expect_value(t, error, nil)
	}

	connect := [2]hpack.Field{{":method", "CONNECT", false}, {":authority", "proxy.example:8443", false}}
	_, e = headers_validate(connect[:], .Request); testing.expect_value(t, e, nil)
	extended := [5]hpack.Field {
		{":method", "CONNECT", false},
		{":authority", "example.org", false},
		{":scheme", "https", false},
		{":path", "/chat", false},
		{":protocol", "Custom.Token-1", false},
	}

	_, e = headers_validate(extended[:], .Request); testing.expect_value(t, e, Error_Code.Protocol_Error)
	options := DEFAULT_HEADER_OPTIONS; options.extended_connect_enabled = true
	_, e = headers_validate(extended[:], .Request, options); testing.expect_value(t, e, nil)

	// An extended CONNECT carries :scheme, :path and :authority, a path that
	// starts with "/", and one :protocol (RFC 8441 section 4); each lack is a
	// malformed request.
	for missing in 1 ..< 4 {
		short: [4]hpack.Field
		at := 0

		for field, i in extended {
			if i != missing {
				short[at] = field; at += 1
			}
		}

		_, error := headers_validate(short[:], .Request, options)
		testing.expectf(t, error == Error_Code.Protocol_Error, "without %s", extended[missing].name)
	}

	for path in ([3]string{"chat", "", "*"}) {
		extended[3].value = path; _, error := headers_validate(extended[:], .Request, options)
		testing.expectf(t, error == Error_Code.Protocol_Error, "%q", path)
	}

	extended[3].value = "/chat"
	twice := [6]hpack.Field{extended[0], extended[1], extended[2], extended[3], extended[4], {":protocol", "websocket", false}}
	_, e = headers_validate(twice[:], .Request, options); testing.expect_value(t, e, Error_Code.Protocol_Error)

	for method in ([3]string{"GET", "POST", "connect"}) {
		extended[0].value = method; _, error := headers_validate(extended[:], .Request, options)
		testing.expectf(t, error == Error_Code.Protocol_Error, "%q", method)
	}

	// :protocol is a token (RFC 8441 section 4, an Upgrade token), matched
	// without regard to case: WEBSOCKET passes, a value with a space does
	// not. A CONNECT with :scheme and :path but no :protocol is malformed
	// (RFC 9113 section 8.5).
	extended[0].value = "CONNECT"
	extended[4].value = "WEBSOCKET"
	_, e = headers_validate(extended[:], .Request, options); testing.expect_value(t, e, nil)
	extended[4].value = "websocket mqtt"
	_, e = headers_validate(extended[:], .Request, options); testing.expect_value(t, e, Error_Code.Protocol_Error)
	_, e = headers_validate(extended[:4], .Request, options); testing.expect_value(t, e, Error_Code.Protocol_Error)
}

// RFC 9113 section 8.3.1: a server SHOULD treat a request as malformed when
// its Host identifies another entity than :authority. The owner kept that
// (it guards against virtual-host confusion; Envoy routes on :authority
// instead): a Host that names another host or port is a PROTOCOL_ERROR,
// one that names the same entity, case and the scheme's default port
// aside, passes.
@(test)
h2_headers_host_must_match_the_authority :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	request := [5]hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "one.example.com", false},
		{":path", "/", false},
		{"host", "", false},
	}
	for host in ([4]string{"two.example.com", "one.example.com:8443", "one.example.com.evil", "example.com"}) {
		request[4].value = host
		_, error := headers_validate(request[:], .Request)
		testing.expectf(t, error == Error_Code.Protocol_Error, "host %q: %v", host, error)
	}
	for host in ([3]string{"one.example.com", "ONE.Example.COM", "one.example.com:443"}) {
		request[4].value = host
		_, error := headers_validate(request[:], .Request)
		testing.expectf(t, error == nil, "host %q: %v", host, error)
	}
}

@(test)
h2_headers_malformed :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	base := [5]hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"x-test", "ok", true},
	}

	mutations := []struct {
		index:       int,
		name, value: string,
	} {
		{0, ":method", ""},
		{0, ":method", "GET /"},
		{0, ":method", "GÉT"},
		{1, ":scheme", "1https"},
		{1, ":scheme", "http s"},
		{2, ":authority", ""},
		{2, ":authority", "user@example.org"},
		{2, ":authority", "exa mple.org"},
		{2, ":authority", "[garbage]"},
		{2, ":authority", "a:b:c"},
		{2, ":authority", "a:xyz"},
		{2, ":authority", "a%GG"},
		{2, ":authority", "a/evil"},
		{2, ":authority", "a:"},
		{2, ":authority", "a:0"},
		{2, ":authority", "a:00"},
		{2, ":authority", "[::1]:"},
		{2, ":authority", "[::1]:0"},
		{2, ":authority", "a:65536"},
		{2, ":authority", "[::1]:70000"},
		{2, ":authority", "[fe80::1%25eth0]"},
		{3, ":path", ""},
		{3, ":path", "relative"},
		{3, ":path", "/a#fragment"},
		{3, ":path", "/a b"},
		{3, ":path", "*"},
		{4, ":unknown", "a"},
		{4, ":status", "200"},
		{4, ":method", "POST"},
		{4, "X-test", "ok"},
		{4, "x:test", "ok"},
		{4, "", "ok"},
		{4, "connection", "close"},
		{4, "proxy-connection", "x"},
		{4, "keep-alive", "x"},
		{4, "transfer-encoding", "chunked"},
		{4, "upgrade", "h2c"},
		{4, "te", "gzip"},
		{4, "te", "trailers, trailers"},
		{4, "host", "evil.org"},
		{4, "host", "example.org:80"},
		{4, "x", " bad"},
		{4, "x", "bad\t"},
		{4, "x", "bad\x00"},
		{4, "x", "a\rb"},
		{4, "x", "a\nb"},
		{4, "x", "a\x01b"},
		{4, "x", "a\x7fb"},
	}

	for sample in mutations {
		fields := base; fields[sample.index] = {sample.name, sample.value, false}
		_, e := headers_validate(fields[:], .Request)
		testing.expect_value(t, e, Error_Code.Protocol_Error)
		testing.expect_value(t, e, Error_Code.Protocol_Error)
		testing.expect_value(t, fields[sample.index].value, sample.value)
	}

	swapped := base; swapped[3], swapped[4] = swapped[4], swapped[3]
	_, e := headers_validate(swapped[:], .Request); testing.expect_value(t, e, Error_Code.Protocol_Error)

	for count in 0 ..< 4 {
		_, error := headers_validate(base[:count], .Request); testing.expect_value(t, error, Error_Code.Protocol_Error)
	}

	response := [2]hpack.Field{{":status", "200", false}, {"x", "", false}}

	for value in ([9]string{"", "99", "000", "099", "2000", "2x0", "101", "200 ", "6x0"}) {
		response[0].value = value; _, error := headers_validate(response[:], .Response)
		testing.expect_value(t, error, Error_Code.Protocol_Error)
	}

	// RFC 9110 15: 600-999 is a final response processed like a 5xx.
	for status in ([7]string{"100", "103", "204", "304", "599", "600", "999"}) {
		response[0].value = status; _, error := headers_validate(response[:], .Response)
		testing.expect_value(t, error, nil)
	}

	// RFC 9110 section 6.5.1: the names http.trailer_field_forbidden lists
	// (framing, routing, authentication, cookies) are malformed in trailers.
	for name in ([10]string{":status", ":method", "content-length", "host", "te", "set-cookie", "cookie", "authorization", "location", "content-type"}) {
		f := [1]hpack.Field{{name, "0", false}}; _, error := headers_validate(f[:], .Trailers)
		testing.expect_value(t, error, Error_Code.Protocol_Error)
	}
	for name in ([2]string{"grpc-status", "server-timing"}) {
		f := [1]hpack.Field{{name, "0", false}}; _, error := headers_validate(f[:], .Trailers)
		testing.expect_value(t, error, nil)
	}

	connect := [4]hpack.Field {
		{":method", "CONNECT", false},
		{":authority", "example.org", false},
		{":scheme", "https", false},
		{":path", "/", false},
	}

	for fields in ([3][]hpack.Field{connect[:2], connect[:3], connect[:]}) {
		_, error := headers_validate(fields, .Request); testing.expect_value(t, error, Error_Code.Protocol_Error)
	}
}

@(test)
h2_headers_lengths_bounds :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	response := [2]hpack.Field {
		{":status", "200", false},
		{"content-length", "042", true},
	}

	summary, e := headers_validate(response[:], .Response); testing.expect_value(t, e, nil)
	value, present := summary.content_length.?; testing.expect(t, present); testing.expect_value(t, value, u64(42))

	// One value only: a list is malformed even when its values agree, as on
	// HTTP/1 and HTTP/3.
	for bad in ([13]string {
			"",
			"-1",
			"+1",
			"1.0",
			"42,",
			"42,,42",
			"42,43",
			"42, 042",
			"42,42",
			", 42",
			"18446744073709551616",
			"0x2a",
			"42 garbage",
		}) {
		fields := response; fields[1].value = bad; _, error := headers_validate(fields[:], .Response)
		testing.expect_value(t, error, Error_Code.Protocol_Error)
	}

	// So is a second field line, even an identical one.
	repeated := [3]hpack.Field{{":status", "200", false}, {"content-length", "42", false}, {"content-length", "42", true}}
	_, e = headers_validate(repeated[:], .Response); testing.expect_value(t, e, Error_Code.Protocol_Error)

	response[1].value = "018446744073709551615"
	summary, e = headers_validate(response[:], .Response); testing.expect_value(t, e, nil)
	value, present = summary.content_length.?; testing.expect(t, present); testing.expect_value(t, value, max(u64))

	// Content-Length on a 1xx or 204 is the sender's fault (RFC 9110 section
	// 8.6): refused when this side sends it, tolerated when received, as the
	// HTTP/1.1 and HTTP/3 clients do.
	for status in ([3]string{"100", "103", "204"}) {
		response[0].value = status; _, error := headers_validate(response[:], .Response)
		testing.expect_value(t, error, nil)
		sending, _ := message_init(.Response, "GET", .Send)
		_, error = message_headers(&sending, response[:], false)
		testing.expect_value(t, error, Error_Code.Protocol_Error)
		receiving, _ := message_init(.Response, "GET", .Receive)
		_, error = message_headers(&receiving, response[:], status == "204")
		testing.expect_value(t, error, nil)
	}

	response[0].value = "304"; _, e = headers_validate(response[:], .Response); testing.expect_value(t, e, nil)
	simple := [1]hpack.Field{{":status", "200", false}}

	for option in ([3]Header_Options {
			{max_fields = 0, max_list_bytes = 42},
			{max_fields = 1, max_list_bytes = 41},
			{max_fields = 0, max_list_bytes = 0},
		}) {
		_, error := headers_validate(simple[:], .Response, option)
		testing.expect_value(t, error, HTTP2_Error.Header_Section_Oversized)
	}

	_, e = headers_validate(simple[:], .Response, {max_fields = 1, max_list_bytes = 42})
	testing.expect_value(t, e, nil)

	for option in ([4]Header_Options {
			{max_fields = -1},
			{max_fields = 4097},
			{max_fields = 1, max_list_bytes = -1},
			{max_fields = 1, max_list_bytes = 1048577},
		}) {
		_, error := headers_validate(simple[:], .Response, option)
		testing.expect_value(t, error, HTTP2_Error.Invalid_Config)
	}

	_, e = headers_validate(nil, .Trailers, {}); testing.expect_value(t, e, nil)
	storage := make([]u8, 1048576 - 33, rt.heap_allocator())
	defer delete(storage, rt.heap_allocator())
	for &b in storage {b = 'a'}
	field := [1]hpack.Field{{"x", string(storage[:]), false}}
	summary, e = headers_validate(field[:], .Trailers, {max_fields = 1, max_list_bytes = 1048576})
	testing.expect_value(t, e, nil); testing.expect_value(t, summary.list_bytes, 1048576)
	_, e = headers_validate(field[:], .Trailers, {max_fields = 1, max_list_bytes = 1048575})
	testing.expect_value(t, e, HTTP2_Error.Header_Section_Oversized)
}

// Assertions run outside both-panic context so diagnostics can use formatting.
h2_headers_panic_probe :: proc() -> bool {
	context.allocator = mem.panic_allocator(); context.temp_allocator = mem.panic_allocator()
	fields := [4]hpack.Field {
		{":method", "PATCH-RAW", false},
		{":scheme", "custom", false},
		{":path", "", false},
		{"content-length", "2", true},
	}

	state, e := message_init(.Request)

	if e != nil {
		return false
	}

	summary, he := message_headers(&state, fields[:], false)

	if he != nil || !summary.fields[3].never_indexed {
		return false
	}

	return message_data(&state, 2, true) == nil
}

@(test)
h2_headers_octets_and_panic :: proc(t: ^testing.T) {
	testing.expect(t, h2_headers_panic_probe())
	context.allocator = mem.panic_allocator()
	bytes := [3]u8{'a', 0, 'b'}
	fields := [1]hpack.Field{{"x", string(bytes[:]), false}}

	for c in 0 ..< 256 {
		bytes[1] = u8(c)
		_, e := headers_validate(fields[:], .Trailers)
		invalid := c < 32 && c != 9 || c == 127
		testing.expect_value(t, e == Error_Code.Protocol_Error, invalid)
	}

	// Every byte in a name is classified without Unicode/rune normalization.
	for c in 0 ..< 256 {
		bytes[1] = u8(c); fields[0] = {string(bytes[:]), "", false}
		_, e := headers_validate(fields[:], .Trailers)
		expected := false

		for i in 0 ..< len("abcdefghijklmnopqrstuvwxyz0123456789!#$%&' *+-.^_`|~") {
			allowed := "abcdefghijklmnopqrstuvwxyz0123456789!#$%&' *+-.^_`|~"

			if allowed[i] == u8(c) && c != 32 {
				expected = true
			}
		}

		testing.expect_value(t, e == nil, expected)
	}

	descriptors := make([]hpack.Field, 4096, rt.heap_allocator()); defer delete(descriptors, rt.heap_allocator())
	for &field in descriptors {field = {"x", "", false}}
	summary, e := headers_validate(descriptors, .Trailers, {max_fields = 4096, max_list_bytes = 1048576})
	testing.expect_value(t, e, nil); testing.expect_value(t, summary.list_bytes, 4096 * 33)
	_, e = headers_validate(descriptors, .Trailers, {max_fields = 4095, max_list_bytes = 1048576})
	testing.expect_value(t, e, HTTP2_Error.Header_Section_Oversized)
}

@(test)
h2_message_sequence :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	state, e := message_init(.Response, "POST")
	testing.expect_value(t, e, nil)
	initial := state
	testing.expect_value(t, message_data(&state, 0, false), Error_Code.Protocol_Error)
	testing.expect_value(t, state, initial)
	info := [1]hpack.Field{{":status", "100", false}}
	_, e = message_headers(&state, info[:], true)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	testing.expect_value(t, state, initial)

	for status in ([3]string{"100", "103", "199"}) {
		info[0].value = status
		_, error := message_headers(&state, info[:], false)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, state, initial)
	}

	final := [2]hpack.Field{{":status", "200", false}, {"content-length", "5", false}}
	_, e = message_headers(&state, final[:], false)
	testing.expect_value(t, e, nil)
	after_headers := state
	_, e = message_headers(&state, final[:], false)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	testing.expect_value(t, state, after_headers)
	testing.expect_value(t, message_data(&state, 3, false), nil)
	before_bad := state
	testing.expect_value(t, message_data(&state, 3, false), Error_Code.Protocol_Error)
	testing.expect_value(t, state, before_bad)
	testing.expect_value(t, message_data(&state, 1, true), Error_Code.Protocol_Error)
	testing.expect_value(t, state, before_bad)
	trailers := [1]hpack.Field{{"digest", "abc", true}}
	_, e = message_headers(&state, trailers[:], true)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	testing.expect_value(t, state, before_bad)
	testing.expect_value(t, message_data(&state, 2, false), nil)
	before_trailers := state
	_, e = message_headers(&state, trailers[:], false)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	testing.expect_value(t, state, before_trailers)
	summary, te := message_headers(&state, trailers[:], true)
	testing.expect_value(t, te, nil)
	testing.expect_value(t, summary.fields[0].never_indexed, true)
	testing.expect_value(t, state.phase, .Ended)
	done := state
	testing.expect_value(t, message_data(&state, 0, true), Error_Code.Protocol_Error)
	_, e = message_headers(&state, trailers[:], true)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	testing.expect_value(t, state, done)
	request := [4]hpack.Field {
		{":method", "CUSTOM", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"host", "example.org", false},
	}

	req, re := message_init(.Request)
	testing.expect_value(t, re, nil)
	_, e = message_headers(&req, request[:], false)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, message_data(&req, 0, true), nil)
}

@(test)
h2_message_no_content_tunnels :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()

	for sample in ([3][2]string{{"HEAD", "200"}, {"GET", "304"}, {"GET", "204"}}) {
		state, _ := message_init(.Response, sample[0])
		fields := [2]hpack.Field{{":status", sample[1], false}, {"content-length", "999", false}}
		count := 2

		if sample[1] == "204" {
			count = 1
		}

		_, e := message_headers(&state, fields[:count], false)
		testing.expect_value(t, e, nil)
		snapshot := state
		testing.expect_value(t, message_data(&state, 1, false), Error_Code.Protocol_Error)
		testing.expect_value(t, state, snapshot)
		testing.expect_value(t, message_data(&state, 0, true), nil)
		state, _ = message_init(.Response, sample[0])
		_, e = message_headers(&state, fields[:count], true)
		testing.expect_value(t, e, nil)
	}

	response := [3]hpack.Field {
		{":status", "200", false},
		{"content-length", "garbage, -1", true},
		{"transfer-encoding", "chunked", false},
	}

	state, _ := message_init(.Response, "CONNECT")
	_, e := headers_validate(response[:], .Response)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	summary, he := message_headers(&state, response[:], false)
	testing.expect_value(t, he, nil)
	testing.expect_value(t, summary.fields[1].value, "garbage, -1")
	_, present := state.content_length.?
	testing.expect(t, !present && state.tunnel)
	testing.expect_value(t, message_data(&state, 65537, false), nil)
	snapshot := state
	_, e = message_headers(&state, nil, true)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	testing.expect_value(t, state, snapshot)
	testing.expect_value(t, message_data(&state, 1, true), nil)
	sender, _ := message_init(.Response, "CONNECT", .Send)
	_, e = message_headers(&sender, response[:], false)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	response[0].value = "403"
	response[1].value = "0"
	state, _ = message_init(.Response, "CONNECT")
	_, e = message_headers(&state, response[:2], true)
	testing.expect_value(t, e, nil)
	testing.expect(t, !state.tunnel)
	connect := [3]hpack.Field {
		{":method", "CONNECT", false},
		{":authority", "example.org:443", false},
		{"content-length", "0", false},
	}

	state, _ = message_init(.Request)
	_, e = message_headers(&state, connect[:], false)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, message_data(&state, 123, true), nil)
}

@(test)
h2_message_bounds_atomic :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()

	for kind in ([2]Header_Kind{.Trailers, Header_Kind(255)}) {
		_, e := message_init(kind)
		testing.expect_value(t, e, HTTP2_Error.Invalid_Config)
	}

	_, e := message_init(.Response, "bad method")
	testing.expect_value(t, e, HTTP2_Error.Invalid_Input)
	_, e = message_init(.Response, "GET", Message_Direction(255))
	testing.expect_value(t, e, HTTP2_Error.Invalid_Config)
	testing.expect_value(t, message_data(nil, 1, true), HTTP2_Error.Invalid_State)
	_, e = message_headers(nil, nil, true)
	testing.expect_value(t, e, HTTP2_Error.Invalid_State)
	zero: Message_State
	testing.expect_value(t, message_data(&zero, 1, true), HTTP2_Error.Invalid_State)
	fields := [2]hpack.Field{{":status", "200", false}, {"content-length", "18446744073709551615", false}}
	state, _ := message_init(.Response, "GET")
	initial := state
	_, e = message_headers(&state, fields[:], true)
	testing.expect_value(t, e, Error_Code.Protocol_Error)
	testing.expect_value(t, state, initial)
	_, e = message_headers(&state, fields[:], false, {max_fields = 0, max_list_bytes = 0})
	testing.expect_value(t, e, HTTP2_Error.Header_Section_Oversized)
	testing.expect_value(t, state, initial)
	_, e = message_headers(&state, fields[:], false)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, message_data(&state, max(u64) - 1, false), nil)
	snapshot := state
	testing.expect_value(t, message_data(&state, 2, true), Error_Code.Protocol_Error)
	testing.expect_value(t, state, snapshot)
	testing.expect_value(t, message_data(&state, 1, true), nil)
	method := [4]u8{'H', 'E', 'A', 'D'}
	head, _ := message_init(.Response, string(method[:]))
	method[0] = 'D'
	_, e = message_headers(&head, fields[:], true)
	testing.expect_value(t, e, nil)
	testing.expect(t, head.no_content)
}

@(test)
h2_message_empty_trailers :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()

	for status in ([3]string{"200", "204", "304"}) {
		state, _ := message_init(.Response, "HEAD")
		fields := [1]hpack.Field{{":status", status, false}}
		_, e := message_headers(&state, fields[:], false)
		testing.expect_value(t, e, nil)
		snapshot := state
		_, e = message_headers(&state, nil, true)
		testing.expect_value(t, e == nil, status == "200")

		if status != "200" {
			testing.expect_value(t, state, snapshot)
		}
	}
}

// Independent review regressions: RFC9110 9.3.6/15.3.6 and9113 8.3.1.
@(test)
h2_message_review_regressions :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()

	for direction in ([2]Message_Direction{.Receive, .Send}) {
		for status in ([2]string{"204", "205"}) {
			state, _ := message_init(.Response, "CONNECT", direction)
			fields := [3]hpack.Field {
				{":status", status, false},
				{"content-length", "bad", true},
				{"transfer-encoding", "chunked", false},
			}

			count := 3 if direction == .Receive else 1
			summary, e := message_headers(&state, fields[:count], false)
			testing.expect_value(t, e, nil)
			testing.expect(t, state.tunnel && !state.no_content)

			if direction == .Receive {
				testing.expect_value(t, summary.fields[1].value, "bad")
			}

			testing.expect_value(t, message_data(&state, 7, true), nil)

			if direction == .Send {
				state, _ = message_init(.Response, "CONNECT", direction)
				_, e = message_headers(&state, fields[:], false)
				testing.expect_value(t, e, Error_Code.Protocol_Error)
			}
		}
	}

	for direction in ([2]Message_Direction{.Receive, .Send}) {
		state, _ := message_init(.Response, "GET", direction)
		fields := [2]hpack.Field{{":status", "205", false}, {"content-length", "1", false}}
		_, e := message_headers(&state, fields[:], false)
		testing.expect_value(t, e, nil)
		before := state
		de := message_data(&state, 1, true)
		testing.expect_value(t, de == nil, direction == .Receive)

		if direction == .Send {
			testing.expect_value(t, state, before)
			testing.expect_value(t, message_data(&state, 0, true), Error_Code.Protocol_Error)
		}

		state, _ = message_init(.Response, "GET", direction)
		fields[1].value = "0"
		_, e = message_headers(&state, fields[:], true)
		testing.expect_value(t, e, nil)
	}

	fields := [4]hpack.Field {
		{":method", "CUSTOM", false},
		{":scheme", "custom", false},
		{":path", "opaque?q=x", false},
		{":authority", "example.org", false},
	}

	for path in ([6]string{"opaque?q=x", "?q=x", "", "/", "/x?q=x", "rootless"}) {
		fields[2].value = path
		_, e := headers_validate(fields[:], .Request)
		valid := path != "opaque?q=x" && path != "rootless"
		testing.expect_value(t, e == nil, valid)
	}

	// Generic URI grammar permits an explicitly empty reg-name authority.
	file := [5]hpack.Field {
		{":method", "GET", false},
		{":scheme", "file", false},
		{":path", "/srv/resource", false},
		{":authority", "", false},
		{"host", "", false},
	}

	summary, fe := headers_validate(file[:4], .Request)
	testing.expect_value(t, fe, nil)
	testing.expect(t, summary.authority_present)
	testing.expect_value(t, summary.authority, "")
	testing.expect_value(t, summary.fields[3].value, "")
	summary, fe = headers_validate(file[:3], .Request)
	testing.expect_value(t, fe, nil)
	testing.expect(t, !summary.authority_present)
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe, nil)
	file[4].value = "localhost"
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe, Error_Code.Protocol_Error)
	// No localhost/default-port inference for arbitrary schemes.
	file[3].value = ":42"
	file[4].value = ":42"
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe, nil)
	file[4].value = ""
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe, Error_Code.Protocol_Error)

	for scheme in ([2]string{"http", "https"}) {
		file[1].value = scheme
		file[3].value = ""
		_, fe = headers_validate(file[:4], .Request)
		testing.expect_value(t, fe, Error_Code.Protocol_Error)
	}

	ordinary := [2]hpack.Field{{":method", "CONNECT", false}, {":authority", ":443", false}}
	_, fe = headers_validate(ordinary[:], .Request)
	testing.expect_value(t, fe, Error_Code.Protocol_Error)
	ordinary[1].value = ""
	_, fe = headers_validate(ordinary[:], .Request)
	testing.expect_value(t, fe, Error_Code.Protocol_Error)
	// Local admission errors win before semantic CONNECT status lookahead.
	state, _ := message_init(.Response, "CONNECT")
	response := [2]hpack.Field{{":status", "200", false}, {"x", "oversize", false}}
	before := state
	_, e := message_headers(&state, response[:], false, {max_fields = 1, max_list_bytes = 65536})
	testing.expect_value(t, e, HTTP2_Error.Header_Section_Oversized)
	testing.expect_value(t, state, before)
	_, e = message_headers(&state, response[:], false, {max_fields = 2, max_list_bytes = 42})
	testing.expect_value(t, e, HTTP2_Error.Header_Section_Oversized)
	testing.expect_value(t, state, before)
	_, e = message_headers(&state, response[:], false, {max_fields = -1, max_list_bytes = 65536})
	testing.expect_value(t, e, HTTP2_Error.Invalid_Config)
	testing.expect_value(t, state, before)
}

// A PUSH_PROMISE whose :method is not safe is a stream PROTOCOL_ERROR on the
// promised stream (RFC 9113 section 8.4.1); the safe methods are GET, HEAD,
// OPTIONS and TRACE (RFC 9110 section 9.2.1).
@(test)
h2_promise_with_an_unsafe_method_is_refused :: proc(t: ^testing.T) {
	c: Connection
	config := test_receive_config(.Client)
	assert(connection_init(&c, config, {promise_policy = .Offer, header_sections = 2}, rt.heap_allocator()) == nil)
	defer assert(connection_destroy(&c) == nil)
	fields := [4]hpack.Field{{":method", "GET", false}, {":scheme", "https", false}, {":authority", "example.test", false}, {":path", "/", false}}

	for method in ([]string{"GET", "HEAD", "OPTIONS", "TRACE"}) {
		fields[0].value = method
		_, _, error := promise_receive_validate(c._state, fields[:])
		testing.expectf(t, error == nil, "%s refused: %v", method, error)
	}

	for method in ([]string{"POST", "PUT", "DELETE", "PATCH", "CONNECT", "PURGE", "get"}) {
		fields[0].value = method
		_, _, error := promise_receive_validate(c._state, fields[:])
		testing.expectf(t, error == Error_Code.Protocol_Error, "%s accepted: %v", method, error)
	}
}

@(test)
h2_push_state :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	root, e := budget.create_root({bytes = 4_000_000, streams = 2}, a)
	assert(e == .None)
	config := test_receive_config(.Server)
	config.scope = root
	c: Connection
	assert(connection_init(&c, config, {header_sections = 2}, a) == nil)
	test_send_start(t, &c, .Server)
	test_local_ack(t, &c)
	// Independent static GET/https/path plus an authority literal.
	request := []u8{0x82, 0x87, 0x84, 0x41, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'}
	incoming: Test_Receive_Wire
	test_receive_frame(&incoming, 1, 5, 1, request)
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, incoming.bytes[:incoming.n])
	assert(received.error == nil && capture.headers == 1)
	parent, present := stream_map_find(&c._state._streams, 1)
	assert(present)
	fields := test_send_fields("HEAD", "0")
	_, unattested := connection_promise(&c, parent, fields[:], {})
	testing.expect(t, unattested != nil)
	child, promised := connection_promise(
		&c,
		parent,
		fields[:],
		{true, true, true},
		{use_huffman = false, indexing = .Without},
	)
	assert(promised == nil && child.stream_id == 2)
	usage, _ := budget.snapshot(root)
	testing.expect_value(t, usage.used.streams, u64(1))
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, wire := test_send_frame(&tape, &at)
	testing.expect(
		t,
		wire &&
		frame.kind == 5 &&
		frame.id == 1 &&
		frame.flags & 4 != 0 &&
		len(frame.payload) > 4 &&
		frame.payload[3] == 2,
	)
	response := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}
	assert(connection_send_headers(&c, child, response[:], true) == nil)
	usage, _ = budget.snapshot(root)
	testing.expect_value(t, usage.used.streams, u64(2))
	child_capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &child_capture)
	usage, _ = budget.snapshot(root)
	testing.expect_value(t, usage.used.streams, u64(1))
	assert(connection_reap(&c, child) == nil)
	assert(connection_send_headers(&c, parent, response[:], true) == nil)
	parent_capture: Test_Receive_Capture
	test_lifecycle_pump(t, &c, &parent_capture)
	assert(connection_reap(&c, parent) == nil && connection_destroy(&c) == nil)
	usage, _ = budget.snapshot(root)
	testing.expect_value(t, usage.used, budget.Usage{})
	budget.release_scope(&root)

	// Incoming offer must yield before a coalesced child response. The host's
	// decision returns the child and needs its own explicit policy attestation.
	client_config := test_receive_config(.Client)
	assert(connection_init(&c, client_config, {promise_policy = .Offer, header_sections = 2}, a) == nil)
	test_send_start(t, &c, .Client)
	test_local_ack(t, &c)
	local_fields := test_send_fields()
	local, opened := connection_open(&c, local_fields[:], true)
	assert(opened == nil)
	test_send_output(t, &c, &tape)
	payload: [64]u8
	payload[3] = 2
	n := copy(payload[4:], request)
	coalesced: Test_Receive_Wire
	test_receive_frame(&coalesced, 5, 4, 1, payload[:4 + n])
	boundary := coalesced.n
	test_receive_frame(&coalesced, 1, 5, 2, []u8{0x88})
	result := connection_feed(&c, coalesced.bytes[:coalesced.n], 1024)
	testing.expect(t, result.error == nil && result.status == .Yield && result.consumed == boundary)
	event, offered := connection_poll(&c)
	assert(offered)
	#partial switch offer in event.payload {case Promise_Event:
		testing.expect(t, offer.parent == local && offer.promised_stream_id == 2); case:
		assert(false)
	}

	owner: Headers_Owner
	assert(connection_headers_take(&c, event.token, &owner) == nil)
	_, denied := connection_promise_decide(&c, local, 2, .Accept, {})
	testing.expect(t, denied != nil)
	accepted, decision := connection_promise_decide(&c, local, 2, .Accept, {true, true, true})
	assert(decision == nil && accepted.stream_id == 2)
	_, repeated := connection_promise_decide(&c, local, 2, .Accept, {true, true, true})
	testing.expect(t, repeated != nil)
	assert(headers_owner_destroy(&owner) == nil)
	response_capture: Test_Receive_Capture
	rest := test_receive_drive(t, &c, &response_capture, coalesced.bytes[result.consumed:coalesced.n])
	assert(rest.error == nil)
	testing.expect(t, response_capture.headers == 1 && response_capture.ends == 1)
	assert(connection_destroy(&c) == nil)
	// Cancel, peer reset and abort terminate a Pending offer as well as its
	// wire state. Otherwise a stale Pending decision permanently prevents reap.
	for mode in 0 ..< 3 {
		assert(connection_init(&c, client_config, {promise_policy = .Offer, header_sections = 2}, a) == nil)
		test_send_start(t, &c, .Client)
		test_local_ack(t, &c)
		pending_parent, po := connection_open(&c, local_fields[:], true)
		assert(po == nil)
		test_send_output(t, &c, &tape)
		offer_wire: Test_Receive_Wire
		test_receive_frame(&offer_wire, 5, 4, pending_parent.stream_id, payload[:4 + n])
		offered_input := connection_feed(&c, offer_wire.bytes[:offer_wire.n], 1024)
		assert(offered_input.error == nil && offered_input.consumed == offer_wire.n)
		pending_event, pe := connection_poll(&c)
		assert(pe)
		assert(connection_event_release(&c, pending_event.token) == nil)
		pending_child, pc := stream_map_find(&c._state._streams, 2)
		assert(pc)

		if mode == 0 {
			assert(connection_reset(&c, pending_child, .Cancel) == nil)
		}

		if mode == 1 {
			reset: Test_Receive_Wire
			test_receive_frame(&reset, 3, 0, 2, []u8{0, 0, 0, 8})
			reset_capture: Test_Receive_Capture
			reset_result := test_receive_drive(t, &c, &reset_capture, reset.bytes[:reset.n])
			assert(reset_result.error == nil)
		}

		if mode == 2 {
			assert(connection_abort(&c) == nil)
		}

		if mode < 2 {
			pending_capture: Test_Receive_Capture
			test_lifecycle_pump(t, &c, &pending_capture)
		} else {
			for _ in 0 ..< 1024 {
				step := connection_lifecycle(&c, 1)
				assert(step.error == nil)

				if step.status == .Ready && c._state._lifecycle.abort_done {
					break
				}
			}
		}

		_, late := connection_promise_decide(&c, pending_parent, 2, .Accept, {true, true, true})
		testing.expect(t, late != nil)
		testing.expect(t, connection_reap(&c, pending_child) == nil)
		assert(connection_destroy(&c) == nil)
	}

	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

// A promised stream holds a send window while it is reserved, and a change of
// SETTINGS_INITIAL_WINDOW_SIZE applies to it like to any other stream
// (RFC 9113 section 6.9.2): its response must not overrun the peer's window.
@(test)
h2_reserved_stream_takes_initial_window_changes :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {header_sections = 2}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Server)
	test_local_ack(t, &c)
	request := []u8{0x82, 0x87, 0x84, 0x41, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'}
	incoming: Test_Receive_Wire
	test_receive_frame(&incoming, 1, 5, 1, request)
	capture: Test_Receive_Capture
	assert(test_receive_drive(t, &c, &capture, incoming.bytes[:incoming.n]).error == nil)
	parent, present := stream_map_find(&c._state._streams, 1)
	assert(present)
	fields := test_send_fields("HEAD", "0")
	child, promised := connection_promise(&c, parent, fields[:], {true, true, true}, {use_huffman = false, indexing = .Without})
	assert(promised == nil)
	runtime := receive_runtime(c._state, child)
	assert(runtime != nil)
	before := runtime._send_window
	settings: Test_Receive_Wire
	test_receive_frame(&settings, 4, 0, 0, []u8{0, 4, 0, 0, 0, 100})
	changed: Test_Receive_Capture
	assert(test_receive_drive(t, &c, &changed, settings.bytes[:settings.n]).error == nil)
	test_lifecycle_pump(t, &c, &changed, false)
	runtime = receive_runtime(c._state, child)
	assert(runtime != nil)
	testing.expect_value(t, runtime._send_window, before - 65535 + 100)
	assert(connection_destroy(&c) == nil)
}

// A Host that stands in for :authority names a service too: an empty port or
// port 0 makes the request malformed, as HTTP/1 answers it 400.
@(test)
h2_headers_host_refuses_empty_and_zero_port :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	for sample in ([]struct {
			host:  string,
			valid: bool,
		}{{"example.org", true}, {"example.org:8443", true}, {"example.org:", false}, {"example.org:0", false}, {"[::1]:", false}, {"[::1]:00", false}, {"_srv.my_host~1.example:65535", true}, {"example.org:65536", false}}) {
		fields := [4]hpack.Field{{":method", "GET", false}, {":scheme", "https", false}, {":path", "/", false}, {"host", sample.host, false}}
		_, e := headers_validate(fields[:], .Request)
		if sample.valid {
			testing.expectf(t, e == nil, "%q: %v", sample.host, e)
		} else {
			testing.expectf(t, e == Error_Code.Protocol_Error, "%q: %v", sample.host, e)
		}
	}
}

// Authority confusion (RFC 9110 section 7.2, RFC 9113 sections 8.3 and
// 8.3.1): a request with two Host fields, with two :authority fields, or an
// http(s) request with neither is malformed, whatever the values. One Host
// equal to :authority, or one Host alone, stays valid.
@(test)
h2_headers_authority_confusion :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	method := hpack.Field{":method", "GET", false}
	scheme := hpack.Field{":scheme", "https", false}
	path := hpack.Field{":path", "/", false}
	authority := hpack.Field{":authority", "example.org", false}
	host := hpack.Field{"host", "example.org", false}
	other := hpack.Field{"host", "other.org", false}

	refused := [][]hpack.Field {
		{method, scheme, authority, path, host, host},
		{method, scheme, authority, path, host, other},
		{method, scheme, path, host, host},
		{method, scheme, path, host, other},
		{method, scheme, path},
		{method, {":scheme", "http", false}, path},
		{method, scheme, authority, authority, path},
		{method, scheme, authority, {":authority", "other.org", false}, path},
	}
	for fields, i in refused {
		_, e := headers_validate(fields, .Request)
		testing.expectf(t, e == Error_Code.Protocol_Error, "row %d: %v", i, e)
	}

	accepted := [][]hpack.Field {
		{method, scheme, authority, path, host},
		{method, scheme, path, host},
		{method, scheme, authority, path},
		// A scheme other than http(s) may name no authority.
		{method, {":scheme", "custom", false}, path},
	}
	for fields, i in accepted {
		_, e := headers_validate(fields, .Request)
		testing.expectf(t, e == nil, "row %d: %v", i, e)
	}
}

// A response field section is malformed (RFC 9113 sections 8.1.1, 8.2 and
// 8.3.2) without :status, with a request pseudo-header, with a pseudo-header
// after a regular field, with two :status fields, with a name that is not a
// lowercase token, or with a connection-specific field. A Host field is an
// ordinary field in a response.
@(test)
h2_headers_response_malformed :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	status := hpack.Field{":status", "200", false}

	refused := [][]hpack.Field {
		{},
		{{"x", "1", false}},
		{{"content-length", "0", false}},
		{status, {"X-test", "ok", false}},
		{status, {"x:test", "ok", false}},
		{status, {"x test", "ok", false}},
		{status, {"", "ok", false}},
		{status, {"connection", "close", false}},
		{status, {"keep-alive", "timeout=5", false}},
		{status, {"proxy-connection", "close", false}},
		{status, {"transfer-encoding", "chunked", false}},
		{status, {"upgrade", "h2c", false}},
		{status, {"te", "trailers", false}},
		{status, {":path", "/", false}},
		{status, {":method", "GET", false}},
		{status, {":authority", "example.org", false}},
		{status, {":scheme", "https", false}},
		{status, {":protocol", "websocket", false}},
		{status, status},
		{{"x", "1", false}, status},
		{status, {"x", "a\rb", false}},
		{status, {"x", "a\x7fb", false}},
	}
	for fields, i in refused {
		_, e := headers_validate(fields, .Response)
		testing.expectf(t, e == Error_Code.Protocol_Error, "row %d: %v", i, e)
	}

	accepted := [][]hpack.Field {
		{status},
		{status, {"host", "example.org", false}},
		{status, {"x", "caf\xc3\xa9", false}},
	}
	for fields, i in accepted {
		_, e := headers_validate(fields, .Response)
		testing.expectf(t, e == nil, "row %d: %v", i, e)
	}
}

// Smaller request rules: field values may carry obs-text (RFC 9110 section
// 5.5; RFC 9113 section 8.2.1 refuses only NUL, CR, LF and surrounding
// whitespace); te may be "trailers" in any case (section 8.2.2); a scheme
// compares without case, so "HTTPS" keeps the http(s) path rule (RFC 3986
// section 3.1); :protocol is a token (RFC 8441 section 4).
@(test)
h2_headers_request_values :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	fields := [5]hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"x", "", false},
	}

	for field in ([4]hpack.Field {
			{"x", "caf\xc3\xa9", false},
			{"x", "\x80\xff", false},
			{"te", "trailers", false},
			{"te", "Trailers", false},
		}) {
		fields[4] = field
		_, e := headers_validate(fields[:], .Request)
		testing.expectf(t, e == nil, "%q: %q: %v", field.name, field.value, e)
	}

	fields[4] = {"x", "", false}
	for value in ([3]string{"Http", "HTTPS", "hTtPs"}) {
		fields[1].value = value
		summary, e := headers_validate(fields[:], .Request)
		testing.expectf(t, e == nil, "%q: %v", value, e)
		testing.expect_value(t, summary.scheme, value)

		// The http(s) rule still holds: the path starts with "/".
		fields[3].value = "?q"
		_, e = headers_validate(fields[:], .Request)
		testing.expectf(t, e == Error_Code.Protocol_Error, "%q with path ?q: %v", value, e)
		fields[3].value = "/"
	}

	options := DEFAULT_HEADER_OPTIONS; options.extended_connect_enabled = true
	extended := [5]hpack.Field {
		{":method", "CONNECT", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/chat", false},
		{":protocol", "web socket", false},
	}
	for protocol in ([3]string{"web socket", "", "web\x00socket"}) {
		extended[4].value = protocol
		_, e := headers_validate(extended[:], .Request, options)
		testing.expectf(t, e == Error_Code.Protocol_Error, "%q: %v", protocol, e)
	}
	extended[4].value = "WEBSOCKET"
	summary, e := headers_validate(extended[:], .Request, options)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, summary.protocol, "WEBSOCKET")
}

// A request whose HEADERS carries END_STREAM and a nonzero content-length
// has no DATA to match it: malformed (RFC 9113 section 8.1.1). A zero
// content-length matches.
@(test)
h2_message_content_length_without_data :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	fields := [5]hpack.Field {
		{":method", "POST", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"content-length", "12", false},
	}
	state, e := message_init(.Request)
	testing.expect_value(t, e, nil)
	_, e = message_headers(&state, fields[:], true)
	testing.expect_value(t, e, Error_Code.Protocol_Error)

	fields[4].value = "0"
	state, e = message_init(.Request)
	testing.expect_value(t, e, nil)
	_, e = message_headers(&state, fields[:], true)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, state.phase, .Ended)
}

// A server whose client sent SETTINGS_ENABLE_PUSH 0 must not push (RFC 9113
// section 6.5.2): connection_promise is refused and no PUSH_PROMISE leaves.
@(test)
h2_push_refused_when_the_client_disabled_it :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {header_sections = 2}, rt.heap_allocator()) == nil)
	defer assert(connection_destroy(&c) == nil)
	test_send_start(t, &c, .Server, []u8{0x00, 0x02, 0, 0, 0, 0})
	test_local_ack(t, &c)
	request := []u8{0x82, 0x87, 0x84, 0x41, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'}
	incoming: Test_Receive_Wire
	test_receive_frame(&incoming, 1, 5, 1, request)
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, incoming.bytes[:incoming.n])
	assert(received.error == nil && capture.headers == 1)
	parent, present := stream_map_find(&c._state._streams, 1)
	assert(present)
	fields := test_send_fields("GET", "0")
	_, error := connection_promise(&c, parent, fields[:], {true, true, true})
	testing.expect_value(t, error, HTTP2_Error.Closed)

	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	for {
		frame, ok := test_send_frame(&tape, &at)
		if !ok {
			break
		}
		testing.expectf(t, frame.kind != 5, "a PUSH_PROMISE left on stream %d", frame.id)
	}
}

// D2-5: :path follows the request-target rule HTTP/1.1, HTTP/2 and HTTP/3
// share (http.request_target_valid): printable ASCII but '#', '\' only in
// the query, '%' an ordinary octet with the target kept undecoded; SP, the
// control octets, DEL and octets >= 0x80 refused. A refused :path is
// malformed, a PROTOCOL_ERROR stream error (RFC 9113 section 8.1.1).
@(test)
h2_headers_path_follows_the_request_target_rule :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	fields := [4]hpack.Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
	}

	accepted := [?]string {
		"/a%",
		"/a%G",
		"/a%GG",
		"/%00/%2F/%2E%2e",
		"/[x]|y^z`{w}\"<>",
		"/x?q=a\\b",
		"/x?q=%zz&r=[1]",
		"/~!$&'()*+,;=:@",
	}
	for path in accepted {
		fields[3].value = path; _, error := headers_validate(fields[:], .Request)
		testing.expectf(t, error == nil, "%q: %v", path, error)
	}

	refused := [?]string {
		"/a\\b",
		"/a#b",
		"/x?q=a#b",
		"/a b",
		"/a\tb",
		"/a\x7f",
		"/a\x80",
		"/caf\xc3\xa9",
		"/x?q=\xff",
	}
	for path in refused {
		fields[3].value = path; _, error := headers_validate(fields[:], .Request)
		testing.expectf(t, error == Error_Code.Protocol_Error, "%q: %v", path, error)
	}
}

// Every octet: a name octet is a tchar that is no upper case letter, and a
// value refuses the controls but HTAB, and DEL; a request with each octet in
// a field's name and value passes exactly when the tables say so.
@(test)
h2_headers_name_and_value_octets :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		octet := u8(c)
		name_ok := http.is_token_char(rune(octet)) && !(octet >= 'A' && octet <= 'Z')
		value_ok := octet >= 32 && octet != 127 || octet == '\t'
		testing.expectf(t, hpack.FIELD_NAME_OCTETS[octet] == name_ok, "name octet %d", c)
		testing.expectf(t, hpack.FIELD_VALUE_REFUSED[octet] == !value_ok, "value octet %d", c)

		name := [3]u8{'x', octet, 'y'}
		value := [3]u8{'v', octet, 'w'}
		fields := []hpack.Field {
			{name = ":method", value = "GET"},
			{name = ":scheme", value = "https"},
			{name = ":authority", value = "example.com"},
			{name = ":path", value = "/"},
			{name = string(name[:]), value = "v"},
			{name = "x-value", value = string(value[:])},
		}
		_, error := headers_validate(fields, .Request)
		testing.expectf(t, (error == nil) == (name_ok && value_ok), "octet %d: %v", c, error)
	}
}

// A PUSH_PROMISE's header block is allocated at the most its fields can
// encode into, as a HEADERS block is, not at header_block_bytes.
@(test)
h2_promise_block_takes_what_its_fields_need :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	a := mem.tracking_allocator(&track)
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.header_block_bytes, limits.header_list_bytes = 16384, 16384
	config.limits = limits
	c := new(Connection, a)
	defer free(c, a)
	assert(connection_init(c, config, {header_sections = 2}, a) == nil)
	test_send_start(t, c, .Server)
	test_local_ack(t, c)
	request := []u8{0x82, 0x87, 0x84, 0x41, 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'}
	incoming: Test_Receive_Wire
	test_receive_frame(&incoming, 1, 5, 1, request)
	capture: Test_Receive_Capture
	received := test_receive_drive(t, c, &capture, incoming.bytes[:incoming.n])
	assert(received.error == nil && capture.headers == 1)
	parent, present := stream_map_find(&c._state._streams, 1)
	assert(present)
	fields := test_send_fields("HEAD", "0")
	before := track.current_memory_allocated
	_, promised := connection_promise(c, parent, fields[:], {true, true, true}, {use_huffman = true, indexing = .Without})
	testing.expect_value(t, promised, nil)
	held := track.current_memory_allocated - before
	testing.expectf(t, held < 2048, "%d octets held for one promise", held)
	assert(connection_destroy(c) == nil)
}

// Validation reads a field's name through its token (hpack.field_token) when
// the decoder gave one, and looks each name up otherwise: both give the same
// verdict and the same summary, for sections that pass and for each way one
// fails on a name.
@(test)
h2_headers_tokens_validate_as_names :: proc(t: ^testing.T) {
	Case :: struct {
		kind:   Header_Kind,
		fields: []hpack.Field,
	}
	get := []hpack.Field{
		{name = ":method", value = "GET"},
		{name = ":scheme", value = "https"},
		{name = ":path", value = "/a"},
		{name = ":authority", value = "a.example"},
		{name = "user-agent", value = "x"},
		{name = "content-length", value = "0"},
		{name = "x-custom", value = "1"},
	}
	cases := []Case{
		{.Request, get},
		{.Request, {{name = ":method", value = "GET"}, {name = ":scheme", value = "http"}, {name = ":path", value = "/"}, {name = "host", value = "b.example"}}},
		{.Request, {{name = ":method", value = "CONNECT"}, {name = ":authority", value = "c.example:443"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":protocol", value = "websocket"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}, {name = ":authority", value = "a"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}, {name = ":authority", value = "a"}, {name = "te", value = "trailers"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}, {name = ":authority", value = "a"}, {name = "te", value = "gzip"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}, {name = ":authority", value = "a"}, {name = "connection", value = "close"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}, {name = ":authority", value = "a"}, {name = "transfer-encoding", value = "chunked"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}, {name = ":authority", value = "a"}, {name = "Content-Length", value = "1"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":unknown", value = "1"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":status", value = "200"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}}},
		{.Request, {{name = ":method", value = "GET"}, {name = ":scheme", value = "https"}, {name = ":path", value = "/"}, {name = ":authority", value = "a"}, {name = "host", value = "a"}, {name = "host", value = "a"}}},
		{.Response, {{name = ":status", value = "200"}, {name = "content-length", value = "5"}, {name = "date", value = "x"}}},
		{.Response, {{name = ":status", value = "101"}}},
		{.Response, {{name = ":status", value = "20"}}},
		{.Trailers, {{name = "x-sum", value = "1"}}},
		{.Trailers, {{name = "content-length", value = "1"}}},
		{.Trailers, {{name = "host", value = "a"}}},
	}
	options := DEFAULT_HEADER_OPTIONS
	options.extended_connect_enabled = true
	for c, n in cases {
		tokens := make([]u8, len(c.fields))
		defer delete(tokens)
		for field, i in c.fields {
			tokens[i] = hpack.field_token(field.name)
		}
		looked, looked_error := headers_validate_internal(c.fields, {}, c.kind, options, false)
		read, read_error := headers_validate_internal(c.fields, {tokens = tokens}, c.kind, options, false)
		testing.expectf(t, looked_error == read_error, "case %d: %v against %v", n, looked_error, read_error)
		same :=
			len(looked.fields) == len(read.fields) &&
			looked.method == read.method &&
			looked.scheme == read.scheme &&
			looked.authority == read.authority &&
			looked.authority_present == read.authority_present &&
			looked.path == read.path &&
			looked.protocol == read.protocol &&
			looked.status == read.status &&
			looked.content_length == read.content_length &&
			looked.list_bytes == read.list_bytes
		testing.expectf(t, same, "case %d: the summaries differ", n)
	}
}

// A section the decoder vouched for (Header_Decoded.well_formed) is not looked
// at octet by octet again, and gives the verdict and summary the full check
// gives. One it did not vouch for is checked here: the decoder never vouches
// for a field HTTP/2 refuses, so no malformed field passes either way.
@(test)
h2_headers_decoded_sections_validate_once :: proc(t: ^testing.T) {
	d: hpack.Decoder
	s: hpack.Field_Section
	testing.expect_value(t, hpack.decoder_init(&d, hpack.DEFAULT_LIMITS, 4096, rt.heap_allocator()), nil)
	defer hpack.decoder_destroy(&d)
	testing.expect_value(t, hpack.section_init(&s, hpack.DEFAULT_LIMITS, rt.heap_allocator()), nil)
	defer hpack.section_destroy(&s)
	Case :: struct {
		block: []u8,
		valid: bool,
	}
	// :method GET, :scheme https, :path /, then :authority a.b and more.
	cases := []Case {
		{{0x82, 0x87, 0x84, 0x01, 3, 'a', '.', 'b'}, true},
		{{0x82, 0x87, 0x84, 0x01, 3, 'a', '.', 'b', 0x00, 1, 'x', 2, 'a', 0x01}, false},
		{{0x82, 0x87, 0x84, 0x01, 3, 'a', '.', 'b', 0x00, 1, 'X', 1, 'a'}, false},
		{{0x82, 0x87, 0x84, 0x01, 4, 'a', '.', 'b', ' '}, false},
		{{0x82, 0x87, 0x84, 0x01, 3, 'a', '.', 'b', 0x00, 6, 'c', 'o', 'o', 'k', 'i', 'e', 3, 'a', '=', '1'}, true},
	}
	for c, n in cases {
		begun := hpack.decoder_begin(&d, &s)
		testing.expect_value(t, begun, nil)
		result := hpack.decoder_feed(&d, c.block, true, 64)
		testing.expectf(t, result.status == .Ready, "case %d: %v", n, result.status)
		fields, _ := hpack.section_fields(&s)
		tokens, _ := hpack.section_tokens(&s)
		decoded := Header_Decoded {
			tokens      = tokens,
			well_formed = hpack.section_well_formed(&s),
		}
		testing.expectf(t, decoded.well_formed == c.valid, "case %d: vouched %v", n, decoded.well_formed)
		read, read_error := headers_validate_internal(fields, decoded, .Request, DEFAULT_HEADER_OPTIONS, false)
		looked, looked_error := headers_validate(fields, .Request)
		testing.expectf(t, (read_error == nil) == c.valid, "case %d: %v", n, read_error)
		testing.expectf(t, read_error == looked_error, "case %d: %v against %v", n, read_error, looked_error)
		same :=
			read.method == looked.method &&
			read.authority == looked.authority &&
			read.regular_fields == looked.regular_fields &&
			read.cookies == looked.cookies
		testing.expectf(t, same, "case %d: the summaries differ", n)
		testing.expect_value(t, hpack.section_reset(&s), nil)
	}
}

// Validation counts what a copy of a request's regular fields needs: the
// fields that are no cookie and their octets, the cookie fields with a value
// and their octets joined with "; ".
@(test)
h2_headers_summary_counts_the_regular_fields :: proc(t: ^testing.T) {
	fields := []hpack.Field {
		{name = ":method", value = "GET"},
		{name = ":scheme", value = "https"},
		{name = ":path", value = "/"},
		{name = "host", value = "a.example"},
		{name = "cookie", value = "a=1"},
		{name = "accept", value = "*/*"},
		{name = "cookie", value = ""},
		{name = "cookie", value = "b=2"},
	}
	summary, error := headers_validate(fields, .Request)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, summary.regular_fields, 2)
	testing.expect_value(t, summary.regular_bytes, len("hosta.exampleaccept*/*"))
	testing.expect_value(t, summary.cookies, 2)
	testing.expect_value(t, summary.cookie_bytes, len("a=1; b=2"))
}
