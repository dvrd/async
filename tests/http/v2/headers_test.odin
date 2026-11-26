package http2
import "core:mem"
import rt "base:runtime"
import "core:testing"
import "shared:async/http/hpack"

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
	testing.expect_value(t, e.kind, .None)
	testing.expect(t, raw_data(summary.fields) == raw_data(fields[:]))
	testing.expect_value(t, summary.fields[6].never_indexed, true)

	for method in ([5]string{"MKACTIVITY", "Foo!#$%&'*+-.^_`|~09", "OPTIONS", "get", "CONNECTX"}) {
		fields[0].value = method; _, error := headers_validate(fields[:], .Request)
		testing.expect_value(t, error.kind, .None)
	}

	fields[0].value = "OPTIONS"; fields[3].value = "*"
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e.kind, .None)
	fields[0].value = "GET"; fields[3].value = "/a%2Fb?q=%FF&x=1"
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e.kind, .None)
	fields[1].value = "custom+v1"; fields[3].value = "/path?q=ok"; fields[4].value = "example.org"
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e.kind, .None)
	fields[3].value = ""
	_, e = headers_validate(fields[:], .Request); testing.expect_value(t, e.kind, .None)
	fields[1].value = "https"; fields[3].value = "/"

	for pair in ([5][2]string {
			{"Ex%61mple.org", "example.ORG:00443"},
			{"[2001:0db8::1]", "[2001:db8:0:0:0:0:0:1]:443"},
			{"example.org:", "example.org"},
			{"example.org:0443", "EXAMPLE.ORG"},
			{"[v1.example]", "[V1.EXAMPLE]:443"},
		}) {
		fields[2].value = pair[0]; fields[4].value = pair[1]
		_, error := headers_validate(fields[:], .Request); testing.expect_value(t, error.kind, .None)
	}

	connect := [2]hpack.Field{{":method", "CONNECT", false}, {":authority", "proxy.example:8443", false}}
	_, e = headers_validate(connect[:], .Request); testing.expect_value(t, e.kind, .None)
	extended := [5]hpack.Field {
		{":method", "CONNECT", false},
		{":authority", "example.org", false},
		{":scheme", "https", false},
		{":path", "/chat", false},
		{":protocol", "Custom.Token-1", false},
	}

	_, e = headers_validate(extended[:], .Request); testing.expect_value(t, e.kind, .Protocol_Violation)
	options := DEFAULT_HEADER_OPTIONS; options.extended_connect_enabled = true
	_, e = headers_validate(extended[:], .Request, options); testing.expect_value(t, e.kind, .None)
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
		{3, ":path", ""},
		{3, ":path", "relative"},
		{3, ":path", "/a#fragment"},
		{3, ":path", "/a%"},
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
		testing.expect_value(t, e.kind, .Protocol_Violation); testing.expect_value(t, e.scope, .Stream)
		testing.expect_value(t, e.code, .Protocol_Error)
		testing.expect_value(t, fields[sample.index].value, sample.value)
	}

	swapped := base; swapped[3], swapped[4] = swapped[4], swapped[3]
	_, e := headers_validate(swapped[:], .Request); testing.expect_value(t, e.kind, .Protocol_Violation)

	for count in 0 ..< 4 {
		_, error := headers_validate(base[:count], .Request); testing.expect_value(t, error.kind, .Protocol_Violation)
	}

	response := [2]hpack.Field{{":status", "200", false}, {"x", "", false}}

	for value in ([9]string{"", "99", "600", "000", "099", "2000", "2x0", "101", "200 "}) {
		response[0].value = value; _, error := headers_validate(response[:], .Response)
		testing.expect_value(t, error.kind, .Protocol_Violation)
	}

	for status in ([5]string{"100", "103", "204", "304", "599"}) {
		response[0].value = status; _, error := headers_validate(response[:], .Response)
		testing.expect_value(t, error.kind, .None)
	}

	for name in ([5]string{":status", ":method", "content-length", "host", "te"}) {
		f := [1]hpack.Field{{name, "0", false}}; _, error := headers_validate(f[:], .Trailers)
		testing.expect_value(t, error.kind, .Protocol_Violation)
	}

	connect := [4]hpack.Field {
		{":method", "CONNECT", false},
		{":authority", "example.org", false},
		{":scheme", "https", false},
		{":path", "/", false},
	}

	for fields in ([3][]hpack.Field{connect[:2], connect[:3], connect[:]}) {
		_, error := headers_validate(fields, .Request); testing.expect_value(t, error.kind, .Protocol_Violation)
	}
}

@(test)
h2_headers_lengths_bounds :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	response := [3]hpack.Field {
		{":status", "200", false},
		{"content-length", "42, 042", false},
		{"content-length", "42", true},
	}

	summary, e := headers_validate(response[:], .Response); testing.expect_value(t, e.kind, .None)
	value, present := summary.content_length.?; testing.expect(t, present); testing.expect_value(t, value, u64(42))

	for bad in ([10]string {
			"",
			"-1",
			"+1",
			"1.0",
			"42,",
			"42,,42",
			"42,43",
			"18446744073709551616",
			"0x2a",
			"42 garbage",
		}) {
		fields := response; fields[1].value = bad; _, error := headers_validate(fields[:], .Response)
		testing.expect_value(t, error.kind, .Protocol_Violation)
	}

	response[1].value = "18446744073709551615"; response[2].value = "018446744073709551615"
	summary, e = headers_validate(response[:], .Response); testing.expect_value(t, e.kind, .None)
	value, present = summary.content_length.?; testing.expect(t, present); testing.expect_value(t, value, max(u64))

	for status in ([3]string{"100", "103", "204"}) {
		response[0].value = status; _, error := headers_validate(response[:], .Response)
		testing.expect_value(t, error.kind, .Protocol_Violation)
	}

	response[0].value = "304"; _, e = headers_validate(response[:], .Response); testing.expect_value(t, e.kind, .None)
	simple := [1]hpack.Field{{":status", "200", false}}

	for option in ([3]Header_Options {
			{max_fields = 0, max_list_bytes = 42},
			{max_fields = 1, max_list_bytes = 41},
			{max_fields = 0, max_list_bytes = 0},
		}) {
		_, error := headers_validate(simple[:], .Response, option)
		testing.expect_value(t, error.kind, .Limit_Exceeded)
	}

	_, e = headers_validate(simple[:], .Response, {max_fields = 1, max_list_bytes = 42})
	testing.expect_value(t, e.kind, .None)

	for option in ([4]Header_Options {
			{max_fields = -1},
			{max_fields = 4097},
			{max_fields = 1, max_list_bytes = -1},
			{max_fields = 1, max_list_bytes = 1048577},
		}) {
		_, error := headers_validate(simple[:], .Response, option)
		testing.expect_value(t, error.kind, .Invalid_Config)
	}

	_, e = headers_validate(nil, .Trailers, {}); testing.expect_value(t, e.kind, .None)
	storage := make([]u8, 1048576 - 33, rt.heap_allocator())
	defer delete(storage, rt.heap_allocator())
	for &b in storage {b = 'a'}
	field := [1]hpack.Field{{"x", string(storage[:]), false}}
	summary, e = headers_validate(field[:], .Trailers, {max_fields = 1, max_list_bytes = 1048576})
	testing.expect_value(t, e.kind, .None); testing.expect_value(t, summary.list_bytes, 1048576)
	_, e = headers_validate(field[:], .Trailers, {max_fields = 1, max_list_bytes = 1048575})
	testing.expect_value(t, e.kind, .Limit_Exceeded)
}

// Assertions run outside both-panic context so diagnostics can use formatting.
@(private)
h2_headers_panic_probe :: proc() -> bool {
	context.allocator = mem.panic_allocator(); context.temp_allocator = mem.panic_allocator()
	fields := [4]hpack.Field {
		{":method", "PATCH-RAW", false},
		{":scheme", "custom", false},
		{":path", "", false},
		{"content-length", "2", true},
	}

	state, e := message_init(.Request)

	if e.kind != .None {
		return false
	}

	summary, he := message_headers(&state, fields[:], false)

	if he.kind != .None || !summary.fields[3].never_indexed {
		return false
	}

	return message_data(&state, 2, true).kind == .None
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
		testing.expect_value(t, e.kind == .Protocol_Violation, invalid)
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

		testing.expect_value(t, e.kind == .None, expected)
	}

	descriptors := make([]hpack.Field, 4096, rt.heap_allocator()); defer delete(descriptors, rt.heap_allocator())
	for &field in descriptors {field = {"x", "", false}}
	summary, e := headers_validate(descriptors, .Trailers, {max_fields = 4096, max_list_bytes = 1048576})
	testing.expect_value(t, e.kind, .None); testing.expect_value(t, summary.list_bytes, 4096 * 33)
	_, e = headers_validate(descriptors, .Trailers, {max_fields = 4095, max_list_bytes = 1048576})
	testing.expect_value(t, e.kind, .Limit_Exceeded)
}
