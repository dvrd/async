package http2
import "core:mem"
import "core:testing"
import "shared:async/http/hpack"

@(test)
h2_message_sequence :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	state, e := message_init(.Response, "POST")
	testing.expect_value(t, e.kind, .None)
	initial := state
	testing.expect_value(t, message_data(&state, 0, false).kind, .Protocol_Violation)
	testing.expect_value(t, state, initial)
	info := [1]hpack.Field{{":status", "100", false}}
	_, e = message_headers(&state, info[:], true)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	testing.expect_value(t, state, initial)

	for status in ([3]string{"100", "103", "199"}) {
		info[0].value = status
		_, error := message_headers(&state, info[:], false)
		testing.expect_value(t, error.kind, .None)
		testing.expect_value(t, state, initial)
	}

	final := [2]hpack.Field{{":status", "200", false}, {"content-length", "5", false}}
	_, e = message_headers(&state, final[:], false)
	testing.expect_value(t, e.kind, .None)
	after_headers := state
	_, e = message_headers(&state, final[:], false)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	testing.expect_value(t, state, after_headers)
	testing.expect_value(t, message_data(&state, 3, false).kind, .None)
	before_bad := state
	testing.expect_value(t, message_data(&state, 3, false).kind, .Protocol_Violation)
	testing.expect_value(t, state, before_bad)
	testing.expect_value(t, message_data(&state, 1, true).kind, .Protocol_Violation)
	testing.expect_value(t, state, before_bad)
	trailers := [1]hpack.Field{{"digest", "abc", true}}
	_, e = message_headers(&state, trailers[:], true)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	testing.expect_value(t, state, before_bad)
	testing.expect_value(t, message_data(&state, 2, false).kind, .None)
	before_trailers := state
	_, e = message_headers(&state, trailers[:], false)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	testing.expect_value(t, state, before_trailers)
	summary, te := message_headers(&state, trailers[:], true)
	testing.expect_value(t, te.kind, .None)
	testing.expect_value(t, summary.fields[0].never_indexed, true)
	testing.expect_value(t, state.phase, .Ended)
	done := state
	testing.expect_value(t, message_data(&state, 0, true).kind, .Protocol_Violation)
	_, e = message_headers(&state, trailers[:], true)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	testing.expect_value(t, state, done)
	request := [4]hpack.Field {
		{":method", "CUSTOM", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"host", "example.org", false},
	}

	req, re := message_init(.Request)
	testing.expect_value(t, re.kind, .None)
	_, e = message_headers(&req, request[:], false)
	testing.expect_value(t, e.kind, .None)
	testing.expect_value(t, message_data(&req, 0, true).kind, .None)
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
		testing.expect_value(t, e.kind, .None)
		snapshot := state
		testing.expect_value(t, message_data(&state, 1, false).kind, .Protocol_Violation)
		testing.expect_value(t, state, snapshot)
		testing.expect_value(t, message_data(&state, 0, true).kind, .None)
		state, _ = message_init(.Response, sample[0])
		_, e = message_headers(&state, fields[:count], true)
		testing.expect_value(t, e.kind, .None)
	}

	response := [3]hpack.Field {
		{":status", "200", false},
		{"content-length", "garbage, -1", true},
		{"transfer-encoding", "chunked", false},
	}

	state, _ := message_init(.Response, "CONNECT")
	_, e := headers_validate(response[:], .Response)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	summary, he := message_headers(&state, response[:], false)
	testing.expect_value(t, he.kind, .None)
	testing.expect_value(t, summary.fields[1].value, "garbage, -1")
	_, present := state.content_length.?
	testing.expect(t, !present && state.tunnel)
	testing.expect_value(t, message_data(&state, 65537, false).kind, .None)
	snapshot := state
	_, e = message_headers(&state, nil, true)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	testing.expect_value(t, state, snapshot)
	testing.expect_value(t, message_data(&state, 1, true).kind, .None)
	sender, _ := message_init(.Response, "CONNECT", .Send)
	_, e = message_headers(&sender, response[:], false)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	response[0].value = "403"
	response[1].value = "0"
	state, _ = message_init(.Response, "CONNECT")
	_, e = message_headers(&state, response[:2], true)
	testing.expect_value(t, e.kind, .None)
	testing.expect(t, !state.tunnel)
	connect := [3]hpack.Field {
		{":method", "CONNECT", false},
		{":authority", "example.org:443", false},
		{"content-length", "0", false},
	}

	state, _ = message_init(.Request)
	_, e = message_headers(&state, connect[:], false)
	testing.expect_value(t, e.kind, .None)
	testing.expect_value(t, message_data(&state, 123, true).kind, .None)
}

@(test)
h2_message_bounds_atomic :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()

	for kind in ([2]Header_Kind{.Trailers, Header_Kind(255)}) {
		_, e := message_init(kind)
		testing.expect_value(t, e.kind, .Invalid_Config)
	}

	_, e := message_init(.Response, "bad method")
	testing.expect_value(t, e.kind, .Invalid_Input)
	_, e = message_init(.Response, "GET", Message_Direction(255))
	testing.expect_value(t, e.kind, .Invalid_Config)
	testing.expect_value(t, message_data(nil, 1, true).kind, .Invalid_State)
	_, e = message_headers(nil, nil, true)
	testing.expect_value(t, e.kind, .Invalid_State)
	zero: Message_State
	testing.expect_value(t, message_data(&zero, 1, true).kind, .Invalid_State)
	fields := [2]hpack.Field{{":status", "200", false}, {"content-length", "18446744073709551615", false}}
	state, _ := message_init(.Response, "GET")
	initial := state
	_, e = message_headers(&state, fields[:], true)
	testing.expect_value(t, e.kind, .Protocol_Violation)
	testing.expect_value(t, state, initial)
	_, e = message_headers(&state, fields[:], false, {max_fields = 0, max_list_bytes = 0})
	testing.expect_value(t, e.kind, .Limit_Exceeded)
	testing.expect_value(t, state, initial)
	_, e = message_headers(&state, fields[:], false)
	testing.expect_value(t, e.kind, .None)
	testing.expect_value(t, message_data(&state, max(u64) - 1, false).kind, .None)
	snapshot := state
	testing.expect_value(t, message_data(&state, 2, true).kind, .Protocol_Violation)
	testing.expect_value(t, state, snapshot)
	testing.expect_value(t, message_data(&state, 1, true).kind, .None)
	method := [4]u8{'H', 'E', 'A', 'D'}
	head, _ := message_init(.Response, string(method[:]))
	method[0] = 'D'
	_, e = message_headers(&head, fields[:], true)
	testing.expect_value(t, e.kind, .None)
	testing.expect(t, head.no_content)
}

@(test)
h2_message_empty_trailers :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()

	for status in ([3]string{"200", "204", "304"}) {
		state, _ := message_init(.Response, "HEAD")
		fields := [1]hpack.Field{{":status", status, false}}
		_, e := message_headers(&state, fields[:], false)
		testing.expect_value(t, e.kind, .None)
		snapshot := state
		_, e = message_headers(&state, nil, true)
		testing.expect_value(t, e.kind == .None, status == "200")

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
			testing.expect_value(t, e.kind, .None)
			testing.expect(t, state.tunnel && !state.no_content)

			if direction == .Receive {
				testing.expect_value(t, summary.fields[1].value, "bad")
			}

			testing.expect_value(t, message_data(&state, 7, true).kind, .None)

			if direction == .Send {
				state, _ = message_init(.Response, "CONNECT", direction)
				_, e = message_headers(&state, fields[:], false)
				testing.expect_value(t, e.kind, .Protocol_Violation)
			}
		}
	}

	for direction in ([2]Message_Direction{.Receive, .Send}) {
		state, _ := message_init(.Response, "GET", direction)
		fields := [2]hpack.Field{{":status", "205", false}, {"content-length", "1", false}}
		_, e := message_headers(&state, fields[:], false)
		testing.expect_value(t, e.kind, .None)
		before := state
		de := message_data(&state, 1, true)
		testing.expect_value(t, de.kind == .None, direction == .Receive)

		if direction == .Send {
			testing.expect_value(t, state, before)
			testing.expect_value(t, message_data(&state, 0, true).kind, .Protocol_Violation)
		}

		state, _ = message_init(.Response, "GET", direction)
		fields[1].value = "0"
		_, e = message_headers(&state, fields[:], true)
		testing.expect_value(t, e.kind, .None)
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
		testing.expect_value(t, e.kind == .None, valid)
	}

	// Generic URI grammar permits an explicitly empty reg-name authority.
	file := [5]hpack.Field {
		{":method", "GET", false},
		{":scheme", "file", false},
		{":path", "/tmp/resource", false},
		{":authority", "", false},
		{"host", "", false},
	}

	summary, fe := headers_validate(file[:4], .Request)
	testing.expect_value(t, fe.kind, .None)
	testing.expect(t, summary.authority_present)
	testing.expect_value(t, summary.authority, "")
	testing.expect_value(t, summary.fields[3].value, "")
	summary, fe = headers_validate(file[:3], .Request)
	testing.expect_value(t, fe.kind, .None)
	testing.expect(t, !summary.authority_present)
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe.kind, .None)
	file[4].value = "localhost"
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe.kind, .Protocol_Violation)
	// No localhost/default-port inference for arbitrary schemes.
	file[3].value = ":42"
	file[4].value = ":42"
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe.kind, .None)
	file[4].value = ""
	_, fe = headers_validate(file[:], .Request)
	testing.expect_value(t, fe.kind, .Protocol_Violation)

	for scheme in ([2]string{"http", "https"}) {
		file[1].value = scheme
		file[3].value = ""
		_, fe = headers_validate(file[:4], .Request)
		testing.expect_value(t, fe.kind, .Protocol_Violation)
	}

	ordinary := [2]hpack.Field{{":method", "CONNECT", false}, {":authority", ":443", false}}
	_, fe = headers_validate(ordinary[:], .Request)
	testing.expect_value(t, fe.kind, .Protocol_Violation)
	ordinary[1].value = ""
	_, fe = headers_validate(ordinary[:], .Request)
	testing.expect_value(t, fe.kind, .Protocol_Violation)
	// Local admission errors win before semantic CONNECT status lookahead.
	state, _ := message_init(.Response, "CONNECT")
	response := [2]hpack.Field{{":status", "200", false}, {"x", "oversize", false}}
	before := state
	_, e := message_headers(&state, response[:], false, {max_fields = 1, max_list_bytes = 65536})
	testing.expect_value(t, e.kind, .Limit_Exceeded)
	testing.expect_value(t, state, before)
	_, e = message_headers(&state, response[:], false, {max_fields = 2, max_list_bytes = 42})
	testing.expect_value(t, e.kind, .Limit_Exceeded)
	testing.expect_value(t, state, before)
	_, e = message_headers(&state, response[:], false, {max_fields = -1, max_list_bytes = 65536})
	testing.expect_value(t, e.kind, .Invalid_Config)
	testing.expect_value(t, state, before)
}
