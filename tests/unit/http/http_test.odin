package http

import "core:testing"
import rt "base:runtime"
import "core:time"

@(test)
conditional_entity_tag_grammar_and_weak_comparison :: proc(t: ^testing.T) {
	for item in ([]struct {
			value:          string,
			matches, valid: bool,
		} {
			{`"abc"`, true, true},
			{`W/"abc"`, true, true},
			{`"ABC"`, false, true},
			{`"a,b", W/"abc"`, true, true},
			{" \t*\t", true, true},
			{`, , "abc", ,`, true, true},
			{`""`, false, true},
			{`"a\b"`, false, true},
			{`"abc", broken`, false, false},
			{`"abc" "other"`, false, false},
			{`w/"abc"`, false, false},
			{`W/ "abc"`, false, false},
			{`"abc`, false, false},
			{`*, "abc"`, false, false},
			{`"abc", *`, false, false},
			{"\"abc\", \"bad\tvalue\"", false, false},
			{"", false, false},
			{", ,", false, false},
		}) {
		matches, valid := if_none_match(item.value, `"abc"`)
		testing.expect_value(t, matches, item.matches)
		testing.expect_value(t, valid, item.valid)
	}
}

@(test)
conditional_weak_current_entity_tag_matches :: proc(t: ^testing.T) {
	for item in ([]struct {
			value:          string,
			matches, valid: bool,
		}{{`W/"abc"`, true, true}, {`"abc"`, true, true}, {`"other", W/"abc"`, true, true}, {`W/"other"`, false, true}}) {
		matches, valid := if_none_match(item.value, `W/"abc"`)
		testing.expect_value(t, matches, item.matches)
		testing.expect_value(t, valid, item.valid)
	}
}

@(test)
response_header_forbidden_h2_h3_names_each_connection_field :: proc(t: ^testing.T) {
	for name in ([]string{"connection", "proxy-connection", "keep-alive", "upgrade", "transfer-encoding", "te"}) {
		testing.expectf(t, response_header_forbidden_h2_h3(name), "%q is forbidden", name)
	}
}

@(test)
response_header_forbidden_h2_h3_ignores_case :: proc(t: ^testing.T) {
	for name in ([]string{"Connection", "Transfer-Encoding", "KEEP-ALIVE", "Te", "uPgRaDe", "Proxy-Connection"}) {
		testing.expectf(t, response_header_forbidden_h2_h3(name), "%q is forbidden", name)
	}
}

@(test)
response_header_forbidden_h2_h3_rejects_pseudo_headers :: proc(t: ^testing.T) {
	for name in ([]string{":status", ":path", ":"}) {
		testing.expectf(t, response_header_forbidden_h2_h3(name), "%q is forbidden", name)
	}
}

@(test)
response_header_forbidden_h2_h3_allows_other_fields :: proc(t: ^testing.T) {
	for name in ([]string{"content-length", "content-type", "set-cookie", "tes", "trailer", "upgrade-insecure-requests", "x-connection", ""}) {
		testing.expectf(t, !response_header_forbidden_h2_h3(name), "%q is allowed", name)
	}
}

@(test)
trailer_field_forbidden_lists_framing_routing_auth_and_cookies :: proc(t: ^testing.T) {
	for name in ([]string {
			"content-length", "Transfer-Encoding", "trailer", "TE", "connection", "content-encoding", "content-type",
			"content-range", "Host", "location", "max-forwards", "cache-control", "Authorization",
			"proxy-authorization", "www-authenticate", "proxy-authenticate", "cookie", "SET-COOKIE",
			"Expect", "range", "If-Match", "if-none-match", "if-modified-since", "If-Unmodified-Since", "if-range",
			"keep-alive", "Proxy-Connection", "upgrade", "pragma",
		}) {
		testing.expectf(t, trailer_field_forbidden(name), "%q may not be a trailer", name)
	}
	for name in ([]string{"grpc-status", "grpc-message", "server-timing", "x-checksum", "content-md5x", "cookies", ""}) {
		testing.expectf(t, !trailer_field_forbidden(name), "%q may be a trailer", name)
	}
}

@(test)
single_byte_ranges_are_bounded_and_overflow_safe :: proc(t: ^testing.T) {
	for item in ([]struct {
			value: string,
			size:  i64,
			want:  Byte_Range,
		} {
			{"bytes=0-0", 10, {.Partial, 0, 1}},
			{"bytes=3-5", 10, {.Partial, 3, 3}},
			{"bytes=3-", 10, {.Partial, 3, 7}},
			{"bytes=-3", 10, {.Partial, 7, 3}},
			{"bytes=-30", 10, {.Partial, 0, 10}},
			{" Bytes=0-99\t", 10, {.Partial, 0, 10}},
			{"bytes=0-999999999999999999999999", 10, {.Partial, 0, 10}},
			{"bytes=-999999999999999999999999", 10, {.Partial, 0, 10}},
			{"bytes=999999999999999999999999-", 10, {kind = .Unsatisfiable}},
			{"bytes=10-", 10, {kind = .Unsatisfiable}},
			{"bytes=-0", 10, {kind = .Unsatisfiable}},
			{"bytes=0-", 0, {kind = .Unsatisfiable}},
			{"bytes=-1", 0, {kind = .Unsatisfiable}},
			{"bytes=0-9223372036854775807", max(i64), {.Partial, 0, max(i64)}},
			{"bytes=0-0,4-5", 10, {}},
			{"items=0-1", 10, {}},
			{"bytes=5-3", 10, {}},
			{"bytes=999999999999999999999999-888888888888888888888888", 10, {}},
			{"bytes= 0-1", 10, {}},
			{"bytes=0 -1", 10, {}},
			{"bytes=0-+1", 10, {}},
			{"bytes=--1", 10, {}},
			{"bytes=-", 10, {}},
			{"bytes=0-9999999999999999999x", 10, {}},
		}) {
		actual: Byte_Range
		{
			context.allocator = rt.panic_allocator()
			context.temp_allocator = rt.panic_allocator()
			actual = byte_range(item.value, item.size)
		}
		testing.expect_value(t, actual, item.want)
	}
}

@(test)
url_parse_accepts_websocket_schemes :: proc(t: ^testing.T) {
	url, error := url_parse("ws://h/p")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, url.scheme, "ws")
	testing.expect_value(t, url.host, "h")
	testing.expect_value(t, url.port, 80)
	testing.expect_value(t, url.secure, false)
	testing.expect_value(t, url.target, "/p")

	url, error = url_parse("wss://h:8443/p?q")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, url.scheme, "wss")
	testing.expect_value(t, url.host, "h")
	testing.expect_value(t, url.authority, "h:8443")
	testing.expect_value(t, url.port, 8443)
	testing.expect_value(t, url.secure, true)
	testing.expect_value(t, url.target, "/p?q")

	url, error = url_parse("WSS://h")
	testing.expect_value(t, error, nil)
	testing.expect_value(t, url.scheme, "WSS")
	testing.expect_value(t, url.port, 443)
	testing.expect_value(t, url.secure, true)
}

@(test)
url_parse_refuses_other_schemes :: proc(t: ^testing.T) {
	for src in ([]string{"wsx://h", "w://h", "ftp://h/", "://h", "h/p"}) {
		_, error := url_parse(src)
		testing.expectf(t, error == .Invalid_URL, "%q: %v", src, error)
	}
	url, error := url_parse("http://h")
	testing.expect(t, error == nil && !url.secure && url.port == 80)
	url, error = url_parse("HTTPS://h")
	testing.expect(t, error == nil && url.secure && url.port == 443)
}

@(test)
url_is_websocket_names_ws_and_wss :: proc(t: ^testing.T) {
	for src in ([]string{"ws://h/", "wss://h/p", "WS://h", "WsS://h:8443/"}) {
		url, error := url_parse(src)
		testing.expectf(t, error == nil && url_is_websocket(url), "%q: %v", src, error)
	}
	for src in ([]string{"http://h/", "https://h/", "HTTP://h"}) {
		url, error := url_parse(src)
		testing.expectf(t, error == nil && !url_is_websocket(url), "%q: %v", src, error)
	}
	testing.expect(t, !url_is_websocket({}))
}

@(test)
url_parse_refuses_malformed_urls :: proc(t: ^testing.T) {
	for src in ([]string {
			"http://h/a\r\nX: y",
			"http://h/a\nb",
			"http://h/a\rb",
			"http://h/a b",
			"http://h/a\tb",
			"http://h/a\x00b",
			"http://h/a\x7fb",
			"http://h/a\x80b",
			"http://h\r\n/",
			"http://h /",
			"http://user@h/",
			"http://user:pass@h/",
			"http://h/a#frag",
			"http://h#frag",
			"http://h/a%",
			"http://h/a%2",
			"http://h/a%zz",
			"http://h/a%g0",
			"http://h:65536/",
			"http://h:99999999999999999999/",
			"http://h:8o/",
			"http://h:80a/",
			"http://h:+80/",
			"http://h:-1/",
			"http://h:80:80/",
			"http://h:/",
			"http://h:0/",
			"http://h:00/",
			"http://[::1]:/",
			"http://[::1]:0/",
			"http://::1/",
			"http://::1:8080/",
			"http://[::1/",
			"http://[::1]8080/",
			"http://[::1]:80a/",
			"http://[nothost]/",
			"http://h\\x/",
			"http://h/a\\b",
		}) {
		_, error := url_parse(src)
		testing.expectf(t, error == .Invalid_URL, "%q: %v", src, error)
	}

	url, error := url_parse("http://[::1]:8080/p")
	testing.expect(t, error == nil && url.host == "::1" && url.port == 8080 && url.target == "/p")
	url, error = url_parse("http://h:65535/")
	testing.expect(t, error == nil && url.host == "h" && url.port == 65535 && url.target == "/")
	url, error = url_parse("http://h/a%2Fb?q=%41")
	testing.expect(t, error == nil && url.target == "/a%2Fb?q=%41")
	url, error = url_parse("http://h:1/")
	testing.expect(t, error == nil && url.port == 1)
}

@(test)
method_parse_maps_exact_tokens :: proc(t: ^testing.T) {
	for method in Method {
		if method == .Unknown {
			continue
		}

		parsed, error := method_parse(method_text(method))
		testing.expectf(t, error == nil && parsed == method, "%v: %v %v", method, parsed, error)
	}

	for text in ([]string{"CONNECT", "TRACE", "PROPFIND", "VERSION-CONTROL", "QUERY", "PURGE"}) {
		parsed, error := method_parse(text)
		testing.expectf(t, error == nil && method_text(parsed) == text, "%q: %v", text, parsed)
	}

	for text in ([]string{"get", "Get", "connect", "trace", "propfind", "PRI", "VERSION_CONTROL", "M-SEARCH", "!#$%&'*+-.^_`|~"}) {
		parsed, error := method_parse(text)
		testing.expectf(t, error == nil && parsed == .Unknown, "%q: %v %v", text, parsed, error)
	}

	testing.expect_value(t, method_text(.Unknown), "")
}

@(test)
method_parse_refuses_invalid_tokens :: proc(t: ^testing.T) {
	for text in ([]string{"", " GET", "GET ", "G ET", "GET\r", "GE\x00T", "(GET)", "GÉT", "GET/1"}) {
		parsed, error := method_parse(text)
		testing.expectf(t, error == .Invalid_Method && parsed == .Unknown, "%q: %v %v", text, parsed, error)
	}
}

@(test)
request_body_allowed_refuses_get_head_and_trace :: proc(t: ^testing.T) {
	for method in Method {
		expected := method != .GET && method != .HEAD && method != .TRACE
		testing.expectf(t, request_body_allowed(method) == expected, "%v", method)
	}
}

@(test)
response_carries_status_fields_and_body :: proc(t: ^testing.T) {
	headers := []Header{{"content-type", "text/plain"}}
	trailers := []Header{{"x-checksum", "abc"}}
	body := []u8{'o', 'k'}
	response := Response {
		status   = .Created,
		headers  = headers,
		trailers = trailers,
		body     = body,
	}

	testing.expect_value(t, int(response.status), 201)
	testing.expect(t, raw_data(response.headers) == raw_data(headers) && len(response.headers) == 1)
	testing.expect(t, raw_data(response.trailers) == raw_data(trailers) && len(response.trailers) == 1)
	testing.expect(t, raw_data(response.body) == raw_data(body) && len(response.body) == 2)

	unlisted := Response {
		status = HTTP_Status(299),
	}
	testing.expect_value(t, int(unlisted.status), 299)
	testing.expect(t, unlisted.headers == nil && unlisted.trailers == nil && unlisted.body == nil)
}

@(test)
received_request_carries_method_target_fields_and_body :: proc(t: ^testing.T) {
	headers := []Header{{"host", "example.invalid"}}
	trailers := []Header{{"x-checksum", "abc"}}
	body := []u8{'x'}
	request := Received_Request {
		method      = .Unknown,
		method_text = "M-SEARCH",
		path        = "/dav",
		query       = "depth=1",
		authority   = "example.invalid",
		headers     = headers,
		trailers    = trailers,
		body        = body,
	}

	testing.expect_value(t, request.method, Method.Unknown)
	testing.expect_value(t, request.method_text, "M-SEARCH")
	testing.expect_value(t, request.path, "/dav")
	testing.expect_value(t, request.query, "depth=1")
	testing.expect_value(t, request.authority, "example.invalid")
	testing.expect(t, raw_data(request.headers) == raw_data(headers) && len(request.headers) == 1)
	testing.expect(t, raw_data(request.trailers) == raw_data(trailers) && len(request.trailers) == 1)
	testing.expect(t, raw_data(request.body) == raw_data(body) && len(request.body) == 1)

	empty := Received_Request{}
	testing.expect(t, empty.method_text == "" && empty.headers == nil && empty.body == nil)
}

@(test)
response_body_allowed_keys_on_exact_head :: proc(t: ^testing.T) {
	testing.expect(t, !response_body_allowed(.OK, "HEAD"))
	for method in ([]string{"head", "Head", "GET", "get", "PURGE", ""}) {
		testing.expectf(t, response_body_allowed(.OK, method), "%q", method)
	}
}

@(test)
header_value_trim_drops_sp_and_htab_at_either_end :: proc(t: ^testing.T) {
	for item in ([]struct {
			value, trimmed: string,
		} {
			{"", ""},
			{" ", ""},
			{"\t \t", ""},
			{"x", "x"},
			{" x", "x"},
			{"x\t", "x"},
			{" \tx y\t ", "x y"},
			{"a \t b", "a \t b"},
			{"\r x \n", "\r x \n"},
			{"\x00 x", "\x00 x"},
		}) {
		trimmed := header_value_trim(item.value)
		testing.expectf(t, trimmed == item.trimmed, "%q trimmed to %q", item.value, trimmed)
		if len(trimmed) > 0 {
			offset := int(uintptr(raw_data(trimmed)) - uintptr(raw_data(item.value)))
			testing.expect(t, offset >= 0 && offset + len(trimmed) <= len(item.value))
		}
	}
}

@(test)
date_format_writes_imf_fixdate :: proc(t: ^testing.T) {
	Case :: struct {
		seconds: i64,
		text:    string,
	}
	for sample in ([]Case {
			{784111777, "Sun, 06 Nov 1994 08:49:37 GMT"},
			{0, "Thu, 01 Jan 1970 00:00:00 GMT"},
			{951782400, "Tue, 29 Feb 2000 00:00:00 GMT"},
			{4102444799, "Thu, 31 Dec 2099 23:59:59 GMT"},
		}) {
		buffer: [DATE_LENGTH]u8
		got := date_format(buffer[:], time.unix(sample.seconds, 0))
		testing.expect_value(t, got, sample.text)
	}
	short: [DATE_LENGTH - 1]u8
	testing.expect_value(t, date_format(short[:], time.unix(0, 0)), "")
}

@(test)
date_cached_formats_once_per_second :: proc(t: ^testing.T) {
	cache: Date_Cache
	buffer: [DATE_LENGTH]u8
	testing.expect_value(
		t,
		date_cached(buffer[:], &cache, time.unix(0, 0)),
		"Thu, 01 Jan 1970 00:00:00 GMT",
	)
	got := date_cached(buffer[:], &cache, time.unix(784111777, 0))
	testing.expect_value(t, got, "Sun, 06 Nov 1994 08:49:37 GMT")
	cache.text[0] = 'X'
	got = date_cached(buffer[:], &cache, time.unix(784111777, 999_999_999))
	testing.expect_value(t, got, "Xun, 06 Nov 1994 08:49:37 GMT")
	got = date_cached(buffer[:], &cache, time.unix(784111778, 0))
	testing.expect_value(t, got, "Sun, 06 Nov 1994 08:49:38 GMT")
	got = date_cached(buffer[:], &cache, time.unix(784111777, 0))
	testing.expect_value(t, got, "Sun, 06 Nov 1994 08:49:37 GMT")
	short: [DATE_LENGTH - 1]u8
	testing.expect_value(t, date_cached(short[:], &cache, time.unix(0, 0)), "")
}

@(test)
response_head_validate_refuses_content_where_none_may_go :: proc(t: ^testing.T) {
	for status in ([]int{100, 103, 204, 205}) {
		testing.expectf(t, response_head_validate({status = HTTP_Status(status), content_length = 5}) == .Invalid_Content_Length, "%d with content", status)
		testing.expectf(t, response_head_validate({status = HTTP_Status(status), content_length = 0}) == nil, "%d without content", status)
	}
	testing.expect_value(t, response_head_validate({status = .Partial_Content, content_length = 5}), nil)
	testing.expect_value(t, response_head_validate({status = HTTP_Status(428), content_length = 5}), nil)
}

@(test)
url_parse_takes_underscore_and_tilde_in_labels :: proc(t: ^testing.T) {
	for src in ([]string{"http://_dmarc.example/", "http://my_host:8080/x", "https://a~b.example/"}) {
		_, error := url_parse(src)
		testing.expectf(t, error == nil, "%q: %v", src, error)
	}
	for src in ([]string{"http://-a.example/", "http://a-.example/", "http:///x", "http://[fe80::1%25eth0]/"}) {
		_, error := url_parse(src)
		testing.expectf(t, error != nil, "%q parsed", src)
	}
	testing.expect(t, url_hostname_valid("_a.b_~c"))
	testing.expect(t, !url_hostname_valid("a!b"))
}

@(test)
response_head_validate_refuses_invalid_and_reserved_fields :: proc(t: ^testing.T) {
	for header in ([]Header {
			{"", "v"},
			{"bad name", "v"},
			{"bad:name", "v"},
			{"bad\r\nname", "v"},
			{"bad\x00", "v"},
			{"x", "a\rb"},
			{"x", "a\nb"},
			{"x", "a\r\nSet-Cookie: evil=1"},
			{"x", "a\x00b"},
			{"x", "a\x7fb"},
			{"x", "a\x01b"},
		}) {
		list := []Header{header}
		error := response_head_validate({status = .OK, headers = list, content_length = 0})
		testing.expectf(t, error == HTTP_Error.Invalid_Header, "%q: %q: %v", header.name, header.value, error)
	}

	for name in ([]string {
			"Content-Length",
			"content-length",
			"Transfer-Encoding",
			"connection",
			"CONNECTION",
			"Keep-Alive",
			"Proxy-Connection",
			"Upgrade",
			"Trailer",
			"te",
		}) {
		list := []Header{{name, "x"}}
		error := response_head_validate({status = .OK, headers = list, content_length = 0})
		testing.expectf(t, error == HTTP_Error.Reserved_Header, "%q: %v", name, error)
	}

	upgrade := []Header{{"Upgrade", "websocket"}}
	testing.expect_value(t, response_head_validate({status = .Upgrade_Required, headers = upgrade, content_length = 0}, upgrade = true), nil)
	empty := []Header{{"Upgrade", " "}}
	testing.expect_value(
		t,
		response_head_validate({status = .Upgrade_Required, headers = empty, content_length = 0}, upgrade = true),
		HTTP_Error.Reserved_Header,
	)
	connection := []Header{{"Connection", "upgrade"}}
	testing.expect_value(
		t,
		response_head_validate({status = .Upgrade_Required, headers = connection, content_length = 0}, upgrade = true),
		HTTP_Error.Reserved_Header,
	)

	valid := []Header{{"x-trace", "caf\xc3\xa9"}, {"set-cookie", "a=1"}, {"set-cookie", "b=2"}, {"x", ""}}
	testing.expect_value(t, response_head_validate({status = .OK, headers = valid, content_length = 0}), nil)
}

@(test)
request_target_valid_is_permissive_ascii :: proc(t: ^testing.T) {
	for target in ([]string {
			"/",
			"/a/b?c=d",
			"/a[]|b?a[]=1&q=a|b",
			"/{x}^`\"<>?{y}",
			"/100%",
			"/%GG/%Z?p=%",
			"/%00/%2F/%2E%2e",
			"/a?b=\\c",
			"/a?b?c/d",
			"?q",
			"",
		}) {
		testing.expectf(t, request_target_valid(target), "%q is a valid target", target)
	}

	for target in ([]string {
			"/a\\b",
			"/a\\b?c",
			"/a#b",
			"/a?b#c",
			"/a b",
			"/a\tb",
			"/a\x00b",
			"/a\rb",
			"/a\x7fb",
			"/caf\xc3\xa9",
			"/?q=\x80",
			"/?q=\xff",
		}) {
		testing.expectf(t, !request_target_valid(target), "%q is not a valid target", target)
	}
}

@(test)
header_name_and_value_judge_octets :: proc(t: ^testing.T) {
	for c in 0 ..< 256 {
		octet := []u8{ u8(c) }
		name := string(octet)
		testing.expectf(t, header_name_valid(name) == is_token_char(rune(c)), "name %d", c)
		value_valid := c >= 32 && c != 127 || c == '\t'
		testing.expectf(t, header_value_valid(name) == value_valid, "value %d", c)
	}

	testing.expect(t, !header_name_valid(""))
	testing.expect(t, header_value_valid(""))
	testing.expect(t, !header_name_valid("Content-Typé"))
	testing.expect(t, !header_name_valid("X-\xff"))
	testing.expect(t, header_value_valid("caf\xc3\xa9 \xff\xfe"))
	testing.expect(t, !header_value_valid("caf\xc3\xa9\x00"))
}

@(test)
url_authority_parse_judges_octets :: proc(t: ^testing.T) {
	for sample in ([]struct {
			authority: string,
			port:      int,
			valid:     bool,
		} {
			{"a.example:8181", 8181, true},
			{"a.example:00080", 80, true},
			{"a.example:65535", 65535, true},
			{"a.example:65536", 0, false},
			{"a.example:0", 0, false},
			{"a.example:000", 0, false},
			{"a.example:99999999999999999999999", 0, false},
			{"a.example:8a", 0, false},
			{"a.example:+80", 0, false},
			{"a.example", 80, true},
			{"127.0.0.1:1", 1, true},
			{"caf\xc3\xa9.example", 0, false},
			{"caf\xff.example", 0, false},
			{"[::1]:443", 443, true},
		}) {
		url := URL{authority = sample.authority, port = 80}
		error := url_authority_parse(&url)
		testing.expectf(t, (error == nil) == sample.valid, "%q: %v", sample.authority, error)
		if sample.valid {
			testing.expectf(t, url.port == sample.port, "%q: port %d", sample.authority, url.port)
		}
	}
}
