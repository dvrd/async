package http

import "core:testing"
import rt "base:runtime"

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

// content-length is left to each adapter, and ordinary fields, including
// names that merely start like a forbidden one, pass.
@(test)
response_header_forbidden_h2_h3_allows_other_fields :: proc(t: ^testing.T) {
	for name in ([]string{"content-length", "content-type", "set-cookie", "tes", "trailer", "upgrade-insecure-requests", "x-connection", ""}) {
		testing.expectf(t, !response_header_forbidden_h2_h3(name), "%q is allowed", name)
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

// ws and wss parse like http and https (RFC 6455 section 3): port 80 and 443,
// secure for wss, any case, the scheme kept as written.
@(test)
url_parse_accepts_websocket_schemes :: proc(t: ^testing.T) {
	url, error := url_parse("ws://h/p")
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect_value(t, url.scheme, "ws")
	testing.expect_value(t, url.host, "h")
	testing.expect_value(t, url.port, 80)
	testing.expect_value(t, url.secure, false)
	testing.expect_value(t, url.target, "/p")

	url, error = url_parse("wss://h:8443/p?q")
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect_value(t, url.scheme, "wss")
	testing.expect_value(t, url.host, "h")
	testing.expect_value(t, url.authority, "h:8443")
	testing.expect_value(t, url.port, 8443)
	testing.expect_value(t, url.secure, true)
	testing.expect_value(t, url.target, "/p?q")

	url, error = url_parse("WSS://h")
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect_value(t, url.scheme, "WSS")
	testing.expect_value(t, url.port, 443)
	testing.expect_value(t, url.secure, true)
}

// Other schemes stay invalid, and http and https are unchanged.
@(test)
url_parse_refuses_other_schemes :: proc(t: ^testing.T) {
	for src in ([]string{"wsx://h", "w://h", "ftp://h/", "://h", "h/p"}) {
		_, error := url_parse(src)
		testing.expectf(t, error.kind == .Invalid_URL, "%q: %v", src, error.kind)
	}
	url, error := url_parse("http://h")
	testing.expect(t, error.kind == .None && !url.secure && url.port == 80)
	url, error = url_parse("HTTPS://h")
	testing.expect(t, error.kind == .None && url.secure && url.port == 443)
}

// url_is_websocket tells a ws or wss URL, in any case, from an http or https
// one: the clients refuse the first for a plain request.
@(test)
url_is_websocket_names_ws_and_wss :: proc(t: ^testing.T) {
	for src in ([]string{"ws://h/", "wss://h/p", "WS://h", "WsS://h:8443/"}) {
		url, error := url_parse(src)
		testing.expectf(t, error.kind == .None && url_is_websocket(url), "%q: %v", src, error.kind)
	}
	for src in ([]string{"http://h/", "https://h/", "HTTP://h"}) {
		url, error := url_parse(src)
		testing.expectf(t, error.kind == .None && !url_is_websocket(url), "%q: %v", src, error.kind)
	}
	testing.expect(t, !url_is_websocket({}))
}
