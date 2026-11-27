package http

import "core:testing"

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
