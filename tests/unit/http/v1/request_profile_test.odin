package v1

import http "shared:async/http"
import "core:bytes"
import "core:testing"

// The Upgrade profile writes the caller's Upgrade field and Connection: Upgrade.
@(test)
request_profile_upgrade_wire :: proc(t: ^testing.T) {
	request := http.Request {
		method  = .GET,
		url     = "http://example.test/chat",
		headers = {{"Upgrade", "websocket"}, {"Sec-WebSocket-Version", "13"}},
	}
	buffer: [512]u8
	n, error := request_encode_profile(buffer[:], request, .Upgrade, {})
	testing.expect_value(t, error.kind, http.Error_Kind.None)
	testing.expect_value(
		t,
		string(buffer[:n]),
		"GET /chat HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\n" +
		"Accept-Encoding: identity\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n",
	)

	// request_encode_content takes the same profile.
	m, content_error := request_encode_content(buffer[:], request, .Upgrade, .Identity)
	testing.expect_value(t, content_error.kind, http.Error_Kind.None)
	testing.expect_value(t, m, n)
}

// Only the Upgrade profile admits Upgrade, it needs exactly one nonempty field,
// and every other reserved field stays refused under it.
@(test)
request_profile_upgrade_rules :: proc(t: ^testing.T) {
	cases := []struct {
		profile: Request_Profile,
		headers: []http.Header,
		kind:    http.Error_Kind,
	} {
		{.Keep_Alive, {{"Upgrade", "h2c"}}, .Reserved_Header},
		{.Close, {{"upgrade", "h2c"}}, .Reserved_Header},
		{.Upgrade, nil, .Invalid_Header},
		{.Upgrade, {{"Upgrade", "  "}}, .Invalid_Header},
		{.Upgrade, {{"Upgrade", "h2c"}, {"upgrade", "websocket"}}, .Invalid_Header},
		{.Upgrade, {{"Upgrade", "h2c"}, {"Connection", "close"}}, .Reserved_Header},
		{.Upgrade, {{"Upgrade", "h2c"}, {"Accept-Encoding", "br"}}, .Reserved_Header},
		{.Upgrade, {{"Upgrade", "h2c"}}, .None},
	}
	buffer: [512]u8

	for test in cases {
		for &b in buffer {
			b = 0xa5
		}
		before := buffer
		n, error := request_encode_profile(buffer[:], {url = "http://example.test", headers = test.headers}, test.profile, {})
		testing.expectf(t, error.kind == test.kind, "%v %v: %v", test.profile, test.headers, error.kind)
		if test.kind != .None {
			testing.expect_value(t, n, 0)
			testing.expect(t, bytes.equal(buffer[:], before[:]))
		}
	}

	// request_validate itself is unchanged: Upgrade is reserved.
	testing.expect_value(
		t,
		request_validate({url = "http://example.test", headers = {{"Upgrade", "h2c"}}}).kind,
		http.Error_Kind.Reserved_Header,
	)
}

// Accept-Encoding follows the coding set; identity is always listed, and the
// legacy enum forms write what they wrote before.
@(test)
request_profile_accept_encoding_set :: proc(t: ^testing.T) {
	testing.expect_value(t, request_accept_encoding_value({}), "identity")
	testing.expect_value(t, request_accept_encoding_value({.Identity}), "identity")
	testing.expect_value(t, request_accept_encoding_value({.Gzip}), "gzip, identity")
	testing.expect_value(t, request_accept_encoding_value({.Brotli}), "br, identity")
	testing.expect_value(t, request_accept_encoding_value({.Gzip, .Brotli, .Identity}), "gzip, br, identity")

	request := http.Request {
		method = .GET,
		url    = "https://example.test/",
	}
	a, b: [256]u8
	n, error := request_encode_profile(a[:], request, .Keep_Alive, {.Gzip, .Brotli})
	testing.expect_value(t, error.kind, http.Error_Kind.None)
	testing.expect_value(
		t,
		string(a[:n]),
		"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nAccept-Encoding: gzip, br, identity\r\n\r\n",
	)

	for legacy in ([2]Request_Accept_Encoding{.Identity, .Gzip}) {
		set := bit_set[http.Content_Coding]{} if legacy == .Identity else {.Gzip}
		x, e := request_encode_content(a[:], request, .Close, legacy)
		y, f := request_encode_profile(b[:], request, .Close, set)
		testing.expect(t, e.kind == .None && f.kind == .None)
		testing.expect(t, x == y && bytes.equal(a[:x], b[:y]))
	}
}
