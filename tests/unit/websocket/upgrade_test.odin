package websocket

import "core:encoding/base64"
import "core:fmt"
import "core:log"
import "core:strings"
import "core:testing"
import "shared:async/http"

@(test)
upgrade_accept_matches_rfc_example :: proc(t: ^testing.T) {
	accept := upgrade_accept_encoded("dGhlIHNhbXBsZSBub25jZQ==")
	testing.expect_value(t, string(accept[:]), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
}

@(test)
upgrade_response_rejects :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	accept := upgrade_accept(key)
	accept_line := fmt.tprintf("Sec-WebSocket-Accept: %s\r\n", string(accept[:]))
	STATUS :: "HTTP/1.1 101 Switching Protocols\r\n"
	UPGRADE :: "Upgrade: websocket\r\n"
	CONNECTION :: "Connection: Upgrade\r\n"
	HEADERS :: STATUS + UPGRADE + CONNECTION

	cases := [?]struct {response: string, expected: Upgrade_Error} {
		{fmt.tprintf("%s%s\r\n", STATUS + CONNECTION, accept_line), .Missing_Upgrade},
		{fmt.tprintf("%s%s\r\n", STATUS + UPGRADE, accept_line), .Missing_Connection},
		{HEADERS + "\r\n", .Missing_Accept},
		{HEADERS + "Sec-WebSocket-Accept: xxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n", .Invalid_Accept},
		{fmt.tprintf("%s%s%s\r\n", HEADERS, accept_line, accept_line), .Duplicate_Accept},
		{fmt.tprintf("%s%sSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", HEADERS, accept_line), .Unsupported_Extensions},
		{fmt.tprintf("%s%s\r\n", STATUS + UPGRADE + "Connection: keep-alive, Upgrade\r\n", accept_line), .None},
	}
	for row in cases {
		_, consumed, err := upgrade_response_validate(transmute([]u8)row.response, key)
		testing.expect_value(t, err, row.expected)
		testing.expect_value(t, consumed, len(row.response) if row.expected == .None else 0)
	}

	protocols := [?]struct {protocol: string, expected: Upgrade_Error} {
		{"chat", .None},
		{"other", .Unoffered_Subprotocol},
	}
	for row in protocols {
		response := fmt.tprintf("%s%sSec-WebSocket-Protocol: %s\r\n\r\n", HEADERS, accept_line, row.protocol)
		parsed, consumed, err := upgrade_response_validate(transmute([]u8)response, key, []string{"chat"})
		testing.expect_value(t, err, row.expected)
		if row.expected == .None {
			testing.expect_value(t, parsed.subprotocol, "chat")
			testing.expect_value(t, consumed, len(response))
		} else {
			testing.expect_value(t, consumed, 0)
		}
	}
}

@(test)
upgrade_request_rejects :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	base := Upgrade_Options{host = "example.com", target = "/chat", origin = "https://example.com"}
	valid := [?]struct {host, origin: string} {
		{base.host, base.origin},
		{base.host, ""},
		{base.host, "null"},
		{"[::1]", base.origin},
	}
	for row in valid {
		options := base
		options.host = row.host
		options.origin = row.origin
		dst: [256]u8
		written, err := upgrade_request_encode(dst[:], options, key)
		testing.expect_value(t, err, .None)
		testing.expect(t, written > 0)
		request := string(dst[:written])
		testing.expect(t, strings.contains(request, fmt.tprintf("Host: %s\r\n", row.host)))
		testing.expect(t, strings.contains(request, "GET /chat HTTP/1.1\r\n"))
		testing.expect(t, strings.contains(request, "Sec-WebSocket-Version: 13\r\n"))
		if row.origin == "" {
			testing.expect(t, !strings.contains(request, "Origin:"))
		} else {
			testing.expect(t, strings.contains(request, fmt.tprintf("Origin: %s\r\n", row.origin)))
		}
	}

	rejects := [?]struct {
		options:  Upgrade_Options,
		capacity: int,
		expected: Upgrade_Error,
	} {
		{{"example.com:0", base.target, base.origin, nil}, 256, .Invalid_Host},
		{{"bad host", base.target, base.origin, nil}, 256, .Invalid_Host},
		{{base.host, "chat", base.origin, nil}, 256, .Invalid_Target},
		{{base.host, "/%", base.origin, nil}, 256, .Invalid_Target},
		{{base.host, base.target, "https://example.com/path", nil}, 256, .Invalid_Origin},
		{{base.host, base.target, base.origin, []string{"chat", "chat"}}, 256, .Duplicate_Subprotocol},
		{base, 8, .Destination_Undersized},
	}
	for row in rejects {
		dst: [256]u8
		for &b in dst {
			b = 0xa5
		}
		before := dst
		written, err := upgrade_request_encode(dst[:row.capacity], row.options, key)
		testing.expect_value(t, err, row.expected)
		testing.expect_value(t, written, 0)
		testing.expect_value(t, dst, before)
	}
}

@(test)
upgrade_request_fields :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	buf: [24]u8
	encoded, enc_err := base64.encode_into_buf(buf[:], key[:])
	testing.expect(t, enc_err == nil)
	testing.expect_value(t, len(encoded), 24)
	if len(encoded) != 24 {
		return
	}

	key_string := string(encoded)
	cases := [?]struct {
		key, version, upgrade, connection: string,
		expected: bool,
	} {
		{key_string, "13", "websocket", "Upgrade", true},
		{key_string, "13", "WebSocket", "keep-alive, Upgrade", true},
		{key_string, "13", "websocket, HTTP/1.1", "Upgrade", true},
		{key_string, "13", "notwebsocket", "Upgrade", false},
		{key_string, "13", "websocket", "upgrade\r", false},
		{key_string, "13", "websocket", "upgrade, bad token", false},
		{key_string, "13", "web\u017focket", "Upgrade", false},
		{key_string, "8", "websocket", "Upgrade", true},
		{key_string, "7", "websocket", "Upgrade", true},
		{key_string, "12", "websocket", "Upgrade", false},
		{key_string, "13", "websocket", "keep-alive", false},
		{key_string, "13", "WS", "Upgrade", false},
		{string(encoded[:4]), "13", "websocket", "Upgrade", false},
	}
	for row in cases {
		valid := upgrade_request_fields_valid(row.key, row.version, row.upgrade, row.connection)
		testing.expect_value(t, valid, row.expected)
	}
}

@(test)
hex_digit_is_ascii_only :: proc(t: ^testing.T) {
	testing.expect(t, is_hex_digit(u8('0')) && is_hex_digit(u8('a')) && is_hex_digit(u8('f')))
	testing.expect(t, is_hex_digit(u8('A')) && is_hex_digit(u8('F')) && is_hex_digit(rune('b')))
	testing.expect(t, !is_hex_digit(u8('g')) && !is_hex_digit(u8('G')) && !is_hex_digit(rune('é')))
}

// The request of RFC 6455 section 1.3, with a subprotocol offer.
@(private)
upgrade_sample_headers :: proc() -> [7]http.Header {
	return {
		{"Host", "server.example.com"},
		{"Upgrade", "websocket"},
		{"Connection", "keep-alive, Upgrade"},
		{"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
		{"Origin", "http://example.com"},
		{"Sec-WebSocket-Protocol", "chat, superchat"},
		{"Sec-WebSocket-Version", "13"},
	}
}

@(test)
upgrade_request_validate_accepts_a_valid_request :: proc(t: ^testing.T) {
	headers := upgrade_sample_headers()
	offered: [4]string
	request, error := upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, request.key, "dGhlIHNhbXBsZSBub25jZQ==")
	testing.expect(t, request.has_origin)
	testing.expect_value(t, request.origin, "http://example.com")
	testing.expect_value(t, len(request.subprotocols), 2)
	if len(request.subprotocols) == 2 {
		testing.expect_value(t, request.subprotocols[0], "chat")
		testing.expect_value(t, request.subprotocols[1], "superchat")
	}
	accept := upgrade_accept_encoded(request.key)
	testing.expect_value(t, string(accept[:]), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

	// Extensions are ignored, and the request needs no Origin.
	plain := [?]http.Header {
		{"host", "127.0.0.1:8080"},
		{"upgrade", "WebSocket"},
		{"connection", "Upgrade"},
		{"sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="},
		{"sec-websocket-version", "13"},
		{"sec-websocket-extensions", "permessage-deflate"},
	}
	request, error = upgrade_request_validate("GET", "HTTP/1.1", plain[:], nil)
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect(t, !request.has_origin && len(request.subprotocols) == 0)
}

@(test)
upgrade_request_validate_names_what_is_wrong :: proc(t: ^testing.T) {
	cases := []struct {
		drop:    string,
		add:     http.Header,
		method:  string,
		version: string,
		want:    Upgrade_Error,
	} {
		{method = "POST", want = .Invalid_Method},
		{version = "HTTP/1.0", want = .Invalid_HTTP_Version},
		{drop = "Sec-WebSocket-Key", want = .Missing_Key},
		{drop = "Host", want = .Missing_Host},
		{drop = "Upgrade", want = .Missing_Upgrade},
		{drop = "Connection", want = .Missing_Connection},
		{drop = "Sec-WebSocket-Version", want = .Missing_Version},
		{add = {"Sec-WebSocket-Version", "13"}, want = .Duplicate_Version},
		{add = {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}, want = .Duplicate_Key},
		{add = {"Host", "other.example"}, want = .Duplicate_Host},
		{add = {"Origin", "http://other.example"}, want = .Duplicate_Origin},
		{add = {"Sec-WebSocket-Protocol", "chat"}, want = .Duplicate_Subprotocol},
	}
	for c in cases {
		headers: [8]http.Header
		count := 0
		for header in upgrade_sample_headers() {
			if header.name != c.drop {
				headers[count] = header
				count += 1
			}
		}
		if c.add.name != "" {
			headers[count] = c.add
			count += 1
		}
		offered: [8]string
		method := c.method if c.method != "" else "GET"
		version := c.version if c.version != "" else "HTTP/1.1"
		_, error := upgrade_request_validate(method, version, headers[:count], offered[:])
		testing.expectf(t, error == c.want, "%v: %v", c, error)
	}

	bad_key := upgrade_sample_headers()
	bad_key[3].value = "dGhlIHNhbXBsZQ=="
	_, error := upgrade_request_validate("GET", "HTTP/1.1", bad_key[:], nil)
	testing.expect_value(t, error, Upgrade_Error.Invalid_Key)
}

// Versions 8 and 7, the hybi drafts, are accepted as 13 is; any other version
// is refused with 426 and the fields that name the versions accepted.
@(test)
upgrade_request_validate_answers_426_for_version_12 :: proc(t: ^testing.T) {
	headers := upgrade_sample_headers()
	offered: [4]string
	for draft in ([]string{"8", "7"}) {
		headers[6].value = draft
		request, accepted := upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
		testing.expectf(t, accepted == .None, "version %s: %v", draft, accepted)
		testing.expect_value(t, request.key, headers[3].value)
		testing.expect_value(t, request.version, upgrade_version_number(draft))
	}
	testing.expect_value(t, upgrade_version_number("13"), VERSION_RFC)
	testing.expect_value(t, upgrade_version_number("8"), VERSION_DRAFT_8)
	testing.expect_value(t, upgrade_version_number("7"), VERSION_DRAFT_7)
	testing.expect_value(t, upgrade_version_number("12"), 0)
	for other in ([]string{"12", "9", "6", "0", "13, 8", " 13", ""}) {
		testing.expectf(t, !upgrade_version_supported(other), "version %q", other)
	}
	headers[6].value = "12"
	_, error := upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Unsupported_Version)
	testing.expect_value(t, upgrade_error_status(error), 426)
	out: [4]http.Header
	count := upgrade_refusal_headers(error, out[:])
	testing.expect_value(t, count, 2)
	testing.expect_value(t, out[0], http.Header{"Upgrade", "websocket"})
	testing.expect_value(t, out[1], http.Header{"Sec-WebSocket-Version", "13, 8, 7"})

	testing.expect_value(t, upgrade_error_status(.Missing_Key), 400)
	testing.expect_value(t, upgrade_refusal_headers(.Missing_Key, out[:]), 0)
	testing.expect_value(t, upgrade_refusal_headers(.Unsupported_Version, out[:1]), 1)
}

// The hybi drafts 07 to 10 (versions 7 and 8) carry the client's origin in
// Sec-WebSocket-Origin: on a draft request it is the Origin the policy sees,
// both fields at once are a duplicate, and an invalid one is refused; a
// version 13 request's Sec-WebSocket-Origin is ignored, valid or not.
@(test)
upgrade_request_validate_reads_the_drafts_origin :: proc(t: ^testing.T) {
	headers := upgrade_sample_headers()
	offered: [4]string
	headers[4] = {"Sec-WebSocket-Origin", "http://draft.example"}
	for draft in ([]string{"8", "7"}) {
		headers[6].value = draft
		request, error := upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
		testing.expectf(t, error == .None, "version %s: %v", draft, error)
		testing.expectf(t, request.has_origin && request.origin == "http://draft.example", "version %s: the draft origin %q", draft, request.origin)
	}
	headers[6].value = "13"
	request, error := upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect(t, !request.has_origin, "version 13 ignores Sec-WebSocket-Origin")
	testing.expect_value(t, request.version, VERSION_RFC)
	headers[4].value = "not an origin"
	_, error = upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	headers[6].value = "8"
	_, error = upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Origin)

	// Both names on one draft request, in either order, and the draft name twice.
	both := [?]http.Header {
		{"Host", "server.example.com"},
		{"Upgrade", "websocket"},
		{"Connection", "Upgrade"},
		{"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
		{"Sec-WebSocket-Origin", "http://draft.example"},
		{"Origin", "http://draft.example"},
		{"Sec-WebSocket-Version", "8"},
	}
	_, error = upgrade_request_validate("GET", "HTTP/1.1", both[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Duplicate_Origin)
	both[4], both[5] = {"Origin", "http://draft.example"}, {"Sec-WebSocket-Origin", "http://draft.example"}
	_, error = upgrade_request_validate("GET", "HTTP/1.1", both[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Duplicate_Origin)
	both[4] = {"Sec-WebSocket-Origin", "http://draft.example"}
	_, error = upgrade_request_validate("GET", "HTTP/1.1", both[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Duplicate_Origin)
	// Version 13 with both: the Origin counts, the other is ignored.
	both[6].value = "13"
	both[5] = {"Origin", "http://rfc.example"}
	request, error = upgrade_request_validate("GET", "HTTP/1.1", both[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, request.origin, "http://rfc.example")

	// An extended CONNECT of a draft client.
	connect := [?]http.Header{{"sec-websocket-version", "8"}, {"sec-websocket-origin", "https://draft.example"}}
	request, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", connect[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect(t, request.has_origin && request.origin == "https://draft.example", "the extended CONNECT's draft origin")
	testing.expect_value(t, request.version, VERSION_DRAFT_8)
}

@(test)
extended_connect_validate_checks_the_pseudo_headers :: proc(t: ^testing.T) {
	headers := [?]http.Header {
		{"sec-websocket-version", "13"},
		{"origin", "https://example.com"},
		{"sec-websocket-protocol", "chat"},
	}
	offered: [4]string
	out_none: [2]http.Header
	request, error := extended_connect_validate("CONNECT", "websocket", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, request.key, "")
	testing.expect_value(t, request.origin, "https://example.com")
	testing.expect_value(t, len(request.subprotocols), 1)

	// :protocol carries an upgrade token, which compares without case (RFC
	// 9110 section 7.8, RFC 8441 section 4).
	_, error = extended_connect_validate("CONNECT", "WEBSOCKET", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	_, error = extended_connect_validate("CONNECT", "WebSocket", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	_, error = extended_connect_validate("CONNECT", "webtransport", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Protocol)
	// A protocol this server does not implement is 501, not a bad request
	// (RFC 9110 section 15.6.2), as Cowboy answers it.
	testing.expect_value(t, upgrade_error_status(error), 501)
	testing.expect_value(t, upgrade_refusal_headers(error, out_none[:]), 0)
	_, error = extended_connect_validate("CONNECT", "", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Protocol)
	_, error = extended_connect_validate("GET", "websocket", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Method)
	_, error = extended_connect_validate("CONNECT", "websocket", "", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Missing_Host)
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Target)

	// RFC 8441 section 5 forbids Upgrade and Connection; Sec-WebSocket-Key
	// is not processed, so a client that sends it anyway is not refused (it
	// used to be).
	keyed := [?]http.Header{{"sec-websocket-version", "13"}, {"sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="}}
	request, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", keyed[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, request.key, "")
	for forbidden in ([]http.Header{{"upgrade", "websocket"}, {"connection", "upgrade"}}) {
		fields := [?]http.Header{{"sec-websocket-version", "13"}, forbidden}
		_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", fields[:], offered[:])
		testing.expectf(t, error == .Unexpected_Field, "%s: %v", forbidden.name, error)
	}
	draft := [?]http.Header{{"sec-websocket-version", "8"}}
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", draft[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	old := [?]http.Header{{"sec-websocket-version", "12"}}
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", old[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Unsupported_Version)
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", nil, offered[:])
	testing.expect_value(t, error, Upgrade_Error.Missing_Version)
}

// An offer is bounded by MAX_SUBPROTOCOLS on every client path, raw HTTP/1.1
// (upgrade_request_encode) and the response checks included, as
// upgrade_request_headers already bounded it; the count used to be measured
// against MAX_UPGRADE_HEADER_SIZE, a byte bound.
@(test)
upgrade_protocols_validate_bounds_the_offer :: proc(t: ^testing.T) {
	names: [MAX_SUBPROTOCOLS + 1]string
	for &name, i in names {
		name = fmt.aprintf("p%d", i, allocator = context.temp_allocator)
	}
	testing.expect_value(t, upgrade_protocols_validate(names[:MAX_SUBPROTOCOLS]), Upgrade_Error.None)
	testing.expect_value(t, upgrade_protocols_validate(names[:]), Upgrade_Error.Too_Many_Subprotocols)
	dst: [MAX_UPGRADE_HEADER_SIZE]u8
	key: [16]u8
	_, error := upgrade_request_encode(dst[:], {host = "example.com", target = "/", subprotocols = names[:]}, key)
	testing.expect_value(t, error, Upgrade_Error.Too_Many_Subprotocols)
	_, _, error = upgrade_response_validate(transmute([]u8)string("HTTP/1.1 101 Switching Protocols\r\n\r\n"), key, names[:])
	testing.expect_value(t, error, Upgrade_Error.Too_Many_Subprotocols)
	_, error = upgrade_response_headers_validate(101, nil, key, names[:], false)
	testing.expect_value(t, error, Upgrade_Error.Too_Many_Subprotocols)
}

@(test)
subprotocols_parse_takes_a_token_list :: proc(t: ^testing.T) {
	out: [4]string
	count, error := subprotocols_parse(" chat ,\tsuperchat,, v2.proto ", out[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, count, 3)
	testing.expect_value(t, out[0], "chat")
	testing.expect_value(t, out[1], "superchat")
	testing.expect_value(t, out[2], "v2.proto")

	_, error = subprotocols_parse("chat, chat", out[:])
	testing.expect_value(t, error, Upgrade_Error.Duplicate_Subprotocol)
	_, error = subprotocols_parse("chat, bad value", out[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Subprotocol)
	_, error = subprotocols_parse(" , ", out[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Subprotocol)
	_, error = subprotocols_parse("a, b, c, d, e", out[:])
	testing.expect_value(t, error, Upgrade_Error.Too_Many_Subprotocols)
	many: [MAX_SUBPROTOCOLS + 4]string
	list := "p0,p1,p2,p3,p4,p5,p6,p7,p8,p9,p10,p11,p12,p13,p14,p15,p16,p17,p18,p19,p20,p21,p22,p23,p24,p25,p26,p27,p28,p29,p30,p31,p32"
	_, error = subprotocols_parse(list, many[:])
	testing.expect_value(t, error, Upgrade_Error.Too_Many_Subprotocols)
}

// The client's request fields and the server's response fields agree with the
// validators on both sides.
@(test)
upgrade_header_builders_round_trip :: proc(t: ^testing.T) {
	key := [16]u8{'t', 'h', 'e', ' ', 's', 'a', 'm', 'p', 'l', 'e', ' ', 'n', 'o', 'n', 'c', 'e'}
	storage: [64]u8
	fields: [5]http.Header
	count, error := upgrade_request_headers(key, "http://example.com", {"chat", "superchat"}, false, storage[:], fields[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, count, 5)
	request_headers: [8]http.Header
	request_headers[0] = {"Host", "server.example.com"}
	request_headers[1] = {"Connection", "Upgrade"}
	copy(request_headers[2:], fields[:count])
	offered: [4]string
	request, validated := upgrade_request_validate("GET", "HTTP/1.1", request_headers[:2 + count], offered[:])
	testing.expect_value(t, validated, Upgrade_Error.None)
	testing.expect_value(t, request.key, "dGhlIHNhbXBsZSBub25jZQ==")
	testing.expect_value(t, len(request.subprotocols), 2)

	accept := upgrade_accept_encoded(request.key)
	response: [3]http.Header
	n := upgrade_response_headers(string(accept[:]), "chat", response[:])
	testing.expect_value(t, n, 3)
	answer: [4]http.Header
	answer[0] = {"Connection", "Upgrade"}
	copy(answer[1:], response[:n])
	selected, checked := upgrade_response_headers_validate(101, answer[:1 + n], key, {"chat", "superchat"}, false)
	testing.expect_value(t, checked, Upgrade_Error.None)
	testing.expect_value(t, selected.subprotocol, "chat")

	_, checked = upgrade_response_headers_validate(200, answer[:1 + n], key, {"chat"}, false)
	testing.expect_value(t, checked, Upgrade_Error.Invalid_Status)
	_, checked = upgrade_response_headers_validate(101, answer[:1 + n], key, {"superchat"}, false)
	testing.expect_value(t, checked, Upgrade_Error.Unoffered_Subprotocol)
	wrong := answer
	wrong[2].value = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	_, checked = upgrade_response_headers_validate(101, wrong[:1 + n], {}, {"chat"}, false)
	testing.expect_value(t, checked, Upgrade_Error.Invalid_Accept)

	// Extended CONNECT: lowercase fields without key or Upgrade, a 2xx answer.
	count, error = upgrade_request_headers(key, "", {"chat"}, true, storage[:], fields[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, count, 2)
	request, validated = extended_connect_validate("CONNECT", "websocket", "example.com", "/", fields[:count], offered[:])
	testing.expect_value(t, validated, Upgrade_Error.None)
	n = upgrade_response_headers("", "chat", response[:])
	testing.expect_value(t, n, 1)
	selected, checked = upgrade_response_headers_validate(200, response[:n], key, {"chat"}, true)
	testing.expect_value(t, checked, Upgrade_Error.None)
	testing.expect_value(t, selected.subprotocol, "chat")
	_, checked = upgrade_response_headers_validate(404, nil, key, nil, true)
	testing.expect_value(t, checked, Upgrade_Error.Invalid_Status)
	extensions := [?]http.Header{{"sec-websocket-extensions", "permessage-deflate"}}
	_, checked = upgrade_response_headers_validate(200, extensions[:], key, nil, true)
	testing.expect_value(t, checked, Upgrade_Error.Unsupported_Extensions)

	_, error = upgrade_request_headers(key, "", {"chat"}, false, storage[:8], fields[:])
	testing.expect_value(t, error, Upgrade_Error.Destination_Undersized)
	_, error = upgrade_request_headers(key, "not an origin", nil, false, storage[:], fields[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Origin)
}

// Over HTTP/2 and HTTP/3 (extended CONNECT) any 2xx accepts the websocket
// (RFC 9110 section 9.3.6: a 2xx switches to tunnel mode; RFC 8441 section 5
// shows 200); a 101 belongs to HTTP/1.1 and any other status refuses it.
// Over HTTP/1.1 only 101 accepts.
@(test)
upgrade_response_headers_validate_takes_any_2xx_for_extended_connect :: proc(t: ^testing.T) {
	key: [16]u8
	for status in ([]int{200, 201, 204, 299}) {
		_, error := upgrade_response_headers_validate(status, nil, key, nil, true)
		testing.expectf(t, error == .None, "%d: %v", status, error)
	}
	for status in ([]int{101, 199, 300, 301, 404, 500}) {
		_, error := upgrade_response_headers_validate(status, nil, key, nil, true)
		testing.expectf(t, error == .Invalid_Status, "%d: %v", status, error)
	}
	for status in ([]int{200, 201}) {
		_, error := upgrade_response_headers_validate(status, nil, key, nil, false)
		testing.expectf(t, error == .Invalid_Status, "HTTP/1.1 %d: %v", status, error)
	}
}

// Applies one of the five mutations of the pattern to input in place: it
// stays as it is, one bit flips, one byte is overwritten, it is truncated, or
// it becomes noise of a random length. The result reports whether it was
// changed.
fuzz_mutate_bytes :: proc(state: ^u64, input: []u8) -> (out: []u8, mutated: bool) {
	out = input
	if len(input) == 0 do return
	switch fuzz_next(state) % 5 {
	case 0:
		return input, false
	case 1:
		input[fuzz_next(state) % u64(len(input))] ~= u8(1) << (fuzz_next(state) % 8)
	case 2:
		input[fuzz_next(state) % u64(len(input))] = u8(fuzz_next(state))
	case 3:
		out = input[:fuzz_next(state) % u64(len(input) + 1)]
	case:
		for i in 0 ..< len(input) {
			input[i] = u8(fuzz_next(state))
		}
		out = input[:fuzz_next(state) % u64(len(input) + 1)]
	}
	return out, true
}

// Copies value into storage and applies up to three flips, insertions,
// truncations and overwrites, some with the punctuation of header values.
fuzz_mutate_text :: proc(state: ^u64, value: string, storage: []u8) -> string {
	length := min(len(value), len(storage))
	copy(storage[:length], value[:length])

	for _ in 0 ..< int(fuzz_next(state) % 4) {
		punctuation := [16]u8{'"', '=', ';', ',', ':', '[', ']', '\\', '\t', ' ', '.', '*', 'q', '0', '1', 0}
		switch fuzz_next(state) % 5 {
		case 0:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] ~= u8(1) << (fuzz_next(state) % 8)
			}
		case 1:
			if length < len(storage) {
				at := int(fuzz_next(state) % u64(length + 1))
				copy(storage[at + 1:length + 1], storage[at:length])
				storage[at] = punctuation[fuzz_next(state) % 16]
				length += 1
			}
		case 2:
			if length > 0 {
				length -= 1 + int(fuzz_next(state) % u64(min(length, 6)))
			}
		case 3:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = punctuation[fuzz_next(state) % 16]
			}
		case:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = u8(fuzz_next(state))
			}
		}
	}

	return string(storage[:length])
}

// Whether inner lies inside outer's memory (an empty inner always does).
fuzz_text_inside :: proc(inner, outer: string) -> bool {
	if len(inner) == 0 do return true
	start := uintptr(raw_data(inner))
	base := uintptr(raw_data(outer))
	return start >= base && start + uintptr(len(inner)) <= base + uintptr(len(outer))
}

// Fixed seed, bounded rounds: valid 101 responses (with and without a
// subprotocol, with frame bytes after the head), then flipped, overwritten,
// truncated and noise copies. The validator must return an error and consume
// nothing, or consume 1 to len(src) bytes ending a head, with the
// subprotocol inside the input; the unmutated seed must validate and consume
// its head.
@(test)
upgrade_response_validate_survives_mutated_and_random_responses :: proc(t: ^testing.T) {
	state := u64(0xbf58476d1ce4e5b9)
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	accept := upgrade_accept(key)
	offered := []string{"chat", "superchat"}
	accepted := 0

	for _ in 0 ..< FUZZ_ROUNDS {
		storage: [512]u8
		protocol := fuzz_next(&state) % 3
		connection := "Upgrade" if fuzz_next(&state) % 2 == 0 else "keep-alive, Upgrade"
		head := fmt.bprintf(
			storage[:],
			"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: %s\r\nSec-WebSocket-Accept: %s\r\n",
			connection,
			string(accept[:]),
		)
		length := len(head)
		if protocol == 1 do length += len(fmt.bprintf(storage[length:], "Sec-WebSocket-Protocol: chat\r\n"))
		if protocol == 2 do length += len(fmt.bprintf(storage[length:], "Sec-WebSocket-Protocol: superchat\r\n"))
		length += copy(storage[length:], "\r\n")
		head_size := length
		if fuzz_next(&state) % 2 == 0 {
			storage[length], storage[length + 1] = 0x81, 0x00
			length += 2
		}

		input, mutated := fuzz_mutate_bytes(&state, storage[:length])
		response, consumed, err := upgrade_response_validate(input, key, offered)
		if !mutated {
			testing.expect_value(t, err, Upgrade_Error.None)
			testing.expect_value(t, consumed, head_size)
		}

		if err != .None {
			testing.expect_value(t, consumed, 0)
			continue
		}

		accepted += 1
		testing.expect(t, consumed > 0 && consumed <= len(input))
		testing.expect(t, string(input[consumed - 4:consumed]) == "\r\n\r\n")
		testing.expect(t, fuzz_text_inside(response.subprotocol, string(input)))
	}

	log.infof("upgrade_response_validate: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// Fixed seed, bounded rounds: the request headers of RFC 6455 section 1.3
// (and an HTTP/1.1 variant with the draft Sec-WebSocket-Origin), each field
// name and value flipped, inserted into, truncated or overwritten, the
// method and version too. The validator must return an error, or a request
// whose key, origin and subprotocols lie inside the header values, whose
// subprotocol count fits the offered slice and whose version is 13, 8 or 7;
// the unmutated seed must validate.
@(test)
upgrade_request_validate_survives_mutated_and_random_requests :: proc(t: ^testing.T) {
	state := u64(0x94d049bb133111eb)
	accepted := 0
	versions := [3]string{"13", "8", "7"}

	for round in 0 ..< FUZZ_ROUNDS {
		seed := upgrade_sample_headers()
		seed[6].value = versions[round % 3]
		if round % 3 != 0 do seed[4].name = "Sec-WebSocket-Origin"
		headers := seed
		text: [len(seed) * 2 + 2][96]u8
		mutate_all := fuzz_next(&state) % 4 != 0
		for header, i in seed {
			if mutate_all && fuzz_next(&state) % 3 == 0 {
				headers[i].name = fuzz_mutate_text(&state, header.name, text[2 * i][:])
				headers[i].value = fuzz_mutate_text(&state, header.value, text[2 * i + 1][:])
			}
		}

		count := len(headers)
		if mutate_all && fuzz_next(&state) % 8 == 0 do count = int(fuzz_next(&state) % u64(len(headers) + 1))
		method, version := "GET", "HTTP/1.1"
		if mutate_all && fuzz_next(&state) % 16 == 0 {
			method = fuzz_mutate_text(&state, method, text[len(seed) * 2][:])
			version = fuzz_mutate_text(&state, version, text[len(seed) * 2 + 1][:])
		}

		unchanged := count == len(headers) && method == "GET" && version == "HTTP/1.1"
		for header, i in seed {
			unchanged &&= header == headers[i]
		}

		offered: [4]string
		request, err := upgrade_request_validate(method, version, headers[:count], offered[:])
		if unchanged do testing.expect_value(t, err, Upgrade_Error.None)
		if err == .None {
			accepted += 1
			testing.expect(t, request.version == 13 || request.version == 8 || request.version == 7)
			testing.expect(t, len(request.subprotocols) <= len(offered))
			testing.expect(t, headers_contain(request.key, headers[:count]))
			testing.expect(t, headers_contain(request.origin, headers[:count]))
			for protocol in request.subprotocols {
				testing.expect(t, headers_contain(protocol, headers[:count]))
			}
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 20, "too few mutated requests stayed valid: %d", accepted)
	log.infof("upgrade_request_validate: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// Whether value lies inside the value of one of the headers.
headers_contain :: proc(value: string, headers: []http.Header) -> bool {
	for header in headers {
		if fuzz_text_inside(value, header.value) do return true
	}

	return false
}

@(test)
upgrade_request_validate_reports_malformed_header_for_a_bad_token_list :: proc(t: ^testing.T) {
	for field in ([]http.Header{{"Upgrade", "web socket"}, {"Connection", "Up grade"}}) {
		_, error := upgrade_request_validate("GET", "HTTP/1.1", {field}, nil)
		testing.expect_value(t, error, Upgrade_Error.Malformed_Header)
	}
}

@(test)
upgrade_response_validate_reports_malformed_header_for_a_bad_field_line :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	STATUS :: "HTTP/1.1 101 Switching Protocols\r\n"
	responses := [?]string {
		STATUS + "no colon here\r\n\r\n",
		STATUS + "Upgrade: web socket\r\n\r\n",
		STATUS + "Connection: Up grade\r\n\r\n",
	}
	for response in responses {
		_, consumed, error := upgrade_response_validate(transmute([]u8)response, key)
		testing.expect_value(t, error, Upgrade_Error.Malformed_Header)
		testing.expect_value(t, consumed, 0)
	}
}
