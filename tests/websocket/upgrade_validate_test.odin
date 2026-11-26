package websocket

import "core:testing"
import "shared:async/http"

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

// Version 8 is refused with 426 and the fields that name version 13.
@(test)
upgrade_request_validate_answers_426_for_version_8 :: proc(t: ^testing.T) {
	headers := upgrade_sample_headers()
	headers[6].value = "8"
	offered: [4]string
	_, error := upgrade_request_validate("GET", "HTTP/1.1", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Unsupported_Version)
	testing.expect_value(t, upgrade_error_status(error), 426)
	out: [4]http.Header
	count := upgrade_refusal_headers(error, out[:])
	testing.expect_value(t, count, 2)
	testing.expect_value(t, out[0], http.Header{"Upgrade", "websocket"})
	testing.expect_value(t, out[1], http.Header{"Sec-WebSocket-Version", "13"})

	testing.expect_value(t, upgrade_error_status(.Missing_Key), 400)
	testing.expect_value(t, upgrade_refusal_headers(.Missing_Key, out[:]), 0)
	testing.expect_value(t, upgrade_refusal_headers(.Unsupported_Version, out[:1]), 1)
}

@(test)
extended_connect_validate_checks_the_pseudo_headers :: proc(t: ^testing.T) {
	headers := [?]http.Header {
		{"sec-websocket-version", "13"},
		{"origin", "https://example.com"},
		{"sec-websocket-protocol", "chat"},
	}
	offered: [4]string
	request, error := extended_connect_validate("CONNECT", "websocket", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.None)
	testing.expect_value(t, request.key, "")
	testing.expect_value(t, request.origin, "https://example.com")
	testing.expect_value(t, len(request.subprotocols), 1)

	_, error = extended_connect_validate("CONNECT", "webtransport", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Protocol)
	_, error = extended_connect_validate("CONNECT", "", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Protocol)
	_, error = extended_connect_validate("GET", "websocket", "example.com", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Method)
	_, error = extended_connect_validate("CONNECT", "websocket", "", "/chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Missing_Host)
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "chat", headers[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Invalid_Target)

	keyed := [?]http.Header{{"sec-websocket-version", "13"}, {"sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="}}
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", keyed[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Unexpected_Field)
	old := [?]http.Header{{"sec-websocket-version", "8"}}
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", old[:], offered[:])
	testing.expect_value(t, error, Upgrade_Error.Unsupported_Version)
	_, error = extended_connect_validate("CONNECT", "websocket", "example.com", "/", nil, offered[:])
	testing.expect_value(t, error, Upgrade_Error.Missing_Version)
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
