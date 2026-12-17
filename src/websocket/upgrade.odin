package websocket

import "core:bytes"
import "core:crypto/legacy/sha1"
import "core:encoding/base64"
import "core:net"
import "core:strings"
import "shared:async/http"

MAX_UPGRADE_HEADER_SIZE :: 16384
MAX_SUBPROTOCOL_SIZE :: 255

VERSION_RFC :: 13
VERSION_DRAFT_8 :: 8
VERSION_DRAFT_7 :: 7

Upgrade_Options :: struct {
	host, target, origin: string,
	subprotocols:         []string,
}

Upgrade_Response :: struct {
	subprotocol: string,
}

Upgrade_Error :: enum {
	None,
	Invalid_Host,
	Invalid_Target,
	Invalid_Origin,
	Invalid_Subprotocol,
	Duplicate_Subprotocol,
	Header_Oversized,
	Destination_Undersized,
	Overlapping_Buffers,
	Header_Incomplete,
	Invalid_Status,
	Malformed_Header,
	Missing_Upgrade,
	Missing_Connection,
	Missing_Accept,
	Invalid_Accept,
	Duplicate_Accept,
	Unoffered_Subprotocol,
	Unsupported_Extensions,
	Invalid_Method,
	Invalid_HTTP_Version,
	Missing_Host,
	Duplicate_Host,
	Missing_Key,
	Invalid_Key,
	Duplicate_Key,
	Missing_Version,
	Duplicate_Version,
	Unsupported_Version,
	Duplicate_Origin,
	Invalid_Protocol,
	Unexpected_Field,
	Too_Many_Subprotocols,
}

MAX_SUBPROTOCOLS :: 32

Upgrade_Request :: struct {
	key:          string,
	origin:       string,
	has_origin:   bool,
	subprotocols: []string,
	version:      int,
}

upgrade_request_validate :: proc(
	method, version: string,
	headers: []http.Header,
	offered: []string,
) -> (
	Upgrade_Request,
	Upgrade_Error,
) {
	if method != "GET" {
		return {}, .Invalid_Method
	}

	if version != "HTTP/1.1" {
		return {}, .Invalid_HTTP_Version
	}

	fields: Upgrade_Request_Fields
	fields.offered = offered

	for header in headers {
		name, value := header.name, upgrade_trim_ows(header.value)

		switch {
		case http.ascii_equal_fold(name, "host"):
			if fields.host_seen {
				return {}, .Duplicate_Host
			}

			fields.host_seen = true
			if !upgrade_host_valid(value) {
				return {}, .Invalid_Host
			}
		case http.ascii_equal_fold(name, "upgrade"):
			found, valid := upgrade_list_contains(value, "websocket", true)

			if !valid {
				return {}, .Malformed_Header
			}

			fields.upgrade_seen = fields.upgrade_seen || found
		case http.ascii_equal_fold(name, "connection"):
			found, valid := upgrade_list_contains(value, "upgrade", false)

			if !valid {
				return {}, .Malformed_Header
			}

			fields.connection_seen = fields.connection_seen || found
		case http.ascii_equal_fold(name, "sec-websocket-key"):
			if fields.key_seen {
				return {}, .Duplicate_Key
			}

			fields.key_seen = true
			nonce: [16]u8
			decoded, error := base64.decode_into_buf(nonce[:], value, options = { .Strict })

			if error != nil || len(decoded) != len(nonce) {
				return {}, .Invalid_Key
			}

			fields.request.key = value
		case:
			if error := upgrade_request_common_field(&fields, name, value); error != .None {
				return {}, error
			}
		}
	}

	switch {
	case !fields.host_seen:
		return {}, .Missing_Host
	case !fields.upgrade_seen:
		return {}, .Missing_Upgrade
	case !fields.connection_seen:
		return {}, .Missing_Connection
	case !fields.key_seen:
		return {}, .Missing_Key
	}

	if error := upgrade_request_version_check(&fields); error != .None {
		return {}, error
	}

	fields.request.subprotocols = offered[:fields.offered_count]

	return fields.request, .None
}

extended_connect_validate :: proc(
	method, protocol, authority, path: string,
	headers: []http.Header,
	offered: []string,
) -> (
	Upgrade_Request,
	Upgrade_Error,
) {
	if method != "CONNECT" {
		return {}, .Invalid_Method
	}

	if !http.ascii_equal_fold(protocol, "websocket") {
		return {}, .Invalid_Protocol
	}

	if authority == "" {
		return {}, .Missing_Host
	}

	if !upgrade_host_valid(authority) {
		return {}, .Invalid_Host
	}

	if path == "" || path[0] != '/' {
		return {}, .Invalid_Target
	}

	fields: Upgrade_Request_Fields
	fields.offered = offered

	for header in headers {
		name, value := header.name, upgrade_trim_ows(header.value)

		switch {
		case http.ascii_equal_fold(name, "upgrade"), http.ascii_equal_fold(name, "connection"):
			return {}, .Unexpected_Field
		case http.ascii_equal_fold(name, "sec-websocket-key"):
		case:
			if error := upgrade_request_common_field(&fields, name, value); error != .None {
				return {}, error
			}
		}
	}

	if error := upgrade_request_version_check(&fields); error != .None {
		return {}, error
	}

	fields.request.subprotocols = offered[:fields.offered_count]

	return fields.request, .None
}

subprotocols_parse :: proc(value: string, out: []string) -> (int, Upgrade_Error) {
	return subprotocols_parse_into(value, out, 0)
}

upgrade_error_status :: proc(error: Upgrade_Error) -> http.HTTP_Status {
	#partial switch error {
	case .Unsupported_Version:
		return .Upgrade_Required
	case .Invalid_Protocol:
		return .Not_Implemented
	}

	return .Bad_Request
}

upgrade_refusal_headers :: proc(error: Upgrade_Error, out: []http.Header) -> int {
	if error != .Unsupported_Version {
		return 0
	}

	fields := [2]http.Header{{ "Upgrade", "websocket" }, { "Sec-WebSocket-Version", "13, 8, 7" }}

	return copy(out, fields[:])
}

upgrade_response_headers :: proc(accept, protocol: string, out: []http.Header) -> int {
	fields: [3]http.Header
	count := 0

	if accept != "" {
		fields[0], fields[1] = { "Upgrade", "websocket" }, { "Sec-WebSocket-Accept", accept }
		count = 2
	}

	if protocol != "" {
		fields[count] = { "Sec-WebSocket-Protocol", protocol }
		count += 1
	}

	return copy(out, fields[:count])
}

upgrade_request_headers :: proc(
	key: [16]u8,
	origin: string,
	subprotocols: []string,
	extended: bool,
	storage: []u8,
	out: []http.Header,
) -> (
	count: int,
	error: Upgrade_Error,
) {
	if !upgrade_origin_valid(origin) {
		return 0, .Invalid_Origin
	}

	if len(subprotocols) > MAX_SUBPROTOCOLS {
		return 0, .Too_Many_Subprotocols
	}

	if protocols_error := upgrade_protocols_validate(subprotocols); protocols_error != .None {
		return 0, protocols_error
	}

	needed := 0 if extended else 24

	for protocol, i in subprotocols {
		needed += len(protocol) + (2 if i > 0 else 0)
	}

	fields :=
		1 +
		(0 if extended else 2) +
		(1 if origin != "" else 0) +
		(1 if len(subprotocols) > 0 else 0)

	if len(storage) < needed || len(out) < fields {
		return 0, .Destination_Undersized
	}

	at := 0

	if extended {
		out[count] = { "sec-websocket-version", "13" }
		count += 1
	} else {
		key_copy := key
		encoded, encode_error := base64.encode_into_buf(storage[:24], key_copy[:])
		assert(encode_error == nil)
		at = len(encoded)
		out[0] = { "Upgrade", "websocket" }
		out[1] = { "Sec-WebSocket-Key", string(encoded) }
		out[2] = { "Sec-WebSocket-Version", "13" }
		count = 3
	}

	if origin != "" {
		out[count] = { "origin" if extended else "Origin", origin }
		count += 1
	}

	if len(subprotocols) > 0 {
		start := at

		for protocol, i in subprotocols {
			if i > 0 {
				at += copy(storage[at:], ", ")
			}

			at += copy(storage[at:], protocol)
		}

		out[count] = {
			"sec-websocket-protocol" if extended else "Sec-WebSocket-Protocol",
			string(storage[start:at]),
		}

		count += 1
	}

	return count, .None
}

upgrade_response_headers_validate :: proc(
	status: http.HTTP_Status,
	headers: []http.Header,
	key: [16]u8,
	offered: []string,
	extended: bool,
) -> (
	Upgrade_Response,
	Upgrade_Error,
) {
	if extended {
		if int(status) < 200 || int(status) > 299 {
			return {}, .Invalid_Status
		}

	} else if status != .Switching_Protocols {
		return {}, .Invalid_Status
	}

	if error := upgrade_protocols_validate(offered); error != .None {
		return {}, error
	}

	fields := Upgrade_Response_Fields {
		offered_protocols = offered,
	}

	if !extended {
		fields.expected = upgrade_accept(key)
	}

	for header in headers {
		name, value := header.name, upgrade_trim_ows(header.value)

		if extended &&
		   !http.ascii_equal_fold(name, "sec-websocket-protocol") &&
		   !http.ascii_equal_fold(name, "sec-websocket-extensions") {
			continue
		}

		if error := upgrade_response_field_validate(&fields, name, value); error != .None {
			return {}, error
		}
	}

	if !extended {
		switch {
		case !fields.upgrade_seen:
			return {}, .Missing_Upgrade
		case !fields.connection_seen:
			return {}, .Missing_Connection
		case !fields.accept_seen:
			return {}, .Missing_Accept
		}
	}

	return fields.response, .None
}

Upgrade_Request_Fields :: struct {
	request:                                       Upgrade_Request,
	offered:                                       []string,
	offered_count:                                 int,
	host_seen, upgrade_seen, connection_seen:      bool,
	key_seen, version_seen:                        bool,
	version:                                       int,
	draft_origin:                                  string,
	has_draft_origin:                              bool,
}

upgrade_request_common_field :: proc(
	fields: ^Upgrade_Request_Fields,
	name,
	value: string,
) -> Upgrade_Error {
	switch {
	case http.ascii_equal_fold(name, "sec-websocket-version"):
		if fields.version_seen {
			return .Duplicate_Version
		}

		fields.version_seen = true
		fields.version = upgrade_version_number(value)
	case http.ascii_equal_fold(name, "origin"):
		if fields.request.has_origin {
			return .Duplicate_Origin
		}

		if !upgrade_origin_valid(value) {
			return .Invalid_Origin
		}

		fields.request.origin, fields.request.has_origin = value, true
	case http.ascii_equal_fold(name, "sec-websocket-origin"):
		if fields.has_draft_origin {
			return .Duplicate_Origin
		}

		fields.draft_origin, fields.has_draft_origin = value, true
	case http.ascii_equal_fold(name, "sec-websocket-protocol"):
		count, error := subprotocols_parse_into(value, fields.offered, fields.offered_count)

		if error != .None {
			return error
		}

		fields.offered_count = count
	}

	return .None
}

upgrade_request_version_check :: proc(fields: ^Upgrade_Request_Fields) -> Upgrade_Error {
	if !fields.version_seen {
		return .Missing_Version
	}

	if fields.version == 0 {
		return .Unsupported_Version
	}

	fields.request.version = fields.version
	if fields.version != VERSION_RFC && fields.has_draft_origin {
		if fields.request.has_origin {
			return .Duplicate_Origin
		}

		if !upgrade_origin_valid(fields.draft_origin) {
			return .Invalid_Origin
		}

		fields.request.origin, fields.request.has_origin = fields.draft_origin, true
	}

	return .None
}

upgrade_version_supported :: proc(value: string) -> bool {
	return upgrade_version_number(value) != 0
}

upgrade_version_number :: proc(value: string) -> int {
	switch value {
	case "13":
		return VERSION_RFC
	case "8":
		return VERSION_DRAFT_8
	case "7":
		return VERSION_DRAFT_7
	}

	return 0
}

subprotocols_parse_into :: proc(value: string, out: []string, count: int) -> (int, Upgrade_Error) {
	count := count
	limit := min(len(out), MAX_SUBPROTOCOLS)
	at := 0
	tokens := 0

	for at <= len(value) {
		end := strings.index_byte(value[at:], ',')

		if end < 0 {
			end = len(value) - at
		}

		token := upgrade_trim_ows(value[at:at + end])
		at += end + 1
		if len(token) == 0 {
			continue
		}

		if len(token) > MAX_SUBPROTOCOL_SIZE || !http.header_name_valid(token) {
			return count, .Invalid_Subprotocol
		}

		for previous in out[:count] {
			if previous == token {
				return count, .Duplicate_Subprotocol
			}
		}

		if count >= limit {
			return count, .Too_Many_Subprotocols
		}

		out[count] = token
		count += 1
		tokens += 1
	}

	if tokens == 0 {
		return count, .Invalid_Subprotocol
	}

	return count, .None
}

upgrade_accept :: proc(key: [16]u8) -> [28]u8 {
	key_copy := key
	encoded_key: [24]u8
	_, err := base64.encode_into_buf(encoded_key[:], key_copy[:])
	assert(err == nil)

	return upgrade_accept_encoded(cast(string)encoded_key[:])
}

upgrade_request_encode :: proc(
	dst: []u8,
	options: Upgrade_Options,
	key: [16]u8,
) -> (
	written: int,
	error: Upgrade_Error,
) {
	if !upgrade_host_valid(options.host) {
		return 0, .Invalid_Host
	}

	if !upgrade_target_valid(options.target) {
		return 0, .Invalid_Target
	}

	if !upgrade_origin_valid(options.origin) {
		return 0, .Invalid_Origin
	}

	if err := upgrade_protocols_validate(options.subprotocols); err != .None {
		return 0, err
	}

	key_copy := key
	encoded_key: [24]u8
	_, key_err := base64.encode_into_buf(encoded_key[:], key_copy[:])
	assert(key_err == nil)
	parts := [?]string {
		"GET ",
		options.target,
		" HTTP/1.1\r\nHost: ",
		options.host,
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ",
		cast(string)encoded_key[:],
		"\r\nSec-WebSocket-Version: 13\r\n",
	}

	size, size_error := upgrade_request_size_validate(dst, options, parts[:])

	if size_error != .None {
		return 0, size_error
	}

	for part in parts {
		written += copy(dst[written:], part)
	}

	if options.origin != "" {
		written += copy(dst[written:], "Origin: ")
		written += copy(dst[written:], options.origin)
		written += copy(dst[written:], "\r\n")
	}

	if len(options.subprotocols) > 0 {
		written += copy(dst[written:], "Sec-WebSocket-Protocol: ")

		for protocol, i in options.subprotocols {
			if i > 0 {
				written += copy(dst[written:], ", ")
			}

			written += copy(dst[written:], protocol)
		}

		written += copy(dst[written:], "\r\n")
	}

	written += copy(dst[written:], "\r\n")
	assert(written == size)
	return written, .None
}

upgrade_request_size_validate :: proc(
	dst: []u8,
	options: Upgrade_Options,
	parts: []string,
) -> (
	int,
	Upgrade_Error,
) {
	size := 2

	for part in parts {
		if len(part) > MAX_UPGRADE_HEADER_SIZE - size {
			return 0, .Header_Oversized
		}

		size += len(part)
	}

	if options.origin != "" {
		if len(options.origin) > MAX_UPGRADE_HEADER_SIZE - size - 10 {
			return 0, .Header_Oversized
		}

		size += 10 + len(options.origin)
	}

	if len(options.subprotocols) > 0 {
		if 26 > MAX_UPGRADE_HEADER_SIZE - size {
			return 0, .Header_Oversized
		}

		size += 26

		for protocol, i in options.subprotocols {
			extra := len(protocol)

			if i > 0 {
				extra += 2
			}

			if extra > MAX_UPGRADE_HEADER_SIZE - size {
				return 0, .Header_Oversized
			}

			size += extra
		}
	}

	if len(dst) < size {
		return 0, .Destination_Undersized
	}

	for part in parts {
		if bytes.alias(dst[:size], transmute([]u8)part) {
			return 0, .Overlapping_Buffers
		}
	}

	if bytes.alias(dst[:size], transmute([]u8)options.origin) {
		return 0, .Overlapping_Buffers
	}

	for protocol in options.subprotocols {
		if bytes.alias(dst[:size], transmute([]u8)protocol) {
			return 0, .Overlapping_Buffers
		}
	}

	return size, .None
}

upgrade_response_validate :: proc(
	src: []u8,
	key: [16]u8,
	offered_protocols: []string = nil,
) -> (
	response: Upgrade_Response,
	consumed: int,
	error: Upgrade_Error,
) {
	if err := upgrade_protocols_validate(offered_protocols); err != .None {
		return {}, 0, err
	}

	end, header_error := upgrade_response_header_size(src)

	if header_error != .None {
		return {}, 0, header_error
	}

	header := cast(string)src[:end]
	line_end := strings.index(header, "\r\n")

	if status_error := upgrade_response_status_validate(header, line_end); status_error != .None {
		return {}, 0, status_error
	}

	fields := Upgrade_Response_Fields {
		expected          = upgrade_accept(key),
		offered_protocols = offered_protocols,
	}

	at := line_end + 2

	for at < end - 2 {
		next := strings.index(header[at:], "\r\n")

		if next < 0 {
			return {}, 0, .Malformed_Header
		}

		line := header[at:at + next]
		at += next + 2
		colon := strings.index_byte(line, ':')

		if colon < 1 || !http.header_name_valid(line[:colon]) {
			return {}, 0, .Malformed_Header
		}

		value := upgrade_trim_ows(line[colon + 1:])

		for c in value {
			if c < 32 && c != '\t' || c == 127 {
				return {}, 0, .Malformed_Header
			}
		}

		if field_error := upgrade_response_field_validate(&fields, line[:colon], value);
		   field_error != .None {
			return {}, 0, field_error
		}
	}

	if !fields.upgrade_seen {
		return {}, 0, .Missing_Upgrade
	}

	if !fields.connection_seen {
		return {}, 0, .Missing_Connection
	}

	if !fields.accept_seen {
		return {}, 0, .Missing_Accept
	}

	return fields.response, end, .None
}

upgrade_response_header_size :: proc(src: []u8) -> (int, Upgrade_Error) {
	end := bytes.index(src[:min(len(src), MAX_UPGRADE_HEADER_SIZE)], { '\r', '\n', '\r', '\n' })

	if end < 0 {
		return 0, .Header_Oversized if len(src) >= MAX_UPGRADE_HEADER_SIZE else .Header_Incomplete
	}

	return end + 4, .None
}

upgrade_response_status_validate :: proc(header: string, line_end: int) -> Upgrade_Error {
	status := header[:line_end]

	if len(status) < 12 { return .Invalid_Status }
	if status[:12] != "HTTP/1.1 101" { return .Invalid_Status }
	if (len(status) > 12 && status[12] != ' ') { return .Invalid_Status }

	for c in status {
		if c < 32 || c > 126 {
			return .Invalid_Status
		}
	}

	return .None
}

Upgrade_Response_Fields :: struct {
	upgrade_seen, connection_seen, accept_seen, protocol_seen: bool,
	expected:                                                  [28]u8,
	offered_protocols:                                         []string,
	response:                                                  Upgrade_Response,
}

upgrade_response_field_validate :: proc(
	fields: ^Upgrade_Response_Fields,
	name, value: string,
) -> Upgrade_Error {
	switch {
	case http.ascii_equal_fold(name, "upgrade"):
		found, valid := upgrade_list_contains(value, "websocket", true)

		if !valid {
			return .Malformed_Header
		}

		fields.upgrade_seen = fields.upgrade_seen || found
	case http.ascii_equal_fold(name, "connection"):
		found, valid := upgrade_list_contains(value, "upgrade", false)

		if !valid {
			return .Malformed_Header
		}

		fields.connection_seen = fields.connection_seen || found
	case http.ascii_equal_fold(name, "sec-websocket-accept"):
		if fields.accept_seen {
			return .Duplicate_Accept
		}

		fields.accept_seen = true

		if value != cast(string)fields.expected[:] {
			return .Invalid_Accept
		}
	case http.ascii_equal_fold(name, "sec-websocket-protocol"):
		if fields.protocol_seen {
			return .Duplicate_Subprotocol
		}

		fields.protocol_seen = true

		if len(value) > MAX_SUBPROTOCOL_SIZE || !http.header_name_valid(value) {
			return .Invalid_Subprotocol
		}

		found := false

		for protocol in fields.offered_protocols {
			if value == protocol {
				found = true
			}
		}

		if !found {
			return .Unoffered_Subprotocol
		}

		fields.response.subprotocol = value
	case http.ascii_equal_fold(name, "sec-websocket-extensions"):
		return .Unsupported_Extensions
	}

	return .None
}

upgrade_protocols_validate :: proc(protocols: []string) -> Upgrade_Error {
	if len(protocols) > MAX_SUBPROTOCOLS {
		return .Too_Many_Subprotocols
	}

	for protocol, i in protocols {
		if len(protocol) > MAX_SUBPROTOCOL_SIZE || !http.header_name_valid(protocol) {
			return .Invalid_Subprotocol
		}

		for previous in protocols[:i] {
			if previous == protocol {
				return .Duplicate_Subprotocol
			}
		}
	}

	return .None
}

upgrade_trim_ows :: proc(value: string) -> string {
	return http.trim_ows(value)
}

upgrade_list_contains :: proc(value, wanted: string, versions: bool) -> (found, valid: bool) {
	at := 0

	for at <= len(value) {
		end := strings.index_byte(value[at:], ',')

		if end < 0 {
			end = len(value) - at
		}

		token := upgrade_trim_ows(value[at:at + end])

		if len(token) > 0 {
			if !http.header_name_valid(token) {
				slash := strings.index_byte(token, '/')

				if !versions { return false, false }
				if slash < 1 { return false, false }
				if !http.header_name_valid(token[:slash]) { return false, false }
				if !http.header_name_valid(token[slash + 1:]) { return false, false }
			}

			if http.ascii_equal_fold(token, wanted) {
				found = true
			}
		}

		at += end + 1
	}

	return found, true
}

upgrade_host_valid :: proc(host: string) -> bool {
	if len(host) == 0 || len(host) > 260 {
		return false
	}

	name, port := host, ""

	if host[0] == '[' {
		close := strings.index_byte(host, ']')

		if close < 2 {
			return false
		}

		_, valid := net.parse_ip6_address(host[1:close])

		if !valid {
			return false
		}

		if close + 1 == len(host) {
			return true
		}

		if host[close + 1] != ':' {
			return false
		}

		port = host[close + 2:]
	} else {
		colon := strings.index_byte(host, ':')

		if colon >= 0 {
			name, port = host[:colon], host[colon + 1:]
		}

		if len(name) == 0 || len(name) > 254 {
			return false
		}

		if !http.url_hostname_valid(strings.trim_suffix(name, ".")) {
			return false
		}

		if colon < 0 {
			return true
		}
	}

	if len(port) == 0 || len(port) > 5 {
		return false
	}

	number := 0

	for c in port {
		if !http.is_digit(c) {
			return false
		}

		number = number * 10 + cast(int)(c - '0')
	}

	return number > 0 && number <= 65535
}

upgrade_target_valid :: proc(target: string) -> bool {
	if len(target) == 0 || target[0] != '/' {
		return false
	}

	for i := 0; i < len(target); i += 1 {
		c := target[i]

		if http.is_alphanumeric(c) {
			continue
		}

		switch c {
		case '-', '.', '_', '~':
		case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/', '?':
		case '%':
			if i + 2 >= len(target) { return false }
			if !is_hex_digit(target[i + 1]) { return false }
			if !is_hex_digit(target[i + 2]) { return false }

			i += 2
		case:
			return false
		}
	}

	return true
}

upgrade_origin_valid :: proc(origin: string) -> bool {
	if origin == "" || origin == "null" {
		return true
	}

	separator := strings.index(origin, "://")

	if separator < 1 {
		return false
	}

	for c, i in origin[:separator] {
		switch {
		case http.is_alpha(c):
		case i > 0 && (http.is_digit(c) || c == '+' || c == '-' || c == '.'):
		case:
			return false
		}
	}

	return upgrade_host_valid(origin[separator + 3:])
}

upgrade_accept_encoded :: proc(key: string) -> [28]u8 {
	hash_state: sha1.Context
	digest: [20]u8
	sha1.init(&hash_state)
	sha1.update(&hash_state, transmute([]u8)key)
	sha1.update(&hash_state, transmute([]u8)string("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	sha1.final(&hash_state, digest[:])
	accepted: [28]u8
	_, encode_error := base64.encode_into_buf(accepted[:], digest[:])
	assert(encode_error == nil)

	return accepted
}

upgrade_request_fields_valid :: proc(key, version, upgrade, connection: string) -> bool {
	nonce: [16]u8
	decoded, error := base64.decode_into_buf(nonce[:], key, options = { .Strict })

	if error != nil || len(decoded) != len(nonce) {
		return false
	}

	if !upgrade_version_supported(version) {
		return false
	}

	found, valid := upgrade_list_contains(upgrade, "websocket", true)

	if !valid || !found {
		return false
	}

	found, valid = upgrade_list_contains(connection, "upgrade", false)
	return valid && found
}

is_hex_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	return http.is_digit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
