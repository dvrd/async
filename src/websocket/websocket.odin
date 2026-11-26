package websocket

import "core:bytes"
import "core:crypto/legacy/sha1"
import "core:encoding/base64"
import "core:mem"
import "core:net"
import "core:strings"
import "core:unicode"
import "core:unicode/utf8"
import "shared:async/http"

MAX_FRAME_HEADER_SIZE :: 14

Opcode :: enum u8 {
	Continuation = 0,
	Text         = 1,
	Binary       = 2,
	Close        = 8,
	Ping         = 9,
	Pong         = 10,
}

Frame_Header :: struct {
	fin:            bool,
	opcode:         Opcode,
	payload_length: u64,
	masked:         bool,
	masking_key:    [4]u8,
}

Frame_Error :: enum {
	None,
	Header_Incomplete,
	RSV_Unsupported,
	Invalid_Opcode,
	Unexpected_Masking,
	Nonminimal_Length,
	Invalid_Length,
	Fragmented_Control_Frame,
	Control_Payload_Oversized,
	Destination_Undersized,
	Invalid_Close_Length,
	Invalid_Close_Code,
	Invalid_UTF8,
}

// RFC 6455 section 5.2. Parses only the header; the payload may be incomplete.
// No extensions are negotiated. Servers send unmasked frames, clients masked
// frames. Every error returns consumed=0 so incomplete input can be retained.
frame_header_decode :: proc(
	src: []u8,
	expected_masked: bool,
) -> (
	header: Frame_Header,
	consumed: int,
	error: Frame_Error,
) {
	if len(src) < 2 {
		return {}, 0, .Header_Incomplete
	}
	if src[0] & 0x70 != 0 {
		return {}, 0, .RSV_Unsupported
	}

	opcode := cast(Opcode)(src[0] & 0x0f)
	if !frame_opcode_valid(opcode) {
		return {}, 0, .Invalid_Opcode
	}

	fin := src[0] & 0x80 != 0
	masked := src[1] & 0x80 != 0
	control := cast(u8)opcode >= 8
	if masked != expected_masked {
		return {}, 0, .Unexpected_Masking
	}
	if control && !fin {
		return {}, 0, .Fragmented_Control_Frame
	}

	payload_length := cast(u64)(src[1] & 0x7f)
	at := 2
	if payload_length == 126 {
		if len(src) < 4 {
			return {}, 0, .Header_Incomplete
		}
		payload_length = cast(u64)src[2] << 8 | cast(u64)src[3]
		if payload_length < 126 {
			return {}, 0, .Nonminimal_Length
		}
		at = 4
	} else if payload_length == 127 {
		if len(src) < 10 {
			return {}, 0, .Header_Incomplete
		}
		if src[2] & 0x80 != 0 {
			return {}, 0, .Invalid_Length
		}
		payload_length = 0

		for value in src[2:10] {
			payload_length = payload_length << 8 | cast(u64)value
		}

		if payload_length < 65536 {
			return {}, 0, .Nonminimal_Length
		}
		at = 10
	}
	if control && payload_length > 125 {
		return {}, 0, .Control_Payload_Oversized
	}

	header = {
		fin            = fin,
		opcode         = opcode,
		payload_length = payload_length,
		masked         = masked,
	}
	if masked {
		if len(src) - at < 4 {
			return {}, 0, .Header_Incomplete
		}
		copy(header.masking_key[:], src[at:])
		at += 4
	}
	return header, at, .None
}

// Emits a canonical frame; masked=false selects the server role. Client callers
// provide a fresh, unpredictable mask per frame (RFC 6455 section 5.3). Invalid
// arguments leave dst unchanged. Payload and destination may overlap.
frame_encode :: proc(
	dst: []u8,
	fin: bool,
	opcode: Opcode,
	payload: []u8,
	mask: [4]u8,
	masked: bool = true,
) -> (
	written: int,
	error: Frame_Error,
) {
	header_size, header_error := frame_encoded_header_size(fin, opcode, payload)
	if header_error != .None {
		return 0, header_error
	}
	if !masked {
		header_size -= 4
	}
	payload_length := cast(u64)len(payload)

	// Subtract before adding so a large payload cannot overflow int.
	if len(dst) < header_size || len(payload) > len(dst) - header_size {
		return 0, .Destination_Undersized
	}

	written = header_size + len(payload)
	// Move the source before writing the header, preserving overlapping input.
	copy(dst[header_size:written], payload)
	if masked {
		mask_payload(dst[header_size:written], mask)
	}
	dst[0] = cast(u8)opcode

	if fin {
		dst[0] |= 0x80
	}

	mask_at := 2

	if payload_length < 126 {
		dst[1] = 0x80 | cast(u8)payload_length
	} else if payload_length <= 65535 {
		dst[1] = 0x80 | 126
		dst[2], dst[3] = cast(u8)(payload_length >> 8), cast(u8)payload_length
		mask_at = 4
	} else {
		dst[1] = 0x80 | 127

		for i in 0 ..< 8 {
			dst[2 + i] = cast(u8)(payload_length >> cast(uint)(56 - i * 8))
		}

		mask_at = 10
	}

	if masked {
		mask := mask
		copy(dst[mask_at:], mask[:])
	} else {
		dst[1] &= 0x7f
	}
	return written, .None
}

frame_encoded_header_size :: proc(fin: bool, opcode: Opcode, payload: []u8) -> (int, Frame_Error) {
	if !frame_opcode_valid(opcode) {
		return 0, .Invalid_Opcode
	}

	if cast(u8)opcode >= 8 {
		if !fin {
			return 0, .Fragmented_Control_Frame
		}

		if len(payload) > 125 {
			return 0, .Control_Payload_Oversized
		}
	}

	if opcode == .Close {
		if close_err := close_payload_validate(payload); close_err != .None {
			return 0, close_err
		}
	}

	payload_length := cast(u64)len(payload)

	if payload_length > 0x7fff_ffff_ffff_ffff {
		return 0, .Invalid_Length
	}

	header_size := 6

	if payload_length >= 126 && payload_length <= 65535 {
		header_size = 8
	}

	if payload_length >= 65536 {
		header_size = 14
	}

	return header_size, .None
}

// The same operation masks and unmasks. offset is the number of payload bytes
// already processed, allowing callers to decode a frame in transport chunks.
mask_payload :: proc(payload: []u8, mask: [4]u8, offset: u64 = 0) {
	start := cast(int)(offset & 3)
	for &value, i in payload {
		value ~= mask[((i & 3) + start) & 3]
	}
}

// RFC 6455 sections 5.5.1 and 7.4, plus registered status codes 1012-1014.
// An empty payload is allowed. Reserved/undefined 1000-2999 codes are rejected;
// 3000-4999 are available to applications and private agreements.
close_payload_validate :: proc(payload: []u8) -> Frame_Error {
	if len(payload) == 0 {
		return .None
	}

	if len(payload) == 1 {
		return .Invalid_Close_Length
	}

	if len(payload) > 125 {
		return .Control_Payload_Oversized
	}

	code := cast(u16)payload[0] << 8 | cast(u16)payload[1]

	switch code {
	case 1000 ..= 1003, 1007 ..= 1014, 3000 ..= 4999:
	case:
		return .Invalid_Close_Code
	}

	if !utf8.valid_string(cast(string)payload[2:]) {
		return .Invalid_UTF8
	}

	return .None
}

frame_opcode_valid :: proc(opcode: Opcode) -> bool {
	#partial switch opcode {
	case .Continuation, .Text, .Binary, .Close, .Ping, .Pong:
		return true
	}

	return false
}

Message_Error_Kind :: enum {
	None,
	Unexpected_Continuation,
	Interrupted_Message,
	Invalid_Message_Type,
	Message_Oversized,
	Invalid_UTF8,
	Allocation_Failed,
	Destination_Undersized,
}

Message_Error :: struct {
	kind:       Message_Error_Kind,
	allocation: mem.Allocator_Error,
}

// Caller-owned state, bounded by the configured message limit. Prepare reserves
// one frame's destination; finish is called only after that destination is filled.
// Control frames do not touch this state. Release on connection termination.
Message_State :: struct {
	message:                   [dynamic]u8,
	message_opcode:            Opcode,
	message_ready, fragmented: bool,
}

message_prepare :: proc(
	state: ^Message_State,
	header: Frame_Header,
	limit: int,
	allocator: mem.Allocator = context.allocator,
) -> (
	[]u8,
	Message_Error,
) {
	assert(state != nil && !state.message_ready)
	assert(limit > 0 && len(state.message) <= limit)
	switch header.opcode {
	case .Continuation:
		if !state.fragmented {
			return nil, {kind = .Unexpected_Continuation}
		}
	case .Text, .Binary:
		if state.fragmented {
			return nil, {kind = .Interrupted_Message}
		}

		state.message_opcode = header.opcode
	case .Close, .Ping, .Pong:
		return nil, {kind = .Invalid_Message_Type}
	}
	if header.payload_length > cast(u64)(limit - len(state.message)) {
		return nil, {kind = .Message_Oversized}
	}
	if state.message.allocator.procedure == nil {
		state.message.allocator = allocator
	}
	old_size := len(state.message)
	needed := old_size + cast(int)header.payload_length

	if cap(state.message) < needed {
		grown := cap(state.message)
		if grown > max(int) / 2 {
			grown = limit
		} else {
			grown *= 2
		}

		if grown < needed {
			grown = needed
		}

		if grown > limit {
			grown = limit
		}

		if error := non_zero_reserve(&state.message, grown); error != nil {
			return nil, {kind = .Allocation_Failed, allocation = error}
		}
	}

	if error := non_zero_resize(&state.message, needed); error != nil {
		return nil, {kind = .Allocation_Failed, allocation = error}
	}

	return state.message[old_size:], {}
}

message_finish :: proc(state: ^Message_State, final: bool) -> Message_Error {
	assert(state != nil && !state.message_ready)

	if final && state.message_opcode == .Text && !utf8.valid_string(cast(string)state.message[:]) {
		clear(&state.message)
		state.fragmented = false
		return {kind = .Invalid_UTF8}
	}

	state.fragmented = !final

	if final {
		state.message_ready = true
	}

	return {}
}

// Retains a complete message on undersized output, so callers can retry delivery.
message_deliver :: proc(state: ^Message_State, dst: []u8) -> (Opcode, int, Message_Error) {
	assert(state != nil && state.message_ready)

	if len(dst) < len(state.message) {
		return state.message_opcode, len(state.message), {kind = .Destination_Undersized}
	}

	count := copy(dst, state.message[:])
	state.message_ready = false
	clear(&state.message)

	return state.message_opcode, count, {}
}

message_release :: proc(state: ^Message_State) {
	assert(state != nil)
	delete(state.message)
	state^ = {}
}

message_validate :: proc(opcode: Opcode, payload: []u8, limit: int) -> Message_Error {
	assert(limit > 0)

	if opcode != .Text && opcode != .Binary {
		return {kind = .Invalid_Message_Type}
	}

	if len(payload) > limit {
		return {kind = .Message_Oversized}
	}

	if opcode == .Text && !utf8.valid_string(cast(string)payload) {
		return {kind = .Invalid_UTF8}
	}

	return {}
}

MAX_UPGRADE_HEADER_SIZE :: 16384
MAX_SUBPROTOCOL_SIZE :: 255

Upgrade_Options :: struct {
	host, target, origin: string,
	subprotocols:         []string,
}

Upgrade_Response :: struct {
	subprotocol: string, // Borrows the response header bytes.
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
	// Server-side request validation (upgrade_request_validate,
	// extended_connect_validate).
	Invalid_Method,
	Invalid_HTTP_Version,
	Missing_Host,
	Duplicate_Host,
	Missing_Key,
	Invalid_Key,
	Duplicate_Key,
	Missing_Version,
	Duplicate_Version,
	// A version other than 13: answered with 426 (upgrade_error_status).
	Unsupported_Version,
	Duplicate_Origin,
	// An extended CONNECT whose :protocol is not "websocket".
	Invalid_Protocol,
	// A field an extended CONNECT must not carry: Sec-WebSocket-Key, Upgrade
	// or Connection (RFC 8441 section 5).
	Unexpected_Field,
	Too_Many_Subprotocols,
}

// The most subprotocols one request may offer (Saba websocket.odin:18).
MAX_SUBPROTOCOLS :: 32

// A validated upgrade request. Strings borrow the request's headers; offered
// subprotocols are a prefix of the caller's slice, in the order offered.
Upgrade_Request :: struct {
	// The Sec-WebSocket-Key as received, for upgrade_accept_encoded; "" for an
	// extended CONNECT, which has none.
	key:          string,
	origin:       string,
	has_origin:   bool,
	subprotocols: []string,
}

// Validates an HTTP/1.1 upgrade request (RFC 6455 section 4.2.1): GET,
// HTTP/1.1, exactly one valid Host, Upgrade listing websocket, Connection
// listing upgrade, exactly one Sec-WebSocket-Key of 16 bytes in strict
// base64, exactly one Sec-WebSocket-Version (other than 13 is
// Unsupported_Version, a 426), at most one valid Origin, and every
// Sec-WebSocket-Protocol field parsed into offered. Extensions are ignored:
// none is ever accepted. Lifted from Saba's request_fields
// (websocket/websocket.odin:855-942).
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
		case strings.equal_fold(name, "host"):
			if fields.host_seen {
				return {}, .Duplicate_Host
			}
			fields.host_seen = true
			if !upgrade_host_valid(value) {
				return {}, .Invalid_Host
			}
		case strings.equal_fold(name, "upgrade"):
			found, valid := upgrade_list_contains(value, "websocket", true)
			if !valid {
				return {}, .Malformed_Header
			}
			fields.upgrade_seen = fields.upgrade_seen || found
		case strings.equal_fold(name, "connection"):
			found, valid := upgrade_list_contains(value, "upgrade", false)
			if !valid {
				return {}, .Malformed_Header
			}
			fields.connection_seen = fields.connection_seen || found
		case strings.equal_fold(name, "sec-websocket-key"):
			if fields.key_seen {
				return {}, .Duplicate_Key
			}
			fields.key_seen = true
			nonce: [16]u8
			decoded, error := base64.decode_into_buf(nonce[:], value, options = {.Strict})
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

// Validates an extended CONNECT that opens a WebSocket over HTTP/2 (RFC 8441
// sections 4-5) or HTTP/3 (RFC 9220 section 3): CONNECT, :protocol
// "websocket" (Invalid_Protocol otherwise), a valid :authority, a :path
// starting with '/', exactly one sec-websocket-version of 13, and none of
// sec-websocket-key, upgrade or connection (Unexpected_Field). Origin and
// subprotocols as upgrade_request_validate. Lifted from Saba's
// extended_connect (websocket/websocket.odin:847-853).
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
	if !strings.equal_fold(protocol, "websocket") {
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
		case strings.equal_fold(name, "sec-websocket-key"),
		     strings.equal_fold(name, "upgrade"),
		     strings.equal_fold(name, "connection"):
			return {}, .Unexpected_Field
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

// Parses one Sec-WebSocket-Protocol value, a comma-separated list of tokens
// with optional whitespace, into out. Empty list members are skipped; a value
// with no token, a member that is not a token or longer than
// MAX_SUBPROTOCOL_SIZE is Invalid_Subprotocol, a repeated token
// Duplicate_Subprotocol, and more tokens than out (or MAX_SUBPROTOCOLS) hold
// Too_Many_Subprotocols.
subprotocols_parse :: proc(value: string, out: []string) -> (int, Upgrade_Error) {
	return subprotocols_parse_into(value, out, 0)
}

// The status a refused upgrade is answered with: 426 Upgrade Required for an
// unsupported version (RFC 6455 section 4.4), 400 otherwise.
upgrade_error_status :: proc(error: Upgrade_Error) -> int {
	return 426 if error == .Unsupported_Version else 400
}

// The fields of a refusal: for Unsupported_Version, "Upgrade: websocket" and
// "Sec-WebSocket-Version: 13" (RFC 6455 section 4.4); none otherwise. Returns
// how many it wrote into out, at most len(out).
upgrade_refusal_headers :: proc(error: Upgrade_Error, out: []http.Header) -> int {
	if error != .Unsupported_Version {
		return 0
	}
	fields := [2]http.Header{{"Upgrade", "websocket"}, {"Sec-WebSocket-Version", "13"}}

	return copy(out, fields[:])
}

// The fields of an accepting response. With accept (upgrade_accept_encoded of
// the request's key) it is the HTTP/1.1 101 form: Upgrade and
// Sec-WebSocket-Accept (the encoder writes Connection). With accept "" it is
// the extended CONNECT 2xx form, which carries neither. A protocol other than
// "" adds Sec-WebSocket-Protocol. Returns how many it wrote, at most len(out).
// The strings borrow accept and protocol.
upgrade_response_headers :: proc(accept, protocol: string, out: []http.Header) -> int {
	fields: [3]http.Header
	count := 0
	if accept != "" {
		fields[0], fields[1] = {"Upgrade", "websocket"}, {"Sec-WebSocket-Accept", accept}
		count = 2
	}
	if protocol != "" {
		fields[count] = {"Sec-WebSocket-Protocol", protocol}
		count += 1
	}

	return copy(out, fields[:count])
}

// The fields of a client's upgrade request. HTTP/1.1 (extended false): Upgrade,
// Sec-WebSocket-Key (key in base64), Sec-WebSocket-Version; the encoder adds
// Host and Connection. Extended CONNECT: sec-websocket-version only, in
// lowercase. Both add Origin when origin is not "" and Sec-WebSocket-Protocol
// listing subprotocols. The encoded key and the protocol list are written into
// storage, which the returned fields borrow. Destination_Undersized when out
// (5 fields at most) or storage is too small.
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
	fields := 1 + (0 if extended else 2) + (1 if origin != "" else 0) + (1 if len(subprotocols) > 0 else 0)
	if len(storage) < needed || len(out) < fields {
		return 0, .Destination_Undersized
	}
	at := 0
	if extended {
		out[count] = {"sec-websocket-version", "13"}
		count += 1
	} else {
		key_copy := key
		encoded, encode_error := base64.encode_into_buf(storage[:24], key_copy[:])
		assert(encode_error == nil)
		at = len(encoded)
		out[0] = {"Upgrade", "websocket"}
		out[1] = {"Sec-WebSocket-Key", string(encoded)}
		out[2] = {"Sec-WebSocket-Version", "13"}
		count = 3
	}
	if origin != "" {
		out[count] = {"origin" if extended else "Origin", origin}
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
		out[count] = {"sec-websocket-protocol" if extended else "Sec-WebSocket-Protocol", string(storage[start:at])}
		count += 1
	}

	return count, .None
}

// Validates a server's answer to an upgrade request: for HTTP/1.1 a 101 with
// Upgrade listing websocket, Connection listing upgrade and the
// Sec-WebSocket-Accept that key expects (upgrade_response_field_validate); for
// an extended CONNECT (extended true) any 2xx. Either way a selected
// subprotocol must be one of offered and any Sec-WebSocket-Extensions is
// Unsupported_Extensions, since none was offered. The response's subprotocol
// borrows headers.
upgrade_response_headers_validate :: proc(
	status: int,
	headers: []http.Header,
	key: [16]u8,
	offered: []string,
	extended: bool,
) -> (
	Upgrade_Response,
	Upgrade_Error,
) {
	if extended {
		if status < 200 || status > 299 {
			return {}, .Invalid_Status
		}
	} else if status != 101 {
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
		   !strings.equal_fold(name, "sec-websocket-protocol") &&
		   !strings.equal_fold(name, "sec-websocket-extensions") {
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

// What request validation has seen so far.
@(private)
Upgrade_Request_Fields :: struct {
	request:                                       Upgrade_Request,
	offered:                                       []string,
	offered_count:                                 int,
	host_seen, upgrade_seen, connection_seen:      bool,
	key_seen, version_seen, version_13:            bool,
}

// Origin, Sec-WebSocket-Version and Sec-WebSocket-Protocol, which both
// request forms share. Other fields are ignored.
@(private)
upgrade_request_common_field :: proc(fields: ^Upgrade_Request_Fields, name, value: string) -> Upgrade_Error {
	switch {
	case strings.equal_fold(name, "sec-websocket-version"):
		if fields.version_seen {
			return .Duplicate_Version
		}
		fields.version_seen = true
		fields.version_13 = value == "13"
	case strings.equal_fold(name, "origin"):
		if fields.request.has_origin {
			return .Duplicate_Origin
		}
		if !upgrade_origin_valid(value) {
			return .Invalid_Origin
		}
		fields.request.origin, fields.request.has_origin = value, true
	case strings.equal_fold(name, "sec-websocket-protocol"):
		count, error := subprotocols_parse_into(value, fields.offered, fields.offered_count)
		if error != .None {
			return error
		}
		fields.offered_count = count
	}

	return .None
}

@(private)
upgrade_request_version_check :: proc(fields: ^Upgrade_Request_Fields) -> Upgrade_Error {
	if !fields.version_seen {
		return .Missing_Version
	}
	if !fields.version_13 {
		return .Unsupported_Version
	}

	return .None
}

// Parses value's tokens into out[count:], checking duplicates against the
// whole of out[:count] too. Returns the new count.
@(private)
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

// RFC 6455 section 4.1. SHA-1 is mandated here as a protocol challenge hash,
// independently of the algorithms used by TLS certificate authentication.
upgrade_accept :: proc(key: [16]u8) -> [28]u8 {
	key_copy := key
	encoded_key: [24]u8
	_, err := base64.encode_into_buf(encoded_key[:], key_copy[:])
	assert(err == nil)

	return upgrade_accept_encoded(cast(string)encoded_key[:])
}

// All inputs and the complete output size are checked before writing dst.
// Strings must be ASCII; callers percent-encode non-ASCII request targets.
// The key is a fresh 16-byte nonce supplied by the connection layer.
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
	size := 2 // Final blank line.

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

		size += 10 + len(options.origin) // Origin: + CRLF
	}

	if len(options.subprotocols) > 0 {
		if 26 > MAX_UPGRADE_HEADER_SIZE - size {
			return 0, .Header_Oversized
		}

		size += 26 // Sec-WebSocket-Protocol: + CRLF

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

// Returns Header_Incomplete and consumed=0 until CRLFCRLF arrives. Trailing
// WebSocket frame bytes remain in src[consumed:]. Repeated Connection and
// Upgrade fields are combined as HTTP token lists; singleton fields may not
// repeat. No extension was offered, so no extension response is accepted.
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
	end := bytes.index(src[:min(len(src), MAX_UPGRADE_HEADER_SIZE)], {'\r', '\n', '\r', '\n'})

	if end < 0 {
		return 0, .Header_Oversized if len(src) >= MAX_UPGRADE_HEADER_SIZE else .Header_Incomplete
	}

	return end + 4, .None
}

upgrade_response_status_validate :: proc(header: string, line_end: int) -> Upgrade_Error {
	status := header[:line_end]

	if len(status) < 12 ||
	   status[:12] != "HTTP/1.1 101" ||
	   (len(status) > 12 && status[12] != ' ') {
		return .Invalid_Status
	}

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
	case strings.equal_fold(name, "upgrade"):
		found, valid := upgrade_list_contains(value, "websocket", true)
		if !valid {
			return .Malformed_Header
		}

		fields.upgrade_seen = fields.upgrade_seen || found
	case strings.equal_fold(name, "connection"):
		found, valid := upgrade_list_contains(value, "upgrade", false)
		if !valid {
			return .Malformed_Header
		}

		fields.connection_seen = fields.connection_seen || found
	case strings.equal_fold(name, "sec-websocket-accept"):
		if fields.accept_seen {
			return .Duplicate_Accept
		}

		fields.accept_seen = true

		if value != cast(string)fields.expected[:] {
			return .Invalid_Accept
		}

	case strings.equal_fold(name, "sec-websocket-protocol"):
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
	case strings.equal_fold(name, "sec-websocket-extensions"):
		return .Unsupported_Extensions
	}

	return .None
}

upgrade_protocols_validate :: proc(protocols: []string) -> Upgrade_Error {
	if len(protocols) > MAX_UPGRADE_HEADER_SIZE {
		return .Header_Oversized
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
	start, end := 0, len(value)
	for start < end && is_ows(value[start]) {
		start += 1
	}
	for end > start && is_ows(value[end - 1]) {
		end -= 1
	}

	return value[start:end]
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
				if !versions ||
				   slash < 1 ||
				   !http.header_name_valid(token[:slash]) ||
				   !http.header_name_valid(token[slash + 1:]) {
					return false, false
				}
			}

			if strings.equal_fold(token, wanted) {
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
		if !is_digit(c) {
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
		if is_alphanumeric(c) {
			continue
		}

		switch c {
		case '-', '.', '_', '~':
		case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/', '?':
		case '%':
			if i + 2 >= len(target) ||
			   !is_hex_digit(target[i + 1]) ||
			   !is_hex_digit(target[i + 2]) {
				return false
			}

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
		case is_alpha(c):
		case i > 0 && (is_digit(c) || c == '+' || c == '-' || c == '.'):
		case:
			return false
		}
	}

	return upgrade_host_valid(origin[separator + 3:])
}

// The server hashes the validated encoded key exactly as received.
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

// Validates inbound HTTP upgrade fields; routing and method policy belong to the server.
upgrade_request_fields_valid :: proc(key, version, upgrade, connection: string) -> bool {
	nonce: [16]u8
	decoded, error := base64.decode_into_buf(nonce[:], key, options = {.Strict})

	if error != nil || len(decoded) != len(nonce) {
		return false
	}

	if version != "13" {
		return false
	}

	found, valid := upgrade_list_contains(upgrade, "websocket", true)

	if !valid || !found {
		return false
	}

	found, valid = upgrade_list_contains(connection, "upgrade", false)
	return valid && found
}

// Accept bytes and string-loop runes without narrowing non-ASCII code points
// into bytes.
@(private)
is_alpha :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= 0 && r < 128 && unicode.is_alpha(r)
}

@(private)
is_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	r := cast(rune)c

	return r >= 0 && r < 128 && unicode.is_digit(r)
}

@(private)
is_alphanumeric :: proc(c: $T) -> bool where T == u8 || T == rune {
	return is_alpha(c) || is_digit(c)
}

@(private)
is_hex_digit :: proc(c: $T) -> bool where T == u8 || T == rune {
	return is_digit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// HTTP optional whitespace (RFC 9110 section 5.6.3).
@(private)
is_ows :: proc(c: u8) -> bool {
	return c == ' ' || c == '\t'
}
