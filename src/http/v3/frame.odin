package http3

import "core:bytes"
import "shared:async/quic"
import http "shared:async/http"
import "shared:async/http/hpack"

Frame :: struct {
	type:    u64,
	payload: []u8,
}

frame_decode :: proc(
	src: []u8,
	max_payload: u64,
) -> (frame: Frame, consumed: int, error: Error, scope: Error_Scope) {
	if max_payload == 0 || max_payload > MAX_FRAME_PAYLOAD {
		return {}, 0, .Invalid_Config, .None
	}

	type, type_n, type_error := varint_decode(src)

	if type_error != nil {
		return {}, 0, type_error, .None
	}

	if frame_reserved(type) {
		return {}, 0, connection_error(.H3_Frame_Unexpected)
	}

	length, length_n, length_error := varint_decode(src[type_n:])

	if length_error != nil {
		return {}, 0, length_error, .None
	}

	if length > max_payload {
		return {}, 0, .Limit_Exceeded, .Connection
	}

	total := type_n + length_n + int(length)

	if len(src) < total {
		return {}, 0, .Need_Input, .None
	}

	frame = Frame {
		type    = type,
		payload = src[type_n + length_n:total],
	}

	if validation, validation_scope := frame_payload(frame); validation != nil {
		return {}, 0, validation, validation_scope
	}

	return frame, total, {}, .None
}

frame_encode :: proc(dst: []u8, type: u64, payload: []u8) -> (int, Error) {
	if frame_reserved(type) {
		return 0, .Invalid_Input
	}

	if u64(len(payload)) > MAX_FRAME_PAYLOAD {
		return 0, .Invalid_Input
	}

	type_size, type_error := varint_size(type)

	if type_error != nil {
		return 0, type_error
	}

	length_size, length_error := varint_size(u64(len(payload)))

	if length_error != nil {
		return 0, length_error
	}

	total := type_size + length_size + len(payload)

	if len(dst) < total {
		return 0, .Destination_Undersized
	}

	if len(payload) > 0 && bytes.alias(dst[:total], payload) {
		return 0, .Overlapping_Buffers
	}

	header, header_error := frame_header_encode(dst, type, u64(len(payload)))

	if header_error != nil {
		return 0, header_error
	}

	if len(payload) > 0 {
		copy(dst[header:], payload)
	}

	return total, {}
}

frame_header_encode :: proc(dst: []u8, type: u64, length: u64) -> (int, Error) {
	if frame_reserved(type) {
		return 0, .Invalid_Input
	}

	if length > MAX_FRAME_PAYLOAD {
		return 0, .Invalid_Input
	}

	wrote, encoded := varint_encode(dst, type)

	if encoded != nil {
		return 0, encoded
	}

	wrote_length, encoded_length := varint_encode(dst[wrote:], length)

	if encoded_length != nil {
		return 0, encoded_length
	}

	return wrote + wrote_length, {}
}

frame_payload :: proc(frame: Frame) -> (Error, Error_Scope) {
	switch frame.type {
	case FRAME_DATA, FRAME_HEADERS:
		return {}, .None
	case FRAME_CANCEL_PUSH, FRAME_GOAWAY, FRAME_MAX_PUSH_ID:
		_, error, scope := payload_varint(frame.payload)

		return error, scope
	case FRAME_SETTINGS:
		_, _, error, scope := settings_scan(frame.payload)

		return error, scope
	case FRAME_PUSH_PROMISE:
		_, _, error := varint_decode(frame.payload)

		if error == .Need_Input {
			return connection_error(.H3_Frame_Error)
		}

		return error, .None
	}

	return {}, .None
}

payload_varint :: proc(payload: []u8) -> (u64, Error, Error_Scope) {
	value, consumed, error := varint_decode(payload)

	if error == .Need_Input {
		return 0, connection_error(.H3_Frame_Error)
	}

	if error != nil {
		return 0, error, .None
	}

	if consumed != len(payload) {
		return 0, connection_error(.H3_Frame_Error)
	}

	return value, {}, .None
}

varint_size :: proc(value: u64) -> (int, Error) {
	if value <= 63 {
		return 1, {}
	}

	if value <= 16383 {
		return 2, {}
	}

	if value <= 1073741823 {
		return 4, {}
	}

	if value <= MAX_VARINT {
		return 8, {}
	}

	return 0, .Integer_Overflow
}

varint_encode :: proc(dst: []u8, value: u64) -> (int, Error) {
	size, error := varint_size(value)

	if error != nil {
		return 0, error
	}

	if len(dst) < size {
		return 0, .Destination_Undersized
	}

	switch size {
	case 1:
		dst[0] = u8(value)
	case 2:
		dst[0] = 0x40 | u8(value >> 8)
		dst[1] = u8(value)
	case 4:
		dst[0] = 0x80 | u8(value >> 24)
		dst[1] = u8(value >> 16)
		dst[2] = u8(value >> 8)
		dst[3] = u8(value)
	case 8:
		dst[0] = 0xc0 | u8(value >> 56)
		dst[1] = u8(value >> 48)
		dst[2] = u8(value >> 40)
		dst[3] = u8(value >> 32)
		dst[4] = u8(value >> 24)
		dst[5] = u8(value >> 16)
		dst[6] = u8(value >> 8)
		dst[7] = u8(value)
	}

	return size, {}
}

varint_decode :: proc(src: []u8) -> (value: u64, consumed: int, error: Error) {
	if len(src) == 0 {
		return 0, 0, .Need_Input
	}

	size := 1 << uint(src[0] >> 6)

	if len(src) < size {
		return 0, 0, .Need_Input
	}

	value = u64(src[0] & 0x3f)

	for i in 1 ..< size {
		value = (value << 8) | u64(src[i])
	}

	return value, size, {}
}

KNOWN_SETTINGS :: 4

setting_known :: proc(id: u64) -> bool {
	switch id {
	case SETTING_QPACK_MAX_TABLE_CAPACITY,
	     SETTING_MAX_FIELD_SECTION_SIZE,
	     SETTING_QPACK_BLOCKED_STREAMS,
	     SETTING_ENABLE_CONNECT_PROTOCOL:
		return true
	}

	return false
}

settings_scan :: proc(
	payload: []u8,
) -> (count: int, settings: [MAX_SETTINGS]Setting, error: Error, scope: Error_Scope) {
	rest := payload

	for len(rest) > 0 {
		id, id_n, id_error := varint_decode(rest)

		if id_error == .Need_Input {
			return 0, settings, connection_error(.H3_Frame_Error)
		}

		if id_error != nil {
			return 0, settings, id_error, .None
		}

		rest = rest[id_n:]
		value, value_n, value_error := varint_decode(rest)

		if value_error == .Need_Input {
			return 0, settings, connection_error(.H3_Frame_Error)
		}

		if value_error != nil {
			return 0, settings, value_error, .None
		}

		if setting_reserved(id) {
			return 0, settings, connection_error(.H3_Settings_Error)
		}

		for previous in settings[:count] {
			if previous.id == id {
				return 0, settings, connection_error(.H3_Settings_Error)
			}
		}

		if validation, validation_scope := setting_bounds(id, value); validation != nil {
			return 0, settings, validation, validation_scope
		}

		rest = rest[value_n:]

		if !setting_known(id) && count >= MAX_SETTINGS - KNOWN_SETTINGS {
			continue
		}

		settings[count] = Setting{ id, value }
		count += 1
	}

	return count, settings, {}, .None
}

setting_bounds :: proc(id, value: u64) -> (Error, Error_Scope) {
	switch id {
	case SETTING_ENABLE_CONNECT_PROTOCOL:
		if value > 1 {
			return connection_error(.H3_Settings_Error)
		}
	case SETTING_QPACK_MAX_TABLE_CAPACITY:
		return {}, .None
	case SETTING_MAX_FIELD_SECTION_SIZE:
		return {}, .None
	case SETTING_QPACK_BLOCKED_STREAMS:
		return {}, .None
	}

	return {}, .None
}

setting_check :: proc(
	seen: ^[MAX_SETTINGS]u64,
	index: int,
	setting: Setting,
) -> (Error, Error_Scope) {
	if setting_reserved(setting.id) {
		return connection_error(.H3_Settings_Error)
	}

	for previous in seen[:index] {
		if previous == setting.id {
			return connection_error(.H3_Settings_Error)
		}
	}

	seen[index] = setting.id

	return setting_bounds(setting.id, setting.value)
}

settings_decode :: proc(payload: []u8, dst: []Setting) -> (int, Error, Error_Scope) {
	count, settings, error, scope := settings_scan(payload)

	if error != nil {
		return 0, error, scope
	}

	if len(dst) < count {
		return 0, .Destination_Undersized, .None
	}

	copy(dst[:count], settings[:count])

	return count, {}, .None
}

settings_encode :: proc(dst: []u8, settings: []Setting) -> (int, Error, Error_Scope) {
	if len(settings) > MAX_SETTINGS {
		return 0, connection_error(.H3_Excessive_Load)
	}

	seen: [MAX_SETTINGS]u64
	size := 0

	for setting, index in settings {
		if error, scope := setting_check(&seen, index, setting); error != nil {
			return 0, error, scope
		}

		id_size, id_error := varint_size(setting.id)

		if id_error != nil {
			return 0, id_error, .None
		}

		value_size, value_error := varint_size(setting.value)

		if value_error != nil {
			return 0, value_error, .None
		}

		size += id_size + value_size
	}

	if len(dst) < size {
		return 0, .Destination_Undersized, .None
	}

	at := 0

	for setting in settings {
		wrote, id_error := varint_encode(dst[at:], setting.id)

		if id_error != nil {
			return 0, id_error, .None
		}

		at += wrote
		value_wrote, value_error := varint_encode(dst[at:], setting.value)

		if value_error != nil {
			return 0, value_error, .None
		}

		at += value_wrote
	}

	return at, {}, .None
}

settings_apply :: proc(settings: []Setting) -> (Peer_Settings, Error, Error_Scope) {
	applied: Peer_Settings
	seen: [MAX_SETTINGS]u64

	if len(settings) > MAX_SETTINGS {
		return {}, connection_error(.H3_Excessive_Load)
	}

	for setting, index in settings {
		if error, scope := setting_check(&seen, index, setting); error != nil {
			return {}, error, scope
		}

		switch setting.id {
		case SETTING_ENABLE_CONNECT_PROTOCOL:
			applied.enable_connect_protocol = setting.value == 1
		case SETTING_QPACK_MAX_TABLE_CAPACITY:
			applied.qpack_max_table = setting.value
		case SETTING_MAX_FIELD_SECTION_SIZE:
			applied.max_field_section = setting.value
		case SETTING_QPACK_BLOCKED_STREAMS:
			applied.qpack_blocked_streams = u32(min(setting.value, u64(MAX_BLOCKED_STREAMS)))
		}
	}

	return applied, {}, .None
}

token_byte :: proc(value: u8) -> bool {
	switch value {
	case '0' ..= '9', 'a' ..= 'z', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`',
		'|', '~':
		return true
	}

	return false
}

token_string :: proc(value: string) -> bool {
	if len(value) == 0 {
		return false
	}

	for value_byte in transmute([]u8)value {
		if !token_byte(value_byte) {
			return false
		}
	}

	return true
}

status_value :: proc(value: string) -> bool {
	if len(value) != 3 {
		return false
	}

	number := 0

	for digit in transmute([]u8)value {
		if !http.is_digit(digit) {
			return false
		}

		number = number * 10 + int(digit - '0')
	}

	return number >= 100
}

scheme_authority :: proc(scheme: string) -> bool {
	return http.ascii_equal_fold(scheme, "http") || http.ascii_equal_fold(scheme, "https")
}

request_target_check :: proc(
	scheme, path, authority: string,
	authority_present: bool,
	host: string,
	host_present, connect: bool,
) -> bool {
	if !connect && !http.field_scheme_valid(scheme) {
		return false
	}

	if !connect && path != "*" && !http.request_target_valid(path) {
		return false
	}

	mandatory := connect || scheme_authority(scheme)
	parsed: http.Field_Authority

	if authority_present {
		ok: bool
		parsed, ok = http.field_authority_parse(authority, connect, !mandatory, !mandatory)

		if !ok {
			return false
		}
	}

	if host_present {
		named, ok := http.field_authority_parse(host, false, false, !mandatory)

		if !ok || authority_present && !http.field_authority_equal(parsed, named, scheme) {
			return false
		}
	}

	return !mandatory || authority_present || host_present
}

TOKEN_AUTHORITY :: u8(1)
TOKEN_METHOD :: u8(2)
TOKEN_PATH :: u8(4)
TOKEN_SCHEME :: u8(6)
TOKEN_STATUS :: u8(8)
TOKEN_CONTENT_LENGTH :: u8(28)
TOKEN_HOST :: u8(38)
TOKEN_TRANSFER_ENCODING :: u8(57)

section_name_token :: proc(name: string) -> u8 {
	switch name {
	case ":authority":
		return TOKEN_AUTHORITY
	case ":method":
		return TOKEN_METHOD
	case ":path":
		return TOKEN_PATH
	case ":scheme":
		return TOKEN_SCHEME
	case ":status":
		return TOKEN_STATUS
	case "content-length":
		return TOKEN_CONTENT_LENGTH
	case "host":
		return TOKEN_HOST
	case "transfer-encoding":
		return TOKEN_TRANSFER_ENCODING
	}

	return hpack.FIELD_TOKEN_NONE
}

Section_Summary :: struct {
	method, scheme, path, authority, protocol, host: string,
	authority_present, host_present:                bool,
	pseudo:                                         int,
	content_length:                                 i64,
}

section_check :: proc(
	fields: []Field,
	kind: Section_Kind,
	extended_connect_allowed: bool = false,
) -> (Error, Error_Scope) {
	_, error, scope := section_validate(fields, nil, false, kind, extended_connect_allowed)

	return error, scope
}

section_validate :: proc(
	fields: []Field,
	tokens: []u8,
	well_formed: bool,
	kind: Section_Kind,
	extended_connect_allowed: bool = false,
) -> (
	summary: Section_Summary,
	error: Error,
	scope: Error_Scope,
) {
	assert(len(tokens) == 0 || len(tokens) == len(fields))
	method, scheme, path, authority, status, protocol := 0, 0, 0, 0, 0, 0
	host, content_length := 0, 0
	regular := false
	summary.content_length = -1

	for field, at in fields {
		name, value := field.name, field.value

		if !well_formed && (!hpack.field_name_valid(name) || !hpack.field_value_valid(value)) {
			return {}, stream_error(.H3_Message_Error)
		}

		token := tokens[at] if len(tokens) > 0 else hpack.FIELD_TOKEN_UNKNOWN

		if token == hpack.FIELD_TOKEN_UNKNOWN {
			token = section_name_token(name)
		} else {
			when ODIN_TEST {
				assert(token == hpack.field_token(name), "a token that is not its name's")
			}
		}

		if name[0] == ':' {
			if regular {
				return {}, stream_error(.H3_Message_Error)
			}

			switch token {
			case TOKEN_METHOD:
				method += 1
				summary.method = value
			case TOKEN_SCHEME:
				scheme += 1
				summary.scheme = value
			case TOKEN_PATH:
				path += 1
				summary.path = value
			case TOKEN_AUTHORITY:
				authority += 1
				summary.authority = value
			case TOKEN_STATUS:
				status += 1

				if !status_value(value) {
					return {}, stream_error(.H3_Message_Error)
				}
			case:
				if name != ":protocol" {
					return {}, stream_error(.H3_Message_Error)
				}

				protocol += 1
				summary.protocol = value

				if !extended_connect_allowed || len(value) == 0 {
					return {}, stream_error(.H3_Message_Error)
				}

				for value_byte in transmute([]u8)value {
					if value_byte > 127 { return {}, stream_error(.H3_Message_Error) }

					if !(token_byte(value_byte) || (value_byte >= 'A' && value_byte <= 'Z')) {
						return {}, stream_error(.H3_Message_Error)
					}
				}
			}

			summary.pseudo += 1
			continue
		}

		regular = true

		switch token {
		case TOKEN_TRANSFER_ENCODING:
			return {}, stream_error(.H3_Message_Error)
		case TOKEN_HOST:
			host += 1
			summary.host = value
		case TOKEN_CONTENT_LENGTH:
			content_length += 1
			length, valid := content_length_value(value)

			if !valid || content_length > 1 {
				return {}, stream_error(.H3_Message_Error)
			}

			summary.content_length = length
		case hpack.FIELD_TOKEN_NONE:
			switch name {
			case "connection", "keep-alive", "proxy-connection", "upgrade":
				return {}, stream_error(.H3_Message_Error)
			case "te":
				if kind != .Request || !http.ascii_equal_fold(value, "trailers") {
					return {}, stream_error(.H3_Message_Error)
				}
			}
		}
	}

	summary.authority_present = authority == 1
	summary.host_present = host == 1
	method_value, path_value := summary.method, summary.path

	switch kind {
	case .Request:
		if method != 1 || status != 0 || host > 1 || !http.header_name_valid(method_value) {
			return {}, stream_error(.H3_Message_Error)
		}

		if protocol != 0 {
			if protocol != 1 { return {}, stream_error(.H3_Message_Error) }
			if method_value != "CONNECT" { return {}, stream_error(.H3_Message_Error) }
			if authority != 1 { return {}, stream_error(.H3_Message_Error) }
			if scheme != 1 { return {}, stream_error(.H3_Message_Error) }
			if path != 1 { return {}, stream_error(.H3_Message_Error) }
			if len(path_value) == 0 { return {}, stream_error(.H3_Message_Error) }
			if path_value[0] != '/' { return {}, stream_error(.H3_Message_Error) }

		} else if method_value == "CONNECT" {
			if authority != 1 || scheme != 0 || path != 0 {
				return {}, stream_error(.H3_Message_Error)
			}

		} else {
			if scheme != 1 || path != 1 || authority > 1 {
				return {}, stream_error(.H3_Message_Error)
			}

			if path_value == "*" {
				if method_value != "OPTIONS" {
					return {}, stream_error(.H3_Message_Error)
				}

			} else if scheme_authority(summary.scheme) {
				if len(path_value) == 0 || path_value[0] != '/' {
					return {}, stream_error(.H3_Message_Error)
				}

			} else if len(path_value) > 0 && path_value[0] != '/' && path_value[0] != '?' {
				return {}, stream_error(.H3_Message_Error)
			}
		}

		if !request_target_check(
			summary.scheme,
			path_value,
			summary.authority,
			summary.authority_present,
			summary.host,
			summary.host_present,
			method_value == "CONNECT" && protocol == 0,
		) {
			return {}, stream_error(.H3_Message_Error)
		}
	case .Response:
		if protocol != 0 { return {}, stream_error(.H3_Message_Error) }
		if status != 1 { return {}, stream_error(.H3_Message_Error) }
		if method != 0 { return {}, stream_error(.H3_Message_Error) }
		if scheme != 0 { return {}, stream_error(.H3_Message_Error) }
		if path != 0 { return {}, stream_error(.H3_Message_Error) }
		if authority != 0 { return {}, stream_error(.H3_Message_Error) }
	case .Trailer:
		if protocol != 0 { return {}, stream_error(.H3_Message_Error) }
		if method != 0 { return {}, stream_error(.H3_Message_Error) }
		if scheme != 0 { return {}, stream_error(.H3_Message_Error) }
		if path != 0 { return {}, stream_error(.H3_Message_Error) }
		if authority != 0 { return {}, stream_error(.H3_Message_Error) }
		if status != 0 { return {}, stream_error(.H3_Message_Error) }
	}

	return summary, {}, .None
}

headers_encode :: proc(
	enc: ^Encoder,
	stream_id: u64,
	dst: []u8,
	fields: []Field,
	kind: Section_Kind,
	extended_connect_allowed: bool = false,
) -> (
	int,
	Error,
	Error_Scope,
) {
	if error, scope := section_check(fields, kind, extended_connect_allowed); error != nil {
		return 0, error, scope
	}

	return block_encode(enc, stream_id, dst, fields), .None
}

headers_decode :: proc(
	dec: ^Decoder,
	stream_id: u64,
	src: []u8,
	fields: []Field,
	storage: []u8,
	kind: Section_Kind,
	complete: bool,
	extended_connect_allowed: bool = false,
) -> (
	count, stored, consumed: int,
	acknowledge: bool,
	error: Error,
	scope: Error_Scope,
) {
	section: Section_Decoded
	section, _, error, scope = headers_decode_section(
		dec,
		stream_id,
		src,
		fields,
		storage,
		kind,
		complete,
		extended_connect_allowed,
	)

	return section.count, section.stored, section.consumed, section.acknowledge, error, scope
}

headers_decode_section :: proc(
	dec: ^Decoder,
	stream_id: u64,
	src: []u8,
	fields: []Field,
	storage: []u8,
	kind: Section_Kind,
	complete: bool,
	extended_connect_allowed: bool = false,
	further: Section_Storage = {},
) -> (
	section: Section_Decoded,
	summary: Section_Summary,
	error: Error,
	scope: Error_Scope,
) {
	tokens: [SECTION_TOKENS]u8 = ---
	room := tokens[:min(len(fields), SECTION_TOKENS)]
	section, error, scope = section_decode(
		dec,
		stream_id,
		src,
		fields,
		room,
		storage,
		complete,
		further,
	)

	if error != nil {
		return
	}

	known := room[:section.count] if section.count <= len(room) else nil
	summary, error, scope = section_validate(
		fields[:section.count],
		known,
		section.well_formed,
		kind,
		extended_connect_allowed,
	)

	return
}

SECTION_TOKENS :: 256

trailers_check :: proc(
	fields: []Field,
	max_fields := TRAILER_FIELDS,
	max_bytes := TRAILER_FIELD_BYTES,
) -> (Error, Error_Scope) {
	if len(fields) > max_fields {
		return stream_error(.H3_Message_Error)
	}

	total := 0

	for field in fields {
		if len(field.name) > max_bytes - total {
			return stream_error(.H3_Message_Error)
		}

		total += len(field.name)

		if len(field.value) > max_bytes - total {
			return stream_error(.H3_Message_Error)
		}

		total += len(field.value)
	}

	if checked, checked_scope := section_check(fields, .Trailer); checked != nil {
		return checked, checked_scope
	}

	for field in fields {
		if http.trailer_field_forbidden(field.name) {
			return stream_error(.H3_Message_Error)
		}
	}

	return {}, .None
}

client_save_trailer :: proc(c: ^Client, field: Field) -> bool {
	if c.trailer_count == len(c.trailer_offsets) { return false }

	if len(field.name) + len(field.value) > len(c.trailer_storage) - c.trailer_bytes {
		return false
	}

	h := Header_Offset {
		name         = c.trailer_bytes,
		length_name  = len(field.name),
		value        = c.trailer_bytes + len(field.name),
		length_value = len(field.value),
	}

	copy(c.trailer_storage[h.name:], field.name)
	copy(c.trailer_storage[h.value:], field.value)
	c.trailer_offsets[c.trailer_count] = h
	c.trailer_count += 1
	c.trailer_bytes += len(field.name) + len(field.value)

	return true
}

client_cancel_sections :: proc(c: ^Client) -> bool {
	for &stream in c.streams {
		if !stream.cancel_pending {
			continue
		}

		error := qpack_cancel_section(&c.qpack, &c.dec, &c.decoder_out, stream.id)

		if error == .Destination_Undersized {
			continue
		}

		if error != nil {
			return client_fail(c, .Protocol, "section cancellation")
		}

		stream.cancel_pending = false
	}

	return true
}

client_message_error :: proc(c: ^Client, stream: ^Client_Stream, reason: string) {
	client_exchange_error(c, stream, .Protocol, reason, .H3_Message_Error)
}

client_exchange_error :: proc(
	c: ^Client,
	stream: ^Client_Stream,
	error: Client_Error,
	reason: string,
	code: Error_Code,
) {
	if c.err == .None {
		c.err = error
		c.reason_len = copy(c.reason_buf[:], reason)
	}

	c.response_ready = true

	if stream.id == c.want_id &&
	   !c.request_on_wire &&
	   !c.request_headers_ready &&
	   c.next_bidi == c.want_id + 4 &&
	   stream.n == 0 &&
	   stream.parsed == 0 {
		c.next_bidi -= 4
		c.request_fin = true
		stream^ = {}
		return
	}

	stream.discard = true
	stream.qpack_waiting = false
	stream.cancel_pending = true

	finished := stream.id != c.want_id || c.request_fin

	if stream.id == c.want_id {
		c.request_fin = true
	}

	if c.adopted {
		_ = quic.reset_stream_with_error(&c.transport, stream.id, u64(code))

		stopped := quic.receive_reset(&c.transport, stream.id)

		if !stopped &&
		   (
		       finished ||
		           stream.n > 0 ||
		           stream.parsed > 0 ||
		           stream.frame_active ||
		           stream.message.headers > 0
		   ) {
			_ = quic.stop_sending_with_error(&c.transport, stream.id, u64(code))
		}
	}

	_ = client_cancel_sections(c)
}

live_message_error :: proc(
	s: ^Live,
	slot: ^In_Stream,
) -> bool { return live_stream_error(s, slot, .H3_Message_Error, .Malformed) }

live_stream_error :: proc(
	s: ^Live,
	slot: ^In_Stream,
	code: Error_Code,
	reason: Release_Reason,
) -> bool {
	if !live_stream_reset(s, slot, code) {
		return false
	}

	return live_cancel_request(s, slot, reason)
}

FIELD_LINE_OVERHEAD :: 6
SECTION_PREFIX :: 8

section_bound :: proc(fields: []Field) -> int {
	bound := SECTION_PREFIX

	for field in fields {
		bound += len(field.name) + len(field.value) + FIELD_LINE_OVERHEAD
	}

	return bound
}

trailer_frame_bound :: proc(fields: []Field) -> int {
	return RESPONSE_PIECE_HEADER + min(section_bound(fields), RESPONSE_BLOCK_BYTES)
}

trailer_frame :: proc(
	qpack: ^Qpack_Transport,
	encoder: ^Encoder,
	control: ^Out_Stream,
	id: u64,
	dst: []u8,
	fields: []Field,
) -> (
	int,
	Error,
	Error_Scope,
) {
	if checked, checked_scope := trailers_check(fields); checked != nil {
		return 0, checked, checked_scope
	}

	if prepared := qpack_prepare_fields(qpack, encoder, control, fields); prepared != nil {
		return 0, prepared, .None
	}

	block: [7000]u8
	n, encoded, encoded_scope := headers_encode(encoder, id, block[:], fields, .Trailer)

	if encoded != nil {
		return 0, encoded, encoded_scope
	}

	return frame_encode(dst, FRAME_HEADERS, block[:n]), .None
}

content_length_value :: proc(value: string) -> (length: i64, valid: bool) {
	if len(value) == 0 {
		return
	}

	for digit in transmute([]u8)value {
		if !http.is_digit(digit) || length > (max(i64) - 9) / 10 {
			return 0, false
		}

		length = length * 10 + i64(digit - '0')
	}

	return length, true
}

live_stream_reset :: proc(s: ^Live, slot: ^In_Stream, code: Error_Code) -> bool {
	if !s.adopted && !s.early_started {
		return true
	}

	reset := quic.reset_stream_with_error(&s.transport, slot.id, u64(code))
	stopped := quic.stop_sending_with_error(&s.transport, slot.id, u64(code))
	terminal := false
	stop_requested := false

	if reset == .Protocol || stopped == .Protocol {
		if buffer := quic.find_buf(&s.transport, slot.id); buffer != nil {
			terminal = buffer.reset || buffer.fin_sent
			stop_requested = buffer.want_stop
		}
	}

	if (reset != .None && !terminal) || (stopped != .None && !stop_requested) {
		die(s, "stream cancellation")
		return false
	}

	return true
}

client_head_frame_whole :: proc(c: ^Client, stream: ^Client_Stream) -> bool {
	return c.head_frame_len > 0 &&
		c.head_frame_stream == stream.id &&
		c.head_frame_n == c.head_frame_len
}

client_informational_limit :: proc(request: Client_Request) -> int {
	return request.max_informational if request.max_informational > 0 else MAX_INFORMATIONAL
}

client_informational_exceeded :: proc(c: ^Client) -> bool {
	return c != nil && c.informational > client_informational_limit(c.request)
}

client_head_limit :: proc(c: ^Client) -> int {
	return c.head_bytes if c.head_bytes > 0 else CLIENT_HEAD_BYTES
}

client_parse_response :: proc(c: ^Client, stream: ^Client_Stream) {
	if stream.discard {
		return
	}

	stream.message.max_informational = client_informational_limit(c.request)

	if !body_resume(c, stream) {
		return
	}

	for stream.parsed < stream.n || client_head_frame_whole(c, stream) {
		if stream.frame_active {
			amount := int(min(stream.frame_remaining, u64(stream.n - stream.parsed)))

			if stream.frame_kind == FRAME_DATA {
				amount = body_deliver(c, stream, stream.buf[stream.parsed:stream.parsed + amount])

				if stream.discard {
					return
				}
			}

			stream.parsed += amount
			stream.frame_remaining -= u64(amount)

			if stream.frame_remaining == 0 {
				stream.frame_active = false
			}

			if stream.body_backpressure {
				return
			}

			continue
		}

		frame: Frame
		consumed: int
		gathered := c.head_frame_len > 0 && c.head_frame_stream == stream.id

		if gathered {
			take := min(c.head_frame_len - c.head_frame_n, stream.n - stream.parsed)
			copy(c.head_frame[c.head_frame_n:], stream.buf[stream.parsed:stream.parsed + take])
			c.head_frame_n += take
			stream.parsed += take

			if c.head_frame_n < c.head_frame_len {
				break
			}

			frame = { FRAME_HEADERS, c.head_frame[:c.head_frame_len] }
		} else {
			kind, length, header, he := normal_frame_header(stream.buf[stream.parsed:stream.n])

			if he == .Need_Input {
				break
			}

			if he != nil {
				client_fail_code(
					c,
					.Protocol,
					"frame header",
					error_code_or(he, .Connection, .H3_Frame_Error),
				)
				return
			}

			if kind == FRAME_HEADERS && length > u64(len(stream.buf) - header) {
				if length > u64(len(c.head_frame)) {
					client_message_error(c, stream, "response header limit")
					return
				}

				c.head_frame_stream, c.head_frame_len, c.head_frame_n = stream.id, int(length), 0
				stream.parsed += header
				continue
			}

			if normal_incremental(kind) {
				trial := stream.message

				if e, e_scope := stream_frame(&trial, .Server, kind); e != nil {
					if e_scope == .Stream {
						client_message_error(c, stream, "response sequence")
						return
					}

					client_fail_code(
						c,
						.Protocol,
						"response sequence",
						error_code_or(e, e_scope, .H3_Frame_Unexpected),
					)
					return
				}

				if kind == FRAME_DATA {
					if !c.have_status {
						client_message_error(c, stream, "data before final status")
						return
					}

					if length > 0 && !http.response_body_allowed(c.status, c.request.method) {
						client_message_error(c, stream, "forbidden response body")
						return
					}
				}

				stream.message = trial
				stream.parsed += header
				stream.frame_kind = kind
				stream.frame_remaining = length
				stream.frame_active = length > 0
				continue
			}

			probe := stream.message

			if e, e_scope := stream_frame(&probe, .Server, kind); e != nil {
				if e_scope == .Stream {
					client_message_error(c, stream, "response sequence")
					return
				}

				client_control_failure(c, e, e_scope)
				return
			}

			if kind == FRAME_PUSH_PROMISE {
				client_fail_code(c, .Protocol, "push promise", .H3_Id_Error)
				return
			}

			decoded: Error
			frame, consumed, decoded, _ = frame_decode(
				stream.buf[stream.parsed:stream.n],
				16 * 1024,
			)

			if decoded == .Need_Input {
				break
			}

			if decoded != nil {
				client_fail_code(
					c,
					.Protocol,
					"http frame",
					error_code_or(decoded, .Connection, .H3_Frame_Error),
				)
				return
			}
		}

		trial := stream.message

		if sequence, sequence_scope := stream_frame(&trial, .Server, frame.type); sequence != nil {
			if sequence_scope == .Stream {
				client_message_error(c, stream, "response sequence")
				return
			}

			client_fail_code(
				c,
				.Protocol,
				"response sequence",
				error_code_or(sequence, sequence_scope, .H3_Frame_Unexpected),
			)
			return
		}

		switch frame.type {
		case FRAME_HEADERS:
			if !qpack_out_room(&c.qpack, &c.decoder_out, 16) {
				stream.qpack_waiting = true
				return
			}

			kind := Section_Kind.Response

			if c.have_status {
				kind = .Trailer
			}

			fields := c.head_fields[:]
			count, _, _, ack, header_error, header_error_scope := headers_decode(
				&c.dec,
				stream.id,
				frame.payload,
				fields,
				c.head_decoded[:client_head_limit(c)],
				kind,
				true,
			)

			if header_error == .Blocked {
				stream.qpack_waiting = true
				c.qpack.stats.blocked_sections += 1
				return
			}

			if ack {
				if feedback := qpack_ack_section(&c.qpack, &c.decoder_out, stream.id);
				   feedback != nil {
					client_fail(c, .Protocol, "section ack")
					return
				}
			}

			if header_error != nil {
				if header_error_scope == .Stream {
					client_message_error(c, stream, "response fields")
				} else if header_error == .Destination_Undersized ||
				          header_error == .Limit_Exceeded {
					client_message_error(c, stream, "response header limit")
				} else {
					client_fail_code(
						c,
						.Protocol,
						"response compression",
						error_code_or(
							header_error,
							header_error_scope,
							.Qpack_Decompression_Failed,
						),
					)
				}

				return
			}

			stream.qpack_waiting = false

			if kind == .Trailer {
				if checked, _ := trailers_check(
					fields[:count],
					CLIENT_HEAD_FIELDS,
					client_head_limit(c),
				);
				   checked != nil {
					client_message_error(c, stream, "response trailers")
					return
				}

				for field in fields[:count] {
					if !client_save_trailer(c, field) {
						client_message_error(c, stream, "trailer limit")
						return
					}
				}

			} else {
				status := 0

				for field in fields[:count] {
					if field.name == ":status" {
						for character in field.value {
							status = status * 10 + int(character - '0')
						}
					}
				}

				if status == 101 {
					client_message_error(c, stream, "HTTP3 switching protocols")
					return
				}

				if status < 200 {
					c.informational += 1

					if c.informational > client_informational_limit(c.request) {
						client_exchange_error(
							c,
							stream,
							.Capacity,
							"informational limit",
							.H3_Excessive_Load,
						)
						return
					}
				}

				if status >= 200 {
					c.status = http.HTTP_Status(status)
					c.have_status = true
					trial.final_headers = true

					for field in fields[:count] {
						if field.name[0] != ':' && !client_save_header(c, field) {
							client_message_error(c, stream, "response header limit")
							return
						}

						if field.name == "alt-svc" && len(field.value) <= len(c.altsvc) {
							c.altsvc_len = copy(c.altsvc[:], field.value)
						}
					}
				}
			}
		}

		stream.message = trial
		stream.parsed += consumed

		if gathered {
			c.head_frame_len, c.head_frame_n = 0, 0
		}
	}

	if !stream.fin || stream.qpack_waiting {
		return
	}

	if stream.frame_active ||
	   stream.parsed != stream.n ||
	   c.head_frame_len > 0 && c.head_frame_stream == stream.id {
		client_fail_code(c, .Protocol, "truncated frame", .H3_Frame_Error)
		return
	}

	if !c.have_status {
		client_message_error(c, stream, "incomplete response")
		return
	}

	length: i64 = -1

	for i in 0 ..< c.header_count {
		h := c.header_offsets[i]

		if string(c.header_storage[h.name:h.name + h.length_name]) != "content-length" {
			continue
		}

		parsed, valid := content_length_value(
			string(c.header_storage[h.value:h.value + h.length_value]),
		)

		if !valid || length >= 0 {
			client_message_error(c, stream, "response content length")
			return
		}

		length = parsed
	}

	if length >= 0 &&
	   http.response_body_allowed(c.status, c.request.method) &&
	   u64(length) != c.received_bytes {
		client_message_error(c, stream, "response length mismatch")
		return
	}

	if !body_finish(c, stream) {
		return
	}

	c.response_ready = true
}

Stream_Class :: enum u8 {
	Request,
	Control,
	Push,
	Encoder,
	Decoder,
	Grease,
}

Stream :: struct {
	class:             Stream_Class,
	settings_seen:     bool,
	headers:           int,
	final_headers:     bool,
	body:              bool,
	trailers:          bool,
	tunnel:            bool,
	informational:     int,
	max_informational: int,
}

Endpoint_Streams :: struct {
	control, encoder, decoder: bool,
	max_push_id:               Maybe(u64),
}

uni_class :: proc(type: u64) -> Stream_Class {
	switch type {
	case STREAM_CONTROL:
		return .Control
	case STREAM_PUSH:
		return .Push
	case STREAM_ENCODER:
		return .Encoder
	case STREAM_DECODER:
		return .Decoder
	}

	return .Grease
}

uni_preamble :: proc(src: []u8) -> (class: Stream_Class, id: u64, consumed: int, error: Error) {
	type, type_n, type_error := varint_decode(src)

	if type_error != nil {
		return {}, 0, 0, type_error
	}

	class = uni_class(type)

	if class != .Push {
		return class, 0, type_n, {}
	}

	push_id, id_n, id_error := varint_decode(src[type_n:])

	if id_error != nil {
		return {}, 0, 0, id_error
	}

	return class, push_id, type_n + id_n, {}
}

uni_accept :: proc(state: ^Endpoint_Streams, class: Stream_Class) -> (Error, Error_Scope) {
	if state == nil {
		return .Invalid_Config, .None
	}

	switch class {
	case .Control:
		if state.control {
			return connection_error(.H3_Stream_Creation_Error)
		}

		state.control = true
	case .Encoder:
		if state.encoder {
			return connection_error(.H3_Stream_Creation_Error)
		}

		state.encoder = true
	case .Decoder:
		if state.decoder {
			return connection_error(.H3_Stream_Creation_Error)
		}

		state.decoder = true
	case .Push, .Grease, .Request:
		return {}, .None
	}

	return {}, .None
}

stream_frame :: proc(stream: ^Stream, sender: Role, frame_type: u64) -> (Error, Error_Scope) {
	if stream == nil || (sender != .Client && sender != .Server) {
		return .Invalid_Config, .None
	}

	if frame_reserved(frame_type) {
		return connection_error(.H3_Frame_Unexpected)
	}

	switch stream.class {
	case .Encoder, .Decoder, .Grease:
		return .Invalid_Input, .None
	case .Control:
		return control_frame(stream, sender, frame_type)
	case .Request:
		return message_frame(stream, sender, frame_type, true)
	case .Push:
		return message_frame(stream, sender, frame_type, false)
	}

	return .Invalid_Input, .None
}

control_frame :: proc(stream: ^Stream, sender: Role, frame_type: u64) -> (Error, Error_Scope) {
	if !stream.settings_seen {
		if frame_type != FRAME_SETTINGS {
			return connection_error(.H3_Missing_Settings)
		}

		stream.settings_seen = true
		return {}, .None
	}

	switch frame_type {
	case FRAME_SETTINGS, FRAME_DATA, FRAME_HEADERS, FRAME_PUSH_PROMISE:
		return connection_error(.H3_Frame_Unexpected)
	case FRAME_CANCEL_PUSH:
		return connection_error(.H3_Id_Error)
	case FRAME_GOAWAY:
		return {}, .None
	case FRAME_MAX_PUSH_ID:
		if sender != .Client {
			return connection_error(.H3_Frame_Unexpected)
		}

		return {}, .None
	}

	return {}, .None
}

max_push_id_receive :: proc(state: ^Endpoint_Streams, payload: []u8) -> (Error, Error_Scope) {
	value, error, scope := payload_varint(payload)

	if error != nil {
		return error, scope
	}

	if previous, sent := state.max_push_id.?; sent && value < previous {
		return connection_error(.H3_Id_Error)
	}

	state.max_push_id = value

	return {}, .None
}

MAX_CONTROL_FRAME_PAYLOAD :: u64(4096)

control_next :: proc(
	src: []u8,
	stream: ^Stream,
	sender: Role,
	skip: ^u64,
) -> (
	frame: Frame,
	consumed: int,
	whole: bool,
	error: Error,
	scope: Error_Scope,
) {
	if skip^ > 0 {
		amount := int(min(skip^, u64(len(src))))
		skip^ -= u64(amount)
		return {}, amount, false, {}, .None
	}

	kind, length, header, header_error := normal_frame_header(src)

	if header_error != nil {
		return {}, 0, false, header_error, .None
	}

	trial := stream^

	if error, scope = stream_frame(&trial, sender, kind); error != nil {
		return {}, 0, false, error, scope
	}

	if normal_incremental(kind) {
		stream^ = trial
		amount := int(min(length, u64(len(src) - header)))
		skip^ = length - u64(amount)
		return {}, header + amount, false, {}, .None
	}

	if length > MAX_CONTROL_FRAME_PAYLOAD {
		return {}, 0, false, .Limit_Exceeded, .Connection
	}

	frame, consumed, error, scope = frame_decode(src, MAX_CONTROL_FRAME_PAYLOAD)

	if error != nil {
		return {}, 0, false, error, scope
	}

	stream^ = trial

	return frame, consumed, true, {}, .None
}

message_frame :: proc(
	stream: ^Stream,
	sender: Role,
	frame_type: u64,
	allow_push: bool,
) -> (Error, Error_Scope) {
	switch frame_type {
	case FRAME_SETTINGS, FRAME_GOAWAY, FRAME_CANCEL_PUSH, FRAME_MAX_PUSH_ID:
		return connection_error(.H3_Frame_Unexpected)
	case FRAME_PUSH_PROMISE:
		if !allow_push || sender != .Server {
			return connection_error(.H3_Frame_Unexpected)
		}

		return {}, .None
	case FRAME_DATA:
		return data_frame(stream)
	case FRAME_HEADERS:
		return headers_frame(stream)
	}

	return {}, .None
}

data_frame :: proc(stream: ^Stream) -> (Error, Error_Scope) {
	if stream.trailers || stream.headers == 0 {
		return connection_error(.H3_Frame_Unexpected)
	}

	stream.body = true

	return {}, .None
}

headers_frame :: proc(stream: ^Stream) -> (Error, Error_Scope) {
	if stream.tunnel || stream.trailers {
		return connection_error(.H3_Frame_Unexpected)
	}

	if stream.body || stream.final_headers {
		stream.trailers = true
		return {}, .None
	}

	limit := stream.max_informational if stream.max_informational > 0 else MAX_INFORMATIONAL

	if stream.headers > limit {
		return .Limit_Exceeded, .Stream
	}

	stream.headers += 1

	if stream.headers > 1 {
		stream.informational += 1
	}

	return {}, .None
}
