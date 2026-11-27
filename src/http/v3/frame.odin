package http3

import "core:bytes"
import "shared:async/quic/conn"
import http "shared:async/http"

// One HTTP/3 frame. payload aliases src. Type and length are QUIC varints
// (RFC 9114 section 7.1). There is no stream id in the frame; the QUIC stream
// is the caller's. Reserved HTTP/2 types fail as soon as the type varint is
// complete, without waiting for the payload.

Frame :: struct {
	type:    u64,
	payload: []u8,
}

frame_decode :: proc(src: []u8, max_payload: u64) -> (frame: Frame, consumed: int, error: Error) {
	if max_payload == 0 || max_payload > MAX_FRAME_PAYLOAD {
		return {}, 0, {kind = .Invalid_Config}
	}

	type, type_n, type_error := varint_decode(src)

	if type_error.kind != .None {
		return {}, 0, type_error
	}

	if frame_reserved(type) {
		return {}, 0, connection_error(.H3_Frame_Unexpected)
	}

	length, length_n, length_error := varint_decode(src[type_n:])

	if length_error.kind != .None {
		return {}, 0, length_error
	}

	// The length is complete and already over the caller cap. Do not report
	// Need_Input: waiting for a payload this large would only grow memory.
	if length > max_payload {
		return {}, 0, {kind = .Limit_Exceeded, scope = .Connection, code = .H3_Excessive_Load}
	}

	total := type_n + length_n + int(length)

	if len(src) < total {
		return {}, 0, {kind = .Need_Input}
	}

	frame = Frame {
		type    = type,
		payload = src[type_n + length_n:total],
	}

	if validation := frame_payload(frame); validation.kind != .None {
		return {}, 0, validation
	}

	return frame, total, {}
}

frame_encode :: proc(dst: []u8, type: u64, payload: []u8) -> (int, Error) {
	if frame_reserved(type) {
		return 0, {kind = .Invalid_Input}
	}

	if u64(len(payload)) > MAX_FRAME_PAYLOAD {
		return 0, {kind = .Invalid_Input}
	}

	type_size, type_error := varint_size(type)

	if type_error.kind != .None {
		return 0, type_error
	}

	length_size, length_error := varint_size(u64(len(payload)))

	if length_error.kind != .None {
		return 0, length_error
	}

	total := type_size + length_size + len(payload)

	if len(dst) < total {
		return 0, {kind = .Destination_Undersized}
	}

	if len(payload) > 0 && bytes.alias(dst[:total], payload) {
		return 0, {kind = .Overlapping_Buffers}
	}

	wrote, encoded := varint_encode(dst, type)

	if encoded.kind != .None {
		return 0, encoded
	}

	wrote_len, encoded_len := varint_encode(dst[wrote:], u64(len(payload)))

	if encoded_len.kind != .None {
		return 0, encoded_len
	}

	if len(payload) > 0 {
		copy(dst[wrote + wrote_len:], payload)
	}

	return total, {}
}

// Fixed-size control payloads must be exactly one varint. PUSH_PROMISE is a
// push id plus a QPACK block. SETTINGS uses settings_decode's rules. DATA and
// HEADERS are opaque here; HEADERS is checked by the QPACK decoder.
frame_payload :: proc(frame: Frame) -> Error {
	switch frame.type {
	case FRAME_DATA, FRAME_HEADERS:
		return {}
	case FRAME_CANCEL_PUSH, FRAME_GOAWAY, FRAME_MAX_PUSH_ID:
		_, error := payload_varint(frame.payload)
		return error
	case FRAME_SETTINGS:
		_, _, error := settings_scan(frame.payload)
		return error
	case FRAME_PUSH_PROMISE:
		_, consumed, error := varint_decode(frame.payload)

		if error.kind == .Need_Input {
			return connection_error(.H3_Frame_Error)
		}

		if error.kind != .None {
			return error
		}

		if consumed > len(frame.payload) {
			return connection_error(.H3_Frame_Error)
		}

		return {}
	}

	return {}
}

payload_varint :: proc(payload: []u8) -> (u64, Error) {
	value, consumed, error := varint_decode(payload)

	if error.kind == .Need_Input {
		return 0, connection_error(.H3_Frame_Error)
	}

	if error.kind != .None {
		return 0, error
	}

	if consumed != len(payload) {
		return 0, connection_error(.H3_Frame_Error)
	}

	return value, {}
}

// QUIC variable-length integer, RFC 9000 section 16, as used by RFC 9114.
// Implemented here so the HTTP/3 codec does not import a QUIC stack.
// Non-minimal encodings are accepted. Encoding uses the shortest form.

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

	return 0, {kind = .Integer_Overflow}
}

varint_encode :: proc(dst: []u8, value: u64) -> (int, Error) {
	size, error := varint_size(value)

	if error.kind != .None {
		return 0, error
	}

	if len(dst) < size {
		return 0, {kind = .Destination_Undersized}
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

// Incomplete input returns value 0 and consumed 0. The two length bits are
// never treated as part of the integer.
varint_decode :: proc(src: []u8) -> (value: u64, consumed: int, error: Error) {
	if len(src) == 0 {
		return 0, 0, {kind = .Need_Input}
	}

	size := 1 << uint(src[0] >> 6)

	if len(src) < size {
		return 0, 0, {kind = .Need_Input}
	}

	value = u64(src[0] & 0x3f)

	for i in 1 ..< size {
		value = (value << 8) | u64(src[i])
	}

	return value, size, {}
}

// SETTINGS payload: identifier and value are QUIC varints (RFC 9114 section
// 7.2.4). HTTP/2 identifiers 0x2..0x5 are connection errors. Duplicates are
// connection errors. Unknown identifiers are preserved, not applied.

settings_scan :: proc(payload: []u8) -> (count: int, settings: [MAX_SETTINGS]Setting, error: Error) {
	rest := payload

	for len(rest) > 0 {
		if count >= MAX_SETTINGS {
			return 0, settings, connection_error(.H3_Excessive_Load)
		}

		id, id_n, id_error := varint_decode(rest)

		if id_error.kind == .Need_Input {
			return 0, settings, connection_error(.H3_Frame_Error)
		}

		if id_error.kind != .None {
			return 0, settings, id_error
		}

		rest = rest[id_n:]
		value, value_n, value_error := varint_decode(rest)

		if value_error.kind == .Need_Input {
			return 0, settings, connection_error(.H3_Frame_Error)
		}

		if value_error.kind != .None {
			return 0, settings, value_error
		}

		if setting_reserved(id) {
			return 0, settings, connection_error(.H3_Settings_Error)
		}

		for previous in settings[:count] {
			if previous.id == id {
				return 0, settings, connection_error(.H3_Settings_Error)
			}
		}

		if validation := setting_bounds(id, value); validation.kind != .None {
			return 0, settings, validation
		}

		settings[count] = Setting{id, value}
		count += 1
		rest = rest[value_n:]
	}

	return count, settings, {}
}

setting_bounds :: proc(id, value: u64) -> Error {
	switch id {
	case SETTING_ENABLE_CONNECT_PROTOCOL:
		if value > 1 {
			return connection_error(.H3_Settings_Error)
		}
	case SETTING_QPACK_MAX_TABLE_CAPACITY:
		// Peer's decoder ceiling, not a demand on this endpoint: the encoder
		// uses min(own capacity, this) and needs the advertised value only
		// to encode Required Insert Counts. It is kept in 32 bits.
		if value > u64(max(u32)) {
			return connection_error(.H3_Excessive_Load)
		}
	case SETTING_MAX_FIELD_SECTION_SIZE:
		// Peer's receive ceiling. nghttp3 advertises (1<<62)-1. Incoming
		// sections stay capped by limits.max_field_section_size.
		return {}
	case SETTING_QPACK_BLOCKED_STREAMS:
		// Peer's allowance for streams this endpoint may leave blocked. A
		// larger one than is ever used costs nothing (settings_apply clamps).
		return {}
	}

	return {}
}

// Reserved and duplicate identifiers are connection errors; seen holds the
// identifiers admitted so far (the first index entries).
setting_check :: proc(seen: ^[MAX_SETTINGS]u64, index: int, setting: Setting) -> Error {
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

settings_decode :: proc(payload: []u8, dst: []Setting) -> (int, Error) {
	count, settings, error := settings_scan(payload)

	if error.kind != .None {
		return 0, error
	}

	if len(dst) < count {
		return 0, {kind = .Destination_Undersized}
	}

	copy(dst[:count], settings[:count])

	return count, {}
}

settings_encode :: proc(dst: []u8, settings: []Setting) -> (int, Error) {
	if len(settings) > MAX_SETTINGS {
		return 0, connection_error(.H3_Excessive_Load)
	}

	seen: [MAX_SETTINGS]u64
	size := 0

	for setting, index in settings {
		if error := setting_check(&seen, index, setting); error.kind != .None {
			return 0, error
		}

		id_size, id_error := varint_size(setting.id)

		if id_error.kind != .None {
			return 0, id_error
		}

		value_size, value_error := varint_size(setting.value)

		if value_error.kind != .None {
			return 0, value_error
		}

		size += id_size + value_size
	}

	if len(dst) < size {
		return 0, {kind = .Destination_Undersized}
	}

	at := 0

	for setting in settings {
		wrote, id_error := varint_encode(dst[at:], setting.id)

		if id_error.kind != .None {
			return 0, id_error
		}

		at += wrote
		value_wrote, value_error := varint_encode(dst[at:], setting.value)

		if value_error.kind != .None {
			return 0, value_error
		}

		at += value_wrote
	}

	return at, {}
}

// Unknown identifiers stay ignored. Duplicate or reserved input is rejected
// again so a hand-built slice cannot bypass settings_decode.
settings_apply :: proc(settings: []Setting) -> (Peer_Settings, Error) {
	applied: Peer_Settings
	seen: [MAX_SETTINGS]u64

	if len(settings) > MAX_SETTINGS {
		return {}, connection_error(.H3_Excessive_Load)
	}

	for setting, index in settings {
		if error := setting_check(&seen, index, setting); error.kind != .None {
			return {}, error
		}

		switch setting.id {
		case SETTING_ENABLE_CONNECT_PROTOCOL:
			applied.enable_connect_protocol = setting.value == 1
		case SETTING_QPACK_MAX_TABLE_CAPACITY:
			applied.qpack_max_table = u32(setting.value)
		case SETTING_MAX_FIELD_SECTION_SIZE:
			applied.max_field_section = setting.value
		case SETTING_QPACK_BLOCKED_STREAMS:
			applied.qpack_blocked_streams = u32(min(setting.value, u64(MAX_BLOCKED_STREAMS)))
		}
	}

	return applied, {}
}

// HTTP field-section checks on top of one QPACK block, RFC 9114 sections 4.2
// and 10.6. QPACK success followed by H3_MESSAGE_ERROR still reports the
// block's consumed count and whether a Section Acknowledgement is required.
// The error is stream-scoped. src is never modified.

token_byte :: proc(value: u8) -> bool {
	switch value {
	case '0' ..= '9', 'a' ..= 'z', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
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
		if !is_digit(digit) {
			return false
		}

		number = number * 10 + int(digit - '0')
	}

	return number >= 100 && number <= 599
}

section_check :: proc(fields: []Field, kind: Section_Kind, extended_connect_allowed: bool = false) -> Error {
	method, scheme, path, authority, status, protocol := 0, 0, 0, 0, 0, 0
	method_value, path_value: string
	regular := false

	for field in fields {
		if len(field.name) == 0 {
			return stream_error(.H3_Message_Error)
		}

		for value_byte in transmute([]u8)field.value {
			if value_byte == 0 || value_byte == '\r' || value_byte == '\n' {
				return stream_error(.H3_Message_Error)
			}
		}

		if field.name[0] == ':' {
			if regular || len(field.name) < 2 || !token_string(field.name[1:]) {
				return stream_error(.H3_Message_Error)
			}

			switch field.name {
			case ":protocol":
				protocol += 1

				if !extended_connect_allowed || len(field.value) == 0 {
					return stream_error(.H3_Message_Error)
				}

				for value_byte in transmute([]u8)field.value {
					if value_byte > 127 || !(token_byte(value_byte) || (value_byte >= 'A' && value_byte <= 'Z')) {
						return stream_error(.H3_Message_Error)
					}
				}
			case ":method":
				method += 1
				method_value = field.value
			case ":scheme":
				scheme += 1
			case ":path":
				path += 1
				path_value = field.value
			case ":authority":
				authority += 1
			case ":status":
				status += 1

				if !status_value(field.value) {
					return stream_error(.H3_Message_Error)
				}

			case:
				return stream_error(.H3_Message_Error)
			}

			continue
		}

		if !token_string(field.name) {
			return stream_error(.H3_Message_Error)
		}

		regular = true

		switch field.name {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
			return stream_error(.H3_Message_Error)
		case "te":
			if field.value != "trailers" {
				return stream_error(.H3_Message_Error)
			}
		}
	}

	switch kind {
	case .Request:
		if method != 1 || status != 0 {
			return stream_error(.H3_Message_Error)
		}

		if protocol != 0 {
			if protocol != 1 ||
			   method_value != "CONNECT" ||
			   authority != 1 ||
			   scheme != 1 ||
			   path != 1 ||
			   len(path_value) == 0 ||
			   path_value[0] != '/' {
				return stream_error(.H3_Message_Error)
			}

			return {}
		}

		if method_value == "CONNECT" {
			if authority != 1 || scheme != 0 || path != 0 {
				return stream_error(.H3_Message_Error)
			}

			return {}
		}

		if scheme != 1 || path != 1 || authority > 1 {
			return stream_error(.H3_Message_Error)
		}

		if path_value == "*" {
			if method_value != "OPTIONS" {
				return stream_error(.H3_Message_Error)
			}

			return {}
		}

		if len(path_value) == 0 || path_value[0] != '/' {
			return stream_error(.H3_Message_Error)
		}
	case .Response:
		if protocol != 0 || status != 1 || method != 0 || scheme != 0 || path != 0 || authority != 0 {
			return stream_error(.H3_Message_Error)
		}
	case .Trailer:
		if protocol != 0 || method != 0 || scheme != 0 || path != 0 || authority != 0 || status != 0 {
			return stream_error(.H3_Message_Error)
		}
	}

	return {}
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
) {
	if error := section_check(fields, kind, extended_connect_allowed); error.kind != .None {
		return 0, error
	}
	return block_encode(enc, stream_id, dst, fields)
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
) {
	count, stored, consumed, acknowledge, error = block_decode(dec, stream_id, src, fields, storage, complete)
	if error.kind != .None {
		return 0, 0, 0, false, error
	}
	if checked := section_check(fields[:count], kind, extended_connect_allowed); checked.kind != .None {
		return count, stored, consumed, acknowledge, checked
	}
	return
}

// Trailer fields cannot redefine framing, routing, authentication or the
// interpretation of a body already delivered to the application.
trailers_check :: proc(fields: []Field) -> Error {
	if len(fields) > 32 {
		return stream_error(.H3_Message_Error)
	}

	total := 0

	for field in fields {
		if len(field.name) > 4096 - total {
			return stream_error(.H3_Message_Error)
		}

		total += len(field.name)

		if len(field.value) > 4096 - total {
			return stream_error(.H3_Message_Error)
		}

		total += len(field.value)
	}

	if checked := section_check(fields, .Trailer); checked.kind != .None {
		return checked
	}

	for field in fields {
		switch field.name {
		case "content-length",
		     "transfer-encoding",
		     "host",
		     "trailer",
		     "te",
		     "content-type",
		     "content-encoding",
		     "content-range",
		     "authorization",
		     "proxy-authorization",
		     "www-authenticate",
		     "proxy-authenticate",
		     "cache-control",
		     "max-forwards",
		     "set-cookie":
			return stream_error(.H3_Message_Error)
		}
	}

	return {}
}

client_result_trailer :: proc(result: ^Client_Result, index: int) -> (Field, bool) {
	if result == nil || index < 0 || index >= result.trailer_count {
		return {}, false
	}

	h := result.trailer_offsets[index]

	return {
			name = string(result.trailer_storage[h.name:h.name + h.length_name]),
			value = string(result.trailer_storage[h.value:h.value + h.length_value]),
		},
		true
}

client_save_trailer :: proc(c: ^Client, field: Field) -> bool {
	if c.trailer_count == len(c.trailer_offsets) ||
	   len(field.name) + len(field.value) > len(c.trailer_storage) - c.trailer_bytes {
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

		if error.kind == .Destination_Undersized {
			continue
		}

		if error.kind != .None {
			return client_fail(c, .Protocol, "section cancellation")
		}

		stream.cancel_pending = false
	}

	return true
}

// Message failures retire only this exchange; other tunnels retain their owner.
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

	// Nothing of the request was written or encoded: its stream does not
	// exist for either transport. It is not reset (the server would answer a
	// reset for a stream this side never opened); its ID and slot are given
	// back as if the request had never begun.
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

	// A request that was sent whole is cancelled by asking the server to stop:
	// resetting a direction that has already ended tells it nothing.
	finished := stream.id != c.want_id || c.request_fin

	// The exchange is over: nothing more of its request is written to the
	// stream this resets, which the transport would refuse.
	if stream.id == c.want_id {
		c.request_fin = true
	}

	// While the request is still being sent, the reset alone ends it, and the
	// server is asked to stop only once it has sent on the stream. Before
	// that it may not have seen the stream at all (this very reset can drop
	// the octets that would open it), and a STOP_SENDING for a stream it does
	// not know could be taken for a stream-state error of the connection.
	if c.adopted {
		_ = conn.reset_stream_with_error(&c.transport, stream.id, u64(code))

		// A direction the server reset needs no STOP_SENDING (RFC 9000
		// section 3.5).
		stopped := conn.receive_reset(&c.transport, stream.id)

		if !stopped && (finished || stream.n > 0 || stream.parsed > 0 || stream.frame_active || stream.message.headers > 0) {
			_ = conn.stop_sending_with_error(&c.transport, stream.id, u64(code))
		}
	}
	_ = client_cancel_sections(c)
}

live_message_error :: proc(s: ^Live, slot: ^In_Stream) -> bool {return live_stream_error(s, slot, .H3_Message_Error)}

live_stream_error :: proc(s: ^Live, slot: ^In_Stream, code: Error_Code) -> bool {
	if !live_stream_reset(s, slot, code) {
		return false
	}

	return live_cancel_request(s, slot)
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
) {
	if checked := trailers_check(fields); checked.kind != .None {
		return 0, checked
	}
	if prepared := qpack_prepare_fields(qpack, encoder, control, fields); prepared.kind != .None {
		return 0, prepared
	}
	block: [7000]u8
	n, encoded := headers_encode(encoder, id, block[:], fields, .Trailer)
	if encoded.kind != .None {
		return 0, encoded
	}
	return frame_encode(dst, FRAME_HEADERS, block[:n])
}

content_length_value :: proc(value: string) -> (length: i64, valid: bool) {
	if len(value) == 0 {
		return
	}

	for digit in transmute([]u8)value {
		if !is_digit(digit) || length > (max(i64) - 9) / 10 {
			return 0, false
		}

		length = length * 10 + i64(digit - '0')
	}

	return length, true
}

// Reset/STOP retention is owned by Core. Already-reset or sent-FIN state is
// idempotent; unexpected Core errors remain connection-fatal.
live_stream_reset :: proc(s: ^Live, slot: ^In_Stream, code: Error_Code) -> bool {
	if !s.adopted && !s.early_started {
		return true
	}

	reset := conn.reset_stream_with_error(&s.transport, slot.id, u64(code))
	stopped := conn.stop_sending_with_error(&s.transport, slot.id, u64(code))
	terminal := false
	stop_requested := false

	// A stream already reset, finished or asked to stop (a tunnel handler may
	// have done so with another code) is where this call wanted it.
	if reset == .Protocol || stopped == .Protocol {
		for buffer in s.transport.bufs {
			if buffer.used && buffer.id == slot.id {
				terminal = buffer.reset || buffer.fin_sent
				stop_requested = buffer.want_stop
				break
			}
		}
	}

	if (reset != .None && !terminal) || (stopped != .None && !stop_requested) {
		die(s, "stream cancellation")
		return false
	}

	return true
}

client_parse_response :: proc(c: ^Client, stream: ^Client_Stream) {
	if stream.discard {
		return
	}

	if !body_resume(c, stream) {
		return
	}

	for stream.parsed < stream.n {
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

		kind, length, header, he := normal_frame_header(stream.buf[stream.parsed:stream.n])

		if he.kind == .Need_Input {
			break
		}

		if he.kind != .None {
			client_fail(c, .Protocol, "frame header")
			return
		}

		// A field section that can never fit this client's stream buffer is
		// over a local limit: its exchange fails, like one with too many
		// fields, and not the connection.
		if kind == FRAME_HEADERS && length > u64(len(stream.buf) - header) {
			client_message_error(c, stream, "response header limit")
			return
		}

		if normal_incremental(kind) {
			trial := stream.message

			if e := stream_frame(&trial, .Server, kind); e.kind != .None {
				if e.scope == .Stream {
					client_message_error(c, stream, "response sequence")
					return
				}

				client_fail(c, .Protocol, "response sequence")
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

		frame, consumed, decoded := frame_decode(stream.buf[stream.parsed:stream.n], 16 * 1024)

		if decoded.kind == .Need_Input {
			break
		}

		if decoded.kind != .None {
			client_fail(c, .Protocol, "http frame")
			return
		}

		trial := stream.message

		if sequence := stream_frame(&trial, .Server, frame.type); sequence.kind != .None {
			if sequence.scope == .Stream {
				client_message_error(c, stream, "response sequence")
				return
			}

			client_fail(c, .Protocol, "response sequence")
			return
		}

		// This client never sends MAX_PUSH_ID, so every push ID is above the
		// limit: a promise is a connection error (RFC 9114 section 7.2.5).
		if frame.type == FRAME_PUSH_PROMISE {
			client_fail(c, .Protocol, "push promise")
			return
		}

		switch frame.type {
		case FRAME_HEADERS:
			if !qpack_out_room(&c.decoder_out, 16) {
				stream.qpack_waiting = true
				return
			}

			kind := Section_Kind.Response

			if c.have_status {
				kind = .Trailer
			}

			fields: [64]Field
			storage: [8192]u8
			count, _, _, ack, header_error := headers_decode(
				&c.dec,
				stream.id,
				frame.payload,
				fields[:],
				storage[:],
				kind,
				true,
			)

			if header_error.kind == .Blocked {
				stream.qpack_waiting = true
				c.qpack.stats.blocked_sections += 1
				return
			}

			if ack {
				if feedback := qpack_ack_section(&c.qpack, &c.decoder_out, stream.id); feedback.kind != .None {
					client_fail(c, .Protocol, "section ack")
					return
				}
			}

			if header_error.kind != .None {
				if header_error.scope == .Stream {
					client_message_error(c, stream, "response fields")
				} else if header_error.kind == .Destination_Undersized || header_error.kind == .Limit_Exceeded {
					// More fields or octets than this client holds for one
					// response. The section is well formed and decoding it
					// changed no shared state: only this exchange fails.
					client_message_error(c, stream, "response header limit")
				} else {
					client_fail(c, .Protocol, "response compression")
				}

				return
			}

			stream.qpack_waiting = false

			if kind == .Trailer {
				if checked := trailers_check(fields[:count]); checked.kind != .None {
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

				if status >= 200 {
					c.status = status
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
	}

	if !stream.fin || stream.qpack_waiting {
		return
	}

	// A stream that ends cleanly inside a frame carries a truncated frame: a
	// connection error of type H3_FRAME_ERROR (RFC 9114 section 7.1).
	if stream.frame_active || stream.parsed != stream.n {
		client_fail(c, .Protocol, "truncated frame")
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

		parsed, valid := content_length_value(string(c.header_storage[h.value:h.value + h.length_value]))

		if !valid || length >= 0 && length != parsed {
			client_message_error(c, stream, "response content length")
			return
		}

		length = parsed
	}

	if length >= 0 && http.response_body_allowed(c.status, c.request.method) && u64(length) != c.received_bytes {
		client_message_error(c, stream, "response length mismatch")
		return
	}

	if !body_finish(c, stream) {
		return
	}

	c.response_ready = true
}

// Stream classification only. Bytes still arrive on a QUIC stream owned by
// the transport (OKAMI-99). A bidirectional request has two directions; keep
// one Stream value per direction.

Stream_Class :: enum u8 {
	Request,
	Control,
	Push,
	Encoder,
	Decoder,
	Grease,
}

Stream :: struct {
	class:         Stream_Class,
	settings_seen: bool,
	headers:       int,
	final_headers: bool,
	body:          bool,
	trailers:      bool,
	tunnel:        bool,
	informational: int,
}

// One control stream, one QPACK encoder stream and one QPACK decoder stream.
// A second instance is H3_STREAM_CREATION_ERROR. Push and grease are not
// counted here. Closure of a critical stream is a QUIC FIN the caller maps
// to H3_CLOSED_CRITICAL_STREAM; this codec never observes FIN.
Endpoint_Streams :: struct {
	control, encoder, decoder: bool,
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

// Control, encoder and decoder consume only the type varint. Push also
// consumes the Push ID. Grease consumes the type; the caller discards the
// rest of that stream without framing it.
uni_preamble :: proc(src: []u8) -> (class: Stream_Class, id: u64, consumed: int, error: Error) {
	type, type_n, type_error := varint_decode(src)

	if type_error.kind != .None {
		return {}, 0, 0, type_error
	}

	class = uni_class(type)

	if class != .Push {
		return class, 0, type_n, {}
	}

	push_id, id_n, id_error := varint_decode(src[type_n:])

	if id_error.kind != .None {
		return {}, 0, 0, id_error
	}

	return class, push_id, type_n + id_n, {}
}

uni_accept :: proc(state: ^Endpoint_Streams, class: Stream_Class) -> Error {
	if state == nil {
		return {kind = .Invalid_Config}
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
		return {}
	}

	return {}
}

// On error, stream is unchanged. Unknown frame types are ignored. Reserved
// HTTP/2 types are H3_FRAME_UNEXPECTED. tunnel, once set by the caller after
// CONNECT completes, admits only DATA and unknown frames.
stream_frame :: proc(stream: ^Stream, sender: Role, frame_type: u64) -> Error {
	if stream == nil || (sender != .Client && sender != .Server) {
		return {kind = .Invalid_Config}
	}

	if frame_reserved(frame_type) {
		return connection_error(.H3_Frame_Unexpected)
	}

	switch stream.class {
	case .Encoder, .Decoder, .Grease:
		return {kind = .Invalid_Input}
	case .Control:
		return control_frame(stream, sender, frame_type)
	case .Request:
		return message_frame(stream, sender, frame_type, true)
	case .Push:
		return message_frame(stream, sender, frame_type, false)
	}

	return {kind = .Invalid_Input}
}

control_frame :: proc(stream: ^Stream, sender: Role, frame_type: u64) -> Error {
	if !stream.settings_seen {
		if frame_type != FRAME_SETTINGS {
			return connection_error(.H3_Missing_Settings)
		}

		stream.settings_seen = true
		return {}
	}

	switch frame_type {
	case FRAME_SETTINGS, FRAME_DATA, FRAME_HEADERS, FRAME_PUSH_PROMISE:
		return connection_error(.H3_Frame_Unexpected)
	case FRAME_CANCEL_PUSH:
		// No push exists on these connections: the server promises none and
		// the client allows none (it never sends MAX_PUSH_ID). Any push ID
		// named here is therefore unknown or above the limit, which is
		// H3_ID_ERROR for either receiver (RFC 9114 section 7.2.3).
		return connection_error(.H3_Id_Error)
	case FRAME_GOAWAY:
		return {}
	case FRAME_MAX_PUSH_ID:
		if sender != .Client {
			return connection_error(.H3_Frame_Unexpected)
		}

		return {}
	}

	return {}
}

message_frame :: proc(stream: ^Stream, sender: Role, frame_type: u64, allow_push: bool) -> Error {
	switch frame_type {
	case FRAME_SETTINGS, FRAME_GOAWAY, FRAME_CANCEL_PUSH, FRAME_MAX_PUSH_ID:
		return connection_error(.H3_Frame_Unexpected)
	case FRAME_PUSH_PROMISE:
		if !allow_push || sender != .Server {
			return connection_error(.H3_Frame_Unexpected)
		}

		return {}
	case FRAME_DATA:
		return data_frame(stream)
	case FRAME_HEADERS:
		return headers_frame(stream)
	}

	return {}
}

data_frame :: proc(stream: ^Stream) -> Error {
	if stream.trailers || stream.headers == 0 {
		return connection_error(.H3_Frame_Unexpected)
	}

	stream.body = true

	return {}
}

headers_frame :: proc(stream: ^Stream) -> Error {
	if stream.tunnel || stream.trailers {
		return connection_error(.H3_Frame_Unexpected)
	}

	if stream.body || stream.final_headers {
		stream.trailers = true
		return {}
	}

	// More interim responses than this endpoint follows for one request: a
	// bound of its own, so that message fails and not the connection.
	if stream.headers >= MAX_INFORMATIONAL {
		return {kind = .Limit_Exceeded, scope = .Stream, code = .H3_Excessive_Load}
	}

	stream.headers += 1

	if stream.headers > 1 {
		stream.informational += 1
	}

	return {}
}
