package http2

import "core:bytes"
import "core:mem"
import "shared:async/budget"
import "shared:async/http/hpack"

// Pure RFC9113 envelope decoding. Caller checks error before status. Nothing is
// allocated or retained; incomplete input consumes0, a complete header consumes9.
frame_header_decode :: proc(src: []u8, max_frame_size: u32) -> (Frame_Header, Decode_Result) {
	if max_frame_size < INITIAL_MAX_FRAME_SIZE || max_frame_size > MAX_FRAME_SIZE {
		return {}, { error = HTTP2_Error.Invalid_Config }
	}

	if len(src) < FRAME_HEADER_SIZE {
		return {}, { status = .Need_Input }
	}

	header := Frame_Header {
		length    = u32(src[0]) << 16 | u32(src[1]) << 8 | u32(src[2]),
		kind      = Frame_Type(src[3]),
		flags     = src[4],
		stream_id = frame_u32(src, 5) & MAX_STREAM_ID,
	}

	if header.length > max_frame_size {
		return {}, { error = .Frame_Size_Error, scope = .Connection }
	}

	if error, scope := frame_header_rules(header); error != nil {
		return {}, { error = error, scope = scope }
	}

	return header, { consumed = FRAME_HEADER_SIZE }
}

// Writes only after every validation succeeds. Preserves raw flags, including
// extension bits; typed frame encoders emit only their defined flags. The input
// header is a value, and all output bytes are staged before touching dst.
frame_header_encode :: proc(dst: []u8, header: Frame_Header) -> (written: int, error: Error) {
	if header.length > MAX_FRAME_SIZE || header.stream_id > MAX_STREAM_ID {
		return 0, .Invalid_Input
	}

	if validation, _ := frame_header_rules(header); validation != nil {
		return 0, .Invalid_Input
	}

	if len(dst) < FRAME_HEADER_SIZE {
		return 0, .Destination_Undersized
	}

	wire: [FRAME_HEADER_SIZE]u8
	wire[0], wire[1], wire[2] = u8(header.length >> 16), u8(header.length >> 8), u8(header.length)
	wire[3], wire[4] = u8(header.kind), header.flags
	frame_put_u32(wire[:], 5, header.stream_id)
	copy(dst, wire[:])

	return FRAME_HEADER_SIZE, {}
}

// A ready view borrows only the first complete frame, never subsequent bytes.
// Frame-specific payload shape is checked; stream/role/continuation/SETTINGS
// application and unknown-frame discard belong to the connection engine.
frame_decode :: proc(src: []u8, max_frame_size: u32) -> (Frame_View, Decode_Result) {
	header, result := frame_header_decode(src, max_frame_size)

	if result.error != nil || result.status == .Need_Input {
		return {}, result
	}

	size := FRAME_HEADER_SIZE + int(header.length)

	if len(src) < size {
		return {}, { status = .Need_Input }
	}

	view := Frame_View {
		header  = header,
		payload = src[FRAME_HEADER_SIZE:size],
	}

	if error, scope := frame_payload_validate(view); error != nil {
		return {}, { error = error, scope = scope }
	}

	return view, { consumed = size }
}

frame_protocol_error :: proc(
	code: Error_Code,
	scope: Error_Scope = .Connection,
) -> (Error, Error_Scope) {
	return code, scope
}

// Only universal header constraints. Unknown types/unused flags are preserved.
// A connection engine supplies all stateful or sender-role interpretation.
frame_header_rules :: proc(header: Frame_Header) -> (Error, Error_Scope) {
	length := header.length
	#partial switch header.kind {
	case .Data, .Headers, .Priority, .Rst_Stream, .Push_Promise, .Continuation:
		if header.stream_id == 0 {
			return frame_protocol_error(.Protocol_Error)
		}
	case .Settings, .Ping, .Goaway:
		if header.stream_id != 0 {
			return frame_protocol_error(.Protocol_Error)
		}
	}

	minimum: u32
	#partial switch header.kind {
	case .Data:
		if header.flags & FLAG_PADDED != 0 {
			minimum = 1
		}
	case .Headers:
		if header.flags & FLAG_PADDED != 0 {
			minimum += 1
		}

		if header.flags & FLAG_PRIORITY != 0 {
			minimum += 5
		}
	case .Priority:
		if length != 5 {
			return frame_protocol_error(.Frame_Size_Error, .Stream)
		}
	case .Rst_Stream:
		if length != 4 {
			return frame_protocol_error(.Frame_Size_Error)
		}
	case .Settings:
		if length % 6 != 0 || header.flags & FLAG_ACK != 0 && length != 0 {
			return frame_protocol_error(.Frame_Size_Error)
		}
	case .Push_Promise:
		minimum = 4
		if header.flags & FLAG_PADDED != 0 {
			minimum += 1
		}
	case .Ping:
		if length != 8 {
			return frame_protocol_error(.Frame_Size_Error)
		}
	case .Goaway:
		minimum = 8
	case .Window_Update:
		if length != 4 {
			return frame_protocol_error(.Frame_Size_Error)
		}
	}

	if length < minimum {
		return frame_protocol_error(.Frame_Size_Error)
	}

	return {}, .Local
}

frame_payload_input :: proc(view: Frame_View, expected: Frame_Type) -> (Error, Error_Scope) {
	if view.header.kind != expected { return .Invalid_Input, .Local }
	if view.header.stream_id > MAX_STREAM_ID { return .Invalid_Input, .Local }
	if view.header.length > MAX_FRAME_SIZE { return .Invalid_Input, .Local }
	if int(view.header.length) != len(view.payload) { return .Invalid_Input, .Local }

	return frame_header_rules(view.header)
}

frame_u16 :: proc(src: []u8, at: int) -> u16 {
	return u16(src[at]) << 8 | u16(src[at + 1])
}

frame_u32 :: proc(src: []u8, at: int) -> u32 {
	return u32(src[at]) << 24 | u32(src[at + 1]) << 16 | u32(src[at + 2]) << 8 | u32(src[at + 3])
}

frame_put_u16 :: proc(dst: []u8, at: int, value: u16) {
	dst[at], dst[at + 1] = u8(value >> 8), u8(value)
}

frame_put_u32 :: proc(dst: []u8, at: int, value: u32) {
	dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = u8(
		value >> 24,
	), u8(value >> 16), u8(value >> 8), u8(value)
}

// All slices borrow the complete input frame; no owner or allocation is created.
// Each decoder returns, after its Error, whom a peer's malformed frame ends:
// the connection, or the stream for a PRIORITY of the wrong size and a
// WINDOW_UPDATE of zero on a stream (RFC 9113 sections 6.3 and 6.9).
// Nil padding omits PadLength; explicit0 preserves PADDED with zero padding.
Data_Payload :: struct {
	data:       []u8,
	flow_bytes: u32,
	padding:    Maybe(u8),
	end_stream: bool,
}

Priority_Payload :: struct {
	dependency: u32,
	exclusive:  bool,
	weight:     u8,
} 	// raw wire weight
Headers_Payload :: struct {
	fragment:                []u8,
	priority:                Maybe(Priority_Payload),
	padding:                 Maybe(u8),
	end_stream, end_headers: bool,
}

Rst_Stream_Payload :: struct {
	code: Error_Code,
}

Settings_Payload :: struct {
	wire: []u8,
	ack:  bool,
}

Push_Promise_Payload :: struct {
	promised_stream_id: u32,
	fragment:           []u8,
	padding:            Maybe(u8),
	end_headers:        bool,
}

Ping_Payload :: struct {
	opaque: [8]u8,
	ack:    bool,
}

// Debug is untrusted opaque peer data; no error/diagnostic automatically logs it.
Goaway_Payload :: struct {
	last_stream_id: u32,
	code:           Error_Code,
	debug:          []u8,
}

Window_Update_Payload :: struct {
	increment: u32,
}

Continuation_Payload :: struct {
	fragment:    []u8,
	end_headers: bool,
}

data_payload_decode :: proc(frame: Frame_View) -> (Data_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Data); error != nil {
		return {}, error, scope
	}

	data, padding, error, scope := frame_unpad(frame)

	if error != nil {
		return {}, error, scope
	}

	return {
		data = data,
		padding = padding,
		flow_bytes = frame.header.length,
		end_stream = frame.header.flags & FLAG_END_STREAM != 0,
	}, {}, .Local
}

headers_payload_decode :: proc(frame: Frame_View) -> (Headers_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Headers); error != nil {
		return {}, error, scope
	}

	data, padding, error, scope := frame_unpad(frame)

	if error != nil {
		return {}, error, scope
	}

	priority: Maybe(Priority_Payload)

	if frame.header.flags & FLAG_PRIORITY != 0 {
		if len(data) < 5 {
			// Padding that takes the room of the priority fields is
			// PROTOCOL_ERROR (RFC 9113 section 6.2); a frame too short
			// without it is a size error.
			if pad, padded := padding.?; padded && len(data) + int(pad) >= 5 {
				return {}, frame_protocol_error(.Protocol_Error)
			}

			return {}, frame_protocol_error(.Frame_Size_Error)
		}

		priority = frame_priority_read(data)
		data = data[5:]
	}

	return {
		fragment = data,
		priority = priority,
		padding = padding,
		end_stream = frame.header.flags & FLAG_END_STREAM != 0,
		end_headers = frame.header.flags & FLAG_END_HEADERS != 0,
	}, {}, .Local
}

priority_payload_decode :: proc(frame: Frame_View) -> (Priority_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Priority); error != nil {
		return {}, error, scope
	}

	return frame_priority_read(frame.payload), {}, .Local
}

rst_stream_payload_decode :: proc(frame: Frame_View) -> (Rst_Stream_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Rst_Stream); error != nil {
		return {}, error, scope
	}

	return { code = Error_Code(frame_u32(frame.payload, 0)) }, {}, .Local
}

settings_payload_decode :: proc(frame: Frame_View) -> (Settings_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Settings); error != nil {
		return {}, error, scope
	}

	return { wire = frame.payload, ack = frame.header.flags & FLAG_ACK != 0 }, {}, .Local
}

settings_count :: proc(settings: Settings_Payload) -> int {
	if settings.ack || len(settings.wire) % 6 != 0 || len(settings.wire) > int(MAX_FRAME_SIZE) {
		return 0
	}

	return len(settings.wire) / 6
}

settings_at :: proc(settings: Settings_Payload, index: int) -> (Setting, bool) {
	if index < 0 || index >= settings_count(settings) {
		return {}, false
	}

	at := index * 6

	return {
		id = Setting_ID(frame_u16(settings.wire, at)),
		value = frame_u32(settings.wire, at + 2),
	}, true
}

push_promise_payload_decode :: proc(
	frame: Frame_View,
) -> (Push_Promise_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Push_Promise); error != nil {
		return {}, error, scope
	}

	data, padding, error, scope := frame_unpad(frame)

	if error != nil {
		return {}, error, scope
	}

	if len(data) < 4 {
		// Padding that takes the room of the promised stream ID is
		// PROTOCOL_ERROR (RFC 9113 section 6.6); a frame too short without
		// it is a size error.
		if pad, padded := padding.?; padded && len(data) + int(pad) >= 4 {
			return {}, frame_protocol_error(.Protocol_Error)
		}

		return {}, frame_protocol_error(.Frame_Size_Error)
	}

	promised := frame_u32(data, 0) & MAX_STREAM_ID

	if promised == 0 {
		return {}, frame_protocol_error(.Protocol_Error)
	}

	return {
		promised_stream_id = promised,
		fragment = data[4:],
		padding = padding,
		end_headers = frame.header.flags & FLAG_END_HEADERS != 0,
	}, {}, .Local
}

ping_payload_decode :: proc(frame: Frame_View) -> (Ping_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Ping); error != nil {
		return {}, error, scope
	}

	result := Ping_Payload {
		ack = frame.header.flags & FLAG_ACK != 0,
	}

	copy(result.opaque[:], frame.payload)

	return result, {}, .Local
}

goaway_payload_decode :: proc(frame: Frame_View) -> (Goaway_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Goaway); error != nil {
		return {}, error, scope
	}

	return {
		last_stream_id = frame_u32(frame.payload, 0) & MAX_STREAM_ID,
		code = Error_Code(frame_u32(frame.payload, 4)),
		debug = frame.payload[8:],
	}, {}, .Local
}

window_update_payload_decode :: proc(
	frame: Frame_View,
) -> (Window_Update_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Window_Update); error != nil {
		return {}, error, scope
	}

	increment := frame_u32(frame.payload, 0) & MAX_STREAM_ID

	if increment == 0 {
		scope: Error_Scope = .Connection
		if frame.header.stream_id != 0 {
			scope = .Stream
		}

		return {}, frame_protocol_error(.Protocol_Error, scope)
	}

	return { increment = increment }, {}, .Local
}

continuation_payload_decode :: proc(
	frame: Frame_View,
) -> (Continuation_Payload, Error, Error_Scope) {
	if error, scope := frame_payload_input(frame, .Continuation); error != nil {
		return {}, error, scope
	}

	return {
		fragment = frame.payload,
		end_headers = frame.header.flags & FLAG_END_HEADERS != 0,
	}, {}, .Local
}

// flow_bytes is a decoder observation: encode recomputes cost from actual bytes.
data_frame_encode :: proc(dst: []u8, stream_id: u32, value: Data_Payload) -> (int, Error) {
	prefix: [1]u8
	used, flags := 0, u8(0)

	if value.end_stream {
		flags |= FLAG_END_STREAM
	}

	if pad, present := value.padding.?; present {
		prefix[0], used = pad, 1
		flags |= FLAG_PADDED
	}

	pad, _ := value.padding.?

	return frame_encode_parts(
		dst,
		{ kind = .Data, flags = flags, stream_id = stream_id },
		prefix[:used],
		value.data,
		pad,
	)
}

headers_frame_encode :: proc(dst: []u8, stream_id: u32, value: Headers_Payload) -> (int, Error) {
	prefix: [6]u8
	used, flags := 0, u8(0)

	if value.end_stream {
		flags |= FLAG_END_STREAM
	}

	if value.end_headers {
		flags |= FLAG_END_HEADERS
	}

	if pad, present := value.padding.?; present {
		prefix[used] = pad
		used += 1
		flags |= FLAG_PADDED
	}

	if priority, present := value.priority.?; present {
		if priority.dependency > MAX_STREAM_ID {
			return 0, .Invalid_Input
		}

		frame_priority_write(prefix[used:][:5], priority)
		used += 5
		flags |= FLAG_PRIORITY
	}

	pad, _ := value.padding.?

	return frame_encode_parts(
		dst,
		{ kind = .Headers, flags = flags, stream_id = stream_id },
		prefix[:used],
		value.fragment,
		pad,
	)
}

priority_frame_encode :: proc(dst: []u8, stream_id: u32, value: Priority_Payload) -> (int, Error) {
	if value.dependency > MAX_STREAM_ID {
		return 0, .Invalid_Input
	}

	prefix: [5]u8
	frame_priority_write(prefix[:], value)

	return frame_encode_parts(dst, { kind = .Priority, stream_id = stream_id }, prefix[:], nil, 0)
}

rst_stream_frame_encode :: proc(
	dst: []u8,
	stream_id: u32,
	value: Rst_Stream_Payload,
) -> (int, Error) {
	prefix: [4]u8
	frame_put_u32(prefix[:], 0, u32(value.code))

	return frame_encode_parts(dst, { kind = .Rst_Stream, stream_id = stream_id }, prefix[:], nil, 0)
}

settings_frame_encode :: proc(dst: []u8, entries: []Setting, ack: bool = false) -> (int, Error) {
	if ack && len(entries) != 0 {
		return 0, .Invalid_Input
	}

	if len(entries) > int(MAX_FRAME_SIZE) / 6 {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	needed := FRAME_HEADER_SIZE + len(entries) * 6

	if len(dst) < needed {
		return 0, .Destination_Undersized
	}

	if len(entries) > 0 {
		source := (cast([^]u8)raw_data(entries))[:len(entries) * size_of(Setting)]

		if bytes.alias(dst[:needed], source) {
			return 0, .Overlapping_Buffers
		}
	}

	flags: u8
	if ack {
		flags = FLAG_ACK
	}

	header: [FRAME_HEADER_SIZE]u8
	_, error := frame_header_encode(
		header[:],
		{ length = u32(len(entries) * 6), kind = .Settings, flags = flags },
	)

	if error != nil {
		return 0, error
	}

	copy(dst, header[:])
	at := FRAME_HEADER_SIZE

	for entry in entries {
		frame_put_u16(dst, at, u16(entry.id))
		frame_put_u32(dst, at + 2, entry.value)
		at += 6
	}

	return needed, {}
}

push_promise_frame_encode :: proc(
	dst: []u8,
	stream_id: u32,
	value: Push_Promise_Payload,
) -> (int, Error) {
	if value.promised_stream_id == 0 || value.promised_stream_id > MAX_STREAM_ID {
		return 0, .Invalid_Input
	}

	prefix: [5]u8
	used, flags := 0, u8(0)

	if value.end_headers {
		flags |= FLAG_END_HEADERS
	}

	if pad, present := value.padding.?; present {
		prefix[used] = pad
		used += 1
		flags |= FLAG_PADDED
	}

	frame_put_u32(prefix[:], used, value.promised_stream_id)
	used += 4
	pad, _ := value.padding.?

	return frame_encode_parts(
		dst,
		{ kind = .Push_Promise, stream_id = stream_id, flags = flags },
		prefix[:used],
		value.fragment,
		pad,
	)
}

ping_frame_encode :: proc(dst: []u8, value: Ping_Payload) -> (int, Error) {
	prefix := value.opaque
	flags: u8
	if value.ack {
		flags = FLAG_ACK
	}

	return frame_encode_parts(dst, { kind = .Ping, flags = flags }, prefix[:], nil, 0)
}

goaway_frame_encode :: proc(dst: []u8, value: Goaway_Payload) -> (int, Error) {
	if value.last_stream_id > MAX_STREAM_ID {
		return 0, .Invalid_Input
	}

	prefix: [8]u8
	frame_put_u32(prefix[:], 0, value.last_stream_id)
	frame_put_u32(prefix[:], 4, u32(value.code))

	return frame_encode_parts(dst, { kind = .Goaway }, prefix[:], value.debug, 0)
}

window_update_frame_encode :: proc(
	dst: []u8,
	stream_id: u32,
	value: Window_Update_Payload,
) -> (int, Error) {
	if value.increment == 0 || value.increment > MAX_STREAM_ID {
		return 0, .Invalid_Input
	}

	prefix: [4]u8
	frame_put_u32(prefix[:], 0, value.increment)

	return frame_encode_parts(
		dst,
		{ kind = .Window_Update, stream_id = stream_id },
		prefix[:],
		nil,
		0,
	)
}

continuation_frame_encode :: proc(
	dst: []u8,
	stream_id: u32,
	value: Continuation_Payload,
) -> (int, Error) {
	flags: u8
	if value.end_headers {
		flags = FLAG_END_HEADERS
	}

	return frame_encode_parts(
		dst,
		{ kind = .Continuation, stream_id = stream_id, flags = flags },
		nil,
		value.fragment,
		0,
	)
}

frame_payload_validate :: proc(frame: Frame_View) -> (Error, Error_Scope) {
	#partial switch frame.header.kind {
	case .Data:
		_, error, scope := data_payload_decode(frame); return error, scope
	case .Headers:
		_, error, scope := headers_payload_decode(frame); return error, scope
	case .Priority:
		_, error, scope := priority_payload_decode(frame); return error, scope
	case .Rst_Stream:
		_, error, scope := rst_stream_payload_decode(frame); return error, scope
	case .Settings:
		_, error, scope := settings_payload_decode(frame); return error, scope
	case .Push_Promise:
		_, error, scope := push_promise_payload_decode(frame); return error, scope
	case .Ping:
		_, error, scope := ping_payload_decode(frame); return error, scope
	case .Goaway:
		_, error, scope := goaway_payload_decode(frame); return error, scope
	case .Window_Update:
		_, error, scope := window_update_payload_decode(frame); return error, scope
	case .Continuation:
		_, error, scope := continuation_payload_decode(frame); return error, scope
	}

	return {}, .Local
}

frame_unpad :: proc(frame: Frame_View) -> ([]u8, Maybe(u8), Error, Error_Scope) {
	if frame.header.flags & FLAG_PADDED == 0 {
		return frame.payload, nil, {}, .Local
	}

	// Header validation already required the PadLength octet.
	padding := frame.payload[0]

	if int(padding) >= len(frame.payload) {
		return nil, nil, frame_protocol_error(.Protocol_Error)
	}

	return frame.payload[1:len(frame.payload) - int(padding)], padding, {}, .Local
}

// The deprecated RFC 7540 priority fields. A dependency on the stream
// itself is read like any other: RFC 9113 keeps the fields only for
// interoperability (sections 5.3.2, 6.3) and dropped RFC 7540's rule that
// made it a stream error, so a self-dependency is no fault.
frame_priority_read :: proc(src: []u8) -> Priority_Payload {
	value := frame_u32(src, 0)

	return { dependency = value & MAX_STREAM_ID, exclusive = value >> 31 != 0, weight = src[4] }
}

frame_priority_write :: proc(dst: []u8, value: Priority_Payload) {
	dependency := value.dependency

	if value.exclusive {
		dependency |= 0x80000000
	}

	frame_put_u32(dst, 0, dependency)
	dst[4] = value.weight
}

// Prefix bytes are already staged locally. Full encoded output may not alias a
// borrowed source, even partially. Every failure preserves all caller bytes.
frame_encode_parts :: proc(
	dst: []u8,
	base: Frame_Header,
	prefix,
	body: []u8,
	padding: u8,
) -> (int, Error) {
	if len(prefix) > int(MAX_FRAME_SIZE) { return 0, HTTP2_Error.Limit_Exceeded }
	if len(body) > int(MAX_FRAME_SIZE) - len(prefix) { return 0, HTTP2_Error.Limit_Exceeded }

	if int(padding) > int(MAX_FRAME_SIZE) - len(prefix) - len(body) {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	header := base
	header.length = u32(len(prefix) + len(body) + int(padding))
	wire: [FRAME_HEADER_SIZE]u8
	_, error := frame_header_encode(wire[:], header)

	if error != nil {
		return 0, error
	}

	needed := FRAME_HEADER_SIZE + int(header.length)

	if len(dst) < needed {
		return 0, .Destination_Undersized
	}

	if bytes.alias(dst[:needed], prefix) || bytes.alias(dst[:needed], body) {
		return 0, .Overlapping_Buffers
	}

	copy(dst, wire[:])
	at := FRAME_HEADER_SIZE
	copy(dst[at:], prefix)
	at += len(prefix)
	copy(dst[at:], body)
	at += len(body)
	for &octet in dst[at:needed] {
		octet = 0
	}

	return needed, {}
}

Header_Block_Input :: struct {
	kind:                               Frame_Type,
	wire_stream_id:                     u32,
	stream:                             Stream_Handle,
	runtime:                            ^Stream_Runtime,
	promised_stream_id:                 u32,
	end_stream:                         bool,
	disposition:                        Stream_Disposition,
	refusal:                            Maybe(Error_Code),
	primary_lifetime, related_lifetime: ^Stream_Lifetime,
	related_stream:                     Stream_Handle,
}

Continuation_State :: struct {
	_active, _ready:                                                  bool,
	_input:                                                           Header_Block_Input,
	_owner:                                                           Headers_Owner,
	_section:                                                         ^hpack.Field_Section,
	_encoded:                                                         u64,
	_continuation_frames, _continuation_limit:                        u32,
	_summary:                                                         Header_Summary,
	_response:                                                        Message_State,
	_kind:                                                            Header_Kind,
	_validated, _message_committed, _headers_enqueued, _end_enqueued: bool,
	_failure:                                                         Maybe(Error_Code),
	// The decoder dropped the section for its size, within its copy
	// budget (continuation_fragment): _failure is Enhance_Your_Calm, unless
	// a server's request head turns it into an oversized Headers_Event.
	_oversized:                                                       bool,
}

Continuation_Result :: struct {
	consumed:  int,
	work_used: u32,
	status:    Status,
	reason:    Backpressure_Reason,
	error:     Error,
	scope:     Error_Scope,
}

// Called once for each completed frame header, before unknown-type skipping.
continuation_frame_gate :: proc(
	block: ^Continuation_State,
	header: Frame_Header,
) -> (Error, Error_Scope) {
	if block._active {
		if block._ready { return flow_peer_error(.Protocol_Error, 0) }
		if header.kind != .Continuation { return flow_peer_error(.Protocol_Error, 0) }

		if header.stream_id != block._input.wire_stream_id {
			return flow_peer_error(.Protocol_Error, 0)
		}

		if block._continuation_frames == block._continuation_limit {
			return flow_peer_error(.Enhance_Your_Calm, 0)
		}

		block._continuation_frames += 1
	} else if header.kind == .Continuation {
		return flow_peer_error(.Protocol_Error, 0)
	}

	return {}, .Local
}

continuation_begin :: proc(s: ^Connection_State, input: ^Header_Block_Input) -> Receive_Step {
	block := &s._inbound._block

	if input == nil || block._active || (input.kind != .Headers && input.kind != .Push_Promise) {
		return { status = .Ready, error = .Internal_Error, scope = .Connection }
	}

	owner, section, error := detached_pool_headers_acquire(s._pool, input.primary_lifetime)

	if error != nil {
		if error == HTTP2_Error.Limit_Exceeded {
			return { status = .Backpressure, reason = .Metadata }
		}

		return { status = .Ready, error = error }
	}

	if failure := hpack.decoder_begin(&s._decoder, section); failure != nil {
		lifecycle_defer_headers(s, &owner)
		step := Receive_Step {
			status = .Ready,
		}

		step.error, step.scope = continuation_hpack_error(failure)
		return step
	}

	selected := input^
	input^ = {}
	block^ = {
		_active             = true,
		_input              = selected,
		_owner              = owner,
		_section            = section,
		_continuation_limit = u32(s._config.limits.continuation_frames),
		_failure            = selected.refusal,
	}

	return { status = .Ready, work_used = 1 }
}

continuation_fragment :: proc(
	s: ^Connection_State,
	fragment: []u8,
	end_headers: bool,
	work: u32,
) -> Continuation_Result {
	block := &s._inbound._block

	if !block._active {
		return { status = .Ready, error = .Internal_Error, scope = .Connection }
	}

	if block._ready {
		return { status = .Ready }
	}

	if work == 0 {
		return { status = .Yield }
	}

	decoded := hpack.decoder_feed(&s._decoder, fragment, end_headers, work)
	block._encoded += u64(decoded.consumed)
	result := Continuation_Result {
		consumed  = decoded.consumed,
		work_used = decoded.work_used,
	}

	switch decoded.status {
	case .Need_Input:
		result.status = .Need_Input
	case .Yield:
		result.status = .Yield
	case .Ready:
		block._ready = true
		result.status = .Ready

		// A field section this endpoint will not hold fails its own stream:
		// the block was decoded and dropped, so the compression context is
		// still that of the peer (RFC 9113 section 10.5.1). It is one more
		// frame that opens nothing.
		if decoded.oversized {
			if receive_unproductive_spend(s) {
				result.error, result.scope = flow_peer_error(.Enhance_Your_Calm, 0)
				return result
			}

			if _, failed := block._failure.?; !failed && block._input.disposition == .Process {
				block._failure = Error_Code.Enhance_Your_Calm
				block._oversized = true
			}
		}
	case .Failed:
		result.status = .Ready
		result.error, result.scope = continuation_hpack_error(decoded.error)
	}

	return result
}

continuation_publish :: proc(s: ^Connection_State, work: u32) -> Receive_Step {
	block := &s._inbound._block

	if !block._active || !block._ready {
		return { status = .Ready, error = .Internal_Error, scope = .Connection }
	}

	result := Receive_Step {
		status = .Ready,
	}

	for block._active {
		if result.work_used == work {
			result.status = .Yield
			return result
		}

		if !block._validated {
			result.work_used += 1
			block._validated = true

			if block._oversized {
				if step := continuation_oversized_request(s); step.error != nil {
					result.error, result.scope = step.error, step.scope
					return result
				}

				if block._message_committed {
					continue
				}
			}

			if _, failed := block._failure.?; failed {
				continue
			}

			if block._input.disposition != .Process {
				continue
			}

			runtime := block._input.runtime

			if runtime == nil || runtime._handle != block._input.stream {
				result.error, result.scope = control_internal_error()
				return result
			}

			fields, decoded, ready := headers_owner_section(&block._owner)

			if !ready {
				result.error, result.scope = control_internal_error()
				return result
			}

			if block._input.kind == .Push_Promise {
				summary, response, error := promise_receive_validate(s, fields)

				if error != nil {
					if receive_unproductive_spend(s) {
						result.error, result.scope = flow_peer_error(.Enhance_Your_Calm, 0)
						return result
					}

					block._failure = Error_Code.Protocol_Error
					continue
				}

				block._summary = summary
				block._response = response
				block._kind = .Request
				continue
			}

			info, valid := stream_map_get(&s._streams, block._input.stream)

			if !valid {
				result.error, result.scope = control_internal_error()
				return result
			}

			// A reset while a field section was in flight cannot erase compression
			// effects or deliver a stale application message afterward.
			if info.state == .Closed {
				block._input.disposition = .Decode_And_Discard
				continue
			}

			message := runtime._receive_message
			block._kind = message.kind

			if message.phase == .Content {
				block._kind = .Trailers
			}

			summary, error := message_headers(
				&message,
				fields,
				block._input.end_stream,
				{
					max_fields = s._config.limits.header_fields,
					max_list_bytes = s._config.limits.header_list_bytes,
					extended_connect_enabled = s._config.role == .Server &&
					s._local_settings._advertised.enable_connect_protocol,
				},
				decoded,
			)

			if error != nil {
				// A malformed message fails its stream (RFC 9113 section
				// 8.1.1); any other error is this side's.
				// The block opens nothing, so it spends the unproductive
				// budget like a reset would: a peer cannot sidestep the
				// rapid-reset defence by sending malformed requests instead.
				if violation_scope(error, .Stream) == .Stream {
					if receive_unproductive_spend(s) {
						result.error, result.scope = flow_peer_error(.Enhance_Your_Calm, 0)
						return result
					}

					block._failure = Error_Code.Protocol_Error
					continue
				}

				result.error = error
				return result
			}

			if _, transition, transition_scope := stream_transition(
				info.state,
				.Receive_Headers,
				block._input.end_stream,
				info.close_reason,
				info.grace,
			); transition != nil {
				if transition_scope == .Connection {
					result.error, result.scope = transition, transition_scope
					return result
				}

				block._failure = Error_Code.Protocol_Error
				continue
			}

			outgoing := runtime._send_message

			if !outgoing.initialized && message.kind == .Request {
				outgoing, error = message_init(.Response, summary.method, .Send)

				if error != nil {
					result.error, result.scope = control_internal_error()
					return result
				}
			}

			if info.state == .Reserved_Remote {
				activation, failure := promise_activation_prepare(s, block._input.stream)

				if failure != nil {
					if failure == budget.Scope_Error.Closed {
						// The scope closed: a local cause that ends the
						// connection without blaming the peer (GOAWAY
						// NO_ERROR).
						result.error, result.scope = failure, .Connection
						return result
					}

					block._failure = Error_Code.Refused_Stream
					continue
				}

				promise_activation_commit(s, block._input.stream, &activation)
			}

			_, transition, _ := stream_map_step(
				&s._streams,
				block._input.stream,
				.Receive_Headers,
				block._input.end_stream,
			)
			assert(transition == nil)
			runtime._receive_message = message
			runtime._send_message = outgoing
			block._summary = summary
			block._message_committed = true
			id := block._input.stream.stream_id

			if (id & 1 == 1) != (s._config.role == .Client) {
				s._inbound._last_processed_remote = max(s._inbound._last_processed_remote, id)
			}

			continue
		}

		if code, failed := block._failure.?; failed {
			id := block._input.wire_stream_id

			if block._input.promised_stream_id != 0 {
				id = block._input.promised_stream_id
			}

			step := receive_stream_failure(s, block._input.stream, id, code)
			result.work_used += step.work_used

			if step.error != nil || step.status == .Backpressure || step.status == .Yield {
				result.status = step.status
				result.reason = step.reason
				result.error, result.scope = step.error, step.scope
				return result
			}

			continuation_finish(s)
			return result
		}

		// A publish that waited for room in the event queue may find its
		// stream reset in the meantime. Nothing of a message follows the
		// stream's Reset_Event: what is not yet published is dropped.
		if info, found := stream_map_get(&s._streams, block._input.stream);
		   found && info.state == .Closed && info.close_reason != .End_Stream {
			handle := block._input.stream
			result.work_used += 1
			continuation_finish(s)
			lifecycle_stream_close_pending(s, handle)
			return result
		}

		if block._input.disposition != .Process {
			result.work_used += 1
			continuation_finish(s)
			return result
		}

		if block._input.kind == .Push_Promise {
			step := promise_receive_publish(
				s,
				&block._input,
				block._summary,
				block._response,
				&block._owner,
			)
			result.work_used += step.work_used
			result.status = step.status
			result.reason = step.reason
			result.error, result.scope = step.error, step.scope
			result.stop_input = step.stop_input

			if step.error != nil || step.status == .Backpressure || step.status == .Yield {
				return result
			}

			continuation_finish(s)
			return result
		}

		if !block._headers_enqueued {
			result.work_used += 1
			error := events_enqueue_headers(
				&s._events,
				Headers_Event {
					stream = block._input.stream,
					wire_stream_id = block._input.wire_stream_id,
					kind = block._kind,
					summary = block._summary,
					end_stream = block._input.end_stream,
					oversized = block._oversized,
				},
				&block._owner,
			)

			if error != nil {
				if error == HTTP2_Error.Limit_Exceeded {
					result.status = .Backpressure
					result.reason = .Events
				} else {
					result.error, result.scope = control_internal_error()
				}

				return result
			}

			block._headers_enqueued = true
			continue
		}

		if block._input.end_stream && !block._end_enqueued {
			result.work_used += 1
			error := events_enqueue(
				&s._events,
				Stream_End_Event{
					stream = block._input.stream,
					wire_stream_id = block._input.wire_stream_id,
				},
				block._input.primary_lifetime,
			)

			if error != nil {
				result.status = .Backpressure
				result.reason = .Events
				return result
			}

			block._end_enqueued = true
			continue
		}

		result.work_used += 1
		continuation_finish(s)
	}

	return result
}

// A server's request head that the decoder dropped for its size, within its
// copy budget (the compression context is intact), becomes a Headers_Event
// with oversized set and no fields instead of a reset: the stream opens as
// any request's does, so the server can answer 431 (RFC 9113 section
// 10.5.1, RFC 6585 section 5). Its body, if any, has no declared length.
// A request's trailer section dropped the same way, ending the stream as
// trailers must, becomes an oversized Headers_Event of kind Trailers with
// no fields: the stream is half-closed and the server answers 431 when its
// response head has not left, or resets the stream itself. Responses,
// promises and trailers without END_STREAM keep the reset with
// ENHANCE_YOUR_CALM; so does a stream the peer may not open (the failure
// stays). The unproductive budget was already spent (continuation_fragment).
continuation_oversized_request :: proc(s: ^Connection_State) -> Receive_Step {
	block := &s._inbound._block

	if s._config.role != .Server { return {} }
	if block._input.kind != .Headers { return {} }
	if block._input.disposition != .Process { return {} }

	runtime := block._input.runtime

	if runtime == nil || runtime._handle != block._input.stream {
		return {}
	}

	message := runtime._receive_message
	trailers := message.kind == .Request && message.phase == .Content && block._input.end_stream

	if message.kind != .Request || message.phase != .Initial && !trailers {
		return {}
	}

	info, valid := stream_map_get(&s._streams, block._input.stream)

	if !valid || info.state == .Closed {
		return {}
	}

	if _, transition, _ := stream_transition(
		info.state,
		.Receive_Headers,
		block._input.end_stream,
		info.close_reason,
		info.grace,
	); transition != nil {
		return {}
	}

	if trailers {
		_, transition, _ := stream_map_step(
			&s._streams,
			block._input.stream,
			.Receive_Headers,
			true,
		)
		assert(transition == nil)
		message.phase = .Ended
		runtime._receive_message = message
		fields, _ := headers_owner_fields(&block._owner)
		block._summary = { fields = fields }
		block._kind = .Trailers
		block._message_committed = true
		block._failure = nil
		return {}
	}

	outgoing := runtime._send_message

	if !outgoing.initialized {
		// The method went with the dropped fields: the response is framed
		// as a GET's, and 431 carries no content anyway.
		initialized, error := message_init(.Response, "GET", .Send)

		if error != nil {
			step: Receive_Step
			step.error, step.scope = control_internal_error()
			return step
		}

		outgoing = initialized
	}

	_, transition, _ := stream_map_step(
		&s._streams,
		block._input.stream,
		.Receive_Headers,
		block._input.end_stream,
	)
	assert(transition == nil)
	message.phase = .Ended if block._input.end_stream else .Content
	runtime._receive_message = message
	runtime._send_message = outgoing
	// The section is ready and empty (the decoder kept no field of it).
	fields, _ := headers_owner_fields(&block._owner)
	block._summary = { fields = fields }
	block._kind = .Request
	block._message_committed = true
	block._failure = nil
	id := block._input.stream.stream_id
	s._inbound._last_processed_remote = max(s._inbound._last_processed_remote, id)

	return {}
}

continuation_finish :: proc(s: ^Connection_State) {
	block := &s._inbound._block
	input, owner := block._input, block._owner
	block^ = {}
	lifecycle_defer_headers(s, &owner)
	lifecycle_defer_lifetime(s, &input.primary_lifetime)
	lifecycle_defer_lifetime(s, &input.related_lifetime)

	if info, valid := stream_map_get(&s._streams, input.stream); valid && info.state == .Closed {
		lifecycle_stream_close_pending(s, input.stream)
	}

	if input.related_stream != input.stream {
		if info, valid := stream_map_get(&s._streams, input.related_stream);
		   valid && info.state == .Closed {
			lifecycle_stream_close_pending(s, input.related_stream)
		}
	}
}

continuation_abort :: proc(s: ^Connection_State) {
	block := &s._inbound._block

	if !block._active {
		return
	}

	hpack.decoder_abort(&s._decoder)
	continuation_finish(s)
}

continuation_hpack_error :: proc(error: hpack.Error) -> (Error, Error_Scope) {
	if error == .Limit_Exceeded || error == .Destination_Undersized {
		return flow_peer_error(.Enhance_Your_Calm, 0)
	}

	// The decoder could not grow: it is poisoned, so the connection ends,
	// with this side's cause (INTERNAL_ERROR on the wire), never the peer's.
	if allocation, failed := error.(mem.Allocator_Error); failed {
		return allocation, .Connection
	}

	// A truncated peer integer/string at END_HEADERS is normalized by the
	// committed HPACK decoder from Need_Input to Invalid_Input. It is a wire
	// compression failure here, not a local configuration error.
	if error == .Invalid_Config {
		return control_internal_error()
	}

	return flow_peer_error(.Compression_Error, 0)
}
