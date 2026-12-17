package http2

import "core:mem"
import "shared:async/http/hpack"
import "shared:async/budget"

FRAME_HEADER_SIZE :: 9
CLIENT_PREFACE :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
INITIAL_MAX_FRAME_SIZE :: u32(16384)
MAX_FRAME_SIZE :: u32(0xffffff)
MAX_STREAM_ID :: u32(0x7fffffff)
INITIAL_WINDOW_SIZE :: i64(65535)
MAX_WINDOW_SIZE :: i64(0x7fffffff)
INITIAL_HEADER_TABLE_SIZE :: u32(4096)

Role :: enum u8 {
	Client,
	Server,
}

Frame_Type :: enum u8 {
	Data          = 0,
	Headers       = 1,
	Priority      = 2,
	Rst_Stream    = 3,
	Settings      = 4,
	Push_Promise  = 5,
	Ping          = 6,
	Goaway        = 7,
	Window_Update = 8,
	Continuation  = 9,
}

FLAG_END_STREAM :: u8(1)
FLAG_ACK :: u8(1)
FLAG_END_HEADERS :: u8(4)
FLAG_PADDED :: u8(8)
FLAG_PRIORITY :: u8(32)
Frame_Header :: struct {
	length:    u32,
	kind:      Frame_Type,
	flags:     u8,
	stream_id: u32,
}

Frame_View :: struct {
	header:  Frame_Header,
	payload: []u8,
}

Setting_ID :: enum u16 {
	Header_Table_Size       = 1,
	Enable_Push             = 2,
	Max_Concurrent_Streams  = 3,
	Initial_Window_Size     = 4,
	Max_Frame_Size          = 5,
	Max_Header_List_Size    = 6,
	Enable_Connect_Protocol = 8,
}

Setting :: struct {
	id:    Setting_ID,
	value: u32,
}

Error_Code :: enum u32 {
	No_Error            = 0,
	Protocol_Error      = 1,
	Internal_Error      = 2,
	Flow_Control_Error  = 3,
	Settings_Timeout    = 4,
	Stream_Closed       = 5,
	Frame_Size_Error    = 6,
	Refused_Stream      = 7,
	Cancel              = 8,
	Compression_Error   = 9,
	Connect_Error       = 10,
	Enhance_Your_Calm   = 11,
	Inadequate_Security = 12,
	Http_1_1_Required   = 13,
}

Error_Scope :: enum u8 {
	Local,
	Stream,
	Connection,
}

HTTP2_Error :: enum {
	None,
	Invalid_Config,
	Invalid_State,
	Invalid_Input,
	Destination_Undersized,
	Overlapping_Buffers,
	Limit_Exceeded,
	Closed,
	Header_Section_Oversized,
	Buffer_Unavailable,
}

Error :: union #shared_nil {
	HTTP2_Error,
	Error_Code,
	mem.Allocator_Error,
	budget.Scope_Error,
}

Status :: enum u8 {
	Ready,
	Need_Input,
	Backpressure,
	Yield,
}

Decode_Result :: struct {
	consumed: int,
	status:   Status,
	error:    Error,
	scope:    Error_Scope,
}

Backpressure_Reason :: enum {
	None,
	Events,
	Output,
	Streams,
	Window,
	Bytes,
	Metadata,
	Control,
	Buffer,
}

Stream_State :: enum u8 {
	Idle,
	Reserved_Local,
	Reserved_Remote,
	Open,
	Half_Closed_Local,
	Half_Closed_Remote,
	Closed,
}

Stream_Handle :: struct {
	owner_id:   u64,
	slot:       u32,
	generation: u64,
	stream_id:  u32,
}

Peer_Settings :: struct {
	header_table_size:       u32,
	enable_push:             bool,
	enable_connect_protocol: bool,
	max_concurrent_streams:  Maybe(u32),
	initial_window_size:     u32,
	max_frame_size:          u32,
	max_header_list_size:    Maybe(u32),
}

initial_peer_settings :: proc(sender: Role) -> (Peer_Settings, Error) {
	if sender != .Client && sender != .Server {
		return {}, HTTP2_Error.Invalid_Config
	}

	return {
		header_table_size = INITIAL_HEADER_TABLE_SIZE,
		enable_push = sender == .Client,
		initial_window_size = u32(INITIAL_WINDOW_SIZE),
		max_frame_size = INITIAL_MAX_FRAME_SIZE,
	}, {}
}

MAX_LOCAL_ITEMS :: 1 << 20
MAX_LOCAL_BYTES :: 1 << 30
Limits :: struct {
	frame_payload_bytes:                                     int,
	streams, reserved_streams:                               int,
	header_block_bytes, header_list_bytes, header_fields:    int,
	hpack_table_bytes:                                       int,
	retained_body_bytes, body_chunks:                        int,
	control_frames, pending_settings, pending_pings:         int,
	continuation_frames, work_per_feed:                      int,
	unproductive_frames:                                     int,
	unproductive_refund:                                     int,
	receive_window_bytes:                                    int,
	stream_receive_window_bytes:                             int,
	stream_receive_window_max_bytes:                         int,
	data_frame_min_bytes:                                    int,
}

DEFAULT_LIMITS :: Limits {
	frame_payload_bytes = 16384,
	streams             = 128,
	reserved_streams    = 128,
	header_block_bytes  = 65536,
	header_list_bytes   = 65536,
	header_fields       = 128,
	hpack_table_bytes   = 4096,
	retained_body_bytes = 1048576,
	body_chunks         = 64,
	control_frames      = 32,
	pending_settings    = 16,
	pending_pings       = 16,
	continuation_frames = 32,
	work_per_feed       = 128,
	unproductive_frames = 256,
	unproductive_refund = 4,
	receive_window_bytes = 1048576,
}

limits_validate :: proc(limits: Limits) -> Error {
	if limits.frame_payload_bytes < int(INITIAL_MAX_FRAME_SIZE) {
		return HTTP2_Error.Invalid_Config
	}

	if limits.frame_payload_bytes > int(MAX_FRAME_SIZE) { return HTTP2_Error.Invalid_Config }

	for count in ([6]int {
			limits.streams,
			limits.reserved_streams,
			limits.header_fields,
			limits.body_chunks,
			limits.pending_pings,
			limits.control_frames,
		}) {
		if count < 0 || count > MAX_LOCAL_ITEMS {
			return HTTP2_Error.Invalid_Config
		}
	}

	if limits.unproductive_frames < 0 || limits.unproductive_frames > MAX_LOCAL_ITEMS {
		return HTTP2_Error.Invalid_Config
	}

	if limits.unproductive_refund < 0 || limits.unproductive_refund > MAX_LOCAL_ITEMS {
		return HTTP2_Error.Invalid_Config
	}

	if limits.receive_window_bytes < 0 || limits.receive_window_bytes > int(MAX_WINDOW_SIZE) {
		return HTTP2_Error.Invalid_Config
	}

	if limits.stream_receive_window_bytes < 0 { return HTTP2_Error.Invalid_Config }

	if limits.stream_receive_window_bytes > int(MAX_WINDOW_SIZE) {
		return HTTP2_Error.Invalid_Config
	}

	if limits.stream_receive_window_max_bytes < 0 { return HTTP2_Error.Invalid_Config }

	if limits.stream_receive_window_max_bytes > int(MAX_WINDOW_SIZE) {
		return HTTP2_Error.Invalid_Config
	}

	if limits.data_frame_min_bytes < 0 { return HTTP2_Error.Invalid_Config }

	if limits.data_frame_min_bytes > int(INITIAL_MAX_FRAME_SIZE) {
		return HTTP2_Error.Invalid_Config
	}

	for count in (
		[3]int{ limits.pending_settings, limits.continuation_frames, limits.work_per_feed }
	) {
		if count < 1 || count > MAX_LOCAL_ITEMS {
			return HTTP2_Error.Invalid_Config
		}
	}

	if limits.control_frames < 1 {
		return HTTP2_Error.Invalid_Config
	}

	if limits.header_block_bytes > int(hpack.MAX_ENCODED_BLOCK_BYTES) {
		return HTTP2_Error.Invalid_Config
	}

	if limits.header_list_bytes > int(hpack.MAX_DECODED_FIELD_BYTES) {
		return HTTP2_Error.Invalid_Config
	}

	if limits.hpack_table_bytes > int(hpack.MAX_TABLE_BYTES) { return HTTP2_Error.Invalid_Config }
	if limits.header_fields > int(hpack.MAX_FIELDS) { return HTTP2_Error.Invalid_Config }

	for bytes in ([4]int {
			limits.header_block_bytes,
			limits.header_list_bytes,
			limits.hpack_table_bytes,
			limits.retained_body_bytes,
		}) {
		if bytes < 0 || bytes > MAX_LOCAL_BYTES {
			return HTTP2_Error.Invalid_Config
		}
	}

	return {}
}

receive_window_effective :: proc(limits: Limits) -> i64 {
	window := i64(limits.receive_window_bytes)

	if limits.retained_body_bytes > 0 {
		window = min(window, i64(limits.retained_body_bytes))
	}

	return max(window, INITIAL_WINDOW_SIZE)
}

STREAM_RECEIVE_WINDOW :: 64 * 1024

stream_receive_window_effective :: proc(limits: Limits) -> i64 {
	window := i64(limits.stream_receive_window_bytes)

	if window == 0 {
		window = STREAM_RECEIVE_WINDOW
	}

	return min(window, receive_window_effective(limits))
}

stream_receive_window_max_effective :: proc(limits: Limits) -> i64 {
	connection := receive_window_effective(limits)
	window := i64(limits.stream_receive_window_max_bytes)

	if window == 0 {
		window = connection / 4
	}

	return max(min(window, connection), stream_receive_window_effective(limits))
}

DATA_FRAME_MIN :: 1024

data_frame_min_effective :: proc(limits: Limits) -> int {
	if limits.data_frame_min_bytes == 0 {
		return DATA_FRAME_MIN
	}

	return limits.data_frame_min_bytes
}

limits_resolve :: proc(input: Maybe(Limits)) -> (Limits, Error) {
	limits := DEFAULT_LIMITS

	if explicit, present := input.?; present {
		limits = explicit
	}

	if error := limits_validate(limits); error != nil {
		return {}, error
	}

	return limits, {}
}

Config :: struct {
	role:                    Role,
	limits:                  Maybe(Limits),
	initial_stream_capacity: Maybe(int),
	scope:                   budget.Scope,
}

Resolved_Config :: struct {
	role:                    Role,
	limits:                  Limits,
	initial_stream_capacity: int,
	scope:                   budget.Scope,
}

config_resolve :: proc(config: Config) -> (Resolved_Config, Error) {
	if config.role != .Client && config.role != .Server {
		return {}, HTTP2_Error.Invalid_Config
	}

	limits, error := limits_resolve(config.limits)

	if error != nil {
		return {}, error
	}

	capacity := 16

	if explicit, present := config.initial_stream_capacity.?; present {
		capacity = explicit
	}

	if capacity < 0 || capacity > MAX_LOCAL_ITEMS {
		return {}, HTTP2_Error.Invalid_Config
	}

	return { config.role, limits, capacity, config.scope }, {}
}

Ready_Event :: struct {}
Headers_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
	kind:           Header_Kind,
	summary:        Header_Summary,
	end_stream:     bool,
	oversized:      bool,
}

Data_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
	octets:         u32,
	end_stream:     bool,
}

Stream_End_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
}

Reset_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
	code:           Error_Code,
	remote:         bool,
}

Promise_Event :: struct {
	parent:                             Stream_Handle,
	wire_stream_id, promised_stream_id: u32,
	summary:                            Header_Summary,
}

Peer_Settings_Event :: struct {
	settings: Peer_Settings,
}

Ping_Ack_Event :: struct {
	opaque: [8]u8,
}

Goaway_Event :: struct {
	last_stream_id: u32,
	code:           Error_Code,
	debug:          []u8,
}

GOAWAY_DEBUG_BYTES :: 256
Terminal_Event :: struct {
	error: Error,
	code:  Error_Code,
}

Not_Processed_Reason :: enum {
	Peer_Goaway,
	Peer_Refused,
}

Not_Processed_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
	reason:         Not_Processed_Reason,
	code:           Error_Code,
	last_stream_id: u32,
}

Event_Payload :: union {
	Ready_Event,
	Headers_Event,
	Data_Event,
	Stream_End_Event,
	Reset_Event,
	Promise_Event,
	Peer_Settings_Event,
	Ping_Ack_Event,
	Goaway_Event,
	Terminal_Event,
	Not_Processed_Event,
}

Header_Event_Payload :: union {
	Headers_Event,
	Promise_Event,
}

Stream_Sink :: #type proc(user: rawptr, event: ^Event_Payload)

Sink_State :: struct {
	_sink:    Stream_Sink,
	_user:    rawptr,
	_pending: Event_Payload,
	_headers: Headers_Owner,
}

connection_sink :: proc(c: ^Connection, sink: Stream_Sink, user: rawptr) -> Error {
	if !connection_valid(c) || c._busy || c._sinking {
		return .Invalid_State
	}

	c._state._sink._sink, c._state._sink._user = sink, user
	return {}
}

sink_ready :: proc(c: ^Connection) -> bool {
	return c._state._sink._sink != nil && !c._sinking
}

sink_publish :: proc(s: ^Connection_State, payload: Event_Payload) -> Error {
	if s._sink._pending != nil {
		return HTTP2_Error.Limit_Exceeded
	}

	switch value in payload {
	case Ready_Event, Stream_End_Event, Reset_Event, Peer_Settings_Event, Ping_Ack_Event,
		Goaway_Event, Terminal_Event:
	case Data_Event:
		if value.wire_stream_id == 0 || value.wire_stream_id > MAX_STREAM_ID {
			return .Invalid_Input
		}
	case Not_Processed_Event:
		if !sink_not_processed_valid(s, value) {
			return .Invalid_Input
		}
	case Headers_Event, Promise_Event:
		return .Invalid_Input
	case:
		return .Invalid_Input
	}

	s._sink._pending = payload
	return {}
}

sink_publish_headers :: proc(
	s: ^Connection_State,
	payload: Header_Event_Payload,
	owner: ^Headers_Owner,
) -> Error {
	if s._sink._pending != nil {
		return HTTP2_Error.Limit_Exceeded
	}

	if owner == nil {
		return .Invalid_Input
	}

	fields, ready := headers_owner_fields(owner)

	if !ready {
		return .Invalid_State
	}

	view: Event_Payload
	switch value in payload {
	case Headers_Event:
		if value.wire_stream_id == 0 || value.wire_stream_id > MAX_STREAM_ID {
			return .Invalid_Input
		}

		if !sink_summary_borrows(value.summary, fields) {
			return .Invalid_Input
		}

		view = value
	case Promise_Event:
		if value.wire_stream_id == 0 { return .Invalid_Input }
		if value.wire_stream_id > MAX_STREAM_ID { return .Invalid_Input }
		if value.promised_stream_id == 0 { return .Invalid_Input }
		if value.promised_stream_id > MAX_STREAM_ID { return .Invalid_Input }

		if !sink_summary_borrows(value.summary, fields) {
			return .Invalid_Input
		}

		view = value
	case:
		return .Invalid_Input
	}

	s._sink._pending = view
	s._sink._headers = owner^
	owner^ = {}
	return {}
}

sink_deliver :: proc(c: ^Connection) {
	s := c._state
	assert(s._sink._pending != nil)
	c._busy, c._sinking = false, true
	s._sink._sink(s._sink._user, &s._sink._pending)
	c._sinking = false
	s._sink._pending = nil
	headers := s._sink._headers
	s._sink._headers = {}
	_ = headers_owner_destroy(&headers)
}

sink_destroy :: proc(state: ^Sink_State) {
	_ = headers_owner_destroy(&state._headers)
	state^ = {}
}

sink_names :: proc(payload: Event_Payload, handle: Stream_Handle) -> bool {
	#partial switch value in payload {
	case Headers_Event:
		return value.stream == handle
	case Data_Event:
		return value.stream == handle
	case Stream_End_Event:
		return value.stream == handle
	case Reset_Event:
		return value.stream == handle
	case Not_Processed_Event:
		return value.stream == handle
	case Promise_Event:
		return value.parent == handle || value.promised_stream_id == handle.stream_id
	}

	return false
}

sink_not_processed_valid :: proc(s: ^Connection_State, event: Not_Processed_Event) -> bool {
	handle := event.stream

	if event.wire_stream_id == 0 { return false }
	if event.wire_stream_id > MAX_STREAM_ID { return false }
	if handle.owner_id != s._streams._owner_id { return false }
	if handle.generation == 0 { return false }
	if handle.stream_id != event.wire_stream_id { return false }
	if u64(handle.slot) >= u64(MAX_LOCAL_ITEMS) { return false }

	switch event.reason {
	case .Peer_Goaway:
		return event.last_stream_id <= MAX_STREAM_ID && event.wire_stream_id > event.last_stream_id
	case .Peer_Refused:
		return event.code == .Refused_Stream && event.last_stream_id == 0
	}

	return false
}

sink_summary_borrows :: proc(summary: Header_Summary, fields: []hpack.Field) -> bool {
	if raw_data(summary.fields) != raw_data(fields) || len(summary.fields) != len(fields) {
		return false
	}

	for value in (
		[5]string{
			summary.method,
			summary.scheme,
			summary.authority,
			summary.path,
			summary.protocol,
		}

	) {
		if len(value) == 0 {
			continue
		}

		found := false

		for field in fields {
			if raw_data(value) == raw_data(field.value) && len(value) == len(field.value) {
				found = true
				break
			}
		}

		if !found {
			return false
		}
	}

	return true
}
