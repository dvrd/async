package http2

import "core:mem"
import "shared:async/http/hpack"
import "shared:async/budget"
import "core:bytes"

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

// Unknown numeric frame, setting and error values remain representable. The
// relevant codec/engine applies RFC9113's ignore/error rules, not this enum.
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

// Preserve ordering and duplicates. A map would lose SETTINGS application order.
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

// Whom an error on the receive path ends. It travels beside the Error, never
// inside it: as the last result of the procedure that judged the peer's frame
// or as the scope field of its result.
//   Local: nothing is sent; the Error is the caller's own.
//   Stream: the stream is reset (RST_STREAM); the connection goes on.
//   Connection: the connection ends (GOAWAY, then Terminal_Event).
Error_Scope :: enum u8 {
	Local,
	Stream,
	Connection,
}

// What this engine refuses or reports by itself: a bad argument, a call in the
// wrong state, a bound of its own. Limit_Exceeded is a bound reached for now
// (a full queue, every stream slot taken): the same call can succeed once
// output drains or a stream closes. Header_Section_Oversized is a field
// section larger than a bound that does not change for its stream (more
// fields than header_fields, a size past header_list_bytes or the peer's
// SETTINGS_MAX_HEADER_LIST_SIZE, an HPACK block past header_block_bytes):
// sending it again cannot succeed.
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
}

// Every failure of this package. The variant says where it came from:
//   HTTP2_Error: this engine's own checks.
//   Error_Code: the peer broke RFC 9113, with the code the rules give it. The
//     Error_Scope beside the Error says whether it ends the stream or the
//     connection.
//   mem.Allocator_Error (runtime.Allocator_Error): an allocator's answer.
//   budget.Scope_Error: a budget scope's refusal (Limit_Exceeded, Closed,
//     ...). The allocator bound to a scope answers with budget.Error; what it
//     says beyond a scope's refusal is mapped to the variants above.
// HTTP2_Error and budget.Scope_Error share Invalid_Config, Limit_Exceeded and
// Closed: write those with their type (HTTP2_Error.Closed).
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
	// Whom error ends when it is an Error_Code; Local otherwise.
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

// Values may be copied; their owning live connection validates every component.
// Zero is invalid. IDs/generations/owner IDs must never wrap into a stale handle.
Stream_Handle :: struct {
	owner_id:   u64,
	slot:       u32,
	generation: u64,
	stream_id:  u32,
}

// RFC9113 initial peer settings differ from finite local resource admission.
// Nil concurrency/header-list sizes mean no peer-advertised bound; explicit0
// means zero. Never substitute local admission limits for the peer defaults.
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

// Policy ceilings bound configuration arithmetic independently of peer values.
// Actual constructors still check exact allocation sizes/admission before I/O.
MAX_LOCAL_ITEMS :: 1 << 20
MAX_LOCAL_BYTES :: 1 << 30
Limits :: struct {
	frame_payload_bytes:                                     int,
	// streams bounds the request streams the peer may have active at once
	// (advertised as SETTINGS_MAX_CONCURRENT_STREAMS; a client's own requests
	// too); reserved_streams the pushed streams, reserved or active.
	streams, reserved_streams:                               int,
	header_block_bytes, header_list_bytes, header_fields:    int,
	hpack_table_bytes:                                       int,
	// Body chunks to send: each stream's send queue holds at most body_chunks
	// chunks and retained_body_bytes of storage, and the connection's send
	// pool as many in all. A queue stops counting a chunk once its last DATA
	// frame is cut (the output queue then holds the chunk until that frame is
	// written); the send pool and the budget scope count it until it is
	// released. retained_body_bytes also caps the receive window and the
	// received body bytes a connection keeps.
	retained_body_bytes, body_chunks:                        int,
	events, control_frames, pending_settings, pending_pings: int,
	continuation_frames, work_per_feed:                      int,
	// Budget for peer frames that make no request progress: RST_STREAM, PING,
	// SETTINGS, PRIORITY, empty DATA without END_STREAM, unknown frame types,
	// HEADERS for a stream that is refused or already closed, DATA for a closed
	// stream, and every stream error the peer provokes. PRIORITY_UPDATE spends
	// its own allowance first (see FRAME_PRIORITY_UPDATE). Each spends one token; with
	// none left the connection ends with ENHANCE_YOUR_CALM. Completed streams
	// restore unproductive_refund tokens each. A host whose connections stay
	// open with few requests (keepalive PINGs) must also call
	// connection_unproductive_refill on its own clock. Zero disables the budget.
	unproductive_frames:                                     int,
	// Tokens returned to unproductive_frames each time a stream completes
	// normally (END_STREAM both ways), never above the limit. Zero returns none.
	unproductive_refund:                                     int,
	// The connection's receive budget: its receive window, fixed, and so the
	// most body octets its streams hold unread together, whatever the peer
	// does. Zero means 65535. The effective value is at most
	// retained_body_bytes and never below 65535 (see receive_window_effective):
	// the peer may send 65535 octets before any SETTINGS, so a
	// retained_body_bytes below 65535 does not lower what is received below
	// it. What the streams' buffers allocate passes the budget by at most
	// receive_buffer_slack.
	// Consumed credit goes back in WINDOW_UPDATEs of half a window
	// (control_credit_threshold), not one per DATA frame.
	receive_window_bytes:                                    int,
	// Receive window advertised per stream (SETTINGS_INITIAL_WINDOW_SIZE):
	// what a stream the application has not read from may hold. Zero means
	// 64 KiB (STREAM_RECEIVE_WINDOW): a multiple of 16384-octet frames, so a
	// peer's DATA is not split at the window's edge, and 16 unread streams
	// fill a 1 MiB budget. A stream opened before the peer acknowledged the
	// SETTINGS starts at the protocol's 65535 and gets the octet at the
	// acknowledgement. The effective value is at most the connection budget
	// (see stream_receive_window_effective).
	stream_receive_window_bytes:                             int,
	// The window a stream grows to while the application reads it: each read
	// returns its octets and grants as many more, until the stream's window
	// reaches this. A stream never read keeps stream_receive_window_bytes;
	// one that stops being read gets no more. Zero means a quarter of the
	// connection budget. The effective value is at least the stream window and
	// at most the connection budget (see stream_receive_window_max_effective).
	stream_receive_window_max_bytes:                         int,
	// The smallest DATA frame sent while the peer's flow-control window is
	// what limits it (CVE-2019-9511, data dribble): a stream whose open
	// window, the smaller of its own and the connection's, is below
	// min(data_frame_min_bytes, the stream's queued body) waits for more
	// credit instead of sending what the window allows. The last of a
	// queued body, or a chunk's tail when the window has room, goes out
	// whatever its size. A peer that keeps the window below it gets no DATA
	// until it grants more (a server's response_idle_timeout then resets
	// the stream). Zero means DATA_FRAME_MIN (1 KiB); 1 sends whatever the
	// window allows. At most INITIAL_MAX_FRAME_SIZE (see
	// data_frame_min_effective).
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
	events              = 128,
	control_frames      = 32,
	pending_settings    = 16,
	pending_pings       = 16,
	continuation_frames = 32,
	work_per_feed       = 128,
	unproductive_frames = 256,
	unproductive_refund = 4,
	receive_window_bytes = 1048576,
}

// Explicit zero byte/stream/table/body/ping limits remain zero. Positive work,
// event/control/settings capacity is required for bounded protocol progress.
limits_validate :: proc(limits: Limits) -> Error {
	if limits.frame_payload_bytes < int(INITIAL_MAX_FRAME_SIZE) {
		return HTTP2_Error.Invalid_Config
	}

	if limits.frame_payload_bytes > int(MAX_FRAME_SIZE) { return HTTP2_Error.Invalid_Config }

	for count in ([7]int {
			limits.streams,
			limits.reserved_streams,
			limits.header_fields,
			limits.body_chunks,
			limits.pending_pings,
			limits.events,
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

	if limits.events < 1 || limits.control_frames < 1 {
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

// The receive window advertised per stream and for the connection: never more
// than the body bytes the connection retains when retained_body_bytes is set
// (zero leaves the window uncapped), never below the RFC 9113 default.
receive_window_effective :: proc(limits: Limits) -> i64 {
	window := i64(limits.receive_window_bytes)

	if limits.retained_body_bytes > 0 {
		window = min(window, i64(limits.retained_body_bytes))
	}

	return max(window, INITIAL_WINDOW_SIZE)
}

// The stream receive window when Limits.stream_receive_window_bytes is zero.
STREAM_RECEIVE_WINDOW :: 64 * 1024

// The receive window advertised per stream (SETTINGS_INITIAL_WINDOW_SIZE):
// stream_receive_window_bytes, or STREAM_RECEIVE_WINDOW when it is zero;
// never more than the connection budget (receive_window_effective).
stream_receive_window_effective :: proc(limits: Limits) -> i64 {
	window := i64(limits.stream_receive_window_bytes)

	if window == 0 {
		window = STREAM_RECEIVE_WINDOW
	}

	return min(window, receive_window_effective(limits))
}

// The window a stream being read grows to: stream_receive_window_max_bytes,
// or a quarter of the connection budget when it is zero; never below the
// stream window, never above the connection budget.
stream_receive_window_max_effective :: proc(limits: Limits) -> i64 {
	connection := receive_window_effective(limits)
	window := i64(limits.stream_receive_window_max_bytes)

	if window == 0 {
		window = connection / 4
	}

	return max(min(window, connection), stream_receive_window_effective(limits))
}

// The smallest DATA frame the window may cut when Limits.data_frame_min_bytes
// is zero: a frame's nine-octet header is then under one percent of what it
// carries, where a dribbled frame spends nine octets and a frame's work on
// each payload octet.
DATA_FRAME_MIN :: 1024

// The smallest DATA frame a window may cut (Limits.data_frame_min_bytes):
// data_frame_min_bytes, or DATA_FRAME_MIN when it is zero.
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
	// Nil selects16 metadata slots; explicit0 reserves none. This does not
	// change stream admission or the concurrency setting advertised to a peer.
	initial_stream_capacity: Maybe(int),
	// Borrowed until an eventual engine constructor retains its own reference.
	scope:                   budget.Scope,
}

Resolved_Config :: struct {
	role:                    Role,
	limits:                  Limits,
	initial_stream_capacity: int,
	scope:                   budget.Scope,
}

// Pure configuration normalization. No allocation, scope retain/admission,
// network/protocol action or initialized connection is implied by success.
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

Event_Token :: struct {
	owner_id, generation: u64,
	slot:                 u32,
}

Ready_Event :: struct {}
Headers_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
	kind:           Header_Kind,
	summary:        Header_Summary,
	end_stream:     bool,
	// Server only: a request head larger than the header list limits,
	// decoded and dropped. summary is empty; the stream is open, and the
	// server answers 431 (RFC 9113 section 10.5.1). With kind Trailers, the
	// request's trailer section, dropped the same way: the stream is
	// half-closed (remote), and the server answers 431 while it can, or
	// resets the stream.
	oversized:      bool,
}

// DATA of a stream arrived: octets more of its body (padding excluded) wait
// in the stream's receive buffer, read with connection_read. Consecutive DATA
// of one stream may be folded into one event (octets adds up); end_stream says
// the peer ended the stream with it.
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

// A tracked stream was reset, by either side. The application may not have
// seen the stream: a request refused at admission or malformed in its first
// field block is reset before any Headers_Event, and still gets this event
// so that the host reaps its slot, so a host must tolerate a handle it does
// not know. A stream refused without a slot gets its RST_STREAM and no
// event.
Reset_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
	code:           Error_Code,
	// remote: the peer's RST_STREAM. Otherwise this engine reset the stream
	// itself, for a block it would not hold (ENHANCE_YOUR_CALM) or a frame
	// that broke the stream's rules (PROTOCOL_ERROR, ...), and code is the
	// code it sent: the host reports a local bound or the peer's fault, not
	// a peer reset.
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
	// The first GOAWAY_DEBUG_BYTES octets of the frame's debug data, for
	// logs only (RFC 9113 section 6.8: it carries no semantic value). Valid
	// until the next GOAWAY is received or the connection is destroyed.
	debug:          []u8,
}

// Octets of a received GOAWAY's debug data that Goaway_Event keeps.
GOAWAY_DEBUG_BYTES :: 256
// The connection ended. error is why; code is the error code of the GOAWAY
// this side queued for it (No_Error when the cause is local and not the
// peer's fault, or when connection_abort ended it and nothing was sent).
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

Event_View :: struct {
	token:   Event_Token,
	payload: Event_Payload,
}

// The optional scalar/related reference is independent of the child owner.
// Each pointer owns one retain, even when two owners refer to the same cell.
Queued_Event :: struct {
	payload:    Event_Payload,
	headers:    Headers_Owner,
	generation: u64,
	_lifetime:  ^Stream_Lifetime,
}

// Connection code serializes this stable owner. Tokens contain no raw owner
// pointers. A borrowed front expires only on explicit release/take/destruction.
Event_State :: struct {
	_self:                                        ^Event_State,
	_owner_id:                                    u64,
	_allocator:                                   mem.Allocator,
	_slots:                                       []Queued_Event,
	_head, _count:                                int,
	_borrowed:                                    bool,
}

Event_Stats :: struct {
	capacity, count: int,
	borrowed:        bool,
}

events_init :: proc(
	state: ^Event_State,
	owner_id: u64,
	capacity: int,
	allocator: mem.Allocator,
) -> Error {
	if state == nil || state._self != nil {
		return .Invalid_State
	}

	if owner_id == 0 || capacity < 1 || capacity > MAX_LOCAL_ITEMS || allocator.procedure == nil {
		return HTTP2_Error.Invalid_Config
	}

	slots, allocation := stream_metadata_allocate(Queued_Event, capacity, allocator)

	if allocation != nil {
		return allocation
	}

	state^ = {
		_self      = state,
		_owner_id  = owner_id,
		_allocator = allocator,
		_slots     = slots,
	}

	return {}
}

events_borrowed :: proc(state: ^Event_State) -> bool {
	return events_valid(state) && state._borrowed
}

events_stats :: proc(state: ^Event_State) -> (Event_Stats, bool) {
	if !events_valid(state) {
		return {}, false
	}

	return { len(state._slots), state._count, state._borrowed }, true
}

events_valid :: proc(state: ^Event_State) -> bool {
	return state != nil && state._self == state && state._owner_id != 0
}

events_enqueue_index :: proc(state: ^Event_State) -> (int, Error) {
	if !events_valid(state) {
		return 0, .Invalid_State
	}

	if state._count == len(state._slots) {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	index := (state._head + state._count) % len(state._slots)

	if state._slots[index].generation == max(u64) {
		return 0, HTTP2_Error.Limit_Exceeded
	}

	return index, {}
}

// Scalar events own no raw byte views. Header/data payloads must use the move
// functions below, so public Event_View never contains a copied move owner.
events_enqueue :: proc(
	state: ^Event_State,
	payload: Event_Payload,
	lifetime: ^Stream_Lifetime = nil,
) -> Error {
	index, error := events_enqueue_index(state)

	if error != nil {
		return error
	}

	switch value in payload {
	case Ready_Event, Stream_End_Event, Reset_Event, Peer_Settings_Event, Ping_Ack_Event,
		Goaway_Event, Terminal_Event:
	case Not_Processed_Event:
		if !events_not_processed_valid(state, value) {
			return .Invalid_Input
		}
	case Headers_Event, Data_Event, Promise_Event:
		// Header owners move with their events; DATA goes through
		// events_enqueue_data.
		return .Invalid_Input
	case:
		return .Invalid_Input
	}

	// No fallible operation or callback follows successful retention.
	retained, failure := stream_lifetime_retain(lifetime)

	if failure != nil {
		return failure
	}

	slot := &state._slots[index]
	slot.generation += 1
	slot.payload = payload
	slot._lifetime = retained
	state._count += 1

	return {}
}

events_enqueue_headers :: proc(
	state: ^Event_State,
	payload: Header_Event_Payload,
	owner: ^Headers_Owner,
	related_lifetime: ^Stream_Lifetime = nil,
) -> Error {
	index, error := events_enqueue_index(state)

	if error != nil {
		return error
	}

	if owner == nil || events_owner_alias(state, owner, size_of(Headers_Owner)) {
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

		if !events_summary_borrows(value.summary, fields) {
			return .Invalid_Input
		}

		view = value
	case Promise_Event:
		if value.wire_stream_id == 0 { return .Invalid_Input }
		if value.wire_stream_id > MAX_STREAM_ID { return .Invalid_Input }
		if value.promised_stream_id == 0 { return .Invalid_Input }
		if value.promised_stream_id > MAX_STREAM_ID { return .Invalid_Input }

		if !events_summary_borrows(value.summary, fields) {
			return .Invalid_Input
		}

		view = value
	case:
		return .Invalid_Input
	}

	retained, failure := stream_lifetime_retain(related_lifetime)

	if failure != nil {
		return failure
	}

	slot := &state._slots[index]
	slot.generation += 1
	slot.payload = view
	slot.headers = owner^
	slot._lifetime = retained
	owner^ = {}
	state._count += 1
	return {}
}

// A DATA notification. It folds into the event at the tail of the queue when
// that is an unborrowed Data_Event of the same stream that did not end it, so
// a peer's many small frames take one slot.
events_enqueue_data :: proc(
	state: ^Event_State,
	payload: Data_Event,
	lifetime: ^Stream_Lifetime = nil,
) -> Error {
	if !events_valid(state) {
		return .Invalid_State
	}

	if payload.wire_stream_id == 0 || payload.wire_stream_id > MAX_STREAM_ID {
		return .Invalid_Input
	}

	if state._count > 0 {
		tail := (state._head + state._count - 1) % len(state._slots)
		borrowed := state._borrowed && tail == state._head

		if queued, is_data := &state._slots[tail].payload.(Data_Event); is_data && !borrowed {
			if queued.stream == payload.stream &&
			   !queued.end_stream &&
			   u64(queued.octets) + u64(payload.octets) <= u64(max(u32)) {
				queued.octets += payload.octets
				queued.end_stream = payload.end_stream
				return {}
			}
		}
	}

	index, error := events_enqueue_index(state)

	if error != nil {
		return error
	}

	retained, failure := stream_lifetime_retain(lifetime)

	if failure != nil {
		return failure
	}

	slot := &state._slots[index]
	slot.generation += 1
	slot.payload = payload
	slot._lifetime = retained
	state._count += 1

	return {}
}

// Whether events_enqueue_data has room for a DATA notification of octets
// of stream: a free slot, or a tail event it folds into (on the same terms,
// the octets' sum included).
events_data_room :: proc(state: ^Event_State, stream: Stream_Handle, octets: u32) -> bool {
	if !events_valid(state) {
		return false
	}

	if state._count > 0 {
		tail := (state._head + state._count - 1) % len(state._slots)
		borrowed := state._borrowed && tail == state._head

		if queued, is_data := state._slots[tail].payload.(Data_Event); is_data && !borrowed {
			if queued.stream == stream &&
			   !queued.end_stream &&
			   u64(queued.octets) + u64(octets) <= u64(max(u32)) {
				return true
			}
		}
	}

	_, error := events_enqueue_index(state)

	return error == nil
}

events_poll :: proc(state: ^Event_State) -> (Event_View, bool) {
	if !events_valid(state) || state._borrowed || state._count == 0 {
		return {}, false
	}

	state._borrowed = true
	slot := &state._slots[state._head]

	return {{ state._owner_id, slot.generation, u32(state._head) }, slot.payload}, true
}

events_front_matches :: proc(state: ^Event_State, token: Event_Token) -> bool {
	return(
		events_valid(state) &&
		state._borrowed &&
		state._count > 0 &&
		token.owner_id == state._owner_id &&
		token.slot == u32(state._head) &&
		token.generation == state._slots[state._head].generation \
	)
}

events_pop :: proc(state: ^Event_State) -> Queued_Event {
	slot := &state._slots[state._head]
	result := slot^
	generation := slot.generation
	slot^ = {
		generation = generation,
	}

	state._head = (state._head + 1) % len(state._slots)
	state._count -= 1
	state._borrowed = false

	return result
}

events_headers_take :: proc(
	state: ^Event_State,
	token: Event_Token,
	destination: ^Headers_Owner,
) -> Error {
	if !events_front_matches(state, token) {
		return .Invalid_State
	}

	if destination == nil || destination._pool != nil {
		return .Invalid_Input
	}

	if events_owner_alias(state, destination, size_of(Headers_Owner)) {
		return .Overlapping_Buffers
	}

	slot := &state._slots[state._head]

	if slot.headers._pool == nil {
		return .Invalid_State
	}

	event := events_pop(state)
	destination^ = event.headers
	stream_lifetime_release(&event._lifetime)

	return {}
}

// Ends the borrow events_poll took and leaves the event at the head of the
// queue: nothing is popped and no owner is destroyed. The next poll yields
// the same event under the same token.
events_defer :: proc(state: ^Event_State, token: Event_Token) -> Error {
	if !events_front_matches(state, token) {
		return .Invalid_State
	}

	state._borrowed = false

	return {}
}

events_release :: proc(state: ^Event_State, token: Event_Token) -> Error {
	if !events_front_matches(state, token) {
		return .Invalid_State
	}

	event := events_pop(state)
	// Every state mutation precedes physical callbacks; they may destroy/free the
	// Event_State or its Connection header. No state access follows this point.
	_ = headers_owner_destroy(&event.headers)
	stream_lifetime_release(&event._lifetime)

	return {}
}

events_destroy :: proc(state: ^Event_State) -> Error {
	if !events_valid(state) {
		return {}
	}

	if state._borrowed {
		return .Invalid_State
	}

	slots, head, count, allocator := state._slots, state._head, state._count, state._allocator
	state^ = {}

	for offset in 0 ..< count {
		index := (head + offset) % len(slots)
		event := &slots[index]
		_ = headers_owner_destroy(&event.headers)
		stream_lifetime_release(&event._lifetime)
	}

	delete(slots, allocator)

	return {}
}

// These serialized bridges reject an existing connection mutation guard. Their
// generic helpers commit state before callbacks and do not touch c afterward;
// valid callback reentry can therefore destroy and physically free that header.
connection_poll :: proc(c: ^Connection) -> (Event_View, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	return events_poll(&c._state._events)
}

connection_event_release :: proc(c: ^Connection, token: Event_Token) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	return events_release(&c._state._events, token)
}

// Puts a polled event back: the next connection_poll returns the same event,
// and the events behind it wait. A DATA event never needs deferring: its
// octets wait in the stream's receive buffer, which the stream's window
// bounds, until connection_read takes them.
connection_event_defer :: proc(c: ^Connection, token: Event_Token) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	return events_defer(&c._state._events, token)
}

connection_headers_take :: proc(
	c: ^Connection,
	token: Event_Token,
	destination: ^Headers_Owner,
) -> Error {
	if !connection_valid(c) || c._busy {
		return .Invalid_State
	}

	return events_headers_take(&c._state._events, token, destination)
}

// Event_State validates shape; the Connection producer establishes local
// origin, live registry provenance and once-only outcome delivery.
events_not_processed_valid :: proc(state: ^Event_State, event: Not_Processed_Event) -> bool {
	handle := event.stream

	if event.wire_stream_id == 0 { return false }
	if event.wire_stream_id > MAX_STREAM_ID { return false }
	if handle.owner_id != state._owner_id { return false }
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

events_owner_alias :: proc(state: ^Event_State, pointer: rawptr, size: int) -> bool {
	source := mem.byte_slice(pointer, size)

	return(
		bytes.alias(source, mem.byte_slice(state, size_of(Event_State))) ||
		bytes.alias(
			source,
			mem.byte_slice(raw_data(state._slots), len(state._slots) * size_of(Queued_Event)),
		) \
	)
}

events_summary_borrows :: proc(summary: Header_Summary, fields: []hpack.Field) -> bool {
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
