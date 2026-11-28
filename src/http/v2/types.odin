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
Error_Scope :: enum u8 {
	Local,
	Stream,
	Connection,
}
Error_Kind :: enum {
	None,
	Invalid_Config,
	Invalid_State,
	Invalid_Input,
	Destination_Undersized,
	Overlapping_Buffers,
	Protocol_Violation,
	Limit_Exceeded,
	Allocation_Failed,
	Budget_Rejected,
	Closed,
}
Error :: struct {
	kind:       Error_Kind,
	scope:      Error_Scope,
	code:       Error_Code,
	stream_id:  u32,
	allocation: mem.Allocator_Error,
	budget:     budget.Error,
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
		return {}, {kind = .Invalid_Config}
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
	// Receive window advertised per stream (SETTINGS_INITIAL_WINDOW_SIZE)
	// and for the connection. Zero means 65535. The effective value is at
	// most retained_body_bytes and never below 65535 (see receive_window_effective).
	// Consumed credit goes back in WINDOW_UPDATEs of half a window
	// (control_credit_threshold), not one per DATA frame.
	receive_window_bytes:                                    int,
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
	if limits.frame_payload_bytes < int(INITIAL_MAX_FRAME_SIZE) || limits.frame_payload_bytes > int(MAX_FRAME_SIZE) {
		return {kind = .Invalid_Config}
	}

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
			return {kind = .Invalid_Config}
		}
	}

	if limits.unproductive_frames < 0 || limits.unproductive_frames > MAX_LOCAL_ITEMS {
		return {kind = .Invalid_Config}
	}

	if limits.unproductive_refund < 0 || limits.unproductive_refund > MAX_LOCAL_ITEMS {
		return {kind = .Invalid_Config}
	}

	if limits.receive_window_bytes < 0 || limits.receive_window_bytes > int(MAX_WINDOW_SIZE) {
		return {kind = .Invalid_Config}
	}

	for count in ([3]int{limits.pending_settings, limits.continuation_frames, limits.work_per_feed}) {
		if count < 1 || count > MAX_LOCAL_ITEMS {
			return {kind = .Invalid_Config}
		}
	}

	if limits.events < 1 || limits.control_frames < 1 {
		return {kind = .Invalid_Config}
	}

	if limits.header_block_bytes > int(hpack.MAX_ENCODED_BLOCK_BYTES) ||
	   limits.header_list_bytes > int(hpack.MAX_DECODED_FIELD_BYTES) ||
	   limits.hpack_table_bytes > int(hpack.MAX_TABLE_BYTES) ||
	   limits.header_fields > int(hpack.MAX_FIELDS) {
		return {kind = .Invalid_Config}
	}

	for bytes in ([4]int {
			limits.header_block_bytes,
			limits.header_list_bytes,
			limits.hpack_table_bytes,
			limits.retained_body_bytes,
		}) {
		if bytes < 0 || bytes > MAX_LOCAL_BYTES {
			return {kind = .Invalid_Config}
		}
	}

	return {}
}
// The receive window advertised per stream and for the connection: never more
// than the body bytes the connection retains, never below the RFC 9113 default.
receive_window_effective :: proc(limits: Limits) -> i64 {
	window := i64(limits.receive_window_bytes)
	if limits.retained_body_bytes > 0 {
		window = min(window, i64(limits.retained_body_bytes))
	}
	return max(window, INITIAL_WINDOW_SIZE)
}
limits_resolve :: proc(input: Maybe(Limits)) -> (Limits, Error) {
	limits := DEFAULT_LIMITS

	if explicit, present := input.?; present {
		limits = explicit
	}

	if error := limits_validate(limits); error.kind != .None {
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
		return {}, {kind = .Invalid_Config}
	}

	limits, error := limits_resolve(config.limits)

	if error.kind != .None {
		return {}, error
	}

	capacity := 16

	if explicit, present := config.initial_stream_capacity.?; present {
		capacity = explicit
	}

	if capacity < 0 || capacity > MAX_LOCAL_ITEMS {
		return {}, {kind = .Invalid_Config}
	}

	return {config.role, limits, capacity, config.scope}, {}
}

Event_Token :: struct {
	owner_id, generation: u64,
	slot:                 u32,
}
Data_Token :: struct {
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
}
Data_Event :: struct {
	stream:         Stream_Handle,
	wire_stream_id: u32,
	data:           []u8,
	flow_bytes:     u32,
	consumption:    Data_Token,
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
}
Terminal_Event :: struct {
	error: Error,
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
@(private)
Queued_Event :: struct {
	payload:    Event_Payload,
	headers:    Headers_Owner,
	data:       Incoming_Data,
	generation: u64,
	_lifetime:  ^Stream_Lifetime,
}
@(private)
Data_Receipt :: struct {
	lifetime:                           ^Stream_Lifetime,
	stream:                             Stream_Handle,
	wire_stream_id, remaining, pending: u32,
	generation:                         u64,
	next:                               int,
	credit_prev, credit_next:           int,
	credit_queued:                      bool,
	active, finished:                   bool,
}
// Connection code serializes this stable owner. Tokens contain no raw owner
// pointers. A borrowed front expires only on explicit release/take/destruction.
Event_State :: struct {
	_self:                                        ^Event_State,
	_owner_id:                                    u64,
	_allocator:                                   mem.Allocator,
	_slots:                                       []Queued_Event,
	_receipts:                                    []Data_Receipt,
	_head, _count, _receipt_free, _receipt_count: int,
	_credit_head, _credit_tail:                   int,
	_borrowed:                                    bool,
}
Event_Stats :: struct {
	capacity, count, receipt_capacity, receipts: int,
	borrowed:                                    bool,
}
Data_Credit :: struct {
	token:                  Data_Token,
	stream:                 Stream_Handle,
	wire_stream_id, octets: u32,
}

events_init :: proc(
	state: ^Event_State,
	owner_id: u64,
	capacity, receipt_capacity: int,
	allocator: mem.Allocator,
) -> Error {
	if state == nil || state._self != nil {
		return {kind = .Invalid_State}
	}
	if owner_id == 0 ||
	   capacity < 1 ||
	   capacity > MAX_LOCAL_ITEMS ||
	   receipt_capacity < 0 ||
	   receipt_capacity > MAX_LOCAL_ITEMS ||
	   allocator.procedure == nil {
		return {kind = .Invalid_Config}
	}
	slots, allocation := stream_metadata_allocate(Queued_Event, capacity, allocator)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}
	receipts, failed := stream_metadata_allocate(Data_Receipt, receipt_capacity, allocator)
	if failed != nil {
		delete(slots, allocator)
		return {kind = .Allocation_Failed, allocation = failed}
	}
	for i in 0 ..< len(receipts) {
		receipts[i].next = i + 1
		receipts[i].credit_prev = -1
		receipts[i].credit_next = -1
	}
	first := -1
	if len(receipts) > 0 {
		receipts[len(receipts) - 1].next = -1
		first = 0
	}
	state^ = {
		_self         = state,
		_owner_id     = owner_id,
		_allocator    = allocator,
		_slots        = slots,
		_receipts     = receipts,
		_receipt_free = first,
		_credit_head  = -1,
		_credit_tail  = -1,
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

	return {len(state._slots), state._count, len(state._receipts), state._receipt_count, state._borrowed}, true
}
@(private)
events_valid :: proc(state: ^Event_State) -> bool {
	return state != nil && state._self == state && state._owner_id != 0
}
@(private)
events_enqueue_index :: proc(state: ^Event_State) -> (int, Error) {
	if !events_valid(state) {
		return 0, {kind = .Invalid_State}
	}

	if state._count == len(state._slots) {
		return 0, {kind = .Limit_Exceeded}
	}

	index := (state._head + state._count) % len(state._slots)

	if state._slots[index].generation == max(u64) {
		return 0, {kind = .Limit_Exceeded}
	}

	return index, {}
}
// Scalar events own no raw byte views. Header/data payloads must use the move
// functions below, so public Event_View never contains a copied move owner.
events_enqueue :: proc(state: ^Event_State, payload: Event_Payload, lifetime: ^Stream_Lifetime = nil) -> Error {
	index, error := events_enqueue_index(state)

	if error.kind != .None {
		return error
	}

	switch value in payload {
	case Ready_Event, Stream_End_Event, Reset_Event, Peer_Settings_Event, Ping_Ack_Event, Goaway_Event, Terminal_Event:
	case Not_Processed_Event:
		if !events_not_processed_valid(state, value) {
			return {kind = .Invalid_Input}
		}
	case Headers_Event, Data_Event, Promise_Event:
		return {kind = .Invalid_Input}
	case:
		return {kind = .Invalid_Input}
	}

	// No fallible operation or callback follows successful retention.
	retained, failure := stream_lifetime_retain(lifetime)

	if failure.kind != .None {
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
	if error.kind != .None {
		return error
	}
	if owner == nil || events_owner_alias(state, owner, size_of(Headers_Owner)) {
		return {kind = .Invalid_Input}
	}
	fields, ready := headers_owner_fields(owner)
	if !ready {
		return {kind = .Invalid_State}
	}
	view: Event_Payload
	switch value in payload {
	case Headers_Event:
		if value.wire_stream_id == 0 || value.wire_stream_id > MAX_STREAM_ID {
			return {kind = .Invalid_Input}
		}

		if !events_summary_borrows(value.summary, fields) {
			return {kind = .Invalid_Input}
		}

		view = value
	case Promise_Event:
		if value.wire_stream_id == 0 ||
		   value.wire_stream_id > MAX_STREAM_ID ||
		   value.promised_stream_id == 0 ||
		   value.promised_stream_id > MAX_STREAM_ID {
			return {kind = .Invalid_Input}
		}

		if !events_summary_borrows(value.summary, fields) {
			return {kind = .Invalid_Input}
		}

		view = value
	case:
		return {kind = .Invalid_Input}
	}
	retained, failure := stream_lifetime_retain(related_lifetime)
	if failure.kind != .None {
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
events_enqueue_data :: proc(state: ^Event_State, payload: Data_Event, owner: ^Incoming_Data) -> Error {
	index, error := events_enqueue_index(state)

	if error.kind != .None {
		return error
	}

	if owner == nil || events_owner_alias(state, owner, size_of(Incoming_Data)) {
		return {kind = .Invalid_Input}
	}

	data, valid := incoming_data_bytes(owner)

	if !valid || owner.consumption != (Data_Token{}) {
		return {kind = .Invalid_State}
	}

	if payload.wire_stream_id == 0 ||
	   payload.wire_stream_id > MAX_STREAM_ID ||
	   payload.flow_bytes > MAX_FRAME_SIZE ||
	   u64(len(data)) > u64(payload.flow_bytes) {
		return {kind = .Invalid_Input}
	}

	receipt_index := state._receipt_free

	for receipt_index >= 0 && state._receipts[receipt_index].generation == max(u64) {
		state._receipt_free = state._receipts[receipt_index].next
		receipt_index = state._receipt_free
	}

	if receipt_index < 0 {
		return {kind = .Limit_Exceeded}
	}

	lifetime, failure := incoming_data_lifetime_retain(owner)

	if failure.kind != .None {
		return failure
	}

	receipt := &state._receipts[receipt_index]
	state._receipt_free = receipt.next
	receipt.generation += 1
	receipt.active = true
	receipt.finished = false
	receipt.stream = payload.stream
	receipt.wire_stream_id = payload.wire_stream_id
	receipt.remaining = u32(len(data))
	receipt.pending = 0
	receipt.lifetime = lifetime
	events_credit_add(state, receipt_index, payload.flow_bytes - u32(len(data)))
	state._receipt_count += 1
	selected := payload
	selected.data = data
	selected.consumption = {state._owner_id, receipt.generation, u32(receipt_index)}
	owner.consumption = selected.consumption
	slot := &state._slots[index]
	slot.generation += 1
	slot.payload = selected
	slot.data = owner^
	owner^ = {}
	state._count += 1

	return {}
}
events_poll :: proc(state: ^Event_State) -> (Event_View, bool) {
	if !events_valid(state) || state._borrowed || state._count == 0 {
		return {}, false
	}

	state._borrowed = true
	slot := &state._slots[state._head]

	return {{state._owner_id, slot.generation, u32(state._head)}, slot.payload}, true
}
@(private)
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
@(private)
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
events_headers_take :: proc(state: ^Event_State, token: Event_Token, destination: ^Headers_Owner) -> Error {
	if !events_front_matches(state, token) {
		return {kind = .Invalid_State}
	}

	if destination == nil || destination._pool != nil {
		return {kind = .Invalid_Input}
	}

	if events_owner_alias(state, destination, size_of(Headers_Owner)) {
		return {kind = .Overlapping_Buffers}
	}

	slot := &state._slots[state._head]

	if slot.headers._pool == nil {
		return {kind = .Invalid_State}
	}

	event := events_pop(state)
	destination^ = event.headers
	stream_lifetime_release(&event._lifetime)

	return {}
}
events_data_take :: proc(state: ^Event_State, token: Event_Token, destination: ^Incoming_Data) -> Error {
	if !events_front_matches(state, token) {
		return {kind = .Invalid_State}
	}

	if destination == nil || destination._pool != nil {
		return {kind = .Invalid_Input}
	}

	if events_owner_alias(state, destination, size_of(Incoming_Data)) {
		return {kind = .Overlapping_Buffers}
	}

	slot := &state._slots[state._head]

	if slot.data._pool == nil {
		return {kind = .Invalid_State}
	}

	event := events_pop(state)
	destination^ = event.data
	stream_lifetime_release(&event._lifetime)

	return {}
}
// Ends the borrow events_poll took and leaves the event at the head of the
// queue: nothing is popped, no owner is destroyed and no DATA credit is
// returned. The next poll yields the same event under the same token.
events_defer :: proc(state: ^Event_State, token: Event_Token) -> Error {
	if !events_front_matches(state, token) {
		return {kind = .Invalid_State}
	}

	state._borrowed = false

	return {}
}
events_release :: proc(state: ^Event_State, token: Event_Token) -> Error {
	if !events_front_matches(state, token) {
		return {kind = .Invalid_State}
	}

	slot := &state._slots[state._head]
	lifetime: ^Stream_Lifetime

	if slot.data._pool != nil {
		receipt, index := events_receipt(state, slot.data.consumption)

		if receipt != nil && !receipt.finished {
			events_credit_add(state, index, receipt.remaining)
			receipt.remaining = 0
			receipt.finished = true
			lifetime = events_receipt_recycle(state, index)
		}
	}

	event := events_pop(state)
	// Every state mutation precedes physical callbacks; they may destroy/free the
	// Event_State or its Connection header. No state access follows this point.
	_ = headers_owner_destroy(&event.headers)
	incoming_data_destroy(&event.data)
	stream_lifetime_release(&lifetime)
	stream_lifetime_release(&event._lifetime)

	return {}
}

// Numeric DATA credit is separate from physical owner disposal. These methods
// do not update windows or emit frames. The host validates stream state and
// commits actual WINDOW_UPDATE bytes before acknowledging pending credit.
events_consume :: proc(state: ^Event_State, token: Data_Token, octets: u32) -> Error {
	receipt, index := events_receipt(state, token)

	if receipt == nil || receipt.finished {
		return {kind = .Invalid_State}
	}

	if octets > receipt.remaining {
		return {kind = .Invalid_Input}
	}

	receipt.remaining -= octets
	events_credit_add(state, index, octets)

	if receipt.remaining == 0 {
		receipt.finished = true
	}

	lifetime := events_receipt_recycle(state, index)
	stream_lifetime_release(&lifetime)

	return {}
}
events_discard :: proc(state: ^Event_State, token: Data_Token) -> Error {
	receipt, index := events_receipt(state, token)

	if receipt == nil || receipt.finished {
		return {kind = .Invalid_State}
	}

	events_credit_add(state, index, receipt.remaining)
	receipt.remaining = 0
	receipt.finished = true
	lifetime := events_receipt_recycle(state, index)
	stream_lifetime_release(&lifetime)

	return {}
}
events_credit_front :: proc(state: ^Event_State) -> (Data_Credit, bool) {
	if !events_valid(state) {
		return {}, false
	}

	index := state._credit_head

	if index < 0 {
		return {}, false
	}

	receipt := &state._receipts[index]
	assert(receipt.active && receipt.credit_queued && receipt.pending > 0)

	return {
			{state._owner_id, receipt.generation, u32(index)},
			receipt.stream,
			receipt.wire_stream_id,
			receipt.pending,
		},
		true
}
events_credit_advance :: proc(state: ^Event_State, token: Data_Token, octets: u32) -> Error {
	receipt, index := events_receipt(state, token)

	if receipt == nil {
		return {kind = .Invalid_State}
	}

	if octets == 0 || octets > receipt.pending {
		return {kind = .Invalid_Input}
	}

	receipt.pending -= octets
	events_credit_unlink(state, index)
	// A partial snapshot rotates behind existing pending owners. New consumption
	// coalesces in place; a hot receipt cannot monopolize the pending head.
	if receipt.pending > 0 {
		events_credit_link(state, index)
	}

	lifetime := events_receipt_recycle(state, index)
	stream_lifetime_release(&lifetime)

	return {}
}
@(private)
events_receipt :: proc(state: ^Event_State, token: Data_Token) -> (^Data_Receipt, int) {
	if !events_valid(state) || token.owner_id != state._owner_id || u64(token.slot) >= u64(len(state._receipts)) {
		return nil, 0
	}

	receipt := &state._receipts[token.slot]

	if !receipt.active || receipt.generation != token.generation {
		return nil, 0
	}

	return receipt, int(token.slot)
}
@(private)
events_receipt_recycle :: proc(state: ^Event_State, index: int) -> ^Stream_Lifetime {
	receipt := &state._receipts[index]

	if !receipt.finished || receipt.pending != 0 {
		return nil
	}

	assert(!receipt.credit_queued)
	lifetime, generation := receipt.lifetime, receipt.generation
	receipt^ = {
		generation  = generation,
		next        = state._receipt_free,
		credit_prev = -1,
		credit_next = -1,
	}

	state._receipt_free = index
	state._receipt_count -= 1

	return lifetime
}

@(private)
events_credit_add :: proc(state: ^Event_State, index: int, octets: u32) {
	if octets == 0 {
		return
	}

	receipt := &state._receipts[index]
	assert(octets <= MAX_FRAME_SIZE - receipt.pending)

	if receipt.pending == 0 {
		events_credit_link(state, index)
	}

	receipt.pending += octets
}
@(private)
events_credit_link :: proc(state: ^Event_State, index: int) {
	receipt := &state._receipts[index]
	assert(!receipt.credit_queued)
	receipt.credit_prev = state._credit_tail
	receipt.credit_next = -1
	receipt.credit_queued = true

	if state._credit_tail >= 0 {
		state._receipts[state._credit_tail].credit_next = index
	} else {
		state._credit_head = index
	}

	state._credit_tail = index
}
@(private)
events_credit_unlink :: proc(state: ^Event_State, index: int) {
	receipt := &state._receipts[index]
	assert(receipt.credit_queued)
	previous, next := receipt.credit_prev, receipt.credit_next

	if previous >= 0 {
		state._receipts[previous].credit_next = next
	} else {
		state._credit_head = next
	}

	if next >= 0 {
		state._receipts[next].credit_prev = previous
	} else {
		state._credit_tail = previous
	}

	receipt.credit_prev = -1
	receipt.credit_next = -1
	receipt.credit_queued = false
}
events_destroy :: proc(state: ^Event_State) -> Error {
	if !events_valid(state) {
		return {}
	}

	if state._borrowed {
		return {kind = .Invalid_State}
	}

	slots, receipts, head, count, allocator :=
		state._slots, state._receipts, state._head, state._count, state._allocator
	state^ = {}

	for offset in 0 ..< count {
		index := (head + offset) % len(slots)
		event := &slots[index]
		_ = headers_owner_destroy(&event.headers)
		incoming_data_destroy(&event.data)
		stream_lifetime_release(&event._lifetime)
	}

	for &receipt in receipts {
		stream_lifetime_release(&receipt.lifetime)
	}

	delete(receipts, allocator)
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
		return {kind = .Invalid_State}
	}

	return events_release(&c._state._events, token)
}
// Puts a polled event back. A driver that cannot accept the event yet (a full
// tunnel, say) defers it instead of holding the borrow across turns: the peer
// stays back-pressured because the event's DATA credit is still withheld, and
// the next connection_poll returns the same event. Events behind it wait too.
connection_event_defer :: proc(c: ^Connection, token: Event_Token) -> Error {
	if !connection_valid(c) || c._busy {
		return {kind = .Invalid_State}
	}

	return events_defer(&c._state._events, token)
}
connection_headers_take :: proc(c: ^Connection, token: Event_Token, destination: ^Headers_Owner) -> Error {
	if !connection_valid(c) || c._busy {
		return {kind = .Invalid_State}
	}

	return events_headers_take(&c._state._events, token, destination)
}
connection_data_take :: proc(c: ^Connection, token: Event_Token, destination: ^Incoming_Data) -> Error {
	if !connection_valid(c) || c._busy {
		return {kind = .Invalid_State}
	}

	return events_data_take(&c._state._events, token, destination)
}

@(private)
// Event_State validates shape; the Connection producer establishes local
// origin, live registry provenance and once-only outcome delivery.
events_not_processed_valid :: proc(state: ^Event_State, event: Not_Processed_Event) -> bool {
	handle := event.stream
	if event.wire_stream_id == 0 ||
	   event.wire_stream_id > MAX_STREAM_ID ||
	   handle.owner_id != state._owner_id ||
	   handle.generation == 0 ||
	   handle.stream_id != event.wire_stream_id ||
	   u64(handle.slot) >= u64(MAX_LOCAL_ITEMS) {
		return false
	}

	switch event.reason {
	case .Peer_Goaway:
		return event.last_stream_id <= MAX_STREAM_ID && event.wire_stream_id > event.last_stream_id
	case .Peer_Refused:
		return event.code == .Refused_Stream && event.last_stream_id == 0
	}

	return false
}

@(private)
events_owner_alias :: proc(state: ^Event_State, pointer: rawptr, size: int) -> bool {
	source := mem.byte_slice(pointer, size)

	return(
		bytes.alias(source, mem.byte_slice(state, size_of(Event_State))) ||
		bytes.alias(source, mem.byte_slice(raw_data(state._slots), len(state._slots) * size_of(Queued_Event))) ||
		bytes.alias(source, mem.byte_slice(raw_data(state._receipts), len(state._receipts) * size_of(Data_Receipt))) \
	)
}
@(private)
events_summary_borrows :: proc(summary: Header_Summary, fields: []hpack.Field) -> bool {
	if raw_data(summary.fields) != raw_data(fields) || len(summary.fields) != len(fields) {
		return false
	}

	for value in ([5]string{summary.method, summary.scheme, summary.authority, summary.path, summary.protocol}) {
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
