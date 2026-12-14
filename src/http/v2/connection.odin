package http2

import "core:mem"
import "shared:async/budget"
import "shared:async/http/hpack"
import "core:bytes"
import "core:sync"

// Protocol table reserve is separate from the eventual advertised target.
Engine_Options :: struct {
	bootstrap_hpack_bytes:   Maybe(u32),
	max_stream_capacity:     Maybe(int),
	// The size of each control_frames output slot (default 256): the largest
	// control frame (SETTINGS, PING, GOAWAY, RST_STREAM, WINDOW_UPDATE and the
	// preface) the connection queues, header included. It does not bound DATA:
	// a DATA frame keeps only its header in a slot and sends its payload from
	// the body chunk, up to the peer's SETTINGS_MAX_FRAME_SIZE.
	control_frame_bytes:     Maybe(int),
	header_sections:         Maybe(int),
	enable_push:             Maybe(bool),
	promise_policy:          Maybe(Promise_Policy),
	enable_connect_protocol: bool,
}

Resolved_Engine_Options :: struct {
	bootstrap_hpack_bytes, protocol_table_capacity:            u32,
	max_stream_capacity, control_frame_bytes, header_sections: int,
	enable_push:                                               bool,
	promise_policy:                                            Promise_Policy,
	enable_connect_protocol:                                   bool,
}

// Stable, serialized header. Do not copy/edit it. No callback or detached owner
// points back to this header. All self-referencing children live in stable State.
Connection :: struct {
	_self:  ^Connection,
	_state: ^Connection_State,
	_busy:  bool,
}

Connection_State :: struct {
	_resources:      Resources,
	_allocator:      mem.Allocator,
	_config:         Resolved_Config,
	_options:        Resolved_Engine_Options,
	_streams:        Stream_Map,
	_runtime:        []^Stream_Runtime,
	_encoder:        hpack.Encoder,
	_decoder:        hpack.Decoder,
	_local_settings: Settings_Pending,
	_peer:           Peer_Settings,
	_pool:           ^Detached_Pool,
	_events:         Event_State,
	_output:         Output_State,
	_inbound:        Receive_State,
	_send:           Send_State,
	_lifecycle:      Lifecycle_State,
}

// Pointer metadata can move; these cells and initialized queues never move.
// Initializing metadata does not acquire an active stream lease or create a wire
// stream. Later admission initializes its handle/message state and shared lease.
Stream_Runtime :: struct {
	_send_queue:                     Owned_Queue,
	_send:                           Send_Stream_State,
	_lifetime:                       ^Stream_Lifetime,
	_handle:                         Stream_Handle,
	_lifecycle:                      Stream_Lifecycle,
	_promise:                        Promise_State,
	_send_window, _receive_window:   i64,
	// Consumed DATA credit not yet returned in a WINDOW_UPDATE: it goes out
	// once it reaches half the stream's window (control_credit_step).
	_receive_held:                   i64,
	// Window granted beyond SETTINGS_INITIAL_WINDOW_SIZE because the
	// application read the stream (receive_stream_window).
	_receive_grown:                  i64,
	// Received DATA the application has not read.
	_receive_buffer:                 Receive_Buffer,
	_send_message, _receive_message: Message_State,
	// This stream's frames in the output queue (output_entry_note), which
	// connection_stream_output reports without a walk of the queue.
	_output_frames:                  int,
}

Connection_Stats :: struct {
	owner_id:                                                            u64,
	role:                                                                Role,
	metadata_capacity, max_stream_capacity, header_sections, data_slots: int,
	hpack_table_target, protocol_table_capacity:                         u32,
	control_frame_bytes, output_capacity, output_count, output_bytes:    int,
	output_borrowed, event_borrowed:                                     bool,
	output_generation_exhausted:                                         bool,
	local_settings_pending:                                              int,
	// Tokens left of Limits.unproductive_frames.
	unproductive_left:                                                   int,
	// Exact managed allocator figures include inline allocation headers and
	// alignment, plus separately reported Binding metadata. If caller supplied
	// a shared managed allocator these are BINDING-WIDE, not exclusive to c.
	managed_binding:                                                     bool,
	binding:                                                             budget.Stats,
}

connection_options_resolve :: proc(
	config: Resolved_Config,
	options: Engine_Options,
) -> (
	Resolved_Engine_Options,
	Error,
) {
	bootstrap := INITIAL_HEADER_TABLE_SIZE

	if explicit, present := options.bootstrap_hpack_bytes.?; present {
		bootstrap = explicit
	}

	protocol := max(bootstrap, u32(config.limits.hpack_table_bytes))
	// protocol>=bootstrap, so the upper bound covers both.
	if protocol < INITIAL_HEADER_TABLE_SIZE || protocol > hpack.MAX_TABLE_BYTES {
		return {}, HTTP2_Error.Invalid_Config
	}

	metadata := max(
		config.initial_stream_capacity,
		config.limits.streams + config.limits.reserved_streams,
	)

	if explicit, present := options.max_stream_capacity.?; present {
		metadata = explicit
	}

	control := 256

	if explicit, present := options.control_frame_bytes.?; present {
		control = explicit
	}

	sections := 2

	if explicit, present := options.header_sections.?; present {
		sections = explicit
	}

	push := config.role == .Client

	if explicit, present := options.enable_push.?; present {
		push = explicit
	}

	policy := Promise_Policy.Decline

	if explicit, present := options.promise_policy.?; present {
		policy = explicit
	}

	if policy < .Decline || policy > .Offer {
		return {}, HTTP2_Error.Invalid_Config
	}

	if metadata < config.initial_stream_capacity { return {}, HTTP2_Error.Invalid_Config }
	if metadata > MAX_LOCAL_ITEMS { return {}, HTTP2_Error.Invalid_Config }
	if metadata < 0 { return {}, HTTP2_Error.Invalid_Config }

	if control < (75 if options.enable_connect_protocol && config.role == .Client else 69) {
		return {}, HTTP2_Error.Invalid_Config
	}

	if control > int(MAX_FRAME_SIZE) + FRAME_HEADER_SIZE + len(CLIENT_PREFACE) {
		return {}, HTTP2_Error.Invalid_Config
	}

	if sections < 1 { return {}, HTTP2_Error.Invalid_Config }
	if sections > MAX_LOCAL_ITEMS { return {}, HTTP2_Error.Invalid_Config }
	if config.role == .Server && push { return {}, HTTP2_Error.Invalid_Config }

	return {
		bootstrap,
		protocol,
		metadata,
		control,
		sections,
		push,
		policy,
		options.enable_connect_protocol,
	}, {}
}

// Emits no I/O. Initializes the preface and initial SETTINGS bytes in bounded output
// and records their one pending ACK.
connection_init :: proc(
	c: ^Connection,
	config: Config,
	options: Engine_Options,
	allocator: mem.Allocator,
) -> Error {
	if c == nil || c._self != nil || c._state != nil || c._busy {
		return .Invalid_State
	}

	resolved, error := config_resolve(config)

	if error != nil {
		return error
	}

	selected, option_error := connection_options_resolve(resolved, options)

	if option_error != nil {
		return option_error
	}

	c._busy = true
	bootstrap: Resources

	if error = resources_init(&bootstrap, resolved.scope, allocator); error != nil {
		c._busy = false
		return error
	}

	state_slice, allocation := stream_metadata_allocate(
		Connection_State,
		1,
		resources_allocator(&bootstrap),
	)

	if allocation != nil {
		resources_destroy(&bootstrap)
		c._busy = false
		return allocation
	}

	state := &state_slice[0]
	state._allocator = resources_allocator(&bootstrap)
	state._config = resolved
	state._options = selected

	if error = resources_init(&state._resources, resolved.scope, state._allocator); error != nil {
		delete(state_slice, state._allocator)
		resources_destroy(&bootstrap)
		c._busy = false
		return error
	}

	resources_destroy(&bootstrap)
	failure := connection_state_init(state)

	if failure != nil {
		connection_state_destroy(state)
		c._busy = false
		return failure
	}

	c._state = state
	c._self = c
	c._busy = false

	return {}
}

connection_state_init :: proc(s: ^Connection_State) -> Error {
	config, options, allocator := s._config, s._options, s._allocator

	if error := stream_map_init(
		&s._streams,
		{ config.role, 0, config.limits.streams, config.limits.reserved_streams },
		allocator,
	); error != nil {
		return error
	}

	if error := connection_runtime_reserve(s, config.initial_stream_capacity); error != nil {
		return error
	}

	limits := hpack.DEFAULT_LIMITS
	limits.table_bytes = options.protocol_table_capacity
	limits.encoded_block_bytes = u32(config.limits.header_block_bytes)
	limits.decoded_field_bytes = u32(config.limits.header_list_bytes)
	limits.fields = u32(config.limits.header_fields)
	limits.string_bytes = min(u32(config.limits.header_list_bytes), hpack.MAX_STRING_BYTES)

	if error := hpack.encoder_init(&s._encoder, limits, INITIAL_HEADER_TABLE_SIZE, allocator);
	   error != nil {
		return connection_hpack_error(error)
	}

	if error := hpack.decoder_init(&s._decoder, limits, INITIAL_HEADER_TABLE_SIZE, allocator);
	   error != nil {
		return connection_hpack_error(error)
	}

	// Choosing less than peer allowance is legal. Encoder policy stays bounded
	// by local target; decoder context remains initial4096 until ordered ACK.
	// A local reserve/target is not peer permission: before peer SETTINGS,
	// the encoder is still limited by RFC9113's initial4096 allowance.
	initial_choice := min(u32(config.limits.hpack_table_bytes), INITIAL_HEADER_TABLE_SIZE)

	if error := hpack.encoder_set_allowed(&s._encoder, initial_choice); error != nil {
		return connection_hpack_error(error)
	}

	if error := settings_pending_init(
		&s._local_settings,
		config.role,
		config.limits.pending_settings,
		allocator,
	);
	   error != nil {
		return error
	}

	s._peer, _ = initial_peer_settings(Role.Server if config.role == .Client else Role.Client)
	// Received DATA lives in each stream's receive buffer (Receive_Buffer),
	// not in the pool: the pool holds header sections only.
	pool, error := detached_pool_create(
		options.header_sections,
		0,
		limits,
		config.scope,
		allocator,
		config.limits.retained_body_bytes,
	)

	if error != nil {
		return error
	}

	s._pool = pool
	if error = events_init(
		&s._events,
		s._streams._owner_id,
		config.limits.events,
		allocator,
	); error != nil {
		return error
	}

	if error = control_init(
		&s._output,
		config.limits.control_frames,
		options.control_frame_bytes,
		allocator,
	);
	   error != nil {
		return error
	}

	if error = control_initial(s); error != nil {
		return error
	}

	if error = inbound_init(s); error != nil {
		return error
	}

	outgoing, send_error := send_pool_create(
		config.limits.body_chunks,
		config.limits.retained_body_bytes,
		&s._resources,
	)

	if send_error != nil {
		return send_error
	}

	s._send._pool = outgoing

	return {}
}

connection_reserve_streams :: proc(c: ^Connection, capacity: int) -> Error {
	if !connection_valid(c) || c._busy || control_settings_active(c._state) {
		return .Invalid_State
	}

	c._busy = true
	error := connection_runtime_reserve(c._state, capacity)
	c._busy = false

	return error
}

connection_runtime_reserve :: proc(s: ^Connection_State, capacity: int) -> Error {
	if capacity < 0 || capacity > s._options.max_stream_capacity {
		return HTTP2_Error.Invalid_Config
	}

	old := s._runtime

	if capacity <= len(old) {
		return {}
	}

	next, allocation := stream_metadata_allocate(^Stream_Runtime, capacity, s._allocator)

	if allocation != nil {
		return allocation
	}

	copy(next, old)
	created := len(old)
	failure: Error

	for i in len(old) ..< capacity {
		cell, cell_allocation := stream_metadata_allocate(Stream_Runtime, 1, s._allocator)

		if cell_allocation != nil {
			failure = cell_allocation

			break
		}

		runtime := &cell[0]

		if error := owned_queue_init(
			&runtime._send_queue,
			s._config.limits.body_chunks,
			s._config.limits.retained_body_bytes,
			s._config.scope,
			s._allocator,
			on_demand = true,
		); error != nil {
			delete(cell, s._allocator)
			failure = error
			break
		}

		runtime._send_window, runtime._receive_window = INITIAL_WINDOW_SIZE, INITIAL_WINDOW_SIZE
		runtime._receive_held = 0
		runtime._receive_grown = 0
		next[i] = runtime
		created += 1
	}

	if failure == nil {
		failure = stream_map_reserve(&s._streams, capacity)
	}

	if failure != nil {
		for runtime in next[len(old):created] {
			connection_runtime_destroy(runtime, s._allocator)
		}

		delete(next, s._allocator)
		return failure
	}

	s._runtime = next
	// No state mutation after old-index disposal; cells stay at exact addresses.
	delete(old, s._allocator)

	return {}
}

connection_runtime_destroy :: proc(runtime: ^Stream_Runtime, allocator: mem.Allocator) {
	if runtime == nil {
		return
	}

	lifetime := runtime._lifetime
	runtime._lifetime = nil
	owned_queue_destroy(&runtime._send_queue)
	receive_buffer_destroy(&runtime._receive_buffer, allocator)
	stream_lifetime_release(&lifetime)
	lifecycle_runtime_destroy(runtime)
	free(runtime, allocator)
}

connection_stats :: proc(c: ^Connection) -> (Connection_Stats, bool) {
	if !connection_valid(c) || c._busy {
		return {}, false
	}

	s := c._state
	receive_unproductive_settle(s)
	map_stats, _ := stream_map_stats(&s._streams)
	pending, _ := settings_pending_stats(&s._local_settings)
	output_bytes := 0

	for i in 0 ..< s._output._count {
		entry := &s._output._entries[(s._output._head + i) % len(s._output._entries)]
		output_bytes += len(entry.wire) + len(entry.tail) - entry.offset
	}

	binding := s._resources._binding

	return {
			owner_id = map_stats.owner_id,
			role = s._config.role,
			metadata_capacity = len(s._runtime),
			max_stream_capacity = s._options.max_stream_capacity,
			header_sections = s._options.header_sections,
			data_slots = 0,
			hpack_table_target = u32(s._config.limits.hpack_table_bytes),
			protocol_table_capacity = s._options.protocol_table_capacity,
			control_frame_bytes = s._options.control_frame_bytes,
			output_capacity = len(s._output._entries),
			output_count = s._output._count,
			output_bytes = output_bytes,
			output_borrowed = s._output._borrowed,
			event_borrowed = events_borrowed(&s._events),
			output_generation_exhausted = s._output._generation_exhausted,
			local_settings_pending = pending.count,
			unproductive_left = s._inbound._unproductive_left,
			managed_binding = binding != (budget.Binding{}),
			binding = budget.stats(binding),
		},
		true
}

// Borrowed views and active mutator reentry reject with owner unchanged. Hosts
// must separately quiesce OS I/O. Detached owners retain their independent pool.
connection_destroy :: proc(c: ^Connection) -> Error {
	if c == nil {
		return {}
	}

	if c._busy {
		return .Invalid_State
	}

	if c._self == nil && c._state == nil {
		return {}
	}

	if !connection_valid(c) {
		return .Invalid_State
	}

	s := c._state

	if s._output._borrowed || events_borrowed(&s._events) {
		return .Invalid_State
	}

	c^ = {}
	// Callback can now physically free c; never access that header again.
	connection_state_destroy(s)

	return {}
}

connection_state_destroy :: proc(s: ^Connection_State) {
	allocator := s._allocator
	inbound_destroy(s)
	lifecycle_state_destroy(s)
	control_destroy(&s._output)
	_ = events_destroy(&s._events)
	detached_pool_release(&s._pool)

	for runtime in s._runtime {
		connection_runtime_destroy(runtime, allocator)
	}

	delete(s._runtime, allocator)
	send_pool_release(&s._send._pool)
	settings_pending_destroy(&s._local_settings)
	hpack.decoder_destroy(&s._decoder)
	hpack.encoder_destroy(&s._encoder)
	stream_map_destroy(&s._streams)
	resources_destroy(&s._resources)
	// The managed state allocation itself retains its binding through this Free.
	free(s, allocator)
}

connection_valid :: proc(c: ^Connection) -> bool {
	return c != nil && c._self == c && c._state != nil
}

connection_hpack_error :: proc(error: hpack.Error) -> Error {
	if allocation, failed := error.(mem.Allocator_Error); failed {
		return allocation
	}

	if error == .Invalid_Config {
		return HTTP2_Error.Invalid_Config
	}

	return .Invalid_State
}

// New receive allocations preserve typed scope admission errors when a managed
// Binding exists. The generic allocator boundary otherwise reports actual OOM.
connection_bytes :: proc(s: ^Connection_State, size, alignment: int) -> ([]u8, Error) {
	if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return nil, .Invalid_Input
	}

	if size == 0 {
		return nil, {}
	}

	// s._allocator is the Binding's allocator whenever s._resources has one.
	storage, error := budget.allocate_pinned(s._allocator, size, alignment)

	if error != nil {
		return nil, resource_error(error)
	}

	return storage, {}
}

// RFC8441 permission is directional: only a client that received the server's
// setting may originate :protocol. A server supports it once locally advertised.
connection_connect_protocol :: proc(c: ^Connection) -> (send, receive: bool, valid: bool) {
	if !connection_valid(c) || c._busy {
		return false, false, false
	}

	s := c._state
	local, _ := settings_pending_stats(&s._local_settings)

	return s._config.role == .Client && s._peer.enable_connect_protocol,
		s._config.role == .Server && local.advertised.enable_connect_protocol,
		true
}

// Min/max cumulative deltas retain every ordered duplicate, not just final
// settings. The HPACK host bridges minimum then final table size at its proper
// directional synchronization boundary. An ACK record retains the same minima.
Settings_Preview :: struct {
	next:                                                                     Peer_Settings,
	initial_window_delta, min_initial_window_delta, max_initial_window_delta: i64,
	min_header_table_size:                                                    u32,
	header_table_size_changed:                                                bool,
}

settings_state_valid :: proc(current: Peer_Settings, sender: Role) -> bool {
	return(
		(sender == .Client || sender == .Server) &&
		!(sender == .Server && current.enable_push) &&
		current.initial_window_size <= u32(MAX_WINDOW_SIZE) &&
		current.max_frame_size >= INITIAL_MAX_FRAME_SIZE &&
		current.max_frame_size <= MAX_FRAME_SIZE \
	)
}

settings_work_validate :: proc(count: int, malformed: bool, windows, work_limit: int) -> Error {
	if work_limit < 0 { return .Invalid_Input }
	if work_limit > MAX_LOCAL_ITEMS { return .Invalid_Input }
	if windows < 0 { return .Invalid_Input }
	if windows > MAX_LOCAL_ITEMS { return .Invalid_Input }
	if malformed { return .Invalid_Input }

	if count > work_limit || windows > (work_limit - count) / 2 {
		return HTTP2_Error.Limit_Exceeded
	}

	return {}
}

// What a peer may not send in SETTINGS fails with the RFC's Error_Code; it is
// always a connection error (RFC 9113 section 6.5.2), so settings_preview,
// settings_peer_apply and settings_pending_ack return the Error alone.
settings_preview :: proc {
	settings_preview_entries,
	settings_preview_payload,
}

settings_preview_entries :: proc(
	current: Peer_Settings,
	sender: Role,
	entries: []Setting,
	work_limit: int,
) -> (
	Settings_Preview,
	Error,
) {
	if !settings_state_valid(current, sender) {
		return {}, .Invalid_State
	}

	if error := settings_work_validate(len(entries), false, 0, work_limit); error != nil {
		return {}, error
	}

	preview := settings_preview_begin(current)

	for entry in entries {
		if error := settings_preview_entry(&preview, current, sender, entry); error != nil {
			return {}, error
		}
	}

	return preview, {}
}

settings_preview_payload :: proc(
	current: Peer_Settings,
	sender: Role,
	payload: Settings_Payload,
	work_limit: int,
) -> (
	Settings_Preview,
	Error,
) {
	if payload.ack {
		return {}, .Invalid_Input
	}

	if !settings_state_valid(current, sender) {
		return {}, .Invalid_State
	}

	wire := payload.wire

	if error := settings_work_validate(len(wire) / 6, len(wire) % 6 != 0, 0, work_limit);
	   error != nil {
		return {}, error
	}

	preview := settings_preview_begin(current)

	for i := 0; i < len(wire); i += 6 {
		entry := Setting{ Setting_ID(u16(wire[i]) << 8 | u16(wire[i + 1])), frame_u32(wire, i + 2) }

		if error := settings_preview_entry(&preview, current, sender, entry); error != nil {
			return {}, error
		}
	}

	return preview, {}
}

settings_preview_begin :: proc(current: Peer_Settings) -> Settings_Preview {
	return { next = current, min_header_table_size = current.header_table_size }
}

settings_preview_entry :: proc(
	preview: ^Settings_Preview,
	current: Peer_Settings,
	sender: Role,
	entry: Setting,
) -> Error {
	switch entry.id {
	case .Header_Table_Size:
		preview.next.header_table_size = entry.value
		preview.min_header_table_size = min(preview.min_header_table_size, entry.value)
		preview.header_table_size_changed = true
	case .Enable_Push:
		if entry.value > 1 || (sender == .Server && entry.value != 0) {
			return Error_Code.Protocol_Error
		}

		preview.next.enable_push = entry.value != 0
	case .Enable_Connect_Protocol:
		if entry.value > 1 || preview.next.enable_connect_protocol && entry.value == 0 {
			return Error_Code.Protocol_Error
		}

		preview.next.enable_connect_protocol = entry.value != 0
	case .Max_Concurrent_Streams:
		preview.next.max_concurrent_streams = entry.value
	case .Initial_Window_Size:
		if entry.value > u32(MAX_WINDOW_SIZE) {
			return Error_Code.Flow_Control_Error
		}

		preview.next.initial_window_size = entry.value
		preview.initial_window_delta = i64(entry.value) - i64(current.initial_window_size)
		preview.min_initial_window_delta = min(
			preview.min_initial_window_delta,
			preview.initial_window_delta,
		)
		preview.max_initial_window_delta = max(
			preview.max_initial_window_delta,
			preview.initial_window_delta,
		)
	case .Max_Frame_Size:
		if entry.value < INITIAL_MAX_FRAME_SIZE || entry.value > MAX_FRAME_SIZE {
			return Error_Code.Protocol_Error
		}

		preview.next.max_frame_size = entry.value
	case .Max_Header_List_Size:
		preview.next.max_header_list_size = entry.value
	case: // Unknown numeric identifiers are ignored, including duplicates.
	}

	return {}
}

// The host supplies exactly the active directional send windows. Connection
// window is not an argument. Work is entries+two passes over windows; no hidden
// routing/admission. On peer errors memory is preserved, but the host must close
// the connection: this is not a recoverable rollback of received wire effects.
settings_peer_apply :: proc {
	settings_peer_apply_entries,
	settings_peer_apply_payload,
}

settings_peer_apply_entries :: proc(
	current: ^Peer_Settings,
	sender: Role,
	entries: []Setting,
	stream_windows: []i64,
	work_limit: int,
) -> (
	Settings_Preview,
	Error,
) {
	if current == nil {
		return {}, .Invalid_Input
	}

	if error := settings_work_validate(len(entries), false, len(stream_windows), work_limit);
	   error != nil {
		return {}, error
	}

	source := (cast([^]u8)raw_data(entries))[:len(entries) * size_of(Setting)]

	if settings_peer_aliased(current, stream_windows, source) {
		return {}, .Overlapping_Buffers
	}

	preview, error := settings_preview_entries(current^, sender, entries, work_limit)

	if error != nil {
		return {}, error
	}

	return settings_peer_commit(current, preview, stream_windows)
}

settings_peer_apply_payload :: proc(
	current: ^Peer_Settings,
	sender: Role,
	payload: Settings_Payload,
	stream_windows: []i64,
	work_limit: int,
) -> (
	Settings_Preview,
	Error,
) {
	if payload.ack {
		return {}, .Invalid_Input
	}

	if current == nil {
		return {}, .Invalid_Input
	}

	wire := payload.wire

	if error := settings_work_validate(
		len(wire) / 6,
		len(wire) % 6 != 0,
		len(stream_windows),
		work_limit,
	);
	   error != nil {
		return {}, error
	}

	if settings_peer_aliased(current, stream_windows, wire) {
		return {}, .Overlapping_Buffers
	}

	preview, error := settings_preview_payload(current^, sender, payload, work_limit)

	if error != nil {
		return {}, error
	}

	return settings_peer_commit(current, preview, stream_windows)
}

settings_peer_aliased :: proc(
	current: ^Peer_Settings,
	stream_windows: []i64,
	source_bytes: []u8,
) -> bool {
	state_bytes := (cast([^]u8)current)[:size_of(Peer_Settings)]
	window_bytes := (cast([^]u8)raw_data(stream_windows))[:len(stream_windows) * size_of(i64)]

	return(
		bytes.alias(state_bytes, window_bytes) ||
		bytes.alias(state_bytes, source_bytes) ||
		bytes.alias(window_bytes, source_bytes) 	)
}

settings_peer_commit :: proc(
	current: ^Peer_Settings,
	preview: Settings_Preview,
	stream_windows: []i64,
) -> (
	Settings_Preview,
	Error,
) {
	for window in stream_windows {
		if !flow_window_valid(window, 1) { return {}, .Invalid_State }

		if window + preview.min_initial_window_delta < -MAX_WINDOW_SIZE {
			return {}, .Invalid_State
		}

		if window + preview.max_initial_window_delta > MAX_WINDOW_SIZE {
			return {}, Error_Code.Flow_Control_Error
		}
	}

	for &window in stream_windows {
		window += preview.initial_window_delta
	}

	current^ = preview.next

	return preview, {}
}

Settings_Pending_Stats :: struct {
	capacity, count:          int,
	advertised, acknowledged: Peer_Settings,
}

// Serialized, stable-address single owner. No input references or per-proposal
// allocations. Metadata capacity is independent of resource admission and I/O.
Settings_Pending :: struct {
	_self:                      ^Settings_Pending,
	_records:                   []Settings_Preview,
	_allocator:                 mem.Allocator,
	_role:                      Role,
	_head, _count:              int,
	_advertised, _acknowledged: Peer_Settings,
}

settings_pending_init :: proc(
	pending: ^Settings_Pending,
	sender: Role,
	capacity: int,
	allocator := context.allocator,
) -> Error {
	if pending == nil || pending._self != nil {
		return .Invalid_State
	}

	if capacity < 1 || capacity > MAX_LOCAL_ITEMS || allocator.procedure == nil {
		return HTTP2_Error.Invalid_Config
	}

	initial, error := initial_peer_settings(sender)

	if error != nil {
		return error
	}

	records, allocation := stream_metadata_allocate(Settings_Preview, capacity, allocator)

	if allocation != nil {
		return allocation
	}

	pending^ = {
		_self         = pending,
		_records      = records,
		_allocator    = allocator,
		_role         = sender,
		_advertised   = initial,
		_acknowledged = initial,
	}

	return {}
}

settings_pending_destroy :: proc(pending: ^Settings_Pending) {
	if pending == nil || pending._self != pending {
		return
	}

	records, allocator := pending._records, pending._allocator
	pending^ = {}
	delete(records, allocator)
}

settings_pending_stats :: proc(pending: ^Settings_Pending) -> (Settings_Pending_Stats, bool) {
	if pending == nil || pending._self != pending {
		return {}, false
	}

	return {
		len(pending._records),
		pending._count,
		pending._advertised,
		pending._acknowledged,
	}, true
}

// Commit a local proposal only after host output and dependent resource changes
// are prepared. The host then emits the exact validated ordered entries. Local
// rejection preserves queue/source. Empty SETTINGS still occupies an ACK slot.
// Receive reductions/HPACK enforcement before ACK are separate host policy.
settings_pending_propose :: proc(
	pending: ^Settings_Pending,
	entries: []Setting,
	work_limit: int,
) -> (
	Settings_Preview,
	Error,
) {
	if pending == nil || pending._self != pending {
		return {}, .Invalid_State
	}

	if pending._count == len(pending._records) {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	preview, error := settings_preview(pending._advertised, pending._role, entries, work_limit)

	if error != nil {
		// What a peer may not send, this side may not propose either.
		if _, violation := error.(Error_Code); violation {
			error = .Invalid_Input
		}

		return {}, error
	}

	source := (cast([^]u8)raw_data(entries))[:len(entries) * size_of(Setting)]
	owner := (cast([^]u8)pending)[:size_of(Settings_Pending)]
	records := (
		cast([^]u8)raw_data(pending._records)
	)[:len(pending._records) * size_of(Settings_Preview)]

	if bytes.alias(source, owner) || bytes.alias(source, records) {
		return {}, .Overlapping_Buffers
	}

	pending._records[(pending._head + pending._count) % len(pending._records)] = preview
	pending._count += 1
	pending._advertised = preview.next
	return preview, {}
}

// Returns full oldest record, preserving shrink-then-grow minima in one frame.
// ACK matching does not imply DATA delivery. The host owns timers/ACK frames.
settings_pending_ack :: proc(pending: ^Settings_Pending) -> (Settings_Preview, Error) {
	if pending == nil || pending._self != pending {
		return {}, .Invalid_State
	}

	if pending._count == 0 {
		return {}, Error_Code.Protocol_Error
	}

	record := pending._records[pending._head]
	pending._records[pending._head] = {}
	pending._head = (pending._head + 1) % len(pending._records)
	pending._count -= 1
	pending._acknowledged = record.next

	return record, {}
}

// Stable, serialized owner. Metadata allocation does not reserve stream credit.
// The scope is retained independently of the caller's connection/request arena.
Resources :: struct {
	_self:      ^Resources,
	_scope:     budget.Scope,
	_binding:   budget.Binding,
	_allocator: mem.Allocator,
}

resources_init :: proc(
	owner: ^Resources,
	scope: budget.Scope = {},
	allocator := context.allocator,
) -> Error {
	if owner == nil || owner._self != nil || allocator.procedure == nil {
		return HTTP2_Error.Invalid_Config
	}

	if budget.is_cached_allocator(allocator) || .Free not_in mem.query_features(allocator) {
		return HTTP2_Error.Invalid_Config
	}

	// The scope is retained, never closed here. A managed allocator must charge
	// a scope covering it and is retained even without a scope: the allocator
	// stores a Binding pointer that must outlive its caller. Any other allocator
	// gets a Binding on the scope.
	tree: budget.Scope_Tree
	selected, failure := budget.scope_tree_adopt_operation(&tree, scope, allocator)

	if failure != nil {
		return resource_error(failure)
	}

	owner^ = { owner, tree.operation, tree.binding, selected }

	return {}
}

resources_allocator :: proc(owner: ^Resources) -> mem.Allocator {
	if owner == nil || owner._self != owner {
		return {}
	}

	return owner._allocator
}

// Explicit active-stream admission, exactly once at the engine boundary. A host
// exchange must use this existing admission rather than reserve a second stream.
// The returned move-only lease survives resources_destroy; release after all
// stream owners have finished, including detached application buffers if needed.
resources_stream_acquire :: proc(owner: ^Resources) -> (budget.Lease, Error) {
	if owner == nil || owner._self != owner {
		return {}, .Invalid_State
	}

	if owner._scope == (budget.Scope{}) {
		return {}, {}
	}

	lease, error := budget.reserve(owner._scope, { streams = 1 })

	if error != .None {
		return {}, error
	}

	return lease, {}
}

resources_destroy :: proc(owner: ^Resources) {
	if owner == nil || owner._self != owner {
		return
	}

	binding, scope := owner._binding, owner._scope
	owner^ = {}
	budget.binding_release(&binding)
	budget.release_scope(&scope)
}

// What the allocator bound to a budget scope answered, as this engine's Error:
// the scope's refusal is itself (budget.Scope_Error), an allocator's failure is
// itself, and a scope or binding used wrongly is the caller's configuration.
resource_error :: proc(error: budget.Error) -> Error {
	switch cause in error {
	case budget.Scope_Error:
		// A scope the caller configured wrongly is not a refusal, nor is the
		// scope's own allocation.
		#partial switch cause {
		case .Invalid_Config, .Invalid_Handle, .Foreign_Root:
			return HTTP2_Error.Invalid_Config
		case .Allocation_Failed:
			return mem.Allocator_Error.Out_Of_Memory
		}

		return cause
	case mem.Allocator_Error:
		return cause
	case budget.Allocator_Error:
		#partial switch cause {
		case .Overflow:
			return budget.Scope_Error.Overflow
		case .Invalid_Config, .Invalid_Argument, .Invalid_Handle, .Invalid_Pointer:
			return HTTP2_Error.Invalid_Config
		}
	}

	return mem.Allocator_Error.Out_Of_Memory
}

// An allocation failure reported by a package that does not always keep the
// allocator's own answer: Out_Of_Memory stands in for a missing one, so the
// failure is never nil.
allocation_error :: proc(cause: mem.Allocator_Error) -> Error {
	if cause == nil {
		return mem.Allocator_Error.Out_Of_Memory
	}

	return cause
}

Stream_Action :: enum {
	Send_Headers,
	Receive_Headers,
	Send_Data,
	Receive_Data,
	Send_Reset,
	Receive_Reset,
	Send_Priority,
	Receive_Priority,
	Send_Window_Update,
	Receive_Window_Update,
	Send_Promise,
	Receive_Promise,
}

Stream_Close_Reason :: enum {
	None,
	End_Stream,
	Local_Reset,
	Remote_Reset,
}

Stream_Disposition :: enum {
	Process,
	Ignore,
	Decode_And_Discard,
}

Stream_Transition :: struct {
	state:       Stream_State,
	disposition: Stream_Disposition,
}

// Pure RFC9113 5.1 state transition. Role/new-ID/promise-parent validity is
// separate. A host must still enforce HTTP message, flow and CONTINUATION rules.
// Closed-stream grace is granted/revoked by a live connection checkpoint, never
// inferred from elapsed wall time. Discard DATA still consumes connection credit;
// Decode_And_Discard requires HPACK processing before dropping headers. A late
// PUSH_PROMISE must also reserve its promised ID before the host refuses it.
// A receive action the peer may not take fails with the RFC's Error_Code and
// the scope it ends: the stream (STREAM_CLOSED on a half-closed stream) or the
// connection. A send action fails with an HTTP2_Error, scope Local.
stream_transition :: proc(
	state: Stream_State,
	action: Stream_Action,
	end_stream := false,
	close_reason: Stream_Close_Reason = .None,
	grace := false,
) -> (
	Stream_Transition,
	Error,
	Error_Scope,
) {
	if state < .Idle || state > .Closed || action < .Send_Headers || action > .Receive_Promise {
		return {}, .Invalid_Input, .Local
	}

	is_headers := action == .Send_Headers || action == .Receive_Headers
	is_data := action == .Send_Data || action == .Receive_Data

	if end_stream && !is_headers && !is_data {
		return {}, .Invalid_Input, .Local
	}

	if action == .Send_Priority {
		return { state, .Process }, {}, .Local
	}

	if action == .Receive_Priority {
		return { state, .Ignore }, {}, .Local
	}

	receiving :=
		action == .Receive_Headers ||
		action == .Receive_Data ||
		action == .Receive_Reset ||
		action == .Receive_Window_Update ||
		action == .Receive_Promise
	if state == .Closed {
		if receiving && grace {
			if close_reason == .Local_Reset {
				if is_headers || action == .Receive_Promise {
					return { state, .Decode_And_Discard }, {}, .Local
				}

				return { state, .Ignore }, {}, .Local
			}
		}

		// A stream both sides ended may still be reset or credited by a peer
		// that acted before it read the end: those frames are ignored at any
		// time (RFC 9113 section 5.1). A checkpoint does not bound them: a
		// peer may acknowledge it and only then write a reset it had pending.
		if receiving &&
		   close_reason == .End_Stream &&
		   (action == .Receive_Reset || action == .Receive_Window_Update) {
			return { state, .Ignore }, {}, .Local
		}

		// A frame after the peer's own RST_STREAM is a stream error of type
		// STREAM_CLOSED (RFC 9113 section 5.1, closed state: a MUST). The
		// stream is already reset and gone from both sides, so there is
		// nothing left to reset; it is answered as a connection error of
		// that type, which section 5.4.1 allows for any stream error, and as
		// nghttp2 and Go answer frames on a closed stream. A second
		// RST_STREAM is ignored: an RST_STREAM never answers one.
		if receiving && close_reason == .Remote_Reset {
			if action == .Receive_Reset {
				return { state, .Ignore }, {}, .Local
			}

			return {}, Error_Code.Stream_Closed, .Connection
		}

		if receiving {
			return {}, Error_Code.Stream_Closed, .Connection
		}

		return {}, HTTP2_Error.Closed, .Local
	}

	if action == .Send_Reset || action == .Receive_Reset {
		if state == .Idle {
			if receiving {
				return {}, Error_Code.Protocol_Error, .Connection
			}

			return {}, .Invalid_State, .Local
		}

		return { .Closed, .Process }, {}, .Local
	}

	allowed := false
	next := state

	switch state {
	case .Idle:
		allowed = is_headers

		if allowed {
			next = .Open
		}
	case .Reserved_Local:
		allowed = action == .Send_Headers || action == .Receive_Window_Update

		if action == .Send_Headers {
			next = .Half_Closed_Remote
		}
	case .Reserved_Remote:
		allowed = action == .Receive_Headers || action == .Send_Window_Update

		if action == .Receive_Headers {
			next = .Half_Closed_Local
		}
	case .Open:
		allowed = true
	case .Half_Closed_Local:
		allowed = receiving || action == .Send_Window_Update

		if action == .Receive_Promise {
			allowed = true
		}
	case .Half_Closed_Remote:
		allowed = !receiving || action == .Receive_Window_Update
	case .Closed:
	}

	if !allowed {
		if !receiving {
			return {}, .Invalid_State, .Local
		}

		code := Error_Code.Protocol_Error
		scope := Error_Scope.Connection

		if state == .Half_Closed_Remote {
			code = .Stream_Closed
			scope = .Stream
		}

		return {}, code, scope
	}

	// PUSH_PROMISE does not change the associated stream. Only open or the
	// locally sending/receiving half-open side can promise; parent roles and
	// promised-stream reservation remain the connection engine's responsibility.
	if action == .Send_Promise || action == .Receive_Promise {
		if state != .Open &&
		   !(action == .Send_Promise && state == .Half_Closed_Remote) &&
		   !(action == .Receive_Promise && state == .Half_Closed_Local) {
			if receiving {
				return {}, Error_Code.Protocol_Error, .Connection
			}

			return {}, .Invalid_State, .Local
		}
	}

	if end_stream {
		if receiving {
			if next == .Half_Closed_Local {
				next = .Closed
			} else {
				next = .Half_Closed_Remote
			}

		} else {
			if next == .Half_Closed_Remote {
				next = .Closed
			} else {
				next = .Half_Closed_Local
			}
		}
	}

	return { next, .Process }, {}, .Local
}

stream_active :: proc(state: Stream_State) -> bool {
	return state == .Open || state == .Half_Closed_Local || state == .Half_Closed_Remote
}

stream_reserved :: proc(state: Stream_State) -> bool {
	return state == .Reserved_Local || state == .Reserved_Remote
}

// Local admission by the side that opened a stream: max_active bounds the
// request streams (odd ids, the client's) that are active, max_reserved the
// pushed streams (even ids, the server's) that are reserved or active, so the
// map holds their sum at most and a peer within one bound is never refused
// for the other (RFC 9113 section 5.1.2 counts streams against the endpoint
// that opened them). Not the directional peer SETTINGS concurrency limit or
// the hierarchical byte/stream budget admission.
// The host supplies the charged allocator and future resource leases separately.
Stream_Map_Config :: struct {
	role:                                       Role,
	initial_capacity, max_active, max_reserved: int,
}

Stream_Info :: struct {
	id:           u32,
	state:        Stream_State,
	close_reason: Stream_Close_Reason,
	grace:        bool,
}

Stream_Map_Stats :: struct {
	owner_id:                                                       u64,
	capacity, occupied, active, reserved, max_active, max_reserved: int,
	last_local_id, last_remote_id:                                  u32,
}

// Protocol active-state counts by initiator, independent of reserved streams
// and physical lifetime/budget retention. Query is constant time.
Stream_Directional_Stats :: struct {
	local_active, remote_active: int,
}

Stream_Slot :: struct {
	info:              Stream_Info,
	generation:        u64,
	occupied, retired: bool,
	// Closed, and the lifecycle has nothing left to do for it but its reap
	// (lifecycle_closed_settled): the sweep no longer visits it.
	settled:           bool,
	// Closed cleanly and done but for its retirement (its last frames still
	// to be written): off the sweep's list, waiting on the fresh list for the
	// lifecycle to see it retired (lifecycle_retire_closed).
	parked:            bool,
}

// Stable-address, serialized, single owner; copying does not create ownership.
// Reaping is explicit after all events/operations/grace are quiescent. Reserve
// moves metadata but handles remain valid; returned information is copied.
Stream_Map :: struct {
	_self:                         ^Stream_Map,
	_owner_id:                     u64,
	_slots:                        []Stream_Slot,
	_index, _free:                 []u32,
	_free_count:                   int,
	// The slots of the closed streams, sorted by id as _index is: the
	// lifecycle's sweep walks these (stream_map_closed_after), not the open
	// streams, which give it nothing to do.
	_closed:                       []u32,
	_closed_count:                 int,
	// The closed streams the sweep still visits, sorted by id as _closed is:
	// those not settled (stream_map_settle). A stream that only waits for its
	// reap costs the sweep nothing.
	_sweep:                        []u32,
	_sweep_count:                  int,
	// The streams that closed since the last public call that retires them
	// inline (lifecycle_retire_closed): handles, since a stream may be reaped
	// before. Bounded by the slots; one that does not fit is left to the
	// sweep.
	_fresh:                        []Stream_Handle,
	_fresh_count:                  int,
	// The closed streams off the sweep's list (settled or parked), which
	// wait for their reap: _closed_count - _sweep_count.
	_off_sweep:                    int,
	_allocator:                    mem.Allocator,
	_config:                       Stream_Map_Config,
	_active, _reserved, _occupied: int,
	_local_active, _remote_active: int,
	_last_local, _last_remote:     u32,
	// Streams closed by END_STREAM in both directions, ever.
	_completed:                    u64,
	// Streams opened or reserved, ever (receive_window_update_free).
	_opened:                       u64,
	// The record of the peer's last STREAM_REMOTE_WINDOW stream identifiers
	// (stream_map_record): one bit each in a ring indexed by id >> 1, set
	// when the peer opened the identifier, and in _remote_refused when this
	// side refused or ignored that stream without tracking it.
	_remote_opened:                [STREAM_REMOTE_WINDOW / 64]u64,
	_remote_refused:               [STREAM_REMOTE_WINDOW / 64]u64,
}

// How many of the peer's most recent stream identifiers (of its parity, up
// to and including the highest it used) the stream map remembers as opened
// or skipped: 256 octets per connection, whatever the number of streams. A
// peer's identifiers only grow (RFC 9113 section 5.1.1), so the record is a
// window that slides with the highest one: an identifier older than the
// window is reported as .Unknown and keeps the tolerant handling, a frame
// on it dropped as before. 1024 identifiers cover far more streams than a
// peer keeps in flight at the default concurrency (100).
STREAM_REMOTE_WINDOW :: 1024

// What the stream map knows of a stream identifier it no longer tracks that is
// not idle (stream_map_record).
Stream_Record :: enum {
	// Not known: older than STREAM_REMOTE_WINDOW, or idle.
	Unknown,
	// The peer skipped it: closed without ever being opened (RFC 9113 section
	// 5.1.1), so a frame on it is a PROTOCOL_ERROR.
	Skipped,
	// Opened (by either side), then closed and reaped. Reaping waits for the
	// grace of a local reset, so a frame on it now is the peer's fault: a
	// STREAM_CLOSED error (section 5.1).
	Opened,
	// The peer opened it and this side refused or ignored it without
	// tracking it (REFUSED_STREAM, a stream above a GOAWAY's last stream ID, a
	// declined promise). Frames the peer sent before it saw that may still
	// arrive, and are dropped.
	Refused,
}

stream_owner_mutex: sync.Mutex
stream_owner_serial: u64

stream_map_init :: proc(
	registry: ^Stream_Map,
	config: Stream_Map_Config,
	allocator := context.allocator,
) -> Error {
	if registry == nil || registry._self != nil {
		return .Invalid_State
	}

	if (config.role != .Client && config.role != .Server) { return HTTP2_Error.Invalid_Config }
	if config.initial_capacity < 0 { return HTTP2_Error.Invalid_Config }
	if config.initial_capacity > MAX_LOCAL_ITEMS { return HTTP2_Error.Invalid_Config }
	if config.max_active < 0 { return HTTP2_Error.Invalid_Config }
	if config.max_active > MAX_LOCAL_ITEMS { return HTTP2_Error.Invalid_Config }
	if config.max_reserved < 0 { return HTTP2_Error.Invalid_Config }
	if config.max_reserved > MAX_LOCAL_ITEMS { return HTTP2_Error.Invalid_Config }
	if allocator.procedure == nil { return HTTP2_Error.Invalid_Config }

	slots, ae := stream_metadata_allocate(Stream_Slot, config.initial_capacity, allocator)

	if ae != nil {
		return ae
	}

	index, ie := stream_metadata_allocate(u32, config.initial_capacity, allocator)

	if ie != nil {
		delete(slots, allocator)
		return ie
	}

	free, fe := stream_metadata_allocate(u32, config.initial_capacity, allocator)

	if fe != nil {
		delete(index, allocator)
		delete(slots, allocator)
		return fe
	}

	closed, ce := stream_metadata_allocate(u32, config.initial_capacity, allocator)

	if ce != nil {
		delete(free, allocator)
		delete(index, allocator)
		delete(slots, allocator)
		return ce
	}

	sweep, se := stream_metadata_allocate(u32, config.initial_capacity, allocator)

	if se != nil {
		delete(closed, allocator)
		delete(free, allocator)
		delete(index, allocator)
		delete(slots, allocator)
		return se
	}

	fresh, re := stream_metadata_allocate(Stream_Handle, config.initial_capacity, allocator)

	if re != nil {
		delete(sweep, allocator)
		delete(closed, allocator)
		delete(free, allocator)
		delete(index, allocator)
		delete(slots, allocator)
		return re
	}

	for i in 0 ..< len(free) {
		free[i] = u32(len(free) - 1 - i)
	}

	sync.mutex_lock(&stream_owner_mutex)

	if stream_owner_serial == max(u64) {
		sync.mutex_unlock(&stream_owner_mutex)
		delete(fresh, allocator)
		delete(sweep, allocator)
		delete(closed, allocator)
		delete(free, allocator)
		delete(index, allocator)
		delete(slots, allocator)
		return HTTP2_Error.Limit_Exceeded
	}

	stream_owner_serial += 1
	owner := stream_owner_serial
	sync.mutex_unlock(&stream_owner_mutex)
	registry^ = {
		_self       = registry,
		_owner_id   = owner,
		_slots      = slots,
		_index      = index,
		_free       = free,
		_free_count = len(free),
		_closed     = closed,
		_sweep      = sweep,
		_fresh      = fresh,
		_allocator  = allocator,
		_config     = config,
	}

	return {}
}

stream_map_destroy :: proc(registry: ^Stream_Map) {
	if !stream_map_valid(registry) {
		return
	}

	slots, index, free, allocator := registry._slots, registry._index, registry._free,
		registry._allocator
	closed, sweep, fresh := registry._closed, registry._sweep, registry._fresh
	registry^ = {}
	delete(fresh, allocator)
	delete(sweep, allocator)
	delete(closed, allocator)
	delete(free, allocator)
	delete(index, allocator)
	delete(slots, allocator)
}

stream_map_reserve :: proc(registry: ^Stream_Map, capacity: int) -> Error {
	if !stream_map_valid(registry) {
		return .Invalid_State
	}

	if capacity < 0 || capacity > MAX_LOCAL_ITEMS {
		return HTTP2_Error.Invalid_Config
	}

	if capacity <= len(registry._slots) {
		return {}
	}

	allocator := registry._allocator
	next, ae := stream_metadata_allocate(Stream_Slot, capacity, allocator)

	if ae != nil {
		return ae
	}

	index, ie := stream_metadata_allocate(u32, capacity, allocator)

	if ie != nil {
		delete(next, allocator)
		return ie
	}

	free, fe := stream_metadata_allocate(u32, capacity, allocator)

	if fe != nil {
		delete(index, allocator)
		delete(next, allocator)
		return fe
	}

	closed, ce := stream_metadata_allocate(u32, capacity, allocator)

	if ce != nil {
		delete(free, allocator)
		delete(index, allocator)
		delete(next, allocator)
		return ce
	}

	sweep, se := stream_metadata_allocate(u32, capacity, allocator)

	if se != nil {
		delete(closed, allocator)
		delete(free, allocator)
		delete(index, allocator)
		delete(next, allocator)
		return se
	}

	fresh, re := stream_metadata_allocate(Stream_Handle, capacity, allocator)

	if re != nil {
		delete(sweep, allocator)
		delete(closed, allocator)
		delete(free, allocator)
		delete(index, allocator)
		delete(next, allocator)
		return re
	}

	copy(next, registry._slots)
	copy(index, registry._index[:registry._occupied])
	copy(free, registry._free[:registry._free_count])
	copy(closed, registry._closed[:registry._closed_count])
	copy(sweep, registry._sweep[:registry._sweep_count])
	copy(fresh, registry._fresh[:registry._fresh_count])
	old_capacity := len(registry._slots)

	for i in old_capacity ..< capacity {
		free[registry._free_count + capacity - 1 - i] = u32(i)
	}

	old_slots, old_index, old_free := registry._slots, registry._index, registry._free
	old_closed, old_sweep, old_fresh := registry._closed, registry._sweep, registry._fresh
	registry._slots, registry._index, registry._free = next, index, free
	registry._closed, registry._sweep, registry._fresh = closed, sweep, fresh
	registry._free_count += capacity - old_capacity
	delete(old_fresh, allocator)
	delete(old_sweep, allocator)
	delete(old_closed, allocator)
	delete(old_free, allocator)
	delete(old_index, allocator)
	delete(old_slots, allocator)

	return {}
}

stream_map_stats :: proc(registry: ^Stream_Map) -> (Stream_Map_Stats, bool) {
	if !stream_map_valid(registry) {
		return {}, false
	}

	return {
			registry._owner_id,
			len(registry._slots),
			registry._occupied,
			registry._active,
			registry._reserved,
			registry._config.max_active,
			registry._config.max_reserved,
			registry._last_local,
			registry._last_remote,
		},
		true
}

stream_map_directional_stats :: proc(registry: ^Stream_Map) -> (Stream_Directional_Stats, bool) {
	if !stream_map_valid(registry) {
		return {}, false
	}

	assert(
		registry._local_active >= 0 &&
		registry._remote_active >= 0 &&
		registry._local_active + registry._remote_active == registry._active,
	)

	return { registry._local_active, registry._remote_active }, true
}

stream_map_get :: proc(registry: ^Stream_Map, handle: Stream_Handle) -> (Stream_Info, bool) {
	slot := stream_map_slot(registry, handle)

	if slot == nil {
		return {}, false
	}

	return slot.info, true
}

stream_map_find :: proc(registry: ^Stream_Map, id: u32) -> (Stream_Handle, bool) {
	if !stream_map_valid(registry) || id == 0 || id > MAX_STREAM_ID {
		return {}, false
	}

	position, found := stream_map_index(registry, id)

	if !found {
		return {}, false
	}

	i := registry._index[position]
	slot := &registry._slots[i]

	return { registry._owner_id, i, slot.generation, id }, true
}

// Missing old IDs are implicitly closed; new IDs are idle. Promise-parent,
// compressed-header synchronization and closed-stream race processing are host
// obligations even if a retained record has already been explicitly reaped.
stream_map_state :: proc(registry: ^Stream_Map, id: u32) -> (Stream_State, bool) {
	if !stream_map_valid(registry) || id == 0 || id > MAX_STREAM_ID {
		return {}, false
	}

	if handle, found := stream_map_find(registry, id); found {
		info, _ := stream_map_get(registry, handle)

		return info.state, true
	}

	local := (id & 1 == 1) == (registry._config.role == .Client)
	last := registry._last_remote

	if local {
		last = registry._last_local
	}

	if id <= last {
		return .Closed, true
	}

	return .Idle, true
}

// Records that the peer used stream identifier id, above every identifier it
// used before: the identifiers it skipped on the way are closed without having
// been opened (RFC 9113 section 5.1.1). refused: this side does not track
// the stream (Stream_Record.Refused). The work is bounded by
// STREAM_REMOTE_WINDOW.
stream_map_observe_remote :: proc(registry: ^Stream_Map, id: u32, refused: bool) {
	assert(id > registry._last_remote)
	gap := u32(STREAM_REMOTE_WINDOW)

	if registry._last_remote != 0 {
		gap = min(gap, (id - registry._last_remote) / 2)
	}

	for k in 0 ..< gap {
		bit := ((id >> 1) - k) % STREAM_REMOTE_WINDOW
		registry._remote_opened[bit / 64] &~= 1 << (bit % 64)
		registry._remote_refused[bit / 64] &~= 1 << (bit % 64)
	}

	bit := (id >> 1) % STREAM_REMOTE_WINDOW
	registry._remote_opened[bit / 64] |= 1 << (bit % 64)
	if refused {
		registry._remote_refused[bit / 64] |= 1 << (bit % 64)
	}

	registry._last_remote = id
}

// What the map knows of stream identifier id when no stream record holds it
// (Stream_Record). Every identifier this side used was opened; of the peer's,
// the last STREAM_REMOTE_WINDOW are remembered.
stream_map_record :: proc(registry: ^Stream_Map, id: u32) -> Stream_Record {
	if !stream_map_valid(registry) || id == 0 || id > MAX_STREAM_ID {
		return .Unknown
	}

	if (id & 1 == 1) == (registry._config.role == .Client) {
		return .Opened if id <= registry._last_local else .Unknown
	}

	last := registry._last_remote

	if id > last || (last - id) / 2 >= STREAM_REMOTE_WINDOW {
		return .Unknown
	}

	bit := (id >> 1) % STREAM_REMOTE_WINDOW

	if registry._remote_opened[bit / 64] & (1 << (bit % 64)) == 0 {
		return .Skipped
	}

	if registry._remote_refused[bit / 64] & (1 << (bit % 64)) != 0 {
		return .Refused
	}

	return .Opened
}

// A local admission failure consumes no stream ID. Server-created streams must
// be promises; client-created streams are requests. Associated promise validity
// must already have been checked by the engine before calling this registry.
stream_map_local :: proc(
	registry: ^Stream_Map,
	promised := false,
	end_stream := false,
) -> (Stream_Handle, Error) {
	if !stream_map_valid(registry) {
		return {}, .Invalid_State
	}

	if promised != (registry._config.role == .Server) || (promised && end_stream) {
		return {}, .Invalid_Input
	}

	id := u32(1)

	if registry._config.role == .Server {
		id = 2
	}

	if registry._last_local != 0 {
		if registry._last_local > MAX_STREAM_ID - 2 {
			return {}, HTTP2_Error.Limit_Exceeded
		}

		id = registry._last_local + 2
	}

	state := Stream_State.Open

	if promised {
		state = .Reserved_Local
	} else if end_stream {
		state = .Half_Closed_Local
	}

	handle, error := stream_map_admit(registry, id, state)

	if error == nil {
		registry._last_local = id
	}

	return handle, error
}

// Observing a valid new peer ID is irreversible even if local admission refuses
// it. Refused/skipped IDs cannot later reopen. No metadata owner is created on
// refusal; the caller must finish required HPACK processing and send refusal.
// Scope Connection: the peer used an ID it may not (Error_Code). Scope Stream:
// local admission refused a valid stream; the error is this side's cause and
// the stream is refused with REFUSED_STREAM. Scope Local: a bad call.
stream_map_remote :: proc(
	registry: ^Stream_Map,
	id: u32,
	promised := false,
	end_stream := false,
) -> (
	Stream_Handle,
	Error,
	Error_Scope,
) {
	if !stream_map_valid(registry) {
		return {}, .Invalid_State, .Local
	}

	if promised && end_stream {
		return {}, .Invalid_Input, .Local
	}

	if promised != (registry._config.role == .Client) {
		return {}, Error_Code.Protocol_Error, .Connection
	}

	remote_odd := registry._config.role == .Server

	if id == 0 || id > MAX_STREAM_ID || (id & 1 == 1) != remote_odd || id <= registry._last_remote {
		return {}, Error_Code.Protocol_Error, .Connection
	}

	state := Stream_State.Open

	if promised {
		state = .Reserved_Remote
	} else if end_stream {
		state = .Half_Closed_Remote
	}

	handle, error := stream_map_admit(registry, id, state)
	stream_map_observe_remote(registry, id, error != nil)
	if error != nil {
		// Local admission refused a valid new stream: the error is this
		// side's cause, and the stream is the one to refuse (REFUSED_STREAM).
		return handle, error, .Stream
	}

	return handle, nil, .Local
}

stream_map_step :: proc(
	registry: ^Stream_Map,
	handle: Stream_Handle,
	action: Stream_Action,
	end_stream := false,
) -> (
	Stream_Disposition,
	Error,
	Error_Scope,
) {
	slot := stream_map_slot(registry, handle)

	if slot == nil {
		return {}, .Invalid_State, .Local
	}

	next, error, scope := stream_transition(
		slot.info.state,
		action,
		end_stream,
		slot.info.close_reason,
		slot.info.grace,
	)

	if error != nil {
		return {}, error, scope
	}

	old := slot.info.state
	// A reserved push that activates stays within its count; any other way
	// into an active or reserved state takes room.
	if !stream_active(old) &&
	   !stream_reserved(old) &&
	   !stream_map_room(registry, slot.info.id, next.state) {
		return {}, HTTP2_Error.Limit_Exceeded, .Local
	}

	if stream_active(old) {
		registry._active -= 1
	}

	if stream_reserved(old) {
		registry._reserved -= 1
	}

	if stream_active(next.state) {
		registry._active += 1
	}

	if stream_reserved(next.state) {
		registry._reserved += 1
	}

	if stream_active(old) != stream_active(next.state) {
		delta := 1 if stream_active(next.state) else -1

		if (slot.info.id & 1 == 1) == (registry._config.role == .Client) {
			registry._local_active += delta
		} else {
			registry._remote_active += delta
		}
	}

	slot.info.state = next.state
	if old != .Closed && next.state == .Closed {
		// Only a local reset gets grace: the peer may have sent anything
		// before it read the RST_STREAM, so the stream keeps tolerating its
		// frames until a checkpoint shows the reset was read. On a stream
		// both sides ended the peer may only still send WINDOW_UPDATE or
		// RST_STREAM, which stream_transition ignores at any time, and on
		// one the peer reset the frames are its fault whenever they come:
		// neither waits for a checkpoint.
		slot.info.close_reason = .End_Stream
		slot.info.grace = false

		if action == .Send_Reset {
			slot.info.close_reason = .Local_Reset
			slot.info.grace = true
		}

		if action == .Receive_Reset {
			slot.info.close_reason = .Remote_Reset
		}

		if slot.info.close_reason == .End_Stream {
			registry._completed += 1
		}

		position, _ := stream_map_closed_position(registry, slot.info.id)
		count := registry._closed_count
		copy(registry._closed[position + 1:count + 1], registry._closed[position:count])
		registry._closed[position] = handle.slot
		registry._closed_count += 1
		stream_map_sweep_insert(registry, handle.slot)

		if registry._fresh_count < len(registry._fresh) {
			registry._fresh[registry._fresh_count] = handle
			registry._fresh_count += 1
		}
	}

	return next.disposition, {}, .Local
}

stream_map_end_grace :: proc(registry: ^Stream_Map, handle: Stream_Handle) -> Error {
	slot := stream_map_slot(registry, handle)

	if slot == nil || slot.info.state != .Closed {
		return .Invalid_State
	}

	slot.info.grace = false

	return {}
}

stream_map_reap :: proc(registry: ^Stream_Map, handle: Stream_Handle) -> Error {
	slot := stream_map_slot(registry, handle)

	if slot == nil || slot.info.state != .Closed || slot.info.grace {
		return .Invalid_State
	}

	position, found := stream_map_index(registry, slot.info.id)

	if !found {
		return .Invalid_State
	}

	copy(
		registry._index[position:registry._occupied - 1],
		registry._index[position + 1:registry._occupied],
	)
	registry._occupied -= 1
	registry._index[registry._occupied] = 0
	closed, listed := stream_map_closed_position(registry, slot.info.id)
	assert(listed)
	count := registry._closed_count
	copy(registry._closed[closed:count - 1], registry._closed[closed + 1:count])
	registry._closed_count -= 1

	if !slot.settled && !slot.parked {
		stream_map_sweep_remove(registry, slot.info.id)
	} else {
		registry._off_sweep -= 1
	}

	slot.occupied = false
	slot.settled, slot.parked = false, false
	slot.info = {}

	if slot.generation == max(u64) {
		slot.retired = true
	} else {
		registry._free[registry._free_count] = handle.slot
		registry._free_count += 1
	}

	return {}
}

// Active request streams (odd ids): the peer's on a server, this side's on
// a client. Bounded by max_active.
stream_map_request_active :: proc(registry: ^Stream_Map) -> int {
	if registry._config.role == .Server {
		return registry._remote_active
	}

	return registry._local_active
}

// Pushed streams (even ids) reserved or active: this side's on a server, the
// peer's on a client. Bounded by max_reserved.
stream_map_push_count :: proc(registry: ^Stream_Map) -> int {
	pushes :=
		registry._local_active if registry._config.role == .Server else registry._remote_active

	return registry._reserved + pushes
}

// Whether a stream of id may be counted in state: a request stream against
// max_active while active, a pushed stream against max_reserved while
// reserved or active.
stream_map_room :: proc(registry: ^Stream_Map, id: u32, state: Stream_State) -> bool {
	if id & 1 == 1 {
		return !stream_active(state) ||
			stream_map_request_active(registry) < registry._config.max_active
	}

	return !(stream_active(state) || stream_reserved(state)) ||
		stream_map_push_count(registry) < registry._config.max_reserved
}

stream_map_admit :: proc(
	registry: ^Stream_Map,
	id: u32,
	state: Stream_State,
) -> (Stream_Handle, Error) {
	if !stream_map_room(registry, id, state) {
		return {}, HTTP2_Error.Limit_Exceeded
	}

	for registry._free_count > 0 {
		i := registry._free[registry._free_count - 1]
		registry._free_count -= 1
		slot := &registry._slots[i]

		if slot.generation == max(u64) {
			slot.retired = true
			continue
		}

		position, _ := stream_map_index(registry, id)
		copy(
			registry._index[position + 1:registry._occupied + 1],
			registry._index[position:registry._occupied],
		)
		registry._index[position] = i
		slot.generation += 1
		slot.info = {
			id    = id,
			state = state,
		}

		slot.occupied = true
		registry._occupied += 1
		registry._opened += 1

		if stream_active(state) {
			registry._active += 1

			if (id & 1 == 1) == (registry._config.role == .Client) {
				registry._local_active += 1
			} else {
				registry._remote_active += 1
			}

		} else {
			registry._reserved += 1
		}

		return { registry._owner_id, i, slot.generation, id }, {}
	}

	return {}, HTTP2_Error.Limit_Exceeded
}

stream_map_valid :: proc(registry: ^Stream_Map) -> bool {
	return registry != nil && registry._self == registry && registry._owner_id != 0
}

stream_map_slot :: proc(registry: ^Stream_Map, handle: Stream_Handle) -> ^Stream_Slot {
	if !stream_map_valid(registry) { return nil }
	if handle.owner_id != registry._owner_id { return nil }
	if handle.stream_id == 0 { return nil }
	if u64(handle.slot) >= u64(len(registry._slots)) { return nil }

	slot := &registry._slots[handle.slot]

	if !slot.occupied || slot.generation != handle.generation || slot.info.id != handle.stream_id {
		return nil
	}

	return slot
}

stream_map_slot_usable :: proc(registry: ^Stream_Map) -> bool {
	for i in 0 ..< registry._free_count {
		if registry._slots[registry._free[i]].generation < max(u64) {
			return true
		}
	}

	return false
}

// Sorted occupied-slot index: lookups depend on live/retained records rather
// than reserved capacity. Insert/remove shifts only occupied entries; free-slot
// admission is a stack. No per-stream allocation or ever-growing tombstone map.
// Where id is, or would go, in the closed streams' list (_closed).
stream_map_closed_position :: proc(registry: ^Stream_Map, id: u32) -> (int, bool) {
	low, high := 0, registry._closed_count

	for low < high {
		middle := low + (high - low) / 2

		if registry._slots[registry._closed[middle]].info.id < id {
			low = middle + 1
		} else {
			high = middle
		}
	}

	found := low < registry._closed_count && registry._slots[registry._closed[low]].info.id == id

	return low, found
}

// The closed stream with the lowest id above cursor, as lifecycle_next finds
// any stream.
stream_map_closed_after :: proc(registry: ^Stream_Map, cursor: u32) -> (Stream_Handle, bool) {
	if cursor == max(u32) {
		return {}, false
	}

	position, _ := stream_map_closed_position(registry, cursor + 1)

	if position == registry._closed_count {
		return {}, false
	}

	index := registry._closed[position]
	slot := registry._slots[index]

	return { registry._owner_id, index, slot.generation, slot.info.id }, true
}

// Where id is, or would go, in the sweep's list (_sweep).
stream_map_sweep_position :: proc(registry: ^Stream_Map, id: u32) -> (int, bool) {
	low, high := 0, registry._sweep_count

	for low < high {
		middle := low + (high - low) / 2

		if registry._slots[registry._sweep[middle]].info.id < id {
			low = middle + 1
		} else {
			high = middle
		}
	}

	found := low < registry._sweep_count && registry._slots[registry._sweep[low]].info.id == id

	return low, found
}

stream_map_sweep_insert :: proc(registry: ^Stream_Map, index: u32) {
	position, found := stream_map_sweep_position(registry, registry._slots[index].info.id)
	assert(!found)
	count := registry._sweep_count
	copy(registry._sweep[position + 1:count + 1], registry._sweep[position:count])
	registry._sweep[position] = index
	registry._sweep_count += 1
}

stream_map_sweep_remove :: proc(registry: ^Stream_Map, id: u32) {
	position, found := stream_map_sweep_position(registry, id)
	assert(found)
	count := registry._sweep_count
	copy(registry._sweep[position:count - 1], registry._sweep[position + 1:count])
	registry._sweep_count -= 1
}

// The closed stream the sweep still visits with the lowest id above cursor:
// stream_map_closed_after over the streams not settled.
stream_map_sweep_after :: proc(registry: ^Stream_Map, cursor: u32) -> (Stream_Handle, bool) {
	if cursor == max(u32) {
		return {}, false
	}

	position, _ := stream_map_sweep_position(registry, cursor + 1)

	if position == registry._sweep_count {
		return {}, false
	}

	index := registry._sweep[position]
	slot := registry._slots[index]

	return { registry._owner_id, index, slot.generation, slot.info.id }, true
}

// Takes a closed stream out of the sweep: the lifecycle has nothing left to
// do for it but its reap (lifecycle_closed_settled).
stream_map_settle :: proc(registry: ^Stream_Map, handle: Stream_Handle) {
	slot := stream_map_slot(registry, handle)
	assert(slot != nil && slot.info.state == .Closed)

	if slot.settled {
		return
	}

	if !slot.parked {
		stream_map_sweep_remove(registry, slot.info.id)
		registry._off_sweep += 1
	}

	slot.settled, slot.parked = true, false
}

// Takes a closed stream off the sweep's list until its retirement, which the
// lifecycle checks itself (lifecycle_retire_closed).
stream_map_park :: proc(registry: ^Stream_Map, handle: Stream_Handle) {
	slot := stream_map_slot(registry, handle)
	assert(slot != nil && slot.info.state == .Closed && !slot.settled)

	if slot.parked {
		return
	}

	stream_map_sweep_remove(registry, slot.info.id)
	registry._off_sweep += 1
	slot.parked = true
}

stream_map_index :: proc(registry: ^Stream_Map, id: u32) -> (int, bool) {
	low, high := 0, registry._occupied

	for low < high {
		middle := low + (high - low) / 2

		if registry._slots[registry._index[middle]].info.id < id {
			low = middle + 1
		} else {
			high = middle
		}
	}

	return low, low < registry._occupied && registry._slots[registry._index[low]].info.id == id
}

// Inspect the allocator's reported grant before a typed slice can fabricate a
// requested length. Even an errored grant remains an owning allocation and must
// be freed through its full reported extent. Invalid grants are never published.
stream_metadata_allocate :: proc(
	$T: typeid,
	count: int,
	allocator: mem.Allocator,
) -> ([]T, mem.Allocator_Error) {
	if count == 0 {
		return nil, nil
	}

	if count < 0 || count > max(int) / size_of(T) || allocator.procedure == nil {
		return nil, .Out_Of_Memory
	}

	size := count * size_of(T)
	grant, error := allocator.procedure(allocator.data, .Alloc, size, align_of(T), nil, 0)

	if error != nil ||
	   len(grant) != size ||
	   raw_data(grant) == nil ||
	   uintptr(raw_data(grant)) % uintptr(align_of(T)) != 0 {
		if raw_data(grant) != nil {
			_, _ = allocator.procedure(
				allocator.data,
				.Free,
				0,
				align_of(T),
				raw_data(grant),
				len(grant),
			)
		}

		if error == nil {
			error = .Out_Of_Memory
		}

		return nil, error
	}

	for &byte in grant {
		byte = 0
	}

	return (cast([^]T)raw_data(grant))[:count], nil
}

// These helpers account DATA payload octets, including padding and its length
// byte, excluding the frame header. They do not select streams or send frames.
// Connection windows stay nonnegative; SETTINGS may make stream windows negative.
flow_window_valid :: proc(window: i64, stream_id: u32) -> bool {
	return(
		stream_id <= MAX_STREAM_ID &&
		window <= MAX_WINDOW_SIZE &&
		window >= (i64(0) if stream_id == 0 else -MAX_WINDOW_SIZE) \
	)
}

// The peer's violation as an Error with its scope: the connection's when
// stream_id is 0, else that stream's.
flow_peer_error :: proc(code: Error_Code, stream_id: u32) -> (Error, Error_Scope) {
	return code, (Error_Scope.Connection if stream_id == 0 else .Stream)
}

// Incoming WINDOW_UPDATE: input is the decoded 31-bit increment. Frame/stream
// state, including closed-stream grace, must already have been checked by host.
// The peer's violation ends the connection when stream_id is 0, else that
// stream.
flow_window_update :: proc(
	window: i64,
	increment: u32,
	stream_id: u32,
) -> (i64, Error, Error_Scope) {
	if !flow_window_valid(window, stream_id) {
		return window, .Invalid_State, .Local
	}

	if increment > u32(MAX_WINDOW_SIZE) {
		return window, .Invalid_Input, .Local
	}

	if increment == 0 {
		return window, flow_peer_error(.Protocol_Error, stream_id)
	}

	if window > MAX_WINDOW_SIZE - i64(increment) {
		return window, flow_peer_error(.Flow_Control_Error, stream_id)
	}

	return window + i64(increment), {}, .Local
}

flow_send_available :: proc(connection, stream: i64, max_payload: u32) -> (u32, Error) {
	if !flow_window_valid(connection, 0) || !flow_window_valid(stream, 1) {
		return 0, .Invalid_State
	}

	if max_payload > MAX_FRAME_SIZE {
		return 0, .Invalid_Input
	}

	if stream <= 0 || connection == 0 {
		return 0, {}
	}

	return u32(min(connection, stream, i64(max_payload))), {}
}

// Local DATA acceptance. Rejection preserves both windows; zero-byte DATA can
// proceed even when a stream has debt. The host separately validates END_STREAM.
flow_send_consume :: proc(connection, stream: ^i64, payload_bytes: u32) -> Error {
	if connection == nil || stream == nil {
		return .Invalid_Input
	}

	if bytes.alias((cast([^]u8)connection)[:size_of(i64)], (cast([^]u8)stream)[:size_of(i64)]) {
		return .Overlapping_Buffers
	}

	available, error := flow_send_available(connection^, stream^, payload_bytes)

	if error != nil {
		return error
	}

	if available < payload_bytes {
		return HTTP2_Error.Limit_Exceeded
	}

	connection^ -= i64(payload_bytes)
	stream^ -= i64(payload_bytes)

	return {}
}

// Incoming DATA is accounted connection-first, even if its stream is reset,
// discarded or otherwise erroneous (RFC9113 6.9). Apply connection result before
// checking stream result unless terminating the connection. This single-window
// pure function deliberately cannot roll back that connection charge.
// In-flight local SETTINGS reductions/ACK enforcement are host receive policy.
flow_receive_consume :: proc(
	window: i64,
	payload_bytes: u32,
	stream_id: u32,
) -> (i64, Error, Error_Scope) {
	if !flow_window_valid(window, stream_id) {
		return window, .Invalid_State, .Local
	}

	if payload_bytes > MAX_FRAME_SIZE {
		return window, .Invalid_Input, .Local
	}

	if payload_bytes > 0 && i64(payload_bytes) > window {
		return window, flow_peer_error(.Flow_Control_Error, stream_id)
	}

	return window - i64(payload_bytes), {}, .Local
}
