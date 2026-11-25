package http2

import "core:mem"
import charged "shared:async/mem/budget"
import hpack "hpack"
import "core:bytes"
import scopes "shared:async/sync/budget"
import "core:sync"

// Protocol table reserve is separate from the eventual advertised target.
Engine_Options :: struct {
	bootstrap_hpack_bytes:   Maybe(u32),
	max_stream_capacity:     Maybe(int),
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
	_send_message, _receive_message: Message_State,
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
	binding:                                                             charged.Stats,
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
		return {}, {kind = .Invalid_Config}
	}
	metadata := max(config.initial_stream_capacity, config.limits.streams + config.limits.reserved_streams)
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
		return {}, {kind = .Invalid_Config}
	}
	if metadata < config.initial_stream_capacity ||
	   metadata > MAX_LOCAL_ITEMS ||
	   metadata < 0 ||
	   control < (75 if options.enable_connect_protocol && config.role == .Client else 69) ||
	   control > int(MAX_FRAME_SIZE) + FRAME_HEADER_SIZE + len(CLIENT_PREFACE) ||
	   sections < 1 ||
	   sections > MAX_LOCAL_ITEMS ||
	   config.role == .Server && push {
		return {}, {kind = .Invalid_Config}
	}
	return {bootstrap, protocol, metadata, control, sections, push, policy, options.enable_connect_protocol}, {}
}

// Emits no I/O. Initializes the preface and initial SETTINGS bytes in bounded output
// and records their one pending ACK.
connection_init :: proc(c: ^Connection, config: Config, options: Engine_Options, allocator: mem.Allocator) -> Error {
	if c == nil || c._self != nil || c._state != nil || c._busy {
		return {kind = .Invalid_State}
	}

	resolved, error := config_resolve(config)

	if error.kind != .None {
		return error
	}

	selected, option_error := connection_options_resolve(resolved, options)

	if option_error.kind != .None {
		return option_error
	}

	c._busy = true
	bootstrap: Resources

	if error = resources_init(&bootstrap, resolved.scope, allocator); error.kind != .None {
		c._busy = false
		return error
	}

	state_slice, allocation := stream_metadata_allocate(Connection_State, 1, resources_allocator(&bootstrap))

	if allocation != nil {
		resources_destroy(&bootstrap)
		c._busy = false
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	state := &state_slice[0]
	state._allocator = resources_allocator(&bootstrap)
	state._config = resolved
	state._options = selected

	if error = resources_init(&state._resources, resolved.scope, state._allocator); error.kind != .None {
		delete(state_slice, state._allocator)
		resources_destroy(&bootstrap)
		c._busy = false
		return error
	}

	resources_destroy(&bootstrap)
	failure := connection_state_init(state)

	if failure.kind != .None {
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
		{config.role, 0, config.limits.streams, config.limits.reserved_streams},
		allocator,
	); error.kind != .None {
		return error
	}

	if error := connection_runtime_reserve(s, config.initial_stream_capacity); error.kind != .None {
		return error
	}

	limits := hpack.DEFAULT_LIMITS
	limits.table_bytes = options.protocol_table_capacity
	limits.encoded_block_bytes = u32(config.limits.header_block_bytes)
	limits.decoded_field_bytes = u32(config.limits.header_list_bytes)
	limits.fields = u32(config.limits.header_fields)
	limits.string_bytes = min(u32(config.limits.header_list_bytes), hpack.MAX_STRING_BYTES)

	if error := hpack.encoder_init(&s._encoder, limits, INITIAL_HEADER_TABLE_SIZE, allocator); error.kind != .None {
		return connection_hpack_error(error)
	}

	if error := hpack.decoder_init(&s._decoder, limits, INITIAL_HEADER_TABLE_SIZE, allocator); error.kind != .None {
		return connection_hpack_error(error)
	}

	// Choosing less than peer allowance is legal. Encoder policy stays bounded
	// by local target; decoder context remains initial4096 until ordered ACK.
	// A local reserve/target is not peer permission: before peer SETTINGS,
	// the encoder is still limited by RFC9113's initial4096 allowance.
	initial_choice := min(u32(config.limits.hpack_table_bytes), INITIAL_HEADER_TABLE_SIZE)

	if error := hpack.encoder_set_allowed(&s._encoder, initial_choice); error.kind != .None {
		return connection_hpack_error(error)
	}

	if error := settings_pending_init(&s._local_settings, config.role, config.limits.pending_settings, allocator);
	   error.kind != .None {
		return error
	}

	s._peer, _ = initial_peer_settings(Role.Server if config.role == .Client else Role.Client)
	pool, error := detached_pool_create(
		options.header_sections,
		config.limits.body_chunks,
		limits,
		config.scope,
		allocator,
		config.limits.retained_body_bytes,
	)

	if error.kind != .None {
		return error
	}

	s._pool = pool
	if error = events_init(
		&s._events,
		s._streams._owner_id,
		config.limits.events,
		config.limits.body_chunks,
		allocator,
	); error.kind != .None {
		return error
	}

	if error = control_init(&s._output, config.limits.control_frames, options.control_frame_bytes, allocator);
	   error.kind != .None {
		return error
	}

	if error = control_initial(s); error.kind != .None {
		return error
	}

	if error = inbound_init(s); error.kind != .None {
		return error
	}

	outgoing, send_error := send_pool_create(
		config.limits.body_chunks,
		config.limits.retained_body_bytes,
		&s._resources,
	)

	if send_error.kind != .None {
		return send_error
	}

	s._send._pool = outgoing

	return {}
}

connection_reserve_streams :: proc(c: ^Connection, capacity: int) -> Error {
	if !connection_valid(c) || c._busy || control_settings_active(c._state) {
		return {kind = .Invalid_State}
	}

	c._busy = true
	error := connection_runtime_reserve(c._state, capacity)
	c._busy = false

	return error
}
connection_runtime_reserve :: proc(s: ^Connection_State, capacity: int) -> Error {
	if capacity < 0 || capacity > s._options.max_stream_capacity {
		return {kind = .Invalid_Config}
	}

	old := s._runtime

	if capacity <= len(old) {
		return {}
	}

	next, allocation := stream_metadata_allocate(^Stream_Runtime, capacity, s._allocator)

	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	copy(next, old)
	created := len(old)
	failure: Error

	for i in len(old) ..< capacity {
		cell, cell_allocation := stream_metadata_allocate(Stream_Runtime, 1, s._allocator)

		if cell_allocation != nil {
			failure = {
				kind       = .Allocation_Failed,
				allocation = cell_allocation,
			}

			break
		}

		runtime := &cell[0]
		if error := owned_queue_init(
			&runtime._send_queue,
			s._config.limits.body_chunks,
			s._config.limits.retained_body_bytes,
			s._config.scope,
			s._allocator,
		); error.kind != .None {
			delete(cell, s._allocator)
			failure = error
			break
		}

		runtime._send_window, runtime._receive_window = INITIAL_WINDOW_SIZE, INITIAL_WINDOW_SIZE
		next[i] = runtime
		created += 1
	}

	if failure.kind == .None {
		failure = stream_map_reserve(&s._streams, capacity)
	}

	if failure.kind != .None {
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
		output_bytes += len(entry.wire) - entry.offset
	}

	binding := s._resources._binding

	return {
			owner_id = map_stats.owner_id,
			role = s._config.role,
			metadata_capacity = len(s._runtime),
			max_stream_capacity = s._options.max_stream_capacity,
			header_sections = s._options.header_sections,
			data_slots = s._config.limits.body_chunks,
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
			managed_binding = binding != (charged.Binding{}),
			binding = charged.stats(binding),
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
		return {kind = .Invalid_State}
	}

	if c._self == nil && c._state == nil {
		return {}
	}

	if !connection_valid(c) {
		return {kind = .Invalid_State}
	}

	s := c._state

	if s._output._borrowed || events_borrowed(&s._events) {
		return {kind = .Invalid_State}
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
	if error.kind == .Allocation_Failed {
		return {kind = .Allocation_Failed, allocation = error.allocation}
	}

	if error.kind == .Invalid_Config {
		return {kind = .Invalid_Config}
	}

	return {kind = .Invalid_State}
}

// New receive allocations preserve typed scope admission errors when a managed
// Binding exists. The generic allocator boundary otherwise reports actual OOM.
connection_bytes :: proc(s: ^Connection_State, size, alignment: int) -> ([]u8, Error) {
	if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return nil, {kind = .Invalid_Input}
	}

	if size == 0 {
		return nil, {}
	}

	if s._resources._binding != (charged.Binding{}) {
		storage, error := charged.allocate(s._resources._binding, size, alignment)

		if error.kind != .None {
			return nil, resource_error(error)
		}

		return storage, {}
	}

	grant, error := s._allocator.procedure(s._allocator.data, .Alloc, size, alignment, nil, 0)
	if error != nil ||
	   raw_data(grant) == nil ||
	   len(grant) != size ||
	   uintptr(raw_data(grant)) % uintptr(alignment) != 0 {
		if raw_data(grant) != nil {
			_, _ = s._allocator.procedure(s._allocator.data, .Free, 0, alignment, raw_data(grant), len(grant))
		}
		if error == nil {
			error = .Out_Of_Memory
		}
		return nil, {kind = .Allocation_Failed, allocation = error}
	}

	mem.zero_slice(grant)

	return grant, {}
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
	if work_limit < 0 || work_limit > MAX_LOCAL_ITEMS || windows < 0 || windows > MAX_LOCAL_ITEMS || malformed {
		return {kind = .Invalid_Input}
	}

	if count > work_limit || windows > (work_limit - count) / 2 {
		return {kind = .Limit_Exceeded}
	}

	return {}
}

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
		return {}, {kind = .Invalid_State}
	}

	if error := settings_work_validate(len(entries), false, 0, work_limit); error.kind != .None {
		return {}, error
	}

	preview := settings_preview_begin(current)

	for entry in entries {
		if error := settings_preview_entry(&preview, current, sender, entry); error.kind != .None {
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
		return {}, {kind = .Invalid_Input}
	}

	if !settings_state_valid(current, sender) {
		return {}, {kind = .Invalid_State}
	}

	wire := payload.wire

	if error := settings_work_validate(len(wire) / 6, len(wire) % 6 != 0, 0, work_limit); error.kind != .None {
		return {}, error
	}

	preview := settings_preview_begin(current)

	for i := 0; i < len(wire); i += 6 {
		entry := Setting{Setting_ID(u16(wire[i]) << 8 | u16(wire[i + 1])), frame_u32(wire, i + 2)}

		if error := settings_preview_entry(&preview, current, sender, entry); error.kind != .None {
			return {}, error
		}
	}

	return preview, {}
}
settings_preview_begin :: proc(current: Peer_Settings) -> Settings_Preview {
	return {next = current, min_header_table_size = current.header_table_size}
}
settings_preview_entry :: proc(preview: ^Settings_Preview, current: Peer_Settings, sender: Role, entry: Setting) -> Error {
	switch entry.id {
	case .Header_Table_Size:
		preview.next.header_table_size = entry.value
		preview.min_header_table_size = min(preview.min_header_table_size, entry.value)
		preview.header_table_size_changed = true
	case .Enable_Push:
		if entry.value > 1 || (sender == .Server && entry.value != 0) {
			return flow_peer_error(.Protocol_Error, 0)
		}

		preview.next.enable_push = entry.value != 0
	case .Enable_Connect_Protocol:
		if entry.value > 1 || preview.next.enable_connect_protocol && entry.value == 0 {
			return flow_peer_error(.Protocol_Error, 0)
		}

		preview.next.enable_connect_protocol = entry.value != 0
	case .Max_Concurrent_Streams:
		preview.next.max_concurrent_streams = entry.value
	case .Initial_Window_Size:
		if entry.value > u32(MAX_WINDOW_SIZE) {
			return flow_peer_error(.Flow_Control_Error, 0)
		}

		preview.next.initial_window_size = entry.value
		preview.initial_window_delta = i64(entry.value) - i64(current.initial_window_size)
		preview.min_initial_window_delta = min(preview.min_initial_window_delta, preview.initial_window_delta)
		preview.max_initial_window_delta = max(preview.max_initial_window_delta, preview.initial_window_delta)
	case .Max_Frame_Size:
		if entry.value < INITIAL_MAX_FRAME_SIZE || entry.value > MAX_FRAME_SIZE {
			return flow_peer_error(.Protocol_Error, 0)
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
		return {}, {kind = .Invalid_Input}
	}

	if error := settings_work_validate(len(entries), false, len(stream_windows), work_limit); error.kind != .None {
		return {}, error
	}

	source := (cast([^]u8)raw_data(entries))[:len(entries) * size_of(Setting)]

	if settings_peer_aliased(current, stream_windows, source) {
		return {}, {kind = .Overlapping_Buffers}
	}

	preview, error := settings_preview_entries(current^, sender, entries, work_limit)

	if error.kind != .None {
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
		return {}, {kind = .Invalid_Input}
	}

	if current == nil {
		return {}, {kind = .Invalid_Input}
	}

	wire := payload.wire

	if error := settings_work_validate(len(wire) / 6, len(wire) % 6 != 0, len(stream_windows), work_limit);
	   error.kind != .None {
		return {}, error
	}

	if settings_peer_aliased(current, stream_windows, wire) {
		return {}, {kind = .Overlapping_Buffers}
	}

	preview, error := settings_preview_payload(current^, sender, payload, work_limit)

	if error.kind != .None {
		return {}, error
	}

	return settings_peer_commit(current, preview, stream_windows)
}
settings_peer_aliased :: proc(current: ^Peer_Settings, stream_windows: []i64, source_bytes: []u8) -> bool {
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
		if !flow_window_valid(window, 1) || window + preview.min_initial_window_delta < -MAX_WINDOW_SIZE {
			return {}, {kind = .Invalid_State}
		}

		if window + preview.max_initial_window_delta > MAX_WINDOW_SIZE {
			return {}, flow_peer_error(.Flow_Control_Error, 0)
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
		return {kind = .Invalid_State}
	}
	if capacity < 1 || capacity > MAX_LOCAL_ITEMS || allocator.procedure == nil {
		return {kind = .Invalid_Config}
	}
	initial, error := initial_peer_settings(sender)
	if error.kind != .None {
		return error
	}
	records, allocation := stream_metadata_allocate(Settings_Preview, capacity, allocator)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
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

	return {len(pending._records), pending._count, pending._advertised, pending._acknowledged}, true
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
		return {}, {kind = .Invalid_State}
	}
	if pending._count == len(pending._records) {
		return {}, {kind = .Limit_Exceeded}
	}
	preview, error := settings_preview(pending._advertised, pending._role, entries, work_limit)
	if error.kind != .None {
		if error.kind == .Protocol_Violation {
			error = {
				kind = .Invalid_Input,
			}
		}

		return {}, error
	}
	source := (cast([^]u8)raw_data(entries))[:len(entries) * size_of(Setting)]
	owner := (cast([^]u8)pending)[:size_of(Settings_Pending)]
	records := (cast([^]u8)raw_data(pending._records))[:len(pending._records) * size_of(Settings_Preview)]
	if bytes.alias(source, owner) || bytes.alias(source, records) {
		return {}, {kind = .Overlapping_Buffers}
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
		return {}, {kind = .Invalid_State}
	}

	if pending._count == 0 {
		return {}, flow_peer_error(.Protocol_Error, 0)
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
	_scope:     scopes.Scope,
	_binding:   charged.Binding,
	_allocator: mem.Allocator,
}

resources_init :: proc(owner: ^Resources, scope: scopes.Scope = {}, allocator := context.allocator) -> Error {
	if owner == nil || owner._self != nil || allocator.procedure == nil {
		return {kind = .Invalid_Config}
	}

	if resource_cached_allocator(allocator) || .Free not_in mem.query_features(allocator) {
		return {kind = .Invalid_Config}
	}

	retained: scopes.Scope
	binding: charged.Binding
	selected := allocator

	if scope != (scopes.Scope{}) {
		error: scopes.Error
		retained, error = scopes.retain_scope(scope)

		if error != .None {
			return {kind = .Budget_Rejected, budget = error}
		}
	}

	failure: charged.Error

	if charged.is_managed_allocator(allocator) {
		if scope != (scopes.Scope{}) {
			current, valid := charged.allocator_scope(allocator)

			if !valid || !scopes.covers(current, scope) {
				scopes.release_scope(&retained)
				return {kind = .Invalid_Config}
			}
		}

		// The allocator stores a Binding pointer even when this component has
		// no additional admission scope. Retain it before its caller retires.
		binding, failure = charged.retain_allocator(allocator)
	} else if scope != (scopes.Scope{}) {
		binding, failure = charged.create(scope, {backing = allocator})
	}

	if failure.kind != .None {
		scopes.release_scope(&retained)
		return resource_error(failure)
	}

	if binding != (charged.Binding{}) {
		selected = charged.allocator(binding)
	}

	owner^ = {owner, retained, binding, selected}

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
resources_stream_acquire :: proc(owner: ^Resources) -> (scopes.Lease, Error) {
	if owner == nil || owner._self != owner {
		return {}, {kind = .Invalid_State}
	}

	if owner._scope == (scopes.Scope{}) {
		return {}, {}
	}

	lease, error := scopes.reserve(owner._scope, {streams = 1})

	if error != .None {
		return {}, {kind = .Budget_Rejected, budget = error}
	}

	return lease, {}
}

resources_destroy :: proc(owner: ^Resources) {
	if owner == nil || owner._self != owner {
		return
	}

	binding, scope := owner._binding, owner._scope
	owner^ = {}
	charged.release(&binding)
	scopes.release_scope(&scope)
}

resource_error :: proc(error: charged.Error) -> Error {
	if error.kind == .Budget_Rejected {
		return {kind = .Budget_Rejected, budget = error.budget}
	}

	if error.kind == .Overflow {
		return {kind = .Budget_Rejected, budget = .Overflow}
	}

	if error.kind == .Invalid_Config ||
	   error.kind == .Invalid_Argument ||
	   error.kind == .Invalid_Handle ||
	   error.kind == .Invalid_Pointer {
		return {kind = .Invalid_Config}
	}

	return {kind = .Allocation_Failed, allocation = error.allocation}
}

resource_cached_allocator :: proc(allocator: mem.Allocator) -> bool {
	return(
		allocator.procedure == mem.arena_allocator_proc ||
		allocator.procedure == mem.dynamic_arena_allocator_proc ||
		allocator.procedure == mem.scratch_allocator_proc ||
		allocator.procedure == mem.stack_allocator_proc \
	)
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
stream_transition :: proc(
	state: Stream_State,
	action: Stream_Action,
	end_stream := false,
	close_reason: Stream_Close_Reason = .None,
	grace := false,
) -> (
	Stream_Transition,
	Error,
) {
	if state < .Idle || state > .Closed || action < .Send_Headers || action > .Receive_Promise {
		return {}, {kind = .Invalid_Input}
	}
	is_headers := action == .Send_Headers || action == .Receive_Headers
	is_data := action == .Send_Data || action == .Receive_Data
	if end_stream && !is_headers && !is_data {
		return {}, {kind = .Invalid_Input}
	}
	if action == .Send_Priority {
		return {state, .Process}, {}
	}
	if action == .Receive_Priority {
		return {state, .Ignore}, {}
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
					return {state, .Decode_And_Discard}, {}
				}

				return {state, .Ignore}, {}
			}

			if close_reason == .End_Stream && (action == .Receive_Reset || action == .Receive_Window_Update) {
				return {state, .Ignore}, {}
			}
		}

		// A stream both sides ended may still be reset or credited by a peer
		// that acted before it read the end: those frames are ignored at any
		// time (RFC 9113 section 5.1). A checkpoint does not bound them: a
		// peer may acknowledge it and only then write a reset it had pending.
		if receiving && close_reason == .End_Stream && (action == .Receive_Reset || action == .Receive_Window_Update) {
			return {state, .Ignore}, {}
		}

		// Frames after the peer's own RST_STREAM are that stream's fault and
		// not the connection's (RFC 9113 section 5.1). The stream is already
		// reset, so they are dropped like those that cross a local reset;
		// field blocks are still decoded to keep the HPACK state in step.
		if receiving && close_reason == .Remote_Reset {
			if is_headers || action == .Receive_Promise {
				return {state, .Decode_And_Discard}, {}
			}

			return {state, .Ignore}, {}
		}

		if receiving {
			return {}, {kind = .Protocol_Violation, scope = .Connection, code = .Stream_Closed}
		}

		return {}, {kind = .Closed}
	}
	if action == .Send_Reset || action == .Receive_Reset {
		if state == .Idle {
			if receiving {
				return {}, {kind = .Protocol_Violation, scope = .Connection, code = .Protocol_Error}
			}

			return {}, {kind = .Invalid_State}
		}

		return {.Closed, .Process}, {}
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
			return {}, {kind = .Invalid_State}
		}

		code := Error_Code.Protocol_Error
		scope := Error_Scope.Connection

		if state == .Half_Closed_Remote {
			code = .Stream_Closed
			scope = .Stream
		}

		return {}, {kind = .Protocol_Violation, scope = scope, code = code}
	}
	// PUSH_PROMISE does not change the associated stream. Only open or the
	// locally sending/receiving half-open side can promise; parent roles and
	// promised-stream reservation remain the connection engine's responsibility.
	if action == .Send_Promise || action == .Receive_Promise {
		if state != .Open &&
		   !(action == .Send_Promise && state == .Half_Closed_Remote) &&
		   !(action == .Receive_Promise && state == .Half_Closed_Local) {
			if receiving {
				return {}, {kind = .Protocol_Violation, scope = .Connection, code = .Protocol_Error}
			}
			return {}, {kind = .Invalid_State}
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
	return {next, .Process}, {}
}

stream_active :: proc(state: Stream_State) -> bool {
	return state == .Open || state == .Half_Closed_Local || state == .Half_Closed_Remote
}
stream_reserved :: proc(state: Stream_State) -> bool {
	return state == .Reserved_Local || state == .Reserved_Remote
}

// Combined local admission across both origins, not a directional peer SETTINGS
// concurrency limit or hierarchical byte/stream budget admission.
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
	_allocator:                    mem.Allocator,
	_config:                       Stream_Map_Config,
	_active, _reserved, _occupied: int,
	_local_active, _remote_active: int,
	_last_local, _last_remote:     u32,
	// Streams closed by END_STREAM in both directions, ever.
	_completed:                    u64,
}
stream_owner_mutex: sync.Mutex
stream_owner_serial: u64

stream_map_init :: proc(registry: ^Stream_Map, config: Stream_Map_Config, allocator := context.allocator) -> Error {
	if registry == nil || registry._self != nil {
		return {kind = .Invalid_State}
	}

	if (config.role != .Client && config.role != .Server) ||
	   config.initial_capacity < 0 ||
	   config.initial_capacity > MAX_LOCAL_ITEMS ||
	   config.max_active < 0 ||
	   config.max_active > MAX_LOCAL_ITEMS ||
	   config.max_reserved < 0 ||
	   config.max_reserved > MAX_LOCAL_ITEMS ||
	   allocator.procedure == nil {
		return {kind = .Invalid_Config}
	}

	slots, ae := stream_metadata_allocate(Stream_Slot, config.initial_capacity, allocator)

	if ae != nil {
		return {kind = .Allocation_Failed, allocation = ae}
	}

	index, ie := stream_metadata_allocate(u32, config.initial_capacity, allocator)

	if ie != nil {
		delete(slots, allocator)
		return {kind = .Allocation_Failed, allocation = ie}
	}

	free, fe := stream_metadata_allocate(u32, config.initial_capacity, allocator)

	if fe != nil {
		delete(index, allocator)
		delete(slots, allocator)
		return {kind = .Allocation_Failed, allocation = fe}
	}

	for i in 0 ..< len(free) {
		free[i] = u32(len(free) - 1 - i)
	}

	sync.mutex_lock(&stream_owner_mutex)

	if stream_owner_serial == max(u64) {
		sync.mutex_unlock(&stream_owner_mutex)
		delete(free, allocator)
		delete(index, allocator)
		delete(slots, allocator)
		return {kind = .Limit_Exceeded}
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
		_allocator  = allocator,
		_config     = config,
	}

	return {}
}
stream_map_destroy :: proc(registry: ^Stream_Map) {
	if !stream_map_valid(registry) {
		return
	}

	slots, index, free, allocator := registry._slots, registry._index, registry._free, registry._allocator
	registry^ = {}
	delete(free, allocator)
	delete(index, allocator)
	delete(slots, allocator)
}
stream_map_reserve :: proc(registry: ^Stream_Map, capacity: int) -> Error {
	if !stream_map_valid(registry) {
		return {kind = .Invalid_State}
	}

	if capacity < 0 || capacity > MAX_LOCAL_ITEMS {
		return {kind = .Invalid_Config}
	}

	if capacity <= len(registry._slots) {
		return {}
	}

	allocator := registry._allocator
	next, ae := stream_metadata_allocate(Stream_Slot, capacity, allocator)

	if ae != nil {
		return {kind = .Allocation_Failed, allocation = ae}
	}

	index, ie := stream_metadata_allocate(u32, capacity, allocator)

	if ie != nil {
		delete(next, allocator)
		return {kind = .Allocation_Failed, allocation = ie}
	}

	free, fe := stream_metadata_allocate(u32, capacity, allocator)

	if fe != nil {
		delete(index, allocator)
		delete(next, allocator)
		return {kind = .Allocation_Failed, allocation = fe}
	}

	copy(next, registry._slots)
	copy(index, registry._index[:registry._occupied])
	copy(free, registry._free[:registry._free_count])
	old_capacity := len(registry._slots)

	for i in old_capacity ..< capacity {
		free[registry._free_count + capacity - 1 - i] = u32(i)
	}

	old_slots, old_index, old_free := registry._slots, registry._index, registry._free
	registry._slots, registry._index, registry._free = next, index, free
	registry._free_count += capacity - old_capacity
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

	return {registry._local_active, registry._remote_active}, true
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

	return {registry._owner_id, i, slot.generation, id}, true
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
// A local admission failure consumes no stream ID. Server-created streams must
// be promises; client-created streams are requests. Associated promise validity
// must already have been checked by the engine before calling this registry.
stream_map_local :: proc(registry: ^Stream_Map, promised := false, end_stream := false) -> (Stream_Handle, Error) {
	if !stream_map_valid(registry) {
		return {}, {kind = .Invalid_State}
	}

	if promised != (registry._config.role == .Server) || (promised && end_stream) {
		return {}, {kind = .Invalid_Input}
	}

	id := u32(1)

	if registry._config.role == .Server {
		id = 2
	}

	if registry._last_local != 0 {
		if registry._last_local > MAX_STREAM_ID - 2 {
			return {}, {kind = .Limit_Exceeded}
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

	if error.kind == .None {
		registry._last_local = id
	}

	return handle, error
}
// Observing a valid new peer ID is irreversible even if local admission refuses
// it. Refused/skipped IDs cannot later reopen. No metadata owner is created on
// refusal; the caller must finish required HPACK processing and send refusal.
stream_map_remote :: proc(
	registry: ^Stream_Map,
	id: u32,
	promised := false,
	end_stream := false,
) -> (
	Stream_Handle,
	Error,
) {
	if !stream_map_valid(registry) {
		return {}, {kind = .Invalid_State}
	}
	if promised && end_stream {
		return {}, {kind = .Invalid_Input}
	}
	if promised != (registry._config.role == .Client) {
		return {}, {kind = .Protocol_Violation, scope = .Connection, code = .Protocol_Error, stream_id = id}
	}
	remote_odd := registry._config.role == .Server
	if id == 0 || id > MAX_STREAM_ID || (id & 1 == 1) != remote_odd || id <= registry._last_remote {
		return {}, {kind = .Protocol_Violation, scope = .Connection, code = .Protocol_Error, stream_id = id}
	}
	registry._last_remote = id
	state := Stream_State.Open
	if promised {
		state = .Reserved_Remote
	} else if end_stream {
		state = .Half_Closed_Remote
	}
	handle, error := stream_map_admit(registry, id, state)
	if error.kind != .None {
		error.scope = .Stream
		error.code = .Refused_Stream
		error.stream_id = id
	}
	return handle, error
}
stream_map_step :: proc(
	registry: ^Stream_Map,
	handle: Stream_Handle,
	action: Stream_Action,
	end_stream := false,
) -> (
	Stream_Disposition,
	Error,
) {
	slot := stream_map_slot(registry, handle)
	if slot == nil {
		return {}, {kind = .Invalid_State}
	}
	next, error := stream_transition(slot.info.state, action, end_stream, slot.info.close_reason, slot.info.grace)
	if error.kind != .None {
		error.stream_id = slot.info.id
		return {}, error
	}
	old := slot.info.state
	if !stream_active(old) && stream_active(next.state) && registry._active == registry._config.max_active {
		return {}, {kind = .Limit_Exceeded}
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
		slot.info.close_reason = .End_Stream
		slot.info.grace = true

		if action == .Send_Reset {
			slot.info.close_reason = .Local_Reset
		}

		if action == .Receive_Reset {
			slot.info.close_reason = .Remote_Reset
			slot.info.grace = false
		}

		if slot.info.close_reason == .End_Stream {
			registry._completed += 1
		}
	}
	return next.disposition, {}
}
stream_map_end_grace :: proc(registry: ^Stream_Map, handle: Stream_Handle) -> Error {
	slot := stream_map_slot(registry, handle)

	if slot == nil || slot.info.state != .Closed {
		return {kind = .Invalid_State}
	}

	slot.info.grace = false

	return {}
}
stream_map_reap :: proc(registry: ^Stream_Map, handle: Stream_Handle) -> Error {
	slot := stream_map_slot(registry, handle)

	if slot == nil || slot.info.state != .Closed || slot.info.grace {
		return {kind = .Invalid_State}
	}

	position, found := stream_map_index(registry, slot.info.id)

	if !found {
		return {kind = .Invalid_State}
	}

	copy(registry._index[position:registry._occupied - 1], registry._index[position + 1:registry._occupied])
	registry._occupied -= 1
	registry._index[registry._occupied] = 0
	slot.occupied = false
	slot.info = {}

	if slot.generation == max(u64) {
		slot.retired = true
	} else {
		registry._free[registry._free_count] = handle.slot
		registry._free_count += 1
	}

	return {}
}
stream_map_admit :: proc(registry: ^Stream_Map, id: u32, state: Stream_State) -> (Stream_Handle, Error) {
	if (stream_active(state) && registry._active == registry._config.max_active) ||
	   (stream_reserved(state) && registry._reserved == registry._config.max_reserved) {
		return {}, {kind = .Limit_Exceeded}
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
		copy(registry._index[position + 1:registry._occupied + 1], registry._index[position:registry._occupied])
		registry._index[position] = i
		slot.generation += 1
		slot.info = {
			id    = id,
			state = state,
		}

		slot.occupied = true
		registry._occupied += 1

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

		return {registry._owner_id, i, slot.generation, id}, {}
	}

	return {}, {kind = .Limit_Exceeded}
}
stream_map_valid :: proc(registry: ^Stream_Map) -> bool {
	return registry != nil && registry._self == registry && registry._owner_id != 0
}
stream_map_slot :: proc(registry: ^Stream_Map, handle: Stream_Handle) -> ^Stream_Slot {
	if !stream_map_valid(registry) ||
	   handle.owner_id != registry._owner_id ||
	   handle.stream_id == 0 ||
	   u64(handle.slot) >= u64(len(registry._slots)) {
		return nil
	}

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
stream_metadata_allocate :: proc($T: typeid, count: int, allocator: mem.Allocator) -> ([]T, mem.Allocator_Error) {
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
			_, _ = allocator.procedure(allocator.data, .Free, 0, align_of(T), raw_data(grant), len(grant))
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
flow_peer_error :: proc(code: Error_Code, stream_id: u32) -> Error {
	return {
		kind = .Protocol_Violation,
		scope = (Error_Scope.Connection if stream_id == 0 else .Stream),
		code = code,
		stream_id = stream_id,
	}
}

// Incoming WINDOW_UPDATE: input is the decoded 31-bit increment. Frame/stream
// state, including closed-stream grace, must already have been checked by host.
flow_window_update :: proc(window: i64, increment: u32, stream_id: u32) -> (i64, Error) {
	if !flow_window_valid(window, stream_id) {
		return window, {kind = .Invalid_State}
	}

	if increment > u32(MAX_WINDOW_SIZE) {
		return window, {kind = .Invalid_Input}
	}

	if increment == 0 {
		return window, flow_peer_error(.Protocol_Error, stream_id)
	}

	if window > MAX_WINDOW_SIZE - i64(increment) {
		return window, flow_peer_error(.Flow_Control_Error, stream_id)
	}

	return window + i64(increment), {}
}

flow_send_available :: proc(connection, stream: i64, max_payload: u32) -> (u32, Error) {
	if !flow_window_valid(connection, 0) || !flow_window_valid(stream, 1) {
		return 0, {kind = .Invalid_State}
	}

	if max_payload > MAX_FRAME_SIZE {
		return 0, {kind = .Invalid_Input}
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
		return {kind = .Invalid_Input}
	}

	if bytes.alias((cast([^]u8)connection)[:size_of(i64)], (cast([^]u8)stream)[:size_of(i64)]) {
		return {kind = .Overlapping_Buffers}
	}

	available, error := flow_send_available(connection^, stream^, payload_bytes)

	if error.kind != .None {
		return error
	}

	if available < payload_bytes {
		return {kind = .Limit_Exceeded}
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
flow_receive_consume :: proc(window: i64, payload_bytes: u32, stream_id: u32) -> (i64, Error) {
	if !flow_window_valid(window, stream_id) {
		return window, {kind = .Invalid_State}
	}

	if payload_bytes > MAX_FRAME_SIZE {
		return window, {kind = .Invalid_Input}
	}

	if payload_bytes > 0 && i64(payload_bytes) > window {
		return window, flow_peer_error(.Flow_Control_Error, stream_id)
	}

	return window - i64(payload_bytes), {}
}
