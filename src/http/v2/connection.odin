package http2

import "core:mem"
import "shared:async/budget"
import "shared:async/http/hpack"
import "core:bytes"
import "core:sync"

Engine_Options :: struct {
	bootstrap_hpack_bytes:   Maybe(u32),
	max_stream_capacity:     Maybe(int),
	control_frame_bytes:     Maybe(int),
	header_sections:         Maybe(int),
	enable_push:             Maybe(bool),
	promise_policy:          Maybe(Promise_Policy),
	enable_connect_protocol: bool,
	lifetime_pairs:          ^budget.Block_Pool,
	scratch:                 Buffer_Source,
	sections:                Buffer_Source,
	reserve_tables:          bool,
	stream_allocator:        mem.Allocator,
}

Buffer_Source :: struct {
	take: proc(user: rawptr) -> []u8,
	give: proc(user: rawptr, scratch: []u8, written: int),
	user: rawptr,
}

Resolved_Engine_Options :: struct {
	bootstrap_hpack_bytes, protocol_table_capacity:            u32,
	max_stream_capacity, control_frame_bytes, header_sections: int,
	enable_push:                                               bool,
	promise_policy:                                            Promise_Policy,
	enable_connect_protocol:                                   bool,
	lifetime_pairs:                                            ^budget.Block_Pool,
	scratch:                                                   Buffer_Source,
	sections:                                                  Buffer_Source,
	reserve_tables:                                            bool,
	stream_allocator:                                          mem.Allocator,
}

Connection :: struct {
	_self:    ^Connection,
	_state:   ^Connection_State,
	_busy:    bool,
	_sinking: bool,
}

Connection_State :: struct {
	_resources:      Resources,
	_allocator:      mem.Allocator,
	_stream_allocator: mem.Allocator,
	_config:         Resolved_Config,
	_options:        Resolved_Engine_Options,
	_streams:        Stream_Map,
	_runtime:        []^Stream_Runtime,
	_metadata_refused: bool,
	_encoder:        hpack.Encoder,
	_decoder:        hpack.Decoder,
	_local_settings: Settings_Pending,
	_peer:           Peer_Settings,
	_pool:           ^Detached_Pool,
	_cells:          ^Lifetime_Pool,
	_pairs:          ^budget.Block_Pool,
	_sink:           Sink_State,
	_output:         Output_State,
	_inbound:        Receive_State,
	_send:           Send_State,
	_lifecycle:      Lifecycle_State,
}

Stream_Runtime :: struct {
	_send_queue:                     Owned_Queue,
	_send:                           Send_Stream_State,
	_lifetime:                       ^Stream_Lifetime,
	_handle:                         Stream_Handle,
	_lifecycle:                      Stream_Lifecycle,
	_promise:                        Promise_State,
	_send_window, _receive_window:   i64,
	_receive_held:                   i64,
	_receive_grown:                  i64,
	_receive_buffer:                 Receive_Buffer,
	_send_message, _receive_message: Message_State,
	_output_frames:                  int,
}

Connection_Stats :: struct {
	owner_id:                                                            u64,
	role:                                                                Role,
	metadata_capacity, max_stream_capacity, header_sections, data_slots: int,
	hpack_table_target, protocol_table_capacity:                         u32,
	control_frame_bytes, output_capacity, output_count, output_bytes:    int,
	output_borrowed:                                                     bool,
	output_generation_exhausted:                                         bool,
	local_settings_pending:                                              int,
	unproductive_left:                                                   int,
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

	if (options.scratch.take == nil) != (options.scratch.give == nil) {
		return {}, HTTP2_Error.Invalid_Config
	}

	if (options.sections.take == nil) != (options.sections.give == nil) {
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
		options.lifetime_pairs,
		options.scratch,
		options.sections,
		options.reserve_tables,
		options.stream_allocator,
	}, {}
}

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
	state._stream_allocator = state._allocator

	if selected.stream_allocator.procedure != nil {
		state._stream_allocator = selected.stream_allocator
	}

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

	if options.reserve_tables {
		if error := hpack.encoder_reserve(&s._encoder); error != nil {
			return connection_hpack_error(error)
		}

		if error := hpack.decoder_reserve(&s._decoder); error != nil {
			return connection_hpack_error(error)
		}
	}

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
	pool._sections = options.sections
	s._pairs = options.lifetime_pairs

	if s._pairs == nil {
		s._cells, error = lifetime_pool_create(config.scope, allocator)

		if error != nil {
			return error
		}

		s._pairs = &s._cells._own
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
			connection_runtime_destroy(s, runtime)
		}

		delete(next, s._allocator)
		return failure
	}

	s._runtime = next
	delete(old, s._allocator)

	return {}
}

connection_refuse_growth :: proc(c: ^Connection) -> bool {
	if !connection_valid(c) || c._busy {
		return false
	}

	c._state._metadata_refused = true
	return true
}

CONNECTION_TRIM_KEEP :: 16

connection_trim :: proc(c: ^Connection) -> bool {
	if !connection_valid(c) || c._busy {
		return false
	}

	c._busy = true
	trimmed := connection_runtime_trim(c._state)
	trimmed = output_trim(&c._state._output) || trimmed
	c._busy = false

	return trimmed
}

connection_runtime_trim :: proc(s: ^Connection_State) -> bool {
	keep := s._config.initial_stream_capacity

	if len(s._runtime) <= keep || keep > CONNECTION_TRIM_KEEP || !stream_map_idle(&s._streams) {
		return false
	}

	for runtime in s._runtime {
		if !connection_runtime_quiet(runtime) {
			return false
		}
	}

	kept: [CONNECTION_TRIM_KEEP]^Stream_Runtime
	copy(kept[:keep], s._runtime[:keep])

	for runtime in s._runtime[keep:] {
		connection_runtime_destroy(s, runtime)
	}

	delete(s._runtime, s._allocator)
	s._runtime = nil
	stream_map_release(&s._streams)
	next, allocation := stream_metadata_allocate(^Stream_Runtime, keep, s._allocator)

	if allocation == nil && stream_map_reserve(&s._streams, keep) == nil {
		copy(next, kept[:keep])
		s._runtime = next
		return true
	}

	delete(next, s._allocator)

	for runtime in kept[:keep] {
		connection_runtime_destroy(s, runtime)
	}

	return true
}

connection_runtime_quiet :: proc(runtime: ^Stream_Runtime) -> bool {
	return(
		runtime._lifetime == nil &&
		runtime._lifecycle.command_lifetime == nil &&
		runtime._lifecycle.retirement == nil &&
		runtime._send_queue._count == 0 &&
		runtime._receive_buffer._bytes == 0 \
	)
}

connection_runtime_destroy :: proc(s: ^Connection_State, runtime: ^Stream_Runtime) {
	if runtime == nil {
		return
	}

	lifetime := runtime._lifetime
	runtime._lifetime = nil
	owned_queue_destroy(&runtime._send_queue)
	receive_buffer_destroy(&runtime._receive_buffer, s._stream_allocator)
	stream_lifetime_release(&lifetime)
	lifecycle_runtime_destroy(runtime)
	free(runtime, s._allocator)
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
			output_generation_exhausted = s._output._generation_exhausted,
			local_settings_pending = pending.count,
			unproductive_left = s._inbound._unproductive_left,
			managed_binding = binding != (budget.Binding{}),
			binding = budget.stats(binding),
		},
		true
}

connection_destroy :: proc(c: ^Connection) -> Error {
	if c == nil {
		return {}
	}

	if c._busy || c._sinking {
		return .Invalid_State
	}

	if c._self == nil && c._state == nil {
		return {}
	}

	if !connection_valid(c) {
		return .Invalid_State
	}

	s := c._state

	if s._output._borrowed {
		return .Invalid_State
	}

	c^ = {}
	connection_state_destroy(s)

	return {}
}

connection_state_destroy :: proc(s: ^Connection_State) {
	allocator := s._allocator
	inbound_destroy(s)
	lifecycle_state_destroy(s)
	control_destroy(&s._output)
	sink_destroy(&s._sink)
	detached_pool_release(&s._pool)

	for runtime in s._runtime {
		connection_runtime_destroy(s, runtime)
	}

	delete(s._runtime, allocator)
	send_pool_release(&s._send._pool)
	s._pairs = nil
	lifetime_pool_release(&s._cells)
	settings_pending_destroy(&s._local_settings)
	hpack.decoder_destroy(&s._decoder)
	hpack.encoder_destroy(&s._encoder)
	stream_map_destroy(&s._streams)
	resources_destroy(&s._resources)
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

connection_bytes :: proc(s: ^Connection_State, size, alignment: int) -> ([]u8, Error) {
	if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return nil, .Invalid_Input
	}

	if size == 0 {
		return nil, {}
	}

	storage, error := budget.allocate_pinned(s._stream_allocator, size, alignment)

	if error != nil {
		return nil, resource_error(error)
	}

	return storage, {}
}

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
	case:
	}

	return {}
}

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

resource_error :: proc(error: budget.Error) -> Error {
	switch cause in error {
	case budget.Scope_Error:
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

		if receiving &&
		   close_reason == .End_Stream &&
		   (action == .Receive_Reset || action == .Receive_Window_Update) {
			return { state, .Ignore }, {}, .Local
		}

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

Stream_Directional_Stats :: struct {
	local_active, remote_active: int,
}

Stream_Place :: enum u8 {
	Open,
	Fresh,
	Sweep,
	Parked,
	Settled,
}

Stream_Slot :: struct {
	info:              Stream_Info,
	generation:        u64,
	occupied, retired: bool,
	place:             Stream_Place,
}

Stream_Map :: struct {
	_self:                         ^Stream_Map,
	_owner_id:                     u64,
	_slots:                        []Stream_Slot,
	_index, _free:                 []u32,
	_free_count:                   int,
	_closed_count:                 int,
	_sweep:                        []u32,
	_sweep_count:                  int,
	_fresh:                        []Stream_Handle,
	_fresh_count:                  int,
	_off_sweep:                    int,
	_allocator:                    mem.Allocator,
	_config:                       Stream_Map_Config,
	_active, _reserved, _occupied: int,
	_local_active, _remote_active: int,
	_last_local, _last_remote:     u32,
	_completed:                    u64,
	_generation_floor:             u64,
	_opened:                       u64,
	_remote_opened:                [STREAM_REMOTE_WINDOW / 64]u64,
	_remote_refused:               [STREAM_REMOTE_WINDOW / 64]u64,
}

STREAM_REMOTE_WINDOW :: 1024

Stream_Record :: enum {
	Unknown,
	Skipped,
	Opened,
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

	sweep, se := stream_metadata_allocate(u32, config.initial_capacity, allocator)

	if se != nil {
		delete(free, allocator)
		delete(index, allocator)
		delete(slots, allocator)
		return se
	}

	fresh, re := stream_metadata_allocate(Stream_Handle, config.initial_capacity, allocator)

	if re != nil {
		delete(sweep, allocator)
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
	sweep, fresh := registry._sweep, registry._fresh
	registry^ = {}
	delete(fresh, allocator)
	delete(sweep, allocator)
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

	sweep, se := stream_metadata_allocate(u32, capacity, allocator)

	if se != nil {
		delete(free, allocator)
		delete(index, allocator)
		delete(next, allocator)
		return se
	}

	fresh, re := stream_metadata_allocate(Stream_Handle, capacity, allocator)

	if re != nil {
		delete(sweep, allocator)
		delete(free, allocator)
		delete(index, allocator)
		delete(next, allocator)
		return re
	}

	copy(next, registry._slots)
	copy(index, registry._index[:registry._occupied])
	copy(free, registry._free[:registry._free_count])
	copy(sweep, registry._sweep[:registry._sweep_count])
	copy(fresh, registry._fresh[:registry._fresh_count])
	old_capacity := len(registry._slots)

	for i in old_capacity ..< capacity {
		free[registry._free_count + capacity - 1 - i] = u32(i)
		next[i].generation = registry._generation_floor
	}

	old_slots, old_index, old_free := registry._slots, registry._index, registry._free
	old_sweep, old_fresh := registry._sweep, registry._fresh
	registry._slots, registry._index, registry._free = next, index, free
	registry._sweep, registry._fresh = sweep, fresh
	registry._free_count += capacity - old_capacity
	delete(old_fresh, allocator)
	delete(old_sweep, allocator)
	delete(old_free, allocator)
	delete(old_index, allocator)
	delete(old_slots, allocator)

	return {}
}

stream_map_idle :: proc(registry: ^Stream_Map) -> bool {
	return(
		stream_map_valid(registry) &&
		registry._occupied == 0 &&
		registry._sweep_count == 0 &&
		registry._fresh_count == 0 \
	)
}

stream_map_release :: proc(registry: ^Stream_Map) {
	assert(stream_map_idle(registry))
	floor := registry._generation_floor

	for slot in registry._slots {
		floor = max(floor, slot.generation)
	}

	allocator := registry._allocator
	delete(registry._fresh, allocator)
	delete(registry._sweep, allocator)
	delete(registry._free, allocator)
	delete(registry._index, allocator)
	delete(registry._slots, allocator)
	registry._slots, registry._index, registry._free = nil, nil, nil
	registry._sweep, registry._fresh = nil, nil
	registry._free_count = 0
	registry._generation_floor = floor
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

		registry._closed_count += 1

		if slot.info.close_reason == .End_Stream && registry._fresh_count < len(registry._fresh) {
			registry._fresh[registry._fresh_count] = handle
			registry._fresh_count += 1
			slot.place = .Fresh
		} else {
			stream_map_sweep_insert(registry, handle.slot)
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
	registry._closed_count -= 1

	switch slot.place {
	case .Open:
		unreachable()
	case .Fresh:
	case .Sweep:
		stream_map_sweep_remove(registry, slot.info.id)
	case .Parked, .Settled:
		registry._off_sweep -= 1
	}

	slot.occupied = false
	slot.place = .Open
	slot.info = {}

	if slot.generation == max(u64) {
		slot.retired = true
	} else {
		registry._free[registry._free_count] = handle.slot
		registry._free_count += 1
	}

	return {}
}

stream_map_request_active :: proc(registry: ^Stream_Map) -> int {
	if registry._config.role == .Server {
		return registry._remote_active
	}

	return registry._local_active
}

stream_map_push_count :: proc(registry: ^Stream_Map) -> int {
	pushes :=
		registry._local_active if registry._config.role == .Server else registry._remote_active

	return registry._reserved + pushes
}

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
	registry._slots[index].place = .Sweep
}

stream_map_sweep_remove :: proc(registry: ^Stream_Map, id: u32) {
	position, found := stream_map_sweep_position(registry, id)
	assert(found)
	count := registry._sweep_count
	copy(registry._sweep[position:count - 1], registry._sweep[position + 1:count])
	registry._sweep_count -= 1
}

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

stream_map_settle :: proc(registry: ^Stream_Map, handle: Stream_Handle) {
	slot := stream_map_slot(registry, handle)
	assert(slot != nil && slot.info.state == .Closed)

	switch slot.place {
	case .Open:
		unreachable()
	case .Fresh:
		registry._off_sweep += 1
	case .Sweep:
		stream_map_sweep_remove(registry, slot.info.id)
		registry._off_sweep += 1
	case .Parked, .Settled:
	}

	slot.place = .Settled
}

stream_map_park :: proc(registry: ^Stream_Map, handle: Stream_Handle) {
	slot := stream_map_slot(registry, handle)
	assert(slot != nil && slot.info.state == .Closed)

	switch slot.place {
	case .Open, .Settled:
		unreachable()
	case .Fresh:
		registry._off_sweep += 1
	case .Sweep:
		stream_map_sweep_remove(registry, slot.info.id)
		registry._off_sweep += 1
	case .Parked:
	}

	slot.place = .Parked
}

stream_map_sweep_join :: proc(registry: ^Stream_Map, handle: Stream_Handle) {
	slot := stream_map_slot(registry, handle)
	assert(slot != nil && slot.place == .Fresh)
	stream_map_sweep_insert(registry, handle.slot)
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

flow_window_valid :: proc(window: i64, stream_id: u32) -> bool {
	return(
		stream_id <= MAX_STREAM_ID &&
		window <= MAX_WINDOW_SIZE &&
		window >= (i64(0) if stream_id == 0 else -MAX_WINDOW_SIZE) \
	)
}

flow_peer_error :: proc(code: Error_Code, stream_id: u32) -> (Error, Error_Scope) {
	return code, (Error_Scope.Connection if stream_id == 0 else .Stream)
}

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
