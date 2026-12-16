package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/budget"
import "core:testing"
import "shared:async/http/hpack"
import "core:fmt"
import "core:bytes"

connection_fixture_config :: proc(role: Role) -> Config {
	limits := DEFAULT_LIMITS
	limits.streams, limits.reserved_streams = 2, 2
	limits.events, limits.control_frames = 2, 2
	limits.pending_settings, limits.pending_pings = 2, 1
	limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 128, 128, 4
	limits.retained_body_bytes, limits.body_chunks = 128, 2
	limits.work_per_feed = 4

	return {role = role, limits = limits, initial_stream_capacity = 2}
}

@(test)
h2_connection_ownership :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(re == .None)
	baseline := track.current_memory_allocated
	config := connection_fixture_config(.Client)
	config.scope = root
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 64, header_sections = 1}, allocator) == nil,
	)
	view, _ := budget.snapshot(root)
	testing.expect(t, view.used.bytes > 0 && view.used.streams == 0)
	// Metadata growth preserves stream admission, caller output and owner identity.
	cell := connection._state._runtime[0]
	queue := &cell._send_queue
	assert(connection_reserve_streams(&connection, 64) == nil)
	testing.expect(t, connection._state._runtime[0] == cell && &cell._send_queue == queue && queue._self == queue)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(0))
	testing.expect(t, connection_reserve_streams(&connection, 65) != nil)
	copy_owner := connection
	testing.expect(t, connection_destroy(&copy_owner) != nil)
	stats, valid := connection_stats(&connection)
	testing.expect(t, valid)
	_ = stats
	assert(connection_destroy(&connection) == nil)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	testing.expect_value(t, track.current_memory_allocated, baseline)
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
h2_initial_encoder_peer_limit :: proc(t: ^testing.T) {
	config := connection_fixture_config(.Client)
	limits, _ := config.limits.?
	limits.hpack_table_bytes = 8192
	config.limits = limits
	connection: Connection
	assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()) == nil)
	// Local advertised receive capacity cannot enlarge the peer's default4096
	// encoder allowance before any peer SETTINGS has arrived.
	wire: [32]u8
	count, error := hpack.encoder_encode(&connection._state._encoder, wire[:], nil)
	assert(error == nil)
	section: hpack.Field_Section
	assert(hpack.section_init(&section, hpack.DEFAULT_LIMITS, rt.heap_allocator()) == nil)
	assert(hpack.decoder_begin(&connection._state._decoder, &section) == nil)
	result := hpack.decoder_feed(&connection._state._decoder, wire[:count], true, 128)
	testing.expect_value(t, result.status, .Ready)
	hpack.section_destroy(&section)
	assert(connection_destroy(&connection) == nil)
}

@(test)
h2_connection_bootstrap :: proc(t: ^testing.T) {
	connection: Connection
	config := connection_fixture_config(.Client)
	limits, _ := config.limits.?
	limits.hpack_table_bytes = 0
	config.limits = limits
	// Zero eventual target requires a real initial4096 context. Explicitly
	// refusing bootstrap cannot construct a fabricated zero compression state.
	testing.expect(
		t,
		connection_init(&connection, config, {bootstrap_hpack_bytes = 0}, rt.heap_allocator()) != nil,
	)
	assert(
		connection_init(&connection, config, {enable_push = false, header_sections = 1}, rt.heap_allocator()) ==
		nil,
	)
	stats, valid := connection_stats(&connection)
	testing.expect(t, valid && stats.hpack_table_target == 0 && stats.protocol_table_capacity == 4096)
	view, ok := connection_output_front(&connection)
	testing.expect(t, ok)
	expected: [128]u8
	count := connection_initial_wire(expected[:], .Client, false, 0)
	testing.expect_value(t, len(view.bytes), count)

	for byte, i in view.bytes {
		testing.expect_value(t, byte, expected[i])
	}

	assert(connection_output_advance(&connection, view.token, 0) == nil)
	assert(connection_destroy(&connection) == nil)
	server := connection_fixture_config(.Server)
	testing.expect(t, connection_init(&connection, server, {enable_push = true}, rt.heap_allocator()) != nil)
	testing.expect(t, connection_init(&connection, server, {header_sections = 0}, rt.heap_allocator()) != nil)
	server.initial_stream_capacity = 0
	assert(connection_init(&connection, server, {max_stream_capacity = 0}, rt.heap_allocator()) == nil)
	testing.expect(t, connection_reserve_streams(&connection, 1) != nil)
	assert(connection_destroy(&connection) == nil)
}

Connection_Fault :: struct {
	backing:                       mem.Allocator,
	allocations, fail_at, variant: int,
	actual, reported:              []u8,
	failed_frees:                  int,
	dispose:                       ^Connection,
	dispose_allocator:             mem.Allocator,
	dispose_armed:                 bool,
}

connection_fault_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Connection_Fault)data
	if mode == .Free && state.dispose_armed {
		state.dispose_armed = false
		owner := state.dispose
		state.dispose = nil
		assert(owner._self == nil)
		free(owner, state.dispose_allocator)
	}
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.allocations += 1

		if state.fail_at == state.allocations {
			if state.variant == 0 {
				return nil, .Out_Of_Memory
			}

			actual, error := state.backing.procedure(
				state.backing.data,
				mode,
				size + alignment + 1,
				alignment,
				nil,
				0,
				location,
			)
			assert(error == nil)
			state.actual = actual
			reported := actual[:size]

			switch state.variant {
			case 2:
				reported = actual[:size - 1]
			case 3:
				reported = actual[:size + 1]
			case 4:
				reported = actual[1:size + 1]
			case:
			}

			state.reported = reported

			if state.variant == 1 {
				return reported, .Out_Of_Memory
			}

			return reported, nil
		}
	}
	if mode == .Free && old_memory != nil && old_memory == raw_data(state.reported) {
		assert(old_size == len(state.reported))
		state.failed_frees += 1
		actual := state.actual
		state.actual = nil
		state.reported = nil
		return state.backing.procedure(
			state.backing.data,
			.Free,
			0,
			alignment,
			raw_data(actual),
			len(actual),
			location,
		)
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_connection_failure_rollback :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(re == .None)
	baseline := track.current_memory_allocated
	config := connection_fixture_config(.Client)
	config.scope = root
	fault := Connection_Fault {
		backing = allocator,
	}

	connection: Connection
	assert(
		connection_init(&connection, config, {header_sections = 1}, {connection_fault_allocator, &fault}) ==
		nil,
	)
	points := fault.allocations
	testing.expect(t, points > 0)
	assert(connection_destroy(&connection) == nil)
	testing.expect_value(t, track.current_memory_allocated, baseline)

	for variant in 0 ..= 4 {
		for point in 1 ..= points {
			fault = {
				backing = allocator,
				fail_at = point,
				variant = variant,
			}

			error := connection_init(&connection, config, {header_sections = 1}, {connection_fault_allocator, &fault})
			testing.expect(t, error != nil)
			_, published := connection_stats(&connection)
			testing.expect(t, !published)
			testing.expect_value(t, track.current_memory_allocated, baseline)
			testing.expect(t, raw_data(fault.actual) == nil)

			if variant != 0 {
				testing.expect_value(t, fault.failed_frees, 1)
			}

			view, _ := budget.snapshot(root)
			testing.expect_value(t, view.used, budget.Usage{})
			// The same header must support retry after complete rollback.
			fault.fail_at = 0
			assert(
				connection_init(&connection, config, {header_sections = 1}, {connection_fault_allocator, &fault}) ==
				nil,
			)
			assert(connection_destroy(&connection) == nil)
			testing.expect_value(t, track.current_memory_allocated, baseline)
		}
	}

	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
h2_connection_physical_header_disposal :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(re == .None)
	baseline := track.current_memory_allocated
	fault := Connection_Fault {
		backing           = allocator,
		dispose_allocator = allocator,
	}

	owner := new(Connection, allocator)
	fault.dispose = owner
	config := connection_fixture_config(.Server)
	config.scope = root
	assert(connection_init(owner, config, {header_sections = 1}, {connection_fault_allocator, &fault}) == nil)
	fault.dispose_armed = true
	assert(connection_destroy(owner) == nil)
	testing.expect(t, fault.dispose == nil && !fault.dispose_armed)
	testing.expect_value(t, track.current_memory_allocated, baseline)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

adversarial_random :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17

	return state^
}

@(test)
h2_extended_connect_setting_range_and_monotonicity :: proc(t: ^testing.T) {
	peer, _ := initial_peer_settings(.Server)
	next, e := settings_preview(peer, .Server, []Setting{{.Enable_Connect_Protocol, 1}}, 4)
	testing.expect_value(t, e, nil)
	testing.expect(t, next.next.enable_connect_protocol)
	_, bad := settings_preview(next.next, .Server, []Setting{{.Enable_Connect_Protocol, 0}}, 4)
	testing.expect_value(t, bad, Error_Code.Protocol_Error)
	_, range_error := settings_preview(peer, .Server, []Setting{{.Enable_Connect_Protocol, 2}}, 4)
	testing.expect_value(t, range_error, Error_Code.Protocol_Error)
	// Clients may send the setting but it grants no permission to a server.
	_, client_setting := settings_preview(peer, .Client, []Setting{{.Enable_Connect_Protocol, 1}}, 4)
	testing.expect_value(t, client_setting, nil)
}

@(test)
h2_flow_control :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for id in ([3]u32{0, 1, MAX_STREAM_ID}) {
		for increment in ([3]u32{1, 65535, u32(MAX_WINDOW_SIZE)}) {
			next, error, _ := flow_window_update(0, increment, id)
			testing.expect(t, error == nil && next == i64(increment))
		}

		unchanged, zero, zero_scope := flow_window_update(123, 0, id)
		testing.expect(t, unchanged == 123 && zero == Error_Code.Protocol_Error)
		testing.expect_value(t, zero_scope, Error_Scope.Connection if id == 0 else .Stream)
		_, overflow, overflow_scope := flow_window_update(MAX_WINDOW_SIZE, 1, id)
		testing.expect(t, overflow == Error_Code.Flow_Control_Error)
		testing.expect_value(t, overflow_scope, Error_Scope.Connection if id == 0 else .Stream)
		_, invalid, invalid_scope := flow_window_update(0, 0x80000000, id)
		testing.expect(t, invalid == .Invalid_Input && invalid_scope == .Local)
	}

	debt, error, _ := flow_window_update(-100, 60, 7)
	testing.expect(t, error == nil && debt == -40)
	debt, error, _ = flow_window_update(debt, 41, 7)
	testing.expect(t, error == nil && debt == 1)

	for invalid in ([4]struct {
			window: i64,
			id:     u32,
		}{{-1, 0}, {MAX_WINDOW_SIZE + 1, 1}, {-MAX_WINDOW_SIZE - 1, 1}, {0, MAX_STREAM_ID + 1}}) {
		_, e, _ := flow_window_update(invalid.window, 1, invalid.id)
		testing.expect_value(t, e, HTTP2_Error.Invalid_State)
	}

	for c in ([7]struct {
			connection, stream: i64,
			limit, expected:    u32,
		} {
			{65535, 65535, 16384, 16384},
			{65535, 3, 16384, 3},
			{2, 65535, 16384, 2},
			{0, 65535, 16384, 0},
			{65535, 0, 16384, 0},
			{65535, -44, 16384, 0},
			{MAX_WINDOW_SIZE, MAX_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_FRAME_SIZE},
		}) {
		n, e := flow_send_available(c.connection, c.stream, c.limit)
		testing.expect(t, e == nil && n == c.expected)
	}

	connection, blocked, other := i64(100), i64(-20), i64(50)
	testing.expect_value(t, flow_send_consume(&connection, &blocked, 1), HTTP2_Error.Limit_Exceeded)
	testing.expect(t, connection == 100 && blocked == -20)
	testing.expect_value(t, flow_send_consume(&connection, &blocked, 0), nil)
	testing.expect(t, connection == 100 && blocked == -20)
	// A blocked stream has no shared scheduler state to monopolize another.
	testing.expect_value(t, flow_send_consume(&connection, &other, 50), nil)
	testing.expect(t, connection == 50 && other == 0 && blocked == -20)
	testing.expect_value(t, flow_send_consume(&connection, &connection, 1), HTTP2_Error.Overlapping_Buffers)
	partial: [16]u8
	testing.expect_value(
		t,
		flow_send_consume(cast(^i64)&partial[0], cast(^i64)&partial[4], 1),
		HTTP2_Error.Overlapping_Buffers,
	)
	testing.expect(t, partial == [16]u8{})
	testing.expect_value(t, flow_send_consume(nil, &other, 1), HTTP2_Error.Invalid_Input)
	testing.expect_value(t, flow_send_consume(&connection, &other, MAX_FRAME_SIZE + 1), HTTP2_Error.Invalid_Input)
	_, large := flow_send_available(1, 1, MAX_FRAME_SIZE + 1)
	testing.expect_value(t, large, HTTP2_Error.Invalid_Input)
	// Actual decoded padded DATA has a three-byte data slice but seven flow
	// bytes: Pad Length + three data + three padding, no frame-header charge.
	wire := [16]u8{0, 0, 7, 0, 8, 0, 0, 0, 1, 3, 97, 98, 99, 0, 0, 0}
	view, result := frame_decode(wire[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect_value(t, result.error, nil)
	data, de, _ := data_payload_decode(view)
	testing.expect(t, de == nil && len(data.data) == 3 && data.flow_bytes == 7)
	charged, ce, _ := flow_receive_consume(10, data.flow_bytes, 0)
	testing.expect(t, ce == nil && charged == 3)
	_, se, se_scope := flow_receive_consume(2, data.flow_bytes, 1)
	testing.expect(t, se_scope == .Stream && se == Error_Code.Flow_Control_Error && charged == 3)
	// Connection charge stays committed despite the stream failure. Discarded
	// DATA uses the same connection-only operation.
	_, conerr, conerr_scope := flow_receive_consume(6, data.flow_bytes, 0)
	testing.expect(t, conerr_scope == .Connection && conerr == Error_Code.Flow_Control_Error)
	empty, ee, _ := flow_receive_consume(-3, 0, 1)
	testing.expect(t, ee == nil && empty == -3)
	_, bad, _ := flow_receive_consume(1, MAX_FRAME_SIZE + 1, 1)
	testing.expect_value(t, bad, HTTP2_Error.Invalid_Input)
}

@(test)
h2_resource_lifetime :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000, streams = 1})
	assert(e == .None)
	owner: Resources
	testing.expect_value(t, resources_init(&owner, root, rt.heap_allocator()), nil)
	copy_owner := owner
	testing.expect(t, resources_allocator(&copy_owner).procedure == nil)
	_, bad := resources_stream_acquire(&copy_owner)
	testing.expect_value(t, bad, HTTP2_Error.Invalid_State)
	lease, admitted := resources_stream_acquire(&owner)
	testing.expect_value(t, admitted, nil)
	_, rejected := resources_stream_acquire(&owner)
	testing.expect_value(t, rejected, budget.Scope_Error.Limit_Exceeded)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	resources_destroy(&owner)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	budget.release(&lease)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	resources_destroy(&owner)
	budget.release_scope(&root)
	// An arena's Free cannot prove physical release of per-connection storage.
	backing: [256]u8
	arena: mem.Arena
	mem.arena_init(&arena, backing[:])
	testing.expect_value(t, resources_init(&owner, {}, mem.arena_allocator(&arena)), HTTP2_Error.Invalid_Config)
	testing.expect_value(t, resources_init(&owner, {}, rt.heap_allocator()), nil)
	empty, unscoped := resources_stream_acquire(&owner)
	testing.expect_value(t, unscoped, nil)
	budget.release(&empty)
	resources_destroy(&owner)
}

@(test)
h2_resource_managed_allocator_without_scope :: proc(t: ^testing.T) {
	root, e := budget.create_root({bytes = 100000})
	assert(e == .None)
	binding, created := budget.create(root)
	assert(created == nil)
	owner: Resources
	testing.expect_value(t, resources_init(&owner, {}, budget.allocator(binding)), nil)
	budget.binding_release(&binding)
	allocator := resources_allocator(&owner)
	data, allocation := mem.alloc_bytes(64, mem.DEFAULT_ALIGNMENT, allocator)
	testing.expect(t, allocation == nil && len(data) == 64)
	resources_destroy(&owner)
	// The physical allocation retains the last Binding owner independently.
	delete(data, allocator)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
h2_settings_state :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	client, _ := initial_peer_settings(.Client)
	server, _ := initial_peer_settings(.Server)
	testing.expect(t, client.enable_push && !server.enable_push && client.initial_window_size == 65535)
	_, finite := client.max_concurrent_streams.?
	testing.expect(t, !finite)
	entries := []Setting {
		{.Header_Table_Size, 1024},
		{.Header_Table_Size, 8192},
		{.Enable_Push, 0},
		{.Max_Concurrent_Streams, 0},
		{.Initial_Window_Size, 0},
		{.Initial_Window_Size, 16384},
		{.Max_Frame_Size, MAX_FRAME_SIZE},
		{.Max_Header_List_Size, 0},
		{Setting_ID(65535), max(u32)},
	}

	windows := [3]i64{65535, 5535, 0}
	preview, error := settings_peer_apply(&client, .Client, entries, windows[:], len(entries) + 2 * len(windows))
	testing.expect(t, error == nil && preview.initial_window_delta == -49151)
	testing.expect(t, preview.min_initial_window_delta == -65535 && preview.max_initial_window_delta == 0)
	testing.expect(t, preview.min_header_table_size == 1024 && preview.header_table_size_changed)
	testing.expect(
		t,
		client.header_table_size == 8192 && !client.enable_push && client.max_frame_size == MAX_FRAME_SIZE,
	)
	concurrent, has_concurrent := client.max_concurrent_streams.?
	list, has_list := client.max_header_list_size.?
	testing.expect(t, has_concurrent && concurrent == 0 && has_list && list == 0)
	testing.expect(t, windows == [3]i64{16384, -43616, -49151})
	// Independent public captured libcurl/nghttp2 SETTINGS frame, reproduced
	// from protocol-parity evidence rather than generated by these encoders.
	captured := [27]u8{0, 0, 18, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100, 0, 4, 0, 160, 0, 0, 0, 2, 0, 0, 0, 0}
	frame, decoded := frame_decode(captured[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect_value(t, decoded.error, nil)
	payload, pe, _ := settings_payload_decode(frame)
	testing.expect_value(t, pe, nil)
	actual, _ := initial_peer_settings(.Client)
	p, e := settings_peer_apply(&actual, .Client, payload, nil, 3)
	testing.expect(t, e == nil && p.next.initial_window_size == 10485760 && !p.next.enable_push)
	count, has := actual.max_concurrent_streams.?
	testing.expect(t, has && count == 100)

	for sender in Role {
		current, _ := initial_peer_settings(sender)

		for c in ([6]struct {
				entry: Setting,
				code:  Error_Code,
			} {
				{{.Enable_Push, 2}, .Protocol_Error},
				{{.Initial_Window_Size, 0x80000000}, .Flow_Control_Error},
				{{.Initial_Window_Size, max(u32)}, .Flow_Control_Error},
				{{.Max_Frame_Size, 16383}, .Protocol_Error},
				{{.Max_Frame_Size, 0x1000000}, .Protocol_Error},
				{{.Max_Frame_Size, 0}, .Protocol_Error},
			}) {
			bad := [2]Setting{c.entry, {c.entry.id, 0}}
			_, rejected := settings_preview(current, sender, bad[:], 2)
			testing.expect(
				t,
				rejected == c.code,
			)
		}

		zero := [1]Setting{{.Enable_Push, 0}}
		_, valid := settings_preview(current, sender, zero[:], 1)
		testing.expect_value(t, valid, nil)
	}

	one := [1]Setting{{.Enable_Push, 1}}
	_, badserver := settings_preview(server, .Server, one[:], 1)
	testing.expect(t, badserver == Error_Code.Protocol_Error)
	_, validclient := settings_preview(client, .Client, one[:], 1)
	testing.expect_value(t, validclient, nil)
	// Invalid intermediate increase cannot be hidden by final net-zero delta.
	current, _ := initial_peer_settings(.Client)
	before := current
	intermediate := [2]Setting{{.Initial_Window_Size, 65537}, {.Initial_Window_Size, 65535}}
	full := [1]i64{MAX_WINDOW_SIZE - 1}
	_, overflow := settings_peer_apply(&current, .Client, intermediate[:], full[:], 4)
	testing.expect(
		t,
		overflow == Error_Code.Flow_Control_Error,
	)
	testing.expect(t, current == before && full[0] == MAX_WINDOW_SIZE - 1)
	_, work := settings_peer_apply(&current, .Client, intermediate[:], full[:], 3)
	testing.expect(t, work == HTTP2_Error.Limit_Exceeded && current == before && full[0] == MAX_WINDOW_SIZE - 1)
	_, badack := settings_preview(current, .Client, Settings_Payload{ack = true}, 0)
	testing.expect_value(t, badack, HTTP2_Error.Invalid_Input)
	malformed := [1]u8{0}
	_, badshape := settings_preview(current, .Client, Settings_Payload{wire = malformed[:]}, 1)
	testing.expect_value(t, badshape, HTTP2_Error.Invalid_Input)
	_, badrole := settings_preview(current, Role(2), []Setting{}, 0)
	testing.expect_value(t, badrole, HTTP2_Error.Invalid_State)
	_, badwork := settings_preview(current, .Client, []Setting{}, -1)
	testing.expect_value(t, badwork, HTTP2_Error.Invalid_Input)
	_, nilstate := settings_peer_apply(nil, .Client, []Setting{}, nil, 0)
	testing.expect_value(t, nilstate, HTTP2_Error.Invalid_Input)
	alias := (cast([^]i64)&current)[:1]
	_, ae := settings_peer_apply(&current, .Client, []Setting{}, alias, 2)
	testing.expect(t, ae == .Overlapping_Buffers && current == before)
	input_alias := (cast([^]Setting)&current)[:1]
	_, source_alias := settings_peer_apply(&current, .Client, input_alias, nil, 1)
	testing.expect(t, source_alias == .Overlapping_Buffers && current == before)
	window_source := (cast([^]u8)raw_data(full[:]))[:6]
	_, window_alias := settings_peer_apply(&current, .Client, Settings_Payload{wire = window_source}, full[:], 3)
	testing.expect(t, window_alias == .Overlapping_Buffers && full[0] == MAX_WINDOW_SIZE - 1)
	unlimited := [4]Setting {
		{.Header_Table_Size, max(u32)},
		{.Max_Concurrent_Streams, max(u32)},
		{.Max_Header_List_Size, max(u32)},
		{Setting_ID(0), max(u32)},
	}

	large_values, large_error := settings_preview(current, .Client, unlimited[:], 4)
	max_concurrent, has_max := large_values.next.max_concurrent_streams.?
	max_list, has_max_list := large_values.next.max_header_list_size.?
	testing.expect(
		t,
		large_error == nil &&
		large_values.next.header_table_size == max(u32) &&
		has_max &&
		max_concurrent == max(u32) &&
		has_max_list &&
		max_list == max(u32),
	)
	// Wire-representable peer values do not allocate or silently clamp to the
	// local HPACK/metadata ceilings; the host owns bounded policy adaptation.
}

@(test)
h2_settings_pending :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	pending: Settings_Pending
	testing.expect_value(t, settings_pending_init(&pending, .Client, 2, allocator), nil)
	before := track.current_memory_allocated
	old := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	first := [4]Setting {
		{.Header_Table_Size, 100},
		{.Header_Table_Size, 4096},
		{.Enable_Push, 0},
		{.Initial_Window_Size, 0},
	}

	preview, error := settings_pending_propose(&pending, first[:], 4)
	testing.expect(
		t,
		error == nil && preview.min_header_table_size == 100 && preview.next.header_table_size == 4096,
	)
	stats, valid := settings_pending_stats(&pending)
	testing.expect(t, valid && stats.count == 1 && !stats.advertised.enable_push && stats.acknowledged.enable_push)
	// Empty initial/subsequent SETTINGS still has its own FIFO ACK checkpoint.
	_, empty := settings_pending_propose(&pending, nil, 0)
	testing.expect_value(t, empty, nil)
	_, full := settings_pending_propose(&pending, nil, 0)
	testing.expect_value(t, full, HTTP2_Error.Limit_Exceeded)
	acked, ackerror := settings_pending_ack(&pending)
	testing.expect(
		t,
		ackerror == nil && acked.min_header_table_size == 100 && acked.next.initial_window_size == 0,
	)
	_, second := settings_pending_ack(&pending)
	testing.expect_value(t, second, nil)
	_, unsolicited := settings_pending_ack(&pending)
	testing.expect(t, unsolicited == Error_Code.Protocol_Error)

	for i in 0 ..< 1000 {
		entry := [1]Setting{{.Max_Concurrent_Streams, u32(i)}}
		_, proposal := settings_pending_propose(&pending, entry[:], 1)
		testing.expect_value(t, proposal, nil)
		record, e := settings_pending_ack(&pending)
		testing.expect_value(t, e, nil)
		count, has := record.next.max_concurrent_streams.?
		testing.expect(t, has && count == u32(i))
	}

	copy_owner := pending
	_, copy_error := settings_pending_propose(&copy_owner, nil, 0)
	testing.expect_value(t, copy_error, HTTP2_Error.Invalid_State)
	settings_pending_destroy(&copy_owner)
	_, still_live := settings_pending_stats(&pending)
	testing.expect(t, still_live)
	record_entries := (cast([^]Setting)raw_data(pending._records))[:1]
	_, record_alias := settings_pending_propose(&pending, record_entries, 1)
	testing.expect_value(t, record_alias, HTTP2_Error.Overlapping_Buffers)
	owner_entries := (cast([^]Setting)&pending)[:1]
	_, owner_alias := settings_pending_propose(&pending, owner_entries, 1)
	// The reinterpreted bytes may be an unknown setting; either way no mutation.
	testing.expect(t, owner_alias == .Overlapping_Buffers || owner_alias == .Invalid_Input)
	bad := [1]Setting{{.Max_Frame_Size, 1}}
	before_stats, _ := settings_pending_stats(&pending)
	_, badproposal := settings_pending_propose(&pending, bad[:], 1)
	after_stats, _ := settings_pending_stats(&pending)
	testing.expect(t, badproposal == .Invalid_Input && before_stats == after_stats)
	testing.expect_value(t, track.current_memory_allocated, before)
	context = old
	settings_pending_destroy(&pending)
	settings_pending_destroy(&pending)
	testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
	testing.expect_value(t, settings_pending_init(&pending, .Server, 1, allocator), nil)
	serverbad := [1]Setting{{.Enable_Push, 1}}
	_, servererror := settings_pending_propose(&pending, serverbad[:], 1)
	testing.expect(t, servererror == .Invalid_Input)
	settings_pending_destroy(&pending)
	testing.expect_value(t, settings_pending_init(&pending, .Client, 0, allocator), HTTP2_Error.Invalid_Config)
}

Settings_Grant_State :: struct {
	backing:          mem.Allocator,
	mode:             int,
	reported, actual: []u8,
	freed:            bool,
	pending:          ^Settings_Pending,
	reenter:          bool,
}

settings_grant_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Settings_Grant_State)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		if state.mode == 1 {
			return nil, .Out_Of_Memory
		}

		if state.mode == 2 {
			return nil, nil
		}

		requested := size

		if state.mode == 3 {
			requested -= 1
		}

		if state.mode == 4 || state.mode == 5 {
			requested += 1
		}

		grant, error := state.backing.procedure(
			state.backing.data,
			mode,
			requested,
			alignment,
			old,
			old_size,
			location,
		)

		if error != nil {
			return grant, error
		}

		state.actual = grant
		state.reported = grant

		if state.mode == 5 {
			state.reported = grant[1:]
		}

		if state.mode == 0 {
			return state.reported, .Out_Of_Memory
		}

		return state.reported, nil
	}
	if mode == .Free && old != nil {
		assert(old == raw_data(state.reported) && old_size == len(state.reported) && !state.freed)
		state.freed = true

		if state.reenter {
			state.reenter = false
			settings_pending_destroy(state.pending)
			free(state.pending, state.backing)
			state.pending = nil
		}

		return state.backing.procedure(
			state.backing.data,
			mode,
			0,
			alignment,
			raw_data(state.actual),
			len(state.actual),
			location,
		)
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old, old_size, location)
}

@(test)
h2_settings_allocation_lifetime :: proc(t: ^testing.T) {
	for mode in 0 ..= 5 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		state := Settings_Grant_State {
			backing = mem.tracking_allocator(&track),
			mode    = mode,
		}

		pending: Settings_Pending
		error := settings_pending_init(&pending, .Client, 2, {settings_grant_allocate, &state})
		testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
		testing.expect(
			t,
			track.current_memory_allocated == 0 && len(track.bad_free_array) == 0 && pending._self == nil,
		)

		if mode != 1 && mode != 2 {
			testing.expect(t, state.freed)
		}

		settings_pending_destroy(&pending)
		mem.tracking_allocator_destroy(&track)
	}

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	pending := new(Settings_Pending, allocator)
	state := Settings_Grant_State {
		backing = allocator,
		mode    = 6,
		pending = pending,
	}

	testing.expect_value(t, settings_pending_init(pending, .Client, 1, {settings_grant_allocate, &state}), nil)
	state.reenter = true
	settings_pending_destroy(pending)
	testing.expect(t, state.pending == nil && track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
	mem.tracking_allocator_destroy(&track)
}

// Expected results generated with independent Python arbitrary-precision arithmetic;
// every intermediate setting is applied in listed order (evidence/settings-flow).
@(test)
h2_settings_independent_arithmetic :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	cases := []struct {
		initial:                 u32,
		window:                  i64,
		sequence:                [3]u32,
		count:                   int,
		valid:                   bool,
		final, minimum, maximum: i64,
	} {
		{0, -65535, {0, 0, 0}, 1, true, -65535, 0, 0},
		{0, -65535, {16384, 0, 0}, 1, true, -49151, 0, 16384},
		{0, -65535, {2147483647, 0, 0}, 1, true, 2147418112, 0, 2147483647},
		{0, -65535, {2147483647, 0, 0}, 2, true, -65535, 0, 2147483647},
		{0, -65535, {0, 0, 0}, 2, true, -65535, 0, 0},
		{0, -65535, {1, 0, 65535}, 3, true, 0, 0, 65535},
		{0, 0, {0, 0, 0}, 1, true, 0, 0, 0},
		{0, 0, {16384, 0, 0}, 1, true, 16384, 0, 16384},
		{0, 0, {2147483647, 0, 0}, 1, true, 2147483647, 0, 2147483647},
		{0, 0, {2147483647, 0, 0}, 2, true, 0, 0, 2147483647},
		{0, 0, {0, 0, 0}, 2, true, 0, 0, 0},
		{0, 0, {1, 0, 65535}, 3, true, 65535, 0, 65535},
		{0, 1, {0, 0, 0}, 1, true, 1, 0, 0},
		{0, 1, {16384, 0, 0}, 1, true, 16385, 0, 16384},
		{0, 1, {2147483647, 0, 0}, 1, false, 2147483648, 0, 2147483647},
		{0, 1, {2147483647, 0, 0}, 2, false, 1, 0, 2147483647},
		{0, 1, {0, 0, 0}, 2, true, 1, 0, 0},
		{0, 1, {1, 0, 65535}, 3, true, 65536, 0, 65535},
		{0, 65535, {0, 0, 0}, 1, true, 65535, 0, 0},
		{0, 65535, {16384, 0, 0}, 1, true, 81919, 0, 16384},
		{0, 65535, {2147483647, 0, 0}, 1, false, 2147549182, 0, 2147483647},
		{0, 65535, {2147483647, 0, 0}, 2, false, 65535, 0, 2147483647},
		{0, 65535, {0, 0, 0}, 2, true, 65535, 0, 0},
		{0, 65535, {1, 0, 65535}, 3, true, 131070, 0, 65535},
		{0, 2147483647, {0, 0, 0}, 1, true, 2147483647, 0, 0},
		{0, 2147483647, {16384, 0, 0}, 1, false, 2147500031, 0, 16384},
		{0, 2147483647, {2147483647, 0, 0}, 1, false, 4294967294, 0, 2147483647},
		{0, 2147483647, {2147483647, 0, 0}, 2, false, 2147483647, 0, 2147483647},
		{0, 2147483647, {0, 0, 0}, 2, true, 2147483647, 0, 0},
		{0, 2147483647, {1, 0, 65535}, 3, false, 2147549182, 0, 65535},
		{65535, -65535, {0, 0, 0}, 1, true, -131070, -65535, 0},
		{65535, -65535, {16384, 0, 0}, 1, true, -114686, -49151, 0},
		{65535, -65535, {2147483647, 0, 0}, 1, true, 2147352577, 0, 2147418112},
		{65535, -65535, {2147483647, 65535, 0}, 2, true, -65535, 0, 2147418112},
		{65535, -65535, {0, 65535, 0}, 2, true, -65535, -65535, 0},
		{65535, -65535, {1, 0, 65535}, 3, true, -65535, -65535, 0},
		{65535, 0, {0, 0, 0}, 1, true, -65535, -65535, 0},
		{65535, 0, {16384, 0, 0}, 1, true, -49151, -49151, 0},
		{65535, 0, {2147483647, 0, 0}, 1, true, 2147418112, 0, 2147418112},
		{65535, 0, {2147483647, 65535, 0}, 2, true, 0, 0, 2147418112},
		{65535, 0, {0, 65535, 0}, 2, true, 0, -65535, 0},
		{65535, 0, {1, 0, 65535}, 3, true, 0, -65535, 0},
		{65535, 1, {0, 0, 0}, 1, true, -65534, -65535, 0},
		{65535, 1, {16384, 0, 0}, 1, true, -49150, -49151, 0},
		{65535, 1, {2147483647, 0, 0}, 1, true, 2147418113, 0, 2147418112},
		{65535, 1, {2147483647, 65535, 0}, 2, true, 1, 0, 2147418112},
		{65535, 1, {0, 65535, 0}, 2, true, 1, -65535, 0},
		{65535, 1, {1, 0, 65535}, 3, true, 1, -65535, 0},
		{65535, 65535, {0, 0, 0}, 1, true, 0, -65535, 0},
		{65535, 65535, {16384, 0, 0}, 1, true, 16384, -49151, 0},
		{65535, 65535, {2147483647, 0, 0}, 1, true, 2147483647, 0, 2147418112},
		{65535, 65535, {2147483647, 65535, 0}, 2, true, 65535, 0, 2147418112},
		{65535, 65535, {0, 65535, 0}, 2, true, 65535, -65535, 0},
		{65535, 65535, {1, 0, 65535}, 3, true, 65535, -65535, 0},
		{65535, 2147483647, {0, 0, 0}, 1, true, 2147418112, -65535, 0},
		{65535, 2147483647, {16384, 0, 0}, 1, true, 2147434496, -49151, 0},
		{65535, 2147483647, {2147483647, 0, 0}, 1, false, 4294901759, 0, 2147418112},
		{65535, 2147483647, {2147483647, 65535, 0}, 2, false, 2147483647, 0, 2147418112},
		{65535, 2147483647, {0, 65535, 0}, 2, true, 2147483647, -65535, 0},
		{65535, 2147483647, {1, 0, 65535}, 3, true, 2147483647, -65535, 0},
		{2147483647, -65535, {0, 0, 0}, 1, false, -2147549182, -2147483647, 0},
		{2147483647, -65535, {16384, 0, 0}, 1, false, -2147532798, -2147467263, 0},
		{2147483647, -65535, {2147483647, 0, 0}, 1, true, -65535, 0, 0},
		{2147483647, -65535, {2147483647, 2147483647, 0}, 2, true, -65535, 0, 0},
		{2147483647, -65535, {0, 2147483647, 0}, 2, false, -65535, -2147483647, 0},
		{2147483647, -65535, {1, 0, 65535}, 3, false, -2147483647, -2147483647, 0},
		{2147483647, 0, {0, 0, 0}, 1, true, -2147483647, -2147483647, 0},
		{2147483647, 0, {16384, 0, 0}, 1, true, -2147467263, -2147467263, 0},
		{2147483647, 0, {2147483647, 0, 0}, 1, true, 0, 0, 0},
		{2147483647, 0, {2147483647, 2147483647, 0}, 2, true, 0, 0, 0},
		{2147483647, 0, {0, 2147483647, 0}, 2, true, 0, -2147483647, 0},
		{2147483647, 0, {1, 0, 65535}, 3, true, -2147418112, -2147483647, 0},
		{2147483647, 1, {0, 0, 0}, 1, true, -2147483646, -2147483647, 0},
		{2147483647, 1, {16384, 0, 0}, 1, true, -2147467262, -2147467263, 0},
		{2147483647, 1, {2147483647, 0, 0}, 1, true, 1, 0, 0},
		{2147483647, 1, {2147483647, 2147483647, 0}, 2, true, 1, 0, 0},
		{2147483647, 1, {0, 2147483647, 0}, 2, true, 1, -2147483647, 0},
		{2147483647, 1, {1, 0, 65535}, 3, true, -2147418111, -2147483647, 0},
		{2147483647, 65535, {0, 0, 0}, 1, true, -2147418112, -2147483647, 0},
		{2147483647, 65535, {16384, 0, 0}, 1, true, -2147401728, -2147467263, 0},
		{2147483647, 65535, {2147483647, 0, 0}, 1, true, 65535, 0, 0},
		{2147483647, 65535, {2147483647, 2147483647, 0}, 2, true, 65535, 0, 0},
		{2147483647, 65535, {0, 2147483647, 0}, 2, true, 65535, -2147483647, 0},
		{2147483647, 65535, {1, 0, 65535}, 3, true, -2147352577, -2147483647, 0},
		{2147483647, 2147483647, {0, 0, 0}, 1, true, 0, -2147483647, 0},
		{2147483647, 2147483647, {16384, 0, 0}, 1, true, 16384, -2147467263, 0},
		{2147483647, 2147483647, {2147483647, 0, 0}, 1, true, 2147483647, 0, 0},
		{2147483647, 2147483647, {2147483647, 2147483647, 0}, 2, true, 2147483647, 0, 0},
		{2147483647, 2147483647, {0, 2147483647, 0}, 2, true, 2147483647, -2147483647, 0},
		{2147483647, 2147483647, {1, 0, 65535}, 3, true, 65535, -2147483647, 0},
	}

	for c in cases {
		current, _ := initial_peer_settings(.Client)
		current.initial_window_size = c.initial
		before := current
		entries: [3]Setting

		for i in 0 ..< c.count {
			entries[i] = {.Initial_Window_Size, c.sequence[i]}
		}

		window := [1]i64{c.window}
		preview, error := settings_peer_apply(&current, .Client, entries[:c.count], window[:], c.count + 2)

		if c.valid {
			testing.expect(t, error == nil && window[0] == c.final)
			testing.expect(
				t,
				preview.min_initial_window_delta == c.minimum && preview.max_initial_window_delta == c.maximum,
			)
		} else {
			testing.expect(t, error != nil && current == before && window[0] == c.window)
		}
	}
}

// Independent abstract states: a zero-body exchange either awaits its reply or
// is absent. Closing/reaping is checked through public outcomes and scope usage,
// never by calling the production transition machine as its own oracle.
State_Model_Record :: struct {
	handle: Stream_Handle,
	live:   bool,
}

state_model_live :: proc(records: []State_Model_Record) -> int {
	count := 0

	for record in records {
		if record.live {
			count += 1
		}
	}

	return count
}

@(test)
h2_state_model :: proc(t: ^testing.T) {
	transitions, opens, finishes, cancels, rejections, reserves := 0, 0, 0, 0, 0, 0

	for role in ([2]Role{.Client, .Server}) {
		for initial in ADVERSARIAL_SEEDS {
			seed := initial
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			a := mem.tracking_allocator(&track)
			scope, se := budget.create_root({bytes = 8_000_000, streams = 4}, a)
			assert(se == .None)
			c: Connection
			assert(
				connection_init(&c, adversarial_config(role, scope, 1), {header_sections = 2, max_stream_capacity = 16}, a) ==
				nil,
			)
			capture: Adversarial_Capture
			adversarial_start(&c, role, &seed, &capture)
			records: [4]State_Model_Record
			stale: [512]Stream_Handle
			stale_n := 0
			next_id := u32(1)

			for turn in 0 ..< 256 {
				choice := adversarial_random(&seed) % 8
				slot := int(adversarial_random(&seed) % u64(len(records)))
				record := &records[slot]

				switch choice {
				case 0, 1:
					if !record.live {
						handle: Stream_Handle

						if role == .Client {
							fields := adversarial_fields()
							opened, error := connection_open(
								&c,
								fields[:],
								true,
								{use_huffman = false, indexing = .Without},
							)
							assert(error == nil)
							handle = opened
							// A grow preserves an already borrowed wire descriptor and its token.
							if opens % 3 == 0 {
								view, present := connection_output_front(&c)
								assert(present)
								assert(connection_reserve_streams(&c, 16) == nil)
								again, same := connection_output_front(&c)
								assert(
									same &&
									again.token == view.token &&
									raw_data(again.bytes) == raw_data(view.bytes) &&
									len(again.bytes) == len(view.bytes),
								)
								assert(connection_output_advance(&c, view.token, 0) == nil)
							}

							before := capture.wire_ends
							adversarial_output(&c, &seed, &capture)
							testing.expect(t, capture.wire_ends == before + 1 && capture.last_wire_end == next_id)
						} else {
							block: [128]u8
							n := adversarial_request(block[:])
							wire: Adversarial_Wire
							adversarial_frame(&wire, 1, 5, next_id, block[:n])
							before := capture.headers
							assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture) == nil)
							testing.expect_value(t, capture.headers, before + 1)
							handle = capture.last_handle
						}

						testing.expect_value(t, handle.stream_id, next_id)
						next_id += 2
						record^ = {handle, true}
						opens += 1
					}
				case 2, 3:
					if record.live {
						handle := record.handle

						if choice == 3 {
							before := capture.resets
							assert(connection_reset(&c, handle, .Cancel) == nil)
							adversarial_settle(&c, &seed, &capture)
							testing.expect_value(t, capture.resets, before + 1)
							cancels += 1
						} else if role == .Client {
							wire: Adversarial_Wire
							adversarial_frame(&wire, 1, 5, handle.stream_id, []u8{0x88, 0x0f, 0x0d, 1, '0'})
							before := capture.ends
							assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture) == nil)
							testing.expect_value(t, capture.ends, before + 1)
							finishes += 1
						} else {
							fields := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}
							assert(
								connection_send_headers(&c, handle, fields[:], true, {use_huffman = false, indexing = .Without}) ==
								nil,
							)
							before := capture.wire_ends
							adversarial_output(&c, &seed, &capture)
							testing.expect(
								t,
								capture.wire_ends == before + 1 && capture.last_wire_end == handle.stream_id,
							)
							finishes += 1
						}

						record.live = false
						adversarial_settle(&c, &seed, &capture)
						assert(connection_reap(&c, handle) == nil)
						assert(stale_n < len(stale))
						stale[stale_n] = handle
						stale_n += 1
						testing.expect(t, connection_reap(&c, handle) != nil)
					}
				case 4:
					if record.live {
						fields := [2]hpack.Field{{":status", "200", false}, {"Content-Length", "0", false}}
						snapshot := fields
						before, valid := connection_control_stats(&c)
						assert(valid)
						error := connection_send_headers(&c, record.handle, fields[:], true)
						testing.expect(t, error != nil && fields == snapshot)
						after, ok := connection_control_stats(&c)
						assert(ok)
						testing.expect(
							t,
							before.last_issued == after.last_issued &&
							before.settings_pending == after.settings_pending,
						)
						_, published := connection_output_front(&c)
						testing.expect(t, !published)
						rejections += 1
					}
				case 5:
					if stale_n > 0 {
						handle := stale[int(adversarial_random(&seed) % u64(stale_n))]
						testing.expect(t, connection_reset(&c, handle, .Cancel) != nil)
						fields := [1]hpack.Field{{":status", "200", false}}
						testing.expect(t, connection_send_headers(&c, handle, fields[:], true) != nil)
						rejections += 1
					}
				case 6:
					before, valid := connection_stats(&c)
					assert(valid)
					assert(connection_reserve_streams(&c, 16) == nil)
					after, ok := connection_stats(&c)
					assert(ok)
					testing.expect(t, after.owner_id == before.owner_id && after.metadata_capacity == 16)
					reserves += 1
				case 7:
					testing.expect(
						t,
						connection_event_release(&c, {owner_id = 0xdead, generation = 1, slot = 0}) ==
						.Invalid_State,
					)
					testing.expect(
						t,
						connection_output_advance(&c, {owner_id = 0xdead, generation = 1, slot = 0}, 0) ==
						.Invalid_State,
					)
					rejections += 1
				}

				adversarial_settle(&c, &seed, &capture)
				usage, _ := budget.snapshot(scope)

				if usage.used.streams != u64(state_model_live(records[:])) {
					fmt.printf(
						"model seed=%d role=%v turn=%d choice=%d expected_streams=%d actual=%d\n",
						initial,
						role,
						turn,
						choice,
						state_model_live(records[:]),
						usage.used.streams,
					)
				}

				testing.expect_value(t, usage.used.streams, u64(state_model_live(records[:])))
				testing.expect_value(t, capture.terminals, 0)
				transitions += 1
			}

			for &record in records {
				if record.live {
					assert(connection_reset(&c, record.handle, .Cancel) == nil)
					record.live = false
				}
			}

			adversarial_settle(&c, &seed, &capture)
			usage, _ := budget.snapshot(scope)
			testing.expect_value(t, usage.used.streams, u64(0))
			assert(connection_destroy(&c) == nil)
			usage, _ = budget.snapshot(scope)
			testing.expect_value(t, usage.used, budget.Usage{})
			budget.release_scope(&scope)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
		}
	}

	// A header section is an independent physical owner, including across C
	// teardown. This complements the separate pressure harness's held DATA path.
	late_headers := 0

	for role in ([2]Role{.Client, .Server}) {
		seed := ADVERSARIAL_SEEDS[0]
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		a := mem.tracking_allocator(&track)
		scope, se := budget.create_root({bytes = 4_000_000, streams = 4}, a)
		assert(se == .None)
		c: Connection
		assert(connection_init(&c, adversarial_config(role, scope, 1), {header_sections = 1}, a) == nil)
		capture: Adversarial_Capture
		adversarial_start(&c, role, &seed, &capture)
		capture.hold_headers = true
		wire: Adversarial_Wire

		if role == .Client {
			fields := adversarial_fields()
			h, e := connection_open(&c, fields[:], true)
			assert(e == nil)
			adversarial_output(&c, &seed, &capture)
			adversarial_frame(&wire, 1, 5, h.stream_id, []u8{0x88, 0x0f, 0x0d, 1, '0'})
		} else {
			block: [128]u8
			n := adversarial_request(block[:])
			adversarial_frame(&wire, 1, 5, 1, block[:n])
		}

		assert(adversarial_drive(&c, wire.data[:wire.n], &seed, &capture) == nil)
		fields, valid := headers_owner_fields(&capture.held)
		assert(valid && len(fields) > 0)
		expected_name, expected_value: [64]u8
		name_n := copy(expected_name[:], transmute([]u8)fields[0].name)
		value_n := copy(expected_value[:], transmute([]u8)fields[0].value)
		assert(connection_destroy(&c) == nil)
		fields, valid = headers_owner_fields(&capture.held)
		testing.expect(
			t,
			valid &&
			bytes.equal(transmute([]u8)fields[0].name, expected_name[:name_n]) &&
			bytes.equal(transmute([]u8)fields[0].value, expected_value[:value_n]),
		)
		usage, _ := budget.snapshot(scope)
		testing.expect_value(t, usage.used.streams, u64(1))
		assert(headers_owner_destroy(&capture.held) == nil)
		usage, _ = budget.snapshot(scope)
		testing.expect_value(t, usage.used, budget.Usage{})
		budget.release_scope(&scope)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
		late_headers += 1
	}

	fmt.printf(
		"h2_state_model seeds=%d,%d,%d sessions=6 transitions=%d opens=%d finishes=%d cancels=%d rejects=%d reserves=%d late_headers=%d heap0=true\n",
		ADVERSARIAL_SEEDS[0],
		ADVERSARIAL_SEEDS[1],
		ADVERSARIAL_SEEDS[2],
		transitions,
		opens,
		finishes,
		cancels,
		rejections,
		reserves,
		late_headers,
	)
}

@(test)
h2_stream_state :: proc(t: ^testing.T) {
	cases := []struct {
		state:  Stream_State,
		action: Stream_Action,
		end:    bool,
		next:   Stream_State,
	} {
		{.Idle, .Send_Headers, false, .Open},
		{.Idle, .Receive_Headers, true, .Half_Closed_Remote},
		{.Reserved_Local, .Send_Headers, false, .Half_Closed_Remote},
		{.Reserved_Local, .Send_Headers, true, .Closed},
		{.Reserved_Remote, .Receive_Headers, false, .Half_Closed_Local},
		{.Reserved_Remote, .Receive_Headers, true, .Closed},
		{.Open, .Send_Data, true, .Half_Closed_Local},
		{.Open, .Receive_Headers, true, .Half_Closed_Remote},
		{.Half_Closed_Local, .Receive_Data, true, .Closed},
		{.Half_Closed_Remote, .Send_Headers, true, .Closed},
		{.Reserved_Local, .Receive_Window_Update, false, .Reserved_Local},
		{.Reserved_Remote, .Send_Window_Update, false, .Reserved_Remote},
	}

	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for c in cases {
		next, e, _ := stream_transition(c.state, c.action, c.end)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, next.state, c.next)
	}

	for state in Stream_State {
		next, e, e_scope := stream_transition(state, .Receive_Priority)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, next.state, state)
		testing.expect_value(t, next.disposition, .Ignore)
		_, send, _ := stream_transition(state, .Send_Priority)
		testing.expect_value(t, send, nil)
	}

	for action in ([3]Stream_Action{.Receive_Data, .Receive_Window_Update, .Receive_Reset}) {
		_, e, _ := stream_transition(.Idle, action)
		testing.expect(t, e == Error_Code.Protocol_Error)
	}

	_, closed_remote, closed_remote_scope := stream_transition(.Half_Closed_Remote, .Receive_Headers)
	testing.expect(t, closed_remote_scope == .Stream && closed_remote == Error_Code.Stream_Closed)
	_, reserved_remote, reserved_remote_scope := stream_transition(.Reserved_Remote, .Receive_Window_Update)
	testing.expect(t, reserved_remote_scope == .Connection && reserved_remote == Error_Code.Protocol_Error)

	for action in ([2]Stream_Action{.Receive_Headers, .Receive_Promise}) {
		next, e, _ := stream_transition(.Closed, action, false, .Local_Reset, true)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, next.disposition, .Decode_And_Discard)
	}

	for action in ([2]Stream_Action{.Receive_Window_Update, .Receive_Reset}) {
		next, e, _ := stream_transition(.Closed, action, false, .End_Stream, true)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, next.disposition, .Ignore)
	}

	// After the peer's own RST_STREAM (RFC 9113 section 5.1): STREAM_CLOSED,
	// answered as a connection error; another RST_STREAM is ignored.
	for action in ([4]Stream_Action{.Receive_Headers, .Receive_Data, .Receive_Window_Update, .Receive_Promise}) {
		for grace in ([2]bool{false, true}) {
			_, e, e_scope := stream_transition(.Closed, action, false, .Remote_Reset, grace)
			testing.expectf(t, e_scope == .Connection && e == Error_Code.Stream_Closed, "%v: %v %v", action, e, e_scope)
		}
	}
	after_reset, after_reset_error, _ := stream_transition(.Closed, .Receive_Reset, false, .Remote_Reset)
	testing.expect_value(t, after_reset_error, nil)
	testing.expect_value(t, after_reset.disposition, .Ignore)

	_, strict, strict_scope := stream_transition(.Closed, .Receive_Headers, false, .Local_Reset, false)
	testing.expect(t, strict_scope == .Connection && strict == Error_Code.Stream_Closed)
	_, bad_end, _ := stream_transition(.Open, .Send_Promise, true)
	testing.expect_value(t, bad_end, HTTP2_Error.Invalid_Input)
}

// The record of the peer's stream identifiers (RFC 9113 section 5.1.1): an
// identifier it used is opened, or refused when this side did not track it;
// one it skipped is closed without having been opened; one older than
// STREAM_REMOTE_WINDOW is unknown. Every identifier this side used is opened.
@(test)
h2_stream_record_remembers_the_peers_identifiers :: proc(t: ^testing.T) {
	registry: Stream_Map
	assert(stream_map_init(&registry, {.Server, 2, 1, 0}, rt.heap_allocator()) == nil)
	defer stream_map_destroy(&registry)
	testing.expect_value(t, stream_map_record(&registry, 1), Stream_Record.Unknown)
	_, opened, _ := stream_map_remote(&registry, 5)
	testing.expect_value(t, opened, nil)
	// The only active slot is taken: stream 7 is refused untracked.
	_, refused, refused_scope := stream_map_remote(&registry, 7)
	testing.expect(t, refused != nil && refused_scope == .Stream)
	stream_map_observe_remote(&registry, 11, true)
	testing.expect_value(t, stream_map_record(&registry, 1), Stream_Record.Skipped)
	testing.expect_value(t, stream_map_record(&registry, 3), Stream_Record.Skipped)
	testing.expect_value(t, stream_map_record(&registry, 5), Stream_Record.Opened)
	testing.expect_value(t, stream_map_record(&registry, 7), Stream_Record.Refused)
	testing.expect_value(t, stream_map_record(&registry, 9), Stream_Record.Skipped)
	testing.expect_value(t, stream_map_record(&registry, 11), Stream_Record.Refused)
	testing.expect_value(t, stream_map_record(&registry, 13), Stream_Record.Unknown)

	// A jump past the window: what it skipped reads as skipped, older
	// identifiers as unknown, and the ring holds no stale bit.
	far := u32(11 + 2 * STREAM_REMOTE_WINDOW + 4)
	stream_map_observe_remote(&registry, far, false)
	testing.expect_value(t, stream_map_record(&registry, far), Stream_Record.Opened)
	testing.expect_value(t, stream_map_record(&registry, far - 2), Stream_Record.Skipped)
	oldest := far - 2 * (STREAM_REMOTE_WINDOW - 1)
	testing.expect_value(t, stream_map_record(&registry, oldest), Stream_Record.Skipped)
	testing.expect_value(t, stream_map_record(&registry, oldest - 2), Stream_Record.Unknown)
	testing.expect_value(t, stream_map_record(&registry, 5), Stream_Record.Unknown)
	// The ring position of far is that of far - 2 * STREAM_REMOTE_WINDOW.
	for id := far - 2 * (STREAM_REMOTE_WINDOW - 1); id < far; id += 2 {
		if stream_map_record(&registry, id) != .Skipped {
			testing.expectf(t, false, "stream %d: %v", id, stream_map_record(&registry, id))
			break
		}
	}

	// A step of one identifier clears only the position it takes.
	stream_map_observe_remote(&registry, far + 2, false)
	testing.expect_value(t, stream_map_record(&registry, far), Stream_Record.Opened)
	testing.expect_value(t, stream_map_record(&registry, far + 2), Stream_Record.Opened)

	client: Stream_Map
	assert(stream_map_init(&client, {.Client, 2, 2, 0}, rt.heap_allocator()) == nil)
	defer stream_map_destroy(&client)
	_, local := stream_map_local(&client)
	testing.expect_value(t, local, nil)
	testing.expect_value(t, stream_map_record(&client, 1), Stream_Record.Opened)
	testing.expect_value(t, stream_map_record(&client, 3), Stream_Record.Unknown)
}

@(test)
h2_stream_registry :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Client, 1, 1, 1}, allocator), nil)
	a, ae := stream_map_local(&registry, end_stream = true)
	testing.expect(t, ae == nil && a.stream_id == 1)
	_, full := stream_map_local(&registry)
	testing.expect_value(t, full, HTTP2_Error.Limit_Exceeded)
	stats, _ := stream_map_stats(&registry)
	testing.expect(t, stats.active == 1 && stats.last_local_id == 1)
	copy_owner := registry
	_, alias := stream_map_local(&copy_owner)
	testing.expect_value(t, alias, HTTP2_Error.Invalid_State)
	stream_map_destroy(&copy_owner) // Must not destroy the real owner.
	testing.expect_value(t, stream_map_reserve(&registry, 4096), nil)
	_, still_full := stream_map_local(&registry)
	testing.expect_value(t, still_full, HTTP2_Error.Limit_Exceeded)
	_, reset, _ := stream_map_step(&registry, a, .Send_Reset)
	testing.expect_value(t, reset, nil)
	testing.expect_value(t, stream_map_reap(&registry, a), HTTP2_Error.Invalid_State)
	disposition, late, _ := stream_map_step(&registry, a, .Receive_Headers)
	testing.expect(t, late == nil && disposition == .Decode_And_Discard)
	testing.expect_value(t, stream_map_end_grace(&registry, a), nil)
	testing.expect_value(t, stream_map_reap(&registry, a), nil)
	b, be := stream_map_local(&registry)
	testing.expect(t, be == nil && b.stream_id == 3)
	_, stale := stream_map_get(&registry, a)
	testing.expect(t, !stale)
	old_state, _ := stream_map_state(&registry, 1)
	testing.expect_value(t, old_state, .Closed)
	fresh_state, _ := stream_map_state(&registry, 5)
	testing.expect_value(t, fresh_state, .Idle)
	stream_map_destroy(&registry)
	testing.expect_value(t, track.current_memory_allocated, 0)
	// The same stable owner address can be reused; old handles still cannot.
	testing.expect_value(t, stream_map_init(&registry, {.Client, 1, 1, 0}, allocator), nil)
	c, ce := stream_map_local(&registry)
	testing.expect_value(t, ce, nil)
	testing.expect(t, c.owner_id != b.owner_id)
	_, old_owner := stream_map_get(&registry, b)
	testing.expect(t, !old_owner)
	stream_map_destroy(&registry)
	stream_map_destroy(&registry)
	testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
}

@(test)
h2_stream_peer_ids_and_reservations :: proc(t: ^testing.T) {
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Server, 2, 0, 0}), nil)
	_, refused, refused_scope := stream_map_remote(&registry, 5)
	testing.expect(t, refused == HTTP2_Error.Limit_Exceeded && refused_scope == .Stream)
	stats, _ := stream_map_stats(&registry)
	testing.expect(t, stats.last_remote_id == 5 && stats.occupied == 0)
	state, _ := stream_map_state(&registry, 3)
	testing.expect_value(t, state, .Closed)
	_, lower, lower_scope := stream_map_remote(&registry, 3)
	testing.expect(t, lower_scope == .Connection && lower == Error_Code.Protocol_Error)
	_, wrong_parity, _ := stream_map_remote(&registry, 6)
	testing.expect_value(t, wrong_parity, Error_Code.Protocol_Error)
	stream_map_destroy(&registry)
	// A pushed stream counts against max_reserved, reserved or active: the
	// promised response activates within that count and takes no request
	// slot, while a request stream is refused by max_active alone.
	testing.expect_value(t, stream_map_init(&registry, {.Client, 2, 0, 1}), nil)
	promise, pe, _ := stream_map_remote(&registry, 2, promised = true)
	testing.expect_value(t, pe, nil)
	_, opening, _ := stream_map_step(&registry, promise, .Receive_Headers)
	testing.expect_value(t, opening, nil)
	info, _ := stream_map_get(&registry, promise)
	testing.expect_value(t, info.state, .Half_Closed_Local)
	testing.expect_value(t, stream_map_push_count(&registry), 1)
	_, request := stream_map_local(&registry)
	testing.expect_value(t, request, Error(HTTP2_Error.Limit_Exceeded))
	_, reset, _ := stream_map_step(&registry, promise, .Receive_Reset)
	testing.expect_value(t, reset, nil)
	testing.expect_value(t, stream_map_reap(&registry, promise), nil)
	stats, _ = stream_map_stats(&registry)
	testing.expect(t, stats.active == 0 && stats.reserved == 0)
	stream_map_destroy(&registry)
}

Stream_Fail :: struct {
	backing:       mem.Allocator,
	call, fail_at: int,
}

stream_fail_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Stream_Fail)data
	if size > 0 && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
		state.call += 1

		if state.call == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_stream_allocation_and_exhaustion :: proc(t: ^testing.T) {
	for fail_at in 1 ..= 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		failure := Stream_Fail {
			backing = mem.tracking_allocator(&track),
			fail_at = fail_at,
		}

		registry: Stream_Map
		e := stream_map_init(&registry, {.Client, 2, 2, 0}, {stream_fail_allocate, &failure})
		testing.expect_value(t, e, mem.Allocator_Error.Out_Of_Memory)
		testing.expect(t, registry._self == nil && track.current_memory_allocated == 0)
		failure.fail_at = 0
		testing.expect_value(
			t,
			stream_map_init(&registry, {.Client, 1, 2, 0}, {stream_fail_allocate, &failure}),
			nil,
		)
		handle, he := stream_map_local(&registry)
		testing.expect_value(t, he, nil)
		before := track.current_memory_allocated
		failure.fail_at = failure.call + fail_at
		re := stream_map_reserve(&registry, 4)
		testing.expect_value(t, re, mem.Allocator_Error.Out_Of_Memory)
		testing.expect_value(t, track.current_memory_allocated, before)
		_, retained := stream_map_get(&registry, handle)
		testing.expect(t, retained)
		failure.fail_at = 0
		testing.expect_value(t, stream_map_reserve(&registry, 4), nil)
		registry._last_local = MAX_STREAM_ID - 2
		last, le := stream_map_local(&registry)
		testing.expect(t, le == nil && last.stream_id == MAX_STREAM_ID)
		_, exhausted := stream_map_local(&registry)
		testing.expect_value(t, exhausted, HTTP2_Error.Limit_Exceeded)
		stream_map_destroy(&registry)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_stream_index_and_generation :: proc(t: ^testing.T) {
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Client, 128, 64, 64}), nil)
	defer stream_map_destroy(&registry)
	handles: [128]Stream_Handle

	for i in 0 ..< 64 {
		h, e := stream_map_local(&registry)
		testing.expect_value(t, e, nil)
		handles[i] = h
	}

	// Interleave lower even peer IDs among already registered odd IDs.
	for i in 0 ..< 64 {
		h, e, _ := stream_map_remote(&registry, u32(2 * (i + 1)), promised = true)
		testing.expect_value(t, e, nil)
		handles[64 + i] = h
	}

	testing.expect_value(t, stream_map_reserve(&registry, 65536), nil)
	old := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for id in 1 ..= 128 {
		h, found := stream_map_find(&registry, u32(id))
		testing.expect(t, found && h.stream_id == u32(id))
	}

	// Permuted deletion shifts both ends/middle of the occupied index; every
	// remaining generation-owned handle must keep resolving correctly.
	for i in 0 ..< 128 {
		index := (i * 37) % 128
		h := handles[index]
		_, e, _ := stream_map_step(&registry, h, .Receive_Reset)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, stream_map_reap(&registry, h), nil)
		_, stale := stream_map_get(&registry, h)
		testing.expect(t, !stale)

		for j in i + 1 ..< 128 {
			remaining := handles[(j * 37) % 128]
			_, valid := stream_map_get(&registry, remaining)
			testing.expect(t, valid)
		}
	}

	context = old
	stats, _ := stream_map_stats(&registry)
	testing.expect(t, stats.occupied == 0 && stats.active == 0 && stats.reserved == 0)
	stream_map_destroy(&registry)
	testing.expect_value(t, stream_map_init(&registry, {.Client, 1, 1, 0}), nil)
	h, e := stream_map_local(&registry)
	testing.expect_value(t, e, nil)
	_, reset, _ := stream_map_step(&registry, h, .Receive_Reset)
	testing.expect_value(t, reset, nil)
	// Boundary injection verifies that a depleted slot is permanently retired,
	// not wrapped into an alias of a previously delivered handle.
	registry._slots[h.slot].generation = max(u64)
	h.generation = max(u64)
	testing.expect_value(t, stream_map_reap(&registry, h), nil)
	_, full := stream_map_local(&registry)
	testing.expect_value(t, full, HTTP2_Error.Limit_Exceeded)
	testing.expect_value(t, stream_map_reserve(&registry, 2), nil)
	fresh, fe := stream_map_local(&registry)
	testing.expect(t, fe == nil && fresh.stream_id == 3 && fresh.slot != h.slot && fresh.generation == 1)
	_, stale := stream_map_get(&registry, h)
	testing.expect(t, !stale)
}

Stream_Reentry :: struct {
	backing:       mem.Allocator,
	registry:      ^Stream_Map,
	call, fail_at: int,
	armed:         bool,
}

stream_reentry_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Stream_Reentry)data
	if size > 0 && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed) {
		state.call += 1

		if state.call == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	if mode == .Free && state.armed {
		state.armed = false
		stream_map_destroy(state.registry)
		free(state.registry, state.backing)
		state.registry = nil
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_stream_reentrant_physical_disposal :: proc(t: ^testing.T) {
	for rollback in ([2]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		registry := new(Stream_Map, allocator)
		callback := Stream_Reentry {
			backing  = allocator,
			registry = registry,
		}

		testing.expect_value(
			t,
			stream_map_init(registry, {.Client, 1, 1, 0}, {stream_reentry_allocate, &callback}),
			nil,
		)
		callback.armed = true

		if rollback {
			callback.fail_at = callback.call + 3
			e := stream_map_reserve(registry, 4)
			testing.expect_value(t, e, mem.Allocator_Error.Out_Of_Memory)
		} else {
			stream_map_destroy(registry)
		}

		// The first Free callback destroyed and physically freed the owner.
		// All subsequent cleanup must use detached locals, never its fields.
		testing.expect(t, callback.registry == nil && !callback.armed)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

Stream_Grant_Mode :: enum {
	Error_With_Grant,
	Nil_Success,
	Short_Success,
	Long_Success,
}

Stream_Grant_Failure :: struct {
	backing:       mem.Allocator,
	call, fail_at: int,
	unpublished:   []u8,
	mode:          Stream_Grant_Mode,
}

stream_grant_failure_allocate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Stream_Grant_Failure)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.call += 1

		if state.call == state.fail_at {
			if state.mode == .Nil_Success {
				return nil, nil
			}

			requested := size

			if state.mode == .Short_Success {
				requested -= 1
			}

			if state.mode == .Long_Success {
				requested += 1
			}

			grant, error := state.backing.procedure(
				state.backing.data,
				mode,
				requested,
				alignment,
				old_memory,
				old_size,
				location,
			)
			state.unpublished = grant

			if state.mode == .Error_With_Grant && error == nil {
				error = .Out_Of_Memory
			}

			return grant, error
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h2_stream_error_with_grant :: proc(t: ^testing.T) {
	for fail_at in 1 ..= 3 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		backing := mem.tracking_allocator(&track)
		failure := Stream_Grant_Failure {
			backing = backing,
			fail_at = fail_at,
		}

		registry: Stream_Map
		error := stream_map_init(&registry, {.Client, 2, 2, 0}, {stream_grant_failure_allocate, &failure})
		testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
		testing.expect_value(t, track.current_memory_allocated, 0)
		// Negative-evidence cleanup only, after measuring the leak. A passing
		// constructor has already disposed of the unpublished grant.
		if track.current_memory_allocated > 0 {
			delete(failure.unpublished, backing)
		}

		failure.fail_at = 0
		testing.expect_value(
			t,
			stream_map_init(&registry, {.Client, 1, 2, 0}, {stream_grant_failure_allocate, &failure}),
			nil,
		)
		before := track.current_memory_allocated
		failure.fail_at = failure.call + fail_at
		error = stream_map_reserve(&registry, 4)
		testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
		testing.expect_value(t, track.current_memory_allocated, before)

		if track.current_memory_allocated > before {
			delete(failure.unpublished, backing)
		}

		stream_map_destroy(&registry)
		testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_stream_unusual_success_grants :: proc(t: ^testing.T) {
	for mode in ([3]Stream_Grant_Mode{.Nil_Success, .Short_Success, .Long_Success}) {
		for point in 1 ..= 3 {
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			state := Stream_Grant_Failure {
				backing = mem.tracking_allocator(&track),
				fail_at = point,
				mode    = mode,
			}

			registry: Stream_Map
			e := stream_map_init(&registry, {.Client, 2, 2, 0}, {stream_grant_failure_allocate, &state})
			testing.expect_value(t, e, mem.Allocator_Error.Out_Of_Memory)
			testing.expect(t, registry._self == nil && track.current_memory_allocated == 0)
			state.fail_at = 0
			testing.expect_value(
				t,
				stream_map_init(&registry, {.Client, 1, 1, 0}, {stream_grant_failure_allocate, &state}),
				nil,
			)
			h, he := stream_map_local(&registry)
			testing.expect_value(t, he, nil)
			before := track.current_memory_allocated
			state.fail_at = state.call + point
			e = stream_map_reserve(&registry, 4)
			testing.expect_value(t, e, mem.Allocator_Error.Out_Of_Memory)
			testing.expect_value(t, track.current_memory_allocated, before)
			_, live := stream_map_get(&registry, h)
			testing.expect(t, live)
			stream_map_destroy(&registry)
			testing.expect(t, track.current_memory_allocated == 0 && len(track.bad_free_array) == 0)
			mem.tracking_allocator_destroy(&track)
		}
	}
}

// max_active bounds the request streams (the peer's on a server) alone and
// max_reserved the pushes, reserved or active, so an active push never takes
// a request slot: with one push active a server still admits max_active
// peer streams and refuses the next; a third push is refused by its own bound.
// Before, one active count covered both and the second peer stream was
// refused with a push active.
@(test)
h2_stream_map_counts_pushes_apart_from_request_streams :: proc(t: ^testing.T) {
	registry: Stream_Map
	assert(
		stream_map_init(&registry, {role = .Server, initial_capacity = 8, max_active = 2, max_reserved = 2}, rt.heap_allocator()) ==
		nil,
	)
	defer stream_map_destroy(&registry)
	push, pe := stream_map_local(&registry, true, false)
	assert(pe == nil)
	_, activated, _ := stream_map_step(&registry, push, .Send_Headers, false)
	assert(activated == nil)
	testing.expect_value(t, stream_map_push_count(&registry), 1)
	testing.expect_value(t, stream_map_request_active(&registry), 0)

	for id in ([]u32{1, 3}) {
		_, error, _ := stream_map_remote(&registry, id, false, false)
		testing.expectf(t, error == nil, "peer stream %d refused with a push active: %v", id, error)
	}
	testing.expect_value(t, stream_map_request_active(&registry), 2)
	_, over, scope := stream_map_remote(&registry, 5, false, false)
	testing.expect(t, over == HTTP2_Error.Limit_Exceeded && scope == .Stream, "the third peer stream is over max_active")

	// Pushes have their own bound, reserved or active.
	second, se := stream_map_local(&registry, true, false)
	testing.expect(t, se == nil)
	_, third := stream_map_local(&registry, true, false)
	testing.expect_value(t, third, Error(HTTP2_Error.Limit_Exceeded))
	_, activated, _ = stream_map_step(&registry, second, .Send_Headers, false)
	testing.expect(t, activated == nil, "a reserved push activates within its count")
	testing.expect_value(t, stream_map_push_count(&registry), 2)
	stats, _ := stream_map_stats(&registry)
	testing.expect_value(t, stats.active, 4)
}

@(test)
h2_stream_directional :: proc(t: ^testing.T) {
	for role in ([]Role{.Client, .Server}) {
		registry: Stream_Map
		assert(
			stream_map_init(&registry, {role = role, initial_capacity = 4, max_active = 4, max_reserved = 2}, rt.heap_allocator()) ==
			nil,
		)
		local, le := stream_map_local(&registry, role == .Server, false)
		assert(le == nil)
		remote, re, _ := stream_map_remote(&registry, 1 if role == .Server else 2, role == .Client, false)
		assert(re == nil)
		before, ok := stream_map_directional_stats(&registry)
		assert(ok)
		testing.expect(
			t,
			before.local_active == (0 if role == .Server else 1) &&
			before.remote_active == (0 if role == .Client else 1),
		)
		promised := local if role == .Server else remote
		action := Stream_Action.Send_Headers if role == .Server else .Receive_Headers
		_, activated, _ := stream_map_step(&registry, promised, action, false)
		assert(activated == nil)
		active, _ := stream_map_directional_stats(&registry)
		testing.expect(t, active.local_active == 1 && active.remote_active == 1)
		// Output DATA END uses this same mutation seam, including server local push.
		ending := Stream_Action.Send_Data if role == .Server else .Receive_Data
		_, closed, _ := stream_map_step(&registry, promised, ending, true)
		assert(closed == nil)
		after, _ := stream_map_directional_stats(&registry)
		testing.expect(
			t,
			after.local_active == (0 if role == .Server else 1) &&
			after.remote_active == (0 if role == .Client else 1),
		)
		_, invalid, _ := stream_map_step(&registry, promised, .Send_Headers)
		testing.expect(t, invalid != nil)
		unchanged, _ := stream_map_directional_stats(&registry)
		testing.expect_value(t, unchanged, after)
		assert(
			stream_map_end_grace(&registry, promised) == nil &&
			stream_map_reap(&registry, promised) == nil,
		)
		reaped, _ := stream_map_directional_stats(&registry)
		testing.expect_value(t, reaped, after)
		stream_map_destroy(&registry)
	}
}

@(test)
h2_peer_settings_closed_send_window :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()) == nil)
	test_send_start(t, &c, .Client)
	fields := test_send_fields()
	stream, error := connection_open(&c, fields[:], true)
	assert(error == nil)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 8, 0, stream.stream_id, []u8{0x7f, 0xff, 0, 0})
	test_receive_frame(&wire, 4, 0, 0, []u8{0, 4, 0, 1, 0, 0})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(
		t,
		received.error == nil && capture.terminals == 0,
		"SETTINGS overflowed an inactive closed sending direction",
	)
	assert(connection_destroy(&c) == nil)
}

// The closed stream with the lowest id above cursor, as lifecycle_next finds
// any stream: a walk of the index from there.
stream_map_closed_after :: proc(registry: ^Stream_Map, cursor: u32) -> (Stream_Handle, bool) {
	if cursor == max(u32) {
		return {}, false
	}

	position, _ := stream_map_index(registry, cursor + 1)

	for index in registry._index[position:registry._occupied] {
		slot := registry._slots[index]

		if slot.info.state == .Closed {
			return { registry._owner_id, index, slot.generation, slot.info.id }, true
		}
	}

	return {}, false
}

// The map finds its closed streams in id order, whatever order they closed
// in, through a reserve that moves its storage, and no longer once one is
// reaped; it counts them (_closed_count).
@(test)
h2_stream_map_lists_its_closed_streams :: proc(t: ^testing.T) {
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Server, 4, 8, 0}, rt.heap_allocator()), nil)
	defer stream_map_destroy(&registry)
	handles: [4]Stream_Handle
	for &h, i in handles {
		opened, error, _ := stream_map_remote(&registry, u32(2 * i + 1))
		assert(error == nil)
		h = opened
	}
	_, none := stream_map_closed_after(&registry, 0)
	testing.expect(t, !none, "no stream closed")

	for i in ([]int{2, 0, 3}) {
		_, error, _ := stream_map_step(&registry, handles[i], .Receive_Reset)
		assert(error == nil)
	}
	testing.expect_value(t, stream_map_reserve(&registry, 16), nil)
	testing.expect_value(t, registry._closed_count, 3)
	ids: [dynamic]u32
	defer delete(ids)
	cursor: u32
	for {
		h, found := stream_map_closed_after(&registry, cursor)
		if !found {
			break
		}
		append(&ids, h.stream_id)
		cursor = h.stream_id
	}
	testing.expectf(t, len(ids) == 3 && ids[0] == 1 && ids[1] == 5 && ids[2] == 7, "%v", ids[:])

	testing.expect_value(t, stream_map_reap(&registry, handles[0]), nil)
	first, found := stream_map_closed_after(&registry, 0)
	testing.expect(t, found && first == handles[2], "5 is the first closed stream left")
	testing.expect_value(t, registry._closed_count, 2)
}

// A stream both sides ended goes to the fresh list, not the sweep's, and
// leaves it settled, parked or for the sweep; a reset one goes to the sweep's
// list at once. A fresh stream reaped before its retirement leaves its entry
// behind, which no longer matches the slot.
@(test)
h2_stream_map_places_closed_streams :: proc(t: ^testing.T) {
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Server, 8, 8, 0}, rt.heap_allocator()), nil)
	defer stream_map_destroy(&registry)
	handles: [5]Stream_Handle
	for &h, i in handles {
		opened, error, _ := stream_map_remote(&registry, u32(2 * i + 1), end_stream = true)
		assert(error == nil)
		h = opened
		testing.expect_value(t, registry._slots[h.slot].place, Stream_Place.Open)
	}
	for h in handles[:4] {
		_, error, _ := stream_map_step(&registry, h, .Send_Headers, true)
		assert(error == nil)
		testing.expect_value(t, registry._slots[h.slot].place, Stream_Place.Fresh)
	}
	_, reset, _ := stream_map_step(&registry, handles[4], .Receive_Reset)
	assert(reset == nil)
	testing.expect_value(t, registry._slots[handles[4].slot].place, Stream_Place.Sweep)
	testing.expect_value(t, registry._fresh_count, 4)
	testing.expect_value(t, registry._sweep_count, 1)
	testing.expect_value(t, registry._closed_count, 5)

	stream_map_settle(&registry, handles[0])
	stream_map_park(&registry, handles[1])
	stream_map_sweep_join(&registry, handles[2])
	testing.expect_value(t, registry._slots[handles[0].slot].place, Stream_Place.Settled)
	testing.expect_value(t, registry._slots[handles[1].slot].place, Stream_Place.Parked)
	testing.expect_value(t, registry._slots[handles[2].slot].place, Stream_Place.Sweep)
	testing.expect_value(t, registry._sweep_count, 2)
	testing.expect_value(t, registry._off_sweep, 2)
	first, found := stream_map_sweep_after(&registry, 0)
	testing.expect(t, found && first == handles[2], "5 is the first on the sweep's list")

	for h in handles {
		testing.expect_value(t, stream_map_reap(&registry, h), nil)
	}
	testing.expect_value(t, registry._sweep_count, 0)
	testing.expect_value(t, registry._off_sweep, 0)
	testing.expect_value(t, registry._closed_count, 0)
	testing.expect(t, stream_map_slot(&registry, handles[3]) == nil, "the fresh entry is stale")
}

// A closed stream is on the sweep's list (stream_map_sweep_after) until it is
// settled or reaped: settling takes it off that list but leaves it closed and
// reapable, through a reserve that moves the storage.
@(test)
h2_stream_map_sweeps_only_unsettled_closed_streams :: proc(t: ^testing.T) {
	registry: Stream_Map
	testing.expect_value(t, stream_map_init(&registry, {.Server, 4, 8, 0}, rt.heap_allocator()), nil)
	defer stream_map_destroy(&registry)
	handles: [4]Stream_Handle
	for &h, i in handles {
		opened, error, _ := stream_map_remote(&registry, u32(2 * i + 1))
		assert(error == nil)
		h = opened
	}
	for i in ([]int{3, 0, 2, 1}) {
		_, error, _ := stream_map_step(&registry, handles[i], .Receive_Reset)
		assert(error == nil)
	}
	testing.expect_value(t, registry._sweep_count, 4)
	stream_map_settle(&registry, handles[1])
	stream_map_settle(&registry, handles[1])
	testing.expect_value(t, registry._sweep_count, 3)
	testing.expect_value(t, registry._closed_count, 4)
	testing.expect_value(t, stream_map_reserve(&registry, 16), nil)
	ids: [dynamic]u32
	defer delete(ids)
	cursor: u32
	for {
		h, found := stream_map_sweep_after(&registry, cursor)
		if !found {
			break
		}
		append(&ids, h.stream_id)
		cursor = h.stream_id
	}
	testing.expectf(t, len(ids) == 3 && ids[0] == 1 && ids[1] == 5 && ids[2] == 7, "%v", ids[:])
	// A settled stream and an unsettled one both reap, each leaving both lists.
	testing.expect_value(t, stream_map_reap(&registry, handles[1]), nil)
	testing.expect_value(t, stream_map_reap(&registry, handles[2]), nil)
	testing.expect_value(t, registry._sweep_count, 2)
	testing.expect_value(t, registry._closed_count, 2)
	first, found := stream_map_sweep_after(&registry, 0)
	testing.expect(t, found && first == handles[0], "1 is the first left to sweep")
}
