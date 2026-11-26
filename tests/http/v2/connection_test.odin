package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/owned"
import scopes "shared:async/sync/budget"
import "core:testing"
import "shared:async/http/hpack"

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

// Independent literal wire expectation: RFC9113 3.4, 6.5 and 6.5.2. This does
// not use the package's frame/settings encoder as its correctness oracle.
connection_initial_wire :: proc(dst: []u8, role: Role, push: bool, table: u32 = 4096) -> int {
	at := 0

	if role == .Client {
		preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		at += copy(dst, transmute([]u8)preface)
	}

	header := [9]u8{0, 0, 36, 4, 0, 0, 0, 0, 0}
	at += copy(dst[at:], header[:])
	settings := [36]u8 {
		0,
		1,
		u8(table >> 24),
		u8(table >> 16),
		u8(table >> 8),
		u8(table),
		0,
		2,
		0,
		0,
		0,
		u8(1 if push else 0),
		0,
		3,
		0,
		0,
		0,
		2,
		0,
		4,
		0,
		0,
		255,
		255,
		0,
		5,
		0,
		0,
		64,
		0,
		0,
		6,
		0,
		0,
		0,
		128,
	}

	return at + copy(dst[at:], settings[:])
}

@(test)
h2_control_output :: proc(t: ^testing.T) {
	for role in Role {
		connection: Connection
		assert(connection_init(&connection, connection_fixture_config(role), {}, rt.heap_allocator()).kind == .None)
		view, ok := connection_output_front(&connection)
		testing.expect(t, ok)
		expected: [128]u8
		count := connection_initial_wire(expected[:], role, role == .Client)
		testing.expect_value(t, len(view.bytes), count)

		for byte, i in view.bytes {
			testing.expect_value(t, byte, expected[i])
		}

		repeated, same := connection_output_front(&connection)
		testing.expect(t, same && repeated.token == view.token && raw_data(repeated.bytes) == raw_data(view.bytes))
		// Borrow rejection preserves the owner and its immutable wire view.
		testing.expect(t, connection_destroy(&connection).kind != .None)
		bad := view.token
		bad.owner_id += 1
		testing.expect(t, connection_output_advance(&connection, bad, 1).kind != .None)
		testing.expect(t, connection_output_advance(&connection, view.token, -1).kind != .None)
		testing.expect(t, connection_output_advance(&connection, view.token, len(view.bytes) + 1).kind != .None)
		unchanged, live := connection_output_front(&connection)
		testing.expect(t, live && unchanged.token == view.token && len(unchanged.bytes) == count)
		assert(connection_output_advance(&connection, view.token, 0).kind == .None)
		next, again := connection_output_front(&connection)
		testing.expect(t, again && next.token != view.token && len(next.bytes) == count)
		testing.expect(t, connection_output_advance(&connection, view.token, 1).kind != .None)
		observed: [128]u8
		written := 0
		turn := 0
		schedule := [4]int{1, 2, 3, 5}

		for {
			current, pending := connection_output_front(&connection)

			if !pending {
				break
			}

			step := schedule[turn % len(schedule)]
			turn += 1
			amount := min(step, len(current.bytes))
			copy(observed[written:], current.bytes[:amount])
			written += amount
			assert(connection_output_advance(&connection, current.token, amount).kind == .None)
			testing.expect(t, connection_output_advance(&connection, current.token, 0).kind != .None)
		}

		testing.expect_value(t, written, count)

		for byte, i in observed[:written] {
			testing.expect_value(t, byte, expected[i])
		}

		assert(connection_destroy(&connection).kind == .None)
	}
}

@(test)
h2_connection_ownership :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := scopes.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(re == .None)
	baseline := track.current_memory_allocated
	config := connection_fixture_config(.Client)
	config.scope = root
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 64, header_sections = 1}, allocator).kind == .None,
	)
	view, _ := scopes.snapshot(root)
	testing.expect(t, view.used.bytes > 0 && view.used.streams == 0)
	// Metadata growth preserves stream admission, caller output and owner identity.
	cell := connection._state._runtime[0]
	queue := &cell._send_queue
	assert(connection_reserve_streams(&connection, 64).kind == .None)
	testing.expect(t, connection._state._runtime[0] == cell && &cell._send_queue == queue && queue._self == queue)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(0))
	testing.expect(t, connection_reserve_streams(&connection, 65).kind != .None)
	copy_owner := connection
	testing.expect(t, connection_destroy(&copy_owner).kind != .None)
	stats, valid := connection_stats(&connection)
	testing.expect(t, valid)
	_ = stats
	assert(connection_destroy(&connection).kind == .None)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	testing.expect_value(t, track.current_memory_allocated, baseline)
	scopes.release_scope(&root)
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
	assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()).kind == .None)
	// Local advertised receive capacity cannot enlarge the peer's default4096
	// encoder allowance before any peer SETTINGS has arrived.
	wire: [32]u8
	count, error := hpack.encoder_encode(&connection._state._encoder, wire[:], nil)
	assert(error.kind == .None)
	section: hpack.Field_Section
	assert(hpack.section_init(&section, hpack.DEFAULT_LIMITS, rt.heap_allocator()).kind == .None)
	assert(hpack.decoder_begin(&connection._state._decoder, &section).kind == .None)
	result := hpack.decoder_feed(&connection._state._decoder, wire[:count], true, 128)
	testing.expect_value(t, result.status, .Ready)
	hpack.section_destroy(&section)
	assert(connection_destroy(&connection).kind == .None)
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
		connection_init(&connection, config, {bootstrap_hpack_bytes = 0}, rt.heap_allocator()).kind != .None,
	)
	assert(
		connection_init(&connection, config, {enable_push = false, header_sections = 1}, rt.heap_allocator()).kind ==
		.None,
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

	assert(connection_output_advance(&connection, view.token, 0).kind == .None)
	assert(connection_destroy(&connection).kind == .None)
	server := connection_fixture_config(.Server)
	testing.expect(t, connection_init(&connection, server, {enable_push = true}, rt.heap_allocator()).kind != .None)
	testing.expect(t, connection_init(&connection, server, {header_sections = 0}, rt.heap_allocator()).kind != .None)
	server.initial_stream_capacity = 0
	assert(connection_init(&connection, server, {max_stream_capacity = 0}, rt.heap_allocator()).kind == .None)
	testing.expect(t, connection_reserve_streams(&connection, 1).kind != .None)
	assert(connection_destroy(&connection).kind == .None)
}

@(test)
h2_detached_stream_owners :: proc(t: ^testing.T) {
	root, re := scopes.create_root({bytes = 1_000_000, streams = 1})
	assert(re == .None)
	resources: Resources
	assert(resources_init(&resources, root, rt.heap_allocator()).kind == .None)
	lifetime, le := stream_lifetime_create(&resources)
	assert(le.kind == .None)
	_, denied := stream_lifetime_create(&resources)
	testing.expect_value(t, denied.kind, .Budget_Rejected)
	limits := hpack.DEFAULT_LIMITS
	limits.encoded_block_bytes, limits.decoded_field_bytes, limits.fields, limits.string_bytes = 128, 128, 4, 128
	pool, pe := detached_pool_create(1, 1, limits, root, resources_allocator(&resources), data_byte_limit = 64)
	assert(pe.kind == .None)
	header, section, he := detached_pool_headers_acquire(pool, lifetime)
	assert(he.kind == .None)
	_, _, full := detached_pool_headers_acquire(pool, lifetime)
	testing.expect(t, full.kind != .None)
	decoder: hpack.Decoder
	assert(hpack.decoder_init(&decoder, limits, 4096, resources_allocator(&resources)).kind == .None)
	assert(hpack.decoder_begin(&decoder, section).kind == .None)
	// Busy sections cannot be destroyed underneath the active decoder.
	testing.expect(t, headers_owner_destroy(&header).kind != .None)
	wire := [3]u8{0x82, 0x86, 0x84}
	result := hpack.decoder_feed(&decoder, wire[:], true, 128)
	testing.expect_value(t, result.status, .Ready)

	for &byte in wire {
		byte = 0
	}

	hpack.decoder_destroy(&decoder)
	fields, ready := headers_owner_fields(&header)
	testing.expect(t, ready && len(fields) == 3 && fields[0].value == "GET")
	chunk, ce := owned.allocate(64, rt.heap_allocator())
	assert(ce.kind == .None)
	chunk.data = chunk.data[:1]
	chunk.data[0] = 42
	data, de := detached_pool_data_acquire(pool, &chunk, lifetime)
	assert(de.kind == .None)
	testing.expect(t, chunk.allocator.procedure == nil)
	spare, se := owned.allocate(1, rt.heap_allocator())
	assert(se.kind == .None)
	pointer := raw_data(spare.storage)
	_, refused := detached_pool_data_acquire(pool, &spare, lifetime)
	testing.expect(t, refused.kind != .None && raw_data(spare.storage) == pointer)
	owned.destroy(&spare)
	// Connection/base scope ownership may retire first; taken header/body
	// owners keep the one stream lease and independent backing alive.
	stream_lifetime_release(&lifetime)
	resources_destroy(&resources)
	detached_pool_release(&pool)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	bytes, live := incoming_data_bytes(&data)
	testing.expect(t, live && len(bytes) == 1 && bytes[0] == 42)
	fields, ready = headers_owner_fields(&header)
	testing.expect(t, ready && fields[1].value == "http")
	assert(headers_owner_destroy(&header).kind == .None)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	incoming_data_destroy(&data)
	incoming_data_destroy(&data)
	view, _ = scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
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
	root, re := scopes.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(re == .None)
	baseline := track.current_memory_allocated
	config := connection_fixture_config(.Client)
	config.scope = root
	fault := Connection_Fault {
		backing = allocator,
	}

	connection: Connection
	assert(
		connection_init(&connection, config, {header_sections = 1}, {connection_fault_allocator, &fault}).kind ==
		.None,
	)
	points := fault.allocations
	testing.expect(t, points > 0)
	assert(connection_destroy(&connection).kind == .None)
	testing.expect_value(t, track.current_memory_allocated, baseline)

	for variant in 0 ..= 4 {
		for point in 1 ..= points {
			fault = {
				backing = allocator,
				fail_at = point,
				variant = variant,
			}

			error := connection_init(&connection, config, {header_sections = 1}, {connection_fault_allocator, &fault})
			testing.expect(t, error.kind != .None)
			_, published := connection_stats(&connection)
			testing.expect(t, !published)
			testing.expect_value(t, track.current_memory_allocated, baseline)
			testing.expect(t, raw_data(fault.actual) == nil)

			if variant != 0 {
				testing.expect_value(t, fault.failed_frees, 1)
			}

			view, _ := scopes.snapshot(root)
			testing.expect_value(t, view.used, scopes.Usage{})
			// The same header must support retry after complete rollback.
			fault.fail_at = 0
			assert(
				connection_init(&connection, config, {header_sections = 1}, {connection_fault_allocator, &fault}).kind ==
				.None,
			)
			assert(connection_destroy(&connection).kind == .None)
			testing.expect_value(t, track.current_memory_allocated, baseline)
		}
	}

	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
h2_connection_physical_header_disposal :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := scopes.create_root({bytes = 4_000_000, streams = 1}, allocator)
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
	assert(connection_init(owner, config, {header_sections = 1}, {connection_fault_allocator, &fault}).kind == .None)
	fault.dispose_armed = true
	assert(connection_destroy(owner).kind == .None)
	testing.expect(t, fault.dispose == nil && !fault.dispose_armed)
	testing.expect_value(t, track.current_memory_allocated, baseline)
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
h2_event_receipt_and_borrow :: proc(t: ^testing.T) {
	root, re := scopes.create_root({bytes = 1_000_000, streams = 1})
	assert(re == .None)
	resources: Resources
	assert(resources_init(&resources, root, rt.heap_allocator()).kind == .None)
	lifetime, le := stream_lifetime_create(&resources)
	assert(le.kind == .None)
	limits := hpack.DEFAULT_LIMITS
	limits.encoded_block_bytes, limits.decoded_field_bytes, limits.fields, limits.string_bytes = 128, 128, 4, 128
	pool, pe := detached_pool_create(1, 2, limits, root, resources_allocator(&resources), data_byte_limit = 128)
	assert(pe.kind == .None)
	state: Event_State
	assert(events_init(&state, 77, 1, 1, resources_allocator(&resources)).kind == .None)
	chunk, ce := owned.allocate(64, rt.heap_allocator())
	assert(ce.kind == .None)
	chunk.data = chunk.data[:3]
	data, de := detached_pool_data_acquire(pool, &chunk, lifetime)
	assert(de.kind == .None)
	assert(events_enqueue_data(&state, {wire_stream_id = 1, flow_bytes = 7}, &data).kind == .None)
	view, ok := events_poll(&state)
	testing.expect(t, ok)
	testing.expect(t, events_destroy(&state).kind != .None)
	taken: Incoming_Data
	assert(events_data_take(&state, view.token, &taken).kind == .None)
	testing.expect(t, events_release(&state, view.token).kind != .None)
	token := taken.consumption
	credit, pending := events_credit_front(&state)
	testing.expect(t, pending && credit.octets == 4)
	assert(events_credit_advance(&state, token, 2).kind == .None)
	assert(events_consume(&state, token, 2).kind == .None)
	testing.expect(t, events_consume(&state, token, 2).kind != .None)
	assert(events_discard(&state, token).kind == .None)
	testing.expect(t, events_discard(&state, token).kind != .None)
	credit, pending = events_credit_front(&state)
	testing.expect(t, pending && credit.octets == 5)
	assert(events_credit_advance(&state, token, 5).kind == .None)
	// Reuse the one receipt while the original physical owner remains taken.
	second, se := owned.allocate(1, rt.heap_allocator())
	assert(se.kind == .None)
	next, ne := detached_pool_data_acquire(pool, &second, lifetime)
	assert(ne.kind == .None)
	assert(events_enqueue_data(&state, {wire_stream_id = 3, flow_bytes = 1}, &next).kind == .None)
	second_view, more := events_poll(&state)
	testing.expect(t, more)
	payload, is_data := second_view.payload.(Data_Event)
	assert(is_data)
	testing.expect(t, payload.consumption != token)
	testing.expect(t, events_consume(&state, token, 1).kind != .None)
	assert(events_consume(&state, payload.consumption, 1).kind == .None)
	assert(events_credit_advance(&state, payload.consumption, 1).kind == .None)
	// Automatic event disposal must tolerate an already completed receipt.
	assert(events_release(&state, second_view.token).kind == .None)
	assert(events_destroy(&state).kind == .None)
	stream_lifetime_release(&lifetime)
	resources_destroy(&resources)
	detached_pool_release(&pool)
	snapshot, _ := scopes.snapshot(root)
	testing.expect_value(t, snapshot.used.streams, u64(1))
	incoming_data_destroy(&taken)
	snapshot, _ = scopes.snapshot(root)
	testing.expect_value(t, snapshot.used, scopes.Usage{})
	scopes.release_scope(&root)
	// Generic ring borrowing is also enforced at the public connection boundary.
	connection: Connection
	assert(
		connection_init(&connection, connection_fixture_config(.Client), {header_sections = 1}, rt.heap_allocator()).kind ==
		.None,
	)
	assert(events_enqueue(&connection._state._events, Ping_Ack_Event{}).kind == .None)
	borrow, borrowed := connection_poll(&connection)
	testing.expect(t, borrowed)
	testing.expect(t, connection_destroy(&connection).kind != .None)
	assert(connection_event_release(&connection, borrow.token).kind == .None)
	assert(connection_destroy(&connection).kind == .None)
}

Connection_Event_Disposal :: struct {
	owner:     ^Connection,
	allocator: mem.Allocator,
	scope:     scopes.Scope,
	calls:     int,
}
connection_event_disposal :: proc(storage: []u8, data: rawptr) {
	state := cast(^Connection_Event_Disposal)data
	state.calls += 1
	owner := state.owner
	state.owner = nil
	assert(connection_destroy(owner).kind == .None)
	free(owner, state.allocator)
	// The returning pool slot protects both stream credit and backing while
	// this callback runs after Connection and its event ring are physically gone.
	view, _ := scopes.snapshot(state.scope)
	assert(view.used.streams == 1 && view.used.bytes >= u64(len(storage)))
	delete(storage, state.allocator)
}
@(test)
h2_connection_event_physical_disposal :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := scopes.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(re == .None)
	baseline := track.current_memory_allocated
	owner := new(Connection, allocator)
	config := connection_fixture_config(.Server)
	config.scope = root
	assert(connection_init(owner, config, {header_sections = 1}, allocator).kind == .None)
	lifetime, le := stream_lifetime_create(&owner._state._resources)
	assert(le.kind == .None)
	state := Connection_Event_Disposal{owner, allocator, root, 0}
	storage := make([]u8, 64, allocator)
	chunk, ce := owned.take_custom(&storage, 3, connection_event_disposal, &state)
	assert(ce.kind == .None)
	data, de := detached_pool_data_acquire(owner._state._pool, &chunk, lifetime, {release_frees_storage = true})
	assert(de.kind == .None)
	assert(events_enqueue_data(&owner._state._events, {wire_stream_id = 1, flow_bytes = 3}, &data).kind == .None)
	stream_lifetime_release(&lifetime)
	view, ok := connection_poll(owner)
	assert(ok)
	assert(connection_event_release(owner, view.token).kind == .None)
	testing.expect(t, state.owner == nil && state.calls == 1)
	testing.expect_value(t, track.current_memory_allocated, baseline)
	snapshot, _ := scopes.snapshot(root)
	testing.expect_value(t, snapshot.used, scopes.Usage{})
	scopes.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}
