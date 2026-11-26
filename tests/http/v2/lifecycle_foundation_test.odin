package http2

import rt "base:runtime"
import "core:mem"
import charged "shared:async/mem/budget"
import "shared:async/owned"
import scopes "shared:async/sync/budget"
import "shared:async/http/hpack"
import "core:testing"

foundation_owner_id :: proc(a: mem.Allocator) -> u64 {
	registry: Stream_Map
	assert(stream_map_init(&registry, {role = .Client}, a).kind == .None)
	stats, _ := stream_map_stats(&registry)
	stream_map_destroy(&registry)

	return stats.owner_id
}

Foundation_Wire_Disposal :: struct {
	c:        ^Connection,
	a:        mem.Allocator,
	scope:    scopes.Scope,
	expected: u64,
	calls:    int,
}
foundation_wire_dispose :: proc(storage: []u8, user: rawptr) {
	d := cast(^Foundation_Wire_Disposal)user
	d.calls += 1
	before, _ := scopes.snapshot(d.scope)
	assert(before.used.streams == d.expected)
	c := d.c
	d.c = nil
	assert(connection_destroy(c).kind == .None)
	free(c, d.a)
	after, _ := scopes.snapshot(d.scope)
	assert(after.used.streams == d.expected)
	delete(storage, d.a)
}

@(test)
h2_related_output_ownership :: proc(t: ^testing.T) {
	for shared in ([]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		a := mem.tracking_allocator(&track)
		root, re := scopes.create_root({bytes = 4_000_000, streams = 2}, a)
		assert(re == .None)
		config := test_receive_config(.Client)
		config.scope = root
		c := new(Connection, a)
		assert(connection_init(c, config, {}, a).kind == .None)
		test_send_start(t, c, .Client)
		test_local_ack(t, c)
		fields := test_send_fields()
		primary_handle, opened := connection_open(c, fields[:], true)
		assert(opened.kind == .None)
		tape: Test_Send_Tape
		test_send_output(t, c, &tape)
		related_handle := primary_handle

		if !shared {
			next, error := connection_open(c, fields[:], true)
			assert(error.kind == .None)
			related_handle = next
			test_send_output(t, c, &tape)
		}

		primary, retained := stream_lifetime_retain(c._state._runtime[primary_handle.slot]._lifetime)
		assert(retained.kind == .None)
		related, retained2 := stream_lifetime_retain(c._state._runtime[related_handle.slot]._lifetime)
		assert(retained2.kind == .None)
		d := Foundation_Wire_Disposal{c, a, root, 1 if shared else 2, 0}
		// A real serialized PING exercises generic wire ownership; no promise API
		// or peer-observation claim is supplied by this internal primitive test.
		storage := make([]u8, 17, a)
		storage[2] = 8
		storage[3] = 6

		for i in 9 ..< 17 {
			storage[i] = u8(i)
		}

		chunk, created := owned.take_custom(&storage, 17, foundation_wire_dispose, &d)
		assert(created.kind == .None)
		lease, previous, admitted := owned_chunk_admit(root, &chunk, {release_frees_storage = true})
		assert(admitted.kind == .None && previous == {})
		backing := Owned_Buffer{chunk, lease}
		reservation, error := output_group_preflight(c._state, primary_handle, 17)
		assert(error.kind == .None)
		before := track.total_allocation_count
		output_group_publish(c._state, reservation, &backing, 17, &primary, false, related_handle, &related)
		testing.expect(
			t,
			primary == nil && related == nil && backing.chunk.storage == nil && track.total_allocation_count == before,
		)
		first, ready := connection_output_front(c)
		assert(ready)
		testing.expect(t, connection_destroy(c).kind != .None)
		assert(connection_output_advance(c, first.token, 1).kind == .None)
		testing.expect(t, connection_output_advance(c, first.token, 0).kind != .None && d.calls == 0)
		rest, more := connection_output_front(c)
		assert(more && len(rest.bytes) == 16)
		assert(connection_output_advance(c, rest.token, 0).kind == .None)
		last, pending := connection_output_front(c)
		assert(pending)
		assert(connection_output_advance(c, last.token, len(last.bytes)).kind == .None)
		testing.expect(t, d.c == nil && d.calls == 1)
		view, _ := scopes.snapshot(root)
		testing.expect_value(t, view.used, scopes.Usage{})
		scopes.release_scope(&root)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}
}

foundation_usage :: proc(scope: scopes.Scope, streams: u64) {
	s, ok := scopes.snapshot(scope)
	assert(ok == .None && s.used.streams == streams)
}
foundation_scalar :: proc(a: mem.Allocator, track: ^mem.Tracking_Allocator) {
	root, e := scopes.create_root({bytes = 1_000_000, streams = 2}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a).kind == .None)
	life, le := stream_lifetime_create(&resources)
	assert(le.kind == .None)
	owner_id := foundation_owner_id(a)
	state: Event_State
	assert(events_init(&state, owner_id, 1, 0, a).kind == .None)
	valid := Not_Processed_Event {
		stream         = {owner_id, 0, 1, 5},
		wire_stream_id = 5,
		reason         = .Peer_Goaway,
		code           = Error_Code(0xfedc),
		last_stream_id = 3,
	}

	bad := [8]Not_Processed_Event{valid, valid, valid, valid, valid, valid, valid, valid}
	bad[0].stream.owner_id = owner_id + 1
	bad[1].stream.generation = 0
	bad[2].stream.stream_id = 3
	bad[3].last_stream_id = 5
	bad[4].wire_stream_id = 0
	bad[5].reason = Not_Processed_Reason(19)
	bad[6].reason = .Peer_Refused
	bad[6].code = .Cancel
	bad[7].reason = .Peer_Refused
	bad[7].code = .Refused_Stream
	bad[7].last_stream_id = 1
	count := track.total_allocation_count

	for value in bad {
		assert(events_enqueue(&state, value, life).kind != .None)
		stats, ok := events_stats(&state)
		assert(ok && stats.count == 0)
		foundation_usage(root, 1)
	}

	assert(events_enqueue(&state, valid, life).kind == .None)
	assert(events_enqueue(&state, Ready_Event{}, life).kind != .None)
	assert(track.total_allocation_count == count)
	stream_lifetime_release(&life)
	resources_destroy(&resources)
	foundation_usage(root, 1)
	view, ok := events_poll(&state)
	assert(ok)
	#partial switch value in view.payload {case Not_Processed_Event:
		assert(value == valid); case:
		assert(false)
	}

	assert(events_release(&state, view.token).kind == .None)
	foundation_usage(root, 0)
	assert(events_release(&state, view.token).kind != .None)
	refused := valid
	refused.reason = .Peer_Refused
	refused.code = .Refused_Stream
	refused.last_stream_id = 0
	assert(events_enqueue(&state, refused, nil).kind == .None)
	refused_view, rf := events_poll(&state)
	assert(rf)
	#partial switch value in refused_view.payload {case Not_Processed_Event:
		assert(value == refused); case:
		assert(false)
	}

	assert(events_release(&state, refused_view.token).kind == .None)
	// Existing omitted and explicit nil optional arguments keep legacy behavior.
	assert(events_enqueue(&state, Ready_Event{}).kind == .None)
	v, _ := events_poll(&state)
	assert(events_release(&state, v.token).kind == .None)
	assert(events_enqueue(&state, Reset_Event{}, nil).kind == .None)
	assert(events_destroy(&state).kind == .None)
	s, _ := scopes.snapshot(root)
	assert(s.used == scopes.Usage{})
	scopes.release_scope(&root)
}
foundation_promise_take :: proc(a: mem.Allocator, track: ^mem.Tracking_Allocator) {
	root, e := scopes.create_root({bytes = 1_000_000, streams = 2}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a).kind == .None)
	parent, pe := stream_lifetime_create(&resources)
	assert(pe.kind == .None)
	child, ce := stream_lifetime_create(&resources)
	assert(ce.kind == .None)
	limits := hpack.Limits {
		table_bytes         = 0,
		encoded_block_bytes = 64,
		decoded_field_bytes = 256,
		fields              = 4,
		string_bytes        = 64,
		integer_octets      = 11,
	}

	pool, po := detached_pool_create(1, 0, limits, root, a)
	assert(po.kind == .None)
	owner, section, he := detached_pool_headers_acquire(pool, child)
	assert(he.kind == .None)
	decoder: hpack.Decoder
	assert(hpack.decoder_init(&decoder, limits, 0, a).kind == .None)
	assert(hpack.decoder_begin(&decoder, section).kind == .None)
	block := [6]u8{0x82, 0x87, 0x84, 0x01, 0x01, 'a'}
	at := 0

	for _ in 0 ..< 32 {
		r := hpack.decoder_feed(&decoder, block[at:], true, 8)
		assert(r.error.kind == .None)
		at += r.consumed

		if r.status == .Ready {
			break
		}
	}

	fields, ready := headers_owner_fields(&owner)
	assert(ready && len(fields) == 4)
	summary, se := headers_validate(fields, .Request)
	assert(se.kind == .None)
	owner_id := foundation_owner_id(a)
	state: Event_State
	assert(events_init(&state, owner_id, 1, 0, a).kind == .None)
	event := Promise_Event {
		parent             = {owner_id, 0, 1, 1},
		wire_stream_id     = 1,
		promised_stream_id = 2,
		summary            = summary,
	}

	count := track.total_allocation_count
	assert(events_enqueue(&state, Ready_Event{}).kind == .None)
	assert(events_enqueue_headers(&state, event, &owner, parent).kind != .None)
	intact, ir := headers_owner_fields(&owner)
	assert(ir && len(intact) == 4)
	full, _ := events_poll(&state)
	assert(events_release(&state, full.token).kind == .None)
	malformed := event
	malformed.summary.method = "NOT_BORROWED"
	assert(events_enqueue_headers(&state, malformed, &owner, parent).kind != .None)
	intact, ir = headers_owner_fields(&owner)
	assert(ir && len(intact) == 4)
	assert(events_enqueue_headers(&state, event, &owner, parent).kind == .None)
	assert(track.total_allocation_count == count)
	stream_lifetime_release(&parent)
	stream_lifetime_release(&child)
	resources_destroy(&resources)
	detached_pool_release(&pool)
	hpack.decoder_destroy(&decoder)
	foundation_usage(root, 2)
	v, ok := events_poll(&state)
	assert(ok)
	taken: Headers_Owner
	assert(events_headers_take(&state, v.token, &taken).kind == .None)
	foundation_usage(root, 1)
	assert(events_destroy(&state).kind == .None)
	f, fr := headers_owner_fields(&taken)
	assert(fr && len(f) == 4 && f[3].value == "a")
	assert(headers_owner_destroy(&taken).kind == .None)
	foundation_usage(root, 0)
	s, _ := scopes.snapshot(root)
	assert(s.used == scopes.Usage{})
	scopes.release_scope(&root)
}
Foundation_Event_Dispose :: struct {
	state:     ^Event_State,
	allocator: mem.Allocator,
	scope:     scopes.Scope,
	calls:     int,
}
foundation_event_dispose :: proc(storage: []u8, user: rawptr) {
	d := cast(^Foundation_Event_Dispose)user
	d.calls += 1
	foundation_usage(d.scope, 2)
	state := d.state
	d.state = nil
	assert(events_destroy(state).kind == .None)
	free(state, d.allocator)
	foundation_usage(d.scope, 1)
	delete(storage, d.allocator)
}
foundation_event_physical_free :: proc(a: mem.Allocator) {
	root, e := scopes.create_root({bytes = 1_000_000, streams = 2}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a).kind == .None)
	parent, pe := stream_lifetime_create(&resources)
	assert(pe.kind == .None)
	child, ce := stream_lifetime_create(&resources)
	assert(ce.kind == .None)
	limits := hpack.Limits {
		table_bytes         = 0,
		encoded_block_bytes = 16,
		decoded_field_bytes = 64,
		fields              = 1,
		string_bytes        = 64,
		integer_octets      = 11,
	}

	pool, po := detached_pool_create(1, 1, limits, root, a, 128)
	assert(po.kind == .None)
	owner_id := foundation_owner_id(a)
	state := new(Event_State, a)
	assert(events_init(state, owner_id, 2, 1, a).kind == .None)
	d := Foundation_Event_Dispose{state, a, root, 0}
	storage := make([]u8, 64, a)
	chunk, oe := owned.take_custom(&storage, 3, foundation_event_dispose, &d)
	assert(oe.kind == .None)
	incoming, de := detached_pool_data_acquire(pool, &chunk, child, {release_frees_storage = true})
	assert(de.kind == .None)
	assert(events_enqueue_data(state, {wire_stream_id = 1, flow_bytes = 3}, &incoming).kind == .None)
	assert(events_enqueue(state, Stream_End_Event{}, parent).kind == .None)
	stream_lifetime_release(&parent)
	stream_lifetime_release(&child)
	resources_destroy(&resources)
	detached_pool_release(&pool)
	view, ok := events_poll(state)
	assert(ok)
	assert(events_release(state, view.token).kind == .None)
	assert(d.calls == 1 && d.state == nil)
	s, _ := scopes.snapshot(root)
	assert(s.used == scopes.Usage{})
	scopes.release_scope(&root)
}

@(test)
h2_not_processed_event_schema :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	foundation_scalar(a, &track)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_retained_event_ownership :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	a := mem.tracking_allocator(&track)
	foundation_promise_take(a, &track)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	foundation_event_physical_free(a)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

// HTTP/2 admits body chunks with the same rule as exchange (mem/budget admit_chunk).
@(test)
h2_admit_accepts_storage_charged_within_covering_scope :: proc(t: ^testing.T) {
	root, re := scopes.create_root({bytes = 100000})
	assert(re == .None)
	defer scopes.release_scope(&root)
	child, ce := scopes.create_child(root, {bytes = 10000})
	assert(ce == .None)
	defer scopes.release_scope(&child)
	chunk, error := owned.allocate(64, rt.heap_allocator())
	assert(error.kind == .None)
	defer owned.destroy(&chunk)
	before, _ := scopes.snapshot(root)
	// No release callback, yet already charged within child, which covers root.
	lease, previous, admitted := owned_chunk_admit(root, &chunk, {allocator_scope = child})
	testing.expect_value(t, admitted.kind, Error_Kind.None)
	testing.expect(t, lease == {} && previous == {})
	after, _ := scopes.snapshot(root)
	testing.expect_value(t, after.used, before.used)
}

@(test)
h2_admit_accepts_backing_mode_when_nothing_is_charged :: proc(t: ^testing.T) {
	root, re := scopes.create_root({bytes = 100000})
	assert(re == .None)
	defer scopes.release_scope(&root)
	chunk, error := owned.allocate(64, rt.heap_allocator())
	assert(error.kind == .None)
	defer owned.destroy(&chunk)
	// An unscoped owner charges nothing, so the backing mode is not examined.
	lease, previous, admitted := owned_chunk_admit({}, &chunk, {release_frees_storage = true})
	testing.expect_value(t, admitted.kind, Error_Kind.None)
	testing.expect(t, lease == {} && previous == {})
	// Neither does an empty chunk under a scope.
	empty := owned.Chunk {
		allocator = rt.heap_allocator(),
	}
	lease, previous, admitted = owned_chunk_admit(root, &empty, {release_frees_storage = true})
	testing.expect_value(t, admitted.kind, Error_Kind.None)
	testing.expect(t, lease == {} && previous == {})
	view, _ := scopes.snapshot(root)
	testing.expect_value(t, view.used, scopes.Usage{})
}

@(test)
h2_admit_rejects_allocator_scope_for_managed_storage :: proc(t: ^testing.T) {
	root, re := scopes.create_root({bytes = 100000})
	assert(re == .None)
	defer scopes.release_scope(&root)
	binding, be := charged.create(root)
	assert(be.kind == .None)
	defer charged.release(&binding)
	data, de := charged.allocate(binding, 64)
	assert(de.kind == .None)
	chunk, ce := owned.take_slice(&data, charged.allocator(binding))
	assert(ce.kind == .None)
	defer owned.destroy(&chunk)
	before, _ := scopes.snapshot(root)
	// A managed allocation carries its own scope and cannot claim another.
	lease, previous, admitted := owned_chunk_admit(root, &chunk, {allocator_scope = root})
	testing.expect_value(t, admitted.kind, Error_Kind.Invalid_Input)
	testing.expect(t, lease == {} && previous == {})
	after, _ := scopes.snapshot(root)
	testing.expect_value(t, after.used, before.used)
}
