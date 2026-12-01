package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/budget"
import "core:testing"
import "shared:async/http/hpack"

// DATA notifications own no bytes: they fold into an unborrowed tail event
// of the same stream until one ends it, a borrowed head takes no more, and
// releasing one returns only its stream lifetime.
@(test)
h2_event_data_folds_and_borrow :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 1_000_000, streams = 1})
	assert(re == .None)
	resources: Resources
	assert(resources_init(&resources, root, rt.heap_allocator()) == nil)
	lifetime, le := stream_lifetime_create(&resources)
	assert(le == nil)
	state: Event_State
	assert(events_init(&state, 77, 2, resources_allocator(&resources)) == nil)
	one := Stream_Handle{77, 0, 1, 1}
	three := Stream_Handle{77, 1, 1, 3}
	assert(events_enqueue_data(&state, {stream = one, wire_stream_id = 1, octets = 3}, lifetime) == nil)
	assert(events_enqueue_data(&state, {stream = one, wire_stream_id = 1, octets = 4}, lifetime) == nil)
	stats, _ := events_stats(&state)
	testing.expect_value(t, stats.count, 1)
	testing.expect(t, events_enqueue_data(&state, {wire_stream_id = 0, octets = 1}) == .Invalid_Input)
	view, ok := events_poll(&state)
	testing.expect(t, ok)
	payload, is_data := view.payload.(Data_Event)
	testing.expect(t, is_data && payload.octets == 7 && payload.stream == one)
	testing.expect(t, events_destroy(&state) != nil)
	// The borrowed head takes no more octets; another stream's go behind it.
	testing.expect(t, events_data_room(&state, one, 5))
	assert(events_enqueue_data(&state, {stream = one, wire_stream_id = 1, octets = 5}, lifetime) == nil)
	stats, _ = events_stats(&state)
	testing.expect_value(t, stats.count, 2)
	testing.expect(t, !events_data_room(&state, three, 1))
	// The tail folds no octets whose sum passes u32: no room, and no fold.
	testing.expect(t, !events_data_room(&state, one, max(u32)))
	testing.expect(t, events_enqueue_data(&state, {stream = one, wire_stream_id = 1, octets = max(u32)}) == HTTP2_Error.Limit_Exceeded)
	testing.expect(t, events_enqueue_data(&state, {stream = three, wire_stream_id = 3, octets = 1}) == HTTP2_Error.Limit_Exceeded)
	assert(events_release(&state, view.token) == nil)
	testing.expect(t, events_release(&state, view.token) != nil)
	view, ok = events_poll(&state)
	testing.expect(t, ok && view.payload.(Data_Event).octets == 5)
	assert(events_release(&state, view.token) == nil)
	assert(events_destroy(&state) == nil)
	stream_lifetime_release(&lifetime)
	resources_destroy(&resources)
	snapshot, _ := budget.snapshot(root)
	testing.expect_value(t, snapshot.used, budget.Usage{})
	budget.release_scope(&root)
	// Generic ring borrowing is also enforced at the public connection boundary.
	connection: Connection
	assert(
		connection_init(&connection, connection_fixture_config(.Client), {header_sections = 1}, rt.heap_allocator()) ==
		nil,
	)
	assert(events_enqueue(&connection._state._events, Ping_Ack_Event{}) == nil)
	borrow, borrowed := connection_poll(&connection)
	testing.expect(t, borrowed)
	testing.expect(t, connection_destroy(&connection) != nil)
	assert(connection_event_release(&connection, borrow.token) == nil)
	assert(connection_destroy(&connection) == nil)
}

// Protocol initial values come from RFC9113 5.2/6.5.2, independently of local
// finite admission. This gate tests actual pure normalization/validation only.
@(test)
h2_api_contract :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	testing.expect_value(t, len(CLIENT_PREFACE), 24)
	testing.expect_value(t, FRAME_HEADER_SIZE, 9)

	for role in ([2]Role{.Client, .Server}) {
		peer, e := initial_peer_settings(role)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, peer.header_table_size, u32(4096))
		testing.expect_value(t, peer.initial_window_size, u32(65535))
		testing.expect_value(t, peer.max_frame_size, u32(16384))
		testing.expect_value(t, peer.enable_push, role == .Client)
		_, concurrency_present := peer.max_concurrent_streams.?
		_, headers_present := peer.max_header_list_size.?
		testing.expect(t, !concurrency_present && !headers_present)
		resolved, ce := config_resolve({role = role})
		testing.expect_value(t, ce, nil)
		testing.expect_value(t, resolved.limits.streams, 128)
		testing.expect_value(t, resolved.initial_stream_capacity, 16)
	}

	_, bad_role := initial_peer_settings(Role(255))
	testing.expect_value(t, bad_role, HTTP2_Error.Invalid_Config)
	_, bad_config_role := config_resolve({role = Role(255)})
	testing.expect_value(t, bad_config_role, HTTP2_Error.Invalid_Config)
	// Admission0 remains0 even if metadata capacity is much larger.
	zero := DEFAULT_LIMITS
	zero.streams, zero.reserved_streams, zero.header_fields = 0, 0, 0
	zero.header_block_bytes, zero.header_list_bytes, zero.hpack_table_bytes = 0, 0, 0
	zero.retained_body_bytes, zero.body_chunks, zero.pending_pings = 0, 0, 0
	config, ce := config_resolve({limits = zero, initial_stream_capacity = 1024})
	testing.expect_value(t, ce, nil)
	testing.expect_value(t, config.limits, zero)
	testing.expect_value(t, config.initial_stream_capacity, 1024)
	config, ce = config_resolve({initial_stream_capacity = 0})
	testing.expect_value(t, ce, nil)
	testing.expect_value(t, config.initial_stream_capacity, 0)
	testing.expect_value(t, config.limits.streams, 128)

	for capacity in ([3]int{-1, MAX_LOCAL_ITEMS + 1, max(int)}) {
		_, e := config_resolve({initial_stream_capacity = capacity})
		testing.expect_value(t, e, HTTP2_Error.Invalid_Config)
	}

	// Every configured dimension rejects signed/overflow-sized local values.
	for dimension in 0 ..< 17 {
		for value in ([2]int{-1, max(int)}) {
			limits := DEFAULT_LIMITS

			switch dimension {
			case 0:
				limits.frame_payload_bytes = value
			case 1:
				limits.streams = value
			case 2:
				limits.reserved_streams = value
			case 3:
				limits.header_block_bytes = value
			case 4:
				limits.header_list_bytes = value
			case 5:
				limits.header_fields = value
			case 6:
				limits.hpack_table_bytes = value
			case 7:
				limits.retained_body_bytes = value
			case 8:
				limits.body_chunks = value
			case 9:
				limits.events = value
			case 10:
				limits.control_frames = value
			case 11:
				limits.pending_settings = value
			case 12:
				limits.pending_pings = value
			case 13:
				limits.continuation_frames = value
			case 14:
				limits.work_per_feed = value
			case 15:
				limits.unproductive_refund = value
			case 16:
				limits.receive_window_bytes = value
			}

			_, e := limits_resolve(limits)
			testing.expect_value(t, e, HTTP2_Error.Invalid_Config)
		}
	}

	for size in ([2]int{16384, int(MAX_FRAME_SIZE)}) {
		limits := DEFAULT_LIMITS
		limits.frame_payload_bytes = size
		testing.expect_value(t, limits_validate(limits), nil)
	}

	for size in ([2]int{16383, int(MAX_FRAME_SIZE) + 1}) {
		limits := DEFAULT_LIMITS
		limits.frame_payload_bytes = size
		testing.expect_value(t, limits_validate(limits), HTTP2_Error.Invalid_Config)
	}

	// HPACK hard bounds must match outer config rather than fail much later.
	limits := DEFAULT_LIMITS
	limits.hpack_table_bytes = int(hpack.MAX_TABLE_BYTES) + 1
	testing.expect_value(t, limits_validate(limits), HTTP2_Error.Invalid_Config)
	hp := hpack.DEFAULT_LIMITS
	testing.expect_value(t, hpack.limits_validate(hp), nil)
	hp.table_bytes, hp.fields, hp.string_bytes = 0, 0, 0
	hp.encoded_block_bytes, hp.decoded_field_bytes = 0, 0
	testing.expect_value(t, hpack.limits_validate(hp), nil)

	for dimension in 0 ..< 6 {
		hp = hpack.DEFAULT_LIMITS

		switch dimension {
		case 0:
			hp.table_bytes = hpack.MAX_TABLE_BYTES + 1
		case 1:
			hp.encoded_block_bytes = hpack.MAX_ENCODED_BLOCK_BYTES + 1
		case 2:
			hp.decoded_field_bytes = hpack.MAX_DECODED_FIELD_BYTES + 1
		case 3:
			hp.fields = hpack.MAX_FIELDS + 1
		case 4:
			hp.string_bytes = hpack.MAX_STRING_BYTES + 1
		case 5:
			hp.integer_octets = hpack.MAX_INTEGER_OCTETS + 1
		}

		testing.expect_value(t, hpack.limits_validate(hp), .Invalid_Config)
	}

	hp = hpack.DEFAULT_LIMITS
	hp.integer_octets = 0
	testing.expect_value(t, hpack.limits_validate(hp), .Invalid_Config)
}

@(private = "file")
defer_window_updates :: proc(capture: ^Test_Receive_Capture) -> int {
	count, at := 0, 0

	for at + 9 <= capture.output_n {
		wire := capture.output[at:]
		n := int(wire[0]) << 16 | int(wire[1]) << 8 | int(wire[2])

		if wire[3] == 8 {
			count += 1
		}

		at += 9 + n
	}

	return count
}

// Feeds until the engine has nothing more to do without the event being taken.
@(private = "file")
defer_settle :: proc(c: ^Connection, capture: ^Test_Receive_Capture, wire: []u8) {
	at := 0

	for _ in 0 ..< 4096 {
		fed := connection_feed(c, wire[at:], 0)
		assert(fed.error == nil)
		at += fed.consumed
		flushed := connection_flush(c, 0)
		assert(flushed.error == nil)
		progress := test_receive_output(c, capture)

		if at == len(wire) && fed.work_used == 0 && flushed.work_used == 0 && !progress {
			return
		}
	}
}

@(test)
h2_deferred_event_is_polled_again_and_keeps_its_credit :: proc(t: ^testing.T) {
	c: Connection
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.events = 8
	config.limits = limits
	assert(connection_init(&c, config, {}, rt.heap_allocator()) == nil)
	capture: Test_Receive_Capture
	block: [64]u8
	n := test_receive_request(block[:])
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(&wire, 0, FLAG_END_STREAM, 1, []u8{'a', 'b', 'c'})
	defer_settle(&c, &capture, wire.bytes[:wire.n])

	// Release everything ahead of the DATA event.
	first: Event_View
	found := false

	for _ in 0 ..< 8 {
		view, ok := connection_poll(&c)

		if !ok {
			break
		}

		if _, is_data := view.payload.(Data_Event); is_data {
			first, found = view, true
			break
		}

		assert(connection_event_release(&c, view.token) == nil)
	}

	if !testing.expect(t, found, "no DATA event") {
		assert(connection_destroy(&c) == nil)
		return
	}

	// While borrowed, nothing else can be polled.
	_, again := connection_poll(&c)
	testing.expect(t, !again)
	stats, _ := connection_stats(&c)
	testing.expect(t, stats.event_borrowed)
	testing.expect_value(t, connection_event_defer(&c, first.token), nil)
	stats, _ = connection_stats(&c)
	testing.expect(t, !stats.event_borrowed)
	// The borrow is over, so a second defer has nothing to end.
	testing.expect_value(t, connection_event_defer(&c, first.token), HTTP2_Error.Invalid_State)

	// Deferring returned no flow-control credit, nor held any.
	capture.output_n = 0
	defer_settle(&c, &capture, nil)
	testing.expect_value(t, defer_window_updates(&capture), 0)
	testing.expect_value(t, c._state._inbound._receive_held, i64(0))

	second, polled := connection_poll(&c)
	testing.expect(t, polled && second.token == first.token)
	first_data, _ := first.payload.(Data_Event)
	second_data, is_data := second.payload.(Data_Event)
	testing.expect(t, is_data && second_data.stream == first_data.stream && second_data.octets == 3)

	// Releasing it returns no credit: the octets wait in the stream's buffer
	// until read. Reading them is what returns it: below half the connection
	// window it is held for the next WINDOW_UPDATE (the stream ended, so it
	// needs none).
	assert(connection_event_release(&c, second.token) == nil)
	defer_settle(&c, &capture, nil)
	testing.expect_value(t, test_receive_credit_total(&c, &capture, .Server, 0), u64(0))
	body: [8]u8
	got, read := connection_read(&c, second_data.stream, body[:])
	testing.expect(t, read == nil && string(body[:got]) == "abc")
	defer_settle(&c, &capture, nil)
	testing.expect_value(t, test_receive_credit_total(&c, &capture, .Server, 0), u64(3))
	testing.expect_value(t, connection_event_defer(&c, second.token), HTTP2_Error.Invalid_State)
	invalid: Connection
	testing.expect_value(t, connection_event_defer(&invalid, second.token), HTTP2_Error.Invalid_State)
	assert(connection_destroy(&c) == nil)
}

// The stream window defaults to 64 KiB and its maximum to a quarter of the
// connection budget; both stay within the budget, and the maximum is never
// below the window.
@(test)
h2_stream_receive_window_effective_bounds :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	testing.expect_value(t, stream_receive_window_effective(limits), i64(65536))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(1 << 18))
	limits.stream_receive_window_bytes = 1 << 19
	limits.stream_receive_window_max_bytes = 1 << 18
	testing.expect_value(t, stream_receive_window_effective(limits), i64(1 << 19))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(1 << 19))
	limits.stream_receive_window_bytes = 1 << 21
	limits.stream_receive_window_max_bytes = 1 << 22
	testing.expect_value(t, stream_receive_window_effective(limits), i64(1 << 20))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(1 << 20))
	limits.stream_receive_window_bytes = 100
	testing.expect_value(t, stream_receive_window_effective(limits), i64(100))
	limits.stream_receive_window_bytes = 0
	limits.stream_receive_window_max_bytes = 0
	limits.receive_window_bytes = 0
	testing.expect_value(t, stream_receive_window_effective(limits), i64(65535))
	testing.expect_value(t, stream_receive_window_max_effective(limits), i64(65535))
	for field in ([2]^int{&limits.stream_receive_window_bytes, &limits.stream_receive_window_max_bytes}) {
		for bad in ([2]int{-1, int(MAX_WINDOW_SIZE) + 1}) {
			saved := field^
			field^ = bad
			testing.expect_value(t, limits_validate(limits), HTTP2_Error.Invalid_Config)
			field^ = saved
		}
	}
}

// The smallest DATA frame a window may cut is 1 KiB by default, the
// configured value otherwise, and at most the protocol's initial frame size.
@(test)
h2_data_frame_min_effective_bounds :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	testing.expect_value(t, data_frame_min_effective(limits), 1024)
	limits.data_frame_min_bytes = 1
	testing.expect_value(t, data_frame_min_effective(limits), 1)
	testing.expect_value(t, limits_validate(limits), nil)
	limits.data_frame_min_bytes = int(INITIAL_MAX_FRAME_SIZE)
	testing.expect_value(t, limits_validate(limits), nil)
	for bad in ([2]int{-1, int(INITIAL_MAX_FRAME_SIZE) + 1}) {
		limits.data_frame_min_bytes = bad
		testing.expect_value(t, limits_validate(limits), HTTP2_Error.Invalid_Config)
	}
}

foundation_owner_id :: proc(a: mem.Allocator) -> u64 {
	registry: Stream_Map
	assert(stream_map_init(&registry, {role = .Client}, a) == nil)
	stats, _ := stream_map_stats(&registry)
	stream_map_destroy(&registry)

	return stats.owner_id
}

foundation_usage :: proc(scope: budget.Scope, streams: u64) {
	s, ok := budget.snapshot(scope)
	assert(ok == .None && s.used.streams == streams)
}

foundation_scalar :: proc(a: mem.Allocator, track: ^mem.Tracking_Allocator) {
	root, e := budget.create_root({bytes = 1_000_000, streams = 2}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a) == nil)
	life, le := stream_lifetime_create(&resources)
	assert(le == nil)
	owner_id := foundation_owner_id(a)
	state: Event_State
	assert(events_init(&state, owner_id, 1, a) == nil)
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
		assert(events_enqueue(&state, value, life) != nil)
		stats, ok := events_stats(&state)
		assert(ok && stats.count == 0)
		foundation_usage(root, 1)
	}

	assert(events_enqueue(&state, valid, life) == nil)
	assert(events_enqueue(&state, Ready_Event{}, life) != nil)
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

	assert(events_release(&state, view.token) == nil)
	foundation_usage(root, 0)
	assert(events_release(&state, view.token) != nil)
	refused := valid
	refused.reason = .Peer_Refused
	refused.code = .Refused_Stream
	refused.last_stream_id = 0
	assert(events_enqueue(&state, refused, nil) == nil)
	refused_view, rf := events_poll(&state)
	assert(rf)
	#partial switch value in refused_view.payload {case Not_Processed_Event:
		assert(value == refused); case:
		assert(false)
	}

	assert(events_release(&state, refused_view.token) == nil)
	// Existing omitted and explicit nil optional arguments keep legacy behavior.
	assert(events_enqueue(&state, Ready_Event{}) == nil)
	v, _ := events_poll(&state)
	assert(events_release(&state, v.token) == nil)
	assert(events_enqueue(&state, Reset_Event{}, nil) == nil)
	assert(events_destroy(&state) == nil)
	s, _ := budget.snapshot(root)
	assert(s.used == budget.Usage{})
	budget.release_scope(&root)
}

foundation_promise_take :: proc(a: mem.Allocator, track: ^mem.Tracking_Allocator) {
	root, e := budget.create_root({bytes = 1_000_000, streams = 2}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a) == nil)
	parent, pe := stream_lifetime_create(&resources)
	assert(pe == nil)
	child, ce := stream_lifetime_create(&resources)
	assert(ce == nil)
	limits := hpack.Limits {
		table_bytes         = 0,
		encoded_block_bytes = 64,
		decoded_field_bytes = 256,
		fields              = 4,
		string_bytes        = 64,
		integer_octets      = 11,
	}

	pool, po := detached_pool_create(1, 0, limits, root, a)
	assert(po == nil)
	owner, section, he := detached_pool_headers_acquire(pool, child)
	assert(he == nil)
	decoder: hpack.Decoder
	assert(hpack.decoder_init(&decoder, limits, 0, a) == nil)
	assert(hpack.decoder_begin(&decoder, section) == nil)
	block := [6]u8{0x82, 0x87, 0x84, 0x01, 0x01, 'a'}
	at := 0

	for _ in 0 ..< 32 {
		r := hpack.decoder_feed(&decoder, block[at:], true, 8)
		assert(r.error == nil)
		at += r.consumed

		if r.status == .Ready {
			break
		}
	}

	fields, ready := headers_owner_fields(&owner)
	assert(ready && len(fields) == 4)
	summary, se := headers_validate(fields, .Request)
	assert(se == nil)
	owner_id := foundation_owner_id(a)
	state: Event_State
	assert(events_init(&state, owner_id, 1, a) == nil)
	event := Promise_Event {
		parent             = {owner_id, 0, 1, 1},
		wire_stream_id     = 1,
		promised_stream_id = 2,
		summary            = summary,
	}

	count := track.total_allocation_count
	assert(events_enqueue(&state, Ready_Event{}) == nil)
	assert(events_enqueue_headers(&state, event, &owner, parent) != nil)
	intact, ir := headers_owner_fields(&owner)
	assert(ir && len(intact) == 4)
	full, _ := events_poll(&state)
	assert(events_release(&state, full.token) == nil)
	malformed := event
	malformed.summary.method = "NOT_BORROWED"
	assert(events_enqueue_headers(&state, malformed, &owner, parent) != nil)
	intact, ir = headers_owner_fields(&owner)
	assert(ir && len(intact) == 4)
	assert(events_enqueue_headers(&state, event, &owner, parent) == nil)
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
	assert(events_headers_take(&state, v.token, &taken) == nil)
	foundation_usage(root, 1)
	assert(events_destroy(&state) == nil)
	f, fr := headers_owner_fields(&taken)
	assert(fr && len(f) == 4 && f[3].value == "a")
	assert(headers_owner_destroy(&taken) == nil)
	foundation_usage(root, 0)
	s, _ := budget.snapshot(root)
	assert(s.used == budget.Usage{})
	budget.release_scope(&root)
}

// DATA notifications own no bytes (the stream's receive buffer does): a
// released one gives back only its stream lifetime, and consecutive ones of
// one stream fold into the queue's tail until one ends the stream.
foundation_event_physical_free :: proc(a: mem.Allocator) {
	root, e := budget.create_root({bytes = 1_000_000, streams = 2}, a)
	assert(e == .None)
	resources: Resources
	assert(resources_init(&resources, root, a) == nil)
	parent, pe := stream_lifetime_create(&resources)
	assert(pe == nil)
	child, ce := stream_lifetime_create(&resources)
	assert(ce == nil)
	owner_id := foundation_owner_id(a)
	state := new(Event_State, a)
	assert(events_init(state, owner_id, 2, a) == nil)
	assert(events_enqueue_data(state, {wire_stream_id = 1, octets = 3}, child) == nil)
	assert(events_enqueue_data(state, {wire_stream_id = 1, octets = 4, end_stream = true}, child) == nil)
	folded, _ := events_stats(state)
	assert(folded.count == 1)
	assert(events_enqueue_data(state, {wire_stream_id = 1, octets = 5}, child) == nil)
	assert(events_enqueue(state, Stream_End_Event{}, parent) == HTTP2_Error.Limit_Exceeded)
	stream_lifetime_release(&parent)
	stream_lifetime_release(&child)
	resources_destroy(&resources)
	view, ok := events_poll(state)
	assert(ok)
	first := view.payload.(Data_Event)
	assert(first.octets == 7 && first.end_stream)
	assert(events_release(state, view.token) == nil)
	view, ok = events_poll(state)
	assert(ok && view.payload.(Data_Event).octets == 5)
	assert(events_release(state, view.token) == nil)
	assert(events_destroy(state) == nil)
	free(state, a)
	s, _ := budget.snapshot(root)
	assert(s.used == budget.Usage{})
	budget.release_scope(&root)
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

stream_lifetime_create :: proc(resources: ^Resources) -> (^Stream_Lifetime, Error) {
	allocator := resources_allocator(resources)

	if allocator.procedure == nil {
		return nil, .Invalid_State
	}

	lease, error := resources_stream_acquire(resources)

	if error != nil {
		return nil, error
	}

	storage, allocation := stream_metadata_allocate(Stream_Lifetime, 1, allocator)

	if allocation != nil {
		budget.release(&lease)
		return nil, allocation
	}

	cell := &storage[0]
	cell._references = 1
	cell._allocator = allocator
	cell._lease = lease
	cell._admitted = true

	return cell, {}
}

@(test)
h2_receive_window_effective_bounds :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	limits.receive_window_bytes = 0
	testing.expect_value(t, receive_window_effective(limits), i64(65535))
	limits.receive_window_bytes = 1 << 20
	limits.retained_body_bytes = 128
	testing.expect_value(t, receive_window_effective(limits), i64(65535))
	limits.retained_body_bytes = 0
	testing.expect_value(t, receive_window_effective(limits), i64(1 << 20))
	limits.retained_body_bytes = 300000
	testing.expect_value(t, receive_window_effective(limits), i64(300000))
}
