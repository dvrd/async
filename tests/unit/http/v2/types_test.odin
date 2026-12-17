package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/budget"
import "core:testing"
import "shared:async/http/hpack"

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

	for dimension in 0 ..< 16 {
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
				limits.control_frames = value
			case 10:
				limits.pending_settings = value
			case 11:
				limits.pending_pings = value
			case 12:
				limits.continuation_frames = value
			case 13:
				limits.work_per_feed = value
			case 14:
				limits.unproductive_refund = value
			case 15:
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
	owner_id := foundation_owner_id(a)
	state: Connection_State
	state._streams._owner_id = owner_id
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
		assert(sink_publish(&state, value) != nil)
		assert(state._sink._pending == nil)
	}

	assert(sink_publish(&state, valid) == nil)
	assert(sink_publish(&state, Ready_Event{}) != nil)
	assert(track.total_allocation_count == count)
	#partial switch value in state._sink._pending {case Not_Processed_Event:
		assert(value == valid); case:
		assert(false)
	}

	state._sink._pending = nil
	refused := valid
	refused.reason = .Peer_Refused
	refused.code = .Refused_Stream
	refused.last_stream_id = 0
	assert(sink_publish(&state, refused) == nil)
	#partial switch value in state._sink._pending {case Not_Processed_Event:
		assert(value == refused); case:
		assert(false)
	}

	sink_destroy(&state._sink)
	assert(state._sink._pending == nil)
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
	state: Connection_State
	state._streams._owner_id = owner_id
	event := Promise_Event {
		parent             = {owner_id, 0, 1, 1},
		wire_stream_id     = 1,
		promised_stream_id = 2,
		summary            = summary,
	}

	count := track.total_allocation_count
	assert(sink_publish(&state, Ready_Event{}) == nil)
	assert(sink_publish_headers(&state, event, &owner) != nil)
	intact, ir := headers_owner_fields(&owner)
	assert(ir && len(intact) == 4)
	state._sink._pending = nil
	malformed := event
	malformed.summary.method = "NOT_BORROWED"
	assert(sink_publish_headers(&state, malformed, &owner) != nil)
	intact, ir = headers_owner_fields(&owner)
	assert(ir && len(intact) == 4)
	assert(sink_publish_headers(&state, event, &owner) == nil)
	_, kept := headers_owner_fields(&owner)
	assert(!kept)
	assert(track.total_allocation_count == count)
	stream_lifetime_release(&parent)
	stream_lifetime_release(&child)
	resources_destroy(&resources)
	detached_pool_release(&pool)
	hpack.decoder_destroy(&decoder)
	foundation_usage(root, 1)
	pending, published := state._sink._pending.(Promise_Event)
	assert(published && len(pending.summary.fields) == 4 && pending.summary.fields[3].value == "a")
	sink_destroy(&state._sink)
	foundation_usage(root, 0)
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

Event_Recorder :: struct {
	events: [dynamic]Event_Payload,
	next:   int,
	owned:  [dynamic][]u8,
	fields: [dynamic][]hpack.Field,
}

recorder_attach :: proc(c: ^Connection, r: ^Event_Recorder) {
	heap := rt.heap_allocator()
	r.events = make([dynamic]Event_Payload, 0, 16, heap)
	r.owned = make([dynamic][]u8, 0, 16, heap)
	r.fields = make([dynamic][]hpack.Field, 0, 4, heap)
	assert(connection_sink(c, recorder_sink, r) == nil)
}

recorder_sink :: proc(user: rawptr, event: ^Event_Payload) {
	r := cast(^Event_Recorder)user
	recorded := event^

	#partial switch &value in recorded {
	case Headers_Event:
		value.summary = recorder_summary(r, value.summary)
	case Promise_Event:
		value.summary = recorder_summary(r, value.summary)
	case Goaway_Event:
		value.debug = recorder_bytes(r, value.debug)
	}

	append(&r.events, recorded)
}

recorder_next :: proc(r: ^Event_Recorder) -> (Event_Payload, bool) {
	if r.next == len(r.events) {
		return nil, false
	}

	r.next += 1
	return r.events[r.next - 1], true
}

recorder_destroy :: proc(r: ^Event_Recorder) {
	for bytes in r.owned {
		delete(bytes, rt.heap_allocator())
	}

	for fields in r.fields {
		delete(fields, rt.heap_allocator())
	}

	delete(r.owned)
	delete(r.fields)
	delete(r.events)
	r^ = {}
}

recorder_bytes :: proc(r: ^Event_Recorder, source: []u8) -> []u8 {
	if len(source) == 0 {
		return nil
	}

	copied := make([]u8, len(source), rt.heap_allocator())
	copy(copied, source)
	append(&r.owned, copied)
	return copied
}

recorder_text :: proc(r: ^Event_Recorder, source: string) -> string {
	return string(recorder_bytes(r, transmute([]u8)source))
}

recorder_summary :: proc(r: ^Event_Recorder, summary: Header_Summary) -> Header_Summary {
	copied := summary
	fields := make([]hpack.Field, len(summary.fields), rt.heap_allocator())
	append(&r.fields, fields)

	for field, i in summary.fields {
		fields[i] = { recorder_text(r, field.name), recorder_text(r, field.value), field.never_indexed }
	}

	copied.fields = fields
	copied.tokens = recorder_bytes(r, summary.tokens)

	for text in ([5]^string{ &copied.method, &copied.scheme, &copied.authority, &copied.path, &copied.protocol }) {
		text^ = recorder_rebind(r, summary.fields, fields, text^)
	}

	return copied
}

recorder_rebind :: proc(r: ^Event_Recorder, source, copied: []hpack.Field, text: string) -> string {
	for field, i in source {
		if raw_data(field.value) == raw_data(text) && len(field.value) == len(text) {
			return copied[i].value
		}
	}

	return recorder_text(r, text)
}

sink_fixture_config :: proc() -> Config {
	config := connection_fixture_config(.Server)
	limits := config.limits.?
	limits.header_fields, limits.header_list_bytes = 8, 512
	config.limits = limits
	return config
}

sink_request_wire :: proc(wire: ^Test_Receive_Wire) {
	block: [64]u8
	n := test_receive_request(block[:])
	test_receive_preface(wire, .Server)
	test_receive_frame(wire, 1, FLAG_END_HEADERS, 1, block[:n])
	test_receive_frame(wire, 0, FLAG_END_STREAM, 1, []u8{'a', 'b', 'c'})
}

@(test)
h2_sink_delivers_each_event_as_the_frame_is_read :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, sink_fixture_config(), {}, rt.heap_allocator()) == nil)
	recorder: Event_Recorder
	recorder_attach(&c, &recorder)
	wire: Test_Receive_Wire
	sink_request_wire(&wire)
	fed := connection_feed(&c, wire.bytes[:wire.n], max(u32(MAX_LOCAL_ITEMS), 4096))
	testing.expect_value(t, fed.error, nil)
	testing.expect_value(t, fed.consumed, wire.n)

	kinds: [dynamic]typeid
	defer delete(kinds)
	head: Headers_Event
	data: Data_Event

	for event in recorder.events {
		append(&kinds, reflect_union_variant(event))
		#partial switch value in event {
		case Headers_Event:
			head = value
		case Data_Event:
			data = value
		}
	}

	testing.expect_value(t, len(kinds), 5)
	if len(kinds) == 5 {
		testing.expect_value(t, kinds[0], typeid_of(Peer_Settings_Event))
		testing.expect_value(t, kinds[1], typeid_of(Ready_Event))
		testing.expect_value(t, kinds[2], typeid_of(Headers_Event))
		testing.expect_value(t, kinds[3], typeid_of(Data_Event))
		testing.expect_value(t, kinds[4], typeid_of(Stream_End_Event))
	}

	testing.expect_value(t, head.summary.method, "CUSTOM")
	testing.expect_value(t, len(head.summary.fields), 7)
	testing.expect_value(t, data.octets, u32(3))
	testing.expect(t, data.end_stream)
	testing.expect_value(t, data.stream, head.stream)
	recorder_destroy(&recorder)
	assert(connection_destroy(&c) == nil)
}

reflect_union_variant :: proc(event: Event_Payload) -> typeid {
	switch _ in event {
	case Ready_Event:
		return Ready_Event
	case Headers_Event:
		return Headers_Event
	case Data_Event:
		return Data_Event
	case Stream_End_Event:
		return Stream_End_Event
	case Reset_Event:
		return Reset_Event
	case Promise_Event:
		return Promise_Event
	case Peer_Settings_Event:
		return Peer_Settings_Event
	case Ping_Ack_Event:
		return Ping_Ack_Event
	case Goaway_Event:
		return Goaway_Event
	case Terminal_Event:
		return Terminal_Event
	case Not_Processed_Event:
		return Not_Processed_Event
	}

	return nil
}

Reentrant_Sink :: struct {
	c:                                    ^Connection,
	feed, lifecycle, destroy, sink, reset: Error,
	read:                                 int,
	read_error:                           Error,
	headers:                              int,
}

reentrant_sink :: proc(user: rawptr, event: ^Event_Payload) {
	r := cast(^Reentrant_Sink)user

	#partial switch value in event {
	case Headers_Event:
		r.headers += 1
		r.feed = connection_feed(r.c, nil).error
		r.lifecycle = connection_lifecycle(r.c).error
		r.destroy = connection_destroy(r.c)
		r.sink = connection_sink(r.c, nil, nil)
	case Data_Event:
		body: [8]u8
		r.read, r.read_error = connection_read(r.c, value.stream, body[:])
		r.reset = connection_reset(r.c, value.stream, .Refused_Stream)
	}
}

@(test)
h2_sink_may_call_the_connection_but_not_feed_or_destroy_it :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, sink_fixture_config(), {}, rt.heap_allocator()) == nil)
	sink := Reentrant_Sink{ c = &c }
	assert(connection_sink(&c, reentrant_sink, &sink) == nil)
	wire: Test_Receive_Wire
	sink_request_wire(&wire)
	fed := connection_feed(&c, wire.bytes[:wire.n], max(u32(MAX_LOCAL_ITEMS), 4096))
	testing.expect_value(t, fed.error, nil)
	testing.expect_value(t, sink.headers, 1)
	testing.expect_value(t, sink.feed, Error(.Invalid_State))
	testing.expect_value(t, sink.lifecycle, Error(.Invalid_State))
	testing.expect_value(t, sink.destroy, Error(.Invalid_State))
	testing.expect_value(t, sink.sink, Error(.Invalid_State))
	testing.expect_value(t, sink.read, 3)
	testing.expect_value(t, sink.read_error, nil)
	testing.expect_value(t, sink.reset, nil)

	capture: Test_Receive_Capture
	for _ in 0 ..< 64 {
		lived := connection_lifecycle(&c)
		assert(lived.error == nil)
		flushed := connection_flush(&c, 0)
		assert(flushed.error == nil)
		if !test_receive_output(&c, &capture) && lived.work_used == 0 && flushed.work_used == 0 {
			break
		}
	}

	testing.expect(t, sink_wire_has_reset(capture.output[:capture.output_n], 1, .Refused_Stream))
	assert(connection_destroy(&c) == nil)
}

sink_wire_has_reset :: proc(wire: []u8, id: u32, code: Error_Code) -> bool {
	at := 0

	for at + 9 <= len(wire) {
		n := int(wire[at]) << 16 | int(wire[at + 1]) << 8 | int(wire[at + 2])
		stream := u32(wire[at + 5] & 0x7f) << 24 | u32(wire[at + 6]) << 16 | u32(wire[at + 7]) << 8 | u32(wire[at + 8])

		if wire[at + 3] == 3 && stream == id && n == 4 && at + 13 <= len(wire) {
			value := u32(wire[at + 9]) << 24 | u32(wire[at + 10]) << 16 | u32(wire[at + 11]) << 8 | u32(wire[at + 12])
			if value == u32(code) {
				return true
			}
		}

		at += 9 + n
	}

	return false
}

@(test)
h2_feed_and_lifecycle_without_a_sink_are_refused :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, sink_fixture_config(), {}, rt.heap_allocator()) == nil)
	wire: Test_Receive_Wire
	sink_request_wire(&wire)
	fed := connection_feed(&c, wire.bytes[:wire.n])
	testing.expect_value(t, fed.error, Error(.Invalid_State))
	testing.expect_value(t, fed.consumed, 0)
	testing.expect_value(t, connection_lifecycle(&c).error, Error(.Invalid_State))
	assert(connection_destroy(&c) == nil)
}
