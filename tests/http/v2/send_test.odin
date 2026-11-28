package http2

import rt "base:runtime"
import "core:bytes"
import "core:mem"
import "shared:async/owned"
import "shared:async/budget"
import "core:testing"
import "shared:async/http/hpack"

@(private)
test_send_fields :: proc(method: string = "CUSTOM", length: string = "0") -> [5]hpack.Field {
	return {
		{":method", method, false},
		{":scheme", "https", false},
		{":authority", "example.test", true},
		{":path", "/", false},
		{"content-length", length, false},
	}
}
@(private)
test_send_start :: proc(t: ^testing.T, c: ^Connection, role: Role, settings: []u8 = nil) {
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, role, settings)
	result := test_receive_drive(t, c, &capture, wire.bytes[:wire.n])
	assert(result.error.kind == .None && capture.ready == 1)
}

@(test)
h2_send_engine :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client)
	method := [8]u8{'O', 'R', 'I', 'G', 'I', 'N', 'A', 'L'}
	fields := test_send_fields(string(method[:]))
	stream, error := connection_open(&c, fields[:], true, {use_huffman = false, indexing = .Without})
	testing.expect(t, error.kind == .None && stream.stream_id == 1)

	for &b in method {
		b = 'X'
	}

	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	at := 0
	frame, ok := test_send_frame(&tape, &at)
	testing.expect(t, ok && frame.kind == 1 && frame.flags == 5 && frame.id == 1 && at == tape.n)
	testing.expect(t, bytes.contains(frame.payload, transmute([]u8)string("ORIGINAL")))
	testing.expect(t, !bytes.contains(frame.payload, transmute([]u8)string("XXXXXXXX")))
	// Independently assembled response block: indexed :status200 plus literal CL0.
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 1, 5, 1, []u8{0x88, 0x0f, 0x0d, 1, '0'})
	capture: Test_Receive_Capture
	result := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	testing.expect(
		t,
		result.error.kind == .None && capture.headers == 1 && capture.ends == 1 && capture.terminals == 0,
	)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_send_rejection :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	fields := test_send_fields()
	// Initial output occupies the sole slot. No rejected open may spend a wire ID.
	_, error := connection_open(&c, fields[:], true)
	testing.expect(t, error.kind != .None)
	stats, _ := stream_map_stats(&c._state._streams)
	testing.expect_value(t, stats.last_local_id, u32(0))
	test_send_start(t, &c, .Client)
	invalid := fields
	invalid[4].name = "Content-Length"
	_, error = connection_open(&c, invalid[:], true)
	testing.expect(t, error.kind != .None)
	first, accepted := connection_open(&c, fields[:], true)
	testing.expect(t, accepted.kind == .None && first.stream_id == 1)
	_, error = connection_open(&c, fields[:], true)
	testing.expect(t, error.kind != .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	second, accepted2 := connection_open(&c, fields[:], true)
	testing.expect(t, accepted2.kind == .None && second.stream_id == 3)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_send_aggregate_body :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	config := test_receive_config(.Client)
	c: Connection
	assert(connection_init(&c, config, {}, allocator).kind == .None)
	test_send_start(t, &c, .Client)
	fields := test_send_fields("CUSTOM", "3")
	first, error := connection_open(&c, fields[:], false)
	assert(error.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	second, error2 := connection_open(&c, fields[:], false)
	assert(error2.kind == .None)
	test_send_output(t, &c, &tape)
	one, allocation := owned.allocate(80, allocator)
	assert(allocation.kind == .None)
	one.data = one.data[:3]
	copy(one.data, []u8{'a', 'b', 'c'})
	two, allocation2 := owned.allocate(80, allocator)
	assert(allocation2.kind == .None)
	two.data = two.data[:3]
	copy(two.data, []u8{'d', 'e', 'f'})
	assert(connection_send_data(&c, first, &one, true).kind == .None)
	testing.expect(t, one.storage == nil && one.allocator.procedure == nil)
	before := raw_data(two.storage)
	denied := connection_send_data(&c, second, &two, true)
	testing.expect(t, denied.kind != .None && raw_data(two.storage) == before && len(two.storage) == 80)
	retained, valid := connection_send_stats(&c)
	testing.expect(
		t,
		valid && retained.retained_chunks == 1 && retained.retained_bytes == 80 && retained.byte_limit == 128,
	)
	owned.destroy(&two)
	test_send_drain(t, &c, &tape)
	retained, valid = connection_send_stats(&c)
	testing.expect(t, valid && retained.retained_chunks == 0 && retained.retained_bytes == 0)
	// Rejection did not end the second message or consume its length accounting.
	retry, allocation3 := owned.copy_bounded([]u8{'d', 'e', 'f'}, 3, allocator)
	assert(allocation3.kind == .None)
	assert(connection_send_data(&c, second, &retry, true).kind == .None)
	test_send_drain(t, &c, &tape)
	testing.expect_value(t, test_send_data_bytes(&tape, first.stream_id), 3)
	testing.expect_value(t, test_send_data_bytes(&tape, second.stream_id), 3)
	assert(connection_destroy(&c).kind == .None)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	mem.tracking_allocator_destroy(&track)
}

@(private)
Test_Send_Reentry :: struct {
	c:              ^Connection,
	allocator:      mem.Allocator,
	scope:          budget.Scope,
	calls:          int,
	inside_streams: u64,
	inside_bytes:   int,
}
@(private)
test_send_release_connection :: proc(storage: []u8, user_data: rawptr) {
	probe := cast(^Test_Send_Reentry)user_data
	probe.calls += 1
	view, _ := budget.snapshot(probe.scope)
	probe.inside_streams = view.used.streams
	send, _ := connection_send_stats(probe.c)
	probe.inside_bytes = send.retained_bytes
	assert(connection_destroy(probe.c).kind == .None)
	free(probe.c, probe.allocator)
	probe.c = nil
	delete(storage, probe.allocator)
}
@(test)
h2_send_physical_callback :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	root, error := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(error == .None)
	config := test_receive_config(.Client)
	config.scope = root
	c := new(Connection, allocator)
	assert(connection_init(c, config, {}, allocator).kind == .None)
	test_send_start(t, c, .Client)
	fields := test_send_fields("CUSTOM", "3")
	stream, opened := connection_open(c, fields[:], false)
	assert(opened.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, c, &tape)
	storage := make([]u8, 80, allocator)
	copy(storage, []u8{'a', 'b', 'c'})
	probe := Test_Send_Reentry {
		c         = c,
		allocator = allocator,
		scope     = root,
	}

	source, created := owned.take_custom(&storage, 3, test_send_release_connection, &probe)
	assert(created.kind == .None)
	assert(connection_send_data(c, stream, &source, true, {release_frees_storage = true}).kind == .None)
	// The final frame sends its payload from the source, so the source lives
	// until the frame is written. Its disposal, in the advance that writes the
	// last byte, may destroy both the public header and State.
	result := connection_flush(c, 128)
	testing.expect(t, result.error.kind == .None && probe.c != nil && probe.calls == 0)
	for probe.c != nil {
		view, borrowed := connection_output_front(c)
		if !testing.expect(t, borrowed, "the DATA frame is queued") {
			break
		}
		assert(connection_output_advance(c, view.token, len(view.bytes)).kind == .None)
	}
	testing.expect(t, probe.c == nil && probe.calls == 1)
	testing.expect(t, probe.inside_streams == 1 && probe.inside_bytes == 80)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_send_server_sequences :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Server)
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 5, 1, block[:n])
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None && capture.headers == 1)
	stream, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	info := [1]hpack.Field{{":status", "103", false}}
	final := [2]hpack.Field{{":status", "200", false}, {"content-length", "3", false}}
	trailer := [1]hpack.Field{{"x-finish", "yes", true}}
	tape: Test_Send_Tape
	assert(connection_send_headers(&c, stream, info[:], false).kind == .None)
	test_send_output(t, &c, &tape)
	assert(connection_send_headers(&c, stream, final[:], false).kind == .None)
	test_send_output(t, &c, &tape)
	source, allocation := owned.copy_bounded([]u8{'a', 'b', 'c'}, 3, rt.heap_allocator())
	assert(allocation.kind == .None)
	assert(connection_send_data(&c, stream, &source, false).kind == .None)
	testing.expect(t, connection_send_trailers(&c, stream, trailer[:]).kind != .None)
	test_send_drain(t, &c, &tape)
	assert(connection_send_trailers(&c, stream, trailer[:]).kind == .None)
	test_send_output(t, &c, &tape)
	at := 0
	headers, ends := 0, 0

	for {
		frame, pending := test_send_frame(&tape, &at)

		if !pending {
			break
		}

		if frame.kind == 1 {
			headers += 1
		}

		if frame.flags & 1 != 0 {
			ends += 1; testing.expect(t, frame.kind == 1)
		}
	}

	testing.expect(t, headers == 3 && ends == 1 && test_send_data_bytes(&tape, 1) == 3)
	assert(connection_destroy(&c).kind == .None)
}

@(test)
h2_send_reset_retention :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	allocator := mem.tracking_allocator(&track)
	root, error := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
	assert(error == .None)
	config := test_receive_config(.Client)
	config.scope = root
	c: Connection
	assert(connection_init(&c, config, {}, allocator).kind == .None)
	test_send_start(t, &c, .Client)
	fields := test_send_fields("CUSTOM", "3")
	stream, opened := connection_open(&c, fields[:], false)
	assert(opened.kind == .None)
	tape: Test_Send_Tape
	test_send_output(t, &c, &tape)
	source, allocated := owned.allocate(80, allocator)
	assert(allocated.kind == .None)
	source.data = source.data[:3]
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	wire: Test_Receive_Wire
	test_receive_frame(&wire, 3, 0, 1, []u8{0, 0, 0, 8})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None && capture.resets == 1)
	held, _ := budget.snapshot(root)
	testing.expect_value(t, held.used.streams, u64(1))
	send, ok := connection_send_stats(&c)
	testing.expect(t, ok && send.retained_bytes == 80)
	flushed := connection_flush(&c, 1)
	testing.expect(t, flushed.error.kind == .None)
	held, _ = budget.snapshot(root)
	testing.expect_value(t, held.used.streams, u64(0))
	send, ok = connection_send_stats(&c)
	testing.expect(t, ok && send.retained_bytes == 0 && send.retained_chunks == 0)
	test_send_output(t, &c, &tape)
	testing.expect_value(t, test_send_data_bytes(&tape, 1), 0)
	assert(connection_destroy(&c).kind == .None)
	held, _ = budget.snapshot(root)
	testing.expect_value(t, held.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	mem.tracking_allocator_destroy(&track)
}

@(test)
h2_send_goaway_cutoff :: proc(t: ^testing.T) {
	for cutoff in ([]u8{0, 1}) {
		c: Connection
		assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
		test_send_start(t, &c, .Client)
		fields := test_send_fields("CUSTOM", "3")
		stream, opened := connection_open(&c, fields[:], false)
		assert(opened.kind == .None)
		tape: Test_Send_Tape
		test_send_output(t, &c, &tape)
		queued, allocation := owned.copy_bounded([]u8{'a', 'b', 'c'}, 3, rt.heap_allocator())
		assert(allocation.kind == .None)
		assert(connection_send_data(&c, stream, &queued, false).kind == .None)
		wire: Test_Receive_Wire
		test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, cutoff, 0, 0, 0, 0})
		capture: Test_Receive_Capture
		received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
		assert(received.error.kind == .None && capture.goaways == 1 && capture.last_cutoff == u32(cutoff))
		// Both operations are otherwise valid in accepted-order message state.
		ending, empty := owned.allocate(0, rt.heap_allocator())
		assert(empty.kind == .None)
		denied := connection_send_data(&c, stream, &ending, true)

		if cutoff == 0 {
			testing.expect(t, denied.kind == .Closed && owned.valid(&ending))
		} else {
			testing.expect(t, denied.kind == .None && !owned.valid(&ending))
		}

		owned.destroy(&ending)
		trailers := [1]hpack.Field{{"x-finish", "yes", true}}

		if cutoff == 0 {
			testing.expect_value(t, connection_send_trailers(&c, stream, trailers[:]).kind, Error_Kind.Closed)
		}

		test_send_drain(t, &c, &tape)
		testing.expect_value(t, test_send_data_bytes(&tape, stream.stream_id), 0 if cutoff == 0 else 3)
		retained, ok := connection_send_stats(&c)
		testing.expect(t, ok && retained.retained_bytes == 0 && retained.retained_chunks == 0)
		assert(connection_destroy(&c).kind == .None)
	}

	// Client GOAWAY0 refers to server-origin streams; its remote request1
	// remains eligible for an ordinary Server response.
	c: Connection
	assert(connection_init(&c, test_receive_config(.Server), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Server)
	wire: Test_Receive_Wire
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 5, 1, block[:n])
	test_receive_frame(&wire, 7, 0, 0, []u8{0, 0, 0, 0, 0, 0, 0, 0})
	capture: Test_Receive_Capture
	received := test_receive_drive(t, &c, &capture, wire.bytes[:wire.n])
	assert(received.error.kind == .None && capture.headers == 1 && capture.goaways == 1)
	stream, found := stream_map_find(&c._state._streams, 1)
	assert(found)
	response := [2]hpack.Field{{":status", "200", false}, {"content-length", "0", false}}
	testing.expect_value(t, connection_send_headers(&c, stream, response[:], true).kind, Error_Kind.None)
	assert(connection_destroy(&c).kind == .None)
}

// A zero-byte final DATA holds no queue entry: the stream's output is still
// pending until a flush framed its END_STREAM and the frame was taken.
@(test)
send_empty_final_counts_as_pending_output :: proc(t: ^testing.T) {
	c: Connection
	assert(connection_init(&c, test_receive_config(.Client), {}, rt.heap_allocator()).kind == .None)
	test_send_start(t, &c, .Client, []u8{0, 4, 0, 0, 0, 1})
	fields := test_send_fields("CUSTOM", "0")
	stream, error := connection_open(&c, fields[:], false)
	assert(error.kind == .None)
	tape: Test_Send_Tape
	test_send_drain(t, &c, &tape)
	pending, ok := connection_stream_output_pending(&c, stream)
	testing.expect(t, ok && !pending, "nothing queued after the head left")
	source, allocation := owned_send_fixture(0)
	assert(allocation)
	assert(connection_send_data(&c, stream, &source, true).kind == .None)
	pending, ok = connection_stream_output_pending(&c, stream)
	testing.expect(t, ok && pending, "the END_STREAM marker is pending before a flush")
	test_send_drain(t, &c, &tape)
	pending, ok = connection_stream_output_pending(&c, stream)
	testing.expect(t, ok && !pending, "nothing pending once the END_STREAM left")
	assert(connection_destroy(&c).kind == .None)
}
