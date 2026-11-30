package http2

import rt "base:runtime"
import "core:mem"
import "shared:async/budget"
import "core:testing"

Test_Receive_Wire :: struct {
	bytes: [4096]u8,
	n:     int,
}
test_receive_frame :: proc(wire: ^Test_Receive_Wire, kind, flags: u8, id: u32, payload: []u8) {
	assert(wire.n + 9 + len(payload) <= len(wire.bytes))
	at := wire.n
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id)}
	copy(wire.bytes[at:], header[:])
	copy(wire.bytes[at + 9:], payload)
	wire.n += 9 + n
}
test_receive_preface :: proc(wire: ^Test_Receive_Wire, role: Role, settings: []u8 = nil) {
	if role == .Server {
		magic := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		wire.n += copy(wire.bytes[wire.n:], transmute([]u8)magic)
	}

	test_receive_frame(wire, 4, 0, 0, settings)
}
test_receive_config :: proc(role: Role) -> Config {
	config := connection_fixture_config(role)
	limits, _ := config.limits.?
	limits.header_block_bytes, limits.header_list_bytes, limits.header_fields = 512, 512, 8
	limits.events, limits.control_frames = 1, 1
	config.limits = limits

	return config
}
// Literal HPACK name indices and bytes, independently assembled from RFC7541.
// Seven fields: raw CUSTOM method, https, never-indexed authority, path,
// split cookie with distinct flags, and Content-Length. No SDK encoder oracle.
test_receive_request :: proc(dst: []u8, length: u8 = '3') -> int {
	block := []u8 {
		0x02,
		6,
		'C',
		'U',
		'S',
		'T',
		'O',
		'M',
		0x87,
		0x11,
		12,
		'e',
		'x',
		'a',
		'm',
		'p',
		'l',
		'e',
		'.',
		't',
		'e',
		's',
		't',
		0x84,
		0x1f,
		0x11,
		3,
		'a',
		'=',
		'b',
		0x0f,
		0x11,
		3,
		'c',
		'=',
		'd',
		0x0f,
		0x0d,
		1,
		'3',
	}

	n := copy(dst, block)
	dst[n - 1] = length

	return n
}
Test_Receive_Capture :: struct {
	output:                                                                                     [4096]u8,
	output_n:                                                                                   int,
	ready, settings, headers, data, resets, terminals, ends, ping_acks, goaways, not_processed: int,
	last_cutoff:                                                                                u32,
	method:                                                                                     [32]u8,
	method_n:                                                                                   int,
	field_count, never_indexed:                                                                 int,
	body:                                                                                       [128]u8,
	body_n:                                                                                     int,
	last_reset:                                                                                 Error_Code,
	terminal:                                                                                   Error,
	// hold_data: the octets stay in the stream's buffer, unread.
	hold_headers, hold_data:                                                                    bool,
	header_owner:                                                                               Headers_Owner,
	data_stream:                                                                                Stream_Handle,
}
test_receive_output :: proc(c: ^Connection, capture: ^Test_Receive_Capture) -> bool {
	progress := false

	for {
		view, ok := connection_output_front(c)

		if !ok {
			break
		}

		amount := min(5, len(view.bytes))
		assert(amount > 0 && capture.output_n + amount <= len(capture.output))
		copy(capture.output[capture.output_n:], view.bytes[:amount])
		capture.output_n += amount
		assert(connection_output_advance(c, view.token, amount).kind == .None)
		progress = true
	}

	return progress
}
test_receive_events :: proc(c: ^Connection, capture: ^Test_Receive_Capture) -> bool {
	progress := false

	for {
		view, ok := connection_poll(c)

		if !ok {
			break
		}

		progress = true
		taken := false

		switch event in view.payload {
		case Ready_Event:
			capture.ready += 1
		case Peer_Settings_Event:
			capture.settings += 1
		case Headers_Event:
			capture.headers += 1
			capture.method_n = copy(capture.method[:], transmute([]u8)event.summary.method)
			capture.field_count = len(event.summary.fields)
			capture.never_indexed = 0

			for field in event.summary.fields {
				if field.never_indexed {
					capture.never_indexed += 1
				}
			}

			if capture.hold_headers {
				assert(connection_headers_take(c, view.token, &capture.header_owner).kind == .None)
				taken = true
			}
		case Data_Event:
			capture.data += 1
			capture.data_stream = event.stream
			if !capture.hold_data {
				assert(capture.body_n + int(event.octets) <= len(capture.body))
				n, read := connection_read(c, event.stream, capture.body[capture.body_n:])
				assert(read.kind == .None)
				capture.body_n += n
			}
		case Reset_Event:
			capture.resets += 1; capture.last_reset = event.code
		case Terminal_Event:
			capture.terminals += 1; capture.terminal = event.error
		case Stream_End_Event:
			capture.ends += 1
		case Ping_Ack_Event:
			capture.ping_acks += 1
		case Goaway_Event:
			capture.goaways += 1; capture.last_cutoff = event.last_stream_id
		case Not_Processed_Event:
			capture.not_processed += 1
		case Promise_Event:
		}

		if !taken {
			assert(connection_event_release(c, view.token).kind == .None)
		}
	}

	return progress
}
// Rebuild caller-owned input on every call, then overwrite it immediately after
// return. Deferred parsing must use the engine's admitted copies, not this tape.
test_receive_drive :: proc(
	t: ^testing.T,
	c: ^Connection,
	capture: ^Test_Receive_Capture,
	wire: []u8,
	work: u32 = 1,
	pressure: bool = false,
) -> Feed_Result {
	at := 0
	last: Feed_Result
	fatal: Error
	for _ in 0 ..< 32768 {
		buffer: [17]u8
		n := min(len(buffer), len(wire) - at)

		if fatal.kind != .None {
			n = 0
		}

		copy(buffer[:n], wire[at:at + n])
		last = connection_feed(c, buffer[:n], work)

		if last.status == .Ready && last.error.kind == .None {
			testing.expect(t, !control_credit_active(c._state))
		}

		testing.expect(t, last.consumed >= 0 && last.consumed <= n)
		testing.expect(t, last.work_used <= (work if work > 0 else u32(c._state._config.limits.work_per_feed)))
		at += last.consumed

		for &byte in buffer {
			byte = 0xcc
		}

		output := test_receive_output(c, capture)
		events := test_receive_events(c, capture)

		if last.error.kind != .None {
			if last.error.scope == .Connection {
				if fatal.kind == .None {
					fatal = last.error
				}
			} else {
				last.consumed = at
				return last
			}
		}

		if fatal.kind != .None {
			if capture.terminals > 0 && last.work_used == 0 && !output && !events {
				last.error = fatal
				last.consumed = at
				return last
			}

			continue
		}

		if pressure && last.status == .Backpressure && !output && !events {
			last.consumed = at
			return last
		}

		if at == len(wire) && last.status == .Need_Input {
			last.consumed = at
			return last
		}
	}
	testing.expect(t, false, "receive driver exceeded bounded fixture steps")
	last.consumed = at
	return last
}
test_receive_window_total :: proc(capture: ^Test_Receive_Capture, role: Role, id: u32) -> u64 {
	at := 0

	if role == .Client {
		at = 24
	}

	result := u64(0)

	for at < capture.output_n {
		assert(capture.output_n - at >= 9)
		p := capture.output[at:capture.output_n]
		length := int(p[0]) << 16 | int(p[1]) << 8 | int(p[2])
		assert(len(p) >= 9 + length)
		stream := u32(p[5]) << 24 | u32(p[6]) << 16 | u32(p[7]) << 8 | u32(p[8])

		if p[3] == 8 && stream == id {
			assert(length == 4)
			result += u64(u32(p[9]) << 24 | u32(p[10]) << 16 | u32(p[11]) << 8 | u32(p[12]))
		}

		at += 9 + length
	}

	return result
}

// The credit a window has handled: refunded in WINDOW_UPDATEs on capture, or
// held until it reaches half the window (control_credit_threshold). id 0 is
// the connection window; a stream's held credit counts while it is open.
test_receive_credit_total :: proc(c: ^Connection, capture: ^Test_Receive_Capture, role: Role, id: u32) -> u64 {
	held := i64(0)

	if id == 0 {
		held = c._state._inbound._receive_held
	} else if handle, found := stream_map_find(&c._state._streams, id); found {
		if runtime := receive_runtime(c._state, handle); runtime != nil {
			held = runtime._receive_held
		}
	}

	return test_receive_window_total(capture, role, id) + u64(held)
}

@(test)
h2_receive_engine :: proc(t: ^testing.T) {
	for role in Role {
		for work in ([3]u32{1, 2, 0}) {
			connection: Connection
			assert(
				connection_init(&connection, test_receive_config(role), {header_sections = 1}, rt.heap_allocator()).kind ==
				.None,
			)
			capture: Test_Receive_Capture
			wire: Test_Receive_Wire
			test_receive_preface(&wire, role)
			ping := [8]u8{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}
			test_receive_frame(&wire, 6, 0, 0, ping[:])
			test_receive_frame(&wire, 0xfa, 0xa0, 3, []u8{1, 2, 3})
			result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], work)
			testing.expect_value(t, result.error.kind, .None)
			testing.expect_value(t, result.consumed, wire.n)
			testing.expect_value(t, capture.settings, 1)
			testing.expect_value(t, capture.ready, 1)
			testing.expect_value(t, capture.headers, 0)
			testing.expect_value(t, capture.resets, 0)
			stats, valid := connection_stats(&connection)
			testing.expect(t, valid && stats.local_settings_pending == 1)
			ack: Test_Receive_Wire
			test_receive_frame(&ack, 4, 1, 0, nil)
			result = test_receive_drive(t, &connection, &capture, ack.bytes[:ack.n], work)
			testing.expect_value(t, result.error.kind, .None)
			stats, valid = connection_stats(&connection)
			testing.expect(t, valid && stats.local_settings_pending == 0)
			// A second ACK is not another readiness checkpoint.
			result = test_receive_drive(t, &connection, &capture, ack.bytes[:ack.n], work)
			testing.expect(t, result.error.scope == .Connection && result.error.code == .Protocol_Error)
			testing.expect_value(t, capture.ready, 1)
			testing.expect_value(t, capture.terminals, 1)
			assert(connection_destroy(&connection).kind == .None)
		}
	}
}

@(test)
h2_receive_data_credit :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	root, re := budget.create_root({bytes = 4_000_000, streams = 2}, allocator)
	assert(re == .None)
	config := test_receive_config(.Server)
	config.scope = root
	connection: Connection
	assert(connection_init(&connection, config, {header_sections = 1}, allocator).kind == .None)
	capture := Test_Receive_Capture {
		hold_data = true,
	}

	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	test_receive_frame(&wire, 0xfa, 0, 99, []u8{1})
	block: [128]u8
	n := test_receive_request(block[:])
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 8, 1, []u8{3, 'a', 'b', 'c', 0, 0, 0})
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.headers, 1)
	testing.expect_value(t, capture.data, 1)
	testing.expect_value(t, string(capture.method[:capture.method_n]), "CUSTOM")
	testing.expect_value(t, capture.field_count, 7)
	testing.expect_value(t, capture.never_indexed, 2)
	// The octets wait in the stream's buffer; the padding is credited at once.
	held, viewed := connection_read_view(&connection, capture.data_stream)
	testing.expect(t, viewed.kind == .None && string(held) == "abc")
	receive, _ := connection_stream_receive(&connection, capture.data_stream)
	testing.expect_value(t, receive.unread, 3)
	assert(connection_read_advance(&connection, capture.data_stream, 3).kind == .None)
	result = test_receive_drive(t, &connection, &capture, nil)
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(7))
	// This configuration's 65535-octet budget leaves the stream no room to
	// grow (stream_receive_window_max_bytes).
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(7))
	// Below half a window the credit is held, not yet written.
	testing.expect_value(t, test_receive_window_total(&capture, .Server, 0), u64(0))
	receive, _ = connection_stream_receive(&connection, capture.data_stream)
	testing.expect(t, receive.unread == 0 && receive.allocated == 0)
	ending: Test_Receive_Wire
	test_receive_frame(&ending, 0, 1, 1, nil)
	result = test_receive_drive(t, &connection, &capture, ending.bytes[:ending.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.resets, 0)
	assert(connection_destroy(&connection).kind == .None)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
h2_receive_padding_without_body_slots :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	limits, _ := config.limits.?
	limits.body_chunks, limits.retained_body_bytes = 0, 0
	limits.receive_window_bytes = 65535
	config.limits = limits
	connection: Connection
	assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()).kind == .None)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	test_receive_frame(&wire, 0, 8, 1, []u8{3, 0, 0, 0})
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.data, 0)
	testing.expect_value(t, capture.resets, 0)
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(4))
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(4))
	pool, valid := detached_pool_stats(connection._state._pool)
	testing.expect(t, valid && pool.data_used == 0 && pool.backing_bytes == 0)
	ending: Test_Receive_Wire
	test_receive_frame(&ending, 0, 1, 1, nil)
	result = test_receive_drive(t, &connection, &capture, ending.bytes[:ending.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.resets, 0)
	assert(connection_destroy(&connection).kind == .None)
}

@(test)
h2_receive_continuation_and_errors :: proc(t: ^testing.T) {
	for variant in 0 ..< 5 {
		connection: Connection
		assert(
			connection_init(&connection, test_receive_config(.Server), {header_sections = 1}, rt.heap_allocator()).kind ==
			.None,
		)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:], '0')

		if variant == 4 {
			test_receive_frame(&wire, 1, 4, 1, []u8{0x80}) // forbidden HPACK index0
		} else {
			test_receive_frame(&wire, 1, 1, 1, block[:2]) // END_STREAM belongs here

			switch variant {
			case 0:
				test_receive_frame(&wire, 9, 4, 1, block[2:n])
			case 1:
				test_receive_frame(&wire, 9, 4, 3, block[2:n])
			case 2:
				test_receive_frame(&wire, 0xfa, 0, 1, nil)
			case 3:
				test_receive_frame(&wire, 6, 0, 0, []u8{1, 2, 3, 4, 5, 6, 7, 8})
			}
		}

		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])

		if variant == 0 {
			testing.expect_value(t, result.error.kind, .None)
			testing.expect_value(t, capture.headers, 1)
			testing.expect_value(t, capture.resets, 0)
		} else {
			testing.expect_value(t, result.error.scope, .Connection)
			testing.expect_value(
				t,
				result.error.code,
				Error_Code.Compression_Error if variant == 4 else .Protocol_Error,
			)
			testing.expect_value(t, capture.terminals, 1)
		}

		assert(connection_destroy(&connection).kind == .None)
	}
}

@(test)
h2_receive_metadata_and_header_pressure :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 2, header_sections = 1}, rt.heap_allocator()).kind ==
		.None,
	)
	capture := Test_Receive_Capture {
		hold_headers = true,
	}

	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], 1, true)
	testing.expect(t, result.error.kind == .None && result.status == .Backpressure && result.reason == .Metadata)
	assert(connection_reserve_streams(&connection, 2).kind == .None)
	result = test_receive_drive(t, &connection, &capture, wire.bytes[result.consumed:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.headers, 1)
	second: Test_Receive_Wire
	test_receive_frame(&second, 1, 4, 3, block[:n])
	result = test_receive_drive(t, &connection, &capture, second.bytes[:second.n], 1, true)
	testing.expect(t, result.error.kind == .None && result.status == .Backpressure)
	assert(headers_owner_destroy(&capture.header_owner).kind == .None)
	result = test_receive_drive(t, &connection, &capture, second.bytes[result.consumed:second.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.headers, 2)
	assert(connection_destroy(&connection).kind == .None)
	fields, ready := headers_owner_fields(&capture.header_owner)
	testing.expect(t, ready && fields[0].value == "CUSTOM")
	assert(headers_owner_destroy(&capture.header_owner).kind == .None)
}

@(test)
h2_receive_active_teardown :: proc(t: ^testing.T) {
	for fragment in ([3]int{0, 1, 7}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		connection: Connection
		assert(
			connection_init(&connection, test_receive_config(.Server), {header_sections = 1}, allocator).kind == .None,
		)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:], '0')
		_ = n
		test_receive_frame(&wire, 1, 0, 1, block[:fragment])
		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
		testing.expect_value(t, result.error.kind, .None)
		testing.expect_value(t, capture.headers, 0)
		assert(connection_destroy(&connection).kind == .None)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_receive_local_preflight :: proc(t: ^testing.T) {
	connection: Connection
	assert(
		connection_init(&connection, test_receive_config(.Client), {header_sections = 1}, rt.heap_allocator()).kind ==
		.None,
	)
	view, ok := connection_output_front(&connection)
	assert(ok)
	result := connection_feed(&connection, view.bytes, 1)
	testing.expect(
		t,
		result.error.kind == .Overlapping_Buffers && result.error.scope == .Local && result.consumed == 0,
	)
	repeated, live := connection_output_front(&connection)
	testing.expect(t, live && repeated.token == view.token)
	result = connection_feed(&connection, []u8{0}, MAX_LOCAL_ITEMS + 1)
	testing.expect(t, result.error.kind == .Invalid_Input && result.consumed == 0 && result.work_used == 0)
	assert(connection_output_advance(&connection, view.token, 0).kind == .None)
	assert(connection_destroy(&connection).kind == .None)
}

@(test)
h2_receive_parity_before_metadata :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 2, header_sections = 1}, rt.heap_allocator()).kind ==
		.None,
	)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 2, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], 1, true)
	testing.expect(t, result.error.scope == .Connection && result.error.code == .Protocol_Error)
	testing.expect_value(t, capture.headers, 0)
	assert(connection_destroy(&connection).kind == .None)
}

@(test)
h2_receive_semantic_hpack_sync :: proc(t: ^testing.T) {
	root, re := budget.create_root({bytes = 4_000_000, streams = 1})
	assert(re == .None)
	config := test_receive_config(.Server)
	config.scope = root
	limits, _ := config.limits.?
	limits.header_fields = 12
	limits.header_list_bytes = 1024
	config.limits = limits
	connection: Connection
	assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()).kind == .None)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	// Insert a valid dynamic entry, then fail a separate HTTP field's name.
	insert := []u8{0x40, 6, 'x', '-', 's', 'y', 'n', 'c', 1, 'v', 0, 5, 'X', '-', 'B', 'a', 'd', 1, '1'}
	bad_n := n + copy(block[n:], insert)
	test_receive_frame(&wire, 1, 4, 1, block[:bad_n])
	n = test_receive_request(block[:], '0')
	block[n] = 0xbe
	n += 1 // dynamic index62
	test_receive_frame(&wire, 1, 4, 3, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect(t, capture.resets == 1 && capture.last_reset == .Protocol_Error)
	testing.expect(t, capture.headers == 1 && capture.field_count == 8)
	view, _ := budget.snapshot(root)
	testing.expect_value(t, view.used.streams, u64(1))
	assert(connection_destroy(&connection).kind == .None)
	view, _ = budget.snapshot(root)
	testing.expect_value(t, view.used, budget.Usage{})
	budget.release_scope(&root)
}

@(test)
h2_receive_budget_retry_and_close :: proc(t: ^testing.T) {
	for close_scope in ([2]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		allocator := mem.tracking_allocator(&track)
		root, re := budget.create_root({bytes = 4_000_000, streams = 1}, allocator)
		assert(re == .None)
		config := test_receive_config(.Server)
		config.scope = root
		connection: Connection
		assert(connection_init(&connection, config, {header_sections = 1}, allocator).kind == .None)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:])
		test_receive_frame(&wire, 1, 4, 1, block[:n])
		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
		assert(result.error.kind == .None && capture.headers == 1)
		binding := connection._state._resources._binding
		filler: []u8

		if close_scope {
			assert(budget.close(root) == .None)
		} else {
			view, _ := budget.snapshot(root)
			available := view.limits.bytes - view.used.bytes
			one, _ := budget.allocation_cost(1, mem.DEFAULT_ALIGNMENT)
			overhead := one - 1
			assert(available > overhead + 16)
			allocation: budget.Allocator_Error
			filler, allocation = budget.allocate(binding, int(available - overhead - 16))
			assert(allocation.kind == .None)
		}

		body: Test_Receive_Wire
		test_receive_frame(&body, 0, 0, 1, []u8{'a', 'b', 'c'})
		result = test_receive_drive(t, &connection, &capture, body.bytes[:body.n])
		testing.expect_value(t, result.error.kind, .Budget_Rejected)
		testing.expect_value(t, result.error.budget, budget.Error.Closed if close_scope else .Limit_Exceeded)
		testing.expect_value(t, capture.data, 0)

		if close_scope {
			testing.expect(t, result.error.scope == .Connection && result.error.code == .No_Error)
		} else {
			testing.expect_value(t, result.error.scope, .Local)
			assert(budget.deallocate(binding, raw_data(filler)).kind == .None)
			result = test_receive_drive(t, &connection, &capture, body.bytes[result.consumed:body.n])
			testing.expect_value(t, result.error.kind, .None)
			testing.expect(t, capture.data == 1 && capture.body_n == 3 && capture.resets == 0)
		}

		assert(connection_destroy(&connection).kind == .None)
		view, _ := budget.snapshot(root)
		testing.expect_value(t, view.used, budget.Usage{})
		budget.release_scope(&root)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
h2_receive_refused_stream_hpack_sync :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	limits, _ := config.limits.?
	limits.streams, limits.reserved_streams = 0, 0
	config.limits = limits
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 0, header_sections = 1}, rt.heap_allocator()).kind ==
		.None,
	)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	first := []u8{0x40, 5, 'x', '-', 'o', 'n', 'e', 1, 'a'}
	n += copy(block[n:], first)
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	// No metadata slot exists for refused stream1. Its in-flight field block
	// still changes connection compression state after our reset.
	n = test_receive_request(block[:], '0')
	late := []u8{0x40, 5, 'x', '-', 't', 'w', 'o', 1, 'b'}
	n += copy(block[n:], late)
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	n = test_receive_request(block[:], '0')
	block[n] = 0xbf
	n += 1 // older dynamic index63
	test_receive_frame(&wire, 1, 4, 3, block[:n])
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, capture.terminals, 0)
	testing.expect_value(t, capture.headers, 0)
	assert(connection_destroy(&connection).kind == .None)
}

@(test)
h2_receive_refused_stream_data :: proc(t: ^testing.T) {
	config := test_receive_config(.Server)
	config.initial_stream_capacity = 0
	limits, _ := config.limits.?
	limits.streams, limits.reserved_streams = 0, 0
	limits.body_chunks, limits.retained_body_bytes = 0, 0
	limits.receive_window_bytes = 65535
	config.limits = limits
	connection: Connection
	assert(
		connection_init(&connection, config, {max_stream_capacity = 0, header_sections = 1}, rt.heap_allocator()).kind ==
		.None,
	)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	block: [128]u8
	n := test_receive_request(block[:], '0')
	test_receive_frame(&wire, 1, 4, 1, block[:n])
	// In-flight DATA after a refusal has no active stream or body owner, but
	// its complete payload still consumes and returns connection flow credit.
	test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect(t, capture.terminals == 0 && capture.headers == 0 && capture.data == 0)
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(3))
	testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(0))
	assert(connection_destroy(&connection).kind == .None)
}

// Received DATA goes into the stream's buffer whatever body_chunks (the send
// pool) and a retained_body_bytes below a frame say: the connection budget is
// never below 65535 (receive_window_effective), and the octets are bounded by
// it, not refused. Before byte buffering such a body was reset with CANCEL.
@(test)
h2_receive_impossible_body_admission :: proc(t: ^testing.T) {
	for cap in ([3][2]int{{0, 128}, {1, 2}, {1, 0}}) {
		config := test_receive_config(.Server)
		limits, _ := config.limits.?
		limits.body_chunks, limits.retained_body_bytes = cap[0], cap[1]
		limits.receive_window_bytes = 65535
		config.limits = limits
		connection: Connection
		assert(connection_init(&connection, config, {header_sections = 1}, rt.heap_allocator()).kind == .None)
		capture: Test_Receive_Capture
		wire: Test_Receive_Wire
		test_receive_preface(&wire, .Server)
		block: [128]u8
		n := test_receive_request(block[:])
		test_receive_frame(&wire, 1, 4, 1, block[:n])
		test_receive_frame(&wire, 0, 0, 1, []u8{'a', 'b', 'c'})
		n = test_receive_request(block[:], '0')
		test_receive_frame(&wire, 1, 5, 3, block[:n])
		result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n], 1, true)
		testing.expect_value(t, result.error.kind, .None)
		testing.expect(t, result.status != .Backpressure && result.consumed == wire.n)
		testing.expect_value(t, capture.resets, 0)
		testing.expect(t, capture.headers == 2 && capture.data == 1 && capture.terminals == 0)
		testing.expect_value(t, string(capture.body[:capture.body_n]), "abc")
		testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 0), u64(3))
		testing.expect_value(t, test_receive_credit_total(&connection, &capture, .Server, 1), u64(3))
		assert(connection_destroy(&connection).kind == .None)
	}
}

// Value of the SETTINGS_INITIAL_WINDOW_SIZE entry in the first non-ACK
// SETTINGS frame the server wrote, or -1.
test_receive_initial_window_setting :: proc(capture: ^Test_Receive_Capture) -> i64 {
	at := 0

	for at < capture.output_n {
		assert(capture.output_n - at >= 9)
		p := capture.output[at:capture.output_n]
		length := int(p[0]) << 16 | int(p[1]) << 8 | int(p[2])
		assert(len(p) >= 9 + length)

		if p[3] == 4 && p[4] & 1 == 0 {
			for entry := 9; entry + 6 <= 9 + length; entry += 6 {
				if u16(p[entry]) << 8 | u16(p[entry + 1]) == 0x4 {
					return i64(u32(p[entry + 2]) << 24 | u32(p[entry + 3]) << 16 | u32(p[entry + 4]) << 8 | u32(p[entry + 5]))
				}
			}
		}

		at += 9 + length
	}

	return -1
}

// With the default limits the server advertises a 64 KiB stream window and
// raises the connection window from 65535 to 1 MiB with one WINDOW_UPDATE.
@(test)
h2_receive_default_window_is_advertised :: proc(t: ^testing.T) {
	connection: Connection
	assert(connection_init(&connection, {role = .Server, limits = DEFAULT_LIMITS}, {}, rt.heap_allocator()).kind == .None)
	capture: Test_Receive_Capture
	wire: Test_Receive_Wire
	test_receive_preface(&wire, .Server)
	result := test_receive_drive(t, &connection, &capture, wire.bytes[:wire.n])
	testing.expect_value(t, result.error.kind, .None)
	testing.expect_value(t, test_receive_initial_window_setting(&capture), i64(65536))
	testing.expect_value(t, test_receive_window_total(&capture, .Server, 0), u64(983041))
	testing.expect_value(t, connection._state._inbound._receive_window, i64(1048576))
	testing.expect_value(t, connection._state._inbound._discard_credit, u64(0))
	assert(connection_destroy(&connection).kind == .None)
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
