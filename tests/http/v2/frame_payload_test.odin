package http2

import "core:bytes"
import "core:mem"
import "core:testing"

@(test)
h2_payload_conformance :: proc(t: ^testing.T) {
	payload_test_encoders(t)
	payload_test_views(t)
	payload_test_errors(t)
	payload_test_aliases(t)
	payload_test_maximum(t)
}

@(private)
payload_test_encode :: proc(kind: Frame_Type, dst, source: []u8) -> (int, Error) {
	#partial switch kind {
	case .Data:
		return data_frame_encode(dst, 1, {data = source[:1], padding = u8(2), end_stream = true})
	case .Headers:
		return headers_frame_encode(
			dst,
			3,
			{
				fragment = source[:1],
				padding = u8(0),
				end_stream = true,
				end_headers = true,
				priority = Priority_Payload{dependency = 1, exclusive = true, weight = 255},
			},
		)
	case .Priority:
		return priority_frame_encode(dst, 3, {dependency = 1, exclusive = true, weight = 255})
	case .Rst_Stream:
		return rst_stream_frame_encode(dst, 5, {code = Error_Code(0xdeadbeef)})
	case .Settings:
		return settings_frame_encode(
			dst,
			[]Setting{{.Max_Concurrent_Streams, 100}, {.Initial_Window_Size, 0xa00000}, {.Enable_Push, 0}},
		)
	case .Push_Promise:
		return push_promise_frame_encode(
			dst,
			1,
			{promised_stream_id = 2, fragment = source[:1], padding = u8(2), end_headers = true},
		)
	case .Ping:
		return ping_frame_encode(dst, {opaque = {0, 1, 2, 3, 4, 5, 6, 7}, ack = true})
	case .Goaway:
		return goaway_frame_encode(dst, {last_stream_id = 7, code = Error_Code(0xffffffff), debug = source[:1]})
	case .Window_Update:
		return window_update_frame_encode(dst, 0, {increment = MAX_STREAM_ID})
	case .Continuation:
		return continuation_frame_encode(dst, 1, {fragment = source, end_headers = true})
	}

	return 0, {kind = .Invalid_Input}
}

@(private)
payload_test_encoders :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	// Literal expected bytes are independent of header_encode, covering every
	// core type and flags, zero PADDED, reserved bits and caller-owned fields.
	for text, index in ([10]string {
			"00000400090000000102880000",
			"000007012d000000030080000001ff88",
			"00000502000000000380000001ff",
			"000004030000000005deadbeef",
			"000012040000000000000300000064000400a00000000200000000",
			"000008050c000000010200000002880000",
			"0000080601000000000001020304050607",
			"00000907000000000000000007ffffffff88",
			"0000040800000000007fffffff",
			"0000020904000000018887",
		}) {
		gold: [128]u8
		expected := frame_test_bytes(text, gold[:])
		output: [128]u8
		size, error := payload_test_encode(Frame_Type(index), output[:], []u8{0x88, 0x87})
		testing.expect(t, error.kind == .None && size == len(expected))
		testing.expect(t, bytes.equal(output[:size], expected))
		_, parsed := frame_decode(output[:size], INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, parsed.error.kind == .None && parsed.consumed == size)
		for cut in 0 ..< size {
			for &value in output {
				value = 0xa5
			}
			before := output
			_, rejected := payload_test_encode(Frame_Type(index), output[:cut], []u8{0x88, 0x87})
			testing.expect_value(t, rejected.kind, .Destination_Undersized)
			testing.expect_value(t, output, before)
		}
	}

	// Zero padding is distinguishable from no padding, even for empty data.
	output: [16]u8

	for padded in ([2]bool{false, true}) {
		padding: Maybe(u8)
		if padded {
			padding = u8(0)
		}
		size, error := data_frame_encode(output[:], 1, {padding = padding})
		testing.expect(t, error.kind == .None && size == (10 if padded else 9))
		frame, _ := frame_decode(output[:size], INITIAL_MAX_FRAME_SIZE)
		value, decoded := data_payload_decode(frame)
		_, has_padding := value.padding.?
		testing.expect(t, decoded.kind == .None && has_padding == padded)
		testing.expect_value(t, value.flow_bytes, u32(size - 9))
	}
}

@(private)
payload_test_views :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	buffer: [128]u8
	frame, _ := frame_decode(frame_test_bytes("00000600090000000102616263ffff", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	data, de := data_payload_decode(frame)
	pad, present := data.padding.?
	testing.expect(
		t,
		de.kind == .None &&
		string(data.data) == "abc" &&
		data.flow_bytes == 6 &&
		data.end_stream &&
		present &&
		pad == 2,
	)
	testing.expect(t, bytes.alias(data.data, frame.payload))
	frame, _ = frame_decode(frame_test_bytes("000007012d000000030080000001ff88", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	head, he := headers_payload_decode(frame)
	priority, has_priority := head.priority.?
	pad, present = head.padding.?
	testing.expect(
		t,
		he.kind == .None &&
		head.end_headers &&
		head.end_stream &&
		has_priority &&
		priority.exclusive &&
		priority.dependency == 1 &&
		priority.weight == 255,
	)
	testing.expect(
		t,
		present &&
		pad == 0 &&
		len(head.fragment) == 1 &&
		head.fragment[0] == 0x88 &&
		bytes.alias(head.fragment, frame.payload),
	)
	frame, _ = frame_decode(frame_test_bytes("00000502000000000380000003ff", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	prio, pe := priority_payload_decode(frame)
	testing.expect(t, pe.kind == .None && prio.dependency == 3 && prio.exclusive && prio.weight == 255)
	frame, _ = frame_decode(frame_test_bytes("00000403ff00000005deadbeef", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	reset, re := rst_stream_payload_decode(frame)
	testing.expect(t, re.kind == .None && u32(reset.code) == 0xdeadbeef)
	frame, _ = frame_decode(frame_test_bytes("0000050504000000018000000282", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	push, pse := push_promise_payload_decode(frame)
	testing.expect(
		t,
		pse.kind == .None &&
		push.promised_stream_id == 2 &&
		push.end_headers &&
		bytes.alias(push.fragment, frame.payload),
	)
	frame, _ = frame_decode(frame_test_bytes("0000080601000000000001020304050607", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	ping, pie := ping_payload_decode(frame)
	frame.payload[0] = 0xff
	testing.expect(t, pie.kind == .None && ping.ack && ping.opaque[0] == 0 && ping.opaque[7] == 7)
	frame, _ = frame_decode(
		frame_test_bytes("00000a07ff0000000080000007ffffffffdead", buffer[:]),
		INITIAL_MAX_FRAME_SIZE,
	)
	goaway, ge := goaway_payload_decode(frame)
	testing.expect(
		t,
		ge.kind == .None &&
		goaway.last_stream_id == 7 &&
		u32(goaway.code) == 0xffffffff &&
		bytes.alias(goaway.debug, frame.payload),
	)
	frame, _ = frame_decode(frame_test_bytes("00000408ff00000000ffffffff", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	window, we := window_update_payload_decode(frame)
	testing.expect(t, we.kind == .None && window.increment == MAX_STREAM_ID)
	frame, _ = frame_decode(frame_test_bytes("0000020904000000018287", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	continuation, ce := continuation_payload_decode(frame)
	testing.expect(
		t,
		ce.kind == .None &&
		continuation.end_headers &&
		len(continuation.fragment) == 2 &&
		bytes.alias(continuation.fragment, frame.payload),
	)
	payload_test_settings(t)
}

@(private)
payload_test_settings :: proc(t: ^testing.T) {
	entries := [4]Setting {
		{.Header_Table_Size, 0},
		{.Max_Concurrent_Streams, 1},
		{Setting_ID(0xfafa), 0xffffffff},
		{.Max_Concurrent_Streams, 2},
	}

	buffer: [64]u8
	size, error := settings_frame_encode(buffer[:], entries[:])
	assert(error.kind == .None)
	frame, _ := frame_decode(buffer[:size], INITIAL_MAX_FRAME_SIZE)
	settings, se := settings_payload_decode(frame)
	testing.expect(
		t,
		se.kind == .None &&
		!settings.ack &&
		settings_count(settings) == 4 &&
		bytes.alias(settings.wire, frame.payload),
	)

	for expected, index in entries {
		actual, found := settings_at(settings, index)
		testing.expect(t, found && actual == expected)
	}

	_, negative := settings_at(settings, -1)
	_, beyond := settings_at(settings, 4)
	testing.expect(t, !negative && !beyond)
	testing.expect_value(t, settings_count({wire = []u8{0}}), 0)
	size, error = settings_frame_encode(buffer[:], nil, true)
	testing.expect(t, error.kind == .None && size == 9)
	frame, _ = frame_decode(buffer[:size], INITIAL_MAX_FRAME_SIZE)
	settings, se = settings_payload_decode(frame)
	testing.expect(t, se.kind == .None && settings.ack && settings_count(settings) == 0)
}

@(private)
payload_test_errors :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for sample in ([]struct {
			wire:  string,
			scope: Error_Scope,
			code:  Error_Code,
		} {
			{"00000100080000000101", .Connection, .Protocol_Error},
			// Padding that takes the room of the priority fields or of the
			// promised stream ID is PROTOCOL_ERROR (RFC 9113 6.2, 6.6); the
			// same frames too short even without padding are size errors.
			{"000006012800000001050000000000", .Connection, .Protocol_Error},
			{"0000050508000000010400000000", .Connection, .Protocol_Error},
			{"0000030128000000010000aa", .Connection, .Frame_Size_Error},
			{"00000305080000000100aaaa", .Connection, .Frame_Size_Error},
			{"00000405000000000100000000", .Connection, .Protocol_Error},
			{"00000408000000000080000000", .Connection, .Protocol_Error},
			{"00000408000000000700000000", .Stream, .Protocol_Error},
		}) {
		buffer: [32]u8
		_, result := frame_decode(frame_test_bytes(sample.wire, buffer[:]), INITIAL_MAX_FRAME_SIZE)
		testing.expect(
			t,
			result.error.kind == .Protocol_Violation &&
			result.error.scope == sample.scope &&
			result.error.code == sample.code &&
			result.consumed == 0,
		)
		if sample.scope == .Stream {
			testing.expect_value(t, result.error.stream_id, u32(7))
		}
	}

	bad := Frame_View {
		header = {kind = Frame_Type(255)},
	}

	_, a := data_payload_decode(bad)
	_, b := headers_payload_decode(bad)
	_, c := priority_payload_decode(bad)
	_, d := rst_stream_payload_decode(bad)
	_, e := settings_payload_decode(bad)
	_, f := push_promise_payload_decode(bad)
	_, g := ping_payload_decode(bad)
	_, h := goaway_payload_decode(bad)
	_, i := window_update_payload_decode(bad)
	_, j := continuation_payload_decode(bad)

	for error in ([10]Error{a, b, c, d, e, f, g, h, i, j}) {
		testing.expect(t, error.kind == .Invalid_Input && error.scope == .Local)
	}

	bad = {
		header = {kind = .Data, length = 1, stream_id = 1},
	}

	_, mismatch := data_payload_decode(bad)
	testing.expect(t, mismatch.kind == .Invalid_Input && mismatch.scope == .Local)

	for fault in 0 ..< 8 {
		output: [64]u8
		for &value in output {
			value = 0xa5
		}
		before := output
		error: Error

		switch fault {
		case 0:
			_, error = data_frame_encode(output[:], 0, {})
		case 1:
			_, error = priority_frame_encode(output[:], 1, {dependency = MAX_STREAM_ID + 1})
		case 2:
			_, error = headers_frame_encode(
				output[:],
				1,
				{priority = Priority_Payload{dependency = MAX_STREAM_ID + 1}},
			)
		case 3:
			_, error = push_promise_frame_encode(output[:], 1, {promised_stream_id = 0})
		case 4:
			_, error = goaway_frame_encode(output[:], {last_stream_id = MAX_STREAM_ID + 1})
		case 5:
			_, error = window_update_frame_encode(output[:], 0, {increment = 0})
		case 6:
			_, error = window_update_frame_encode(output[:], 1, {increment = MAX_STREAM_ID + 1})
		case 7:
			_, error = settings_frame_encode(output[:], []Setting{{.Enable_Push, 0}}, true)
		}

		testing.expect(t, error.kind == .Invalid_Input && error.scope == .Local)
		testing.expect_value(t, output, before)
	}
}

@(private)
payload_test_aliases :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for kind in ([5]Frame_Type{.Data, .Headers, .Push_Promise, .Goaway, .Continuation}) {
		for offset in ([3]int{0, 8, 9}) {
			buffer: [128]u8
			for &value in buffer {
				value = 0xa5
			}
			before := buffer
			_, error := payload_test_encode(kind, buffer[:], buffer[offset:offset + 2])
			testing.expect_value(t, error.kind, .Overlapping_Buffers)
			testing.expect_value(t, buffer, before)
		}

		// A source beyond the actual written range may share the same larger
		// caller buffer; spare destination capacity must not forbid it.
		buffer: [128]u8
		buffer[64], buffer[65] = 0x88, 0x87
		_, disjoint := payload_test_encode(kind, buffer[:], buffer[64:66])
		testing.expect_value(t, disjoint.kind, .None)
		testing.expect(t, buffer[64] == 0x88 && buffer[65] == 0x87)
	}

	// A SETTINGS entry's in-memory layout is not the six-byte wire layout;
	// detect full or partial source overlap before writing any header/entry.
	entries: [8]Setting
	entries[0] = {.Header_Table_Size, 4096}
	source := (cast([^]u8)raw_data(entries[:]))[:size_of(entries)]
	before := entries

	for offset in ([2]int{0, 4}) {
		_, error := settings_frame_encode(source[offset:], entries[:1])
		testing.expect_value(t, error.kind, .Overlapping_Buffers)
		testing.expect_value(t, entries, before)
	}
}

@(private)
payload_test_maximum :: proc(t: ^testing.T) {
	source := make([]u8, int(MAX_FRAME_SIZE) + 1)
	defer delete(source)
	output := make([]u8, FRAME_HEADER_SIZE + int(MAX_FRAME_SIZE))
	defer delete(output)
	source[0], source[int(MAX_FRAME_SIZE) - 1] = 0x61, 0x7a
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	_, oversized := data_frame_encode(output[:], 1, {data = source})
	testing.expect_value(t, oversized.kind, .Limit_Exceeded)
	testing.expect_value(t, output[0], u8(0))
	size, error := data_frame_encode(output[:], 1, {data = source[:int(MAX_FRAME_SIZE)], flow_bytes = 7})
	testing.expect(t, error.kind == .None && size == len(output))
	frame, decoded := frame_decode(output[:size], MAX_FRAME_SIZE)
	value, parsed := data_payload_decode(frame)
	testing.expect(t, decoded.error.kind == .None && parsed.kind == .None && value.flow_bytes == MAX_FRAME_SIZE)
	testing.expect(
		t,
		len(value.data) == int(MAX_FRAME_SIZE) && value.data[0] == 0x61 && value.data[len(value.data) - 1] == 0x7a,
	)
	before := output[0]
	_, padded_overflow := data_frame_encode(output[:], 1, {data = source[:int(MAX_FRAME_SIZE)], padding = u8(0)})
	testing.expect(t, padded_overflow.kind == .Limit_Exceeded && output[0] == before)
}
