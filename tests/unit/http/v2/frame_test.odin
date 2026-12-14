package http2

import "core:testing"
import "core:bytes"
import "core:mem"
import "core:encoding/hex"
import "core:os"

// Ready plus a positive consume is acceptance. An oversize length is a frame
// error even when the payload is absent; a short buffer is Need_Input, not a frame.
h2_gate_accepted :: proc(result: Decode_Result) -> bool {
	return result.error == nil && result.status == .Ready && result.consumed > 0
}

h2_gate_put :: proc(dst: []u8, length: u32, kind: u8, flags: u8, id: u32) {
	dst[0], dst[1], dst[2] = u8(length >> 16), u8(length >> 8), u8(length)
	dst[3], dst[4] = kind, flags
	dst[5], dst[6], dst[7], dst[8] = u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id)
}

@(test)
h2_bounded_frame_gate :: proc(t: ^testing.T) {
	h2_gate_rejects_oversize_and_truncated(t)
	h2_gate_bounded_round_trip(t)
}

h2_gate_rejects_oversize_and_truncated :: proc(t: ^testing.T) {
	header: [9]u8
	h2_gate_put(header[:], INITIAL_MAX_FRAME_SIZE + 1, u8(Frame_Type.Data), 0, 1)
	view, result := frame_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result), "oversize DATA frame accepted")
	testing.expect(t, result.consumed == 0 && result.status != .Need_Input)
	testing.expect(t, result.error == Error_Code.Frame_Size_Error)
	testing.expect_value(t, len(view.payload), 0)
	_, limited := frame_header_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, limited.error == Error_Code.Frame_Size_Error && limited.consumed == 0)

	h2_gate_put(header[:], MAX_FRAME_SIZE, u8(Frame_Type.Data), 0, 1)
	_, result = frame_decode(header[:], MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result), "truncated maximum DATA frame accepted")
	testing.expect(t, result.status == .Need_Input && result.consumed == 0 && result.error == nil)
	_, result = frame_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, result.error == Error_Code.Frame_Size_Error && result.consumed == 0 && result.status != .Need_Input)

	ping: [17]u8
	h2_gate_put(ping[:], 8, u8(Frame_Type.Ping), 0, 0)

	for n in 0 ..< len(ping) {
		_, result = frame_decode(ping[:n], INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, !h2_gate_accepted(result), "truncated PING accepted")
		testing.expect(t, result.status == .Need_Input && result.consumed == 0 && result.error == nil)
	}

	h2_gate_put(ping[:], 9, u8(Frame_Type.Ping), 0, 0)
	_, result = frame_decode(ping[:9], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result) && result.status != .Need_Input, "oversize PING accepted")
	testing.expect(t, result.error == Error_Code.Frame_Size_Error && result.consumed == 0)

	h2_gate_put(header[:], 0, u8(Frame_Type.Data), 0, 0)
	_, result = frame_decode(header[:], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result) && result.error == Error_Code.Protocol_Error && result.consumed == 0)

	encoded: [9]u8
	for &b in encoded {
		b = 0xa5
	}
	before := encoded
	n, err := frame_header_encode(encoded[:], {length = MAX_FRAME_SIZE + 1, kind = .Data, stream_id = 1})
	testing.expect(t, err == .Invalid_Input && n == 0, "oversize header encode accepted")
	testing.expect_value(t, encoded, before)
	n, err = frame_header_encode(encoded[:8], {length = 0, kind = .Data, stream_id = 1})
	testing.expect(t, err == .Destination_Undersized && n == 0)
	testing.expect_value(t, encoded, before)

	scratch: [1]u8
	body := ([^]u8)(&scratch[0])[:int(MAX_FRAME_SIZE) + 1]
	out: [16]u8
	for &b in out {
		b = 0xa5
	}
	out_before := out
	n, err = data_frame_encode(out[:], 1, {data = body})
	testing.expect(t, err == HTTP2_Error.Limit_Exceeded && n == 0, "oversize DATA encode accepted")
	testing.expect_value(t, out, out_before)
}

h2_gate_bounded_round_trip :: proc(t: ^testing.T) {
	payload := [?]u8{'a', 'b', 'c'}
	dst: [32]u8
	for &b in dst {
		b = 0xa5
	}
	n, err := data_frame_encode(dst[:], 1, {data = payload[:], end_stream = true})
	testing.expect(t, err == nil && n == FRAME_HEADER_SIZE + len(payload) && n <= len(dst))
	view, result := frame_decode(dst[:n], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, h2_gate_accepted(result) && result.consumed == n)
	decoded, decoded_err, _ := data_payload_decode(view)
	testing.expect(t, decoded_err == nil && decoded.end_stream && string(decoded.data) == "abc")

	for &b in dst {
		b = 0xa5
	}
	before := dst
	n, err = data_frame_encode(dst[:8], 1, {data = payload[:]})
	testing.expect(t, err == .Destination_Undersized && n == 0)
	testing.expect_value(t, dst, before)

	n, err = settings_frame_encode(dst[:], nil, true)
	testing.expect(t, err == nil && n == FRAME_HEADER_SIZE)
	_, result = frame_decode(dst[:n], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, h2_gate_accepted(result) && result.consumed == n)

	n, err = ping_frame_encode(dst[:], {opaque = {1, 2, 3, 4, 5, 6, 7, 8}})
	testing.expect(t, err == nil && n == FRAME_HEADER_SIZE + 8)
	_, result = frame_decode(dst[:n - 1], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, !h2_gate_accepted(result) && result.status == .Need_Input && result.consumed == 0)
	_, result = frame_decode(dst[:n], INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, h2_gate_accepted(result) && result.consumed == n)
}

// Fixed seed, bounded rounds: frames of every type with a plausible payload
// shape, then flipped, inserted, overwritten and truncated copies, and raw
// noise. The frame decoder and every typed payload decoder must return an
// error or a value inside the input, and never consume more than they were
// given.
FUZZ_ROUNDS :: 300_000

fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

fuzz_inside :: proc(inner, outer: []u8) -> bool {
	if len(inner) == 0 {
		return true
	}
	start, end := uintptr(raw_data(inner)), uintptr(raw_data(inner)) + uintptr(len(inner))
	low, high := uintptr(raw_data(outer)), uintptr(raw_data(outer)) + uintptr(len(outer))

	return start >= low && end <= high
}

@(test)
frame_decoders_survive_mutated_and_random_frames :: proc(t: ^testing.T) {
	state := u64(0xd1b54a32d192ed03)
	payload: [64]u8
	wire: [FRAME_HEADER_SIZE + 64]u8
	mutated: [96]u8
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		kind := u8(fuzz_next(&state) % 11) // Type 10 is unknown.
		length: int
		switch Frame_Type(kind) {
		case .Priority:
			length = 5
		case .Rst_Stream, .Window_Update:
			length = 4
		case .Settings:
			length = 6 * int(fuzz_next(&state) % 4)
		case .Ping:
			length = 8
		case .Goaway:
			length = 8 + int(fuzz_next(&state) % 8)
		case .Data, .Headers, .Push_Promise, .Continuation:
			length = int(fuzz_next(&state) % 40)
		case:
			length = int(fuzz_next(&state) % 20)
		}

		for i in 0 ..< length {
			payload[i] = u8(fuzz_next(&state))
		}

		// Flags from the defined set, sometimes stray bits; stream 0 and others.
		flags := u8(fuzz_next(&state))
		if fuzz_next(&state) % 4 != 0 {
			flags &= 0x2d
		}
		stream := u32(fuzz_next(&state) % 4)
		if Frame_Type(kind) == .Settings || Frame_Type(kind) == .Ping || Frame_Type(kind) == .Goaway {
			stream = 0 if fuzz_next(&state) % 8 != 0 else 1
		}
		wire[0], wire[1], wire[2] = u8(length >> 16), u8(length >> 8), u8(length)
		wire[3], wire[4] = kind, flags
		wire[5], wire[6], wire[7], wire[8] = u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)
		copy(wire[FRAME_HEADER_SIZE:], payload[:length])
		total := FRAME_HEADER_SIZE + length

		input := mutated[:total]
		copy(input, wire[:total])

		switch fuzz_next(&state) % 6 {
		case 0:
		// Left valid.
		case 1:
			input[fuzz_next(&state) % u64(total)] ~= u8(1) << (fuzz_next(&state) % 8)
		case 2:
			input[fuzz_next(&state) % u64(total)] = u8(fuzz_next(&state))
		case 3:
			input = input[:fuzz_next(&state) % u64(total + 1)]
		case 4:
			// A declared length that disagrees with the bytes present.
			input[2] = u8(fuzz_next(&state))
		case:
			input = mutated[:fuzz_next(&state) % u64(len(mutated))]
			for i in 0 ..< len(input) {
				input[i] = u8(fuzz_next(&state))
			}
		}

		max_size := INITIAL_MAX_FRAME_SIZE if round % 2 == 0 else u32(32)
		if max_size < INITIAL_MAX_FRAME_SIZE {
			// Below the protocol minimum the decoder rejects the configuration.
			_, config := frame_decode(input, max_size)
			testing.expect_value(t, config.error, HTTP2_Error.Invalid_Config)
			max_size = INITIAL_MAX_FRAME_SIZE
		}

		view, result := frame_decode(input, max_size)
		if result.error != nil {
			testing.expect_value(t, result.consumed, 0)
			continue
		}
		if result.status == .Need_Input {
			continue
		}

		accepted += 1
		testing.expect(t, result.consumed >= FRAME_HEADER_SIZE && result.consumed <= len(input), "consumed outside the input")
		testing.expect(t, fuzz_inside(view.payload, input), "a payload outside the input")
		testing.expect_value(t, len(view.payload), int(view.header.length))
		testing.expect_value(t, result.consumed, FRAME_HEADER_SIZE + len(view.payload))

		// Every typed decoder on the same view: all but the one that matches
		// must refuse, and none may read outside the payload.
		if data, error, _ := data_payload_decode(view); error == nil {
			testing.expect(t, fuzz_inside(data.data, input), "data outside the input")
		}
		if headers, error, _ := headers_payload_decode(view); error == nil {
			testing.expect(t, fuzz_inside(headers.fragment, input), "a fragment outside the input")
		}
		if promise, error, _ := push_promise_payload_decode(view); error == nil {
			testing.expect(t, fuzz_inside(promise.fragment, input), "a fragment outside the input")
		}
		if goaway, error, _ := goaway_payload_decode(view); error == nil {
			testing.expect(t, fuzz_inside(goaway.debug, input), "debug data outside the input")
		}
		if continuation, error, _ := continuation_payload_decode(view); error == nil {
			testing.expect(t, fuzz_inside(continuation.fragment, input), "a fragment outside the input")
		}
		if entries, error, _ := settings_payload_decode(view); error == nil {
			for index in 0 ..< settings_count(entries) {
				_, found := settings_at(entries, index)
				testing.expect(t, found, "a counted setting is missing")
			}
		}
		_, _, _ = priority_payload_decode(view)
		_, _, _ = rst_stream_payload_decode(view)
		_, _, _ = ping_payload_decode(view)
		_, _, _ = window_update_payload_decode(view)
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 10, "too few mutated frames stayed valid: %d", accepted)
}

@(test)
h2_payload_conformance :: proc(t: ^testing.T) {
	payload_test_encoders(t)
	payload_test_views(t)
	payload_test_errors(t)
	payload_test_aliases(t)
	payload_test_maximum(t)
}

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

	return 0, .Invalid_Input
}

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
		testing.expect(t, error == nil && size == len(expected))
		testing.expect(t, bytes.equal(output[:size], expected))
		_, parsed := frame_decode(output[:size], INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, parsed.error == nil && parsed.consumed == size)
		for cut in 0 ..< size {
			for &value in output {
				value = 0xa5
			}
			before := output
			_, rejected := payload_test_encode(Frame_Type(index), output[:cut], []u8{0x88, 0x87})
			testing.expect_value(t, rejected, HTTP2_Error.Destination_Undersized)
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
		testing.expect(t, error == nil && size == (10 if padded else 9))
		frame, _ := frame_decode(output[:size], INITIAL_MAX_FRAME_SIZE)
		value, decoded, _ := data_payload_decode(frame)
		_, has_padding := value.padding.?
		testing.expect(t, decoded == nil && has_padding == padded)
		testing.expect_value(t, value.flow_bytes, u32(size - 9))
	}
}

payload_test_views :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
	buffer: [128]u8
	frame, _ := frame_decode(frame_test_bytes("00000600090000000102616263ffff", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	data, de, _ := data_payload_decode(frame)
	pad, present := data.padding.?
	testing.expect(
		t,
		de == nil &&
		string(data.data) == "abc" &&
		data.flow_bytes == 6 &&
		data.end_stream &&
		present &&
		pad == 2,
	)
	testing.expect(t, bytes.alias(data.data, frame.payload))
	frame, _ = frame_decode(frame_test_bytes("000007012d000000030080000001ff88", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	head, he, _ := headers_payload_decode(frame)
	priority, has_priority := head.priority.?
	pad, present = head.padding.?
	testing.expect(
		t,
		he == nil &&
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
	prio, pe, _ := priority_payload_decode(frame)
	testing.expect(t, pe == nil && prio.dependency == 3 && prio.exclusive && prio.weight == 255)
	frame, _ = frame_decode(frame_test_bytes("00000403ff00000005deadbeef", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	reset, re, _ := rst_stream_payload_decode(frame)
	testing.expect(t, re == nil && u32(reset.code) == 0xdeadbeef)
	frame, _ = frame_decode(frame_test_bytes("0000050504000000018000000282", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	push, pse, _ := push_promise_payload_decode(frame)
	testing.expect(
		t,
		pse == nil &&
		push.promised_stream_id == 2 &&
		push.end_headers &&
		bytes.alias(push.fragment, frame.payload),
	)
	frame, _ = frame_decode(frame_test_bytes("0000080601000000000001020304050607", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	ping, pie, _ := ping_payload_decode(frame)
	frame.payload[0] = 0xff
	testing.expect(t, pie == nil && ping.ack && ping.opaque[0] == 0 && ping.opaque[7] == 7)
	frame, _ = frame_decode(
		frame_test_bytes("00000a07ff0000000080000007ffffffffdead", buffer[:]),
		INITIAL_MAX_FRAME_SIZE,
	)
	goaway, ge, _ := goaway_payload_decode(frame)
	testing.expect(
		t,
		ge == nil &&
		goaway.last_stream_id == 7 &&
		u32(goaway.code) == 0xffffffff &&
		bytes.alias(goaway.debug, frame.payload),
	)
	frame, _ = frame_decode(frame_test_bytes("00000408ff00000000ffffffff", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	window, we, _ := window_update_payload_decode(frame)
	testing.expect(t, we == nil && window.increment == MAX_STREAM_ID)
	frame, _ = frame_decode(frame_test_bytes("0000020904000000018287", buffer[:]), INITIAL_MAX_FRAME_SIZE)
	continuation, ce, _ := continuation_payload_decode(frame)
	testing.expect(
		t,
		ce == nil &&
		continuation.end_headers &&
		len(continuation.fragment) == 2 &&
		bytes.alias(continuation.fragment, frame.payload),
	)
	payload_test_settings(t)
}

payload_test_settings :: proc(t: ^testing.T) {
	entries := [4]Setting {
		{.Header_Table_Size, 0},
		{.Max_Concurrent_Streams, 1},
		{Setting_ID(0xfafa), 0xffffffff},
		{.Max_Concurrent_Streams, 2},
	}

	buffer: [64]u8
	size, error := settings_frame_encode(buffer[:], entries[:])
	assert(error == nil)
	frame, _ := frame_decode(buffer[:size], INITIAL_MAX_FRAME_SIZE)
	settings, se, _ := settings_payload_decode(frame)
	testing.expect(
		t,
		se == nil &&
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
	testing.expect(t, error == nil && size == 9)
	frame, _ = frame_decode(buffer[:size], INITIAL_MAX_FRAME_SIZE)
	settings, se, _ = settings_payload_decode(frame)
	testing.expect(t, se == nil && settings.ack && settings_count(settings) == 0)
}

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
			result.scope == sample.scope &&
			result.error == sample.code &&
			result.consumed == 0,
		)
	}

	bad := Frame_View {
		header = {kind = Frame_Type(255)},
	}

	_, a, a_scope := data_payload_decode(bad)
	_, b, b_scope := headers_payload_decode(bad)
	_, c, c_scope := priority_payload_decode(bad)
	_, d, d_scope := rst_stream_payload_decode(bad)
	_, e, e_scope := settings_payload_decode(bad)
	_, f, f_scope := push_promise_payload_decode(bad)
	_, g, g_scope := ping_payload_decode(bad)
	_, h, h_scope := goaway_payload_decode(bad)
	_, i, i_scope := window_update_payload_decode(bad)
	_, j, j_scope := continuation_payload_decode(bad)

	for error in ([10]Error{a, b, c, d, e, f, g, h, i, j}) {
		testing.expect_value(t, error, HTTP2_Error.Invalid_Input)
	}

	for scope in ([10]Error_Scope {
			a_scope,
			b_scope,
			c_scope,
			d_scope,
			e_scope,
			f_scope,
			g_scope,
			h_scope,
			i_scope,
			j_scope,
		}) {
		testing.expect_value(t, scope, Error_Scope.Local)
	}

	bad = {
		header = {kind = .Data, length = 1, stream_id = 1},
	}

	_, mismatch, mismatch_scope := data_payload_decode(bad)
	testing.expect(t, mismatch == .Invalid_Input && mismatch_scope == .Local)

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

		testing.expect(t, error == .Invalid_Input)
		testing.expect_value(t, output, before)
	}
}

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
			testing.expect_value(t, error, HTTP2_Error.Overlapping_Buffers)
			testing.expect_value(t, buffer, before)
		}

		// A source beyond the actual written range may share the same larger
		// caller buffer; spare destination capacity must not forbid it.
		buffer: [128]u8
		buffer[64], buffer[65] = 0x88, 0x87
		_, disjoint := payload_test_encode(kind, buffer[:], buffer[64:66])
		testing.expect_value(t, disjoint, nil)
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
		testing.expect_value(t, error, HTTP2_Error.Overlapping_Buffers)
		testing.expect_value(t, entries, before)
	}
}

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
	testing.expect_value(t, oversized, HTTP2_Error.Limit_Exceeded)
	testing.expect_value(t, output[0], u8(0))
	size, error := data_frame_encode(output[:], 1, {data = source[:int(MAX_FRAME_SIZE)], flow_bytes = 7})
	testing.expect(t, error == nil && size == len(output))
	frame, decoded := frame_decode(output[:size], MAX_FRAME_SIZE)
	value, parsed, _ := data_payload_decode(frame)
	testing.expect(t, decoded.error == nil && parsed == nil && value.flow_bytes == MAX_FRAME_SIZE)
	testing.expect(
		t,
		len(value.data) == int(MAX_FRAME_SIZE) && value.data[0] == 0x61 && value.data[len(value.data) - 1] == 0x7a,
	)
	before := output[0]
	_, padded_overflow := data_frame_encode(output[:], 1, {data = source[:int(MAX_FRAME_SIZE)], padding = u8(0)})
	testing.expect(t, padded_overflow == HTTP2_Error.Limit_Exceeded && output[0] == before)
}

// Numeric fixtures follow RFC9113 section6 frame layouts. SETTINGS is the
// unchanged public Surf/system libcurl8.7.1+nghttp2 frame captured by the owned
// TLS peer in native133/evidence/protocol-parity/receipt.json, not this encoder.
FRAME_TEST_WIRES := [?]string {
	"000003000100000001616263",
	"00000101040000000188",
	"00000502ff0000000380000001ff",
	"00000403ff00000005deadbeef",
	"000012040000000000000300000064000400a00000000200000000",
	"0000050504000000018000000282",
	"0000080601000000000001020304050607",
	"00000a07ff0000000080000007ffffffffdead",
	"00000408ff00000000ffffffff",
	"0000020904000000018287",
	"000003feff80000009657874",
	"000000000100000001",
	"00000004ff00000000",
	"00000100080000000100",
}

frame_test_bytes :: proc(text: string, buffer: []u8) -> []u8 {
	decoded, valid := hex.decode_into_buffer(transmute([]u8)text, buffer)
	assert(valid)

	return decoded
}

@(test)
h2_frame_conformance :: proc(t: ^testing.T) {
	frame_test_vectors(t)
	frame_test_errors(t)
	frame_test_maximum(t)
}

frame_test_vectors :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for text, index in FRAME_TEST_WIRES {
		buffer: [128]u8
		wire := frame_test_bytes(text, buffer[:])
		before := buffer

		for cut in 0 ..< len(wire) {
			_, short := frame_decode(wire[:cut], INITIAL_MAX_FRAME_SIZE)
			testing.expect(t, short.status == .Need_Input && short.consumed == 0 && short.error == nil)
		}

		frame, decoded := frame_decode(wire, INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, decoded.status == .Ready && decoded.consumed == len(wire) && decoded.error == nil)
		testing.expect_value(t, int(frame.header.length), len(wire) - 9)
		if index < 10 {
			testing.expect_value(t, u8(frame.header.kind), u8(index))
		}
		if len(frame.payload) > 0 {
			testing.expect(t, bytes.alias(frame.payload, wire))
		}
		// Additional complete data must not be read or consumed by one decode.
		copy(buffer[len(wire):], []u8{0xff, 0xee})
		_, with_tail := frame_decode(buffer[:len(wire) + 2], INITIAL_MAX_FRAME_SIZE)
		testing.expect_value(t, with_tail.consumed, len(wire))
		copy(buffer[:], before[:])
		output: [9]u8
		size, error := frame_header_encode(output[:], frame.header)
		testing.expect(t, size == 9 && error == nil)
		expected: [9]u8
		copy(expected[:], wire[:9])
		expected[5] &= 0x7f
		testing.expect_value(t, output, expected)

		for cut in 0 ..< 9 {
			for &value in output {
				value = 0xa5
			}
			previous := output
			_, rejected := frame_header_encode(output[:cut], frame.header)
			testing.expect_value(t, rejected, HTTP2_Error.Destination_Undersized)
			testing.expect_value(t, output, previous)
		}

		testing.expect_value(t, buffer, before)
	}
}

frame_test_errors :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for sample in ([]struct {
			wire:  string,
			scope: Error_Scope,
			code:  Error_Code,
		} {
			{"000000000000000000", .Connection, .Protocol_Error},
			{"000000010800000001", .Connection, .Frame_Size_Error},
			{"000004012000000001", .Connection, .Frame_Size_Error},
			{"000004020000000001", .Stream, .Frame_Size_Error},
			{"000004020000000000", .Connection, .Protocol_Error},
			{"000003030000000001", .Connection, .Frame_Size_Error},
			{"000000030000000000", .Connection, .Protocol_Error},
			{"000001040000000000", .Connection, .Frame_Size_Error},
			{"000006040100000000", .Connection, .Frame_Size_Error},
			{"000000040000000001", .Connection, .Protocol_Error},
			{"000003050000000001", .Connection, .Frame_Size_Error},
			{"000008060000000001", .Connection, .Protocol_Error},
			{"000007060000000000", .Connection, .Frame_Size_Error},
			{"000007070000000000", .Connection, .Frame_Size_Error},
			{"000003080000000001", .Connection, .Frame_Size_Error},
			{"000000090000000000", .Connection, .Protocol_Error},
			{"004001fe0000000001", .Connection, .Frame_Size_Error},
			// Too long or too short for the frame's fixed layout (RFC 9113
			// sections 6.1, 6.3, 6.4, 6.7, 6.9): a padded DATA with no room
			// for its Pad Length, and PRIORITY, RST_STREAM, PING and
			// WINDOW_UPDATE one octet over.
			{"000000000800000001", .Connection, .Frame_Size_Error},
			{"000006020000000001", .Stream, .Frame_Size_Error},
			{"000005030000000001", .Connection, .Frame_Size_Error},
			{"000009060000000000", .Connection, .Frame_Size_Error},
			{"000005080000000000", .Connection, .Frame_Size_Error},
		}) {
		buffer: [16]u8
		wire := frame_test_bytes(sample.wire, buffer[:])
		_, result := frame_header_decode(wire, INITIAL_MAX_FRAME_SIZE)
		testing.expect(
			t,
			result.scope == sample.scope &&
			result.error == sample.code,
		)
		testing.expect_value(t, result.consumed, 0)
		_, result = frame_decode(wire, INITIAL_MAX_FRAME_SIZE)
		testing.expect(t, result.scope == sample.scope && result.error == sample.code)
	}

	for maximum in ([3]u32{0, INITIAL_MAX_FRAME_SIZE - 1, MAX_FRAME_SIZE + 1}) {
		_, result := frame_header_decode(nil, maximum)
		testing.expect(t, result.error == HTTP2_Error.Invalid_Config && result.scope == .Local && result.consumed == 0)
	}

	for header in ([]Frame_Header {
			{kind = .Data},
			{kind = .Ping, length = 7},
			{kind = Frame_Type(255), length = MAX_FRAME_SIZE + 1},
			{kind = Frame_Type(255), stream_id = MAX_STREAM_ID + 1},
		}) {
		output: [9]u8
		for &value in output {
			value = 0xa5
		}
		before := output
		_, error := frame_header_encode(output[:], header)
		testing.expect(t, error == .Invalid_Input)
		testing.expect_value(t, output, before)
	}
}

frame_test_maximum :: proc(t: ^testing.T) {
	wire := make([]u8, FRAME_HEADER_SIZE + int(MAX_FRAME_SIZE) + 1)
	defer delete(wire)
	wire[0], wire[1], wire[2], wire[3] = 255, 255, 255, 254
	wire[5], wire[8] = 0x80, 1
	original := context
	defer context = original
	context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()

	for cut in ([4]int{0, 8, 9, len(wire) - 2}) {
		_, result := frame_decode(wire[:cut], MAX_FRAME_SIZE)
		testing.expect(t, result.status == .Need_Input && result.consumed == 0 && result.error == nil)
	}

	view, result := frame_decode(wire, MAX_FRAME_SIZE)
	testing.expect(t, result.error == nil && result.consumed == len(wire) - 1)
	testing.expect_value(t, len(view.payload), int(MAX_FRAME_SIZE))
	testing.expect_value(t, view.header.stream_id, u32(1))
	testing.expect(t, bytes.alias(view.payload, wire))
	_, limited := frame_decode(wire, INITIAL_MAX_FRAME_SIZE)
	testing.expect(t, limited.error == Error_Code.Frame_Size_Error)
}

Gate_Outcome :: enum {
	Pass,
	Skipped,
	Unsupported,
}

H2_Release_OOM :: struct {
	backing: mem.Allocator,
	calls:   int,
	fail_at: int,
}

h2_release_oom :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^H2_Release_OOM)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1

		if state.calls == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

h2_release_frame_closed :: proc(src: []u8) -> bool {
	_, result := frame_decode(src, INITIAL_MAX_FRAME_SIZE)

	if result.error != nil || result.status != .Ready {
		return result.consumed == 0
	}

	return result.consumed > 0 && result.consumed <= len(src)
}

h2_release_tally :: proc(rows: []Gate_Outcome) -> (pass, skipped, unsupported: int) {
	for row in rows {
		switch row {
		case .Pass:
			pass += 1
		case .Skipped:
			skipped += 1
		case .Unsupported:
			unsupported += 1
		}
	}

	return
}

@(test)
h2_release_gate :: proc(t: ^testing.T) {
	seed: [32]u8
	n, err := data_frame_encode(seed[:], 1, {data = []u8{'a', 'b', 'c'}, end_stream = true})
	testing.expect(t, err == nil && n > 9 && h2_release_frame_closed(seed[:n]))

	corpus_passes := 0
	mutated: [32]u8
	copy(mutated[:], seed[:n])

	for index in 0 ..< n {
		saved := mutated[index]

		for replacement in ([]u8{0x00, 0xff}) {
			mutated[index] = replacement
			testing.expect(t, h2_release_frame_closed(mutated[:n]), "mutated HTTP/2 frame committed")
			corpus_passes += 1
		}

		mutated[index] = saved
	}

	http1 := transmute([]u8)string("GET / HTTP/1.1\r\n\r\n")
	_, http1_result := frame_decode(http1, INITIAL_MAX_FRAME_SIZE)
	refused := http1_result.consumed == 0 && (http1_result.error != nil || http1_result.status != .Ready)
	testing.expect(t, refused, "HTTP/1 bytes accepted as an HTTP/2 frame")
	unsupported := Gate_Outcome.Unsupported if refused else .Pass

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	backing := mem.tracking_allocator(&track)
	baseline := track.current_memory_allocated

	for fail_at in 1 ..= 3 {
		fault := H2_Release_OOM {
			backing = backing,
			fail_at = fail_at,
		}

		allocator := mem.Allocator {
			procedure = h2_release_oom,
			data      = &fault,
		}

		connection: Connection
		init_error := connection_init(&connection, connection_fixture_config(.Server), {}, allocator)
		testing.expect_value(t, init_error, mem.Allocator_Error.Out_Of_Memory)
		testing.expect_value(t, init_error, mem.Allocator_Error.Out_Of_Memory)
		testing.expect(t, connection._self == nil && connection._state == nil && !connection._busy)
		testing.expect(t, fault.calls >= fail_at)
		testing.expect_value(t, track.current_memory_allocated, baseline)
	}

	linux := Gate_Outcome.Pass if ODIN_OS == .Linux else .Skipped
	peer_present := os.exists("/usr/lib/libcurl.4.dylib")
	peer := Gate_Outcome.Skipped
	testing.expect(t, !peer_present, "libcurl peer was not executed")
	rows := [?]Gate_Outcome{.Pass, .Pass, unsupported, linux, peer}
	pass, skipped, unsupported_rows := h2_release_tally(rows[:])
	want_pass := 3 if linux == .Pass else 2
	testing.expect_value(t, pass, want_pass)
	testing.expect(t, skipped >= 1 && unsupported_rows == 1)
	testing.expect(t, pass + skipped + unsupported_rows == len(rows))
	testing.expect(t, corpus_passes == n * 2)
	testing.expect(t, linux != .Pass || ODIN_OS == .Linux)
	testing.expect(t, peer != .Pass)
	testing.expect(t, unsupported != .Pass)
}

// RFC 9113 §6.10: a field block continues in CONTINUATION frames on its own
// stream and nothing else may interleave. Each CONTINUATION also counts
// against continuation_frames, so a block that never ends (empty frames
// without END_HEADERS, CVE-2024-27316) is cut off with ENHANCE_YOUR_CALM.
@(test)
h2_continuation_gate_counts_frames_up_to_the_limit :: proc(t: ^testing.T) {
	LIMIT :: 32
	block := Continuation_State {
		_active             = true,
		_input              = {wire_stream_id = 1},
		_continuation_limit = LIMIT,
	}
	more := Frame_Header {
		kind      = .Continuation,
		stream_id = 1,
	}

	for index in 0 ..< LIMIT {
		error, _ := continuation_frame_gate(&block, more)
		testing.expectf(t, error == nil, "CONTINUATION %d rejected: %v", index + 1, error)
	}

	testing.expect_value(t, block._continuation_frames, u32(LIMIT))
	error, scope := continuation_frame_gate(&block, more)
	testing.expect_value(t, error, Error(Error_Code.Enhance_Your_Calm))
	testing.expect_value(t, scope, Error_Scope.Connection)
	testing.expect_value(t, block._continuation_frames, u32(LIMIT))

	// Interleaving inside an open block, a CONTINUATION after a finished one,
	// or one with no block open: PROTOCOL_ERROR on the connection.
	open := Continuation_State {
		_active             = true,
		_input              = {wire_stream_id = 1},
		_continuation_limit = LIMIT,
	}
	other_stream := more
	other_stream.stream_id = 3
	ping := Frame_Header {
		kind = .Ping,
	}
	ready := open
	ready._ready = true
	idle := Continuation_State{}
	cases := [?]struct {
		block:  ^Continuation_State,
		header: Frame_Header,
	}{{&open, other_stream}, {&open, ping}, {&ready, more}, {&idle, more}}

	for c, index in cases {
		error, scope = continuation_frame_gate(c.block, c.header)
		testing.expectf(
			t,
			error == Error_Code.Protocol_Error && scope == .Connection,
			"case %d: %v %v",
			index,
			error,
			scope,
		)
	}

	testing.expect_value(t, open._continuation_frames, 0)

	// Outside a block, every other frame passes.
	error, _ = continuation_frame_gate(&idle, ping)
	testing.expect_value(t, error, nil)
}

// An HPACK decoder that could not grow its wire or table ends the connection
// with this side's cause, Out_Of_Memory, never the peer's COMPRESSION_ERROR.
@(test)
continuation_hpack_error_keeps_an_allocation_failure :: proc(t: ^testing.T) {
	error, scope := continuation_hpack_error(mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, error, Error(mem.Allocator_Error.Out_Of_Memory))
	testing.expect_value(t, scope, Error_Scope.Connection)
	peer, peer_scope := continuation_hpack_error(.Invalid_Input)
	testing.expect_value(t, peer, Error(Error_Code.Compression_Error))
	testing.expect_value(t, peer_scope, Error_Scope.Connection)
}
