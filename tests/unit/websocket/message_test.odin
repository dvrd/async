package websocket

import rt "base:runtime"
import "core:mem"
import "core:testing"

@(private)
Websocket_Release_OOM :: struct {
	backing: mem.Allocator,
	calls:   int,
	fail_at: int,
}

@(private)
websocket_release_oom :: proc(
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
	state := cast(^Websocket_Release_OOM)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize {
		state.calls += 1

		if state.calls == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

@(private)
websocket_release_header_closed :: proc(src: []u8, masked: bool) -> bool {
	_, consumed, error := frame_header_decode(src, masked)

	if error != .None {
		return consumed == 0
	}

	return consumed > 0 && consumed <= len(src)
}

@(test)
websocket_release_gate :: proc(t: ^testing.T) {
	seed: [32]u8
	mask := [4]u8{1, 2, 3, 4}
	n, err := frame_encode(seed[:], true, .Text, []u8{'h', 'i'}, mask, true)
	testing.expect(t, err == .None && n > 2 && websocket_release_header_closed(seed[:n], true))

	corpus_passes := 0
	mutated: [32]u8
	copy(mutated[:], seed[:n])

	for index in 0 ..< n {
		saved := mutated[index]

		for replacement in ([]u8{0x00, 0xff}) {
			mutated[index] = replacement
			testing.expect(t, websocket_release_header_closed(mutated[:n], true), "mutated frame committed")
			corpus_passes += 1
		}

		mutated[index] = saved
	}

	_, consumed, rsv := frame_header_decode([]u8{0x91, 0x00}, false)
	testing.expect(t, rsv == .RSV_Unsupported && consumed == 0, "RSV frame accepted")

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	backing := mem.tracking_allocator(&track)
	baseline := track.current_memory_allocated
	fault := Websocket_Release_OOM {
		backing = backing,
		fail_at = 1,
	}

	allocator := mem.Allocator {
		procedure = websocket_release_oom,
		data      = &fault,
	}

	message: Message_State
	header := Frame_Header {
		fin            = true,
		opcode         = .Text,
		payload_length = 4,
	}

	previous := context.allocator
	context.allocator = allocator
	prepared, prepare_error := message_prepare(&message, header, 16, allocator)
	context.allocator = previous
	testing.expect(t, prepared == nil)
	testing.expect_value(t, prepare_error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, fault.calls >= 1)
	message_release(&message)
	testing.expect_value(t, track.current_memory_allocated, baseline)

	healthy: Message_State
	prepared, prepare_error = message_prepare(&healthy, header, 16, backing)
	testing.expect(t, prepare_error == nil && len(prepared) == 4)
	copy(prepared, []u8{'p', 'i', 'n', 'g'})
	testing.expect_value(t, message_finish(&healthy, true), nil)
	delivered: [4]u8
	opcode, count, deliver_error := message_deliver(&healthy, delivered[:])
	testing.expect(t, deliver_error == nil && opcode == .Text && count == 4 && string(delivered[:]) == "ping")
	message_release(&healthy)
	testing.expect_value(t, track.current_memory_allocated, baseline)
	testing.expect_value(t, len(track.bad_free_array), 0)

	testing.expect(t, corpus_passes == n * 2)
}

@(test)
message_prepare_reserves_geometrically :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	backing := mem.tracking_allocator(&track)
	baseline := track.current_memory_allocated
	initial_allocations := track.total_allocation_count

	state: Message_State
	for i in 0 ..< 20 {
		fin := i == 19
		opcode := Opcode.Binary if i == 0 else .Continuation
		header := Frame_Header {
			fin            = fin,
			opcode         = opcode,
			payload_length = 1,
		}
		prepared, err := message_prepare(&state, header, 64, backing)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, len(prepared), 1)
		copy(prepared, []u8{u8(i)})
		testing.expect_value(t, message_finish(&state, fin), nil)
	}

	out: [20]u8
	_, count, err := message_deliver(&state, out[:])
	testing.expect_value(t, err, nil)
	testing.expect_value(t, count, len(out))
	for value, i in out {
		testing.expect_value(t, value, u8(i))
	}

	allocations := track.total_allocation_count - initial_allocations
	testing.expect(t, allocations > 0 && allocations < 20)
	message_release(&state)
	testing.expect_value(t, track.current_memory_allocated, baseline)
	testing.expect_value(t, len(track.bad_free_array), 0)
}

@(test)
message_fragment_reassembly :: proc(t: ^testing.T) {
	{
		state: Message_State
		defer message_release(&state)
		prepared, err := message_prepare(&state, {opcode = .Continuation, payload_length = 1}, 16)
		testing.expect_value(t, err, .Unexpected_Continuation)
		testing.expect(t, prepared == nil)

		prepared, err = message_prepare(&state, {opcode = .Text, payload_length = 3}, 16)
		testing.expect_value(t, err, nil)
		copy(prepared, "hel")
		testing.expect_value(t, message_finish(&state, false), nil)

		_, err = message_prepare(&state, {fin = true, opcode = .Text, payload_length = 2}, 16)
		testing.expect_value(t, err, .Interrupted_Message)
		testing.expect_value(t, len(state.message), 3)

		_, err = message_prepare(&state, {fin = true, opcode = .Ping, payload_length = 1}, 16)
		testing.expect_value(t, err, .Invalid_Message_Type)
		testing.expect_value(t, len(state.message), 3)
	}

	cases := [?]struct {
		first, last: []u8,
		expected: string,
	} {
		{{'h', 'e', 'l'}, {'l', 'o'}, "hello"},
		{{0xc3}, {0xa9}, "é"},
	}
	for row in cases {
		state: Message_State
		defer message_release(&state)
		first := Frame_Header{opcode = .Text, payload_length = u64(len(row.first))}
		prepared, err := message_prepare(&state, first, 16)
		testing.expect_value(t, err, nil)
		copy(prepared, row.first)
		testing.expect_value(t, message_finish(&state, false), nil)

		last := Frame_Header{fin = true, opcode = .Continuation, payload_length = u64(len(row.last))}
		prepared, err = message_prepare(&state, last, 16)
		testing.expect_value(t, err, nil)
		copy(prepared, row.last)
		err = message_finish(&state, true)
		testing.expect_value(t, err, nil)
		testing.expect(t, state.message_ready)
		if !state.message_ready {
			continue
		}

		delivered: [8]u8
		opcode, count, deliver_err := message_deliver(&state, delivered[:])
		testing.expect_value(t, deliver_err, nil)
		testing.expect_value(t, opcode, .Text)
		testing.expect_value(t, count, len(row.expected))
		testing.expect_value(t, string(delivered[:len(row.expected)]), row.expected)
		testing.expect(t, !state.message_ready)
	}

	testing.expect_value(t, message_validate(.Binary, []u8{0xff}, 4), nil)
	testing.expect_value(t, message_validate(.Text, []u8{0xff}, 4), .Invalid_UTF8)
}

@(test)
message_finish_drops_bad_utf8 :: proc(t: ^testing.T) {
	state: Message_State
	defer message_release(&state)

	prepared, err := message_prepare(&state, {fin = false, opcode = .Text, payload_length = 1}, 8)
	testing.expect_value(t, err, nil)
	copy(prepared, []u8{0x61})
	testing.expect_value(t, message_finish(&state, false), nil)
	testing.expect(t, state.fragmented)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Continuation, payload_length = 1}, 8)
	testing.expect_value(t, err, nil)
	copy(prepared, []u8{0xff})
	testing.expect_value(t, message_finish(&state, true), .Invalid_UTF8)
	testing.expect(t, !state.message_ready)
	testing.expect(t, !state.fragmented)
	testing.expect_value(t, len(state.message), 0)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Binary, payload_length = 2}, 8)
	testing.expect_value(t, err, nil)
	copy(prepared, "ok")
	testing.expect_value(t, message_finish(&state, true), nil)
	out: [8]u8
	opcode, count, deliver_err := message_deliver(&state, out[:])
	testing.expect_value(t, deliver_err, nil)
	testing.expect_value(t, opcode, .Binary)
	testing.expect_value(t, count, 2)
	testing.expect_value(t, string(out[:2]), "ok")

	message_release(&state)
	prepared, err = message_prepare(&state, {fin = true, opcode = .Text, payload_length = 1}, 8)
	testing.expect_value(t, err, nil)
	copy(prepared, []u8{0xff})
	testing.expect_value(t, message_finish(&state, true), .Invalid_UTF8)
	testing.expect_value(t, len(state.message), 0)
	testing.expect(t, !state.fragmented)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Text, payload_length = 2}, 8)
	testing.expect_value(t, err, nil)
	copy(prepared, "ok")
	testing.expect_value(t, message_finish(&state, true), nil)
	text_out: [8]u8
	opcode, count, deliver_err = message_deliver(&state, text_out[:])
	testing.expect_value(t, deliver_err, nil)
	testing.expect_value(t, opcode, .Text)
	testing.expect_value(t, count, 2)
	testing.expect_value(t, string(text_out[:2]), "ok")
}

// Text must be well-formed UTF-8 (RFC 6455 §8.1, RFC 3629 §3): overlong
// forms, surrogates and code points above U+10FFFF are refused, whole or split
// across fragments; noncharacters are well-formed and pass. A split message
// fails at the first fragment that holds the bad byte (D16), and a code point
// left open fails only at the final fragment.
@(test)
message_text_utf8_well_formed :: proc(t: ^testing.T) {
	cases := [?]struct {
		name:   string,
		bytes:  []u8,
		want:   Error,
		bad_at: int, // index of the first ill-formed byte; len(bytes) when only truncated
	} {
		{"overlong NUL in two bytes", {0xc0, 0x80}, .Invalid_UTF8, 0},
		{"overlong NUL in three bytes", {0xe0, 0x80, 0x80}, .Invalid_UTF8, 1},
		{"overlong slash in four bytes", {0xf0, 0x80, 0x80, 0xaf}, .Invalid_UTF8, 1},
		{"high surrogate U+D800", {0xed, 0xa0, 0x80}, .Invalid_UTF8, 1},
		{"low surrogate U+DFFF", {0xed, 0xbf, 0xbf}, .Invalid_UTF8, 1},
		{"U+110000", {0xf4, 0x90, 0x80, 0x80}, .Invalid_UTF8, 1},
		{"lead byte F5", {0xf5, 0x80, 0x80, 0x80}, .Invalid_UTF8, 0},
		{"stray continuation", {0x61, 0x80, 0x61}, .Invalid_UTF8, 1},
		{"lead byte cut by ASCII", {0xe2, 0x82, 0x41}, .Invalid_UTF8, 2},
		{"truncated sequence", {0xe2, 0x82}, .Invalid_UTF8, 2},
		{"noncharacter U+FFFF", {0xef, 0xbf, 0xbf}, nil, 0},
		{"noncharacter U+FDD0", {0xef, 0xb7, 0x90}, nil, 0},
		{"last code point U+10FFFF", {0xf4, 0x8f, 0xbf, 0xbf}, nil, 0},
		{"last before surrogates U+D7FF", {0xed, 0x9f, 0xbf}, nil, 0},
		{"euro sign U+20AC", {0xe2, 0x82, 0xac}, nil, 0},
	}
	for row in cases {
		testing.expectf(t, message_validate(.Text, row.bytes, 16) == row.want, "%s: message_validate", row.name)

		whole: Message_State
		prepared, err := message_prepare(&whole, {fin = true, opcode = .Text, payload_length = u64(len(row.bytes))}, 16)
		testing.expect_value(t, err, nil)
		copy(prepared, row.bytes)
		testing.expectf(t, message_finish(&whole, true) == row.want, "%s: one frame", row.name)
		testing.expectf(t, whole.message_ready == (row.want == nil), "%s: one frame is ready only when valid", row.name)
		message_release(&whole)

		// Split at every point: the first fragment fails exactly when it holds
		// the first ill-formed byte, before any continuation arrives.
		for cut in 1 ..< len(row.bytes) {
			split: Message_State
			prepared, err = message_prepare(&split, {opcode = .Text, payload_length = u64(cut)}, 16)
			testing.expect_value(t, err, nil)
			copy(prepared, row.bytes[:cut])
			early := message_finish(&split, false)
			fails_early := row.want != nil && row.bad_at < cut
			testing.expectf(
				t,
				early == (fails_early ? Error(Message_Error.Invalid_UTF8) : nil),
				"%s: cut at %d, first fragment",
				row.name,
				cut,
			)
			if early != nil {
				testing.expectf(t, !split.fragmented && len(split.message) == 0, "%s: cut at %d, dropped", row.name, cut)
				message_release(&split)
				continue
			}
			rest := row.bytes[cut:]
			prepared, err = message_prepare(&split, {fin = true, opcode = .Continuation, payload_length = u64(len(rest))}, 16)
			testing.expect_value(t, err, nil)
			copy(prepared, rest)
			testing.expectf(t, message_finish(&split, true) == row.want, "%s: cut at %d, final fragment", row.name, cut)
			testing.expectf(t, split.message_ready == (row.want == nil), "%s: cut at %d, ready only when valid", row.name, cut)
			message_release(&split)
		}
	}

	// A code point spread one byte per fragment is carried across all of them.
	state: Message_State
	defer message_release(&state)
	euro := [?]u8{0xe2, 0x82, 0xac}
	for b, i in euro {
		opcode: Opcode = .Text if i == 0 else .Continuation
		prepared, err := message_prepare(&state, {fin = i == len(euro) - 1, opcode = opcode, payload_length = 1}, 16)
		testing.expect_value(t, err, nil)
		prepared[0] = b
		testing.expect_value(t, message_finish(&state, i == len(euro) - 1), nil)
	}
	testing.expect(t, state.message_ready)
	testing.expect_value(t, string(state.message[:]), "€")

	// A fresh message after a refused one starts its scan over.
	reused: Message_State
	defer message_release(&reused)
	prepared, err := message_prepare(&reused, {opcode = .Text, payload_length = 1}, 16)
	testing.expect_value(t, err, nil)
	prepared[0] = 0xe2
	testing.expect_value(t, message_finish(&reused, false), nil)
	prepared, err = message_prepare(&reused, {fin = true, opcode = .Continuation, payload_length = 1}, 16)
	testing.expect_value(t, err, nil)
	prepared[0] = 0x41
	testing.expect_value(t, message_finish(&reused, true), Error(Message_Error.Invalid_UTF8))
	prepared, err = message_prepare(&reused, {fin = true, opcode = .Text, payload_length = 2}, 16)
	testing.expect_value(t, err, nil)
	copy(prepared, "ok")
	testing.expect_value(t, message_finish(&reused, true), nil)
}

// The scan stops at the first ill-formed byte and reports a code point left
// open, so a caller can carry it across buffers.
@(test)
message_utf8_scan_states :: proc(t: ^testing.T) {
	testing.expect_value(t, utf8_scan(.Accept, {}), UTF8_State.Accept)
	testing.expect_value(t, utf8_scan(.Accept, {0xf0}), UTF8_State.After_F0)
	testing.expect_value(t, utf8_scan(.After_F0, {0x9f}), UTF8_State.Need_2)
	testing.expect_value(t, utf8_scan(.Need_2, {0x98, 0x80}), UTF8_State.Accept)
	testing.expect_value(t, utf8_scan(.Accept, {0xff, 0x41}), UTF8_State.Reject)
	testing.expect_value(t, utf8_scan(.Reject, {0x41}), UTF8_State.Reject)
	testing.expect(t, utf8_well_formed(transmute([]u8)string("héllo €")))
	testing.expect(t, !utf8_well_formed({0xe2, 0x82}))
}

// A text frame is checked chunk by chunk as it is filled: the chunk that holds
// the first ill-formed byte fails while the rest of the frame is unread, a
// code point split across chunks waits for its next byte, and binary chunks
// are not scanned (RFC 6455 §8.1).
@(test)
message_receive_fails_at_the_first_bad_chunk :: proc(t: ^testing.T) {
	state: Message_State
	defer message_release(&state)

	prepared, err := message_prepare(&state, {fin = true, opcode = .Text, payload_length = 8}, 16)
	testing.expect_value(t, err, nil)
	copy(prepared, []u8{'o', 'k', 0xe2, 0x82})
	testing.expect_value(t, message_receive(&state, 2), nil)
	testing.expect_value(t, message_receive(&state, 2), nil)
	testing.expect_value(t, state.utf8_state, UTF8_State.Need_1)
	copy(prepared[4:], []u8{0xac, 0xc0})
	testing.expect_value(t, message_receive(&state, 2), .Invalid_UTF8)
	testing.expect_value(t, len(state.message), 0)
	testing.expect(t, !state.fragmented)
	testing.expect(t, !state.message_ready)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Text, payload_length = 5}, 16)
	testing.expect_value(t, err, nil)
	copy(prepared, []u8{'a', 0xe2, 0x82, 0xac, 'b'})
	testing.expect_value(t, message_receive(&state, 2), nil)
	testing.expect_value(t, message_finish(&state, true), nil)
	out: [8]u8
	opcode, count, deliver_err := message_deliver(&state, out[:])
	testing.expect_value(t, deliver_err, nil)
	testing.expect_value(t, opcode, Opcode.Text)
	testing.expect_value(t, count, 5)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Binary, payload_length = 2}, 16)
	testing.expect_value(t, err, nil)
	copy(prepared, []u8{0xff, 0xfe})
	testing.expect_value(t, message_receive(&state, 2), nil)
	testing.expect_value(t, message_finish(&state, true), nil)
}
