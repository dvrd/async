package websocket

import "core:mem"

// What the message path refuses.
Message_Error :: enum {
	None,
	Unexpected_Continuation,
	Interrupted_Message,
	Invalid_Message_Type,
	Message_Oversized,
	Invalid_UTF8,
	Destination_Undersized,
}

// The package's error, which the message procedures return: a Message_Error,
// or the allocator's own error when the message buffer could not grow. The
// frame and upgrade codecs allocate nothing and return Frame_Error and
// Upgrade_Error alone.
Error :: union #shared_nil {
	Message_Error,
	mem.Allocator_Error,
}

// Caller-owned state, bounded by the configured message limit. Prepare reserves
// one frame's destination; finish is called only after that destination is filled.
// Control frames do not touch this state. Release on connection termination.
//
// A text message is checked for UTF-8 as its bytes arrive: message_receive
// scans each chunk copied into the destination and message_finish scans what
// is left when the frame ends. utf8_state carries a code point split across
// chunks and frames and utf8_checked counts the bytes already scanned, so the
// message fails at the first bad byte rather than at the end of its frame or
// message (RFC 6455 §8.1).
Message_State :: struct {
	message:                   [dynamic]u8,
	message_opcode:            Opcode,
	message_ready, fragmented: bool,
	utf8_state:                UTF8_State,
	utf8_checked:              int,
}

// Where an incremental UTF-8 scan stands (RFC 3629 §4): .Accept between code
// points, .Reject after an ill-formed byte, and otherwise the bytes the
// current code point still needs. Overlong forms, surrogates and code points
// above U+10FFFF are refused; noncharacters are well-formed.
UTF8_State :: enum u8 {
	Accept,
	Reject,
	Need_1,      // one continuation byte, 80..BF
	Need_2,      // two continuation bytes
	Need_3,      // three continuation bytes
	After_E0,    // A0..BF, then one more: no overlong three-byte form
	After_ED,    // 80..9F, then one more: no surrogate
	After_F0,    // 90..BF, then two more: no overlong four-byte form
	After_F4,    // 80..8F, then two more: nothing above U+10FFFF
}

// Advances the scan over bytes and stops at the first ill-formed byte. The
// input is complete UTF-8 only when the result is .Accept; any other state
// but .Reject is a code point still open at the end of bytes.
utf8_scan :: proc(state: UTF8_State, bytes: []u8) -> UTF8_State {
	state := state

	for b in bytes {
		switch state {
		case .Reject:
			return .Reject
		case .Accept:
			switch b {
			case 0x00 ..= 0x7f:
				state = .Accept
			case 0xc2 ..= 0xdf:
				state = .Need_1
			case 0xe0:
				state = .After_E0
			case 0xe1 ..= 0xec, 0xee, 0xef:
				state = .Need_2
			case 0xed:
				state = .After_ED
			case 0xf0:
				state = .After_F0
			case 0xf1 ..= 0xf3:
				state = .Need_3
			case 0xf4:
				state = .After_F4
			case:
				state = .Reject
			}
		case .Need_1:
			state = .Accept if 0x80 <= b && b <= 0xbf else .Reject
		case .Need_2:
			state = .Need_1 if 0x80 <= b && b <= 0xbf else .Reject
		case .Need_3:
			state = .Need_2 if 0x80 <= b && b <= 0xbf else .Reject
		case .After_E0:
			state = .Need_1 if 0xa0 <= b && b <= 0xbf else .Reject
		case .After_ED:
			state = .Need_1 if 0x80 <= b && b <= 0x9f else .Reject
		case .After_F0:
			state = .Need_2 if 0x90 <= b && b <= 0xbf else .Reject
		case .After_F4:
			state = .Need_2 if 0x80 <= b && b <= 0x8f else .Reject
		}
	}

	return state
}

// Whether bytes are complete, well-formed UTF-8.
utf8_well_formed :: proc(bytes: []u8) -> bool {
	return utf8_scan(.Accept, bytes) == .Accept
}

message_prepare :: proc(
	state: ^Message_State,
	header: Frame_Header,
	limit: int,
	allocator: mem.Allocator = context.allocator,
) -> (
	[]u8,
	Error,
) {
	assert(state != nil && !state.message_ready)
	assert(limit > 0 && len(state.message) <= limit)
	switch header.opcode {
	case .Continuation:
		if !state.fragmented {
			return nil, .Unexpected_Continuation
		}
	case .Text, .Binary:
		if state.fragmented {
			return nil, .Interrupted_Message
		}

		state.message_opcode = header.opcode
		state.utf8_state = .Accept
		state.utf8_checked = len(state.message)
	case .Close, .Ping, .Pong:
		return nil, .Invalid_Message_Type
	}

	if header.payload_length > cast(u64)(limit - len(state.message)) {
		return nil, .Message_Oversized
	}

	if state.message.allocator.procedure == nil {
		state.message.allocator = allocator
	}

	old_size := len(state.message)
	needed := old_size + cast(int)header.payload_length

	if cap(state.message) < needed {
		grown := cap(state.message)

		if grown > max(int) / 2 {
			grown = limit
		} else {
			grown *= 2
		}

		if grown < needed {
			grown = needed
		}

		if grown > limit {
			grown = limit
		}

		if error := non_zero_reserve(&state.message, grown); error != nil {
			return nil, error
		}
	}

	if error := non_zero_resize(&state.message, needed); error != nil {
		return nil, error
	}

	return state.message[old_size:], {}
}

// Checks the next count bytes of the destination message_prepare returned,
// once they have been copied (and unmasked) into it, so a text message fails
// at the first ill-formed byte while the rest of its frame is still on the
// wire. On .Invalid_UTF8 the message is dropped, as message_finish drops it;
// the caller stops filling the destination and closes with 1007. Binary
// messages are not scanned. Calling it is optional: message_finish scans
// whatever was not.
message_receive :: proc(state: ^Message_State, count: int) -> Error {
	assert(state != nil && !state.message_ready)
	assert(count >= 0 && state.utf8_checked + count <= len(state.message))

	if state.message_opcode != .Text {
		return {}
	}

	state.utf8_state = utf8_scan(state.utf8_state, state.message[state.utf8_checked:][:count])
	state.utf8_checked += count
	if state.utf8_state == .Reject {
		message_drop_invalid(state)
		return .Invalid_UTF8
	}

	return {}
}

message_finish :: proc(state: ^Message_State, final: bool) -> Error {
	assert(state != nil && !state.message_ready)

	if state.message_opcode == .Text {
		state.utf8_state = utf8_scan(state.utf8_state, state.message[state.utf8_checked:])
		state.utf8_checked = len(state.message)
		if state.utf8_state == .Reject || final && state.utf8_state != .Accept {
			message_drop_invalid(state)
			return .Invalid_UTF8
		}
	}

	state.fragmented = !final

	if final {
		state.message_ready = true
	}

	return {}
}

// Forgets a text message that is not UTF-8.
@(private)
message_drop_invalid :: proc(state: ^Message_State) {
	clear(&state.message)
	state.fragmented = false
	state.utf8_state = .Accept
	state.utf8_checked = 0
}

// Retains a complete message on undersized output, so callers can retry delivery.
message_deliver :: proc(state: ^Message_State, dst: []u8) -> (Opcode, int, Error) {
	assert(state != nil && state.message_ready)

	if len(dst) < len(state.message) {
		return state.message_opcode, len(state.message), .Destination_Undersized
	}

	count := copy(dst, state.message[:])
	state.message_ready = false
	clear(&state.message)

	return state.message_opcode, count, {}
}

message_release :: proc(state: ^Message_State) {
	assert(state != nil)
	delete(state.message)
	state^ = {}
}

message_validate :: proc(opcode: Opcode, payload: []u8, limit: int) -> Error {
	assert(limit > 0)

	if opcode != .Text && opcode != .Binary {
		return .Invalid_Message_Type
	}

	if len(payload) > limit {
		return .Message_Oversized
	}

	if opcode == .Text && !utf8_well_formed(payload) {
		return .Invalid_UTF8
	}

	return {}
}
