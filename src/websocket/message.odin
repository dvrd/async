package websocket

import "core:mem"

Message_Error :: enum {
	None,
	Unexpected_Continuation,
	Interrupted_Message,
	Invalid_Message_Type,
	Message_Oversized,
	Invalid_UTF8,
	Destination_Undersized,
}

Error :: union #shared_nil {
	Message_Error,
	mem.Allocator_Error,
}

Message_State :: struct {
	message:                   [dynamic]u8,
	message_opcode:            Opcode,
	message_ready, fragmented: bool,
	utf8_state:                UTF8_State,
	utf8_checked:              int,
}

UTF8_State :: enum u8 {
	Accept,
	Reject,
	Need_1,
	Need_2,
	Need_3,
	After_E0,
	After_ED,
	After_F0,
	After_F4,
}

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

message_drop_invalid :: proc(state: ^Message_State) {
	clear(&state.message)
	state.fragmented = false
	state.utf8_state = .Accept
	state.utf8_checked = 0
}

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
