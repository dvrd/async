package websocket

import "core:mem"
import "core:unicode/utf8"

Message_Error_Kind :: enum {
	None,
	Unexpected_Continuation,
	Interrupted_Message,
	Invalid_Message_Type,
	Message_Oversized,
	Invalid_UTF8,
	Allocation_Failed,
	Destination_Undersized,
}

Message_Error :: struct {
	kind:       Message_Error_Kind,
	allocation: mem.Allocator_Error,
}

// Caller-owned state, bounded by the configured message limit. Prepare reserves
// one frame's destination; finish is called only after that destination is filled.
// Control frames do not touch this state. Release on connection termination.
Message_State :: struct {
	message:                   [dynamic]u8,
	message_opcode:            Opcode,
	message_ready, fragmented: bool,
}

message_prepare :: proc(
	state: ^Message_State,
	header: Frame_Header,
	limit: int,
	allocator: mem.Allocator = context.allocator,
) -> (
	[]u8,
	Message_Error,
) {
	assert(state != nil && !state.message_ready)
	assert(limit > 0 && len(state.message) <= limit)
	switch header.opcode {
	case .Continuation:
		if !state.fragmented {
			return nil, {kind = .Unexpected_Continuation}
		}
	case .Text, .Binary:
		if state.fragmented {
			return nil, {kind = .Interrupted_Message}
		}

		state.message_opcode = header.opcode
	case .Close, .Ping, .Pong:
		return nil, {kind = .Invalid_Message_Type}
	}
	if header.payload_length > cast(u64)(limit - len(state.message)) {
		return nil, {kind = .Message_Oversized}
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
			return nil, {kind = .Allocation_Failed, allocation = error}
		}
	}

	if error := non_zero_resize(&state.message, needed); error != nil {
		return nil, {kind = .Allocation_Failed, allocation = error}
	}

	return state.message[old_size:], {}
}

message_finish :: proc(state: ^Message_State, final: bool) -> Message_Error {
	assert(state != nil && !state.message_ready)

	if final && state.message_opcode == .Text && !utf8.valid_string(cast(string)state.message[:]) {
		clear(&state.message)
		state.fragmented = false
		return {kind = .Invalid_UTF8}
	}

	state.fragmented = !final

	if final {
		state.message_ready = true
	}

	return {}
}

// Retains a complete message on undersized output, so callers can retry delivery.
message_deliver :: proc(state: ^Message_State, dst: []u8) -> (Opcode, int, Message_Error) {
	assert(state != nil && state.message_ready)

	if len(dst) < len(state.message) {
		return state.message_opcode, len(state.message), {kind = .Destination_Undersized}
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

message_validate :: proc(opcode: Opcode, payload: []u8, limit: int) -> Message_Error {
	assert(limit > 0)

	if opcode != .Text && opcode != .Binary {
		return {kind = .Invalid_Message_Type}
	}

	if len(payload) > limit {
		return {kind = .Message_Oversized}
	}

	if opcode == .Text && !utf8.valid_string(cast(string)payload) {
		return {kind = .Invalid_UTF8}
	}

	return {}
}
