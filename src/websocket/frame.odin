package websocket

import "core:unicode/utf8"

MAX_FRAME_HEADER_SIZE :: 14

Opcode :: enum u8 {
	Continuation = 0,
	Text         = 1,
	Binary       = 2,
	Close        = 8,
	Ping         = 9,
	Pong         = 10,
}

Frame_Header :: struct {
	fin:            bool,
	opcode:         Opcode,
	payload_length: u64,
	masked:         bool,
	masking_key:    [4]u8,
}

Frame_Error :: enum {
	None,
	Header_Incomplete,
	RSV_Unsupported,
	Invalid_Opcode,
	Unexpected_Masking,
	Nonminimal_Length,
	Invalid_Length,
	Fragmented_Control_Frame,
	Control_Payload_Oversized,
	Destination_Undersized,
	Invalid_Close_Length,
	Invalid_Close_Code,
	Invalid_UTF8,
}

// RFC 6455 section 5.2. Parses only the header; the payload may be incomplete.
// No extensions are negotiated. Servers send unmasked frames, clients masked
// frames. Every error returns consumed=0 so incomplete input can be retained.
frame_header_decode :: proc(
	src: []u8,
	expected_masked: bool,
) -> (
	header: Frame_Header,
	consumed: int,
	error: Frame_Error,
) {
	if len(src) < 2 {
		return {}, 0, .Header_Incomplete
	}
	if src[0] & 0x70 != 0 {
		return {}, 0, .RSV_Unsupported
	}

	opcode := cast(Opcode)(src[0] & 0x0f)
	if !frame_opcode_valid(opcode) {
		return {}, 0, .Invalid_Opcode
	}

	fin := src[0] & 0x80 != 0
	masked := src[1] & 0x80 != 0
	control := cast(u8)opcode >= 8
	if masked != expected_masked {
		return {}, 0, .Unexpected_Masking
	}
	if control && !fin {
		return {}, 0, .Fragmented_Control_Frame
	}

	payload_length := cast(u64)(src[1] & 0x7f)
	at := 2
	if payload_length == 126 {
		if len(src) < 4 {
			return {}, 0, .Header_Incomplete
		}
		payload_length = cast(u64)src[2] << 8 | cast(u64)src[3]
		if payload_length < 126 {
			return {}, 0, .Nonminimal_Length
		}
		at = 4
	} else if payload_length == 127 {
		if len(src) < 10 {
			return {}, 0, .Header_Incomplete
		}
		if src[2] & 0x80 != 0 {
			return {}, 0, .Invalid_Length
		}
		payload_length = 0

		for value in src[2:10] {
			payload_length = payload_length << 8 | cast(u64)value
		}

		if payload_length < 65536 {
			return {}, 0, .Nonminimal_Length
		}
		at = 10
	}
	if control && payload_length > 125 {
		return {}, 0, .Control_Payload_Oversized
	}

	header = {
		fin            = fin,
		opcode         = opcode,
		payload_length = payload_length,
		masked         = masked,
	}
	if masked {
		if len(src) - at < 4 {
			return {}, 0, .Header_Incomplete
		}
		copy(header.masking_key[:], src[at:])
		at += 4
	}
	return header, at, .None
}

// Emits a canonical frame; masked=false selects the server role. Client callers
// provide a fresh, unpredictable mask per frame (RFC 6455 section 5.3). Invalid
// arguments leave dst unchanged. Payload and destination may overlap.
frame_encode :: proc(
	dst: []u8,
	fin: bool,
	opcode: Opcode,
	payload: []u8,
	mask: [4]u8,
	masked: bool = true,
) -> (
	written: int,
	error: Frame_Error,
) {
	header_size, header_error := frame_encoded_header_size(fin, opcode, payload)
	if header_error != .None {
		return 0, header_error
	}
	if !masked {
		header_size -= 4
	}
	payload_length := cast(u64)len(payload)

	// Subtract before adding so a large payload cannot overflow int.
	if len(dst) < header_size || len(payload) > len(dst) - header_size {
		return 0, .Destination_Undersized
	}

	written = header_size + len(payload)
	// Move the source before writing the header, preserving overlapping input.
	copy(dst[header_size:written], payload)
	if masked {
		mask_payload(dst[header_size:written], mask)
	}
	dst[0] = cast(u8)opcode

	if fin {
		dst[0] |= 0x80
	}

	mask_at := 2

	if payload_length < 126 {
		dst[1] = 0x80 | cast(u8)payload_length
	} else if payload_length <= 65535 {
		dst[1] = 0x80 | 126
		dst[2], dst[3] = cast(u8)(payload_length >> 8), cast(u8)payload_length
		mask_at = 4
	} else {
		dst[1] = 0x80 | 127

		for i in 0 ..< 8 {
			dst[2 + i] = cast(u8)(payload_length >> cast(uint)(56 - i * 8))
		}

		mask_at = 10
	}

	if masked {
		mask := mask
		copy(dst[mask_at:], mask[:])
	} else {
		dst[1] &= 0x7f
	}
	return written, .None
}

frame_encoded_header_size :: proc(fin: bool, opcode: Opcode, payload: []u8) -> (int, Frame_Error) {
	if !frame_opcode_valid(opcode) {
		return 0, .Invalid_Opcode
	}

	if cast(u8)opcode >= 8 {
		if !fin {
			return 0, .Fragmented_Control_Frame
		}

		if len(payload) > 125 {
			return 0, .Control_Payload_Oversized
		}
	}

	if opcode == .Close {
		if close_err := close_payload_validate(payload); close_err != .None {
			return 0, close_err
		}
	}

	payload_length := cast(u64)len(payload)

	if payload_length > 0x7fff_ffff_ffff_ffff {
		return 0, .Invalid_Length
	}

	header_size := 6

	if payload_length >= 126 && payload_length <= 65535 {
		header_size = 8
	}

	if payload_length >= 65536 {
		header_size = 14
	}

	return header_size, .None
}

// The same operation masks and unmasks. offset is the number of payload bytes
// already processed, allowing callers to decode a frame in transport chunks.
mask_payload :: proc(payload: []u8, mask: [4]u8, offset: u64 = 0) {
	start := cast(int)(offset & 3)
	for &value, i in payload {
		value ~= mask[((i & 3) + start) & 3]
	}
}

// RFC 6455 sections 5.5.1 and 7.4, plus registered status codes 1012-1014.
// An empty payload is allowed. Reserved/undefined 1000-2999 codes are rejected;
// 3000-4999 are available to applications and private agreements.
close_payload_validate :: proc(payload: []u8) -> Frame_Error {
	if len(payload) == 0 {
		return .None
	}

	if len(payload) == 1 {
		return .Invalid_Close_Length
	}

	if len(payload) > 125 {
		return .Control_Payload_Oversized
	}

	code := cast(u16)payload[0] << 8 | cast(u16)payload[1]

	switch code {
	case 1000 ..= 1003, 1007 ..= 1014, 3000 ..= 4999:
	case:
		return .Invalid_Close_Code
	}

	if !utf8.valid_string(cast(string)payload[2:]) {
		return .Invalid_UTF8
	}

	return .None
}

frame_opcode_valid :: proc(opcode: Opcode) -> bool {
	#partial switch opcode {
	case .Continuation, .Text, .Binary, .Close, .Ping, .Pong:
		return true
	}

	return false
}
