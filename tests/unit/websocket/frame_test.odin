package websocket

import "core:fmt"
import "core:testing"

// Header acceptance is a typed error of None and a positive consume. Control
// payloads above 125 bytes and unfinished extended lengths are not frames.
@(test)
websocket_bounded_frame_gate :: proc(t: ^testing.T) {
	websocket_gate_frame_limits(t)
	websocket_gate_messages(t)
	websocket_gate_upgrade(t)
}

@(private)
websocket_gate_frame_limits :: proc(t: ^testing.T) {
	dst: [256]u8
	payload := [?]u8{'h', 'i'}
	mask := [4]u8{9, 8, 7, 6}
	n, err := frame_encode(dst[:], true, .Text, payload[:], mask, true)
	testing.expect(t, err == .None && n > len(payload) && n <= len(dst))

	for cut in 0 ..< 6 {
		_, consumed, error := frame_header_decode(dst[:cut], true)
		testing.expect(t, error == .Header_Incomplete && consumed == 0, "truncated masked header accepted")
	}

	header, consumed, error := frame_header_decode(dst[:n], true)
	testing.expect(t, error == .None && consumed == 6 && header.payload_length == 2 && header.masked)
	testing.expect_value(t, header.masking_key, mask)
	body := dst[consumed:n]
	mask_payload(body, header.masking_key)
	testing.expect_value(t, string(body), "hi")

	_, consumed, error = frame_header_decode(dst[:2], false)
	testing.expect(t, error == .Unexpected_Masking && consumed == 0, "unexpected mask accepted")

	extended := [?]u8{0x81, 0x7e, 0x00}
	_, consumed, error = frame_header_decode(extended[:], false)
	testing.expect(t, error == .Header_Incomplete && consumed == 0, "truncated 16-bit length accepted")
	wide := [?]u8{0x82, 0x7f, 0, 0, 0, 0, 0, 0, 1}
	_, consumed, error = frame_header_decode(wide[:], false)
	testing.expect(t, error == .Header_Incomplete && consumed == 0, "truncated 64-bit length accepted")
	masked_short := [?]u8{0x81, 0x80}
	_, consumed, error = frame_header_decode(masked_short[:], true)
	testing.expect(t, error == .Header_Incomplete && consumed == 0, "truncated mask key accepted")

	oversize_header := [?]u8{0x89, 0x7e, 0x00, 0x7e}
	_, consumed, error = frame_header_decode(oversize_header[:], false)
	testing.expect(t, error == .Control_Payload_Oversized && consumed == 0, "oversize control header accepted")
	nonminimal := [?]u8{0x81, 0x7e, 0x00, 0x01}
	_, consumed, error = frame_header_decode(nonminimal[:], false)
	testing.expect(t, error == .Nonminimal_Length && consumed == 0, "nonminimal length accepted")
	high_bit := [?]u8{0x82, 0x7f, 0x80, 0, 0, 0, 0, 0, 0, 1}
	_, consumed, error = frame_header_decode(high_bit[:], false)
	testing.expect(t, error == .Invalid_Length && consumed == 0, "invalid length accepted")
	reserved := [?]u8{0x91, 0x00}
	_, consumed, error = frame_header_decode(reserved[:], false)
	testing.expect(t, error == .RSV_Unsupported && consumed == 0)
	bad_opcode := [?]u8{0x83, 0x00}
	_, consumed, error = frame_header_decode(bad_opcode[:], false)
	testing.expect(t, error == .Invalid_Opcode && consumed == 0)
	fragmented := [?]u8{0x09, 0x00}
	_, consumed, error = frame_header_decode(fragmented[:], false)
	testing.expect(t, error == .Fragmented_Control_Frame && consumed == 0)

	big: [126]u8
	for &b in dst {
		b = 0xa5
	}
	before := dst
	n, err = frame_encode(dst[:], true, .Ping, big[:], {}, false)
	testing.expect(t, err == .Control_Payload_Oversized && n == 0, "oversize ping encode accepted")
	testing.expect_value(t, dst, before)
	n, err = frame_encode(dst[:], false, .Ping, []u8{1}, {}, false)
	testing.expect(t, err == .Fragmented_Control_Frame && n == 0)
	testing.expect_value(t, dst, before)
	n, err = frame_encode(dst[:], true, .Close, []u8{0x03}, {}, false)
	testing.expect(t, err == .Invalid_Close_Length && n == 0, "truncated close payload accepted")
	testing.expect_value(t, close_payload_validate(big[:]), .Control_Payload_Oversized)
	testing.expect_value(t, close_payload_validate([]u8{0x03, 0xe8}), .None)

	n, err = frame_encode(dst[:], true, .Text, payload[:], {}, false)
	testing.expect(t, err == .None && n == 4)
	header, consumed, error = frame_header_decode(dst[:n], false)
	testing.expect(
		t,
		error == .None && consumed == 2 && header.fin && header.opcode == .Text && header.payload_length == 2,
	)
	testing.expect_value(t, string(dst[consumed:n]), "hi")

	medium: [126]u8
	for &c in medium {
		c = 'a'
	}
	n, err = frame_encode(dst[:], true, .Binary, medium[:], {}, false)
	testing.expect(t, err == .None && n == 4 + len(medium))

	for cut in 0 ..< 4 {
		_, consumed, error = frame_header_decode(dst[:cut], false)
		testing.expect(t, error == .Header_Incomplete && consumed == 0, "truncated 126-byte header accepted")
	}

	header, consumed, error = frame_header_decode(dst[:4], false)
	testing.expect(t, error == .None && consumed == 4 && header.payload_length == 126)
	// Payload bytes are not part of header acceptance; one missing payload byte
	// must still not be reported as a longer header.
	header, consumed, error = frame_header_decode(dst[:n - 1], false)
	testing.expect(t, error == .None && consumed == 4 && header.payload_length == u64(len(medium)))
}

@(private)
websocket_gate_messages :: proc(t: ^testing.T) {
	state: Message_State
	defer message_release(&state)
	fragment := Frame_Header {
		fin            = false,
		opcode         = .Binary,
		payload_length = 3,
	}

	prepared, err := message_prepare(&state, fragment, 8)
	testing.expect(t, err == nil && len(prepared) == 3)
	copy(prepared, []u8{1, 2, 3})
	testing.expect_value(t, message_finish(&state, false), nil)
	testing.expect(t, !state.message_ready, "truncated message delivered")

	over := Frame_Header {
		fin            = true,
		opcode         = .Continuation,
		payload_length = 6,
	}

	prepared, err = message_prepare(&state, over, 8)
	testing.expect(t, err == .Message_Oversized && prepared == nil, "oversize message accepted")
	testing.expect_value(t, len(state.message), 3)

	message_release(&state)
	text := Frame_Header {
		fin            = true,
		opcode         = .Text,
		payload_length = 1,
	}

	prepared, err = message_prepare(&state, text, 4)
	testing.expect(t, err == nil && len(prepared) == 1)
	prepared[0] = 0xff
	testing.expect_value(t, message_finish(&state, true), .Invalid_UTF8)
	testing.expect(t, !state.message_ready, "malformed text accepted")

	message_release(&state)
	binary := Frame_Header {
		fin            = true,
		opcode         = .Binary,
		payload_length = 2,
	}

	prepared, err = message_prepare(&state, binary, 2)
	testing.expect(t, err == nil)
	copy(prepared, []u8{'o', 'k'})
	testing.expect_value(t, message_finish(&state, true), nil)
	opcode, count, deliver_err := message_deliver(&state, []u8{})
	testing.expect(t, deliver_err == .Destination_Undersized && count == 2 && state.message_ready)
	out: [2]u8
	opcode, count, deliver_err = message_deliver(&state, out[:])
	testing.expect(t, deliver_err == nil && opcode == .Binary && count == 2 && string(out[:]) == "ok")
	testing.expect(t, !state.message_ready)

	testing.expect_value(t, message_validate(.Binary, []u8{1, 2, 3}, 2), .Message_Oversized)
	testing.expect_value(t, message_validate(.Text, []u8{0xff}, 4), .Invalid_UTF8)
	testing.expect_value(t, message_validate(.Binary, []u8{1, 2}, 2), nil)
	testing.expect_value(t, message_validate(.Ping, []u8{1}, 2), .Invalid_Message_Type)
}

@(private)
websocket_gate_upgrade :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	accept := upgrade_accept(key)
	response := fmt.tprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		string(accept[:]),
	)
	wire := transmute([]u8)response

	for n in 0 ..< len(wire) {
		_, consumed, error := upgrade_response_validate(wire[:n], key)
		testing.expect(t, error == .Header_Incomplete && consumed == 0, "truncated upgrade response accepted")
	}

	buf: [512]u8
	n := copy(buf[:], response)
	buf[n], buf[n + 1] = 0x81, 0x00
	parsed, consumed, error := upgrade_response_validate(buf[:n + 2], key)
	testing.expect(t, error == .None && consumed == n && parsed.subprotocol == "")

	oversize: [MAX_UPGRADE_HEADER_SIZE]u8
	for &c in oversize {
		c = 'B'
	}
	_, consumed, error = upgrade_response_validate(oversize[:], key)
	testing.expect(t, error == .Header_Oversized && consumed == 0, "oversize upgrade response accepted")

	malformed := transmute([]u8)string("HTTP/1.1 200 OK\r\n\r\n")
	_, consumed, error = upgrade_response_validate(malformed, key)
	testing.expect(t, error == .Invalid_Status && consumed == 0, "malformed upgrade status accepted")

	options := Upgrade_Options {
		host   = "example.com",
		target = "/chat",
		origin = "https://example.com",
	}

	dst: [256]u8
	for &b in dst {
		b = 0xa5
	}
	written, encode_err := upgrade_request_encode(dst[:], options, key)
	testing.expect(t, encode_err == .None && written > 0 && written <= len(dst))

	target: [20000]u8
	target[0] = '/'
	for i in 1 ..< len(target) {
		target[i] = 'a'
	}
	options.target = string(target[:])
	small: [32]u8
	for &b in small {
		b = 0xa5
	}
	before := small
	written, encode_err = upgrade_request_encode(small[:], options, key)
	testing.expect(t, encode_err == .Header_Oversized && written == 0, "oversize upgrade request accepted")
	testing.expect_value(t, small, before)
}

// The hybi drafts 8 and 7 define 1004 (a message too big), which RFC 6455
// reserves: a draft peer may send it, and this side sends it to a draft peer
// in place of 1009; draft 07 has no 1007 either, so a version 7 peer gets
// 1002 for invalid data. 1005 and 1006 never travel for any version.
@(test)
close_codes_of_the_drafts :: proc(t: ^testing.T) {
	testing.expect(t, !close_code_valid(1004))
	testing.expect(t, !close_code_valid(1004, VERSION_RFC))
	testing.expect(t, close_code_valid(1004, VERSION_DRAFT_8))
	testing.expect(t, close_code_valid(1004, VERSION_DRAFT_7))
	for version in ([]int{VERSION_RFC, VERSION_DRAFT_8, VERSION_DRAFT_7}) {
		testing.expectf(t, close_code_valid(1000, version) && close_code_valid(1009, version) && close_code_valid(4000, version), "version %d takes the RFC codes", version)
		testing.expectf(t, !close_code_valid(1005, version) && !close_code_valid(1006, version) && !close_code_valid(1015, version), "version %d refuses the codes that never travel", version)
	}
	testing.expect_value(t, close_payload_validate([]u8{0x03, 0xec}), Frame_Error.Invalid_Close_Code)
	testing.expect_value(t, close_payload_validate([]u8{0x03, 0xec}, VERSION_DRAFT_8), Frame_Error.None)
	testing.expect_value(t, close_payload_validate([]u8{0x03, 0xec, 'b', 'i', 'g'}, VERSION_DRAFT_7), Frame_Error.None)
	testing.expect_value(t, close_payload_validate([]u8{0x03, 0xed}, VERSION_DRAFT_8), Frame_Error.Invalid_Close_Code)
	dst: [8]u8
	_, encoded := frame_encode(dst[:], true, .Close, []u8{0x03, 0xec}, {}, false)
	testing.expect_value(t, encoded, Frame_Error.Invalid_Close_Code)
	written, draft_encoded := frame_encode(dst[:], true, .Close, []u8{0x03, 0xec}, {}, false, VERSION_DRAFT_8)
	testing.expect_value(t, draft_encoded, Frame_Error.None)
	testing.expect_value(t, written, 4)

	testing.expect_value(t, close_code_for_version(1009, VERSION_RFC), 1009)
	testing.expect_value(t, close_code_for_version(1009, VERSION_DRAFT_8), 1004)
	testing.expect_value(t, close_code_for_version(1009, VERSION_DRAFT_7), 1004)
	testing.expect_value(t, close_code_for_version(1007, VERSION_RFC), 1007)
	testing.expect_value(t, close_code_for_version(1007, VERSION_DRAFT_8), 1007)
	testing.expect_value(t, close_code_for_version(1007, VERSION_DRAFT_7), 1002)
	testing.expect_value(t, close_code_for_version(1000, VERSION_DRAFT_7), 1000)
	testing.expect_value(t, close_code_for_version(1002, VERSION_DRAFT_8), 1002)
}

@(test)
close_payload_codes :: proc(t: ^testing.T) {
	cases := [?]struct {
		payload: []u8,
		expected: Frame_Error,
		check_encode: bool,
	} {
		{{}, .None, false},
		{{0x03, 0xe8}, .None, false},
		{{0x03, 0xe8, 'o', 'k'}, .None, false},
		{{0x03, 0xec}, .Invalid_Close_Code, false},
		{{0x03, 0xed}, .Invalid_Close_Code, true},
		{{0x03, 0xee}, .Invalid_Close_Code, false},
		{{0x03, 0xf4}, .None, false},
		{{0x03, 0xf7}, .Invalid_Close_Code, false},
		{{0x0b, 0xb7}, .Invalid_Close_Code, false},
		{{0x0b, 0xb8}, .None, false},
		{{0x13, 0x88}, .Invalid_Close_Code, false},
		{{0x03, 0xe8, 0xff}, .Invalid_UTF8, true},
		{{0x03}, .Invalid_Close_Length, false},
	}

	for row in cases {
		testing.expect_value(t, close_payload_validate(row.payload), row.expected)
		if row.check_encode {
			dst: [32]u8
			for &b in dst {
				b = 0xa5
			}
			before := dst
			written, err := frame_encode(dst[:], true, .Close, row.payload, {}, false)
			testing.expect_value(t, err, row.expected)
			testing.expect_value(t, written, 0)
			testing.expect_value(t, dst, before)
		}
	}
}

@(test)
extended_frame_lengths :: proc(t: ^testing.T) {
	payload: [125]u8
	dst := make([]u8, 127)
	defer delete(dst)
	written, err := frame_encode(dst, true, .Binary, payload[:], {}, false)
	testing.expect_value(t, err, .None)
	testing.expect_value(t, written, 127)
	testing.expect_value(t, dst[1], 125)
	header, consumed, decode_err := frame_header_decode(dst[:2], false)
	testing.expect_value(t, decode_err, .None)
	testing.expect_value(t, consumed, 2)
	testing.expect_value(t, header.payload_length, 125)

	_, err = frame_encode(dst[:126], true, .Binary, payload[:], {}, false)
	testing.expect_value(t, err, .Destination_Undersized)
	written, err = frame_encode(dst, true, .Ping, payload[:], {}, false)
	testing.expect_value(t, err, .None)
	testing.expect_value(t, written, 127)
	_, err = frame_encode(dst, false, .Ping, payload[:], {}, false)
	testing.expect_value(t, err, .Fragmented_Control_Frame)

	cases := [?]struct {
		size: int,
		length_tag: u8,
		length_bytes: []u8,
	} {
		{65535, 126, {0xff, 0xff}},
		{65536, 127, {0, 0, 0, 0, 0, 1, 0, 0}},
	}
	for row in cases {
		body := make([]u8, row.size)
		defer delete(body)
		for &b in body {
			b = 'a'
		}
		header_size := 2 + len(row.length_bytes)
		frame := make([]u8, header_size + row.size)
		defer delete(frame)
		written, err = frame_encode(frame, true, .Binary, body, {}, false)
		testing.expect_value(t, err, .None)
		testing.expect_value(t, written, len(frame))
		testing.expect_value(t, frame[1] & 0x7f, row.length_tag)
		for expected, i in row.length_bytes {
			testing.expect_value(t, frame[2 + i], expected)
		}

		header, consumed, decode_err = frame_header_decode(frame[:header_size], false)
		testing.expect_value(t, decode_err, .None)
		testing.expect_value(t, consumed, header_size)
		testing.expect_value(t, header.payload_length, u64(row.size))
	}

	nonminimal := []u8{0x82, 0x7f, 0, 0, 0, 0, 0, 0, 0xff, 0xff}
	_, consumed, decode_err = frame_header_decode(nonminimal, false)
	testing.expect_value(t, decode_err, .Nonminimal_Length)
	testing.expect_value(t, consumed, 0)

	mask := [4]u8{1, 2, 3, 4}
	aligned, shifted: [4]u8
	mask_payload(aligned[:], mask)
	mask_payload(shifted[:], mask, 1)
	testing.expect_value(t, aligned, [4]u8{1, 2, 3, 4})
	testing.expect_value(t, shifted, [4]u8{2, 3, 4, 1})
}

// Fixed seed, bounded rounds: frame headers written by frame_encode, then
// flipped, overwritten and truncated copies and raw noise. The decoder must
// return an error (consuming nothing) or a header within the protocol bounds,
// and never consume more than it was given.
FUZZ_ROUNDS :: 200_000

@(private)
fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

@(test)
frame_header_decoder_survives_mutated_and_random_headers :: proc(t: ^testing.T) {
	state := u64(0xd1b54a32d192ed03)
	opcodes := [?]Opcode{.Continuation, .Text, .Binary, .Close, .Ping, .Pong}
	lengths := [?]int{0, 1, 125, 126, 127, 300, 65535, 65536, 70_000}
	payload := make([]u8, 70_000)
	defer delete(payload)
	payload[0], payload[1] = 0x03, 0xe8 // Close status 1000.
	wire := make([]u8, MAX_FRAME_HEADER_SIZE + 70_000)
	defer delete(wire)
	mutated: [32]u8
	accepted := 0

	for round in 0 ..< FUZZ_ROUNDS {
		opcode := opcodes[fuzz_next(&state) % u64(len(opcodes))]
		fin := fuzz_next(&state) % 4 != 0
		masked := fuzz_next(&state) % 2 == 0
		length := lengths[fuzz_next(&state) % u64(len(lengths))]
		if length > 300 && round % 64 != 0 {
			length = 126 + int(fuzz_next(&state) % 175)
		}
		if int(opcode) >= 8 {
			fin = true
			length = min(length, 125)
		}
		if opcode == .Close && length == 1 {
			length = 0
		}
		mask := [4]u8{u8(fuzz_next(&state)), u8(fuzz_next(&state)), u8(fuzz_next(&state)), u8(fuzz_next(&state))}

		size := length
		written, encode_error := frame_encode(wire, fin, opcode, payload[:size], mask, masked)
		testing.expect_value(t, encode_error, Frame_Error.None)

		header_size := written - size
		input := mutated[:min(header_size, len(mutated))]
		copy(input, wire[:len(input)])

		switch fuzz_next(&state) % 5 {
		case 0:
			// Valid header: it must round trip.
			{
				header, consumed, error := frame_header_decode(wire[:header_size], masked)
				testing.expect_value(t, error, Frame_Error.None)
				testing.expect_value(t, consumed, header_size)
				testing.expect_value(t, header.payload_length, u64(length))
				testing.expect_value(t, header.opcode, opcode)
				testing.expect_value(t, header.fin, fin)
				testing.expect_value(t, header.masked, masked)
			}
		case 1:
			input[fuzz_next(&state) % u64(len(input))] ~= u8(1) << (fuzz_next(&state) % 8)
		case 2:
			input[fuzz_next(&state) % u64(len(input))] = u8(fuzz_next(&state))
		case 3:
			input = input[:fuzz_next(&state) % u64(len(input) + 1)]
		case:
			for i in 0 ..< len(input) {
				input[i] = u8(fuzz_next(&state))
			}
			input = input[:fuzz_next(&state) % u64(len(input) + 1)]
		}

		for expect_masked in ([2]bool{false, true}) {
			header, consumed, error := frame_header_decode(input, expect_masked)

			if error != .None {
				testing.expect_value(t, consumed, 0)
				continue
			}

			accepted += 1
			testing.expect(t, consumed >= 2 && consumed <= len(input), "consumed outside the input")
			testing.expect(t, consumed <= MAX_FRAME_HEADER_SIZE, "a header longer than the maximum")
			testing.expect(t, header.payload_length < 1 << 63, "a length with the top bit set")
			testing.expect(t, header.masked == expect_masked, "the masking does not match the role")
			testing.expect(t, frame_opcode_valid(header.opcode), "an invalid opcode was accepted")

			if int(header.opcode) >= 8 {
				testing.expect(t, header.fin && header.payload_length <= 125, "a malformed control frame was accepted")
			}
		}

		// Close payloads of any shape never panic.
		if round % 8 == 0 {
			count := int(fuzz_next(&state) % 12)
			noise: [12]u8
			for i in 0 ..< count {
				noise[i] = u8(fuzz_next(&state))
			}
			_ = close_payload_validate(noise[:count])
		}
	}

	testing.expectf(t, accepted > FUZZ_ROUNDS / 10, "too few mutated headers stayed valid: %d", accepted)
}
