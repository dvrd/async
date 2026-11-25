package websocket

import rt "base:runtime"
import "core:encoding/base64"
import "core:fmt"
import "core:mem"
import "core:strings"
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
	testing.expect(t, err.kind == .None && len(prepared) == 3)
	copy(prepared, []u8{1, 2, 3})
	testing.expect_value(t, message_finish(&state, false).kind, .None)
	testing.expect(t, !state.message_ready, "truncated message delivered")

	over := Frame_Header {
		fin            = true,
		opcode         = .Continuation,
		payload_length = 6,
	}

	prepared, err = message_prepare(&state, over, 8)
	testing.expect(t, err.kind == .Message_Oversized && prepared == nil, "oversize message accepted")
	testing.expect_value(t, len(state.message), 3)

	message_release(&state)
	text := Frame_Header {
		fin            = true,
		opcode         = .Text,
		payload_length = 1,
	}

	prepared, err = message_prepare(&state, text, 4)
	testing.expect(t, err.kind == .None && len(prepared) == 1)
	prepared[0] = 0xff
	testing.expect_value(t, message_finish(&state, true).kind, .Invalid_UTF8)
	testing.expect(t, !state.message_ready, "malformed text accepted")

	message_release(&state)
	binary := Frame_Header {
		fin            = true,
		opcode         = .Binary,
		payload_length = 2,
	}

	prepared, err = message_prepare(&state, binary, 2)
	testing.expect(t, err.kind == .None)
	copy(prepared, []u8{'o', 'k'})
	testing.expect_value(t, message_finish(&state, true).kind, .None)
	opcode, count, deliver_err := message_deliver(&state, []u8{})
	testing.expect(t, deliver_err.kind == .Destination_Undersized && count == 2 && state.message_ready)
	out: [2]u8
	opcode, count, deliver_err = message_deliver(&state, out[:])
	testing.expect(t, deliver_err.kind == .None && opcode == .Binary && count == 2 && string(out[:]) == "ok")
	testing.expect(t, !state.message_ready)

	testing.expect_value(t, message_validate(.Binary, []u8{1, 2, 3}, 2).kind, .Message_Oversized)
	testing.expect_value(t, message_validate(.Text, []u8{0xff}, 4).kind, .Invalid_UTF8)
	testing.expect_value(t, message_validate(.Binary, []u8{1, 2}, 2).kind, .None)
	testing.expect_value(t, message_validate(.Ping, []u8{1}, 2).kind, .Invalid_Message_Type)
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

@(test)
upgrade_accept_matches_rfc_example :: proc(t: ^testing.T) {
	accept := upgrade_accept_encoded("dGhlIHNhbXBsZSBub25jZQ==")
	testing.expect_value(t, string(accept[:]), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
}

@(test)
upgrade_response_rejects :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	accept := upgrade_accept(key)
	accept_line := fmt.tprintf("Sec-WebSocket-Accept: %s\r\n", string(accept[:]))
	STATUS :: "HTTP/1.1 101 Switching Protocols\r\n"
	UPGRADE :: "Upgrade: websocket\r\n"
	CONNECTION :: "Connection: Upgrade\r\n"
	HEADERS :: STATUS + UPGRADE + CONNECTION

	cases := [?]struct {response: string, expected: Upgrade_Error} {
		{fmt.tprintf("%s%s\r\n", STATUS + CONNECTION, accept_line), .Missing_Upgrade},
		{fmt.tprintf("%s%s\r\n", STATUS + UPGRADE, accept_line), .Missing_Connection},
		{HEADERS + "\r\n", .Missing_Accept},
		{HEADERS + "Sec-WebSocket-Accept: xxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n", .Invalid_Accept},
		{fmt.tprintf("%s%s%s\r\n", HEADERS, accept_line, accept_line), .Duplicate_Accept},
		{fmt.tprintf("%s%sSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", HEADERS, accept_line), .Unsupported_Extensions},
		{fmt.tprintf("%s%s\r\n", STATUS + UPGRADE + "Connection: keep-alive, Upgrade\r\n", accept_line), .None},
	}
	for row in cases {
		_, consumed, err := upgrade_response_validate(transmute([]u8)row.response, key)
		testing.expect_value(t, err, row.expected)
		testing.expect_value(t, consumed, len(row.response) if row.expected == .None else 0)
	}

	protocols := [?]struct {protocol: string, expected: Upgrade_Error} {
		{"chat", .None},
		{"other", .Unoffered_Subprotocol},
	}
	for row in protocols {
		response := fmt.tprintf("%s%sSec-WebSocket-Protocol: %s\r\n\r\n", HEADERS, accept_line, row.protocol)
		parsed, consumed, err := upgrade_response_validate(transmute([]u8)response, key, []string{"chat"})
		testing.expect_value(t, err, row.expected)
		if row.expected == .None {
			testing.expect_value(t, parsed.subprotocol, "chat")
			testing.expect_value(t, consumed, len(response))
		} else {
			testing.expect_value(t, consumed, 0)
		}
	}
}

@(test)
upgrade_request_rejects :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	base := Upgrade_Options{host = "example.com", target = "/chat", origin = "https://example.com"}
	valid := [?]struct {host, origin: string} {
		{base.host, base.origin},
		{base.host, ""},
		{base.host, "null"},
		{"[::1]", base.origin},
	}
	for row in valid {
		options := base
		options.host = row.host
		options.origin = row.origin
		dst: [256]u8
		written, err := upgrade_request_encode(dst[:], options, key)
		testing.expect_value(t, err, .None)
		testing.expect(t, written > 0)
		request := string(dst[:written])
		testing.expect(t, strings.contains(request, fmt.tprintf("Host: %s\r\n", row.host)))
		testing.expect(t, strings.contains(request, "GET /chat HTTP/1.1\r\n"))
		testing.expect(t, strings.contains(request, "Sec-WebSocket-Version: 13\r\n"))
		if row.origin == "" {
			testing.expect(t, !strings.contains(request, "Origin:"))
		} else {
			testing.expect(t, strings.contains(request, fmt.tprintf("Origin: %s\r\n", row.origin)))
		}
	}

	rejects := [?]struct {
		options:  Upgrade_Options,
		capacity: int,
		expected: Upgrade_Error,
	} {
		{{"example.com:0", base.target, base.origin, nil}, 256, .Invalid_Host},
		{{"bad host", base.target, base.origin, nil}, 256, .Invalid_Host},
		{{base.host, "chat", base.origin, nil}, 256, .Invalid_Target},
		{{base.host, "/%", base.origin, nil}, 256, .Invalid_Target},
		{{base.host, base.target, "https://example.com/path", nil}, 256, .Invalid_Origin},
		{{base.host, base.target, base.origin, []string{"chat", "chat"}}, 256, .Duplicate_Subprotocol},
		{base, 8, .Destination_Undersized},
	}
	for row in rejects {
		dst: [256]u8
		for &b in dst {
			b = 0xa5
		}
		before := dst
		written, err := upgrade_request_encode(dst[:row.capacity], row.options, key)
		testing.expect_value(t, err, row.expected)
		testing.expect_value(t, written, 0)
		testing.expect_value(t, dst, before)
	}
}

@(test)
upgrade_request_fields :: proc(t: ^testing.T) {
	key := [16]u8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	buf: [24]u8
	encoded, enc_err := base64.encode_into_buf(buf[:], key[:])
	testing.expect(t, enc_err == nil)
	testing.expect_value(t, len(encoded), 24)
	if len(encoded) != 24 {
		return
	}

	key_string := string(encoded)
	cases := [?]struct {
		key, version, upgrade, connection: string,
		expected: bool,
	} {
		{key_string, "13", "websocket", "Upgrade", true},
		{key_string, "13", "WebSocket", "keep-alive, Upgrade", true},
		{key_string, "13", "websocket, HTTP/1.1", "Upgrade", true},
		{key_string, "13", "notwebsocket", "Upgrade", false},
		{key_string, "13", "websocket", "upgrade\r", false},
		{key_string, "13", "websocket", "upgrade, bad token", false},
		{key_string, "13", "web\u017focket", "Upgrade", false},
		{key_string, "8", "websocket", "Upgrade", false},
		{key_string, "13", "websocket", "keep-alive", false},
		{key_string, "13", "WS", "Upgrade", false},
		{string(encoded[:4]), "13", "websocket", "Upgrade", false},
	}
	for row in cases {
		valid := upgrade_request_fields_valid(row.key, row.version, row.upgrade, row.connection)
		testing.expect_value(t, valid, row.expected)
	}
}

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
	testing.expect(t, prepare_error.kind == .Allocation_Failed && prepared == nil)
	testing.expect_value(t, prepare_error.allocation, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, fault.calls >= 1)
	message_release(&message)
	testing.expect_value(t, track.current_memory_allocated, baseline)

	healthy: Message_State
	prepared, prepare_error = message_prepare(&healthy, header, 16, backing)
	testing.expect(t, prepare_error.kind == .None && len(prepared) == 4)
	copy(prepared, []u8{'p', 'i', 'n', 'g'})
	testing.expect_value(t, message_finish(&healthy, true).kind, .None)
	delivered: [4]u8
	opcode, count, deliver_error := message_deliver(&healthy, delivered[:])
	testing.expect(t, deliver_error.kind == .None && opcode == .Text && count == 4 && string(delivered[:]) == "ping")
	message_release(&healthy)
	testing.expect_value(t, track.current_memory_allocated, baseline)
	testing.expect_value(t, len(track.bad_free_array), 0)

	testing.expect(t, corpus_passes == n * 2)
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
		testing.expect_value(t, err.kind, .None)
		testing.expect_value(t, len(prepared), 1)
		copy(prepared, []u8{u8(i)})
		testing.expect_value(t, message_finish(&state, fin).kind, .None)
	}

	out: [20]u8
	_, count, err := message_deliver(&state, out[:])
	testing.expect_value(t, err.kind, .None)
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
		testing.expect_value(t, err.kind, .Unexpected_Continuation)
		testing.expect(t, prepared == nil)

		prepared, err = message_prepare(&state, {opcode = .Text, payload_length = 3}, 16)
		testing.expect_value(t, err.kind, .None)
		copy(prepared, "hel")
		testing.expect_value(t, message_finish(&state, false).kind, .None)

		_, err = message_prepare(&state, {fin = true, opcode = .Text, payload_length = 2}, 16)
		testing.expect_value(t, err.kind, .Interrupted_Message)
		testing.expect_value(t, len(state.message), 3)

		_, err = message_prepare(&state, {fin = true, opcode = .Ping, payload_length = 1}, 16)
		testing.expect_value(t, err.kind, .Invalid_Message_Type)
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
		testing.expect_value(t, err.kind, .None)
		copy(prepared, row.first)
		testing.expect_value(t, message_finish(&state, false).kind, .None)

		last := Frame_Header{fin = true, opcode = .Continuation, payload_length = u64(len(row.last))}
		prepared, err = message_prepare(&state, last, 16)
		testing.expect_value(t, err.kind, .None)
		copy(prepared, row.last)
		err = message_finish(&state, true)
		testing.expect_value(t, err.kind, .None)
		testing.expect(t, state.message_ready)
		if !state.message_ready {
			continue
		}

		delivered: [8]u8
		opcode, count, deliver_err := message_deliver(&state, delivered[:])
		testing.expect_value(t, deliver_err.kind, .None)
		testing.expect_value(t, opcode, .Text)
		testing.expect_value(t, count, len(row.expected))
		testing.expect_value(t, string(delivered[:len(row.expected)]), row.expected)
		testing.expect(t, !state.message_ready)
	}

	testing.expect_value(t, message_validate(.Binary, []u8{0xff}, 4).kind, .None)
	testing.expect_value(t, message_validate(.Text, []u8{0xff}, 4).kind, .Invalid_UTF8)
}

@(test)
message_finish_drops_bad_utf8 :: proc(t: ^testing.T) {
	state: Message_State
	defer message_release(&state)

	prepared, err := message_prepare(&state, {fin = false, opcode = .Text, payload_length = 1}, 8)
	testing.expect_value(t, err.kind, .None)
	copy(prepared, []u8{0x61})
	testing.expect_value(t, message_finish(&state, false).kind, .None)
	testing.expect(t, state.fragmented)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Continuation, payload_length = 1}, 8)
	testing.expect_value(t, err.kind, .None)
	copy(prepared, []u8{0xff})
	testing.expect_value(t, message_finish(&state, true).kind, .Invalid_UTF8)
	testing.expect(t, !state.message_ready)
	testing.expect(t, !state.fragmented)
	testing.expect_value(t, len(state.message), 0)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Binary, payload_length = 2}, 8)
	testing.expect_value(t, err.kind, .None)
	copy(prepared, "ok")
	testing.expect_value(t, message_finish(&state, true).kind, .None)
	out: [8]u8
	opcode, count, deliver_err := message_deliver(&state, out[:])
	testing.expect_value(t, deliver_err.kind, .None)
	testing.expect_value(t, opcode, .Binary)
	testing.expect_value(t, count, 2)
	testing.expect_value(t, string(out[:2]), "ok")

	message_release(&state)
	prepared, err = message_prepare(&state, {fin = true, opcode = .Text, payload_length = 1}, 8)
	testing.expect_value(t, err.kind, .None)
	copy(prepared, []u8{0xff})
	testing.expect_value(t, message_finish(&state, true).kind, .Invalid_UTF8)
	testing.expect_value(t, len(state.message), 0)
	testing.expect(t, !state.fragmented)

	prepared, err = message_prepare(&state, {fin = true, opcode = .Text, payload_length = 2}, 8)
	testing.expect_value(t, err.kind, .None)
	copy(prepared, "ok")
	testing.expect_value(t, message_finish(&state, true).kind, .None)
	text_out: [8]u8
	opcode, count, deliver_err = message_deliver(&state, text_out[:])
	testing.expect_value(t, deliver_err.kind, .None)
	testing.expect_value(t, opcode, .Text)
	testing.expect_value(t, count, 2)
	testing.expect_value(t, string(text_out[:2]), "ok")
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

@(test)
ascii_classification :: proc(t: ^testing.T) {
	testing.expect(t, is_alpha(u8('a')) && is_alpha(u8('Z')) && is_alpha(rune('m')))
	testing.expect(t, !is_alpha(u8('0')) && !is_alpha(u8(' ')) && !is_alpha(u8(0xE9)))
	testing.expect(t, !is_alpha(rune('é')) && !is_alpha(rune(0xE9)))

	testing.expect(t, is_digit(u8('0')) && is_digit(u8('9')) && is_digit(rune('5')))
	testing.expect(t, !is_digit(u8('a')) && !is_digit(rune('é')))

	testing.expect(t, is_alphanumeric(u8('a')) && is_alphanumeric(u8('9')) && is_alphanumeric(rune('Z')))
	testing.expect(t, !is_alphanumeric(u8('-')) && !is_alphanumeric(rune('é')))

	testing.expect(t, is_hex_digit(u8('0')) && is_hex_digit(u8('a')) && is_hex_digit(u8('f')))
	testing.expect(t, is_hex_digit(u8('A')) && is_hex_digit(u8('F')) && is_hex_digit(rune('b')))
	testing.expect(t, !is_hex_digit(u8('g')) && !is_hex_digit(u8('G')) && !is_hex_digit(rune('é')))

	testing.expect(t, is_ows(u8(' ')) && is_ows(u8('\t')))
	testing.expect(t, !is_ows(u8('a')) && !is_ows(u8('\n')))
}
