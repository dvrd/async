package http3

import "core:fmt"
import "core:strings"
import "core:testing"
import "shared:async/quic"

@(test)
h3_frame_rfc9114 :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	data_raw: [8]u8
	data := codec_hex("0003616263", data_raw[:])
	frame, consumed, decoded, _ := frame_decode(data, 1024)
	testing.expect(t, decoded == nil && consumed == len(data) && frame.type == FRAME_DATA)
	testing.expect(t, string(frame.payload) == "abc")
	out: [8]u8
	for &b in out {
		b = 0xa5
	}
	size, encoded := frame_encode(out[:], FRAME_DATA, frame.payload)
	testing.expect(t, encoded == nil && string(out[:size]) == string(data))

	block_raw: [32]u8
	block := codec_hex("0000510b2f696e6465782e68746d6c", block_raw[:])
	testing.expect_value(t, len(block), 15)
	headers_frame: [32]u8
	hsize, herror := frame_encode(headers_frame[:], FRAME_HEADERS, block)
	testing.expect(t, herror == nil && headers_frame[0] == 0x01 && headers_frame[1] == 0x0f)
	got, hconsumed, hdecoded, _ := frame_decode(headers_frame[:hsize], 1024)
	testing.expect(t, hdecoded == nil && hconsumed == hsize && string(got.payload) == string(block))

	settings_raw: [16]u8
	settings_payload := codec_hex("0140dc0644000710", settings_raw[:])
	testing.expect_value(t, len(settings_payload), 8)
	decoded_settings: [4]Setting
	scount, serror, _ := settings_decode(settings_payload, decoded_settings[:])
	testing.expect(t, serror == nil && scount == 3)
	testing.expect(t, decoded_settings[0].id == SETTING_QPACK_MAX_TABLE_CAPACITY && decoded_settings[0].value == 220)
	testing.expect(t, decoded_settings[1].id == SETTING_MAX_FIELD_SECTION_SIZE && decoded_settings[1].value == 1024)
	testing.expect(t, decoded_settings[2].id == SETTING_QPACK_BLOCKED_STREAMS && decoded_settings[2].value == 16)
	applied, aerror, _ := settings_apply(decoded_settings[:scount])
	testing.expect(t, aerror == nil && applied.qpack_max_table == 220 && applied.qpack_blocked_streams == 16)
	section, ok := applied.max_field_section.?
	testing.expect(t, ok && section == 1024)
	wire: [16]u8
	wsize, werror, _ := settings_encode(wire[:], decoded_settings[:scount])
	testing.expect(t, werror == nil && string(wire[:wsize]) == string(settings_payload))
	framed: [24]u8
	fsize, ferror := frame_encode(framed[:], FRAME_SETTINGS, settings_payload)
	testing.expect(t, ferror == nil && fsize == 10 && framed[0] == 0x04 && framed[1] == 0x08)

	goaway_raw: [4]u8
	goaway := codec_hex("070100", goaway_raw[:])
	gframe, gconsumed, gdecoded, _ := frame_decode(goaway, 1024)
	testing.expect(
		t,
		gdecoded == nil && gconsumed == 3 && gframe.type == FRAME_GOAWAY && gframe.payload[0] == 0,
	)

	reserved := [2]u8{0x02, 0x00}
	_, consumed, decoded, _ = frame_decode(reserved[:], 1024)
	testing.expect(t, decoded == Error_Code.H3_Frame_Unexpected && consumed == 0)
	_, consumed, decoded, _ = frame_decode(reserved[:1], 1024)
	testing.expect(t, decoded == Error_Code.H3_Frame_Unexpected && consumed == 0)

	oversize := [3]u8{0x00, 0x47, 0xd0}
	oversize_scope: Error_Scope
	_, consumed, decoded, oversize_scope = frame_decode(oversize[:], 1024)
	testing.expect(
		t,
		decoded == .Limit_Exceeded && error_code(decoded, oversize_scope) == .H3_Excessive_Load && consumed == 0,
	)
	testing.expect(t, decoded != .Need_Input)

	half := [2]u8{0x00, 0x40}
	_, consumed, decoded, _ = frame_decode(half[:], 1024)
	testing.expect(t, decoded == .Need_Input && consumed == 0)

	dup_raw: [4]u8
	dup := codec_hex("01000100", dup_raw[:])
	_, serror, _ = settings_decode(dup, decoded_settings[:])
	testing.expect(t, serror == Error_Code.H3_Settings_Error)
	res_raw: [2]u8
	res := codec_hex("0200", res_raw[:])
	_, serror, _ = settings_decode(res, decoded_settings[:])
	testing.expect(t, serror == Error_Code.H3_Settings_Error)
	unknown_raw: [2]u8
	unknown := codec_hex("2103", unknown_raw[:])
	ucount, uerror, _ := settings_decode(unknown, decoded_settings[:])
	testing.expect(t, uerror == nil && ucount == 1 && decoded_settings[0].id == 0x21)
	applied, aerror, _ = settings_apply(decoded_settings[:ucount])
	testing.expect(t, aerror == nil && applied.qpack_max_table == 0 && applied.qpack_blocked_streams == 0)
	_, present := applied.max_field_section.?
	testing.expect(t, !present)

	// The peer's QPACK settings are its own ceilings: values above what this
	// endpoint will ever use are accepted, and the blocked allowance clamped.
	ceiling: [24]u8
	id_n, _ := varint_encode(ceiling[:], SETTING_QPACK_MAX_TABLE_CAPACITY)
	value_n, _ := varint_encode(ceiling[id_n:], u64(MAX_TABLE_CAPACITY) + 1)
	at := id_n + value_n
	id_n, _ = varint_encode(ceiling[at:], SETTING_QPACK_BLOCKED_STREAMS)
	value_n, _ = varint_encode(ceiling[at + id_n:], u64(MAX_BLOCKED_STREAMS) + 1)
	at += id_n + value_n
	lcount, lerror, _ := settings_decode(ceiling[:at], decoded_settings[:])
	testing.expect(t, lerror == nil && lcount == 2)
	applied, aerror, _ = settings_apply(decoded_settings[:lcount])
	testing.expect(t, aerror == nil)
	testing.expect_value(t, applied.qpack_max_table, u64(MAX_TABLE_CAPACITY) + 1)
	testing.expect_value(t, applied.qpack_blocked_streams, u32(MAX_BLOCKED_STREAMS))
	// RFC 9204 section 5 sets no upper bound: a maximum at or above 2^32 is
	// kept whole, not refused.
	id_n, _ = varint_encode(ceiling[:], SETTING_QPACK_MAX_TABLE_CAPACITY)
	value_n, _ = varint_encode(ceiling[id_n:], u64(max(u32)) + 1)
	wcount, wide_error, _ := settings_decode(ceiling[:id_n + value_n], decoded_settings[:])
	testing.expect(t, wide_error == nil && wcount == 1)
	applied, aerror, _ = settings_apply(decoded_settings[:wcount])
	testing.expect(t, aerror == nil)
	testing.expect_value(t, applied.qpack_max_table, u64(max(u32)) + 1)

	short: [1]u8 = {0xa5}
	before := short
	_, rejected := frame_encode(short[:], FRAME_DATA, []u8{1, 2, 3})
	testing.expect(t, rejected == .Destination_Undersized && short == before)
	_, rejected = frame_encode(short[:], 0x02, []u8{})
	testing.expect(t, rejected == .Invalid_Input && short == before)
}

@(test)
h3_stream_admission :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	testing.expect(t, uni_class(STREAM_CONTROL) == .Control)
	testing.expect(t, uni_class(STREAM_ENCODER) == .Encoder)
	testing.expect(t, uni_class(STREAM_DECODER) == .Decoder)
	testing.expect(t, uni_class(0x04) == .Grease && uni_class(0x21) == .Grease)

	class, id, consumed, decoded := uni_preamble([]u8{0x00})
	testing.expect(t, decoded == nil && class == .Control && consumed == 1 && id == 0)
	class, id, consumed, decoded = uni_preamble([]u8{0x01, 0x04})
	testing.expect(t, decoded == nil && class == .Push && id == 4 && consumed == 2)

	ends: Endpoint_Streams
	testing.expect(t, test_error(uni_accept(&ends, .Control)) == nil && ends.control)
	testing.expect(t, test_error(uni_accept(&ends, .Control)) == .H3_Stream_Creation_Error)
	testing.expect(t, test_error(uni_accept(&ends, .Encoder)) == nil)
	testing.expect(t, test_error(uni_accept(&ends, .Encoder)) == .H3_Stream_Creation_Error)
	testing.expect(t, test_error(uni_accept(&ends, .Decoder)) == nil)
	testing.expect(t, test_error(uni_accept(&ends, .Decoder)) == .H3_Stream_Creation_Error)
	testing.expect(t, test_error(uni_accept(&ends, .Grease)) == nil)

	control := Stream {
		class = .Control,
	}

	testing.expect(t, test_error(stream_frame(&control, .Client, 0x02)) == .H3_Frame_Unexpected)
	testing.expect(t, !control.settings_seen)
	testing.expect(t, test_error(stream_frame(&control, .Client, FRAME_DATA)) == .H3_Missing_Settings)
	testing.expect(t, test_error(stream_frame(&control, .Client, FRAME_SETTINGS)) == nil && control.settings_seen)
	testing.expect(t, test_error(stream_frame(&control, .Client, FRAME_SETTINGS)) == .H3_Frame_Unexpected)
	testing.expect(t, test_error(stream_frame(&control, .Server, FRAME_MAX_PUSH_ID)) == .H3_Frame_Unexpected)
	testing.expect(t, test_error(stream_frame(&control, .Client, FRAME_MAX_PUSH_ID)) == nil)
	// No push exists on these connections, so no push ID can be cancelled.
	testing.expect(t, test_error(stream_frame(&control, .Client, FRAME_CANCEL_PUSH)) == .H3_Id_Error)
	testing.expect(t, test_error(stream_frame(&control, .Server, FRAME_CANCEL_PUSH)) == .H3_Id_Error)
	testing.expect(t, test_error(stream_frame(&control, .Client, 0x21)) == nil)

	request := Stream {
		class = .Request,
	}

	testing.expect(t, test_error(stream_frame(&request, .Client, FRAME_DATA)) == .H3_Frame_Unexpected)
	testing.expect(t, !request.body)
	// Control-stream frames on a request stream, from either end (RFC 9114
	// sections 7.2.6 and 7.2.7).
	testing.expect(t, test_error(stream_frame(&request, .Client, FRAME_GOAWAY)) == .H3_Frame_Unexpected)
	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_GOAWAY)) == .H3_Frame_Unexpected)
	testing.expect(t, test_error(stream_frame(&request, .Client, FRAME_MAX_PUSH_ID)) == .H3_Frame_Unexpected)
	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_MAX_PUSH_ID)) == .H3_Frame_Unexpected)

	// MAX_INFORMATIONAL interim heads and the final one pass; one more
	// HEADERS frame before the final head is past the bound.
	for _ in 0 ..= MAX_INFORMATIONAL {
		testing.expect(t, test_error(stream_frame(&request, .Client, FRAME_HEADERS)) == nil)
	}

	testing.expect_value(t, request.headers, MAX_INFORMATIONAL + 1)
	saved := request
	testing.expect(t, error_code(stream_frame(&request, .Client, FRAME_HEADERS)) == .H3_Excessive_Load)
	testing.expect(t, request == saved)
	// A configured bound replaces it.
	request = Stream {
		class             = .Request,
		max_informational = 2,
	}

	for _ in 0 ..< 3 {
		testing.expect(t, test_error(stream_frame(&request, .Client, FRAME_HEADERS)) == nil)
	}

	testing.expect(t, error_code(stream_frame(&request, .Client, FRAME_HEADERS)) == .H3_Excessive_Load)
	request = Stream {
		class = .Request,
	}

	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_HEADERS)) == nil)
	testing.expect(t, test_error(stream_frame(&request, .Client, FRAME_PUSH_PROMISE)) == .H3_Frame_Unexpected)
	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_PUSH_PROMISE)) == nil)
	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_DATA)) == nil && request.body)
	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_HEADERS)) == nil && request.trailers)
	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_DATA)) == .H3_Frame_Unexpected)
	testing.expect(t, test_error(stream_frame(&request, .Server, FRAME_HEADERS)) == .H3_Frame_Unexpected)

	tunnel := Stream {
		class   = .Request,
		headers = 1,
		tunnel  = true,
	}

	testing.expect(t, test_error(stream_frame(&tunnel, .Client, FRAME_DATA)) == nil)
	testing.expect(t, test_error(stream_frame(&tunnel, .Client, FRAME_HEADERS)) == .H3_Frame_Unexpected)

	push := Stream {
		class = .Push,
	}

	testing.expect(t, test_error(stream_frame(&push, .Server, FRAME_PUSH_PROMISE)) == .H3_Frame_Unexpected)
	encoder := Stream {
		class = .Encoder,
	}

	testing.expect(t, test_error(stream_frame(&encoder, .Client, FRAME_DATA)) == .Invalid_Input)
}

Sink_Probe :: struct {
	received:       u64,
	finals, pauses: int,
	failed:         bool,
}
sink_probe_write :: proc(data: rawptr, chunk: []u8, final: bool) -> (int, Body_Status) {
	p := cast(^Sink_Probe)data

	if final {
		p.finals += 1
		return 0, .Ready
	}

	if p.pauses > 0 {
		p.pauses -= 1
		return 0, .Pending
	}

	n := min(13, len(chunk))

	for value in chunk[:n] {
		if value != 1 {
			p.failed = true
		}
	}

	p.received += u64(n)

	return n, .Ready
}
@(test)
h3_body_sink_streams_large_single_data_frame_with_partial_pending :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
	defer qpack_transport_destroy(&c.qpack)
	p := Sink_Probe {
		pauses = 2,
	}

	sink := Body_Sink {
		data  = &p,
		write = sink_probe_write,
	}

	c.request.body_sink = &sink
	s := &c.streams[0]
	s.used = true
	s.n = trailer_test_frame(c, s.buf[:], []Field{{":status", "200", false}}, .Response)
	client_parse_response(c, s)
	s.n = 0
	s.parsed = 0
	SIZE :: 128 * 1024
	at, e := varint_encode(s.buf[:], FRAME_DATA)
	assert(e == nil)
	ln, le := varint_encode(s.buf[at:], SIZE)
	assert(le == nil)
	s.n = at + ln
	client_parse_response(c, s)
	s.n = 0
	s.parsed = 0
	total := 0

	for total < SIZE {
		n := min(512, SIZE - total)

		for &v in s.buf[:n] {
			v = 1
		}

		s.n = n
		s.parsed = 0

		for s.parsed < s.n && !s.discard {
			client_parse_response(c, s)
		}

		total += n
	}

	s.fin = true
	s.n = 0
	s.parsed = 0
	client_parse_response(c, s)
	testing.expect_value(t, c.err, .None)
	testing.expect(t, c.response_ready && !c.dead && !p.failed)
	testing.expect_value(t, p.received, SIZE)
	testing.expect_value(t, c.received_bytes, SIZE)
	testing.expect_value(t, c.body_len, 0)
	testing.expect_value(t, p.finals, 1)
}
@(test)
h3_inline_body_limit_preserves_connection_for_later_exchange :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
	defer qpack_transport_destroy(&c.qpack)
	s := &c.streams[0]
	s.used = true
	c.have_status = true
	c.status = 200
	s.message = {
		headers       = 1,
		final_headers = true,
	}

	c.body_len = CLIENT_BODY
	c.received_bytes = CLIENT_BODY
	s.buf[0] = 0
	s.n = 1
	s.frame_active = true
	s.frame_kind = FRAME_DATA
	s.frame_remaining = 1
	client_parse_response(c, s)
	testing.expect_value(t, c.err, .Body_Limit)
	testing.expect(t, s.discard && c.response_ready && !c.dead)
}

@(test)
extended_connect_settings_and_explicit_directional_codec :: proc(t: ^testing.T) {
	fields := [5]Field {
		{":method", "CONNECT", false},
		{":protocol", "websocket", false},
		{":scheme", "https", false},
		{":authority", "example.invalid", false},
		{":path", "/socket", false},
	}

	testing.expect(t, test_error(section_check(fields[:], .Request)) != nil)
	testing.expect_value(t, test_error(section_check(fields[:], .Request, true)), nil)
	fields[0].value = "GET"
	testing.expect(t, test_error(section_check(fields[:], .Request, true)) != nil)
	fields[0].value = "CONNECT"
	fields[1].value = ""
	testing.expect(t, test_error(section_check(fields[:], .Request, true)) != nil)
	ordinary := [2]Field{{":method", "CONNECT", false}, {":authority", "example.invalid:443", false}}
	testing.expect_value(t, test_error(section_check(ordinary[:], .Request)), nil)

	// An extended CONNECT carries :scheme, :path and :authority, a path that
	// starts with "/", and one :protocol (RFC 9220 section 3, RFC 8441
	// section 4); each lack is a malformed request.
	fields[1].value = "websocket"

	for missing in 2 ..< 5 {
		short: [4]Field
		at := 0

		for field, i in fields {
			if i != missing {
				short[at] = field
				at += 1
			}
		}

		error, scope := section_check(short[:], .Request, true)
		testing.expectf(t, error == Error_Code.H3_Message_Error && scope == .Stream, "without %s", fields[missing].name)
	}

	for path in ([]string{"socket", "", "*"}) {
		fields[4].value = path
		testing.expectf(t, test_error(section_check(fields[:], .Request, true)) == Error_Code.H3_Message_Error, "%q", path)
	}

	fields[4].value = "/socket"
	twice := [6]Field{fields[0], fields[1], fields[2], fields[3], fields[4], {":protocol", "websocket", false}}
	testing.expect_value(t, test_error(section_check(twice[:], .Request, true)), Error_Code.H3_Message_Error)

	for method in ([]string{"GET", "POST", "connect"}) {
		fields[0].value = method
		testing.expectf(t, test_error(section_check(fields[:], .Request, true)) == Error_Code.H3_Message_Error, "%q", method)
	}

	fields[0].value = "CONNECT"
	testing.expect_value(t, test_error(section_check(fields[:], .Request, true)), nil)

	// :protocol is a token matched without regard to case (RFC 9220 section
	// 3, RFC 8441 section 4): WEBSOCKET passes, a value with a space does
	// not. A CONNECT with :scheme and :path but no :protocol is malformed.
	fields[1].value = "WEBSOCKET"
	testing.expect_value(t, test_error(section_check(fields[:], .Request, true)), nil)
	fields[1].value = "websocket mqtt"
	testing.expect_value(t, test_error(section_check(fields[:], .Request, true)), Error_Code.H3_Message_Error)
	fields[1].value = "websocket"
	unnamed := [4]Field{fields[0], fields[2], fields[3], fields[4]}
	error, scope := section_check(unnamed[:], .Request, true)
	testing.expect(t, error == Error_Code.H3_Message_Error && scope == .Stream, "a CONNECT with :scheme and :path needs :protocol")

	for value in 0 ..< 3 {
		settings := [1]Setting{{SETTING_ENABLE_CONNECT_PROTOCOL, u64(value)}}
		_, e, _ := settings_apply(settings[:])
		testing.expect(t, (e == nil) == (value < 2))
	}
}

// Fixed seed, bounded rounds: frames and SETTINGS payloads from the matching
// encoders, then flipped, inserted, overwritten and truncated copies, and raw
// noise. The decoders must return an error or a value within bounds, and never
// consume more than they were given.
FRAME_FUZZ_ROUNDS :: 300_000

@(test)
frame_decoders_survive_mutated_and_random_input :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	state := u64(0x9e3779b97f4a7c15)
	types := [?]u64{0x0, 0x1, 0x3, 0x4, 0x5, 0x7, 0xd, 0x21, 0x40, 0x1f * 3 + 0x21, 1 << 20}
	ids := [?]u64{0x1, 0x6, 0x7, 0x8, 0x9, 0x33, 0x2, 0x5, 1 << 20}

	payload: [96]u8
	wire: [128]u8
	mutated: [160]u8
	settings: [4]Setting
	accepted_frames, accepted_settings := 0, 0

	for round in 0 ..< FRAME_FUZZ_ROUNDS {
		// A SETTINGS payload from the encoder, or arbitrary bytes.
		count := int(fuzz_next(&state) % u64(len(settings) + 1))
		for i in 0 ..< count {
			settings[i] = {ids[fuzz_next(&state) % u64(len(ids))], fuzz_next(&state) % 5000}
		}
		size, _, _ := settings_encode(payload[:], settings[:count])
		type := types[fuzz_next(&state) % u64(len(types))]

		if round % 3 == 0 {
			size = int(fuzz_next(&state) % 24)
			for i in 0 ..< size {
				payload[i] = u8(fuzz_next(&state))
			}
		} else if type != 0x4 {
			size = int(fuzz_next(&state) % 24)
		}

		framed, encoded := frame_encode(wire[:], type, payload[:size])
		if encoded != nil {
			continue
		}

		input := fuzz_mutate(&state, wire[:framed], mutated[:])
		limit := u64(1) + fuzz_next(&state) % 64

		frame, consumed, error, _ := frame_decode(input, limit)
		if error == nil {
			accepted_frames += 1
			testing.expect(t, consumed > 0 && consumed <= len(input), "consumed outside the input")
			testing.expect(t, u64(len(frame.payload)) <= limit, "a payload over the limit")
			testing.expect(t, consumed >= len(frame.payload), "a payload larger than its frame")
		} else {
			testing.expect_value(t, consumed, 0)
		}

		// The SETTINGS payload decoder on the mutated bytes, whole or not.
		body := input[min(len(input), int(fuzz_next(&state) % 4)):]
		decoded: [MAX_SETTINGS]Setting
		got, settings_error, _ := settings_decode(body, decoded[:])
		if settings_error == nil {
			accepted_settings += 1
			testing.expect(t, got >= 0 && got <= MAX_SETTINGS, "more settings than allowed")
			_, _, _ = settings_apply(decoded[:got])
		} else {
			testing.expect_value(t, got, 0)
		}

		// Varints and the unidirectional stream preamble.
		value, taken, varint_error := varint_decode(input)
		testing.expect(t, taken >= 0 && taken <= len(input), "a varint consumed outside the input")
		testing.expect(t, varint_error != nil || (taken > 0 && value < 1 << 62), "a varint out of range")
		_, _, preamble, preamble_error := uni_preamble(input)
		testing.expect(t, preamble >= 0 && preamble <= len(input), "a preamble consumed outside the input")
		_ = preamble_error
	}

	testing.expectf(
		t,
		accepted_frames > FRAME_FUZZ_ROUNDS / 10 && accepted_settings > FRAME_FUZZ_ROUNDS / 20,
		"the mutations should keep some input valid: %d frames, %d settings",
		accepted_frames,
		accepted_settings,
	)
}

fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

fuzz_mutate :: proc(state: ^u64, wire: []u8, storage: []u8) -> []u8 {
	length := min(len(wire), len(storage))
	copy(storage[:length], wire[:length])

	switch fuzz_next(state) % 8 {
	case 0:
		// Raw noise.
		length = int(fuzz_next(state) % u64(min(len(storage), 40)))
		for i in 0 ..< length {
			storage[i] = u8(fuzz_next(state))
		}
		return storage[:length]
	case 1:
		// Left valid.
		return storage[:length]
	}

	for _ in 0 ..< 1 + int(fuzz_next(state) % 3) {
		switch fuzz_next(state) % 4 {
		case 0:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] ~= u8(1) << (fuzz_next(state) % 8)
			}
		case 1:
			if length < len(storage) {
				at := int(fuzz_next(state) % u64(length + 1))
				copy(storage[at + 1:length + 1], storage[at:length])
				storage[at] = u8(fuzz_next(state))
				length += 1
			}
		case 2:
			if length > 0 {
				length -= 1 + int(fuzz_next(state) % u64(min(length, 6)))
			}
		case:
			if length > 0 {
				storage[fuzz_next(state) % u64(length)] = u8(fuzz_next(state))
			}
		}
	}

	return storage[:length]
}

@(test)
h3_stream_reset_accepts_terminal_state_and_preserves_core_failure :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.adopted = true
	s.transport.initialized = true
	s.transport.phase = .Established
	slot := live_in_stream(s, 0)
	quic.new_record(&s.transport, 0)^ = {
		used  = true,
		id    = 0,
		reset = true,
	}

	testing.expect(t, live_stream_reset(s, slot, .H3_Internal_Error) && !s.dead)
	s.transport.bufs[0].reset = false
	s.transport.bufs[0].fin_sent = true
	testing.expect(t, live_stream_reset(s, slot, .H3_Internal_Error) && !s.dead)
	s.transport.phase = .Failed
	testing.expect(t, !live_stream_reset(s, slot, .H3_Internal_Error) && s.dead)
}

scope_test_response :: proc(count: int, line: u8) -> (dead: bool, err: Client_Error, ready: bool) {
	c := new(Client)
	defer free(c)
	c.head_bytes = CLIENT_HEAD_BYTES
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}, u64(c.head_bytes), c.head_bytes, CLIENT_HEAD_FIELDS) == nil)
	defer qpack_transport_destroy(&c.qpack)
	c.request.method = "GET"
	s := &c.streams[0]
	s.used = true
	s.message.class = .Request
	length := 2 + count
	at := copy(s.buf[:], []u8{0x01, 0x40 | u8(length >> 8), u8(length), 0, 0, 0xd9})

	for _ in 1 ..< count {
		s.buf[at] = line
		at += 1
	}

	s.n = at
	client_parse_response(c, s)

	return c.dead, c.err, c.response_ready
}

// A response with more fields or more octets than the client holds for one
// (CLIENT_HEAD_FIELDS, CLIENT_HEAD_BYTES) fails its exchange; the section is
// well formed and the connection lives. 0xdf is accept-encoding and 0xfa
// strict-transport-security, from the static table: 256 fit, 257 do not.
// Octets past the bound are h3_client_takes_a_response_head_up_to_its_bound.
@(test)
h3_client_response_over_its_field_limits_fails_only_the_exchange :: proc(t: ^testing.T) {
	for count in ([]int{64, 65, 128, 256}) {
		dead, err, _ := scope_test_response(count, 0xdf)
		testing.expectf(t, !dead && err == .None, "%d fields: dead %v error %v", count, dead, err)
	}

	for sample in ([][2]int{{257, 0xdf}, {300, 0xfa}}) {
		dead, err, ready := scope_test_response(sample[0], u8(sample[1]))
		testing.expectf(t, !dead && err == .Protocol && ready, "%d fields: dead %v error %v", sample[0], dead, err)
	}
}

// A request that ends before anything of it was written or encoded leaves no
// trace: no reset for a stream the transport never opened, and its ID and
// slot are free for the next request.
@(test)
h3_client_request_given_up_before_it_began_returns_its_stream :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.want_id = 8
	c.next_bidi = 12
	c.request_queued = true
	stream := &c.streams[0]
	stream.used = true
	stream.id = 8
	client_exchange_error(c, stream, .Cancelled, "cancelled", .H3_Request_Cancelled)
	testing.expect(t, c.err == .Cancelled && c.response_ready && c.request_fin)
	testing.expect_value(t, c.next_bidi, u64(8))
	testing.expect(t, !stream.used && !stream.cancel_pending)
}

@(test)
h3_settings_decode_single_pass_contract :: proc(t: ^testing.T) {
	dst: [4]Setting
	good := [?]u8{0x06, 0x40, 0x64, 0x01, 0x07}
	count, error, _ := settings_decode(good[:], dst[:])
	testing.expect(t, error == nil && count == 2)
	testing.expect(t, dst[0] == Setting{6, 100} && dst[1] == Setting{1, 7})

	// Scan errors win over an undersized destination and leave dst untouched.
	duplicate := [?]u8{0x01, 0x01, 0x01, 0x02}
	before := dst
	_, error, _ = settings_decode(duplicate[:], dst[:1])
	testing.expect(t, error == Error_Code.H3_Settings_Error)
	_, error, _ = settings_decode(duplicate[:], dst[:])
	testing.expect(t, error == Error_Code.H3_Settings_Error && dst == before)
	truncated := [?]u8{0x01}
	_, error, _ = settings_decode(truncated[:], dst[:])
	testing.expect(t, error == Error_Code.H3_Frame_Error && dst == before)

	_, error, _ = settings_decode(good[:], dst[:1])
	testing.expect_value(t, error, HTTP3_Error.Destination_Undersized)
	testing.expect(t, dst == before)
}

trailer_test_frame :: proc(c: ^Client, dst: []u8, fields: []Field, kind: Section_Kind) -> int {
	block: [2048]u8
	n, error, _ := headers_encode(&c.enc, 0, block[:], fields, kind)
	assert(error == nil)
	written, frame_error := frame_encode(dst, FRAME_HEADERS, block[:n])
	assert(frame_error == nil)

	return written
}

@(test)
h3_response_trailers_with_and_without_data_preserve_final_headers :: proc(t: ^testing.T) {
	for body in ([]string{"", "body"}) {
		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		stream := &client.streams[0]
		stream.used = true
		stream.fin = true
		length := "0"

		if len(body) > 0 {
			length = "4"
		}

		stream.n = trailer_test_frame(
			client,
			stream.buf[:],
			[]Field{{":status", "200", false}, {"content-length", length, false}},
			.Response,
		)

		if len(body) > 0 {
			n, e := frame_encode(stream.buf[stream.n:], FRAME_DATA, transmute([]u8)body)
			assert(e == nil)
			stream.n += n
		}

		stream.n += trailer_test_frame(client, stream.buf[stream.n:], []Field{{"x-checksum", "abc", false}}, .Trailer)
		client_parse_response(client, stream)
		testing.expect_value(t, client.err, .None)
		testing.expect(t, client.response_ready && !client.dead)
		testing.expect_value(t, client.status, 200)
		testing.expect_value(t, client.header_count, 1)
		testing.expect_value(t, client.trailer_count, 1)
		testing.expect_value(t, string(client.body[:client.body_len]), body)
		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

// This client never sends MAX_PUSH_ID, so a PUSH_PROMISE on a response
// stream names a push ID above its limit: H3_ID_ERROR, a connection error
// (RFC 9114 section 7.2.5).
@(test)
h3_client_response_push_promise_closes_the_connection :: proc(t: ^testing.T) {
	client := new(Client)
	defer free(client)
	assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
	defer qpack_transport_destroy(&client.qpack)
	stream := &client.streams[0]
	stream.used = true
	stream.n = trailer_test_frame(client, stream.buf[:], []Field{{":status", "200", false}}, .Response)
	stream.n += copy(stream.buf[stream.n:], []u8{u8(FRAME_PUSH_PROMISE), 0x02, 0x00, 0x00})
	client_parse_response(client, stream)
	testing.expect(t, client.dead && client.err == .Protocol)
	testing.expect_value(t, string(client.reason_buf[:client.reason_len]), "push promise")
}

// The promise is refused on its type: one whose payload (9000 octets) would
// never fit the 8192-octet stream buffer closes the connection with
// H3_ID_ERROR at once instead of waiting for input until the buffer is full
// and failing the lane with Body_Limit, nothing sent.
@(test)
h3_client_response_push_promise_is_refused_before_its_payload :: proc(t: ^testing.T) {
	client := new(Client)
	defer free(client)
	assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
	defer qpack_transport_destroy(&client.qpack)
	stream := &client.streams[0]
	stream.used = true
	stream.n = trailer_test_frame(client, stream.buf[:], []Field{{":status", "200", false}}, .Response)
	// PUSH_PROMISE, length 9000 (0x2328), the push ID and a few octets.
	stream.n += copy(stream.buf[stream.n:], []u8{u8(FRAME_PUSH_PROMISE), 0x63, 0x28, 0x00, 0x00, 0x00})
	client_parse_response(client, stream)
	testing.expect(t, client.dead && client.err == .Protocol)
	testing.expect_value(t, string(client.reason_buf[:client.reason_len]), "push promise")
}

// A response whose content is longer or shorter than its Content-Length is
// malformed (RFC 9114 section 4.1.2): the exchange fails with a protocol
// error, and the connection lives on for the next one.
@(test)
h3_client_response_body_must_match_its_content_length :: proc(t: ^testing.T) {
	for body in ([]string{"abcdef", "abcd", "ab", "", "abc"}) {
		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		stream := &client.streams[0]
		stream.used = true
		stream.fin = true
		stream.n = trailer_test_frame(
			client,
			stream.buf[:],
			[]Field{{":status", "200", false}, {"content-length", "3", false}},
			.Response,
		)

		// Two DATA frames, so a longer body passes its length within the
		// second.
		half := len(body) / 2

		for part in ([2]string{body[:half], body[half:]}) {
			if len(part) > 0 {
				n, e := frame_encode(stream.buf[stream.n:], FRAME_DATA, transmute([]u8)part)
				assert(e == nil)
				stream.n += n
			}
		}

		client_parse_response(client, stream)
		reason := string(client.reason_buf[:client.reason_len])
		testing.expectf(t, !client.dead && client.response_ready, "%q: dead %v (%q)", body, client.dead, reason)

		if len(body) == 3 {
			testing.expectf(t, client.err == .None, "%q: %v %q", body, client.err, reason)
			testing.expect_value(t, string(client.body[:client.body_len]), body)
		} else {
			testing.expectf(t, client.err == .Protocol, "%q: %v %q", body, client.err, reason)
		}

		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

// Content-Length is one field line with one decimal value: a list or a
// repeated line is malformed even when its values agree, as on HTTP/1 and
// HTTP/2. The exchange fails; the connection lives on.
@(test)
h3_client_response_content_length_is_one_value :: proc(t: ^testing.T) {
	cases := [?][]Field {
		{{":status", "200", false}, {"content-length", "3, 3", false}},
		{{":status", "200", false}, {"content-length", "3,3", false}},
		{{":status", "200", false}, {"content-length", "3", false}, {"content-length", "3", false}},
		{{":status", "200", false}, {"content-length", "3", false}},
	}

	for fields, index in cases {
		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		stream := &client.streams[0]
		stream.used = true
		stream.fin = true
		// Encoded without the sender's own check, which refuses these.
		block: [256]u8
		size, encoded := block_encode(&client.enc, 0, block[:], fields)
		assert(encoded == nil)
		written, framed := frame_encode(stream.buf[:], FRAME_HEADERS, block[:size])
		assert(framed == nil)
		stream.n = written
		n, e := frame_encode(stream.buf[stream.n:], FRAME_DATA, transmute([]u8)string("abc"))
		assert(e == nil)
		stream.n += n
		client_parse_response(client, stream)
		reason := string(client.reason_buf[:client.reason_len])
		testing.expectf(t, !client.dead && client.response_ready, "case %d: dead %v (%q)", index, client.dead, reason)

		if index == len(cases) - 1 {
			testing.expectf(t, client.err == .None, "case %d: %v %q", index, client.err, reason)
		} else {
			testing.expectf(t, client.err == .Protocol, "case %d: %v %q", index, client.err, reason)
		}

		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

// A request's Content-Length is checked with its section: a list, a
// repeated line or a value that is not decimal digits is a malformed message
// (H3_MESSAGE_ERROR on its stream).
@(test)
h3_request_content_length_is_one_value :: proc(t: ^testing.T) {
	fields := [6]Field {
		{":method", "POST", false},
		{":scheme", "https", false},
		{":authority", "example.invalid", false},
		{":path", "/", false},
		{"content-length", "3", false},
		{"content-length", "3", false},
	}

	testing.expect_value(t, test_error(section_check(fields[:5], .Request)), nil)
	error, scope := section_check(fields[:], .Request)
	testing.expectf(t, error == Error_Code.H3_Message_Error && scope == .Stream, "repeated: %v %v", error, scope)

	for bad in ([]string{"3, 3", "3,3", "", "-3", "3 "}) {
		fields[4].value = bad
		testing.expectf(t, test_error(section_check(fields[:5], .Request)) == Error_Code.H3_Message_Error, "%q", bad)
	}
}

@(test)
h3_trailers_forbid_redefining_processed_message_fields :: proc(t: ^testing.T) {
	for name in ([]string{":status", "content-length", "host", "authorization", "content-encoding", "set-cookie", "cookie", "location"}) {
		fields := []Field{{name, "value", false}}
		error, scope := trailers_check(fields)
		testing.expect_value(t, error, Error_Code.H3_Message_Error)
		testing.expect_value(t, scope, .Stream)
	}

	testing.expect_value(t, test_error(trailers_check([]Field{{"x-checksum", "abc", false}})), nil)
}

@(test)
h3_varint_rfc9000 :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	cases := [?]struct {
		value: u64,
		hex:   string,
	}{{37, "25"}, {15293, "7bbd"}, {494878333, "9d7f3e7d"}, {151288809941952652, "c2197c5eff14e88c"}}
	for item in cases {
		raw: [8]u8
		wire := codec_hex(item.hex, raw[:])
		encoded: [8]u8
		for &b in encoded {
			b = 0xa5
		}
		size, encoded_error := varint_encode(encoded[:], item.value)
		testing.expect(t, encoded_error == nil && size == len(wire))
		testing.expect(t, string(encoded[:size]) == string(wire))
		value, consumed, decoded := varint_decode(wire)
		testing.expect(t, decoded == nil && consumed == len(wire) && value == item.value)

		for cut in 0 ..< len(wire) {
			_, short_n, short := varint_decode(wire[:cut])
			testing.expect(t, short == .Need_Input && short_n == 0)
		}
	}

	nonminimal := [2]u8{0x40, 0x25}
	value, consumed, decoded := varint_decode(nonminimal[:])
	testing.expect(t, decoded == nil && value == 37 && consumed == 2)
	truncated := [1]u8{0x40}
	_, consumed, decoded = varint_decode(truncated[:])
	testing.expect(t, decoded == .Need_Input && consumed == 0)

	short: [1]u8 = {0xa5}
	before := short
	size, rejected := varint_encode(short[:], 15293)
	testing.expect(t, size == 0 && rejected == .Destination_Undersized)
	testing.expect(t, short == before)
	_, overflow := varint_encode(short[:], MAX_VARINT + 1)
	testing.expect(t, overflow == .Integer_Overflow && short == before)
}


// A control stream skips an unknown frame as its octets arrive, whatever its
// size, and still decodes the known frames around it whole. Known frames keep
// a bound of their own, and the first frame must still be SETTINGS.
@(test)
h3_control_stream_skips_unknown_frames_of_any_size :: proc(t: ^testing.T) {
	stream := Stream {
		class = .Control,
	}
	skip: u64
	settings := [?]u8{0x04, 0x00}
	frame, consumed, whole, error, _ := control_next(settings[:], &stream, .Client, &skip)
	testing.expect(t, error == nil && whole && consumed == 2 && frame.type == FRAME_SETTINGS)

	// A grease frame (0x21) of 100000 octets, larger than any stream buffer.
	SIZE :: 100000
	header: [16]u8
	at, _ := varint_encode(header[:], 0x21)
	n, _ := varint_encode(header[at:], SIZE)
	at += n
	piece: [4096]u8
	copy(piece[:], header[:at])
	_, consumed, whole, error, _ = control_next(piece[:at], &stream, .Client, &skip)
	testing.expect(t, error == nil && !whole && consumed == at && skip == SIZE)
	left := SIZE

	for left > 0 {
		_, consumed, whole, error, _ = control_next(piece[:min(left, len(piece))], &stream, .Client, &skip)
		testing.expect(t, error == nil && !whole && consumed > 0)

		if error != nil || consumed == 0 {
			return
		}

		left -= consumed
	}

	testing.expect_value(t, skip, 0)
	goaway := [?]u8{0x07, 0x01, 0x00}
	frame, consumed, whole, error, _ = control_next(goaway[:2], &stream, .Client, &skip)
	testing.expect(t, error == .Need_Input && consumed == 0)
	frame, consumed, whole, error, _ = control_next(goaway[:], &stream, .Client, &skip)
	testing.expect(t, error == nil && whole && consumed == 3 && frame.type == FRAME_GOAWAY)

	// A known frame over MAX_CONTROL_FRAME_PAYLOAD fails as soon as its
	// length is known, without waiting for the payload.
	big: [16]u8
	at, _ = varint_encode(big[:], FRAME_GOAWAY)
	n, _ = varint_encode(big[at:], MAX_CONTROL_FRAME_PAYLOAD + 1)
	big_scope: Error_Scope
	_, _, _, error, big_scope = control_next(big[:at + n], &stream, .Client, &skip)
	testing.expect_value(t, error_code(error, big_scope), Error_Code.H3_Excessive_Load)

	// The admission of a type comes before its payload: a second SETTINGS
	// is H3_FRAME_UNEXPECTED even with a malformed payload, DATA too.
	bad_settings := [?]u8{0x04, 0x04, 0x01, 0x01, 0x01, 0x02}
	_, _, _, error, _ = control_next(bad_settings[:], &stream, .Client, &skip)
	testing.expect(t, error == Error_Code.H3_Frame_Unexpected)
	data := [?]u8{0x00, 0x01, 0x00}
	_, _, _, error, _ = control_next(data[:], &stream, .Client, &skip)
	testing.expect(t, error == Error_Code.H3_Frame_Unexpected)

	// An unknown frame before SETTINGS is still H3_MISSING_SETTINGS.
	fresh := Stream {
		class = .Control,
	}
	grease := [?]u8{0x21, 0x00}
	_, _, _, error, _ = control_next(grease[:], &fresh, .Client, &skip)
	testing.expect(t, error == Error_Code.H3_Missing_Settings)
}

// Unknown settings are ignored however many there are; known ones are still
// kept and checked after them.
@(test)
h3_settings_ignore_any_number_of_unknown_identifiers :: proc(t: ^testing.T) {
	payload: [1024]u8
	at := 0

	for i in 0 ..< 200 {
		// Reserved grease identifiers 0x1f * N + 0x21.
		n, _ := varint_encode(payload[at:], 0x1f * u64(i) + 0x21)
		at += n
		payload[at] = 0
		at += 1
	}

	n, _ := varint_encode(payload[at:], SETTING_QPACK_BLOCKED_STREAMS)
	at += n
	payload[at] = 9
	at += 1
	dst: [MAX_SETTINGS]Setting
	count, error, _ := settings_decode(payload[:at], dst[:])
	testing.expect(t, error == nil && count == MAX_SETTINGS - KNOWN_SETTINGS + 1)
	applied, applied_error, _ := settings_apply(dst[:count])
	testing.expect(t, applied_error == nil && applied.qpack_blocked_streams == 9)

	// A known identifier twice is still an error after many unknown ones.
	n, _ = varint_encode(payload[at:], SETTING_QPACK_BLOCKED_STREAMS)
	at += n
	payload[at] = 9
	at += 1
	_, error, _ = settings_decode(payload[:at], dst[:])
	testing.expect(t, error == Error_Code.H3_Settings_Error)
}

// MAX_PUSH_ID may raise the limit and repeat it, never lower it.
@(test)
h3_max_push_id_cannot_decrease :: proc(t: ^testing.T) {
	ends: Endpoint_Streams
	testing.expect(t, max_push_id_receive_test(&ends, 5) == nil)
	testing.expect(t, max_push_id_receive_test(&ends, 5) == nil)
	testing.expect(t, max_push_id_receive_test(&ends, 9) == nil)
	testing.expect(t, max_push_id_receive_test(&ends, 3) == Error_Code.H3_Id_Error)
	malformed := [?]u8{0x40}
	error, _ := max_push_id_receive(&ends, malformed[:])
	testing.expect(t, error == Error_Code.H3_Frame_Error)
	// A payload with an octet after its push ID is malformed too (RFC 9114
	// section 7.1), and leaves the limit as it was.
	trailing := [?]u8{0x0a, 0x00}
	error, _ = max_push_id_receive(&ends, trailing[:])
	testing.expect(t, error == Error_Code.H3_Frame_Error)
	testing.expect(t, max_push_id_receive_test(&ends, 9) == nil)
}

max_push_id_receive_test :: proc(ends: ^Endpoint_Streams, value: u64) -> Error {
	payload: [8]u8
	n, _ := varint_encode(payload[:], value)
	error, _ := max_push_id_receive(ends, payload[:n])

	return error
}

// A request whose scheme has a mandatory authority names it in :authority or
// in Host (RFC 9114 section 4.3.1).
@(test)
h3_request_needs_an_authority_for_http_schemes :: proc(t: ^testing.T) {
	none := [?]Field{{":method", "GET", false}, {":scheme", "https", false}, {":path", "/", false}}
	error, scope := section_check(none[:], .Request)
	testing.expect(t, error == Error_Code.H3_Message_Error && scope == .Stream)
	plain := [?]Field{{":method", "GET", false}, {":scheme", "HTTP", false}, {":path", "/", false}}
	error, _ = section_check(plain[:], .Request)
	testing.expect(t, error == Error_Code.H3_Message_Error)
	empty := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "", false},
		{":path", "/", false},
	}
	error, _ = section_check(empty[:], .Request)
	testing.expect(t, error == Error_Code.H3_Message_Error)
	authority := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example", false},
		{":path", "/", false},
	}
	error, _ = section_check(authority[:], .Request)
	testing.expect(t, error == nil)
	host := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"host", "example", false},
	}
	error, _ = section_check(host[:], .Request)
	testing.expect(t, error == nil)
	// A scheme without a mandatory authority needs neither.
	other := [?]Field{{":method", "GET", false}, {":scheme", "urn", false}, {":path", "/", false}}
	error, _ = section_check(other[:], .Request)
	testing.expect(t, error == nil)
}

// A field value is field-content: a control byte other than HTAB, DEL, or SP
// or HTAB at either end makes the message malformed, in every kind of section
// (RFC 9114 section 10.3, RFC 9110 section 5.5). obs-text and inner SP and
// HTAB are field-content.
@(test)
h3_section_check_rejects_invalid_value_bytes :: proc(t: ^testing.T) {
	request := [5]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"x-test", "", false},
	}
	response := [2]Field{{":status", "200", false}, {"x-test", "", false}}
	trailer := [1]Field{{"x-test", "", false}}

	for value in ([]string{"a\x01b", "a\x1fb", "a\x7fb", "a\x00b", "a\rb", "a\nb", " v", "\tv", "v ", "v\t", " "}) {
		request[4].value, response[1].value, trailer[0].value = value, value, value

		for fields, kind in ([Section_Kind][]Field{.Request = request[:], .Response = response[:], .Trailer = trailer[:]}) {
			error, scope := section_check(fields, kind)
			testing.expectf(t, error == Error_Code.H3_Message_Error && scope == .Stream, "%v %q", kind, value)
		}
	}

	for value in ([]string{"", "a b\tc", "caf\xc3\xa9", "\x80\xff"}) {
		request[4].value, response[1].value, trailer[0].value = value, value, value

		for fields, kind in ([Section_Kind][]Field{.Request = request[:], .Response = response[:], .Trailer = trailer[:]}) {
			testing.expectf(t, test_error(section_check(fields, kind)) == nil, "%v %q", kind, value)
		}
	}
}

// Each mutation of a valid request makes it malformed, a stream error
// H3_MESSAGE_ERROR (RFC 9114 sections 4.1.2, 4.2, 4.3 and 4.3.1): pseudo-header
// syntax (:method a token, :scheme RFC 3986, :path without space or fragment,
// :authority without userinfo for https), duplicate, unknown, misplaced and
// response pseudo-headers, connection-specific fields, and a Host that is
// empty, repeated or names another origin than :authority.
@(test)
h3_section_check_request_malformed :: proc(t: ^testing.T) {
	base := [5]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"x-test", "ok", false},
	}

	mutations := []struct {
		index:       int,
		name, value: string,
	} {
		{0, ":method", ""},
		{0, ":method", "GET /"},
		{0, ":method", "G\xc3\x89T"},
		{1, ":scheme", ""},
		{1, ":scheme", "1https"},
		{1, ":scheme", "http s"},
		{2, ":authority", ""},
		{2, ":authority", "user@example.org"},
		{2, ":authority", "exa mple.org"},
		{2, ":authority", "[garbage]"},
		{2, ":authority", "a:b:c"},
		{2, ":authority", "a:xyz"},
		{2, ":authority", "a%GG"},
		{2, ":authority", "a/evil"},
		{2, ":authority", "a:"},
		{2, ":authority", "a:0"},
		{2, ":authority", "a:00"},
		{2, ":authority", "[::1]:"},
		{2, ":authority", "[::1]:0"},
		{3, ":path", ""},
		{3, ":path", "relative"},
		{3, ":path", "/a#fragment"},
		{3, ":path", "/a b"},
		{3, ":path", "*"},
		{4, ":unknown", "a"},
		{4, ":status", "200"},
		{4, ":method", "POST"},
		{4, ":scheme", "https"},
		{4, ":authority", "example.org"},
		{4, ":path", "/"},
		{4, ":protocol", "websocket"},
		{4, "X-test", "ok"},
		{4, "x:test", "ok"},
		{4, "", "ok"},
		{4, "connection", "close"},
		{4, "proxy-connection", "x"},
		{4, "keep-alive", "x"},
		{4, "transfer-encoding", "chunked"},
		{4, "upgrade", "h3"},
		{4, "te", "gzip"},
		{4, "te", "trailers, trailers"},
		{4, "host", ""},
		{4, "host", "evil.org"},
		{4, "host", "example.org:80"},
		{4, "host", "user@example.org"},
	}

	for sample in mutations {
		fields := base
		fields[sample.index] = {sample.name, sample.value, false}
		error, scope := section_check(fields[:], .Request)
		testing.expectf(t, error == Error_Code.H3_Message_Error && scope == .Stream, "%s: %q", sample.name, sample.value)
	}

	// A pseudo-header after a regular field.
	swapped := base
	swapped[3], swapped[4] = swapped[4], swapped[3]
	testing.expect_value(t, test_error(section_check(swapped[:], .Request)), Error_Code.H3_Message_Error)

	// A second Host, even an equal one.
	hosts := [6]Field{base[0], base[1], base[2], base[3], {"host", "example.org", false}, {"host", "example.org", false}}
	testing.expect_value(t, test_error(section_check(hosts[:], .Request)), Error_Code.H3_Message_Error)
	testing.expect_value(t, test_error(section_check(hosts[:5], .Request)), nil)

	// Host alone, empty, names no authority for https.
	empty_host := [4]Field{base[0], base[1], base[3], {"host", "", false}}
	testing.expect_value(t, test_error(section_check(empty_host[:], .Request)), Error_Code.H3_Message_Error)
	// An empty :authority does not become valid through a Host.
	both := [5]Field{base[0], base[1], {":authority", "", false}, base[3], {"host", "example.org", false}}
	testing.expect_value(t, test_error(section_check(both[:], .Request)), Error_Code.H3_Message_Error)
	// A Host that stands in for :authority names a service: an empty port or
	// port 0 is malformed, as HTTP/1 answers it 400.
	for host in ([]string{"example.org:", "example.org:0", "[::1]:", "[::1]:00", "example.org:65536", "[fe80::1%25eth0]"}) {
		alone := [4]Field{base[0], base[1], base[3], {"host", host, false}}
		testing.expectf(t, test_error(section_check(alone[:], .Request)) == Error_Code.H3_Message_Error, "host %q", host)
	}
	host_port := [4]Field{base[0], base[1], base[3], {"host", "example.org:8443", false}}
	testing.expect_value(t, test_error(section_check(host_port[:], .Request)), nil)
	// reg-name labels take '_' and '~'; 65535 is the last port.
	underscore := [4]Field{base[0], base[1], base[3], {"host", "_srv.my_host~1.example:65535", false}}
	testing.expect_value(t, test_error(section_check(underscore[:], .Request)), nil)

	// A response carries :status alone; request pseudo-headers in it, or a
	// second :status, make it malformed.
	for extra in ([]Field{{":status", "200", false}, {":method", "GET", false}, {":path", "/", false}, {":unknown", "x", false}}) {
		response := [2]Field{{":status", "200", false}, extra}
		testing.expectf(t, test_error(section_check(response[:], .Response)) == Error_Code.H3_Message_Error, "%s", extra.name)
	}
}

// te is connection-specific; the one exception RFC 9114 section 4.2 makes is
// te: trailers in a request. In a response or a trailer section it is
// malformed whatever its value, as http.response_header_forbidden_h2_h3 says
// of the fields this endpoint sends.
@(test)
h3_section_check_refuses_te_outside_a_request :: proc(t: ^testing.T) {
	for value in ([]string{"trailers", "gzip"}) {
		response := [2]Field{{":status", "200", false}, {"te", value, false}}
		testing.expectf(t, test_error(section_check(response[:], .Response)) == Error_Code.H3_Message_Error, "response te: %s", value)
		trailer := [1]Field{{"te", value, false}}
		testing.expectf(t, test_error(section_check(trailer[:], .Trailer)) == Error_Code.H3_Message_Error, "trailer te: %s", value)
		testing.expectf(t, test_error(trailers_check(trailer[:])) == Error_Code.H3_Message_Error, "trailers_check te: %s", value)
	}

	request := [5]Field{{":method", "GET", false}, {":scheme", "https", false}, {":authority", "example.org", false}, {":path", "/", false}, {"te", "trailers", false}}
	testing.expect_value(t, test_error(section_check(request[:], .Request)), nil)
	// Transfer-coding names are case-insensitive (RFC 9112 section 7):
	// te: Trailers, which http.request_fields lets a caller send, is the one
	// allowed value in any case, as the HTTP/2 check takes it.
	for value in ([]string{"Trailers", "TRAILERS"}) {
		request[4].value = value
		testing.expectf(t, test_error(section_check(request[:], .Request)) == nil, "request te: %s", value)
	}
}

// Host equal to :authority under the normalisation of RFC 3986 (case,
// escaped unreserved bytes, IPv6 literal form, the scheme's default port),
// and the other syntax a request may use, are accepted.
@(test)
h3_section_check_request_accepted_forms :: proc(t: ^testing.T) {
	fields := [5]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"host", "example.org", false},
	}

	for pair in ([][2]string {
			{"Ex%61mple.org", "example.ORG:00443"},
			{"[2001:0db8::1]", "[2001:db8:0:0:0:0:0:1]:443"},
			{"example.org:443", "example.org"},
			{"example.org:0443", "EXAMPLE.ORG"},
			{"[v1.example]", "[V1.EXAMPLE]:443"},
		}) {
		fields[2].value, fields[4].value = pair[0], pair[1]
		testing.expectf(t, test_error(section_check(fields[:], .Request)) == nil, "%q vs %q", pair[0], pair[1])
	}

	fields[2].value, fields[4].value = "example.org", "example.org"

	for method in ([]string{"MKACTIVITY", "Foo!#$%&'*+-.^_`|~09", "get"}) {
		fields[0].value = method
		testing.expectf(t, test_error(section_check(fields[:], .Request)) == nil, "%q", method)
	}

	fields[0].value = "OPTIONS"
	fields[3].value = "*"
	testing.expect_value(t, test_error(section_check(fields[:], .Request)), nil)
	fields[0].value = "GET"
	fields[3].value = "/a%2Fb?q=%FF&x=1:@"
	testing.expect_value(t, test_error(section_check(fields[:], .Request)), nil)
	// A scheme without a mandatory authority may carry userinfo.
	fields[1].value = "custom+v1"
	fields[2].value = "user@example.org"
	testing.expect_value(t, test_error(section_check(fields[:4], .Request)), nil)
	// :path MUST NOT be empty for http or https only (RFC 9114 section
	// 4.3.1): another scheme may send an empty one, as HTTP/2 takes it.
	fields[3].value = ""
	testing.expect_value(t, test_error(section_check(fields[:4], .Request)), nil)
	fields[1].value = "https"
	fields[2].value = "example.org"
	testing.expect_value(t, test_error(section_check(fields[:4], .Request)), Error_Code.H3_Message_Error)
}

// A CONNECT names host and port in :authority and nothing else (RFC 9114
// section 4.4).
@(test)
h3_section_check_connect_target :: proc(t: ^testing.T) {
	connect := [3]Field{{":method", "CONNECT", false}, {":authority", "proxy.example:8443", false}, {"host", "proxy.example:8443", false}}
	testing.expect_value(t, test_error(section_check(connect[:2], .Request)), nil)
	testing.expect_value(t, test_error(section_check(connect[:], .Request)), nil)

	for authority in ([]string{"proxy.example", "proxy.example:", "user@proxy.example:443", ""}) {
		connect[1].value = authority
		testing.expectf(t, test_error(section_check(connect[:2], .Request)) == Error_Code.H3_Message_Error, "%q", authority)
	}

	connect[1].value = "proxy.example:8443"
	connect[2].value = "other.example:8443"
	testing.expect_value(t, test_error(section_check(connect[:], .Request)), Error_Code.H3_Message_Error)
}

// A response stream that carries SETTINGS is H3_FRAME_UNEXPECTED whatever
// its payload: the type is admitted before the payload is validated.
@(test)
h3_client_response_settings_frame_is_unexpected_before_its_payload :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
	defer qpack_transport_destroy(&c.qpack)
	c.request.method = "GET"
	s := &c.streams[0]
	s.used = true
	s.message.class = .Request
	// A SETTINGS frame whose payload names one identifier twice.
	s.n = copy(s.buf[:], []u8{0x04, 0x04, 0x01, 0x01, 0x01, 0x02})
	client_parse_response(c, s)
	testing.expect(t, c.dead)
	testing.expect_value(t, string(c.reason_buf[:c.reason_len]), "control error")
}

// One frame of a response stream: a field section when type is
// FRAME_HEADERS, payload for DATA, length zero octets for any other type.
Response_Frame :: struct {
	type:    u64,
	fields:  []Field,
	payload: string,
	length:  int,
}

// Writes the frames to the client's response stream and ends it, the field
// sections encoded without the sender's own checks.
response_wire :: proc(c: ^Client, stream: ^Client_Stream, frames: []Response_Frame) {
	for frame in frames {
		payload: []u8
		block: [2048]u8
		zeros: [64]u8

		switch frame.type {
		case FRAME_HEADERS:
			n, encoded := block_encode(&c.enc, 0, block[:], frame.fields)
			assert(encoded == nil)
			payload = block[:n]
		case FRAME_DATA:
			payload = transmute([]u8)frame.payload
		case:
			payload = zeros[:frame.length]
		}

		n, e := varint_encode(stream.buf[stream.n:], frame.type)
		assert(e == nil)
		stream.n += n
		n, e = varint_encode(stream.buf[stream.n:], u64(len(payload)))
		assert(e == nil)
		stream.n += n
		stream.n += copy(stream.buf[stream.n:], payload)
	}

	stream.used = true
	stream.fin = true
}

client_saved_header :: proc(c: ^Client, name: string) -> bool {
	for i in 0 ..< c.header_count {
		h := c.header_offsets[i]

		if string(c.header_storage[h.name:h.name + h.length_name]) == name {
			return true
		}
	}

	return false
}

// Interim responses (1xx but 101) before the final one are skipped (RFC 9114
// section 4.1): the final status, fields and body are delivered, no field of
// an interim head among them. Up to Client_Request.max_informational
// interim heads (MAX_INFORMATIONAL when zero) are followed; one more fails
// the exchange with Capacity, as over HTTP/1.1 and HTTP/2, and not the
// connection.
@(test)
h3_client_skips_interim_responses_before_the_final_one :: proc(t: ^testing.T) {
	final := Response_Frame {
		type   = FRAME_HEADERS,
		fields = {{":status", "200", false}, {"content-length", "2", false}},
	}
	body := Response_Frame {
		type    = FRAME_DATA,
		payload = "ab",
	}
	early := Response_Frame {
		type   = FRAME_HEADERS,
		fields = {{":status", "103", false}, {"link", "</style.css>; rel=preload", false}},
	}
	Case :: struct {
		statuses: []string,
		repeat:   int,
		valid:    bool,
		limit:    int,
	}

	for sample in ([]Case {
			{{"100"}, 1, true, 0},
			{{"103"}, 1, true, 0},
			{{"102", "104", "103", "100"}, 1, true, 0},
			{{"103"}, MAX_INFORMATIONAL, true, 0},
			{{"103"}, MAX_INFORMATIONAL + 1, false, 0},
			{{"103"}, 2, true, 2},
			{{"103"}, 3, false, 2},
			{{"103"}, 20, true, 20},
		}) {
		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		client.request.method = "GET"
		client.request.max_informational = sample.limit
		frames: [dynamic]Response_Frame
		defer delete(frames)
		heads := make([][2]Field, sample.repeat * len(sample.statuses))
		defer delete(heads)

		for i in 0 ..< len(heads) {
			heads[i] = {{":status", sample.statuses[i % len(sample.statuses)], false}, early.fields[1]}
			append(&frames, Response_Frame{type = FRAME_HEADERS, fields = heads[i][:]})
		}

		append(&frames, final, body)
		stream := &client.streams[0]
		response_wire(client, stream, frames[:])
		client_parse_response(client, stream)
		reason := string(client.reason_buf[:client.reason_len])
		label := fmt.tprintf("%v x%d", sample.statuses, sample.repeat)
		testing.expectf(t, !client.dead && client.response_ready, "%s: dead %v (%q)", label, client.dead, reason)

		if sample.valid {
			testing.expectf(t, client.err == .None && client.status == 200, "%s: %v %d %q", label, client.err, client.status, reason)
			testing.expect_value(t, string(client.body[:client.body_len]), "ab")
			testing.expectf(t, !client_saved_header(client, "link") && client_saved_header(client, "content-length"), "%s: interim fields kept", label)
		} else {
			testing.expectf(t, client.err == .Capacity, "%s: %v %q", label, client.err, reason)
			testing.expectf(t, client_informational_exceeded(client), "%s: not reported as the interim bound", label)
		}

		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

// A response head the client cannot accept is malformed (RFC 9114 section
// 4.1.2) and fails its exchange, the connection living on: 101, which HTTP/3
// does not support (section 4.5), a head without :status or with one that is
// not three digits from 100 (section 4.3.2), DATA before the final head
// (section 4.1), and content on a response that has none (HEAD, 204, 304).
@(test)
h3_client_refuses_malformed_response_heads :: proc(t: ^testing.T) {
	ok := Response_Frame {
		type   = FRAME_HEADERS,
		fields = {{":status", "200", false}},
	}
	data := Response_Frame {
		type    = FRAME_DATA,
		payload = "ab",
	}
	digits := strings.repeat("1", 65)
	defer delete(digits)
	statuses := [?]string{"101", digits, "20", "2000", "abc", "099", "103", "304", "204"}
	status_fields: [len(statuses)][1]Field
	heads: [len(statuses)]Response_Frame

	for status, i in statuses {
		status_fields[i] = {{":status", status, false}}
		heads[i] = {type = FRAME_HEADERS, fields = status_fields[i][:]}
	}
	Case :: struct {
		label:  string,
		method: string,
		frames: []Response_Frame,
	}

	for sample in ([]Case {
			{"101", "GET", {heads[0], ok, data}},
			{"no status", "GET", {{type = FRAME_HEADERS, fields = {{"content-type", "text/plain", false}}}, data}},
			{"65 digits", "GET", {heads[1], data}},
			{"two digits", "GET", {heads[2], data}},
			{"four digits", "GET", {heads[3], data}},
			{"letters", "GET", {heads[4], data}},
			{"below 100", "GET", {heads[5], data}},
			{"DATA after an interim head", "GET", {heads[6], data, ok}},
			{"304 with content", "GET", {heads[7], data}},
			{"204 with content", "GET", {heads[8], data}},
			{"HEAD with content", "HEAD", {ok, data}},
		}) {
		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		client.request.method = sample.method
		stream := &client.streams[0]
		response_wire(client, stream, sample.frames)
		client_parse_response(client, stream)
		reason := string(client.reason_buf[:client.reason_len])
		testing.expectf(t, !client.dead && client.response_ready, "%s: dead %v (%q)", sample.label, client.dead, reason)
		testing.expectf(t, client.err == .Protocol, "%s: %v %q", sample.label, client.err, reason)
		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

// A status from 600 to 999 is three digits but outside 100..599: RFC 9110
// section 15 says a client SHOULD process it as a 5xx, so it is a final
// response, delivered with its code verbatim and its content.
@(test)
h3_client_delivers_statuses_600_to_999 :: proc(t: ^testing.T) {
	body := Response_Frame {
		type    = FRAME_DATA,
		payload = "ab",
	}

	for status in ([]string{"600", "799", "999"}) {
		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
		client.request.method = "GET"
		fields := [2]Field{{":status", status, false}, {"content-length", "2", false}}
		stream := &client.streams[0]
		response_wire(client, stream, {{type = FRAME_HEADERS, fields = fields[:]}, body})
		client_parse_response(client, stream)
		reason := string(client.reason_buf[:client.reason_len])
		testing.expectf(t, !client.dead && client.response_ready, "%s: dead %v (%q)", status, client.dead, reason)
		testing.expectf(t, client.err == .None, "%s: %v %q", status, client.err, reason)
		testing.expect_value(t, fmt.tprintf("%d", client.status), status)
		testing.expect_value(t, string(client.body[:client.body_len]), "ab")
		qpack_transport_destroy(&client.qpack)
		free(client)
	}
}

// Frames of unknown and reserved types are skipped wherever they fall on a
// response stream (RFC 9114 sections 7.2.8 and 9): the response is delivered
// as it would be without them.
@(test)
h3_client_response_ignores_unknown_frames_anywhere :: proc(t: ^testing.T) {
	final := Response_Frame {
		type   = FRAME_HEADERS,
		fields = {{":status", "200", false}},
	}
	tail := Response_Frame {
		type   = FRAME_HEADERS,
		fields = {{"x-checksum", "abc", false}},
	}
	a := Response_Frame {
		type    = FRAME_DATA,
		payload = "a",
	}
	b := Response_Frame {
		type    = FRAME_DATA,
		payload = "b",
	}

	for type in ([]u64{0x21, 0x1f * 1000 + 0x21, 0x1f * (u64(1) << 40) + 0x21}) {
		unknown := Response_Frame {
			type   = type,
			length = 7,
		}

		for frames, index in ([][]Response_Frame {
				{unknown, final, a, b, tail},
				{final, unknown, a, b, tail},
				{final, a, unknown, b, tail},
				{final, a, b, unknown, tail},
				{final, a, b, tail, unknown},
			}) {
			client := new(Client)
			assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}) == nil)
			client.request.method = "GET"
			stream := &client.streams[0]
			response_wire(client, stream, frames)
			client_parse_response(client, stream)
			reason := string(client.reason_buf[:client.reason_len])
			testing.expectf(t, !client.dead && client.response_ready && client.err == .None, "type %x case %d: %v %q", type, index, client.err, reason)
			testing.expect_value(t, client.status, 200)
			testing.expect_value(t, string(client.body[:client.body_len]), "ab")
			testing.expect_value(t, client.trailer_count, 1)
			qpack_transport_destroy(&client.qpack)
			free(client)
		}
	}
}

// Feeds a response head of `octets` octets of field values, encoded as
// literals, through a client stream buffer as the receive loop does: a
// HEADERS frame larger than the buffer is gathered whole before it is decoded.
large_head_response :: proc(t: ^testing.T, octets: int, bound := CLIENT_HEAD_BYTES) -> (c: ^Client, s: ^Client_Stream) {
	c = new(Client)
	c.head_bytes = bound
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}, u64(c.head_bytes), c.head_bytes, CLIENT_HEAD_FIELDS) == nil)
	c.request.method = "GET"
	s = &c.streams[0]
	s.used = true
	s.message.class = .Request
	peer: Qpack_Transport
	peer_enc: Encoder
	peer_dec: Decoder
	assert(qpack_transport_init(&peer, &peer_enc, &peer_dec, {}) == nil)
	defer qpack_transport_destroy(&peer)
	value := strings.repeat("c", 4000)
	defer delete(value)
	fields := make([dynamic]Field)
	defer delete(fields)
	append(&fields, Field{":status", "200", false})
	for left := octets; left > 0; left -= len(value) {
		append(&fields, Field{"set-cookie", value[:min(left, len(value))], false})
	}
	block := make([]u8, CLIENT_HEAD_FRAME + 4096)
	defer delete(block)
	n, encoded := block_encode(&peer_enc, 0, block, fields[:])
	assert(encoded == nil)
	wire := make([]u8, n + 16)
	defer delete(wire)
	at, framed := frame_encode(wire, FRAME_HEADERS, block[:n])
	assert(framed == nil)
	for sent := 0; sent < at && !c.dead && !c.response_ready; {
		take := min(len(s.buf) - s.n, at - sent)
		copy(s.buf[s.n:], wire[sent:sent + take])
		s.n += take
		sent += take
		s.fin = sent == at
		client_parse_response(c, s)
		copy(s.buf[:], s.buf[s.parsed:s.n])
		s.n -= s.parsed
		s.parsed = 0
	}
	return
}

// The client takes a response head up to its bound (CLIENT_HEAD_BYTES of
// names and values unless Client_Request.max_head_bytes lowers it), which its
// SETTINGS_MAX_FIELD_SECTION_SIZE advertises; a HEADERS frame above its
// stream buffer (8 KiB) is gathered whole. A larger head fails only its
// exchange.
@(test)
h3_client_takes_a_response_head_up_to_its_bound :: proc(t: ^testing.T) {
	c, _ := large_head_response(t, 40 * 1024)
	testing.expectf(t, !c.dead && c.err == .None, "a 40 KiB head: dead %v error %v", c.dead, c.err)
	testing.expect_value(t, c.status, 200)
	testing.expect_value(t, c.header_count, 11)
	testing.expect_value(t, c.header_bytes, 11 * len("set-cookie") + 40 * 1024)
	qpack_transport_destroy(&c.qpack)
	free(c)

	c, _ = large_head_response(t, 40 * 1024, 32 * 1024)
	testing.expectf(t, !c.dead && c.err == .Protocol && c.response_ready, "a 40 KiB head over a 32 KiB bound: dead %v error %v", c.dead, c.err)
	qpack_transport_destroy(&c.qpack)
	free(c)
}

// The client advertises its head bound in SETTINGS_MAX_FIELD_SECTION_SIZE
// (RFC 9114 section 7.2.4.1): 64 KiB unless the request that opens the
// connection lowers it.
@(test)
h3_client_advertises_its_head_bound :: proc(t: ^testing.T) {
	for bound in ([][2]int{{0, CLIENT_HEAD_BYTES}, {16 * 1024, 16 * 1024}}) {
		c := new(Client)
		c.request.max_head_bytes = bound[0]
		testing.expect(t, client_early_setup(c))
		frame, _, decoded, _ := frame_decode(c.control.data[1:c.control.n], 1024)
		testing.expect_value(t, decoded, nil)
		settings: [8]Setting
		n, settings_error, _ := settings_decode(frame.payload, settings[:])
		testing.expect_value(t, settings_error, nil)
		peer, applied, _ := settings_apply(settings[:n])
		testing.expect_value(t, applied, nil)
		section, has_section := peer.max_field_section.?
		testing.expectf(t, has_section && section == u64(bound[1]), "advertised %v for %d", peer.max_field_section, bound[0])
		qpack_transport_destroy(&c.qpack)
		free(c)
	}
}

// D2-5: :path follows the request-target rule HTTP/1.1, HTTP/2 and HTTP/3
// share (http.request_target_valid): printable ASCII but '#', '\' only in
// the query, '%' an ordinary octet with the target kept undecoded; SP, the
// control octets, DEL and octets >= 0x80 refused. A refused :path makes the
// request malformed, an H3_MESSAGE_ERROR stream error (RFC 9114 section
// 4.1.2).
@(test)
h3_path_follows_the_request_target_rule :: proc(t: ^testing.T) {
	fields := [4]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
	}

	accepted := [?]string {
		"/a%",
		"/a%G",
		"/a%GG",
		"/%00/%2F/%2E%2e",
		"/[x]|y^z`{w}\"<>",
		"/x?q=a\\b",
		"/x?q=%zz&r=[1]",
		"/~!$&'()*+,;=:@",
	}
	for path in accepted {
		fields[3].value = path
		error, _ := section_check(fields[:], .Request)
		testing.expectf(t, error == nil, "%q: %v", path, error)
	}

	refused := [?]string {
		"/a\\b",
		"/a#b",
		"/x?q=a#b",
		"/a b",
		"/a\tb",
		"/a\x7f",
		"/a\x80",
		"/caf\xc3\xa9",
		"/x?q=\xff",
	}
	for path in refused {
		fields[3].value = path
		error, scope := section_check(fields[:], .Request)
		testing.expectf(t, error == Error_Code.H3_Message_Error && scope == .Stream, "%q: %v", path, error)
	}
}

// fields encoded (without any check), then decoded and checked as a request
// stream's HEADERS frame is: by headers_decode, with the decoder's tokens
// and facts.
decoded_section_check :: proc(fields: []Field, kind: Section_Kind, connect := false) -> Error {
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	assert(qpack_open(&enc, &dec, ee[:], es[:], er[:], de[:], ds[:], db[:], 0, 0) == nil)
	wire: [512]u8
	n, encoded := block_encode(&enc, 0, wire[:], fields)
	assert(encoded == nil)
	back: [16]Field
	storage: [512]u8
	_, _, _, _, error, _ := headers_decode(&dec, 0, wire[:n], back[:], storage[:], kind, true, connect)
	return error
}

// A section the decoder vouched for is checked by its tokens and facts, not
// its octets: every malformed request, response and trailer section
// section_check refuses is refused the same once decoded, and every valid
// one passes.
@(test)
h3_decoded_sections_are_checked_as_section_check_checks_them :: proc(t: ^testing.T) {
	base := [5]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"x-test", "ok", false},
	}
	mutations := [][2]string {
		{":method", ""}, {":method", "G\xc3\x89T"}, {":scheme", "1https"}, {":authority", "user@example.org"},
		{":path", "relative"}, {":unknown", "a"}, {":status", "200"}, {":method", "POST"},
		{":protocol", "websocket"}, {"X-test", "ok"}, {"x:test", "ok"}, {"", "ok"},
		{"connection", "close"}, {"proxy-connection", "x"}, {"keep-alive", "x"},
		{"transfer-encoding", "chunked"}, {"upgrade", "h3"}, {"te", "gzip"}, {"host", "evil.org"},
		{"content-length", "1, 1"}, {"x-test", "a\x01b"}, {"x-test", " v"}, {"x-test", "v\t"},
		{"x-test", "a\x7fb"}, {"te", "trailers"}, {"content-length", "12"}, {"host", "example.org"},
		{"x-test", "caf\xc3\xa9"}, {"accept", "*/*"}, {"user-agent", "h2load"},
	}
	for sample in mutations {
		fields := base
		fields[4] = {sample[0], sample[1], false}
		want := test_error(section_check(fields[:], .Request))
		got := decoded_section_check(fields[:], .Request)
		testing.expectf(t, got == want, "%q: %q: %v, want %v", sample[0], sample[1], got, want)
	}
	swapped := base
	swapped[3], swapped[4] = swapped[4], swapped[3]
	testing.expect_value(t, decoded_section_check(swapped[:], .Request), Error_Code.H3_Message_Error)
	lengths := [6]Field{base[0], base[1], base[2], base[3], {"content-length", "1", false}, {"content-length", "1", false}}
	testing.expect_value(t, decoded_section_check(lengths[:5], .Request), nil)
	testing.expect_value(t, decoded_section_check(lengths[:], .Request), Error_Code.H3_Message_Error)

	connect := [5]Field {
		{":method", "CONNECT", false},
		{":protocol", "websocket", false},
		{":scheme", "https", false},
		{":path", "/chat", false},
		{":authority", "example.org", false},
	}
	testing.expect_value(t, decoded_section_check(connect[:], .Request, true), nil)
	testing.expect_value(t, decoded_section_check(connect[:], .Request), Error_Code.H3_Message_Error)

	response := [3]Field{{":status", "200", false}, {"content-type", "text/plain", false}, {"x-test", "", false}}
	for value in ([]string{"", "ok", "a\x01b", " v"}) {
		response[2].value = value
		want := test_error(section_check(response[:], .Response))
		testing.expectf(t, decoded_section_check(response[:], .Response) == want, "%q", value)
	}
	for status in ([]string{"200", "20", "2x0", "099", "999"}) {
		response[0].value = status
		want := test_error(section_check(response[:2], .Response))
		testing.expectf(t, decoded_section_check(response[:2], .Response) == want, "%q", status)
	}
	trailer := [2]Field{{"x-test", "ok", false}, {":path", "/", false}}
	testing.expect_value(t, decoded_section_check(trailer[:1], .Trailer), nil)
	testing.expect_value(t, decoded_section_check(trailer[:], .Trailer), Error_Code.H3_Message_Error)
}

// Validation summarizes what a request handler needs, so nothing looks at
// the fields again: the pseudo-headers, which come first, Host and
// content-length.
@(test)
h3_section_validate_summarizes_a_request :: proc(t: ^testing.T) {
	fields := [7]Field {
		{":method", "POST", false},
		{":scheme", "https", false},
		{":path", "/up", false},
		{"host", "example.org", false},
		{"content-length", "42", false},
		{"accept", "*/*", false},
		{"content-length", "42", false},
	}
	summary, error, _ := section_validate(fields[:6], nil, false, .Request)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, summary.pseudo, 3)
	testing.expect(t, summary.method == "POST" && summary.scheme == "https" && summary.path == "/up")
	testing.expect(t, !summary.authority_present && summary.authority == "")
	testing.expect(t, summary.host_present && summary.host == "example.org")
	testing.expect_value(t, summary.content_length, 42)
	summary, error, _ = section_validate(fields[:4], nil, false, .Request)
	testing.expect(t, error == nil && summary.content_length == -1)
	_, error, _ = section_validate(fields[:], nil, false, .Request)
	testing.expect_value(t, error, Error_Code.H3_Message_Error)
}

// A section of more fields than SECTION_TOKENS is validated by name: a
// connection-specific field past the tokens is still refused.
@(test)
h3_long_sections_are_validated_past_the_tokens :: proc(t: ^testing.T) {
	limits := DEFAULT_LIMITS
	limits.max_fields = 512
	limits.max_field_section_size = 1 << 20
	enc: Encoder
	dec: Decoder
	ee, de: [8]Entry
	es, ds: [512]u8
	er: [4]Section_Ref
	db: [4]Blocked_Stream
	testing.expect(t, encoder_init(&enc, ee[:], es[:], er[:], 0, 0, limits) == nil)
	testing.expect(t, decoder_init(&dec, de[:], ds[:], db[:], 0, nil, limits) == nil)
	fields := make([]Field, SECTION_TOKENS + 44)
	defer delete(fields)
	fields[0] = {":method", "GET", false}
	fields[1] = {":scheme", "https", false}
	fields[2] = {":authority", "example.org", false}
	fields[3] = {":path", "/", false}
	for i in 4 ..< len(fields) {
		fields[i] = {"x-a", "b", false}
	}
	wire := make([]u8, 8192)
	defer delete(wire)
	back := make([]Field, len(fields))
	defer delete(back)
	storage := make([]u8, 8192)
	defer delete(storage)
	for last in ([]string{"x-a", "connection"}) {
		fields[len(fields) - 1].name = last
		n, encoded := block_encode(&enc, 0, wire, fields)
		testing.expect_value(t, encoded, nil)
		count, _, _, _, error, _ := headers_decode(&dec, 0, wire[:n], back, storage, .Request, true)
		if last == "x-a" {
			testing.expect(t, error == nil && count == len(fields))
		} else {
			testing.expect_value(t, error, Error_Code.H3_Message_Error)
		}
	}
}

// section_validate never fails open: an unknown token (zero) is looked up
// by name, so a connection-specific field given one is still refused.
@(test)
h3_section_validate_looks_up_unknown_tokens :: proc(t: ^testing.T) {
	fields := [5]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.org", false},
		{":path", "/", false},
		{"x-test", "ok", false},
	}
	unknown: [5]u8
	for name in ([]string{"connection", "te", "upgrade", "transfer-encoding", "host", "content-length"}) {
		fields[4].name = name
		fields[4].value = "x"
		_, error, _ := section_validate(fields[:], unknown[:], true, .Request)
		testing.expectf(t, error == Error_Code.H3_Message_Error, "%q", name)
	}
	fields[4] = {"x-test", "ok", false}
	_, error, _ := section_validate(fields[:], unknown[:], true, .Request)
	testing.expect_value(t, error, nil)
}
