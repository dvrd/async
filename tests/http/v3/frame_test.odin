package http3

import "core:testing"

@(test)
h3_frame_rfc9114 :: proc(t: ^testing.T) {
	original := context
	defer context = original
	context.allocator, context.temp_allocator = codec_guard(), codec_guard()

	data_raw: [8]u8
	data := codec_hex("0003616263", data_raw[:])
	frame, consumed, decoded := frame_decode(data, 1024)
	testing.expect(t, decoded.kind == .None && consumed == len(data) && frame.type == FRAME_DATA)
	testing.expect(t, string(frame.payload) == "abc")
	out: [8]u8
	for &b in out {
		b = 0xa5
	}
	size, encoded := frame_encode(out[:], FRAME_DATA, frame.payload)
	testing.expect(t, encoded.kind == .None && string(out[:size]) == string(data))

	block_raw: [32]u8
	block := codec_hex("0000510b2f696e6465782e68746d6c", block_raw[:])
	testing.expect_value(t, len(block), 15)
	headers_frame: [32]u8
	hsize, herror := frame_encode(headers_frame[:], FRAME_HEADERS, block)
	testing.expect(t, herror.kind == .None && headers_frame[0] == 0x01 && headers_frame[1] == 0x0f)
	got, hconsumed, hdecoded := frame_decode(headers_frame[:hsize], 1024)
	testing.expect(t, hdecoded.kind == .None && hconsumed == hsize && string(got.payload) == string(block))

	settings_raw: [16]u8
	settings_payload := codec_hex("0140dc0644000710", settings_raw[:])
	testing.expect_value(t, len(settings_payload), 8)
	decoded_settings: [4]Setting
	scount, serror := settings_decode(settings_payload, decoded_settings[:])
	testing.expect(t, serror.kind == .None && scount == 3)
	testing.expect(t, decoded_settings[0].id == SETTING_QPACK_MAX_TABLE_CAPACITY && decoded_settings[0].value == 220)
	testing.expect(t, decoded_settings[1].id == SETTING_MAX_FIELD_SECTION_SIZE && decoded_settings[1].value == 1024)
	testing.expect(t, decoded_settings[2].id == SETTING_QPACK_BLOCKED_STREAMS && decoded_settings[2].value == 16)
	applied, aerror := settings_apply(decoded_settings[:scount])
	testing.expect(t, aerror.kind == .None && applied.qpack_max_table == 220 && applied.qpack_blocked_streams == 16)
	section, ok := applied.max_field_section.?
	testing.expect(t, ok && section == 1024)
	wire: [16]u8
	wsize, werror := settings_encode(wire[:], decoded_settings[:scount])
	testing.expect(t, werror.kind == .None && string(wire[:wsize]) == string(settings_payload))
	framed: [24]u8
	fsize, ferror := frame_encode(framed[:], FRAME_SETTINGS, settings_payload)
	testing.expect(t, ferror.kind == .None && fsize == 10 && framed[0] == 0x04 && framed[1] == 0x08)

	goaway_raw: [4]u8
	goaway := codec_hex("070100", goaway_raw[:])
	gframe, gconsumed, gdecoded := frame_decode(goaway, 1024)
	testing.expect(
		t,
		gdecoded.kind == .None && gconsumed == 3 && gframe.type == FRAME_GOAWAY && gframe.payload[0] == 0,
	)

	reserved := [2]u8{0x02, 0x00}
	_, consumed, decoded = frame_decode(reserved[:], 1024)
	testing.expect(t, decoded.kind == .Protocol && decoded.code == .H3_Frame_Unexpected && consumed == 0)
	_, consumed, decoded = frame_decode(reserved[:1], 1024)
	testing.expect(t, decoded.code == .H3_Frame_Unexpected && consumed == 0)

	oversize := [3]u8{0x00, 0x47, 0xd0}
	_, consumed, decoded = frame_decode(oversize[:], 1024)
	testing.expect(t, decoded.kind == .Limit_Exceeded && decoded.code == .H3_Excessive_Load && consumed == 0)
	testing.expect(t, decoded.kind != .Need_Input)

	half := [2]u8{0x00, 0x40}
	_, consumed, decoded = frame_decode(half[:], 1024)
	testing.expect(t, decoded.kind == .Need_Input && consumed == 0)

	dup_raw: [4]u8
	dup := codec_hex("01000100", dup_raw[:])
	_, serror = settings_decode(dup, decoded_settings[:])
	testing.expect(t, serror.code == .H3_Settings_Error)
	res_raw: [2]u8
	res := codec_hex("0200", res_raw[:])
	_, serror = settings_decode(res, decoded_settings[:])
	testing.expect(t, serror.code == .H3_Settings_Error)
	unknown_raw: [2]u8
	unknown := codec_hex("2103", unknown_raw[:])
	ucount, uerror := settings_decode(unknown, decoded_settings[:])
	testing.expect(t, uerror.kind == .None && ucount == 1 && decoded_settings[0].id == 0x21)
	applied, aerror = settings_apply(decoded_settings[:ucount])
	testing.expect(t, aerror.kind == .None && applied.qpack_max_table == 0 && applied.qpack_blocked_streams == 0)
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
	lcount, lerror := settings_decode(ceiling[:at], decoded_settings[:])
	testing.expect(t, lerror.kind == .None && lcount == 2)
	applied, aerror = settings_apply(decoded_settings[:lcount])
	testing.expect(t, aerror.kind == .None)
	testing.expect_value(t, applied.qpack_max_table, MAX_TABLE_CAPACITY + 1)
	testing.expect_value(t, applied.qpack_blocked_streams, u32(MAX_BLOCKED_STREAMS))
	id_n, _ = varint_encode(ceiling[:], SETTING_QPACK_MAX_TABLE_CAPACITY)
	value_n, _ = varint_encode(ceiling[id_n:], u64(max(u32)) + 1)
	_, serror = settings_decode(ceiling[:id_n + value_n], decoded_settings[:])
	testing.expect(t, serror.code == .H3_Excessive_Load)

	short: [1]u8 = {0xa5}
	before := short
	_, rejected := frame_encode(short[:], FRAME_DATA, []u8{1, 2, 3})
	testing.expect(t, rejected.kind == .Destination_Undersized && short == before)
	_, rejected = frame_encode(short[:], 0x02, []u8{})
	testing.expect(t, rejected.kind == .Invalid_Input && short == before)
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
	testing.expect(t, decoded.kind == .None && class == .Control && consumed == 1 && id == 0)
	class, id, consumed, decoded = uni_preamble([]u8{0x01, 0x04})
	testing.expect(t, decoded.kind == .None && class == .Push && id == 4 && consumed == 2)

	ends: Endpoint_Streams
	testing.expect(t, uni_accept(&ends, .Control).kind == .None && ends.control)
	testing.expect(t, uni_accept(&ends, .Control).code == .H3_Stream_Creation_Error)
	testing.expect(t, uni_accept(&ends, .Encoder).kind == .None)
	testing.expect(t, uni_accept(&ends, .Encoder).code == .H3_Stream_Creation_Error)
	testing.expect(t, uni_accept(&ends, .Decoder).kind == .None)
	testing.expect(t, uni_accept(&ends, .Decoder).code == .H3_Stream_Creation_Error)
	testing.expect(t, uni_accept(&ends, .Grease).kind == .None)

	control := Stream {
		class = .Control,
	}

	testing.expect(t, stream_frame(&control, .Client, 0x02).code == .H3_Frame_Unexpected)
	testing.expect(t, !control.settings_seen)
	testing.expect(t, stream_frame(&control, .Client, FRAME_DATA).code == .H3_Missing_Settings)
	testing.expect(t, stream_frame(&control, .Client, FRAME_SETTINGS).kind == .None && control.settings_seen)
	testing.expect(t, stream_frame(&control, .Client, FRAME_SETTINGS).code == .H3_Frame_Unexpected)
	testing.expect(t, stream_frame(&control, .Server, FRAME_MAX_PUSH_ID).code == .H3_Frame_Unexpected)
	testing.expect(t, stream_frame(&control, .Client, FRAME_MAX_PUSH_ID).kind == .None)
	// No push exists on these connections, so no push ID can be cancelled.
	testing.expect(t, stream_frame(&control, .Client, FRAME_CANCEL_PUSH).code == .H3_Id_Error)
	testing.expect(t, stream_frame(&control, .Server, FRAME_CANCEL_PUSH).code == .H3_Id_Error)
	testing.expect(t, stream_frame(&control, .Client, 0x21).kind == .None)

	request := Stream {
		class = .Request,
	}

	testing.expect(t, stream_frame(&request, .Client, FRAME_DATA).code == .H3_Frame_Unexpected)
	testing.expect(t, !request.body)

	for _ in 0 ..< MAX_INFORMATIONAL {
		testing.expect(t, stream_frame(&request, .Client, FRAME_HEADERS).kind == .None)
	}

	testing.expect_value(t, request.headers, MAX_INFORMATIONAL)
	saved := request
	testing.expect(t, stream_frame(&request, .Client, FRAME_HEADERS).code == .H3_Excessive_Load)
	testing.expect(t, request == saved)
	request = Stream {
		class = .Request,
	}

	testing.expect(t, stream_frame(&request, .Server, FRAME_HEADERS).kind == .None)
	testing.expect(t, stream_frame(&request, .Client, FRAME_PUSH_PROMISE).code == .H3_Frame_Unexpected)
	testing.expect(t, stream_frame(&request, .Server, FRAME_PUSH_PROMISE).kind == .None)
	testing.expect(t, stream_frame(&request, .Server, FRAME_DATA).kind == .None && request.body)
	testing.expect(t, stream_frame(&request, .Server, FRAME_HEADERS).kind == .None && request.trailers)
	testing.expect(t, stream_frame(&request, .Server, FRAME_DATA).code == .H3_Frame_Unexpected)
	testing.expect(t, stream_frame(&request, .Server, FRAME_HEADERS).code == .H3_Frame_Unexpected)

	tunnel := Stream {
		class   = .Request,
		headers = 1,
		tunnel  = true,
	}

	testing.expect(t, stream_frame(&tunnel, .Client, FRAME_DATA).kind == .None)
	testing.expect(t, stream_frame(&tunnel, .Client, FRAME_HEADERS).code == .H3_Frame_Unexpected)

	push := Stream {
		class = .Push,
	}

	testing.expect(t, stream_frame(&push, .Server, FRAME_PUSH_PROMISE).code == .H3_Frame_Unexpected)
	encoder := Stream {
		class = .Encoder,
	}

	testing.expect(t, stream_frame(&encoder, .Client, FRAME_DATA).kind == .Invalid_Input)
}
