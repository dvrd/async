package http3

import "core:fmt"
import "core:testing"

@(test)
qpack_transport_negotiation_blocking_feedback_and_cancellation :: proc(t: ^testing.T) {
	sender, receiver: Qpack_Transport
	enc, unused_encoder: Encoder
	dec, unused_decoder: Decoder
	testing.expect_value(
		t,
		qpack_transport_init(&sender, &enc, &unused_decoder, {table_capacity = 256, blocked_streams = 2}).kind,
		.None,
	)
	defer qpack_transport_destroy(&sender)
	testing.expect_value(
		t,
		qpack_transport_init(&receiver, &unused_encoder, &dec, {table_capacity = 4096, blocked_streams = 2}).kind,
		.None,
	)
	defer qpack_transport_destroy(&receiver)
	instructions, feedback: Out_Stream
	testing.expect_value(
		t,
		qpack_peer_settings(&sender, &enc, &instructions, {qpack_max_table = 4096, qpack_blocked_streams = 2}).kind,
		.None,
	)
	fields := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "fixture.invalid", false},
		{":path", "/", false},
		{"x-repeat", "same-value", false},
		{"authorization", "Bearer synthetic", false},
		{"cookie", "session=synthetic", false},
	}

	testing.expect_value(t, qpack_prepare_fields(&sender, &enc, &instructions, fields).kind, .None)
	testing.expect(t, fields[5].never_indexed && fields[6].never_indexed)
	_, _, secret, _ := table_find(&enc.table, "authorization", "Bearer synthetic")
	testing.expect(t, !secret)
	block: [1024]u8
	n, e := headers_encode(&enc, 0, block[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
	decoded: [16]Field
	storage: [1024]u8
	_, _, _, _, blocked := headers_decode(&dec, 0, block[:n], decoded[:], storage[:], .Request, true)
	testing.expect_value(t, blocked.kind, .Blocked)
	// Every byte boundary is legal. Capacity and insert instructions accumulate
	// across fragments while feedback is produced on the independent stream.
	for b in instructions.data[:instructions.n] {
		fragment := [1]u8{b}
		used, feed_error := qpack_feed_encoder(&receiver, &dec, &feedback, fragment[:])
		testing.expect(t, feed_error.kind == .None && used == 1)
	}

	count, _, _, ack, decoded_error := headers_decode(&dec, 0, block[:n], decoded[:], storage[:], .Request, true)
	testing.expect(t, decoded_error.kind == .None && count == len(fields) && ack)
	testing.expect_value(t, qpack_ack_section(&receiver, &feedback, 0).kind, .None)
	_, e = qpack_feed_decoder(&sender, &enc, feedback.data[:feedback.n])
	testing.expect_value(t, e.kind, .None)

	for ref in enc.outstanding {
		testing.expect(t, !ref.used)
	}

	testing.expect_value(t, enc.known_received, enc.table.insert_count)
	// A second retained section can be cancelled without leaking table references.
	_, e = headers_encode(&enc, 4, block[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
	feedback.n = 0
	feedback.sent = 0
	testing.expect_value(t, qpack_cancel_section(&receiver, &dec, &feedback, 4).kind, .None)
	_, e = qpack_feed_decoder(&sender, &enc, feedback.data[:feedback.n])
	testing.expect_value(t, e.kind, .None)

	for ref in enc.outstanding {
		testing.expect(t, !ref.used)
	}
}

@(test)
qpack_transport_peer_maximum_is_distinct_from_local_encoder_budget :: proc(t: ^testing.T) {
	sender, receiver: Qpack_Transport
	enc, unused_enc: Encoder
	dec, unused_dec: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused_dec, {table_capacity = 128, blocked_streams = 1}).kind == .None)
	defer qpack_transport_destroy(&sender)
	assert(
		qpack_transport_init(&receiver, &unused_enc, &dec, {table_capacity = 4096, blocked_streams = 1}).kind == .None,
	)
	defer qpack_transport_destroy(&receiver)
	instructions, feedback: Out_Stream
	assert(
		qpack_peer_settings(&sender, &enc, &instructions, {qpack_max_table = 4096, qpack_blocked_streams = 1}).kind ==
		.None,
	)

	for i in 0 ..< 12 {
		value := fmt.tprintf("value-%d", i)
		fields := []Field{{"x-repeat", value, false}}
		assert(qpack_prepare_fields(&sender, &enc, &instructions, fields).kind == .None)
		_, e := qpack_feed_encoder(&receiver, &dec, &feedback, instructions.data[:instructions.n])
		assert(e.kind == .None)
		instructions.n = 0
		instructions.sent = 0
		_, e = qpack_feed_decoder(&sender, &enc, feedback.data[:feedback.n])
		assert(e.kind == .None)
		feedback.n = 0
		feedback.sent = 0
	}

	testing.expect(t, enc.table.insert_count >= 12 && enc.table.capacity == 128 && enc.peer_max_capacity == 4096)
	fields := []Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"x-repeat", "value-11", false},
	}

	wire: [512]u8
	n, e := headers_encode(&enc, 0, wire[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
	result: [8]Field
	strings: [512]u8
	count, _, _, ack, decode_error := headers_decode(&dec, 0, wire[:n], result[:], strings[:], .Request, true)
	testing.expect(t, decode_error.kind == .None && ack && count == 4)

	if count == 4 {
		testing.expect_value(t, result[3].value, "value-11")
	}
}

@(test)
qpack_transport_feedback_backpressure_preserves_unconsumed_bytes :: proc(t: ^testing.T) {
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 1}).kind == .None)
	defer qpack_transport_destroy(&q)
	feedback: Out_Stream
	feedback.n = len(feedback.data)
	instruction := [1]u8{0x20} // Set capacity0, not a table insertion.
	used, e := qpack_feed_encoder(&q, &dec, &feedback, instruction[:])
	testing.expect(t, e.kind == .None && used == 0 && len(q.encoder_input) == 0)
	feedback.sent = feedback.n
	used, e = qpack_feed_encoder(&q, &dec, &feedback, instruction[:])
	testing.expect(t, e.kind == .None && used == 1 && len(q.encoder_input) == 0)
}

@(test)
qpack_transport_independent_nghttp3_fragmented_instructions :: proc(t: ^testing.T) {
	if !peer_build(t) {
		return
	}

	output: [4096]u8
	encoded, ok := peer_exec(
		t,
		output[:],
		"encode",
		"4096",
		"4",
		"0",
		":method",
		"GET",
		":scheme",
		"https",
		":path",
		"/",
		"x-independent",
		"nghttp3-value",
	)

	if !ok {
		return
	}

	rest := encoded
	encoder_line, encoder_ok := take_line(&rest)
	block_line, block_ok := take_line(&rest)

	if !testing.expect(t, encoder_ok && block_ok && len(encoder_line) > 2 && len(block_line) > 2) {
		return
	}

	raw_instructions, raw_block: [2048]u8
	instructions := codec_hex(encoder_line[2:], raw_instructions[:])
	block := codec_hex(block_line[2:], raw_block[:])
	q: Qpack_Transport
	enc: Encoder
	dec: Decoder
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 4}).kind == .None)
	defer qpack_transport_destroy(&q)
	fields: [8]Field
	storage: [1024]u8
	_, _, _, _, waiting := headers_decode(&dec, 0, block, fields[:], storage[:], .Request, true)
	testing.expect_value(t, waiting.kind, .Blocked)
	feedback: Out_Stream

	for b in instructions {
		fragment := [1]u8{b}
		n, e := qpack_feed_encoder(&q, &dec, &feedback, fragment[:])
		testing.expect(t, e.kind == .None && n == 1)
	}

	count, _, _, ack, decoded := headers_decode(&dec, 0, block, fields[:], storage[:], .Request, true)
	testing.expect(t, decoded.kind == .None && ack && count == 4 && q.stats.decoded_inserts > 0)

	if count == 4 {
		testing.expect_value(t, fields[3].value, "nghttp3-value")
	}

	// The independent decoder consumes the actual transport encoder queue, not
	// a separately constructed substitute for its capacity/insert instructions.
	outbound: Out_Stream
	assert(qpack_peer_settings(&q, &enc, &outbound, {qpack_max_table = 4096, qpack_blocked_streams = 4}).kind == .None)
	response := []Field{{":status", "200", false}, {"x-independent", "odin-value", false}}
	assert(qpack_prepare_fields(&q, &enc, &outbound, response).kind == .None)
	wire: [512]u8
	n, e := headers_encode(&enc, 4, wire[:], response, .Response)
	testing.expect_value(t, e.kind, .None)
	instruction_hex: [4096]u8
	block_hex: [1024]u8
	text, peer_ok := peer_exec(
		t,
		output[:],
		"decode",
		"4096",
		"4",
		"4",
		hex_text(instruction_hex[:], outbound.data[:outbound.n]),
		hex_text(block_hex[:], wire[:n]),
	)

	if !peer_ok {
		return
	}

	stable: [1024]u8
	result, result_count, parsed := peer_fields(t, text, stable[:])
	testing.expect(t, parsed && q.stats.encoded_inserts > 0)

	if parsed {
		expect_same_fields(t, result[:result_count], response)
	}
}

// A peer may advertise a larger table and blocked allowance than this
// endpoint ever uses: the encoder takes its own capacity and keeps the
// advertised maximum, which Required Insert Counts are encoded against.
@(test)
h3_qpack_peer_settings_above_local_ceilings :: proc(t: ^testing.T) {
	sender: Qpack_Transport
	enc: Encoder
	unused: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused, {table_capacity = 256, blocked_streams = 2}).kind == .None)
	defer qpack_transport_destroy(&sender)
	instructions: Out_Stream
	peer := Peer_Settings {
		qpack_max_table       = MAX_TABLE_CAPACITY * 4,
		qpack_blocked_streams = u32(MAX_BLOCKED_STREAMS),
	}

	testing.expect_value(t, qpack_peer_settings(&sender, &enc, &instructions, peer).kind, .None)
	testing.expect_value(t, enc.peer_max_capacity, MAX_TABLE_CAPACITY * 4)
	fields := []Field{{":method", "GET", false}, {":scheme", "https", false}, {":path", "/", false}, {"x-repeat", "same-value", false}}
	testing.expect_value(t, qpack_prepare_fields(&sender, &enc, &instructions, fields).kind, .None)
	block: [256]u8
	_, e := headers_encode(&enc, 0, block[:], fields, .Request)
	testing.expect_value(t, e.kind, .None)
}
