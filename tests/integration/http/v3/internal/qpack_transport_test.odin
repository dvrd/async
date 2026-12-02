package http3

import "core:testing"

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
		":authority",
		"example",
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
	assert(qpack_transport_init(&q, &enc, &dec, {table_capacity = 4096, blocked_streams = 4}) == nil)
	defer qpack_transport_destroy(&q)
	fields: [8]Field
	storage: [1024]u8
	_, _, _, _, waiting, _ := headers_decode(&dec, 0, block, fields[:], storage[:], .Request, true)
	testing.expect_value(t, waiting, HTTP3_Error.Blocked)
	feedback: Out_Stream

	for b in instructions {
		fragment := [1]u8{b}
		n, e, _ := qpack_feed_encoder(&q, &dec, &feedback, fragment[:])
		testing.expect(t, e == nil && n == 1)
	}

	count, _, _, ack, decoded, _ := headers_decode(&dec, 0, block, fields[:], storage[:], .Request, true)
	testing.expect(t, decoded == nil && ack && count == 5 && q.stats.decoded_inserts > 0)

	if count == 5 {
		testing.expect_value(t, fields[4].value, "nghttp3-value")
	}

	// The independent decoder consumes the actual transport encoder queue, not
	// a separately constructed substitute for its capacity/insert instructions.
	outbound: Out_Stream
	settled, _ := qpack_peer_settings(&q, &enc, &outbound, {qpack_max_table = 4096, qpack_blocked_streams = 4})
	assert(settled == nil)
	response := []Field{{":status", "200", false}, {"x-independent", "odin-value", false}}
	assert(qpack_prepare_fields(&q, &enc, &outbound, response) == nil)
	wire: [512]u8
	n, e, _ := headers_encode(&enc, 4, wire[:], response, .Response)
	testing.expect_value(t, e, nil)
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
