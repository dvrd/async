package http3

import "core:testing"

@(private)
trailer_test_frame :: proc(c: ^Client, dst: []u8, fields: []Field, kind: Section_Kind) -> int {
	block: [2048]u8
	n, error := headers_encode(&c.enc, 0, block[:], fields, kind)
	assert(error.kind == .None)
	written, frame_error := frame_encode(dst, FRAME_HEADERS, block[:n])
	assert(frame_error.kind == .None)

	return written
}

@(test)
h3_response_trailers_with_and_without_data_preserve_final_headers :: proc(t: ^testing.T) {
	for body in ([]string{"", "body"}) {
		client := new(Client)
		assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}).kind == .None)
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
			assert(e.kind == .None)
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

@(test)
h3_trailers_forbid_redefining_processed_message_fields :: proc(t: ^testing.T) {
	for name in ([]string{":status", "content-length", "host", "authorization", "content-encoding", "set-cookie"}) {
		fields := []Field{{name, "value", false}}
		error := trailers_check(fields)
		testing.expect_value(t, error.code, .H3_Message_Error)
		testing.expect_value(t, error.scope, .Stream)
	}

	testing.expect_value(t, trailers_check([]Field{{"x-checksum", "abc", false}}).kind, .None)
}

@(test)
h3_late_reset_of_retired_response_does_not_fail_next_exchange :: proc(t: ^testing.T) {
	client := new(Client)
	defer free(client)
	assert(qpack_transport_init(&client.qpack, &client.enc, &client.dec, {}).kind == .None)
	defer qpack_transport_destroy(&client.qpack)
	client.transport.initialized = true
	client.transport.bufs[0] = {
		used       = true,
		id         = 0,
		recv_reset = true,
	}

	client.want_id = 4
	client.next_bidi = 8
	testing.expect(t, client_application_receive(client))
	testing.expect_value(t, client.err, .None)
	testing.expect(t, !client.response_ready && !client.dead)
}
