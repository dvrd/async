package http3
import "core:testing"

Sink_Probe :: struct {
	received:       u64,
	finals, pauses: int,
	failed:         bool,
}
@(private)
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
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}).kind == .None)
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
	assert(e.kind == .None)
	ln, le := varint_encode(s.buf[at:], SIZE)
	assert(le.kind == .None)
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
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}).kind == .None)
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
