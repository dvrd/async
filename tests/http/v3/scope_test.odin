package http3

import "core:testing"
import "core:time"

// A frame over the client's own size cap on a tunnel stream is that tunnel's
// failure. The connection and the other tunnels it carries live on.
@(test)
h3_client_tunnel_frame_over_the_local_cap_fails_only_the_tunnel :: proc(t: ^testing.T) {
	for ready in ([]bool{true, false}) {
		c := new(Client)
		defer free(c)
		tunnel := new(Client_Connect)
		defer free(tunnel)
		tunnel.owner = c
		tunnel.ready = ready
		tunnel.status = 403 if ready else 0
		c.tunnels[0] = tunnel
		s := &c.streams[0]
		s.used = true
		s.message.class = .Request

		if ready {
			s.message.headers = 1
			s.message.final_headers = true
		}

		// DATA, or an unknown type before the response, declaring 10000 octets.
		wire := [5]u8{0x00 if ready else 0x21, 0x80, 0x00, 0x27, 0x10}
		s.n = copy(s.buf[:], wire[:])
		_, ok := extended_client_receive(c, s)
		testing.expectf(t, ok && !c.dead, "ready %v: connection ended", ready)
		testing.expectf(t, tunnel.stream.failed && tunnel.stream.cancelled, "ready %v: tunnel not failed", ready)
	}
}

@(private = "file")
scope_test_response :: proc(count: int, line: u8) -> (dead: bool, err: Client_Error, ready: bool) {
	c := new(Client)
	defer free(c)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}).kind == .None)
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
// fails its exchange; the section is well formed and the connection lives.
// 0xdf is accept-encoding, 0xfa strict-transport-security (static table).
@(test)
h3_client_response_over_its_field_limits_fails_only_the_exchange :: proc(t: ^testing.T) {
	dead, err, ready := scope_test_response(64, 0xdf)
	testing.expect(t, !dead && err == .None)

	for sample in ([][2]int{{65, 0xdf}, {128, 0xdf}, {129, 0xdf}, {90, 0xfa}}) {
		dead, err, ready = scope_test_response(sample[0], u8(sample[1]))
		testing.expectf(t, !dead && err == .Protocol && ready, "%d fields: dead %v error %v", sample[0], dead, err)
	}
}

// A tunnel stream that ends cleanly inside a frame header carries a truncated
// frame: a connection error (RFC 9114 section 7.1), not a wait for octets that
// never come.
@(test)
h3_server_tunnel_truncated_in_a_frame_header_is_a_frame_error :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	slot := live_in_stream(s, 0)
	slot.opened = true
	slot.extended = true
	slot.msg.class = .Request
	tunnel := new(Connect_Stream)
	tunnel.transport = &s.transport
	tunnel.accepted = true
	slot.connect = tunnel
	assert(live_slot_buffer(s, slot))
	// A DATA type whose length never arrives.
	slot.buf[0] = 0x00
	slot.contig = 1
	slot.fin = true
	testing.expect(t, !live_request_frames(s, slot) && s.dead)

	// The end may also arrive on its own, after part of a frame's content.
	s.dead = false
	slot.buf[0], slot.buf[1] = 0x00, 0x40
	slot.buf[2] = 100
	slot.contig = 3 + 50
	slot.parsed = 0
	slot.fin = false
	tunnel.frame_remaining = 0
	testing.expect(t, live_request_frames(s, slot) && !s.dead && slot.parsed == slot.contig)
	slot.fin = true
	testing.expect(t, !live_request_frames(s, slot) && s.dead)
	live_release(s, slot)
	live_slot_free(s, slot)
}

// Octets left in the slot behind a full tunnel queue are delivered once the
// handler has read, without waiting for more to arrive on the stream.
@(test)
h3_server_tunnel_resumes_after_input_backpressure :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)
	slot := &s.in_streams[0]
	slot.used = true
	slot.opened = true
	slot.msg.class = .Request
	slot.extended = true
	slot.dispatched = true
	slot.request.method = "CONNECT"
	slot.request.protocol = "websocket"
	slot.connect = new(Connect_Stream)
	slot.connect.transport = &s.transport
	slot.request.connect = slot.connect
	assert(live_slot_buffer(s, slot))
	// One DATA frame of 8292 octets: 100 more than the tunnel queue holds.
	slot.buf[0], slot.buf[1], slot.buf[2] = 0, 0x60, 0x64
	slot.contig = 3 + 8292
	assert(live_request_frames(s, slot))
	testing.expect(t, slot.connect_backpressure && slot.parsed < slot.contig)
	sink: [CONNECT_BUFFER]u8

	for slot.connect.input_n > 0 {
		_, _ = connect_read(slot.connect, sink[:])
	}

	live_send_application(s)
	testing.expect(t, !slot.connect_backpressure)
	testing.expect_value(t, slot.parsed, slot.contig)
	testing.expect_value(t, slot.connect.input_n, 100)
	live_release(s, slot)
	live_slot_free(s, slot)
}

// A DATA frame header that ends exactly where the octets read so far end is
// a wait for input, not a tunnel queue without room: reported as blocked, the
// stream would never be read again.
@(test)
h3_tunnel_frame_header_at_the_end_of_input_is_not_backpressure :: proc(t: ^testing.T) {
	tunnel := new(Connect_Stream)
	defer free(tunnel)
	header := [2]u8{0x00, 0x05}
	at := 0
	blocked, ok := connect_parse_tunnel(tunnel, header[:], &at)
	testing.expect(t, ok && !blocked)
	testing.expect_value(t, at, 2)
	testing.expect_value(t, tunnel.frame_remaining, u64(5))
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

// A full table does not give up a handshake whose address is proven and that
// is still moving: with Retry every newcomer is proven, and each would evict
// the one before it. One that has gone quiet is given up.
@(test)
h3_full_table_keeps_a_validated_handshake_in_progress :: proc(t: ^testing.T) {
	s := new(Listener)
	defer free(s)
	peers := [2]^Live{new(Live), new(Live)}
	defer free(peers[0])
	defer free(peers[1])
	touched := [2]time.Time{time.now(), time.now()}
	s.peers = peers[:]
	s.touched = touched[:]
	peers[0].retry.validated = true
	peers[1].validated = true
	testing.expect_value(t, listener_evict_candidate(s), -1)
	touched[1] = time.time_add(time.now(), -2 * LISTENER_EVICT_QUIET)
	testing.expect_value(t, listener_evict_candidate(s), 1)
	peers[0].retry.validated = false
	testing.expect_value(t, listener_evict_candidate(s), 0)
}
