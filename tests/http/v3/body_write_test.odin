package http3

import "core:testing"
import "shared:async/quic/conn"

// One drive of a response writes as much of the body as the stream takes, a
// conn.STREAM_BYTES piece after another, so the drive's pump sends full
// packets. A writer that stopped once a DATA frame was not yet whole took one
// piece a drive, and the pump sent a packet per piece.
@(test)
h3_response_writer_fills_the_stream_on_one_drive :: proc(t: ^testing.T) {
	p := open_pair(t)
	defer close_pair(p)
	s := new(Live)
	defer free(s)
	original := p.server
	p.server = &s.transport
	defer {
		p.server = original
	}

	assert(
		conn.init(
			&s.transport,
			{
				role = .Server,
				local_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				peer_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				material = material_of(p.flight),
				limits = wide_limits(),
				windows = {send = 1 << 20, recv = 1 << 20, allocator = context.allocator},
				max_datagram = 1200,
			},
		) ==
		.None,
	)
	defer conn.destroy(&s.transport)
	pair_settle(t, p)
	n, e := conn.write(p.client, 0, []u8{1}, true)
	assert(n == 1 && e == .None)
	pair_settle(t, p)
	s.adopted = true
	assert(qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}).kind == .None)
	defer qpack_transport_destroy(&s.qpack)

	// More than one drive writes: the rest waits for the next.
	body := make([]u8, 256 * 1024)
	defer delete(body)
	slot := &s.in_streams[0]
	// No live_close runs on this bare Live: the slot's buffers (the response
	// wire among them) are freed here.
	defer live_slot_free(s, slot)
	slot.used = true
	slot.id = 0
	slot.ready = true
	slot.dispatched = true
	slot.response.status = 200
	slot.response.body = body
	live_write_response(s, slot)
	testing.expect(t, !s.dead && !slot.released)
	testing.expectf(t, slot.body_at > 32 * 1024, "%d body bytes taken on one drive", slot.body_at)
}
