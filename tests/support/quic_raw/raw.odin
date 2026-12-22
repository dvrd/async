package raw

import "shared:async/quic"

PACKET_NUMBER_BYTES :: 4
TAG_BYTES :: 16
HOLD_BYTE :: 0x68
CLIENT_BIDI_STEP :: 4

Hold :: struct {
	streams: int,
	each:    int,
	first:   u64,
	step:    u64,
	sent:    int,
}

application_overhead :: proc(c: ^quic.Connection) -> int {
	return 1 + c.peer_cid_len + PACKET_NUMBER_BYTES + TAG_BYTES
}

application_room :: proc(c: ^quic.Connection, dst: []u8) -> int {
	return min(len(dst), c.max_datagram) - application_overhead(c)
}

application_seal :: proc(c: ^quic.Connection, dst: []u8, frames: []u8) -> int {
	assert(quic.established(c))
	assert(len(frames) > 0)
	assert(len(frames) <= application_room(c, dst))

	space := &c.model.spaces[int(quic.Space.Application)]
	number := space.next_send
	header, _, encoded := quic.short_header_encode_v1(
		dst,
		{
			destination_id = c.peer_cid[:c.peer_cid_len],
			packet_number = u32(number),
			packet_number_length = PACKET_NUMBER_BYTES,
			key_phase = c.hs.one_rtt_write.phase != 0,
		},
	)

	assert(encoded == .None)
	sealed, seal_error := quic.handshake_payload_seal(
		&c.hs,
		dst[header:],
		dst[:header],
		frames,
		.One_RTT,
		number,
	)

	assert(seal_error == .None)
	assert(sealed == len(frames) + TAG_BYTES)
	total := header + sealed
	protected := quic.handshake_header_protection_apply(
		&c.hs,
		dst[:total],
		.One_RTT,
		c.peer_cid_len,
	)

	assert(protected == .None)
	space.next_send = number + 1

	return total
}

hold_blocks :: proc(streams: int, window, credit: u64) -> Hold {
	assert(streams > 0)
	share := min(window, credit / u64(streams))

	assert(share > quic.POOL_BLOCK)

	return {
		streams = streams,
		each = int((share - 1) / quic.POOL_BLOCK),
		first = quic.POOL_BLOCK,
		step = quic.POOL_BLOCK,
	}
}

hold_streams :: proc(streams: int) -> Hold {
	assert(streams > 0)

	return { streams = streams, each = 1, first = 1 }
}

hold_frames :: proc(h: Hold) -> int {
	return h.streams * h.each
}

hold_done :: proc(h: Hold) -> bool {
	return h.sent == hold_frames(h)
}

hold_stream :: proc(h: Hold, frame: int) -> u64 {
	return u64(frame % h.streams) * CLIENT_BIDI_STEP
}

hold_offset :: proc(h: Hold, frame: int) -> u64 {
	return h.first + u64(frame / h.streams) * h.step
}

hold_fill :: proc(h: ^Hold, dst: []u8, limit: int) -> (int, int) {
	data := [1]u8{ HOLD_BYTE }
	bytes := 0
	frames := 0

	for frames < limit && !hold_done(h^) {
		id := hold_stream(h^, h.sent)
		offset := hold_offset(h^, h.sent)

		assert(offset > 0)
		next, fitted := quic.encode_stream(dst, bytes, id, offset, data[:], false)

		if !fitted {
			break
		}

		bytes = next
		frames += 1
		h.sent += 1
	}

	return bytes, frames
}

hold_packet :: proc(c: ^quic.Connection, h: ^Hold, dst: []u8, limit: int) -> (int, int) {
	frames: [quic.K_MIN_INITIAL_DATAGRAM]u8
	room := min(application_room(c, dst), len(frames))

	assert(room > 0)
	bytes, count := hold_fill(h, frames[:room], limit)

	if count == 0 {
		return 0, 0
	}

	return application_seal(c, dst, frames[:bytes]), count
}
