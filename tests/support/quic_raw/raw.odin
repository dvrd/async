package raw

import "shared:async/quic"

PACKET_NUMBER_BYTES :: 4
TAG_BYTES :: 16
HOLD_BYTE :: 0x68
CLIENT_BIDI_STEP :: 4
INITIAL_BYTES :: 1200
INITIAL_ID_BYTES :: 8
INITIAL_NUMBER_BYTES :: 2
INITIAL_LENGTH_BYTES :: 2
INITIAL_HEADER_BYTES :: 8 + 2 * INITIAL_ID_BYTES + INITIAL_LENGTH_BYTES + INITIAL_NUMBER_BYTES

Hold :: struct {
	from:    int,
	streams: int,
	each:    int,
	first:   u64,
	step:    u64,
	sent:    int,
}

initial_ping :: proc(id: [INITIAL_ID_BYTES]u8) -> (packet: [INITIAL_BYTES]u8) {
	PING :: 1
	id := id
	h: quic.Handshake
	levels: quic.Handshake_Levels
	memory: [3][64]u8
	began := quic.handshake_init(
		&h,
		&levels,
		.Client,
		[]string{"h3"},
		memory[0][:],
		memory[1][:],
		memory[2][:],
	)

	assert(began == .None)
	defer quic.handshake_fail(&h)

	protection, installed := quic.handshake_install_initial(&h, id[:])
	assert(protection == .None && installed == .None)
	header, _, encoded := quic.long_header_encode_v1(
		packet[:],
		{
			kind = .Initial,
			destination_id = id[:],
			source_id = id[:],
			packet_number_length = INITIAL_NUMBER_BYTES,
			ciphertext_length = INITIAL_BYTES - INITIAL_HEADER_BYTES,
			length_width = INITIAL_LENGTH_BYTES,
			token_length_width = 1,
		},
	)

	assert(encoded == .None)
	assert(header == INITIAL_HEADER_BYTES)
	frames: [INITIAL_BYTES - INITIAL_HEADER_BYTES - TAG_BYTES]u8
	frames[0] = PING
	sealed, seal_error := quic.handshake_payload_seal(
		&h,
		packet[header:],
		packet[:header],
		frames[:],
		.Initial,
		0,
	)

	assert(seal_error == .None)
	assert(header + sealed == INITIAL_BYTES)
	protected := quic.handshake_header_protection_apply(&h, packet[:], .Initial)
	assert(protected == .None)

	return packet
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
	return u64(h.from + frame % h.streams) * CLIENT_BIDI_STEP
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
