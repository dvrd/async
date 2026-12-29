package tests

import "core:testing"
import "core:time"
import "shared:async/budget"
import "shared:async/quic"
import raw "../../support/quic_raw"

RAW_STREAMS :: 4
RAW_BLOCKS :: RAW_STREAMS * (BULK_WINDOW / quic.POOL_BLOCK - 1)
RAW_HELD :: RAW_BLOCKS + RAW_STREAMS
RAW_STORE :: 2 * quic.STREAM_STORE_SHARE * RAW_BLOCKS
RAW_OPENED :: 2 * RAW_STREAMS
RAW_ROUNDS :: 64
RAW_CREDIT :: 1 << 20
RAW_SHARE :: 8 * quic.POOL_BLOCK

raw_pair :: proc(t: ^testing.T, store: ^Test_Stream_Store, credit: u64 = RAW_CREDIT) -> ^Pair {
	limits := wide_limits()
	limits.max_data = credit
	limits.recv_max_data = credit
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW
	p := open_pair(t, limits, false, test_store_windows(store))
	settle(t, p)
	testing.expect(t, quic.established(p.client) && quic.established(p.server))

	return p
}

raw_acknowledged :: proc(t: ^testing.T, p: ^Pair, number: u64) -> bool {
	sent := &p.client.model.spaces[int(quic.Space.Application)]

	for _ in 0 ..< RAW_ROUNDS {
		if sent.has_largest_acked && sent.largest_acked >= number {
			return true
		}

		pair_round(t, p)
	}

	return sent.has_largest_acked && sent.largest_acked >= number
}

raw_inject :: proc(t: ^testing.T, p: ^Pair, hold: ^raw.Hold, row: int) -> int {
	packet: [quic.K_MIN_INITIAL_DATAGRAM]u8
	packets := 0

	for !raw.hold_done(hold^) {
		n, frames := raw.hold_packet(p.client, hold, packet[:], row)
		testing.expect_value(t, frames, row)
		accepted := quic.ingest(p.server, us(p.link.now), p.server.model.path, packet[:n])
		testing.expect_value(t, accepted, quic.Connection_Error.None)
		packets += 1
	}

	return packets
}

@(test)
raw_packets_are_accepted_acknowledged_and_keep_the_packet_numbers_in_order :: proc(
	t: ^testing.T,
) {
	testing.set_fail_timeout(t, 30 * time.Second)
	store := test_stream_store(RAW_STORE)
	defer test_stream_store_free(store)
	p := raw_pair(t, store)
	defer close_pair(p)

	sent := &p.client.model.spaces[int(quic.Space.Application)]
	received := &p.server.model.spaces[int(quic.Space.Application)]
	idle := budget.block_pool_out(&store.pool)
	first := sent.next_send
	hold := raw.hold_blocks(RAW_STREAMS, BULK_WINDOW, RAW_CREDIT)
	testing.expect_value(t, raw.hold_frames(hold), RAW_BLOCKS)
	packets := raw_inject(t, p, &hold, RAW_STREAMS)
	last := first + u64(packets) - 1

	testing.expect_value(t, packets, RAW_BLOCKS / RAW_STREAMS)
	testing.expect_value(t, sent.next_send, last + 1)
	testing.expect(t, received.has_largest_recv)
	testing.expect_value(t, received.largest_recv, last)
	testing.expect_value(t, p.server.streams.block, quic.POOL_BLOCK)
	testing.expect_value(t, p.server.streams.held[.Recv], RAW_HELD)
	testing.expect_value(t, budget.block_pool_out(&store.pool), idle + RAW_HELD)

	for stream in 0 ..< RAW_STREAMS {
		id := u64(stream) * raw.CLIENT_BIDI_STEP
		testing.expectf(t, !quic.stream_readable(p.server, id), "stream %d became readable", id)
	}

	testing.expect(t, raw_acknowledged(t, p, last), "the injected packets were not acknowledged")
	testing.expect(t, quic.established(p.client), p.client.reason)
	testing.expect(t, quic.established(p.server), p.server.reason)

	ordinary := sent.next_send
	testing.expect_value(t, quic.queue_ping(p.client), quic.Connection_Error.None)
	n, posted := post(p, p.client, {})
	testing.expect(t, n > 0 && posted == .None, "the client sent no ordinary packet")
	testing.expect_value(t, sent.next_send, ordinary + 1)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect_value(t, received.largest_recv, ordinary)
	testing.expect(t, raw_acknowledged(t, p, ordinary), "the ordinary packet was not acknowledged")
	testing.expect(t, quic.established(p.client), p.client.reason)
	testing.expect(t, quic.established(p.server), p.server.reason)
	testing.expect_value(t, p.server.streams.held[.Recv], RAW_HELD)
}

@(test)
raw_one_byte_past_the_start_of_every_stream_holds_a_block_nobody_can_read :: proc(
	t: ^testing.T,
) {
	testing.set_fail_timeout(t, 30 * time.Second)
	store := test_stream_store(RAW_STORE)
	defer test_stream_store_free(store)
	p := raw_pair(t, store)
	defer close_pair(p)

	sent := &p.client.model.spaces[int(quic.Space.Application)]
	hold := raw.hold_streams(RAW_OPENED)
	packets := raw_inject(t, p, &hold, RAW_STREAMS)

	testing.expect_value(t, packets, RAW_OPENED / RAW_STREAMS)
	testing.expect_value(t, p.server.streams.held[.Recv], RAW_OPENED)

	for stream in 0 ..< RAW_OPENED {
		id := u64(stream) * raw.CLIENT_BIDI_STEP
		testing.expectf(t, !quic.stream_readable(p.server, id), "stream %d became readable", id)
	}

	testing.expect(t, raw_acknowledged(t, p, sent.next_send - 1), "the packet was not acknowledged")
	testing.expect(t, quic.established(p.client), p.client.reason)
	testing.expect(t, quic.established(p.server), p.server.reason)
	testing.expect_value(t, p.server.streams.held[.Recv], RAW_OPENED)
}

@(test)
raw_blocks_stay_inside_the_connection_credit :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	store := test_stream_store(RAW_STORE)
	defer test_stream_store_free(store)
	credit := u64(RAW_STREAMS * RAW_SHARE)
	p := raw_pair(t, store, credit)
	defer close_pair(p)

	sent := &p.client.model.spaces[int(quic.Space.Application)]
	hold := raw.hold_blocks(RAW_STREAMS, BULK_WINDOW, credit)
	held := RAW_STREAMS * (RAW_SHARE / quic.POOL_BLOCK - 1)
	testing.expect_value(t, raw.hold_frames(hold), held)
	packets := raw_inject(t, p, &hold, RAW_STREAMS)

	testing.expect_value(t, packets, held / RAW_STREAMS)
	testing.expect_value(t, p.server.streams.held[.Recv], held + RAW_STREAMS)
	testing.expect(t, raw_acknowledged(t, p, sent.next_send - 1), "a packet was not acknowledged")
	testing.expect(t, quic.established(p.client), p.client.reason)
	testing.expect(t, quic.established(p.server), p.server.reason)
}
