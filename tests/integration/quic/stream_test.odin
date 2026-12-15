package tests

import "core:mem"
import "core:testing"
import "core:time"
import http3 "shared:async/http/v3"
import "shared:async/quic"
import sim "../../support/quic_sim"

four_stream_limits :: proc() -> quic.Recovery_Limits {
	limits := wide_limits()
	limits.max_streams = 4
	limits.recv_max_streams = 4
	return limits
}

// One round of traffic. When nothing moves, the earliest timer fires.
pair_round :: proc(t: ^testing.T, p: ^Pair) {
	cn, ce := post(p, p.client, {})
	sn, se := post(p, p.server, {})
	testing.expect(t, (ce == .None || ce == .Congestion) && (se == .None || se == .Congestion))
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	if cn != 0 || sn != 0 {
		return
	}
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	for c in ([2]^quic.Connection{p.client, p.server}) {
		timer := quic.connection_timer(c, us(p.link.now))
		if !timer.armed {
			continue
		}
		p.link.now = max(p.link.now, tick_of(timer.at))
		if n, e := quic.connection_on_timeout(c, us(p.link.now), packet[:]); e == .None && n > 0 {
			src, dst := endpoint(c, p)
			_ = sim.send(&p.link, src, dst, packet[:n], {})
		}
	}
}

// A request and response on a client bidirectional stream, read to the end.
exchange :: proc(t: ^testing.T, p: ^Pair, id: u64) -> bool {
	got: [8]u8
	n, e := quic.write(p.client, id, []u8{'q'}, true)
	if !testing.expect(t, n == 1 && e == .None) {
		return false
	}
	settle(t, p)
	rn, fin, re := quic.read(p.server, id, got[:])
	testing.expect(t, rn == 1 && fin && re == .None)
	n, e = quic.write(p.server, id, []u8{'r'}, true)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	rn, fin, re = quic.read(p.client, id, got[:])
	testing.expect(t, rn == 1 && fin && re == .None)
	return true
}

@(test)
conn_stream_limit_is_for_life_unless_the_caller_asks_to_raise_it :: proc(t: ^testing.T) {
	p := open_pair(t, four_stream_limits(), false)
	defer close_pair(p)
	settle(t, p)
	for i in 0 ..< 4 {
		if !exchange(t, p, u64(i) * 4) {
			return
		}
	}
	settle(t, p)
	// Every record is free again, yet no MAX_STREAMS is sent and none is due.
	testing.expect_value(t, quic.remaining_stream_records(p.server), quic.CONNECTION_STREAMS)
	testing.expect(t, p.server.recv_streams == [2]u64{4, 4} && p.server.max_streams_dirty == {})
	testing.expect_value(t, quic.stream_admission(p.client, 16), quic.Connection_Error.Flow_Control)
	_, e := quic.write(p.client, 16, []u8{'q'}, true)
	testing.expect_value(t, e, quic.Connection_Error.Flow_Control)
	// A peer that opens a fifth stream anyway exceeds the limit.
	frame: [16]u8
	at, ok := quic.encode_stream(frame[:], 0, 16, 0, []u8{'q'}, true)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.Flow_Control)
}

@(test)
conn_max_streams_is_emitted_lost_and_retransmitted :: proc(t: ^testing.T) {
	p := open_pair(t, four_stream_limits(), false, {}, true)
	defer close_pair(p)
	settle(t, p)
	// Use up the four streams; finish only the first.
	for id in ([]u64{0, 4, 8, 12}) {
		_, e := quic.write(p.client, id, nil, false)
		testing.expect_value(t, e, quic.Connection_Error.None)
	}
	testing.expect_value(t, quic.stream_admission(p.client, 16), quic.Connection_Error.Flow_Control)
	got: [8]u8
	n, e := quic.write(p.client, 0, []u8{'q'}, true)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 1 && fin && re == .None)
	n, e = quic.write(p.server, 0, []u8{'r'}, true)
	testing.expect(t, n == 1 && e == .None)
	// The client's acknowledgment of the response releases the server's record
	// and makes MAX_STREAMS due. Lose the packet that carries it.
	lost := false
	for _ in 0 ..< 200 {
		if p.server.max_streams_dirty[0] && !lost {
			testing.expect_value(t, p.server.recv_streams[0], 5)
			sent, se := post(p, p.server, {drop = true})
			testing.expect(t, sent > 0 && se == .None)
			testing.expect(t, !p.server.max_streams_dirty[0])
			lost = true
			// The client has not heard of it.
			testing.expect_value(t, quic.stream_admission(p.client, 16), quic.Connection_Error.Flow_Control)
			continue
		}
		if lost && quic.stream_admission(p.client, 16) == .None {
			break
		}
		_, _, _ = quic.read(p.client, 0, got[:])
		pair_round(t, p)
	}
	testing.expect(t, lost, "MAX_STREAMS never became due")
	testing.expect_value(t, quic.stream_admission(p.client, 16), quic.Connection_Error.None)
	// Only the bidirectional limit moved, and only by the one closed stream.
	testing.expect(t, p.server.recv_streams == [2]u64{5, 4})
	testing.expect_value(t, quic.stream_admission(p.client, 20), quic.Connection_Error.Stream_Order)
	if !exchange(t, p, 16) {
		return
	}
}

@(test)
conn_raised_stream_limits_carry_many_streams_of_both_kinds :: proc(t: ^testing.T) {
	p := open_pair(t, four_stream_limits(), false, {}, true)
	defer close_pair(p)
	settle(t, p)
	got: [8]u8
	for i in 0 ..< 3 * quic.CONNECTION_STREAMS {
		id := u64(i) * 4
		for round := 0; round < 400 && quic.stream_admission(p.client, id) != .None; round += 1 {
			pair_round(t, p)
		}
		if !exchange(t, p, id) {
			return
		}
		// One-way streams from each side have their own limit.
		n, e := quic.write(p.client, id + 2, []u8{'u'}, true)
		testing.expect(t, n == 1 && e == .None, "client uni")
		n, e = quic.write(p.server, id + 3, []u8{'v'}, true)
		testing.expect(t, n == 1 && e == .None, "server uni")
		settle(t, p)
		rn, fin, re := quic.read(p.server, id + 2, got[:])
		testing.expect(t, rn == 1 && fin && re == .None)
		rn, fin, re = quic.read(p.client, id + 3, got[:])
		testing.expect(t, rn == 1 && fin && re == .None)
		settle(t, p)
		if !testing.expect(t, p.server.recv_streams == [2]u64{u64(i) + 5, u64(i) + 5}) ||
		   !testing.expect(t, p.client.recv_streams == [2]u64{4, u64(i) + 5}) {
			return
		}
	}
	// The peer never had more than four of a kind open, and may not now: the
	// last stream within the limit is taken, and one past it closes the
	// connection with STREAM_LIMIT_ERROR (RFC 9000 section 4.6).
	frame: [16]u8
	next := u64(3 * quic.CONNECTION_STREAMS)
	at, ok := quic.encode_stream(frame[:], 0, (next + 3) * 4, 0, []u8{'q'}, true)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	testing.expect_value(t, quic.remaining_stream_records(p.server), quic.CONNECTION_STREAMS - 4)
	at, ok = quic.encode_stream(frame[:], 0, (next + 4) * 4, 0, []u8{'q'}, true)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.Flow_Control)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x4))
}

many_stream_limits :: proc() -> quic.Recovery_Limits {
	limits := wide_limits()
	limits.max_streams = 1000
	limits.recv_max_streams = 1000
	return limits
}

has_record :: proc(c: ^quic.Connection, id: u64) -> bool {
	for b in c.bufs {
		if b.used && b.id == id {
			return true
		}
	}
	return false
}

// A real protected packet from the client that the client's model never sent.
inject_from_client :: proc(t: ^testing.T, p: ^Pair, content: []u8) -> quic.Connection_Error {
	packet := raw_application_packet(t, p, content)
	defer delete(packet)
	p.client.model.spaces[2].next_send += 1
	return quic.ingest(p.server, us(p.link.now), p.server.model.path, packet)
}

// Stream scheduling is round-robin (RFC 9000 section 2.3 leaves it to the
// sender): with two streams that each fill several packets, the second
// stream's data goes out before the first has sent all of its own, so a long
// response in a low slot does not starve the streams after it.
@(test)
conn_streams_share_packets_round_robin :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	data: [6000]u8
	for id in ([2]u64{0, 4}) {
		n, e := quic.write(p.client, id, data[:], false)
		testing.expect(t, n == len(data) && e == .None)
	}
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	for _ in 0 ..< 3 {
		n, e := quic.pump(p.client, us(p.link.now), packet[:])
		testing.expect(t, n > 0 && e == .None)
		testing.expect_value(t, quic.ingest(p.server, us(p.link.now), p.server.model.path, packet[:n]), quic.Connection_Error.None)
	}
	testing.expect(t, quic.recv_pending(p.server, 0))
	testing.expect(t, quic.recv_pending(p.server, 4))
}

@(test)
conn_closed_streams_release_their_records_for_new_streams :: proc(t: ^testing.T) {
	p := open_pair(t, many_stream_limits(), false)
	defer close_pair(p)
	settle(t, p)
	free := quic.remaining_stream_records(p.client)
	testing.expect_value(t, free, quic.CONNECTION_STREAMS)
	got: [16]u8
	// Four times the record table, as request/response pairs and one-way streams.
	for i in 0 ..< 4 * quic.CONNECTION_STREAMS {
		id := u64(i) * 4
		testing.expect_value(t, quic.stream_admission(p.client, id), quic.Connection_Error.None)
		n, e := quic.write(p.client, id, []u8{'q', u8(i)}, true)
		testing.expect(t, n == 2 && e == .None)
		n, e = quic.write(p.client, id + 2, []u8{'u', u8(i)}, true)
		testing.expect(t, n == 2 && e == .None)
		settle(t, p)
		rn, fin, re := quic.read(p.server, id, got[:])
		testing.expect(t, rn == 2 && fin && re == .None && got[1] == u8(i))
		rn, fin, re = quic.read(p.server, id + 2, got[:])
		testing.expect(t, rn == 2 && fin && re == .None && got[0] == 'u')
		n, e = quic.write(p.server, id, []u8{'r', u8(i), '!'}, true)
		testing.expect(t, n == 3 && e == .None)
		settle(t, p)
		rn, fin, re = quic.read(p.client, id, got[:])
		testing.expect(t, rn == 3 && fin && re == .None && got[1] == u8(i))
		settle(t, p)
		if !testing.expect_value(t, quic.remaining_stream_records(p.client), free) ||
		   !testing.expect_value(t, quic.remaining_stream_records(p.server), free) {
			return
		}
	}
	for c in ([2]^quic.Connection{p.client, p.server}) {
		testing.expect_value(t, quic.connection_stats(c).live_streams, 0)
		testing.expect_value(t, quic.connection_stats(c).retained, 0)
		_, readable := quic.next_readable(c, nil)
		testing.expect(t, !readable)
	}

	// The table still bounds streams that are open at once.
	next := u64(4 * quic.CONNECTION_STREAMS) * 4
	for i in 0 ..< quic.CONNECTION_STREAMS {
		_, e := quic.write(p.client, next + u64(i) * 4, []u8{'x'}, false)
		testing.expect_value(t, e, quic.Connection_Error.None)
	}
	testing.expect_value(t, quic.remaining_stream_records(p.client), 0)
	full := next + u64(quic.CONNECTION_STREAMS) * 4
	testing.expect_value(t, quic.stream_admission(p.client, full), quic.Connection_Error.Capacity)
	_, e := quic.write(p.client, full, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Capacity)
	// Capacity did not open the stream: it is still the next one.
	testing.expect_value(t, quic.reset_stream_with_error(p.client, next, 7), quic.Connection_Error.None)
	settle(t, p)
	testing.expect(t, quic.receive_reset(p.server, next))
	testing.expect_value(t, quic.stop_sending_with_error(p.server, next, 7), quic.Connection_Error.None)
	testing.expect_value(t, quic.reset_stream_with_error(p.server, next, 7), quic.Connection_Error.None)
	settle(t, p)
	_, _, re := quic.read(p.client, next, got[:])
	testing.expect_value(t, re, quic.Connection_Error.Protocol)
	settle(t, p)
	testing.expect(t, !has_record(p.client, next) && !has_record(p.server, next))
	_, e = quic.write(p.client, full, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.None)
}

// A RESET_STREAM that arrives once every byte up to the FIN is buffered
// ("Data Recvd", RFC 9000 section 3.2, where the receiver may deliver the
// data) leaves the data readable to its end: an HTTP/3 client MUST NOT
// discard a complete response because the request was reset afterwards (RFC
// 9114 section 4.1). A reset before the data is complete still wins.
@(test)
conn_reset_after_all_data_received_leaves_the_data_readable :: proc(t: ^testing.T) {
	p := open_pair(t, many_stream_limits(), false)
	defer close_pair(p)
	settle(t, p)
	got: [16]u8
	n, e := quic.write(p.client, 0, []u8{'a', 'b', 'c'}, true)
	testing.expect(t, n == 3 && e == .None)
	settle(t, p)
	frame: [32]u8
	at, ok := quic.encode_reset(frame[:], 0, 0, 3, 9)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	testing.expect(t, !quic.receive_reset(p.server, 0))
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 3 && fin && re == .None)
	testing.expect_value(t, string(got[:rn]), "abc")

	// Without its FIN the stream's data is not complete: the reset is
	// delivered and the buffered bytes are dropped.
	n, e = quic.write(p.client, 4, []u8{'d', 'e'}, false)
	testing.expect(t, n == 2 && e == .None)
	settle(t, p)
	at, ok = quic.encode_reset(frame[:], 0, 4, 2, 9)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	testing.expect(t, quic.receive_reset(p.server, 4))
	_, _, re = quic.read(p.server, 4, got[:])
	testing.expect_value(t, re, quic.Connection_Error.Protocol)
}

@(test)
conn_stale_frames_for_a_released_stream_are_ignored :: proc(t: ^testing.T) {
	p := open_pair(t, many_stream_limits(), false)
	defer close_pair(p)
	settle(t, p)
	got: [16]u8
	n, e := quic.write(p.client, 0, []u8{'a', 'b'}, true)
	testing.expect(t, n == 2 && e == .None)
	settle(t, p)
	rn, fin, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 2 && fin && re == .None)
	n, e = quic.write(p.server, 0, []u8{'c'}, true)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	rn, fin, re = quic.read(p.client, 0, got[:])
	testing.expect(t, rn == 1 && fin && re == .None)
	settle(t, p)
	testing.expect(t, !has_record(p.server, 0) && !has_record(p.client, 0))
	free := quic.remaining_stream_records(p.server)
	limit := p.server.model.recv_max_data
	received := p.server.model.recv_data

	// A retransmitted STREAM frame, then RESET_STREAM, MAX_STREAM_DATA and
	// STOP_SENDING, all for the stream that is gone. Even data that would have
	// contradicted the stream is not looked at.
	frame: [64]u8
	at, ok := quic.encode_stream(frame[:], 0, 0, 0, []u8{'a', 'b'}, true)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	at, ok = quic.encode_stream(frame[:], 0, 0, 0, []u8{'z', 'z', 'z', 'z'}, false)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	at, ok = quic.encode_reset(frame[:], 0, 0, 2, 9)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	at, ok = quic.encode_reset(frame[:], 0, 0, 5000, 9)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	frame[0] = 0x11
	frame[1] = 0
	at, ok = quic.put_varint(frame[:], 2, 9999)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	frame[0] = 0x05
	frame[1] = 0
	frame[2] = 9
	testing.expect_value(t, inject_from_client(t, p, frame[:3]), quic.Connection_Error.None)

	testing.expect(t, quic.established(p.server) && !has_record(p.server, 0))
	testing.expect_value(t, quic.remaining_stream_records(p.server), free)
	testing.expect_value(t, quic.connection_stats(p.server).live_streams, 0)
	testing.expect(t, p.server.model.recv_max_data == limit && p.server.model.recv_data == received)
	_, readable := quic.next_readable(p.server, nil)
	testing.expect(t, !readable)
	testing.expect(t, !quic.receive_reset(p.server, 0))

	// Calls about the closed stream have defined answers and reopen nothing.
	rn, fin, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 0 && !fin && re == .None)
	_, e = quic.write(p.server, 0, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Protocol)
	_, e = quic.write(p.client, 0, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Protocol)
	testing.expect_value(t, quic.stream_admission(p.client, 0), quic.Connection_Error.Protocol)
	for c in ([2]^quic.Connection{p.client, p.server}) {
		testing.expect_value(t, quic.reset_stream_with_error(c, 0, 1), quic.Connection_Error.None)
		testing.expect_value(t, quic.stop_sending_with_error(c, 0, 1), quic.Connection_Error.None)
		testing.expect(t, !has_record(c, 0))
	}
	// The connection carries on with the next stream.
	n, e = quic.write(p.client, 4, []u8{'n'}, true)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	rn, fin, re = quic.read(p.server, 4, got[:])
	testing.expect(t, rn == 1 && fin && re == .None)
}

@(test)
conn_local_streams_open_in_order_and_peer_streams_open_the_lower_ones :: proc(t: ^testing.T) {
	p := open_pair(t, many_stream_limits(), false)
	defer close_pair(p)
	settle(t, p)
	free := quic.remaining_stream_records(p.client)
	// Skipping an ID is refused by name and opens nothing.
	testing.expect_value(t, quic.stream_admission(p.client, 4), quic.Connection_Error.Stream_Order)
	_, e := quic.write(p.client, 4, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Stream_Order)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 6, 1), quic.Connection_Error.Stream_Order)
	testing.expect_value(t, quic.remaining_stream_records(p.client), free)
	// Each kind of stream counts on its own.
	for id in ([]u64{0, 2, 4, 6}) {
		_, e = quic.write(p.client, id, []u8{'x'}, false)
		testing.expect_value(t, e, quic.Connection_Error.None)
	}
	_, e = quic.write(p.server, 3, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.None)
	_, e = quic.write(p.server, 11, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Stream_Order)

	// The peer's packets can arrive in any order: stream 16 opens 8 and 12 too,
	// so the late frame for 12 is new data, not a stale frame for a closed stream.
	settle(t, p)
	before := quic.remaining_stream_records(p.server)
	frame: [64]u8
	at, ok := quic.encode_stream(frame[:], 0, 16, 0, []u8{'s'}, true)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	testing.expect_value(t, quic.remaining_stream_records(p.server), before - 3)
	testing.expect(t, has_record(p.server, 8) && has_record(p.server, 12) && has_record(p.server, 16))
	at, ok = quic.encode_stream(frame[:], 0, 12, 0, []u8{'t'}, true)
	assert(ok)
	testing.expect_value(t, inject_from_client(t, p, frame[:at]), quic.Connection_Error.None)
	got: [4]u8
	rn, fin, re := quic.read(p.server, 12, got[:])
	testing.expect(t, rn == 1 && fin && re == .None && got[0] == 't')
}

@(test)
conn_released_reset_stream_returns_its_unread_connection_credit :: proc(t: ^testing.T) {
	p := open_pair(t, many_stream_limits(), false)
	defer close_pair(p)
	settle(t, p)
	data: [200]u8
	n, e := quic.write(p.client, 0, data[:], false)
	testing.expect(t, n == 200 && e == .None)
	settle(t, p)
	limit := p.server.model.recv_max_data
	// The client abandons the stream; the server never reads the 200 bytes.
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, 3), quic.Connection_Error.None)
	testing.expect_value(t, quic.stop_sending_with_error(p.client, 0, 3), quic.Connection_Error.None)
	settle(t, p)
	testing.expect(t, quic.receive_reset(p.server, 0))
	testing.expect_value(t, quic.stop_sending_with_error(p.server, 0, 3), quic.Connection_Error.None)
	testing.expect_value(t, quic.reset_stream_with_error(p.server, 0, 3), quic.Connection_Error.None)
	// The MAX_DATA that returns the credit is lost once and sent again.
	lost := false
	for _ in 0 ..< 200 {
		if !has_record(p.server, 0) && p.server.max_data_dirty && !lost {
			sent, se := post(p, p.server, {drop = true})
			testing.expect(t, sent > 0 && se == .None)
			lost = true
			continue
		}
		cn, _ := post(p, p.client, {})
		sn, _ := post(p, p.server, {})
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
		if cn == 0 && sn == 0 {
			if p.client.model.max_data == limit + 200 {
				break
			}
			for c in ([2]^quic.Connection{p.client, p.server}) {
				if timer := quic.connection_timer(c, us(p.link.now)); timer.armed {
					p.link.now = max(p.link.now, sim_tick(timer.at))
					packet: [quic.CONNECTION_MAX_DATAGRAM]u8
					if tn, te := quic.connection_on_timeout(c, us(p.link.now), packet[:]); te == .None && tn > 0 {
						src, dst := endpoint(c, p)
						_ = sim_send(p, src, dst, packet[:tn])
					}
				}
			}
		}
	}
	testing.expect(t, lost && !has_record(p.server, 0) && !has_record(p.client, 0))
	testing.expect_value(t, p.server.model.recv_max_data, limit + 200)
	testing.expect_value(t, p.client.model.max_data, limit + 200)
}

sim_tick :: proc(at: i64) -> sim.Tick {return tick_of(at)}

sim_send :: proc(p: ^Pair, src, dst: sim.Address, packet: []u8) -> sim.Error {
	return sim.send(&p.link, src, dst, packet, {})
}

@(test)
conn_stream_waiting_for_credit_stays_open_and_keeps_later_streams_in_order :: proc(t: ^testing.T) {
	limits := many_stream_limits()
	limits.max_stream_data = 1
	p := open_pair(t, limits, false)
	defer close_pair(p)
	settle(t, p)
	_, e := quic.write(p.client, 2, []u8{'a', 'b'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Flow_Control)
	// The blocked stream counts as opened, so the next one is not out of order.
	n: int
	n, e = quic.write(p.client, 6, []u8{'c'}, false)
	testing.expect(t, n == 1 && e == .None)
	n, e = quic.write(p.client, 2, []u8{'a'}, false)
	testing.expect(t, n == 1 && e == .None)
	// A stream the peer's stream limit refuses is not opened.
	limits.max_streams = 1
	q := open_pair(t, limits, false)
	defer close_pair(q)
	settle(t, q)
	n, e = quic.write(q.client, 0, []u8{'a'}, false)
	testing.expect(t, n == 1 && e == .None)
	free := quic.remaining_stream_records(q.client)
	_, e = quic.write(q.client, 4, []u8{'a'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Flow_Control)
	testing.expect_value(t, quic.remaining_stream_records(q.client), free)
	testing.expect_value(t, quic.stream_admission(q.client, 4), quic.Connection_Error.Flow_Control)
}

BULK_WINDOW :: 64 * 1024
BULK_BYTES :: 200_000

bulk_windows :: proc() -> quic.Stream_Windows {
	return {send = BULK_WINDOW, recv = BULK_WINDOW, allocator = context.allocator}
}

bulk_byte :: proc(seed, i: int) -> u8 {
	return u8((i * 131 + i >> 9 + seed) % 251)
}

bulk_random :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

// One direction of a bulk transfer on stream 0.
Bulk_Side :: struct {
	c:             ^quic.Connection,
	seed:          int,
	written, got:  int,
	fin:           bool,
	largest_write: int,
}

bulk_step :: proc(t: ^testing.T, side, other: ^Bulk_Side) {
	chunk: [4096]u8
	for side.written < BULK_BYTES {
		n := min(quic.stream_send_room(side.c, 0), BULK_BYTES - side.written, len(chunk))
		if n == 0 {
			break
		}
		for &v, i in chunk[:n] {v = bulk_byte(side.seed, side.written + i)}
		wn, e := quic.write(side.c, 0, chunk[:n], side.written + n == BULK_BYTES)
		if e == .Flow_Control {
			break
		}
		if !testing.expect(t, e == .None && wn == n) {
			return
		}
		side.written += n
		side.largest_write = max(side.largest_write, n)
	}
	for !side.fin {
		n, fin, e := quic.read(side.c, 0, chunk[:])
		if !testing.expect_value(t, e, quic.Connection_Error.None) {
			return
		}
		for v, i in chunk[:n] {
			if v != bulk_byte(other.seed, side.got + i) {
				testing.expectf(t, false, "byte %d differs", side.got + i)
				return
			}
		}
		side.got += n
		side.fin = fin
		if n == 0 {
			break
		}
	}
}

@(test)
conn_wide_windows_carry_bulk_both_ways_through_loss_and_reordering :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	limits := wide_limits()
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	bulk_transfer(t, p)
}

// The connections a real TLS driver would hand over: both ends adopted, with
// heap windows drawn from pools smaller than every stream's full window.
@(test)
conn_adopted_wide_windows_carry_bulk_both_ways_through_loss_and_reordering :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	limits := wide_limits()
	limits.recv_max_stream_data = BULK_WINDOW
	limits.max_stream_data = BULK_WINDOW
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	windows := bulk_windows()
	windows.send_pool = 2 * BULK_WINDOW
	windows.recv_pool = 2 * BULK_WINDOW
	for old in ([2]^^quic.Connection{&p.client, &p.server}) {
		space := old^.model.spaces[2]
		adopted := new(quic.Connection)
		e := quic.adopt_established(
			adopted,
			&old^.hs,
			{
				role = old^.role,
				local_cid = old^.local_cid[:old^.local_cid_len],
				peer_cid = old^.peer_cid[:old^.peer_cid_len],
				limits = limits,
				next_send_pn = space.next_send,
				have_largest_recv = space.has_largest_recv,
				largest_recv_pn = space.largest_recv,
				recv_bits = 1,
				windows = windows,
				raise_stream_limits = true,
			},
		)
		if !testing.expect_value(t, e, quic.Connection_Error.None) {
			free(adopted)
			return
		}
		// The sim addresses each end by the path its first connection learned.
		adopted.model.path = old^.model.path
		quic.connection_destroy(old^)
		free(old^)
		old^ = adopted
	}
	settle(t, p)
	testing.expect(t, p.client.streams.block == quic.POOL_BLOCK && p.server.streams.block == quic.POOL_BLOCK)
	testing.expect(t, p.client.streams.quota[.Send] < quic.CONNECTION_STREAMS * p.client.streams.slots[.Send])
	bulk_transfer(t, p)
}

bulk_transfer :: proc(t: ^testing.T, p: ^Pair) {
	send, recv := quic.stream_windows(p.client)
	testing.expect(t, send == BULK_WINDOW && recv == BULK_WINDOW)

	client := Bulk_Side {
		c    = p.client,
		seed = 1,
	}
	server := Bulk_Side {
		c    = p.server,
		seed = 2,
	}
	random := u64(0x9e3779b97f4a7c15)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	dropped, delayed, duplicated := 0, 0, 0
	rounds := 0
	for ; rounds < 200_000 && !(client.fin && server.fin); rounds += 1 {
		bulk_step(t, &client, &server)
		bulk_step(t, &server, &client)
		sent := 0
		for c in ([2]^quic.Connection{p.client, p.server}) {
			for _ in 0 ..< 12 {
				n, e := quic.pump(c, us(p.link.now), packet[:])
				if !testing.expect(t, e == .None || e == .Congestion, c.reason) {
					return
				}
				if n == 0 {
					break
				}
				sent += 1
				plan: sim.Plan
				roll := bulk_random(&random) % 100
				switch {
				case roll < 5:
					plan.drop = true
					dropped += 1
				case roll < 20:
					plan.delay = sim.Tick(1 + bulk_random(&random) % 30)
					delayed += 1
				case roll < 23:
					plan.duplicate = true
					plan.duplicate_delay = sim.Tick(bulk_random(&random) % 10)
					duplicated += 1
				}
				src, dst := endpoint(c, p)
				// A full link is one more loss.
				_ = sim.send(&p.link, src, dst, packet[:n], plan)
			}
		}
		until := i64(p.link.now) + 1
		if sent == 0 && p.link.stats.packets == 0 {
			// Nothing moves until a timer does.
			for c in ([2]^quic.Connection{p.client, p.server}) {
				if timer := quic.connection_timer(c, us(p.link.now)); timer.armed && i64(tick_of(timer.at)) > until {
					until = i64(tick_of(timer.at))
				}
			}
		}
		if e := deliver(p, until); e != .None {
			testing.expectf(
				t,
				false,
				"round %d: %v, client %q, server %q",
				rounds,
				e,
				p.client.reason,
				p.server.reason,
			)
			return
		}
		for c in ([2]^quic.Connection{p.client, p.server}) {
			timer := quic.connection_timer(c, us(p.link.now))
			if !timer.armed || timer.at > us(p.link.now) {
				continue
			}
			n, e := quic.connection_on_timeout(c, us(p.link.now), packet[:])
			if !testing.expect(t, e == .None || e == .Congestion, c.reason) {
				return
			}
			if n > 0 {
				src, dst := endpoint(c, p)
				_ = sim.send(&p.link, src, dst, packet[:n], {})
			}
		}
	}
	testing.expect(t, client.fin && server.fin, "transfer did not finish")
	testing.expect_value(t, client.got, BULK_BYTES)
	testing.expect_value(t, server.got, BULK_BYTES)
	testing.expect(t, dropped > 20 && delayed > 60 && duplicated > 10)
	// One write took far more than the old 256-byte window.
	testing.expect(t, client.largest_write > quic.CONNECTION_STREAM_BYTES && server.largest_write > quic.CONNECTION_STREAM_BYTES)
	// Let the last acknowledgments land; every block then returns to the pool.
	for _ in 0 ..< 64 {
		for c in ([2]^quic.Connection{p.client, p.server}) {
			if n, e := quic.pump(c, us(p.link.now), packet[:]); e == .None && n > 0 {
				src, dst := endpoint(c, p)
				_ = sim.send(&p.link, src, dst, packet[:n], {})
			}
		}
		testing.expect_value(t, deliver(p, i64(p.link.now) + 30), quic.Connection_Error.None)
	}
	for c in ([2]^quic.Connection{p.client, p.server}) {
		testing.expect_value(t, c.streams.held[.Send], 0)
		testing.expect_value(t, c.streams.held[.Recv], 0)
		testing.expect_value(t, quic.connection_stats(c).retained, 0)
	}
}

adopt_from :: proc(p: ^Pair, windows: quic.Stream_Windows, recv_max_stream_data: u64) -> quic.Adopt_Config {
	limits := wide_limits()
	limits.recv_max_stream_data = recv_max_stream_data
	return {
		role = .Client,
		local_cid = p.client.local_cid[:p.client.local_cid_len],
		peer_cid = p.client.peer_cid[:p.client.peer_cid_len],
		limits = limits,
		next_send_pn = p.client.model.spaces[2].next_send,
		windows = windows,
	}
}

@(test)
conn_adoption_sizes_windows_from_config_and_allocates_on_demand :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	candidate := new(quic.Connection)
	defer free(candidate)
	wide := quic.Stream_Windows {
		send = BULK_WINDOW,
		recv = BULK_WINDOW,
	}

	// A window above the embedded one needs an allocator, and the advertised
	// stream credit must fit the receive window. Neither failure moves the keys.
	testing.expect_value(
		t,
		quic.adopt_established(candidate, &p.client.hs, adopt_from(p, wide, BULK_WINDOW)),
		quic.Connection_Error.Invalid,
	)
	wide.allocator = context.allocator
	testing.expect_value(
		t,
		quic.adopt_established(candidate, &p.client.hs, adopt_from(p, wide, BULK_WINDOW + 1)),
		quic.Connection_Error.Invalid,
	)
	testing.expect_value(
		t,
		quic.adopt_established(candidate, &p.client.hs, adopt_from(p, {send_pool = 4096}, 256)),
		quic.Connection_Error.Invalid,
	)
	testing.expect(t, p.client.hs.have_one_rtt && !candidate.initialized)

	// A shared pool smaller than every stream's full window: one stream can
	// fill its window, the next is refused until bytes are acknowledged.
	wide.send_pool = BULK_WINDOW
	testing.expect_value(
		t,
		quic.adopt_established(candidate, &p.client.hs, adopt_from(p, wide, BULK_WINDOW)),
		quic.Connection_Error.None,
	)
	testing.expect(t, !p.client.hs.have_one_rtt && candidate.streams.block == quic.POOL_BLOCK)
	send, recv := quic.stream_windows(candidate)
	testing.expect(t, send == BULK_WINDOW && recv == BULK_WINDOW)
	previous := context.allocator
	context.allocator = mem.panic_allocator()
	data := make([]u8, BULK_WINDOW + 1, previous)
	defer delete(data, previous)
	for &v, i in data {v = bulk_byte(3, i)}
	testing.expect_value(t, quic.stream_send_room(candidate, 0), BULK_WINDOW)
	n, e := quic.write(candidate, 0, data, false)
	testing.expect(t, n == 0 && e == .Capacity)
	n, e = quic.write(candidate, 0, data[:BULK_WINDOW], false)
	testing.expect(t, n == BULK_WINDOW && e == .None)
	testing.expect_value(t, quic.stream_send_room(candidate, 0), 0)
	testing.expect_value(t, quic.stream_send_room(candidate, 4), quic.POOL_BLOCK)
	n, e = quic.write(candidate, 4, data[:quic.POOL_BLOCK + 1], false)
	testing.expect(t, n == 0 && e == .Capacity)
	n, e = quic.write(candidate, 4, data[:quic.POOL_BLOCK], false)
	testing.expect(t, n == quic.POOL_BLOCK && e == .None)
	// The first packet carries a datagram's worth, not 256 bytes.
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	pn, pe := quic.pump(candidate, us(p.link.now), packet[:])
	testing.expect(t, pe == .None && pn > 1000 && pn <= 1200)
	context.allocator = previous
	quic.connection_destroy(candidate)

	// The default keeps the old bound and draws from the context allocator of
	// the adoption: nothing at adoption, blocks as a stream takes bytes, and
	// every one of them back at destroy.
	q := open_pair(t, wide_limits(), false)
	defer close_pair(q)
	settle(t, q)
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, previous)
	defer mem.tracking_allocator_destroy(&tracker)
	context.allocator = mem.tracking_allocator(&tracker)
	testing.expect_value(t, quic.adopt_established(candidate, &q.client.hs, adopt_from(q, {}, 256)), quic.Connection_Error.None)
	context.allocator = previous
	testing.expect_value(t, tracker.total_allocation_count, i64(0))
	send, recv = quic.stream_windows(candidate)
	testing.expect(t, send == quic.CONNECTION_STREAM_BYTES && recv == quic.CONNECTION_STREAM_BYTES && candidate.streams.block == quic.SMALL_BLOCK)
	n, e = quic.write(candidate, 0, data[:quic.CONNECTION_STREAM_BYTES + 1], false)
	testing.expect(t, n == 0 && e == .Capacity)
	n, e = quic.write(candidate, 0, data[:quic.CONNECTION_STREAM_BYTES], false)
	testing.expect(t, n == quic.CONNECTION_STREAM_BYTES && e == .None)
	testing.expect(t, tracker.total_allocation_count > 0)
	testing.expect(t, tracker.current_memory_allocated > 0)
	quic.connection_destroy(candidate)
	testing.expect_value(t, tracker.current_memory_allocated, i64(0))
}

POOL_STREAMS :: 16
POOL_LEAD :: 100

// A peer that keeps within the flow-control windows HTTP/3 advertises cannot
// exhaust the receive pool: 16 streams, each read POOL_LEAD bytes in so that
// its window starts inside a block, then filled to the window and left unread.
// Together they take most of the connection window and one partial block more
// per stream than the window's bytes. A pool without room for them drops each
// packet that does not fit, unacknowledged, and the transfer never finishes.
@(test)
conn_http3_windows_hold_every_stream_full_at_unaligned_offsets :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	live := new(http3.Live)
	defer free(live)
	defer http3.live_slots_free(live)
	adopt := http3.live_adopt_config(live)
	client := new(http3.Client)
	defer free(client)
	early := http3.client_early_config(client)
	testing.expect_value(t, early.windows, adopt.windows)
	testing.expect_value(t, early.limits.recv_max_data, adopt.limits.recv_max_data)
	window := u64(adopt.windows.recv)
	limits := wide_limits()
	limits.max_data = adopt.limits.recv_max_data
	limits.recv_max_data = adopt.limits.recv_max_data
	limits.max_stream_data = adopt.limits.recv_max_stream_data
	limits.recv_max_stream_data = adopt.limits.recv_max_stream_data
	testing.expect(t, POOL_STREAMS * window <= limits.recv_max_data)
	p := open_pair(t, limits, false, adopt.windows)
	defer close_pair(p)
	settle(t, p)

	chunk: [4096]u8
	for i in 0 ..< POOL_STREAMS {
		for &v, k in chunk[:POOL_LEAD] {v = bulk_byte(i, k)}
		n, e := quic.write(p.client, u64(4 * i), chunk[:POOL_LEAD], false)
		testing.expect(t, n == POOL_LEAD && e == .None)
	}
	settle(t, p)
	for i in 0 ..< POOL_STREAMS {
		n, _, e := quic.read(p.server, u64(4 * i), chunk[:])
		testing.expect(t, n == POOL_LEAD && e == .None)
	}
	settle(t, p)

	// Each stream may now hold [POOL_LEAD, POOL_LEAD + window) unread.
	written: [POOL_STREAMS]int
	total := POOL_STREAMS * int(window)
	sent := 0
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	for rounds := 0; rounds < 100_000; rounds += 1 {
		for i in 0 ..< POOL_STREAMS {
			for written[i] < int(window) {
				n := min(quic.stream_send_room(p.client, u64(4 * i)), int(window) - written[i], len(chunk))
				if n == 0 {
					break
				}
				for &v, k in chunk[:n] {v = bulk_byte(i, POOL_LEAD + written[i] + k)}
				wn, e := quic.write(p.client, u64(4 * i), chunk[:n], false)
				if e == .Flow_Control {
					break
				}
				if !testing.expect(t, e == .None && wn == n, p.client.reason) {
					return
				}
				written[i] += n
				sent += n
			}
		}
		moved := 0
		for c in ([2]^quic.Connection{p.client, p.server}) {
			for _ in 0 ..< 12 {
				n, e := quic.pump(c, us(p.link.now), packet[:])
				if !testing.expectf(t, e == .None || e == .Congestion, "round %d pump on %s: %v, server %q, client %q", rounds, "client" if c == p.client else "server", e, p.server.reason, p.client.reason) {
					return
				}
				if n == 0 {
					break
				}
				moved += 1
				src, dst := endpoint(c, p)
				_ = sim.send(&p.link, src, dst, packet[:n], {})
			}
		}
		until := i64(p.link.now) + 1
		if moved == 0 && p.link.stats.packets == 0 {
			if sent == total && p.client.streams.held[.Send] == 0 {
				break
			}
			for c in ([2]^quic.Connection{p.client, p.server}) {
				if timer := quic.connection_timer(c, us(p.link.now)); timer.armed && i64(tick_of(timer.at)) > until {
					until = i64(tick_of(timer.at))
				}
			}
		}
		if e := deliver(p, until); e != .None {
			testing.expectf(t, false, "round %d: %v, server %q, client %q", rounds, e, p.server.reason, p.client.reason)
			return
		}
		for c in ([2]^quic.Connection{p.client, p.server}) {
			timer := quic.connection_timer(c, us(p.link.now))
			if !timer.armed || timer.at > us(p.link.now) {
				continue
			}
			n, e := quic.connection_on_timeout(c, us(p.link.now), packet[:])
			if !testing.expectf(t, e == .None || e == .Congestion, "round %d timeout on %s: %v, server %q, client %q", rounds, "client" if c == p.client else "server", e, p.server.reason, p.client.reason) {
				return
			}
			if n > 0 {
				src, dst := endpoint(c, p)
				_ = sim.send(&p.link, src, dst, packet[:n], {})
			}
		}
	}
	testing.expect_value(t, sent, total)
	testing.expect_value(t, p.server.reason, "")
	// Every window is full and unread at once, one block past its bytes.
	testing.expect_value(t, p.server.streams.held[.Recv], POOL_STREAMS * (int(window) / quic.POOL_BLOCK + 1))
	for i in 0 ..< POOL_STREAMS {
		got := 0
		for {
			n, _, e := quic.read(p.server, u64(4 * i), chunk[:])
			if !testing.expect_value(t, e, quic.Connection_Error.None) || n == 0 {
				break
			}
			for v, k in chunk[:n] {
				if v != bulk_byte(i, POOL_LEAD + got + k) {
					testing.expectf(t, false, "stream %d byte %d differs", 4 * i, POOL_LEAD + got + k)
					return
				}
			}
			got += n
		}
		testing.expect_value(t, got, int(window))
	}
}

// Stream credit says nothing of the data waiting to be sent: the packet that
// carries it leaves the sender's application-limited state as it was. A
// receiver that only returns credit is otherwise marked application-limited,
// and the ACKs of its own data stop growing its window.
@(test)
conn_stream_credit_leaves_application_limited_alone :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false)
	defer close_pair(p)
	settle(t, p)
	got: [8]u8
	n, e := quic.write(p.client, 0, []u8{'q'}, false)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	rn, _, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 1 && re == .None)
	n, e = quic.write(p.server, 0, []u8{1, 2, 3}, false)
	testing.expect(t, n == 3 && e == .None)
	settle(t, p)
	rn, _, re = quic.read(p.client, 0, got[:])
	testing.expect(t, rn == 3 && re == .None)
	p.client.model.app_limited = false
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	sent, pe := quic.pump(p.client, us(p.link.now), buf[:])
	testing.expect(t, sent > 0 && pe == .None)
	testing.expect(t, p.client.model.live_packets > 0, "the credit went out")
	testing.expect(t, !p.client.model.app_limited)
}

// Exchanges packets and fires due timers until neither side has anything to
// send, so lost frames are sent again.
run_out :: proc(t: ^testing.T, p: ^Pair) {
	for _ in 0 ..< 200 {
		cn, _ := post(p, p.client, {})
		sn, _ := post(p, p.server, {})
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
		if cn != 0 || sn != 0 {
			continue
		}
		fired := false
		for c in ([2]^quic.Connection{p.client, p.server}) {
			if timer := quic.connection_timer(c, us(p.link.now)); timer.armed && !timer.idle {
				p.link.now = max(p.link.now, sim_tick(timer.at))
				packet: [quic.CONNECTION_MAX_DATAGRAM]u8
				if tn, te := quic.connection_on_timeout(c, us(p.link.now), packet[:]); te == .None && tn > 0 {
					src, dst := endpoint(c, p)
					_ = sim_send(p, src, dst, packet[:tn])
					fired = true
				}
			}
		}
		if !fired {
			return
		}
	}
}

// STOP_SENDING abandons the receive side but does not close it: the record,
// the unread bytes' connection credit and the stream's slot in MAX_STREAMS
// stay until the peer's RESET_STREAM fixes the final size (RFC 9000 sections
// 3.5 and 4.5). Only then are the credit and the slot handed back.
@(test)
conn_stop_sending_frees_the_stream_only_when_the_reset_arrives :: proc(t: ^testing.T) {
	p := open_pair(t, many_stream_limits(), false, {}, true)
	defer close_pair(p)
	settle(t, p)
	data: [200]u8
	n, e := quic.write(p.client, 0, data[:], false)
	testing.expect(t, n == 200 && e == .None)
	settle(t, p)
	n, e = quic.write(p.server, 0, []u8{'r'}, true)
	testing.expect(t, n == 1 && e == .None)
	settle(t, p)
	limit := p.server.model.recv_max_data
	streams := p.server.recv_streams[0]
	testing.expect_value(t, quic.stop_sending_with_error(p.server, 0, 3), quic.Connection_Error.None)
	sent, se := post(p, p.server, {})
	testing.expect(t, sent > 0 && se == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	// The client's RESET_STREAM is lost.
	sent, se = post(p, p.client, {drop = true})
	testing.expect(t, sent > 0 && se == .None)
	testing.expect(t, has_record(p.server, 0))
	testing.expect(t, !quic.receive_reset(p.server, 0))
	testing.expect_value(t, p.server.recv_streams[0], streams)
	testing.expect_value(t, p.server.model.recv_max_data, limit)
	testing.expect(t, !p.server.max_streams_dirty[0])
	run_out(t, p)
	testing.expect(t, !has_record(p.server, 0))
	testing.expect_value(t, p.server.recv_streams[0], streams + 1)
	testing.expect_value(t, p.server.model.recv_max_data, limit + 200)
	testing.expect_value(t, p.client.model.max_data, limit + 200)
}

send_limit_of :: proc(c: ^quic.Connection, id: u64) -> u64 {
	for b in c.bufs {
		if b.used && b.id == id {
			return b.send_limit
		}
	}
	return 0
}

// RFC 9000 section 13.3: "An endpoint SHOULD stop sending MAX_STREAM_DATA
// frames when the receiving part of the stream enters a 'Size Known' or
// 'Reset Recvd' state." Once the FIN has arrived, neither a read nor the
// loss of an earlier MAX_STREAM_DATA sends one; the connection credit the
// read returns still goes out in MAX_DATA.
@(test)
conn_no_max_stream_data_after_the_final_size_is_known :: proc(t: ^testing.T) {
	p := open_pair(t, many_stream_limits(), false)
	defer close_pair(p)
	settle(t, p)
	data: [100]u8
	n, e := quic.write(p.client, 0, data[:], false)
	testing.expect(t, n == 100 && e == .None)
	settle(t, p)
	initial := send_limit_of(p.client, 0)
	limit := p.client.model.max_data
	got: [50]u8
	rn, _, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 50 && re == .None)
	// The MAX_STREAM_DATA for those 50 bytes is lost.
	sent, se := post(p, p.server, {drop = true})
	testing.expect(t, sent > 0 && se == .None)
	n, e = quic.write(p.client, 0, []u8{'z'}, true)
	testing.expect(t, n == 1 && e == .None)
	sent, se = post(p, p.client, {})
	testing.expect(t, sent > 0 && se == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	rn, _, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 50 && re == .None)
	run_out(t, p)
	testing.expect_value(t, send_limit_of(p.client, 0), initial)
	testing.expect_value(t, p.client.model.max_data, limit + 100)
	fin: bool
	rn, fin, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 1 && fin && re == .None)
}
