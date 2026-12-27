package tests

import "base:sanitizer"
import "core:mem"
import "core:net"
import "shared:async/budget"
import "core:testing"
import "core:time"
import http3 "shared:async/http/v3"
import "shared:async/quic"
import raw "../../support/quic_raw"
import sim "../../support/quic_sim"

four_stream_limits :: proc() -> quic.Recovery_Limits {
	limits := wide_limits()
	limits.max_streams = 4
	limits.recv_max_streams = 4
	return limits
}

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
	testing.expect_value(t, quic.remaining_stream_records(p.server), quic.CONNECTION_STREAMS)
	testing.expect(t, p.server.recv_streams == [2]u64{4, 4} && p.server.max_streams_dirty == {})
	testing.expect_value(t, quic.stream_admission(p.client, 16), quic.Connection_Error.Flow_Control)
	_, e := quic.write(p.client, 16, []u8{'q'}, true)
	testing.expect_value(t, e, quic.Connection_Error.Flow_Control)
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
	lost := false
	for _ in 0 ..< 200 {
		if p.server.max_streams_dirty[0] && !lost {
			testing.expect_value(t, p.server.recv_streams[0], 5)
			sent, se := post(p, p.server, {drop = true})
			testing.expect(t, sent > 0 && se == .None)
			testing.expect(t, !p.server.max_streams_dirty[0])
			lost = true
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
	for record in 0 ..< quic.buf_slots(c) {
		b := quic.buf_at(c, record)^
		if b.used && b.id == id {
			return true
		}
	}
	return false
}

inject_from_client :: proc(t: ^testing.T, p: ^Pair, content: []u8) -> quic.Connection_Error {
	packet := raw_application_packet(t, p, content)
	defer delete(packet)
	p.client.model.spaces[2].next_send += 1
	return quic.ingest(p.server, us(p.link.now), p.server.model.path, packet)
}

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
	testing.expect_value(t, quic.stream_admission(p.client, 4), quic.Connection_Error.Stream_Order)
	_, e := quic.write(p.client, 4, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Stream_Order)
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 6, 1), quic.Connection_Error.Stream_Order)
	testing.expect_value(t, quic.remaining_stream_records(p.client), free)
	for id in ([]u64{0, 2, 4, 6}) {
		_, e = quic.write(p.client, id, []u8{'x'}, false)
		testing.expect_value(t, e, quic.Connection_Error.None)
	}
	_, e = quic.write(p.server, 3, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.None)
	_, e = quic.write(p.server, 11, []u8{'x'}, false)
	testing.expect_value(t, e, quic.Connection_Error.Stream_Order)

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
	testing.expect_value(t, quic.reset_stream_with_error(p.client, 0, 3), quic.Connection_Error.None)
	testing.expect_value(t, quic.stop_sending_with_error(p.client, 0, 3), quic.Connection_Error.None)
	settle(t, p)
	testing.expect(t, quic.receive_reset(p.server, 0))
	testing.expect_value(t, quic.stop_sending_with_error(p.server, 0, 3), quic.Connection_Error.None)
	testing.expect_value(t, quic.reset_stream_with_error(p.server, 0, 3), quic.Connection_Error.None)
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
	n: int
	n, e = quic.write(p.client, 6, []u8{'c'}, false)
	testing.expect(t, n == 1 && e == .None)
	n, e = quic.write(p.client, 2, []u8{'a'}, false)
	testing.expect(t, n == 1 && e == .None)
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

Bulk_Side :: struct {
	c:             ^quic.Connection,
	seed:          int,
	out, into:     u64,
	written, got:  int,
	fin:           bool,
	largest_write: int,
	reader:        ^Bulk_Reader,
}

Bulk_Reader :: struct {
	octets: [4096]u8,
	n:      int,
	room:   int,
	total:  int,
}

bulk_reader_take :: proc(user: rawptr, id: u64, octets: []u8) -> int {
	r := cast(^Bulk_Reader)user
	taken := copy(r.octets[r.n:max(r.room, r.n)], octets)
	r.n += taken
	r.total += taken

	return taken
}

bulk_read :: proc(side: ^Bulk_Side, dst: []u8) -> (int, bool, quic.Connection_Error) {
	if r := side.reader; r != nil && r.n > 0 {
		assert(len(dst) >= r.n)
		n := copy(dst, r.octets[:r.n])
		r.n = 0

		return n, false, .None
	}

	return quic.read(side.c, side.into, dst)
}

bulk_step :: proc(t: ^testing.T, side, other: ^Bulk_Side) {
	chunk: [4096]u8
	for side.written < BULK_BYTES {
		n := min(quic.stream_send_room(side.c, side.out), BULK_BYTES - side.written, len(chunk))
		if n == 0 {
			break
		}
		for &v, i in chunk[:n] {v = bulk_byte(side.seed, side.written + i)}
		wn, e := quic.write(side.c, side.out, chunk[:n], side.written + n == BULK_BYTES)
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
		n, fin, e := bulk_read(side, chunk[:])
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

@(test)
conn_both_limits_of_a_lost_packet_are_sent_again :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	limits := wide_limits()
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	octets: [BULK_WINDOW / 2]u8
	n, e := quic.write(p.client, 0, octets[:], false)
	testing.expect(t, n == len(octets) && e == .None)

	for _ in 0 ..< RAW_ROUNDS {
		pair_round(t, p)
	}

	n, _, e = quic.read(p.server, 0, octets[:])
	testing.expect(t, n == len(octets) && e == .None)
	told := p.client.model.max_data
	n, e = post(p, p.server, {drop = true})
	testing.expect(t, n > 0 && e == .None)
	testing.expect_value(t, p.server.max_data_sent, told + BULK_WINDOW / 2)
	testing.expect_value(t, p.client.model.max_data, told)

	for _ in 0 ..< RAW_ROUNDS {
		pair_round(t, p)
	}

	testing.expect_value(t, p.client.model.max_data, told + BULK_WINDOW / 2)
	sender, receiver := quic.find_buf(p.client, 0), quic.find_buf(p.server, 0)
	testing.expect(t, sender != nil && receiver != nil)

	if sender != nil && receiver != nil {
		testing.expect_value(t, receiver.recv_credit, u64(BULK_WINDOW + BULK_WINDOW / 2))
		testing.expect_value(t, sender.send_limit, receiver.recv_credit)
	}
}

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

BULK_SEED :: u64(0x9e3779b97f4a7c15)

bulk_transfer :: proc(t: ^testing.T, p: ^Pair, reader: ^Bulk_Reader = nil, seed := BULK_SEED) {
	send, recv := quic.stream_windows(p.client)
	testing.expect(t, send == BULK_WINDOW && recv == BULK_WINDOW)

	client := Bulk_Side {
		c    = p.client,
		seed = 1,
	}
	server := Bulk_Side {
		c      = p.server,
		seed   = 2,
		reader = reader,
	}
	random := seed
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	dropped, delayed, duplicated := 0, 0, 0
	rounds := 0
	for ; rounds < 200_000 && !(client.fin && server.fin); rounds += 1 {
		bulk_step(t, &client, &server)
		if reader == nil || bulk_random(&random) % 3 == 0 {
			bulk_step(t, &server, &client)
		}
		if reader != nil {
			reader.room = int(bulk_random(&random) % u64(len(reader.octets)))
		}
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
				_ = sim.send(&p.link, src, dst, packet[:n], plan)
			}
		}
		until := i64(p.link.now) + 1
		if sent == 0 && p.link.stats.packets == 0 {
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
	testing.expect(t, dropped > 10 && delayed > 40 && duplicated > 5)
	testing.expect(t, client.largest_write > quic.CONNECTION_STREAM_BYTES && server.largest_write > quic.CONNECTION_STREAM_BYTES)
	for _ in 0 ..< 64 {
		for c in ([2]^quic.Connection{p.client, p.server}) {
			if n, e := quic.pump(c, us(p.link.now), packet[:]); e == .None && n > 0 {
				src, dst := endpoint(c, p)
				_ = sim.send(&p.link, src, dst, packet[:n], {})
			}
		}
		testing.expect_value(t, deliver(p, i64(p.link.now) + 30), quic.Connection_Error.None)
		for c in ([2]^quic.Connection{p.client, p.server}) {
			timer := quic.connection_timer(c, us(p.link.now))
			if !timer.armed || timer.at > us(p.link.now) {
				continue
			}
			n, e := quic.connection_on_timeout(c, us(p.link.now), packet[:])
			testing.expect(t, e == .None || e == .Congestion, c.reason)
			if n > 0 {
				src, dst := endpoint(c, p)
				_ = sim.send(&p.link, src, dst, packet[:n], {})
			}
		}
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
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	pn, pe := quic.pump(candidate, us(p.link.now), packet[:])
	testing.expect(t, pe == .None && pn > 1000 && pn <= 1200)
	context.allocator = previous
	quic.connection_destroy(candidate)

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
		quic.find_buf(p.server, u64(4 * i)).credit_dirty = true
	}
	p.server.max_data_dirty = true
	settle(t, p)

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
	quic.find_buf(p.client, 0).credit_dirty = true
	p.client.model.app_limited = false
	buf: [quic.CONNECTION_MAX_DATAGRAM]u8
	sent, pe := quic.pump(p.client, us(p.link.now), buf[:])
	testing.expect(t, sent > 0 && pe == .None)
	testing.expect(t, p.client.model.live_packets > 0, "the credit went out")
	testing.expect(t, !p.client.model.app_limited)
}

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
	for record in 0 ..< quic.buf_slots(c) {
		b := quic.buf_at(c, record)^
		if b.used && b.id == id {
			return b.send_limit
		}
	}
	return 0
}

@(test)
conn_no_max_stream_data_after_the_final_size_is_known :: proc(t: ^testing.T) {
	limits := many_stream_limits()
	limits.max_data = 110
	limits.recv_max_data = 110
	limits.max_stream_data = 110
	limits.recv_max_stream_data = 110
	p := open_pair(t, limits, false)
	defer close_pair(p)
	settle(t, p)
	data: [100]u8
	n, e := quic.write(p.client, 0, data[:], false)
	testing.expect(t, n == 100 && e == .None)
	settle(t, p)
	initial := send_limit_of(p.client, 0)
	limit := p.client.model.max_data
	got: [60]u8
	rn, _, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 60 && re == .None)
	sent, se := post(p, p.server, {drop = true})
	testing.expect(t, sent > 0 && se == .None)
	n, e = quic.write(p.client, 0, []u8{'z'}, true)
	testing.expect(t, n == 1 && e == .None)
	sent, se = post(p, p.client, {})
	testing.expect(t, sent > 0 && se == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	rn, _, re = quic.read(p.server, 0, got[:40])
	testing.expect(t, rn == 40 && re == .None)
	run_out(t, p)
	testing.expect_value(t, send_limit_of(p.client, 0), initial)
	testing.expect_value(t, p.client.model.max_data, limit + 100)
	fin: bool
	rn, fin, re = quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 1 && fin && re == .None)
}

@(test)
conn_a_stream_credit_still_unsent_is_dropped_when_the_final_size_arrives :: proc(t: ^testing.T) {
	limits := many_stream_limits()
	limits.max_data = 110
	limits.recv_max_data = 110
	limits.max_stream_data = 110
	limits.recv_max_stream_data = 110
	p := open_pair(t, limits, false)
	defer close_pair(p)
	settle(t, p)
	data: [100]u8
	n, e := quic.write(p.client, 0, data[:], false)
	testing.expect(t, n == 100 && e == .None)
	settle(t, p)
	initial := send_limit_of(p.client, 0)
	limit := p.client.model.max_data
	got: [60]u8
	rn, _, re := quic.read(p.server, 0, got[:])
	testing.expect(t, rn == 60 && re == .None)
	b := quic.find_buf(p.server, 0)
	testing.expect(t, b != nil && b.credit_dirty, "the read owes the stream its credit")
	n, e = quic.write(p.client, 0, []u8{'z'}, true)
	testing.expect(t, n == 1 && e == .None)
	sent, se := post(p, p.client, {})
	testing.expect(t, sent > 0 && se == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect(t, b.recv_fin && b.credit_dirty)
	run_out(t, p)
	testing.expect(t, !b.credit_dirty)
	testing.expect_value(t, send_limit_of(p.client, 0), initial)
	testing.expect_value(t, p.client.model.max_data, limit + 60)
}

Test_Stream_Store :: struct {
	pool:        budget.Block_Pool,
	rings:       budget.Block_Pool,
	flights:     budget.Block_Pool,
	region:      []u8,
	ring_region: []u8,
	flight_region: []u8,
}

TEST_STREAM_RINGS :: 8
TEST_STREAM_FLIGHTS :: 4

test_stream_store :: proc(count: int) -> ^Test_Stream_Store {
	store := new(Test_Stream_Store)
	region, failed := mem.alloc_bytes(count * quic.STREAM_STORE_STRIDE, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	store.region = region
	initialized := budget.block_pool_init_fixed(&store.pool, region, quic.STREAM_STORE_STRIDE, count, nil)
	assert(initialized == .None)
	ring_bytes := quic.stream_ring_bytes(BULK_WINDOW, BULK_WINDOW)
	rings, rings_failed := mem.alloc_bytes(TEST_STREAM_RINGS * ring_bytes, budget.BLOCK_ALIGNMENT)
	assert(rings_failed == nil)
	store.ring_region = rings
	ring_pool := budget.block_pool_init_fixed(&store.rings, rings, ring_bytes, TEST_STREAM_RINGS, nil)
	assert(ring_pool == .None)
	flight_bytes := (size_of(quic.Connection_Flight) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)
	flights, flights_failed := mem.alloc_bytes(TEST_STREAM_FLIGHTS * flight_bytes, budget.BLOCK_ALIGNMENT)
	assert(flights_failed == nil)
	store.flight_region = flights
	flight_pool := budget.block_pool_init_fixed(&store.flights, flights, flight_bytes, TEST_STREAM_FLIGHTS, nil)
	assert(flight_pool == .None)
	return store
}

test_stream_store_free :: proc(store: ^Test_Stream_Store) {
	budget.block_pool_destroy(&store.pool)
	budget.block_pool_destroy(&store.rings)
	budget.block_pool_destroy(&store.flights)
	sanitizer.address_unpoison(store.region)
	sanitizer.address_unpoison(store.ring_region)
	sanitizer.address_unpoison(store.flight_region)
	_ = mem.free_bytes(store.region)
	_ = mem.free_bytes(store.ring_region)
	_ = mem.free_bytes(store.flight_region)
	free(store)
}

test_store_windows :: proc(store: ^Test_Stream_Store) -> quic.Stream_Windows {
	windows := bulk_windows()
	windows.allocator = mem.panic_allocator()
	windows.store = {
		pool   = &store.pool,
		base   = raw_data(store.region),
		blocks = len(store.region) / quic.STREAM_STORE_STRIDE,
		rings  = &store.rings,
		flights = &store.flights,
	}
	return windows
}

@(test)
conn_stream_store_exhaustion_holds_data_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	STORE :: 24
	store := test_stream_store(STORE)
	defer test_stream_store_free(store)
	limits := wide_limits()
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW
	p := open_pair(t, limits, false, test_store_windows(store))
	settle(t, p)
	testing.expect_value(t, p.client.streams.reserve_n, quic.STREAM_FLOOR_BLOCKS)
	testing.expect_value(t, p.server.streams.reserve_n, quic.STREAM_FLOOR_BLOCKS)
	testing.expect_value(t, p.client.streams.quota[.Send], STORE / quic.STREAM_STORE_SHARE)
	bulk_transfer(t, p)
	testing.expect(t, store.pool.stats.exhausted > 0, "the store never ran out")
	testing.expect(t, store.pool.peak <= STORE)
	close_pair(p)
	testing.expect_value(t, budget.block_pool_out(&store.pool), 0)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
}

test_resident_memory :: proc(windows: ^quic.Stream_Windows) -> []u8 {
	bytes := quic.stream_resident_bytes(windows.resident, windows.send, windows.recv)
	memory, failed := mem.alloc_bytes(bytes, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	windows.resident_memory = raw_data(memory)
	windows.resident_bytes = len(memory)

	return memory
}

@(test)
conn_resident_blocks_stay_with_their_connection_while_it_lives :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	STORE :: 256
	WINDOW :: 16 * 1024
	STREAMS :: 2
	RESIDENT :: quic.Stream_Resident{blocks = 16 + 2 * (2 * STREAMS + 1), ring_groups = 2}
	store := test_stream_store(STORE)
	defer test_stream_store_free(store)
	limits := quic.Recovery_Limits {
		max_data             = WINDOW,
		max_stream_data      = BULK_WINDOW,
		max_streams          = STREAMS,
		recv_max_data        = WINDOW,
		recv_max_stream_data = BULK_WINDOW,
		recv_max_streams     = STREAMS,
	}
	windows := test_store_windows(store)
	windows.resident = RESIDENT
	sides := [3]quic.Stream_Windows{windows, windows, windows}
	memories: [3][]u8

	for &side, index in sides {
		memories[index] = test_resident_memory(&side)
	}

	defer for memory in memories {
		_ = mem.free_bytes(memory)
	}

	p := open_pair(t, limits, false, sides[0], server_windows = &sides[1])
	settle(t, p)
	testing.expect_value(t, budget.block_pool_out(&store.pool), 0)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
	bulk_transfer(t, p)
	testing.expect(t, store.pool.peak > 0, "the transfer took nothing from the store")
	testing.expect_value(t, budget.block_pool_out(&store.pool), 0)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)

	for c in ([2]^quic.Connection{p.client, p.server}) {
		testing.expect_value(t, c.streams.reserve_n, RESIDENT.blocks)
		testing.expect(t, c.streams.rings[0] != nil && c.streams.rings[1] != nil)
	}

	held := make([][^]u8, STORE)
	defer delete(held)
	testing.expect(t, budget.block_take_all(&store.pool, held) == nil)
	floored := new(quic.Connection)
	defer free(floored)
	testing.expect_value(
		t,
		quic.adopt_established(floored, &p.client.hs, adopt_from(p, test_store_windows(store), BULK_WINDOW)),
		quic.Connection_Error.Capacity,
	)
	testing.expect(t, !floored.initialized, "a connection was adopted without its floor")
	candidate := new(quic.Connection)
	defer free(candidate)
	backed := adopt_from(p, sides[2], BULK_WINDOW)
	backed.limits = limits
	testing.expect_value(t, quic.adopt_established(candidate, &p.client.hs, backed), quic.Connection_Error.None)
	testing.expect_value(t, candidate.streams.reserve_n, RESIDENT.blocks)
	testing.expect_value(t, budget.block_pool_out(&store.pool), STORE)
	budget.block_give_all(&store.pool, held)
	quic.connection_destroy(candidate)
	close_pair(p)
	testing.expect_value(t, budget.block_pool_out(&store.pool), 0)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)

	for memory in memories {
		testing.expect(t, mem.check_zero(memory), "a resident part came back with octets in it")
	}
}

@(test)
conn_stalled_connection_leaves_the_store_to_a_live_one :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	STORE :: 64
	store := test_stream_store(STORE)
	defer test_stream_store_free(store)
	limits := wide_limits()
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW
	stalled := open_pair(t, limits, false, test_store_windows(store))
	settle(t, stalled)
	live := open_pair(t, limits, false, test_store_windows(store))
	settle(t, live)

	chunk: [4096]u8
	written := 0
	for _ in 0 ..< 400 {
		for {
			n := min(quic.stream_send_room(stalled.client, 0), len(chunk))
			if n == 0 do break
			wn, e := quic.write(stalled.client, 0, chunk[:n], false)
			if e != .None do break
			written += wn
		}
		_, _ = post(stalled, stalled.client, {})
		_, _ = post(stalled, stalled.server, {})
		testing.expect_value(t, deliver(stalled, i64(stalled.link.now) + 2), quic.Connection_Error.None)
	}

	share := STORE / quic.STREAM_STORE_SHARE
	testing.expect(t, written > 0, "the stalled stream sent nothing")
	testing.expect(t, stalled.server.streams.held[.Recv] <= share, "the stalled reader took more than its share")
	testing.expect(t, stalled.client.streams.held[.Send] <= share, "the stalled writer took more than its share")
	testing.expect(t, quic.established(stalled.server) && quic.established(stalled.client), "the stall failed a connection")

	bulk_transfer(t, live)
	close_pair(live)
	close_pair(stalled)
	testing.expect_value(t, budget.block_pool_out(&store.pool), 0)
}

@(test)
conn_flight_is_held_only_while_packets_are_in_flight :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	testing.expect(t, p.client.flight == nil && p.server.flight == nil, "an idle pair holds no flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 2)
	flight_earn(t, p, p.client)
	floor_fill(t, p, p.client, 0, {})
	testing.expect(t, p.client.flight == nil, "the packets inside the floor took a flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	data: [2000]u8
	for &v, i in data {v = u8(i)}
	n, e := quic.write(p.client, 4, data[:], true)
	testing.expect(t, n == len(data) && e == .None)
	_, pe := post(p, p.client, {})
	testing.expect_value(t, pe, quic.Connection_Error.None)
	testing.expect(t, p.client.flight != nil, "a packet in flight past the floor holds the flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS - 1)
	settle(t, p)
	testing.expect(t, p.client.flight == nil && p.server.flight == nil, "acknowledged flights go back")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	got: [2000]u8
	r, fin, re := quic.read(p.server, 4, got[:])
	testing.expect(t, re == .None && fin && r == len(data))
	testing.expect(t, string(got[:]) == string(data[:]))
	close_pair(p)
}

floor_fill :: proc(t: ^testing.T, p: ^Pair, c: ^quic.Connection, id: u64, plan: sim.Plan) {
	APP :: int(quic.Space.Application)
	testing.expect_value(t, c.model.order_n[APP], 0)

	for k in 0 ..< quic.FLOOR_PACKETS {
		n, e := quic.write(c, id, []u8{u8(k)}, false)
		testing.expectf(t, n == 1 && e == .None, "write %d: %d %v", k, n, e)
		sent, pe := post(p, c, plan)
		testing.expectf(t, sent > 0 && pe == .None, "post %d: %d %v", k, sent, pe)
	}

	testing.expect_value(t, c.model.order_n[APP], quic.FLOOR_PACKETS)
	testing.expect_value(t, c.model.packet_active[APP], u64(1) << quic.FLOOR_PACKETS - 1)
}

Floor_Run :: struct {
	held:    bool,
	records: int,
	rounds:  int,
	done:    bool,
}

floor_send :: proc(t: ^testing.T, p: ^Pair, c: ^quic.Connection, plan: sim.Plan) -> (sent: int, ok: bool) {
	for _ in 0 ..< quic.CONNECTION_PACKETS / 2 {
		n, e := post(p, c, plan)
		waits := e == .Congestion || e == .Capacity

		if !testing.expectf(t, e == .None || waits, "post: %v, %q", e, c.reason) {
			return sent, false
		}

		if n == 0 || e != .None {
			break
		}

		sent += 1
	}

	return sent, true
}

floor_due :: proc(p: ^Pair, c: ^quic.Connection, plan: sim.Plan) -> bool {
	timer := quic.connection_timer(c, us(p.link.now))

	if !timer.armed || timer.at > us(p.link.now) {
		return false
	}

	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)
	n, e := quic.connection_on_timeout(c, us(p.link.now), buf[:])

	if e == .None && n > 0 {
		src, dst := endpoint(c, p)
		_ = sim.send(&p.link, src, dst, buf[:n], plan)
	}

	return true
}

Floor_Transfer :: struct {
	p:             ^Pair,
	id:            u64,
	data, got:     []u8,
	plan:          sim.Plan,
	written, read: int,
	run:           Floor_Run,
}

floor_step :: proc(t: ^testing.T, x: ^Floor_Transfer) -> bool {
	APP :: int(quic.Space.Application)
	assert(len(x.got) == len(x.data))
	p := x.p
	c, s := p.client, p.server

	for x.written < len(x.data) {
		n := min(quic.stream_send_room(s, x.id), len(x.data) - x.written, 4096)

		if n == 0 {
			break
		}

		last := x.written + n == len(x.data)
		wn, e := quic.write(s, x.id, x.data[x.written:x.written + n], last)

		if e == .Flow_Control || e == .Capacity {
			break
		}

		if !testing.expectf(t, e == .None && wn == n, "write: %d of %d, %v", wn, n, e) {
			return false
		}

		x.written += n
	}

	floor_due(p, s, x.plan)
	sent, ok := floor_send(t, p, s, x.plan)

	if !ok {
		return false
	}

	x.run.held ||= s.flight != nil
	x.run.records = max(x.run.records, s.model.order_n[APP])

	if !testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None) {
		return false
	}

	for x.read < len(x.got) {
		n, fin, e := quic.read(c, x.id, x.got[x.read:])
		x.read += n
		x.run.done ||= fin

		if n == 0 || e != .None {
			break
		}
	}

	if x.read == len(x.got) && !x.run.done {
		_, fin, _ := quic.read(c, x.id, nil)
		x.run.done = fin
	}

	floor_due(p, c, x.plan)
	answered, answer_ok := floor_send(t, p, c, x.plan)

	if !answer_ok {
		return false
	}

	if !testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None) {
		return false
	}

	if sent == 0 && answered == 0 {
		p.link.now += 1
	}

	x.run.rounds += 1
	return true
}

floor_download :: proc(
	t: ^testing.T,
	p: ^Pair,
	id: u64,
	data, got: []u8,
	plan: sim.Plan,
) -> Floor_Run {
	x := Floor_Transfer{p = p, id = id, data = data, got = got, plan = plan}

	for x.run.rounds < 60_000 && !x.run.done {
		if !floor_step(t, &x) {
			break
		}
	}

	return x.run
}

silent_open :: proc(t: ^testing.T, p: ^Pair) {
	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)

	for _ in 0 ..< 256 {
		n, _ := quic.pump(p.client, us(p.link.now), buf[:])

		if n > 0 && buf[0] & 0x80 != 0 {
			src, dst := endpoint(p.client, p)
			testing.expect_value(t, sim.send(&p.link, src, dst, buf[:n], {}), sim.Error.None)
		}

		sn, _ := post(p, p.server, {})
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)

		if n == 0 && sn == 0 {
			break
		}
	}

	testing.expect(t, quic.established(p.server), "the handshake did not complete")
	testing.expect(t, p.server.done_sent, "the server sent no HANDSHAKE_DONE")
	testing.expect(t, !quic.flight_earned(p.server), "a 1-RTT packet of the client arrived")
}

silent_write :: proc(t: ^testing.T, s: ^quic.Connection, id: u64, bytes: int) {
	chunk: [4096]u8
	written := 0

	for written < bytes {
		n := min(quic.stream_send_room(s, id), bytes - written, len(chunk))

		if n == 0 {
			break
		}

		wn, e := quic.write(s, id, chunk[:n], false)
		testing.expect(t, e == .None && wn == n)
		written += n
	}

	testing.expect(t, written >= 4 * quic.FLOOR_PACKETS * 1200, "too little written to fill a floor")
}

silent_send :: proc(t: ^testing.T, p: ^Pair, s: ^quic.Connection) -> (cause: quic.Connection_Error) {
	for _ in 0 ..< 2 * quic.CONNECTION_PACKETS {
		n, e := post(p, s, {drop = true})
		waits := e == .Congestion || e == .Capacity
		testing.expectf(t, e == .None || waits, "post: %v, %q", e, s.reason)

		if n == 0 || e != .None {
			return e
		}
	}

	return .None
}

silent_probe :: proc(t: ^testing.T, p: ^Pair, s: ^quic.Connection) -> bool {
	count := s.model.pto_count
	buf := make([]u8, quic.CONNECTION_MAX_DATAGRAM)
	defer delete(buf)

	for _ in 0 ..< 4 * quic.CONNECTION_PACKETS {
		timer := quic.connection_timer(s, us(p.link.now))

		if !testing.expect(t, timer.armed, "a connection with packets in flight has no timer") {
			return false
		}

		p.link.now = max(p.link.now, tick_of(timer.at))
		_, e := quic.connection_on_timeout(s, us(p.link.now), buf[:])

		if e != .None && e != .Congestion && e != .Capacity {
			return false
		}

		if s.model.pto_count > count {
			return true
		}
	}

	testing.expect(t, false, "no probe timeout came")
	return false
}

floor_drain :: proc(t: ^testing.T, p: ^Pair, plan: sim.Plan) {
	APP :: int(quic.Space.Application)

	for _ in 0 ..< 60_000 {
		sent := 0

		for c in ([2]^quic.Connection{p.client, p.server}) {
			floor_due(p, c, plan)
			n, ok := floor_send(t, p, c, plan)

			if !ok {
				return
			}

			sent += n
		}

		held := p.client.model.order_n[APP] + p.server.model.order_n[APP]

		if sent == 0 && held == 0 && p.link.stats.packets == 0 {
			return
		}

		if !testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None) {
			return
		}

		if sent == 0 {
			p.link.now += 1
		}
	}

	testing.expect(t, false, "the pair never went quiet")
}

floor_data :: proc(data: []u8, seed: int) {
	for &v, i in data {
		v = u8(i * 31 + i / 251 + seed)
	}
}

@(test)
conn_a_response_past_the_floor_takes_a_flight_and_gives_it_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	APP :: int(quic.Space.Application)
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	data := make([]u8, 96 * 1024)
	defer delete(data)
	got := make([]u8, len(data))
	defer delete(got)
	floor_data(data, 3)
	run := floor_download(t, p, 1, data, got, {delay = 20})
	testing.expect(t, run.done, "the response did not complete")
	testing.expect(t, run.held, "a response past the floor took no flight")
	testing.expect(t, run.records > quic.FLOOR_PACKETS, "the flight added no packet record")
	testing.expect(t, string(got) == string(data), "the response changed on the way")
	floor_drain(t, p, {delay = 20})
	testing.expect(t, p.server.flight == nil && p.client.flight == nil, "the flight did not go back")
	testing.expect_value(t, len(p.server.model.packets[APP]), quic.FLOOR_PACKETS)
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

flight_acknowledge_all :: proc(t: ^testing.T, x: ^Floor_Transfer) -> bool {
	p := x.p
	s := p.server

	for s.flight == nil && x.run.rounds < 60_000 {
		if !floor_step(t, x) {
			return false
		}
	}

	for _ in 0 ..< 200 {
		floor_due(p, p.client, x.plan)

		if _, ok := floor_send(t, p, p.client, x.plan); !ok {
			return false
		}

		p.link.now += 1

		if !testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None) {
			return false
		}

		if s.model.bytes_in_flight == 0 {
			break
		}
	}

	testing.expect_value(t, s.model.bytes_in_flight, 0)
	return testing.expect(t, quic.send_ready_bytes(s, 1) > 0, "the download has nothing left")
}

@(test)
conn_a_server_that_finds_a_whole_flight_acknowledged_keeps_it_for_the_rest_of_the_download :: proc(
	t: ^testing.T,
) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	data := make([]u8, 512 * 1024)
	defer delete(data)
	got := make([]u8, len(data))
	defer delete(got)
	floor_data(data, 11)
	x := Floor_Transfer{p = p, id = 1, data = data, got = got, plan = {delay = 20}}

	if !flight_acknowledge_all(t, &x) {
		return
	}

	n, e := post(p, p.server, x.plan)
	testing.expect(t, n > 0 && e == .None, "the server had nothing to send")
	testing.expect(t, p.server.flight != nil, "a download gave its flight away between two packets")

	for x.run.rounds < 60_000 && !x.run.done {
		if !floor_step(t, &x) {
			return
		}
	}

	testing.expect(t, x.run.done && string(got) == string(data), "the download changed on the way")
	testing.expect_value(t, store.flights.stats.reused, 1)
	floor_drain(t, p, x.plan)
	testing.expect_value(t, store.flights.stats.reused, 1)
	testing.expect(t, p.server.flight == nil && p.client.flight == nil, "the flight did not go back")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_a_peer_that_gives_no_more_credit_holds_no_flight :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	CREDIT :: 64 * 1024
	limits := wide_limits()
	limits.max_stream_data = CREDIT
	limits.recv_max_stream_data = CREDIT
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	p := open_pair(t, limits, false, test_store_windows(store))
	settle(t, p)
	s := p.server
	chunk: [4096]u8
	written, held, refused := 0, false, false

	for _ in 0 ..< 400 {
		for !refused {
			n, e := quic.write(s, 1, chunk[:], false)
			refused = e == .Flow_Control
			written += n

			if e != .None {
				break
			}
		}

		_, ok := floor_send(t, p, s, {delay = 20})
		testing.expect(t, ok)
		held ||= s.flight != nil
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
		_, ok = floor_send(t, p, p.client, {delay = 20})
		testing.expect(t, ok)
		p.link.now += 1
	}

	testing.expect(t, refused, "the peer's credit never ran out")
	testing.expect_value(t, written, CREDIT)
	testing.expect(t, held, "the response took no flight")
	testing.expect(t, quic.established(s))
	testing.expect_value(t, s.model.bytes_in_flight, 0)
	testing.expect(t, s.flight == nil, "a peer that gives no more credit kept a flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_a_connection_that_waits_for_its_pacer_keeps_its_flight :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	s := p.server
	data := make([]u8, 512 * 1024)
	defer delete(data)
	got := make([]u8, len(data))
	defer delete(got)
	x := Floor_Transfer{p = p, id = 1, data = data, got = got, plan = {delay = 20}}

	if !flight_acknowledge_all(t, &x) {
		return
	}

	s.model.pacer_tokens = 0
	s.model.pacer_at = us(p.link.now)
	n, e := post(p, s, x.plan)
	testing.expect(t, n == 0 && e == .Congestion, "the pacer let the connection send")
	testing.expect(t, s.flight != nil, "a connection that waits for its pacer lost its flight")
	p.link.now += 20
	n, e = post(p, s, x.plan)
	testing.expect(t, n > 0 && e == .None, "the pacer held the connection for good")
	testing.expect_value(t, store.flights.stats.reused, 1)
	close_pair(p)
}

@(test)
conn_a_response_past_the_floor_goes_at_floor_pace_with_no_flight_to_be_had :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	held: [TEST_STREAM_FLIGHTS][^]u8
	for &block in held {
		taken, failed := budget.block_take(&store.flights)
		testing.expect_value(t, failed, nil)
		block = taken
	}
	data := make([]u8, 96 * 1024)
	defer delete(data)
	got := make([]u8, len(data))
	defer delete(got)
	floor_data(data, 5)
	run := floor_download(t, p, 1, data, got, {delay = 20})
	testing.expect(t, run.done, "the response did not complete from the floor")
	testing.expect(t, !run.held, "a flight came from an empty pool")
	testing.expect_value(t, run.records, quic.FLOOR_PACKETS)
	testing.expect(t, string(got) == string(data), "the response changed on the way")
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Established)
	testing.expect_value(t, store.flights.spares, 0)
	for block in held {
		budget.block_give(&store.flights, block)
	}
	close_pair(p)
}

@(test)
conn_peers_that_never_acknowledge_take_no_flight :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	APP :: int(quic.Space.Application)
	SILENT :: 2 * TEST_STREAM_FLIGHTS
	store := test_stream_store(512)
	defer test_stream_store_free(store)
	stores: [SILENT]^Test_Stream_Store
	silent: [SILENT]^Pair

	for &p, k in silent {
		stores[k] = test_stream_store(256)
		windows := test_store_windows(stores[k])
		windows.store.flights = &store.flights
		p = open_pair(t, wide_limits(), false, windows)
		silent_open(t, p)
		s := p.server
		s.model.congestion_window = 1 << 20
		silent_write(t, s, 1, 128 * 1024)
		full := false
		silent_send(t, p, s)
		testing.expect(t, s.flight == nil, "a peer that acknowledged nothing was given a flight")

		for s.model.pto_count < 2 * quic.K_PERSISTENT_CONGESTION_THRESHOLD {
			if !silent_probe(t, p, s) {
				break
			}

			waited := silent_send(t, p, s)
			full ||= waited == .Capacity && s.model.order_n[APP] == quic.FLOOR_PACKETS
			testing.expect(t, s.flight == nil, "a probe timeout gave a silent peer a flight")
			testing.expect(t, s.model.order_n[APP] <= quic.FLOOR_PACKETS)
			testing.expect_value(t, len(s.model.packets[APP]), quic.FLOOR_PACKETS)
		}

		testing.expect(t, full, "the floor never filled")
		testing.expect_value(t, s.phase, quic.Connection_Phase.Established)
		testing.expect(t, !quic.flight_earned(s))
		testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
		testing.expect_value(t, store.flights.stats.reused, 0)
	}

	honest := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, honest)
	data := make([]u8, 96 * 1024)
	defer delete(data)
	got := make([]u8, len(data))
	defer delete(got)
	floor_data(data, 7)
	run := floor_download(t, honest, 1, data, got, {delay = 20})
	testing.expect(t, run.done, "the honest response did not complete")
	testing.expect(t, run.held, "the honest connection got no flight")
	testing.expect(t, string(got) == string(data), "the honest response changed on the way")
	floor_drain(t, honest, {delay = 20})
	close_pair(honest)

	for p, k in silent {
		close_pair(p)
		test_stream_store_free(stores[k])
	}

	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
}

@(test)
conn_a_flight_holder_whose_peer_goes_silent_gives_the_flight_back_at_the_third_probe_timeout :: proc(
	t: ^testing.T,
) {
	testing.set_fail_timeout(t, 60 * time.Second)
	APP :: int(quic.Space.Application)
	PLAN :: sim.Plan{delay = 20}
	store := test_stream_store(512)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	c, s := p.client, p.server
	data := make([]u8, 192 * 1024)
	defer delete(data)
	got := make([]u8, len(data))
	defer delete(got)
	floor_data(data, 11)
	x := Floor_Transfer{p = p, id = 1, data = data, got = got, plan = PLAN}

	for x.run.rounds < 60_000 {
		if !floor_step(t, &x) {
			return
		}

		in_flight := s.model.order_n[APP] > quic.FLOOR_PACKETS
		answers := p.link.stats.packets > 0

		if s.flight != nil && in_flight && answers && x.read > 0 {
			break
		}
	}

	if !testing.expect(t, s.flight != nil && !x.run.done, "the transfer never held a flight") {
		return
	}

	spares := store.flights.spares
	acked := s.model.spaces[APP].largest_acked
	window := s.model.congestion_window
	rtt := [4]i64{s.model.latest_rtt, s.model.smoothed_rtt, s.model.rttvar, s.model.min_rtt}
	before: [quic.CONNECTION_PACKETS]u64
	before_n := s.model.order_n[APP]

	for k in 0 ..< before_n {
		before[k] = s.model.packets[APP][s.model.order_slot[APP][k]].number
	}

	testing.expect(t, window > quic.minimum_window(s.max_datagram))
	silent_send(t, p, s)

	for probe in 1 ..< quic.K_PERSISTENT_CONGESTION_THRESHOLD {
		if !silent_probe(t, p, s) {
			return
		}

		testing.expect_value(t, s.model.pto_count, probe)
		testing.expectf(t, s.flight != nil, "the flight went back at probe timeout %d", probe)
		testing.expect(t, quic.flight_earned(s))
		testing.expect_value(t, store.flights.spares, spares)
		silent_send(t, p, s)
	}

	sent_before := s.model.spaces[APP].next_send
	if !silent_probe(t, p, s) {
		return
	}

	testing.expect_value(t, s.model.pto_count, quic.K_PERSISTENT_CONGESTION_THRESHOLD)
	testing.expect(t, s.flight == nil, "the flight did not go back at the third probe timeout")
	testing.expect_value(t, store.flights.spares, spares + 1)
	testing.expect_value(t, s.flight_earn_from, sent_before)
	testing.expect(t, !quic.flight_earned(s), "a silent peer stayed eligible")
	testing.expect_value(t, len(s.model.packets[APP]), quic.FLOOR_PACKETS)
	testing.expect_value(t, len(s.tx), quic.FLOOR_FRAMES)
	testing.expect_value(t, s.model.congestion_window, quic.minimum_window(s.max_datagram))
	testing.expect(
		t,
		[4]i64{s.model.latest_rtt, s.model.smoothed_rtt, s.model.rttvar, s.model.min_rtt} == rtt,
		"the demotion changed the RTT state",
	)
	testing.expect_value(t, s.phase, quic.Connection_Phase.Established)

	for number in before[:before_n] {
		testing.expect(t, quic.recovery_find_packet(&s.model, APP, number) < 0, "a retired packet is still held")
	}

	in_flight := 0

	for k in 0 ..< s.model.order_n[APP] {
		held := s.model.packets[APP][s.model.order_slot[APP][k]]
		testing.expect(t, held.number >= sent_before, "a packet sent before the demotion is still held")
		in_flight += held.sent_bytes
	}

	testing.expect(t, s.model.order_n[APP] >= 1, "nothing was sent again from the floor")
	testing.expect_value(t, s.model.bytes_in_flight, in_flight)
	silent_send(t, p, s)
	testing.expect(t, s.flight == nil && s.model.order_n[APP] <= quic.FLOOR_PACKETS)
	testing.expect(t, p.link.stats.packets > 0, "no packet sent before the silence was still on the way")
	p.link.now += PLAN.delay
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	_, answered := floor_send(t, p, c, {})
	testing.expect(t, answered)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect(t, s.model.spaces[APP].largest_acked > acked, "the peer acknowledged no old packet")
	testing.expect(t, s.model.spaces[APP].largest_acked < sent_before)
	testing.expect(t, !quic.flight_earned(s), "an acknowledgment of an old packet earned a flight")
	testing.expect_value(t, s.model.pto_count, quic.K_PERSISTENT_CONGESTION_THRESHOLD)
	silent_send(t, p, s)
	testing.expect(t, s.flight == nil, "an acknowledgment of an old packet gave the flight back")
	testing.expect(t, s.model.order_n[APP] <= quic.FLOOR_PACKETS)
	testing.expect_value(t, store.flights.spares, spares + 1)

	for x.run.rounds < 120_000 && !x.run.done {
		if !floor_step(t, &x) {
			return
		}
	}

	testing.expect(t, x.run.done, "the transfer did not complete after the peer came back")
	testing.expect(t, string(got) == string(data), "the response changed on the way")
	testing.expect(t, quic.flight_earned(s), "an acknowledgment of a new packet earned nothing")
	testing.expect_value(t, s.model.data_sent, u64(len(data)))
	testing.expect_value(t, c.model.recv_data, u64(len(data)))
	floor_drain(t, p, PLAN)
	testing.expect(t, s.flight == nil && c.flight == nil)
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_control_frames_wait_for_the_floor_journal_and_go_out_when_it_has_room :: proc(t: ^testing.T) {
	LATER :: 50
	STREAMS :: quic.PACKET_STREAM_FRAMES
	ENTRIES :: STREAMS
	PACKETS :: quic.FLOOR_FRAMES / ENTRIES
	STOP :: 0x10c
	APP :: int(quic.Space.Application)
	#assert(quic.FLOOR_FRAMES % ENTRIES == 0)
	#assert(PACKETS < quic.FLOOR_PACKETS)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	c, s := p.client, p.server
	testing.expect(t, !quic.flight_earned(c), "the client may take a flight")

	for round in 0 ..< PACKETS {
		for k in 0 ..< STREAMS {
			n, e := quic.write(c, u64(4 * k), []u8{u8(16 * round + k)}, false)
			testing.expect(t, n == 1 && e == .None)
		}

		used := c.tx_used
		n, e := post(p, c, {delay = LATER})
		testing.expect(t, n > 0 && e == .None)
		testing.expect_value(t, c.tx_used - used, ENTRIES)
	}

	testing.expect_value(t, c.tx_used, quic.FLOOR_FRAMES)
	testing.expect_value(t, quic.journal_free(c), 0)
	testing.expect_value(t, c.model.order_n[APP], PACKETS)
	testing.expect(t, c.flight == nil)
	testing.expect_value(t, quic.stop_sending_with_error(c, 0, STOP), quic.Connection_Error.None)
	credited := quic.find_buf(c, 4)
	credited.credit_dirty = true
	wn, we := quic.write(c, 8, []u8{0xee}, false)
	testing.expect(t, wn == 1 && we == .None)
	next := c.model.spaces[APP].next_send

	for round in 0 ..< 8 {
		c.max_data_dirty = round >= 4
		n, e := post(p, c, {})
		testing.expectf(t, n == 0 && (e == .None || e == .Capacity), "sent %d, %v, %q", n, e, c.reason)
		p.link.now += 1
	}

	testing.expect_value(t, c.phase, quic.Connection_Phase.Established)
	testing.expect_value(t, c.model.spaces[APP].next_send, next)
	testing.expect(t, c.stop_pending && credited.credit_dirty && c.max_data_dirty)
	testing.expect_value(t, c.tx_used, quic.FLOOR_FRAMES)
	testing.expect(t, c.flight == nil)
	_, stopped := quic.receive_stop_error(s, 0)
	testing.expect(t, !stopped)
	p.link.now += LATER
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	settle(t, p)
	testing.expect_value(t, c.phase, quic.Connection_Phase.Established)
	testing.expect_value(t, s.phase, quic.Connection_Phase.Established)
	testing.expect(t, !c.stop_pending && !credited.credit_dirty && !c.max_data_dirty)
	testing.expect_value(t, c.tx_used, 0)
	code, found := quic.receive_stop_error(s, 0)
	testing.expect(t, found && code == STOP, "the STOP_SENDING never reached the peer")
	got: [PACKETS + 2]u8
	n, _, e := quic.read(s, 8, got[:])
	testing.expect(t, e == .None && n == PACKETS + 1, "the stream data that waited did not arrive")
	testing.expect_value(t, got[PACKETS], 0xee)
	testing.expect(t, c.flight == nil)
}

@(test)
conn_a_full_floor_journal_takes_no_flight_while_the_congestion_window_is_full :: proc(t: ^testing.T) {
	LATER :: 50
	STREAMS :: quic.PACKET_STREAM_FRAMES
	PACKETS :: quic.FLOOR_FRAMES / STREAMS
	APP :: int(quic.Space.Application)
	#assert(quic.FLOOR_FRAMES % STREAMS == 0)
	#assert(PACKETS < quic.FLOOR_PACKETS)
	store := test_stream_store(1)
	defer test_stream_store_free(store)
	windows := bulk_windows()
	windows.store.flights = &store.flights
	p := open_pair(t, wide_limits(), false, windows)
	settle(t, p)
	c, s := p.client, p.server
	flight_earn(t, p, c)

	for round in 0 ..< PACKETS {
		for k in 0 ..< STREAMS {
			n, e := quic.write(c, u64(4 * k), []u8{u8(16 * round + k)}, false)
			testing.expect(t, n == 1 && e == .None)
		}

		n, e := post(p, c, {delay = LATER})
		testing.expect(t, n > 0 && e == .None)
	}

	testing.expect_value(t, quic.journal_free(c), 0)
	testing.expect_value(t, c.model.order_n[APP], PACKETS)
	testing.expect(t, quic.flight_earned(c) && c.flight == nil)
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	window := c.model.congestion_window
	testing.expect(t, c.model.bytes_in_flight + c.model.max_datagram_size <= window)
	c.model.congestion_window = c.model.bytes_in_flight
	wn, we := quic.write(c, 0, []u8{0xee}, false)
	testing.expect(t, wn == 1 && we == .None)
	next := c.model.spaces[APP].next_send

	for _ in 0 ..< 4 {
		n, e := post(p, c, {})
		testing.expectf(t, n == 0 && (e == .None || e == .Congestion), "sent %d, %v, %q", n, e, c.reason)
		p.link.now += 1
	}

	testing.expect_value(t, c.model.spaces[APP].next_send, next)
	testing.expect(t, c.flight == nil, "a connection whose congestion window is full took a flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	testing.expect_value(t, store.flights.stats.reused, 0)
	c.model.congestion_window = window
	n, e := post(p, c, {})
	testing.expect(t, n > 0 && e == .None, "the send did not go on once the window had room")
	testing.expect(t, c.flight != nil, "a full floor journal with room in the window took no flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS - 1)
	p.link.now += LATER
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	settle(t, p)
	got: [PACKETS + 2]u8
	rn, _, re := quic.read(s, 0, got[:])
	testing.expect(t, re == .None && rn == PACKETS + 1, "the stream data that waited did not arrive")
	testing.expect_value(t, got[PACKETS], 0xee)
	testing.expect(t, c.flight == nil)
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_a_send_past_the_floor_with_no_flight_to_be_had_waits_for_one :: proc(t: ^testing.T) {
	APP :: int(quic.Space.Application)
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	c := p.client
	held: [TEST_STREAM_FLIGHTS][^]u8
	for &block in held {
		taken, failed := budget.block_take(&store.flights)
		testing.expect_value(t, failed, nil)
		block = taken
	}
	flight_earn(t, p, c)
	floor_fill(t, p, c, 0, {})
	testing.expect(t, c.flight == nil, "the floor's packets took a flight")
	data: [2000]u8
	for &v, i in data {v = u8(i * 7)}
	n, e := quic.write(c, 4, data[:], true)
	testing.expect(t, n == len(data) && e == .None)
	sent, pe := post(p, c, {})
	testing.expect_value(t, sent, 0)
	testing.expect_value(t, pe, quic.Connection_Error.Capacity)
	testing.expect(t, c.flight == nil && c.phase == .Established)
	numbers: [quic.FLOOR_PACKETS]u64
	for &number, slot in numbers {
		number = c.model.packets[APP][slot].number
	}
	for block in held {
		budget.block_give(&store.flights, block)
	}
	sent, pe = post(p, c, {})
	testing.expect(t, sent > 0 && pe == .None, "the send did not go on with a flight free")
	testing.expect(t, c.flight != nil, "the packet past the floor took no flight")
	testing.expect_value(t, c.model.order_n[APP], quic.FLOOR_PACKETS + 1)
	testing.expect_value(t, len(c.model.packets[APP]), quic.CONNECTION_PACKETS)
	testing.expect_value(t, len(c.tx), quic.TX_FRAMES)
	for number, slot in numbers {
		moved := c.model.packets[APP][slot]
		testing.expect(t, moved.active && moved.number == number, "a record changed its index")
		testing.expect_value(t, quic.recovery_find_packet(&c.model, APP, number), slot)
	}
	for held_packet in c.floor.app_pkts {
		testing.expect(t, !held_packet.active && held_packet.stream_slot == -1)
	}
	settle(t, p)
	got: [2000]u8
	r, fin, re := quic.read(p.server, 4, got[:])
	testing.expect(t, re == .None && fin && r == len(data), "the held data is sent once a flight is free")
	testing.expect(t, string(got[:]) == string(data[:]))
	filled: [quic.FLOOR_PACKETS]u8
	r, _, re = quic.read(p.server, 0, filled[:])
	testing.expect(t, re == .None && r == len(filled))
	for v, k in filled {
		testing.expect_value(t, v, u8(k))
	}
	testing.expect(t, c.flight == nil, "and the flight goes back")
	testing.expect_value(t, len(c.model.packets[APP]), quic.FLOOR_PACKETS)
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_a_connection_with_no_flight_to_be_had_still_acknowledges :: proc(t: ^testing.T) {
	ROUNDS :: 4 * quic.K_RECV_WINDOW
	LATER :: 1_000_000
	APP :: int(quic.Space.Application)
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	c, s := p.client, p.server
	held: [TEST_STREAM_FLIGHTS][^]u8
	for &block in held {
		taken, failed := budget.block_take(&store.flights)
		testing.expect_value(t, failed, nil)
		block = taken
	}
	floor_fill(t, p, c, 0, {delay = LATER})
	data: [2000]u8
	for &v, i in data {v = u8(i * 5)}
	n, e := quic.write(c, 4, data[:], true)
	testing.expect(t, n == len(data) && e == .None)
	rtt := [4]i64{c.model.latest_rtt, c.model.smoothed_rtt, c.model.rttvar, c.model.min_rtt}
	first := c.model.spaces[APP].next_send
	acked := c.model.spaces[APP].largest_acked
	in_flight := c.model.bytes_in_flight
	floor := c.model.packet_active[APP]
	widest := 0

	for round in 0 ..< ROUNDS {
		p.link.now += 1
		wn, we := quic.write(s, 1, []u8{u8(round)}, false)
		testing.expect(t, wn == 1 && we == .None)
		sn, se := post(p, s, {})
		testing.expect(t, sn > 0 && se == .None)
		testing.expect(t, s.flight == nil, "a packet inside the floor took a flight")
		testing.expect_value(t, store.flights.spares, 0)
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
		pn := c.model.spaces[APP].next_send
		cn, ce := post(p, c, {})
		if !testing.expect(t, cn > 0 && ce == .None, "a starved connection did not acknowledge") {
			break
		}
		widest = max(widest, cn)
		testing.expect_value(t, c.model.spaces[APP].next_send, pn + 1)
		testing.expect(t, c.flight == nil, "the acknowledgment took a flight")
		testing.expect_value(t, c.model.packet_active[APP], floor)
		testing.expect(t, quic.recovery_find_packet(&c.model, APP, pn) < 0)
		testing.expect_value(t, c.model.bytes_in_flight, in_flight)
		again, ae := post(p, c, {})
		testing.expect_value(t, again, 0)
		testing.expect_value(t, ae, quic.Connection_Error.Capacity)
		testing.expect_value(t, c.model.spaces[APP].next_send, pn + 1)
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
		testing.expect_value(t, s.model.packet_active[APP], 0)
		received := c.model.spaces[APP]
		testing.expect(t, received.largest_recv - received.recv_base < quic.K_RECV_WINDOW)
	}

	last := c.model.spaces[APP].next_send
	testing.expect_value(t, last, first + ROUNDS)
	testing.expect(t, widest <= 64, "the acknowledgment grew with the rounds")
	testing.expect_value(t, c.model.spaces[APP].largest_acked, acked)
	testing.expect(t, c.phase == .Established && s.phase == .Established)
	s.model.ack_pending[APP] = true
	bare, be := post(p, s, {})
	testing.expect(t, bare > 0 && be == .None)
	testing.expect(t, s.flight == nil, "a bare acknowledgment holds no flight")
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect_value(t, c.model.spaces[APP].largest_acked, last - 1)
	testing.expect_value(
		t,
		[4]i64{c.model.latest_rtt, c.model.smoothed_rtt, c.model.rttvar, c.model.min_rtt},
		rtt,
	)
	for block in held {
		budget.block_give(&store.flights, block)
	}
	p.link.now += LATER
	settle(t, p)
	got: [2000]u8
	r, fin, re := quic.read(s, 4, got[:])
	testing.expect(t, re == .None && fin && r == len(data), "the held data is sent once a record is free")
	testing.expect(t, string(got[:]) == string(data[:]))
	testing.expect(t, c.flight == nil && s.flight == nil)
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

congestion_fill :: proc(t: ^testing.T, p: ^Pair, c: ^quic.Connection, plan: sim.Plan) -> (packets: int) {
	for _ in 0 ..< 2 * quic.CONNECTION_PACKETS {
		n, e := post(p, c, plan)

		if n == 0 || e != .None {
			testing.expect_value(t, e, quic.Connection_Error.Congestion)
			return packets
		}

		packets += 1
	}

	testing.expect(t, false, "nothing held the data back")
	return packets
}

acknowledgment_alone :: proc(
	t: ^testing.T,
	to: ^quic.Connection,
	datagram: []u8,
) -> (
	largest: u64,
	delay: i64,
	alone: bool,
) {
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	n := copy(packet[:], datagram)
	dcid := to.local_cid_len

	if quic.handshake_header_protection_remove(&to.hs, packet[:n], .One_RTT, dcid) != .None {
		testing.expect(t, false, "header protection")
		return
	}

	view, _, verr := quic.packet_decode_v1(packet[:n], dcid)
	fields, ferr := quic.unprotected_fields_decode(view, packet[:n])

	if verr != .None || ferr != .None {
		testing.expect(t, false, "packet header")
		return
	}

	received := to.model.spaces[int(quic.Space.Application)]
	number, _ := quic.pn_decode(
		received.has_largest_recv,
		received.largest_recv,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	)
	header := view.packet_number_offset + fields.packet_number_length
	plain: [quic.CONNECTION_MAX_DATAGRAM]u8
	size, oerr := quic.handshake_payload_open(
		&to.hs,
		plain[:],
		packet[:header],
		packet[header:n],
		.One_RTT,
		number,
	)

	if oerr != .None {
		testing.expect(t, false, "packet protection")
		return
	}

	frames := plain[:size]

	if len(frames) == 0 || frames[0] != 0x02 && frames[0] != 0x03 {
		return
	}

	next :: proc(src: []u8, at: ^int) -> (u64, bool) {
		v, used, err := quic.varint_decode(src[at^:])
		at^ += used
		return v, err == .None
	}

	at := 1
	largest = next(frames, &at) or_return
	field := next(frames, &at) or_return
	ranges := next(frames, &at) or_return
	_ = next(frames, &at) or_return

	for _ in 0 ..< 2 * ranges {
		_ = next(frames, &at) or_return
	}

	if frames[0] == 0x03 {
		for _ in 0 ..< 3 {
			_ = next(frames, &at) or_return
		}
	}

	for octet in frames[at:] {
		if octet != 0x00 {
			return
		}
	}

	return largest, quic.ack_delay_micros(field, quic.K_ACK_DELAY_EXPONENT), true
}

@(test)
conn_a_connection_with_a_full_congestion_window_still_acknowledges :: proc(t: ^testing.T) {
	ROUNDS :: quic.K_RECV_WINDOW / 2
	STEP :: 10
	HELD :: 1000
	SIZE :: 16 * 1024
	APP :: int(quic.Space.Application)
	#assert(ROUNDS * STEP < HELD)
	#assert(quic.K_INITIAL_WINDOW_PACKETS + ROUNDS < quic.K_RECV_WINDOW)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	c, s := p.client, p.server
	flight_earn(t, p, c)
	p.link.now += 1000
	data: [SIZE]u8
	for &v, i in data {v = u8(i * 5)}
	n, e := quic.write(c, 0, data[:], true)
	testing.expect(t, n == len(data) && e == .None)
	testing.expect(t, congestion_fill(t, p, c, {delay = HELD}) > 0, "nothing was sent")
	window := c.model.congestion_window
	in_flight := c.model.bytes_in_flight
	records := c.model.packet_active[APP]
	testing.expect(t, in_flight + c.max_datagram > window, "the window still takes a packet")
	testing.expect(t, !c.model.pacer_blocked, "the pacer holds the data, not the window")
	rtt := [4]i64{c.model.latest_rtt, c.model.smoothed_rtt, c.model.rttvar, c.model.min_rtt}
	first := c.model.spaces[APP].next_send
	acked := c.model.spaces[APP].largest_acked
	closed := p.link.now
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8

	for round in 0 ..< ROUNDS {
		p.link.now += STEP
		wn, we := quic.write(s, 1, []u8{u8(round)}, false)
		testing.expect(t, wn == 1 && we == .None)
		eliciting := s.model.spaces[APP].next_send
		sn, se := post(p, s, {})
		testing.expect(t, sn > 0 && se == .None)
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
		pn := c.model.spaces[APP].next_send
		timer := quic.connection_timer(c, us(p.link.now))
		cn, ce := quic.pump(c, us(p.link.now), packet[:])
		if !testing.expect(t, cn > 0 && ce == .None, "a connection with a full window did not acknowledge") {
			return
		}
		largest, delay, alone := acknowledgment_alone(t, s, packet[:cn])
		testing.expect(t, alone, "the packet carries more than an acknowledgment")
		testing.expect_value(t, largest, eliciting)
		testing.expect(t, delay <= quic.K_MAX_ACK_DELAY, "the acknowledgment waited past the advertised delay")
		testing.expect(t, !quic.output_ack_eliciting(c))
		testing.expect_value(t, quic.connection_timer(c, us(p.link.now)), timer)
		testing.expect_value(t, c.model.spaces[APP].next_send, pn + 1)
		testing.expect(t, quic.recovery_find_packet(&c.model, APP, pn) < 0)
		testing.expect_value(t, c.model.packet_active[APP], records)
		testing.expect_value(t, c.model.bytes_in_flight, in_flight)
		testing.expect_value(t, c.model.congestion_window, window)
		src, dst := endpoint(c, p)
		testing.expect_value(t, sim.send(&p.link, src, dst, packet[:cn], {}), sim.Error.None)
		again, ae := quic.pump(c, us(p.link.now), packet[:])
		testing.expect_value(t, again, 0)
		testing.expect_value(t, ae, quic.Connection_Error.Congestion)
		testing.expect_value(t, c.model.spaces[APP].next_send, pn + 1)
		testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
		testing.expect_value(t, s.model.packet_active[APP], 0)
	}

	testing.expect(t, us(p.link.now - closed) > 10 * quic.K_MAX_ACK_DELAY, "the window was not held long enough")
	testing.expect_value(t, c.model.spaces[APP].next_send, first + ROUNDS)
	testing.expect_value(t, c.model.spaces[APP].largest_acked, acked)
	testing.expect_value(
		t,
		[4]i64{c.model.latest_rtt, c.model.smoothed_rtt, c.model.rttvar, c.model.min_rtt},
		rtt,
	)
	testing.expect(t, c.phase == .Established && s.phase == .Established)
	p.link.now += HELD
	settle(t, p)
	got: [SIZE]u8
	r, fin, re := quic.read(s, 0, got[:])
	testing.expect(t, re == .None && fin && r == len(data), "the held data is sent once the window opens")
	testing.expect(t, string(got[:]) == string(data[:]))
}

@(test)
conn_a_connection_held_by_its_pacer_still_acknowledges :: proc(t: ^testing.T) {
	RTT :: 100 * quic.MICROS
	APP :: int(quic.Space.Application)
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	c, s := p.client, p.server
	flight_earn(t, p, c)
	m := &c.model
	m.congestion_window = quic.CONNECTION_PACKETS * c.max_datagram
	m.smoothed_rtt = RTT
	p.link.now += 1000
	data: [32 * 1024]u8
	n, e := quic.write(c, 0, data[:], false)
	testing.expect(t, n == len(data) && e == .None)
	testing.expect(t, congestion_fill(t, p, c, {drop = true}) > 0, "nothing was sent")
	now := us(p.link.now)
	testing.expect(t, m.pacer_blocked, "the pacer does not hold the data")
	testing.expect(t, m.bytes_in_flight + c.max_datagram <= m.congestion_window, "the window holds the data")
	timer := quic.connection_timer(c, now)
	testing.expect(t, timer.armed && timer.kind == .Pacing && timer.at > now)
	window, in_flight := m.congestion_window, m.bytes_in_flight
	tokens, need := m.pacer_tokens, m.pacer_need
	wn, we := quic.write(s, 1, []u8{'a'}, false)
	testing.expect(t, wn == 1 && we == .None)
	eliciting := s.model.spaces[APP].next_send
	sn, se := post(p, s, {})
	testing.expect(t, sn > 0 && se == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	pn := m.spaces[APP].next_send
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	cn, ce := quic.pump(c, now, packet[:])
	if !testing.expect(t, cn > 0 && ce == .None, "a connection held by its pacer did not acknowledge") {
		return
	}
	largest, delay, alone := acknowledgment_alone(t, s, packet[:cn])
	testing.expect(t, alone, "the packet carries more than an acknowledgment")
	testing.expect_value(t, largest, eliciting)
	testing.expect(t, delay <= quic.K_MAX_ACK_DELAY, "the acknowledgment waited past the advertised delay")
	testing.expect(t, quic.recovery_find_packet(m, APP, pn) < 0)
	testing.expect_value(t, m.bytes_in_flight, in_flight)
	testing.expect_value(t, m.congestion_window, window)
	testing.expect(t, m.pacer_blocked)
	testing.expect_value(t, m.pacer_tokens, tokens)
	testing.expect_value(t, m.pacer_need, need)
	testing.expect_value(t, quic.connection_timer(c, now), timer)
	again, ae := quic.pump(c, now, packet[:])
	testing.expect_value(t, again, 0)
	testing.expect_value(t, ae, quic.Connection_Error.Congestion)
	testing.expect_value(t, m.spaces[APP].next_send, pn + 1)
	paced, pe := quic.connection_on_timeout(c, timer.at, packet[:])
	testing.expect(t, paced > 0 && pe == .None, "the data did not go on at the pacing timer")
	testing.expect(t, quic.output_ack_eliciting(c))
}

PATH_CLIENT :: net.Endpoint{net.IP4_Loopback, 4000}
PATH_SERVER :: net.Endpoint{net.IP4_Loopback, 4001}

path_response_held :: proc(t: ^testing.T, p: ^Pair, now: i64, wait: quic.Connection_Error) -> bool {
	APP :: int(quic.Space.Application)
	c, s := p.client, p.server
	m := &s.model
	testing.expect_value(t, quic.migrate(c, now, PATH_SERVER), quic.Connection_Error.None)
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8
	challenge := c.model.spaces[APP].next_send
	cn, _, ce := quic.pump_to(c, now, packet[:])
	testing.expect(t, cn > 0 && ce == .None)
	testing.expect_value(t, quic.ingest_from(s, now, PATH_CLIENT, packet[:cn]), quic.Connection_Error.None)
	active := s.migration.active
	testing.expect(t, s.migration.paths[active].response_pending, "no path response is owed")
	testing.expect(t, m.ack_pending[APP], "no acknowledgment is owed")
	window, in_flight := m.congestion_window, m.bytes_in_flight
	records := m.packet_active[APP]
	pn := m.spaces[APP].next_send
	an, to, ae := quic.pump_to(s, now, packet[:])
	if !testing.expect(t, an > 0 && ae == .None, "a held path response held the acknowledgment") {
		return false
	}
	testing.expect_value(t, to, PATH_CLIENT)
	largest, delay, alone := acknowledgment_alone(t, c, packet[:an])
	testing.expect(t, alone, "the packet carries more than an acknowledgment")
	testing.expect_value(t, largest, challenge)
	testing.expect(t, delay <= quic.K_MAX_ACK_DELAY, "the acknowledgment waited past the advertised delay")
	testing.expect(t, quic.recovery_find_packet(m, APP, pn) < 0)
	testing.expect_value(t, m.packet_active[APP], records)
	testing.expect_value(t, m.bytes_in_flight, in_flight)
	testing.expect_value(t, m.congestion_window, window)
	testing.expect(t, s.migration.paths[active].response_pending, "the path response was dropped")
	again, _, re := quic.pump_to(s, now, packet[:])
	testing.expect_value(t, again, 0)
	testing.expect_value(t, re, wait)
	testing.expect_value(t, m.spaces[APP].next_send, pn + 1)
	return true
}

@(test)
conn_a_path_response_held_by_the_congestion_window_does_not_hold_the_acknowledgment :: proc(t: ^testing.T) {
	p := open_pair(t, wide_limits(), false, bulk_windows())
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, quic.migration_enable(p.client, PATH_SERVER, 4), quic.Connection_Error.None)
	testing.expect_value(t, quic.migration_enable(p.server, PATH_CLIENT, 4), quic.Connection_Error.None)
	migration_exchange(t, p, PATH_CLIENT.port, 20)
	c, s := p.client, p.server
	p.link.now += 1000
	now := us(p.link.now)
	data: [16 * 1024]u8
	n, e := quic.write(s, 1, data[:], false)
	testing.expect(t, n == len(data) && e == .None)
	datagrams: [2 * quic.K_INITIAL_WINDOW_PACKETS][1200]u8
	sizes: [2 * quic.K_INITIAL_WINDOW_PACKETS]int
	sent := 0

	for sent < len(datagrams) {
		size, _, pe := quic.pump_to(s, now, datagrams[sent][:])

		if size == 0 || pe != .None {
			testing.expect_value(t, pe, quic.Connection_Error.Congestion)
			break
		}

		sizes[sent] = size
		sent += 1
	}

	m := &s.model
	testing.expect(t, sent > 0 && sent < len(datagrams), "the window never filled")
	testing.expect(t, m.bytes_in_flight + s.max_datagram > m.congestion_window, "the window still takes a packet")
	testing.expect(t, !m.pacer_blocked, "the pacer holds the data, not the window")
	if !path_response_held(t, p, now, .Congestion) {
		return
	}

	for i in 0 ..< sent {
		testing.expect_value(t, quic.ingest_from(c, now, PATH_SERVER, datagrams[i][:sizes[i]]), quic.Connection_Error.None)
	}

	migration_exchange(t, p, PATH_CLIENT.port, 40)
	testing.expect(t, !s.migration.paths[s.migration.active].response_pending, "the path response never went")
	testing.expect(t, quic.established(c) && quic.established(s))
}

@(test)
conn_a_path_response_with_no_flight_to_be_had_does_not_hold_the_acknowledgment :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	defer close_pair(p)
	settle(t, p)
	testing.expect_value(t, quic.migration_enable(p.client, PATH_SERVER, 4), quic.Connection_Error.None)
	testing.expect_value(t, quic.migration_enable(p.server, PATH_CLIENT, 4), quic.Connection_Error.None)
	migration_exchange(t, p, PATH_CLIENT.port, 20)
	c, s := p.client, p.server
	held: [TEST_STREAM_FLIGHTS][^]u8

	for &block in held {
		taken, failed := budget.block_take(&store.flights)
		testing.expect_value(t, failed, nil)
		block = taken
	}

	p.link.now += 1000
	floor_fill(t, p, s, 1, {drop = true})
	testing.expect(t, s.flight == nil)
	answered := path_response_held(t, p, us(p.link.now), .Capacity)

	for block in held {
		budget.block_give(&store.flights, block)
	}

	if !answered {
		return
	}

	migration_exchange(t, p, PATH_CLIENT.port, 40)
	testing.expect(t, !s.migration.paths[s.migration.active].response_pending, "the path response never went")
	testing.expect(t, quic.established(c) && quic.established(s))
}

@(test)
conn_two_connections_with_full_congestion_windows_acknowledge_each_other :: proc(t: ^testing.T) {
	WAY :: 5
	ROUNDS :: 10_000
	SLOTS :: 4 * quic.CONNECTION_PACKETS
	limits := wide_limits()
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW
	p := open_pair(t, limits, false, bulk_windows())
	defer close_pair(p)
	sim.destroy(&p.link)
	delete(p.slots)
	delete(p.payloads)
	p.slots = make([]sim.Packet_Slot, SLOTS)
	p.payloads = make([]u8, SLOTS * 1200)
	testing.expect_value(t, sim.init(&p.link, p.slots, p.payloads, 1200, p.timers), sim.Error.None)
	settle(t, p)
	p.link.now += 1000
	sides := [2]Bulk_Side {
		{c = p.client, seed = 1, out = 0, into = 1},
		{c = p.server, seed = 2, out = 1, into = 0},
	}
	held: [2]int
	together := 0
	packet: [quic.CONNECTION_MAX_DATAGRAM]u8

	for round := 0; round < ROUNDS && !(sides[0].fin && sides[1].fin); round += 1 {
		if !testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None) {
			return
		}

		bulk_step(t, &sides[0], &sides[1])
		bulk_step(t, &sides[1], &sides[0])
		now := us(p.link.now)
		sent := 0
		acknowledged: [2]bool

		for side, k in sides {
			c := side.c
			src, dst := endpoint(c, p)

			if timer := quic.connection_timer(c, now); timer.armed && timer.at <= now {
				if !testing.expectf(t, timer.kind == .Pacing, "%d ms: a %v timer came due", i64(p.link.now), timer.kind) {
					return
				}

				n, e := quic.connection_on_timeout(c, now, packet[:])

				if !testing.expectf(t, e == .None || e == .Congestion || e == .Capacity, "timeout: %v, %q", e, c.reason) {
					return
				}

				if n > 0 {
					testing.expect_value(t, sim.send(&p.link, src, dst, packet[:n], {delay = WAY}), sim.Error.None)
					sent += 1
				}
			}

			alone := false

			for _ in 0 ..< 2 * quic.CONNECTION_PACKETS {
				n, e := quic.pump(c, now, packet[:])

				if !testing.expectf(t, e == .None || e == .Congestion || e == .Capacity, "pump: %v, %q", e, c.reason) {
					return
				}

				full := c.model.bytes_in_flight + c.max_datagram > c.model.congestion_window
				acknowledged[k] ||= alone && e == .Congestion && full

				if n == 0 || e != .None {
					break
				}

				alone = !quic.output_ack_eliciting(c)
				testing.expect_value(t, sim.send(&p.link, src, dst, packet[:n], {delay = WAY}), sim.Error.None)
				sent += 1
			}

			held[k] += int(acknowledged[k])
		}

		together += int(acknowledged[0] && acknowledged[1])

		if sent == 0 {
			p.link.now += 1
		}
	}

	testing.expect(t, sides[0].fin && sides[1].fin, "the transfer did not finish")
	testing.expect_value(t, sides[0].got, BULK_BYTES)
	testing.expect_value(t, sides[1].got, BULK_BYTES)
	testing.expect(t, held[0] > 0 && held[1] > 0, "a side never acknowledged with its window full")
	testing.expect(t, together > 0, "the two windows were never full together")
}

@(test)
conn_unacknowledged_stream_data_goes_back_to_the_store_when_its_connection_expires :: proc(t: ^testing.T) {
	U :: quic.MICROS
	PERIOD :: 1000
	STORE :: 64
	store := test_stream_store(STORE)
	defer test_stream_store_free(store)
	limits := wide_limits()
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW
	p := open_pair(t, limits, false, test_store_windows(store))
	settle(t, p)
	s := p.server
	idle := budget.block_pool_out(&store.pool)
	testing.expect_value(t, idle, 2 * quic.STREAM_FLOOR_BLOCKS)
	start := i64(p.link.now) + 1
	clock: quic.Idle_State
	assert(quic.idle_configure(&clock, PERIOD, 0, start))
	assert(quic.configure_timing(s, clock) == .None)
	chunk: [4096]u8
	written := 0

	for {
		n := min(quic.stream_send_room(s, 1), len(chunk))

		if n == 0 {
			break
		}

		wn, e := quic.write(s, 1, chunk[:n], false)
		testing.expect_value(t, e, quic.Connection_Error.None)
		written += wn
	}

	share := STORE / quic.STREAM_STORE_SHARE
	testing.expect_value(t, s.streams.held[.Send], share)
	testing.expect_value(t, budget.block_pool_out(&store.pool), idle + share)
	packet: [1200]u8
	now := start * U
	n, pe := quic.pump(s, now, packet[:])
	testing.expect(t, n > 0 && pe == .None)
	last: quic.Connection_Error

	for _ in 0 ..< 64 {
		if s.phase != .Established {
			break
		}

		timer := quic.connection_timer(s, now)
		testing.expect(t, timer.armed && timer.at <= (start + PERIOD) * U)
		now = max(now, timer.at)
		ping: [1200]u8
		testing.expect_value(t, quic.queue_ping(p.client), quic.Connection_Error.None)
		cn, ce := quic.pump(p.client, now, ping[:])
		testing.expect(t, cn > 0 && ce == .None)
		_ = quic.ingest(s, now, 1, ping[:cn])
		_, last = quic.connection_on_timeout(s, now, packet[:])
	}

	testing.expect_value(t, last, quic.Connection_Error.Closed)
	testing.expect_value(t, s.reason, "no acknowledgment")
	testing.expect_value(t, now, (start + PERIOD) * U)
	testing.expect_value(t, budget.block_pool_out(&store.pool), quic.STREAM_FLOOR_BLOCKS)
	close_pair(p)
	testing.expect_value(t, budget.block_pool_out(&store.pool), 0)
}

test_rings_hold :: proc(t: ^testing.T, store: ^Test_Stream_Store) -> (held: [TEST_STREAM_RINGS][^]u8) {
	for &block in held {
		taken, failed := budget.block_take(&store.rings)

		if failed != nil {
			break
		}

		block = taken
	}

	testing.expect_value(t, store.rings.spares, 0)
	return held
}

test_rings_give :: proc(store: ^Test_Stream_Store, held: [TEST_STREAM_RINGS][^]u8) {
	for block in held {
		if block != nil {
			budget.block_give(&store.rings, block)
		}
	}
}

@(test)
conn_a_write_with_no_ring_to_be_had_waits_for_one :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	held := test_rings_hold(t, store)
	data: [100]u8
	for &v, i in data {v = u8(i * 3)}

	for i in 0 ..< quic.POOL_RING_RECORDS {
		n, e := quic.write(p.client, u64(i * 4), data[:], false)
		testing.expect(t, n == len(data) && e == .None, "the spare ring holds the first group")
	}

	second := u64(quic.POOL_RING_RECORDS * 4)
	n, e := quic.write(p.client, second, data[:], true)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, e, quic.Connection_Error.Capacity)
	testing.expect_value(t, p.client.phase, quic.Connection_Phase.Established)
	test_rings_give(store, held)
	n, e = quic.write(p.client, second, data[:], true)
	testing.expect(t, n == len(data) && e == .None, "the write goes through once a ring is free")
	settle(t, p)
	got: [100]u8
	r, fin, re := quic.read(p.server, second, got[:])
	testing.expect(t, re == .None && fin && r == len(data))
	testing.expect(t, string(got[:]) == string(data[:]))
	close_pair(p)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
}

@(test)
conn_stream_data_with_no_ring_to_be_had_is_discarded_and_sent_again :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	data: [100]u8
	for &v, i in data {v = u8(i * 5)}
	streams := quic.POOL_RING_RECORDS + 1

	for i in 0 ..< streams {
		n, e := quic.write(p.client, u64(i * 4), data[:], true)
		testing.expect(t, n == len(data) && e == .None)
	}

	held := test_rings_hold(t, store)
	sent, pe := post(p, p.client, {})
	testing.expect(t, sent > 0 && pe == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Established)
	testing.expect_value(t, p.server.streams.held[.Recv], 0)
	test_rings_give(store, held)
	run_out(t, p)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Established)

	for i in 0 ..< streams {
		got: [100]u8
		r, fin, re := quic.read(p.server, u64(i * 4), got[:])
		testing.expect(t, re == .None && fin && r == len(data), "the discarded data arrived again")
		testing.expect(t, string(got[:]) == string(data[:]))
	}

	close_pair(p)
	testing.expect_value(t, budget.block_pool_out(&store.rings), 0)
}

@(test)
conn_a_packet_that_opens_sixteen_streams_takes_the_four_ring_groups_they_share :: proc(
	t: ^testing.T,
) {
	OPENED :: 16
	testing.set_fail_timeout(t, 30 * time.Second)
	store := test_stream_store(RAW_STORE)
	defer test_stream_store_free(store)
	p := raw_pair(t, store)
	defer close_pair(p)

	idle := budget.block_pool_out(&store.rings)
	testing.expect(t, TEST_STREAM_RINGS - idle < OPENED, "the store holds a ring group for each stream")
	hold := raw.hold_streams(OPENED)
	packet: [quic.K_MIN_INITIAL_DATAGRAM]u8
	n, frames := raw.hold_packet(p.client, &hold, packet[:], OPENED)
	testing.expect_value(t, frames, OPENED)
	accepted := quic.ingest(p.server, us(p.link.now), p.server.model.path, packet[:n])
	testing.expect_value(t, accepted, quic.Connection_Error.None)
	testing.expect_value(t, p.server.streams.held[.Recv], OPENED)
	testing.expect_value(
		t,
		budget.block_pool_out(&store.rings),
		idle + OPENED / quic.POOL_RING_RECORDS - 1,
	)
	testing.expect(t, quic.established(p.server), p.server.reason)
}

Test_Shard_Store :: struct {
	blocks:        budget.Sharded_Pool,
	rings:         budget.Sharded_Pool,
	block_pools:   []budget.Block_Pool,
	ring_pools:    []budget.Block_Pool,
	flights:       budget.Block_Pool,
	extensions:    budget.Block_Pool,
	region:        []u8,
	ring_region:   []u8,
	flight_region: []u8,
	extension_region: []u8,
	window:        int,
}

Test_Shard_Cut :: struct {
	blocks, rings, shards, keep, window: int,
}

TEST_SHARD_FLIGHTS :: 64
TEST_SHARD_EXTENSIONS :: 2

test_shard_store :: proc(cut: Test_Shard_Cut) -> ^Test_Shard_Store {
	store := new(Test_Shard_Store)
	store.window = cut.window
	store.block_pools = make([]budget.Block_Pool, cut.shards)
	store.ring_pools = make([]budget.Block_Pool, cut.shards)
	region, failed := mem.alloc_bytes(cut.blocks * quic.STREAM_STORE_STRIDE, budget.BLOCK_ALIGNMENT)
	assert(failed == nil)
	store.region = region
	split := budget.sharded_pool_init(
		&store.blocks,
		region,
		quic.STREAM_STORE_STRIDE,
		store.block_pools,
		cut.keep,
	)
	assert(split == .None)
	ring_bytes := quic.stream_ring_bytes(cut.window, cut.window)
	ring_region, rings_failed := mem.alloc_bytes(cut.rings * ring_bytes, budget.BLOCK_ALIGNMENT)
	assert(rings_failed == nil)
	store.ring_region = ring_region
	ring_split := budget.sharded_pool_init(&store.rings, ring_region, ring_bytes, store.ring_pools, cut.rings)
	assert(ring_split == .None)
	flight_bytes := (size_of(quic.Connection_Flight) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)
	flights, flights_failed := mem.alloc_bytes(TEST_SHARD_FLIGHTS * flight_bytes, budget.BLOCK_ALIGNMENT)
	assert(flights_failed == nil)
	store.flight_region = flights
	flight_pool := budget.block_pool_init_fixed(&store.flights, flights, flight_bytes, TEST_SHARD_FLIGHTS, nil)
	assert(flight_pool == .None)
	extension_bytes := (size_of(quic.Stream_Extension) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)
	extensions, extensions_failed := mem.alloc_bytes(
		TEST_SHARD_EXTENSIONS * extension_bytes,
		budget.BLOCK_ALIGNMENT,
	)
	assert(extensions_failed == nil)
	store.extension_region = extensions
	extension_pool := budget.block_pool_init_fixed(
		&store.extensions,
		extensions,
		extension_bytes,
		TEST_SHARD_EXTENSIONS,
		nil,
	)
	assert(extension_pool == .None)
	return store
}

test_shard_store_free :: proc(store: ^Test_Shard_Store) {
	budget.sharded_pool_destroy(&store.blocks)
	budget.sharded_pool_destroy(&store.rings)
	budget.block_pool_destroy(&store.flights)
	budget.block_pool_destroy(&store.extensions)
	sanitizer.address_unpoison(store.region)
	sanitizer.address_unpoison(store.ring_region)
	sanitizer.address_unpoison(store.flight_region)
	sanitizer.address_unpoison(store.extension_region)
	_ = mem.free_bytes(store.region)
	_ = mem.free_bytes(store.ring_region)
	_ = mem.free_bytes(store.flight_region)
	_ = mem.free_bytes(store.extension_region)
	delete(store.block_pools)
	delete(store.ring_pools)
	free(store)
}

test_shard_windows :: proc(store: ^Test_Shard_Store, shard: int) -> quic.Stream_Windows {
	return {
		send = store.window,
		recv = store.window,
		allocator = mem.panic_allocator(),
		store = {
			pool    = &store.block_pools[shard],
			base    = raw_data(store.region),
			blocks  = len(store.region) / quic.STREAM_STORE_STRIDE,
			rings   = &store.ring_pools[shard],
			flights = &store.flights,
			extensions = &store.extensions,
		},
	}
}

test_shard_used :: proc(store: ^Test_Shard_Store) -> int {
	return budget.sharded_pool_view(&store.blocks, "blocks").used
}

test_shard_reach :: proc(store: ^Test_Shard_Store, shard: int) -> int {
	return store.block_pools[shard].keep + store.blocks.overflow.count
}

Backed_Shape :: struct {
	window:        u64,
	requests, uni: int,
}

BACKED_LOCAL_STREAMS :: 3
BACKED_SHAPE :: Backed_Shape{16 * 1024, 4, 4}
BACKED_HELD :: 15
SHAPE_S :: Backed_Shape{4 * 1024, 1, 4}
SHAPE_M :: Backed_Shape{15 * 1024, 9, 4}
SHAPE_L :: Backed_Shape{256 * 1024, 100, 16}

backed_resident :: proc(shape: Backed_Shape) -> quic.Stream_Resident {
	receivers := shape.requests + shape.uni
	records := receivers + BACKED_LOCAL_STREAMS
	return {
		blocks = quic.credit_need(shape.window, receivers),
		ring_groups = (records + quic.POOL_RING_RECORDS - 1) / quic.POOL_RING_RECORDS,
	}
}

backed_pair :: proc(
	t: ^testing.T,
	client: quic.Stream_Windows,
	shape: Backed_Shape,
	memory: ^[]u8,
	lease := quic.Credit_Limits{},
	stats: ^quic.Credit_Stats = nil,
	store: ^quic.Stream_Windows = nil,
	send_blocks := 0,
) -> ^Pair {
	server := client if store == nil else store^
	server.resident = backed_resident(shape)
	server.resident.send_blocks = send_blocks
	memory^ = test_resident_memory(&server)
	streams := u64(max(shape.requests, shape.uni))
	limits := quic.Recovery_Limits {
		max_data = shape.window,
		max_stream_data = u64(client.recv),
		max_streams = streams,
		recv_max_data = shape.window,
		recv_max_stream_data = u64(client.recv),
		recv_max_streams = streams,
	}
	p := open_pair(
		t,
		limits,
		false,
		client,
		raise_stream_limits = true,
		server_windows = &server,
		server_streams = {u64(shape.requests), u64(shape.uni)},
		server_lease = lease,
		server_credit = stats,
	)
	settle(t, p)
	testing.expect(t, quic.established(p.client) && quic.established(p.server))
	return p
}

backed_hold :: proc(t: ^testing.T, p: ^Pair, shape: Backed_Shape) -> int {
	window := u64(p.server.streams.window[.Recv])
	across := raw.hold_blocks(shape.requests, window, shape.window)
	frames := raw.hold_frames(across)
	raw_inject(t, p, &across, 1)
	used := u64(shape.requests) * (u64(across.each) * quic.POOL_BLOCK + 1)
	along := raw.Hold {
		streams = 1,
		each    = int((shape.window - used) / quic.POOL_BLOCK),
		first   = u64(across.each + 1) * quic.POOL_BLOCK,
		step    = quic.POOL_BLOCK,
	}

	if along.each > 0 {
		raw_inject(t, p, &along, 1)
	}

	return frames + along.each
}

@(test)
conn_a_backed_connection_holds_a_byte_a_block_in_blocks_of_its_own :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	memory: []u8
	p := backed_pair(t, test_store_windows(store), BACKED_SHAPE, &memory)
	defer _ = mem.free_bytes(memory)
	defer close_pair(p)

	resident := backed_resident(BACKED_SHAPE)
	sent := &p.client.model.spaces[int(quic.Space.Application)]
	idle := budget.block_pool_out(&store.pool)
	rings := budget.block_pool_out(&store.rings)
	testing.expect_value(t, idle, quic.STREAM_FLOOR_BLOCKS)
	testing.expect_value(t, p.server.streams.quota[.Recv], 0)
	testing.expect_value(t, p.server.streams.reserve_n, resident.blocks)
	testing.expect_value(t, backed_hold(t, p, BACKED_SHAPE), BACKED_HELD)
	testing.expect_value(t, p.server.streams.held[.Recv], BACKED_HELD)
	testing.expect_value(t, p.server.streams.reserve_n, resident.blocks - BACKED_HELD)
	testing.expect_value(t, budget.block_pool_out(&store.pool), idle)
	testing.expect_value(t, budget.block_pool_out(&store.rings), rings)
	testing.expect(t, raw_acknowledged(t, p, sent.next_send - 1), "a packet was not acknowledged")
	testing.expect(t, quic.established(p.client), p.client.reason)
	testing.expect(t, quic.established(p.server), p.server.reason)
	testing.expect_value(t, p.server.model.recv_max_data, BACKED_SHAPE.window)

	one := [1]u8{raw.HOLD_BYTE}
	past := inject_stream(t, p, 0, 7 * quic.POOL_BLOCK, one[:], false)
	testing.expect(t, past != .None, "a frame past the connection's credit was accepted")
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x3))
	testing.expect_value(t, budget.block_pool_out(&store.pool), idle)
}

@(test)
conn_a_backed_connection_closes_a_peer_past_its_streams :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	memory: []u8
	p := backed_pair(t, test_store_windows(store), BACKED_SHAPE, &memory)
	defer _ = mem.free_bytes(memory)
	defer close_pair(p)

	one := [1]u8{raw.HOLD_BYTE}
	last := u64(BACKED_SHAPE.requests - 1) * raw.CLIENT_BIDI_STEP
	testing.expect_value(t, inject_stream(t, p, last, 0, one[:], false), quic.Connection_Error.None)
	testing.expect_value(t, p.server.streams.held[.Recv], 1)
	past := inject_stream(t, p, last + raw.CLIENT_BIDI_STEP, 0, one[:], false)
	testing.expect(t, past != .None, "a stream past the limit was accepted")
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
	testing.expect_value(t, p.server.fail_code, u64(0x4))
}

@(test)
conn_a_backed_connection_grants_a_stream_again_when_one_is_reaped :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := test_stream_store(256)
	defer test_stream_store_free(store)
	memory: []u8
	p := backed_pair(t, test_store_windows(store), BACKED_SHAPE, &memory)
	defer _ = mem.free_bytes(memory)
	defer close_pair(p)

	resident := backed_resident(BACKED_SHAPE)
	idle := budget.block_pool_out(&store.pool)
	bulk_transfer(t, p)

	for _ in 0 ..< RAW_ROUNDS {
		pair_round(t, p)
	}

	requests := u64(BACKED_SHAPE.requests)
	testing.expect_value(t, p.server.credit.reaped[0], u64(1))
	testing.expect_value(t, p.server.recv_streams, [2]u64{requests + 1, u64(BACKED_SHAPE.uni)})
	unsent := p.server.model.recv_max_data - p.client.model.max_data
	testing.expect(t, unsent < p.server.credit.window / 2, "more than half a window was never announced")
	testing.expect_value(t, p.server.model.recv_max_data, BACKED_SHAPE.window + BULK_BYTES)
	testing.expect_value(t, p.server.streams.held[.Recv], 0)
	testing.expect_value(t, p.server.streams.reserve_n, resident.blocks)
	testing.expect_value(t, budget.block_pool_out(&store.pool), idle)
}

HOLDERS :: 16
HOLDERS_UNSPLIT :: 21
HOLDER_STREAMS :: 16
HOLDER_WINDOW :: 256 * 1024
HOLDER_CREDIT :: 4 << 20
HOLDER_BLOCKS :: HOLDER_STREAMS * (HOLDER_WINDOW / quic.POOL_BLOCK - 1)
HOLDER_STORE :: 83_707
HOLDER_RINGS :: 512
HOLDER_SPLIT :: Test_Shard_Cut{HOLDER_STORE, HOLDER_RINGS, 4, HOLDER_STORE, HOLDER_WINDOW}
HOLDER_CACHED :: Test_Shard_Cut{HOLDER_STORE, HOLDER_RINGS, 4, 0, HOLDER_WINDOW}
HOLDER_WHOLE :: Test_Shard_Cut{HOLDER_STORE, HOLDER_RINGS, 1, HOLDER_STORE, HOLDER_WINDOW}
HOLDER_SPARE :: 2 * HOLDER_STREAMS
VICTIM_CHUNK :: quic.POOL_BLOCK
VICTIM_WRITE :: HOLDER_SPARE * quic.POOL_BLOCK
VICTIM_BYTES :: 2 * VICTIM_WRITE
VICTIM_ROUNDS :: 4096

Holder_Result :: struct {
	idle, used, reach, most, discarded: int,
	upload:                             quic.Connection_Error,
	completed:                          bool,
}

holders_run :: proc(
	t: ^testing.T,
	cut: Test_Shard_Cut,
	holders: int,
	shape: Maybe(Backed_Shape) = nil,
) -> Holder_Result {
	store := test_shard_store(cut)
	defer test_shard_store_free(store)
	pairs := make([]^Pair, holders + 1)
	defer delete(pairs)
	memories := make([][]u8, holders + 1)
	defer delete(memories)
	result := Holder_Result{reach = test_shard_reach(store, 0)}

	defer for memory in memories {
		_ = mem.free_bytes(memory)
	}

	defer for p in pairs {
		close_pair(p)
	}

	for &p, index in pairs {
		windows := test_shard_windows(store, 0)

		if backed, owned := shape.?; owned {
			p = backed_pair(t, windows, backed, &memories[index])
			continue
		}

		limits := quic.Recovery_Limits {
			max_data = HOLDER_CREDIT,
			max_stream_data = HOLDER_WINDOW,
			max_streams = 100,
			recv_max_data = HOLDER_CREDIT,
			recv_max_stream_data = HOLDER_WINDOW,
			recv_max_streams = 100,
		}
		p = open_pair(t, limits, false, windows)
		settle(t, p)
	}

	result.idle = test_shard_used(store)
	packet: [quic.K_MIN_INITIAL_DATAGRAM]u8

	for p in pairs[1:] {
		if backed, owned := shape.?; owned {
			backed_hold(t, p, backed)
			result.most = max(result.most, p.server.streams.held[.Recv])
			continue
		}

		hold := raw.hold_blocks(HOLDER_STREAMS, HOLDER_WINDOW, HOLDER_CREDIT)
		testing.expect_value(t, raw.hold_frames(hold), HOLDER_BLOCKS)

		for !raw.hold_done(hold) {
			n, _ := raw.hold_packet(p.client, &hold, packet[:], HOLDER_STREAMS)
			accepted := quic.ingest(p.server, us(p.link.now), p.server.model.path, packet[:n])

			if accepted != .None {
				testing.expect_value(t, accepted, quic.Connection_Error.Discarded)
				result.discarded += 1
			}
		}

		testing.expect(t, quic.established(p.server), p.server.reason)
		result.most = max(result.most, p.server.streams.held[.Recv])
	}

	result.used = test_shard_used(store)
	_, owned := shape.?
	result.upload, result.completed = victim_exchange(
		t,
		pairs[0],
		VICTIM_CHUNK if owned else VICTIM_WRITE,
	)
	return result
}

victim_exchange :: proc(t: ^testing.T, p: ^Pair, write: int) -> (quic.Connection_Error, bool) {
	storage: [VICTIM_WRITE]u8
	chunk := storage[:write]
	uploaded, arrived, answered, returned := 0, 0, 0, 0
	asked, done := false, false

	for round := 0; round < VICTIM_ROUNDS && !done; round += 1 {
		for uploaded < VICTIM_BYTES {
			wrote, e := quic.write(p.client, 0, chunk[:], uploaded + len(chunk) == VICTIM_BYTES)

			if e == .Flow_Control {
				break
			}

			if e != .None {
				return e, false
			}

			uploaded += wrote
		}

		for !asked {
			n, fin, e := quic.read(p.server, 0, chunk[:])
			testing.expect_value(t, e, quic.Connection_Error.None)
			arrived += n
			asked = fin

			if n == 0 {
				break
			}
		}

		for asked && answered < VICTIM_BYTES {
			wrote, e := quic.write(p.server, 0, chunk[:], answered + len(chunk) == VICTIM_BYTES)

			if e == .Flow_Control {
				break
			}

			if e != .None {
				return e, false
			}

			answered += wrote
		}

		for !done {
			n, fin, e := quic.read(p.client, 0, chunk[:])
			testing.expect_value(t, e, quic.Connection_Error.None)
			returned += n
			done = fin

			if n == 0 {
				break
			}
		}

		pair_round(t, p)
	}

	testing.expect_value(t, arrived, uploaded)
	testing.expect_value(t, returned, answered)
	return .None, done && arrived == VICTIM_BYTES && returned == VICTIM_BYTES
}

@(test)
conn_sixteen_backed_holders_leave_the_store_to_a_victim :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	Run :: struct {
		cut:   Test_Shard_Cut,
		shape: Backed_Shape,
		held:  int,
	}

	for run in ([]Run {
		{HOLDER_SPLIT, SHAPE_S, 3},
		{HOLDER_SPLIT, SHAPE_M, 14},
		{HOLDER_SPLIT, SHAPE_L, 255},
		{HOLDER_CACHED, SHAPE_M, 14},
		{HOLDER_WHOLE, SHAPE_M, 14},
	}) {
		result := holders_run(t, run.cut, HOLDERS, run.shape)
		resident := backed_resident(run.shape)
		testing.expect_value(t, result.idle, (HOLDERS + 1) * quic.STREAM_FLOOR_BLOCKS)
		testing.expect_value(t, result.used, result.idle)
		testing.expect_value(t, result.most, run.held)
		testing.expect(t, result.most <= resident.blocks, "a holder held more than its resident part")
		testing.expect_value(t, result.discarded, 0)
		testing.expect_value(t, result.upload, quic.Connection_Error.None)
		testing.expectf(t, result.completed, "the victim did not finish: %v", run)
	}
}

@(test)
conn_holders_without_a_resident_part_take_what_their_worker_reaches :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	floors := 2 * quic.STREAM_FLOOR_BLOCKS

	split := holders_run(t, HOLDER_SPLIT, HOLDERS)
	testing.expect_value(t, split.idle, (HOLDERS + 1) * floors)
	testing.expect_value(t, split.reach, 2 * (HOLDER_STORE / 5) + HOLDER_STORE % 5)
	testing.expect(t, split.reach - split.used < HOLDER_SPARE, "blocks were left in reach")
	testing.expect_value(t, split.most, HOLDER_BLOCKS)
	testing.expect(t, split.discarded > 0, "every packet found its blocks")
	testing.expect_value(t, split.upload, quic.Connection_Error.Capacity)
	testing.expect(t, !split.completed)

	cached := holders_run(t, HOLDER_CACHED, HOLDERS)
	testing.expect(t, cached.reach > HOLDERS * HOLDER_BLOCKS, "sixteen holders reach the whole store")
	testing.expect_value(t, cached.used, cached.idle + HOLDERS * HOLDER_BLOCKS)
	testing.expect_value(t, cached.discarded, 0)
	testing.expect_value(t, cached.upload, quic.Connection_Error.None)
	testing.expect(t, cached.completed, "the victim did not finish beside sixteen holders")

	drained := holders_run(t, HOLDER_CACHED, HOLDERS_UNSPLIT)
	testing.expect(t, drained.reach - drained.used < HOLDER_SPARE, "blocks were left in reach")
	testing.expect(t, drained.discarded > 0, "every packet found its blocks")
	testing.expect_value(t, drained.upload, quic.Connection_Error.Capacity)
	testing.expect(t, !drained.completed)
}

LEASE_WINDOW :: 256 * 1024
LEASE_LIMIT :: 16 * 15 * 1024
LEASE_STORE :: 2048
LEASE_RINGS :: 64
LEASE_PACKETS :: 1024
LEASE_ROUNDS :: 200_000
LEASE_DELAY :: sim.Plan{delay = 500}
LEASE_UPLOAD :: 512 * 1024
LEASE_ROW :: 16
LEASE_SPLIT :: Test_Shard_Cut{LEASE_STORE, LEASE_RINGS, 4, LEASE_STORE, LEASE_WINDOW}
LEASE_CACHED :: Test_Shard_Cut{LEASE_STORE, LEASE_RINGS, 4, 0, LEASE_WINDOW}
LEASE_WHOLE :: Test_Shard_Cut{LEASE_STORE, LEASE_RINGS, 1, LEASE_STORE, LEASE_WINDOW}
LEASE_CLIENT :: Test_Shard_Cut{LEASE_STORE, LEASE_RINGS, 1, LEASE_STORE, LEASE_WINDOW}

Lease_Pair :: struct {
	p:      ^Pair,
	store:  ^Test_Shard_Store,
	client: ^Test_Shard_Store,
	memory: []u8,
	stats:  quic.Credit_Stats,
}

lease_pair :: proc(t: ^testing.T, cut: Test_Shard_Cut, lease: quic.Credit_Limits) -> ^Lease_Pair {
	x := new(Lease_Pair)
	x.store = test_shard_store(cut)
	x.client = test_shard_store(LEASE_CLIENT)
	server := test_shard_windows(x.store, 0)
	client := test_shard_windows(x.client, 0)
	x.p = backed_pair(t, client, SHAPE_M, &x.memory, lease, &x.stats, &server)
	p := x.p
	sim.destroy(&p.link)
	delete(p.slots)
	delete(p.payloads)
	p.slots = make([]sim.Packet_Slot, LEASE_PACKETS)
	p.payloads = make([]u8, LEASE_PACKETS * 1200)
	testing.expect_value(t, sim.init(&p.link, p.slots, p.payloads, 1200, p.timers), sim.Error.None)
	p.link.now = tick_of(max(p.client.model.clock, p.server.model.clock))

	return x
}

lease_pair_free :: proc(x: ^Lease_Pair) {
	close_pair(x.p)
	_ = mem.free_bytes(x.memory)
	test_shard_store_free(x.store)
	test_shard_store_free(x.client)
	free(x)
}

lease_step :: proc(t: ^testing.T, p: ^Pair, plan: sim.Plan) {
	sent := 0

	for c in ([2]^quic.Connection{p.client, p.server}) {
		floor_due(p, c, plan)
		posted, ok := floor_send(t, p, c, plan)
		testing.expect(t, ok)
		sent += posted
	}

	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)

	if sent != 0 {
		return
	}

	next := max(sim.Tick)

	for slot in p.link.packets {
		if slot.active {
			next = min(next, slot.at)
		}
	}

	for c in ([2]^quic.Connection{p.client, p.server}) {
		if timer := quic.connection_timer(c, us(p.link.now)); timer.armed {
			next = min(next, tick_of(timer.at))
		}
	}

	next = max(next, p.link.now + 1) if next != max(sim.Tick) else p.link.now + 1
	testing.expect_value(t, deliver(p, i64(next)), quic.Connection_Error.None)
}

lease_upload :: proc(t: ^testing.T, p: ^Pair, id: u64, bytes: int, pause := sim.Tick(0)) -> bool {
	chunk: [quic.POOL_BLOCK]u8
	written, read := 0, 0

	for round := 0; round < LEASE_ROUNDS && read < bytes; round += 1 {
		for written < bytes && (pause == 0 || written == read) {
			wrote, e := quic.write(p.client, id, chunk[:min(len(chunk), bytes - written)], false)

			if e == .Flow_Control || e == .Capacity {
				break
			}

			if !testing.expect_value(t, e, quic.Connection_Error.None) {
				return false
			}

			written += wrote
		}

		lease_step(t, p, LEASE_DELAY)

		for {
			n, _, e := quic.read(p.server, id, chunk[:])
			testing.expect_value(t, e, quic.Connection_Error.None)
			read += n

			if n == 0 {
				break
			}
		}

		if pause != 0 && written == read {
			p.link.now += pause
		}
	}

	return read == bytes
}

lease_quiet :: proc(t: ^testing.T, p: ^Pair) {
	for _ in 0 ..< 64 {
		lease_step(t, p, LEASE_DELAY)
	}
}

lease_blocks :: proc(window: u64) -> int {
	receivers := SHAPE_M.requests + SHAPE_M.uni
	return quic.credit_need(window, receivers) - backed_resident(SHAPE_M).blocks
}

lease_grows_and_returns :: proc(t: ^testing.T, cut: Test_Shard_Cut) {
	x := lease_pair(t, cut, {window = LEASE_LIMIT})
	p := x.p
	s := p.server
	idle := test_shard_used(x.store)
	testing.expect_value(t, idle, 0)
	testing.expect_value(t, s.credit.window, SHAPE_M.window)

	testing.expect(t, lease_upload(t, p, 0, LEASE_UPLOAD), "the fast upload did not arrive")
	lease_quiet(t, p)
	lent := lease_blocks(LEASE_LIMIT)
	testing.expect_value(t, s.credit.window, u64(LEASE_LIMIT))
	testing.expect_value(t, s.model.recv_withheld, u64(0))
	testing.expect_value(t, s.streams.lent, lent)
	testing.expect_value(t, x.stats, quic.Credit_Stats{refused = 0, lent = lent})
	testing.expect_value(t, test_shard_used(x.store), lent)
	testing.expect_value(t, s.model.recv_max_data, u64(LEASE_UPLOAD + LEASE_LIMIT))
	testing.expect_value(t, p.client.model.max_data, s.model.recv_max_data)

	slow := (LEASE_LIMIT + LEASE_LIMIT / 2) / quic.POOL_BLOCK * quic.POOL_BLOCK
	testing.expect(t, lease_upload(t, p, 0, slow, 20_000), "the slow upload did not arrive")
	lease_quiet(t, p)
	testing.expect_value(t, s.credit.window, SHAPE_M.window)
	testing.expect_value(t, s.model.recv_withheld, u64(0))
	testing.expect_value(t, s.streams.lent, 0)
	testing.expect_value(t, x.stats, quic.Credit_Stats{})
	testing.expect_value(t, test_shard_used(x.store), 0)
	testing.expect_value(t, s.model.recv_max_data, u64(LEASE_UPLOAD + slow) + SHAPE_M.window)
	unsent := s.model.recv_max_data - p.client.model.max_data
	testing.expect(t, unsent < s.credit.window / 2, "more than half a window was never announced")

	testing.expect(t, lease_upload(t, p, 0, LEASE_UPLOAD), "the second fast upload did not arrive")
	lease_quiet(t, p)
	testing.expect_value(t, s.credit.window, u64(LEASE_LIMIT))
	testing.expect_value(t, s.streams.lent, lent)

	sent := u64(2 * LEASE_UPLOAD + slow)
	along := raw.Hold {
		streams = 1,
		each    = (LEASE_LIMIT / quic.POOL_BLOCK - 1) / LEASE_ROW * LEASE_ROW,
		first   = sent + quic.POOL_BLOCK,
		step    = quic.POOL_BLOCK,
	}
	raw_inject(t, p, &along, LEASE_ROW)
	testing.expect_value(t, s.streams.held[.Recv], along.each)
	testing.expect(t, along.each > backed_resident(SHAPE_M).blocks, "the held octets fit the resident part")
	testing.expect_value(t, test_shard_used(x.store), lent)
	testing.expect(t, quic.established(s) && s.fail_code == 0, "the held octets closed the connection")
	past := raw.Hold{streams = 1, each = 1, first = sent + LEASE_LIMIT, step = quic.POOL_BLOCK}
	packet: [quic.K_MIN_INITIAL_DATAGRAM]u8
	n, _ := raw.hold_packet(p.client, &past, packet[:], 1)
	_ = quic.ingest(s, us(p.link.now), s.model.path, packet[:n])
	testing.expect_value(t, s.fail_code, u64(0x3))
	lease_pair_free(x)
}

@(test)
conn_a_fast_upload_is_lent_a_larger_window_and_a_slow_one_gives_it_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)

	for cut in ([]Test_Shard_Cut{LEASE_WHOLE, LEASE_SPLIT, LEASE_CACHED}) {
		lease_grows_and_returns(t, cut)
	}
}

LEASE_NARROW :: Test_Shard_Cut{500, LEASE_RINGS, 4, 500, LEASE_WINDOW}
LEASE_NARROW_CACHED :: Test_Shard_Cut{500, LEASE_RINGS, 4, 0, LEASE_WINDOW}
LEASE_EMPTY :: Test_Shard_Cut{10, LEASE_RINGS, 1, 10, LEASE_WINDOW}

Lease_Reach :: struct {
	cut:     Test_Shard_Cut,
	window:  u64,
	refused: bool,
}

@(test)
conn_an_upload_is_lent_only_what_its_worker_reaches :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)

	for entry in ([]Lease_Reach {
		{LEASE_NARROW, LEASE_LIMIT / 2, true},
		{LEASE_NARROW_CACHED, LEASE_LIMIT, false},
		{LEASE_EMPTY, SHAPE_M.window, true},
	}) {
		x := lease_pair(t, entry.cut, {window = LEASE_LIMIT})
		p := x.p
		s := p.server
		reach := test_shard_reach(x.store, 0)
		lent := lease_blocks(entry.window)
		next := lease_blocks(min(2 * entry.window, LEASE_LIMIT))
		testing.expect(t, lease_upload(t, p, 0, LEASE_UPLOAD), "the upload did not arrive")
		lease_quiet(t, p)
		testing.expect_value(t, s.credit.window, entry.window)
		testing.expect_value(t, s.streams.lent, lent)
		testing.expect_value(t, x.stats.lent, lent)
		testing.expect_value(t, x.stats.refused > 0, entry.refused)
		testing.expect_value(t, test_shard_used(x.store), lent)
		testing.expect_value(t, next > reach, entry.refused)
		testing.expect(t, quic.established(s) && s.fail_code == 0, "a refused lease closed the connection")
		testing.expect_value(t, s.model.recv_max_data, u64(LEASE_UPLOAD) + entry.window)
		testing.expect_value(t, p.client.model.max_data, s.model.recv_max_data)

		if entry.cut == LEASE_NARROW {
			idle := entry.cut.blocks - test_shard_used(x.store)
			testing.expect(t, idle >= next - lent, "the store as a whole could not have lent it either")
			testing.expect_value(t, reach, 2 * (entry.cut.blocks / 5))
		}

		lease_pair_free(x)
	}
}

LEASE_REQUESTS :: 100
LEASE_OPEN :: 50

lease_streams_step :: proc(t: ^testing.T, p: ^Pair, opened: ^int, most: int, finish: bool) {
	byte := [1]u8{'q'}
	scratch: [8]u8

	for opened^ < most {
		_, e := quic.write(p.client, u64(opened^) << 2, byte[:], finish)

		if e == .Flow_Control {
			break
		}

		testing.expect_value(t, e, quic.Connection_Error.None)
		opened^ += 1
	}

	lease_step(t, p, LEASE_DELAY)

	for index in 0 ..< opened^ {
		id := u64(index) << 2
		_, fin, _ := quic.read(p.server, id, scratch[:])

		if fin {
			_, _ = quic.write(p.server, id, byte[:], true)
		}

		_, _, _ = quic.read(p.client, id, scratch[:])
	}
}

lease_streams_finish :: proc(t: ^testing.T, p: ^Pair, from, to: int) {
	for index in from ..< to {
		_, e := quic.write(p.client, u64(index) << 2, nil, true)
		testing.expect_value(t, e, quic.Connection_Error.None)
	}

	opened := to

	for _ in 0 ..< 256 {
		lease_streams_step(t, p, &opened, to, true)
	}
}

lease_streams_grow_and_return :: proc(t: ^testing.T, cut: Test_Shard_Cut) {
	x := lease_pair(t, cut, {streams = {LEASE_REQUESTS, 0}})
	p := x.p
	s := p.server
	resident := backed_resident(SHAPE_M)
	rings := &x.store.rings
	opened := 0

	for round := 0; round < 4096 && opened < LEASE_OPEN; round += 1 {
		lease_streams_step(t, p, &opened, LEASE_OPEN, false)
	}

	lease_quiet(t, p)
	testing.expect_value(t, opened, LEASE_OPEN)
	testing.expect_value(t, s.recv_streams, [2]u64{LEASE_REQUESTS, u64(SHAPE_M.uni)})
	testing.expect_value(t, p.client.peer_bidi_streams, u64(LEASE_REQUESTS))
	lent := 2 * (LEASE_REQUESTS - SHAPE_M.requests)
	groups := (LEASE_REQUESTS + SHAPE_M.uni + quic.POOL_RING_RECORDS - 1) / quic.POOL_RING_RECORDS
	testing.expect_value(t, s.streams.lent, lent)
	testing.expect_value(t, s.streams.ring_kept, groups)
	testing.expect(t, s.extension != nil, "a hundred streams without the extension")
	testing.expect_value(t, x.stats, quic.Credit_Stats{refused = 0, lent = lent})
	testing.expect_value(t, test_shard_used(x.store), lent)
	testing.expect_value(t, budget.sharded_pool_view(rings, "rings").used, groups - resident.ring_groups)
	testing.expect_value(t, budget.block_pool_out(&x.store.extensions), 1)

	lease_streams_finish(t, p, 0, LEASE_OPEN)
	lease_quiet(t, p)
	testing.expect_value(t, s.credit.reaped[0], u64(LEASE_OPEN))
	testing.expect_value(t, s.recv_streams, [2]u64{LEASE_REQUESTS, u64(SHAPE_M.uni)})
	lent = 2 * (LEASE_REQUESTS - LEASE_OPEN - SHAPE_M.requests)
	groups = (LEASE_REQUESTS - LEASE_OPEN + SHAPE_M.uni + quic.POOL_RING_RECORDS - 1) / quic.POOL_RING_RECORDS
	testing.expect_value(t, s.streams.lent, lent)
	testing.expect_value(t, s.streams.ring_kept, groups)
	testing.expect_value(t, test_shard_used(x.store), lent)
	testing.expect_value(t, budget.sharded_pool_view(rings, "rings").used, groups - resident.ring_groups)
	testing.expect(t, s.extension != nil, "fifty streams without the extension")

	for index in LEASE_OPEN ..< LEASE_REQUESTS - SHAPE_M.requests {
		opened = index
		lease_streams_step(t, p, &opened, index + 1, true)

		for _ in 0 ..< 16 {
			lease_streams_step(t, p, &opened, index + 1, true)
		}
	}

	lease_quiet(t, p)
	testing.expect_value(t, s.credit.reaped[0], u64(LEASE_REQUESTS - SHAPE_M.requests))
	testing.expect_value(t, s.recv_streams, [2]u64{LEASE_REQUESTS, u64(SHAPE_M.uni)})
	testing.expect_value(t, s.streams.lent, 0)
	testing.expect_value(t, s.streams.ring_kept, resident.ring_groups)
	testing.expect(t, s.extension == nil, "nine streams kept the extension")
	testing.expect_value(t, x.stats, quic.Credit_Stats{})
	testing.expect_value(t, test_shard_used(x.store), 0)
	testing.expect_value(t, budget.sharded_pool_view(rings, "rings").used, 0)
	testing.expect_value(t, budget.block_pool_out(&x.store.extensions), 0)
	testing.expect(t, quic.established(s) && s.fail_code == 0, "the streams closed the connection")
	lease_pair_free(x)
}

@(test)
conn_request_streams_are_lent_to_a_peer_that_uses_them_and_come_back_as_it_stops :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)

	for cut in ([]Test_Shard_Cut{LEASE_WHOLE, LEASE_SPLIT, LEASE_CACHED}) {
		lease_streams_grow_and_return(t, cut)
	}
}

FLOOR_REQUEST :: 100
FLOOR_RESPONSE :: 300
FLOOR_STEPS :: 4096
FLOOR_LIMITS :: quic.Recovery_Limits {
	max_data             = 1 << 20,
	max_stream_data      = LEASE_WINDOW,
	max_streams          = 16,
	recv_max_data        = 1 << 20,
	recv_max_stream_data = LEASE_WINDOW,
	recv_max_streams     = 16,
}

Floor_Pair :: struct {
	p:      ^Pair,
	store:  ^Test_Shard_Store,
	client: ^Test_Shard_Store,
	memory: []u8,
	held:   [LEASE_STORE][^]u8,
	taken:  int,
}

floor_pair :: proc(t: ^testing.T, cut: Test_Shard_Cut, floor: int, backed: bool) -> ^Floor_Pair {
	x := new(Floor_Pair)
	x.store = test_shard_store(cut)
	x.client = test_shard_store(LEASE_CLIENT)
	server := test_shard_windows(x.store, 0)
	client := test_shard_windows(x.client, 0)

	if backed {
		x.p = backed_pair(t, client, SHAPE_M, &x.memory, store = &server, send_blocks = floor)
		return x
	}

	server.resident = {send_blocks = floor}
	x.memory = test_resident_memory(&server)
	x.p = open_pair(t, FLOOR_LIMITS, false, client, raise_stream_limits = true, server_windows = &server)
	settle(t, x.p)
	testing.expect(t, quic.established(x.p.client) && quic.established(x.p.server))
	return x
}

floor_pair_free :: proc(x: ^Floor_Pair) {
	close_pair(x.p)
	_ = mem.free_bytes(x.memory)
	test_shard_store_free(x.store)
	test_shard_store_free(x.client)
	free(x)
}

floor_store_empty :: proc(x: ^Floor_Pair) {
	for {
		block, failed := budget.block_take(&x.store.block_pools[0])

		if failed != nil {
			return
		}

		x.held[x.taken] = block
		x.taken += 1
	}
}

floor_store_fill :: proc(x: ^Floor_Pair) {
	for block in x.held[:x.taken] {
		budget.block_give(&x.store.block_pools[0], block)
	}

	x.taken = 0
}

floor_request :: proc(t: ^testing.T, p: ^Pair, id: u64) -> bool {
	request: [FLOOR_REQUEST]u8
	got: [2 * FLOOR_REQUEST]u8
	n, e := quic.write(p.client, id, request[:], true)

	if !testing.expect(t, n == len(request) && e == .None, "the request was not written") {
		return false
	}

	read := 0

	for _ in 0 ..< FLOOR_STEPS {
		lease_step(t, p, LEASE_DELAY)
		m, fin, failed := quic.read(p.server, id, got[read:])

		if failed != .None {
			continue
		}

		read += m

		if fin {
			break
		}
	}

	return testing.expect_value(t, read, FLOOR_REQUEST)
}

floor_respond :: proc(t: ^testing.T, p: ^Pair, id: u64, bytes, piece: int) -> (waits: int, done: bool) {
	response: [quic.POOL_BLOCK]u8
	got: [quic.POOL_BLOCK]u8
	written, read := 0, 0
	finished := false

	for _ in 0 ..< FLOOR_STEPS {
		for written < bytes {
			size := min(piece, bytes - written)
			n, e := quic.write(p.server, id, response[:size], written + size == bytes)

			if e == .Capacity {
				waits += 1
				break
			}

			if !testing.expect_value(t, e, quic.Connection_Error.None) {
				return waits, false
			}

			written += n
		}

		lease_step(t, p, LEASE_DELAY)
		m, fin, failed := quic.read(p.client, id, got[:])

		if failed == .None {
			read += m
			finished ||= fin
		}

		if finished {
			break
		}
	}

	return waits, read == bytes && finished
}

floor_serves :: proc(t: ^testing.T, cut: Test_Shard_Cut, floor: int, backed: bool) {
	x := floor_pair(t, cut, floor, backed)
	defer floor_pair_free(x)
	p := x.p
	s := p.server
	testing.expect_value(t, s.streams.send_n, floor)
	floor_store_empty(x)
	defer floor_store_fill(x)
	out := budget.block_pool_out(&x.store.block_pools[0])
	testing.expect(t, x.taken > 0, "the store had nothing to take")

	if !floor_request(t, p, 0) {
		return
	}

	one := [1]u8{}
	more := make([]u8, (floor + 1) * quic.POOL_BLOCK)
	defer delete(more)
	n, e := quic.write(s, 0, more, true)
	testing.expectf(t, n == 0 && e == .Capacity, "a write of a block past the floor: %d %v", n, e)
	testing.expect(t, quic.established(s) && s.fail_code == 0, "a write past the floor ended the connection")

	if floor == 0 {
		n, e = quic.write(s, 0, one[:], true)
		testing.expectf(t, n == 0 && e == .Capacity, "a write with no floor and an empty store: %d %v", n, e)
		lease_quiet(t, p)
		testing.expect(t, quic.established(s) && s.fail_code == 0, "the wait ended the connection")
		floor_store_fill(x)
		waits, done := floor_respond(t, p, 0, FLOOR_RESPONSE, FLOOR_RESPONSE)
		testing.expect(t, done, "the response did not arrive once the store had blocks")
		testing.expect_value(t, waits, 0)
		return
	}

	waits, done := floor_respond(t, p, 0, FLOOR_RESPONSE, FLOOR_RESPONSE)
	testing.expectf(t, done, "floor %d backed %v: a small response did not arrive", floor, backed)
	testing.expect_value(t, waits, 0)
	testing.expect_value(t, budget.block_pool_out(&x.store.block_pools[0]), out)

	if !floor_request(t, p, 4) {
		return
	}

	long := 3 * floor * quic.POOL_BLOCK
	waits, done = floor_respond(t, p, 4, long, quic.POOL_BLOCK)
	testing.expectf(t, done, "floor %d backed %v: a response of three floors did not arrive", floor, backed)
	testing.expect(t, waits > 0, "a response past the floor never waited")
	testing.expect(t, quic.established(s) && s.fail_code == 0, "the waits ended the connection")
	lease_quiet(t, p)
	testing.expect_value(t, s.streams.send_n, floor)
	testing.expect_value(t, s.streams.held[.Send], 0)
	testing.expect_value(t, budget.block_pool_out(&x.store.block_pools[0]), out)
}

@(test)
conn_a_connection_sends_from_blocks_of_its_own_when_the_store_is_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)

	for cut in ([]Test_Shard_Cut{LEASE_WHOLE, LEASE_SPLIT, LEASE_CACHED}) {
		for floor in ([]int{0, 1, 4}) {
			floor_serves(t, cut, floor, true)
			floor_serves(t, cut, floor, false)
		}
	}
}

closing_holder :: proc(t: ^testing.T, store: ^Test_Stream_Store) -> ^Pair {
	windows := bulk_windows()
	windows.store.flights = &store.flights
	p := open_pair(t, wide_limits(), false, windows)
	settle(t, p)
	c := p.client
	flight_earn(t, p, c)
	floor_fill(t, p, c, 0, {drop = true})
	data: [2000]u8
	n, e := quic.write(c, 4, data[:], true)
	testing.expect(t, n == len(data) && e == .None)
	sent, pe := post(p, c, {drop = true})
	testing.expect(t, sent > 0 && pe == .None)
	testing.expect(t, c.flight != nil, "the holder took no flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS - 1)
	return p
}

@(test)
conn_a_connection_that_closes_gives_its_flight_back_with_the_close :: proc(t: ^testing.T) {
	store := test_stream_store(1)
	defer test_stream_store_free(store)
	p := closing_holder(t, store)
	c := p.client
	testing.expect_value(t, quic.close_with_application_error(c, 0x100), quic.Connection_Error.None)
	sent, pe := post(p, c, {drop = true})
	testing.expect(t, sent > 0 && pe == .None, "the close was not sent")
	testing.expect(t, c.close_sent && c.model.closed)
	testing.expect(t, c.flight == nil, "a connection that sent its close kept its flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	_, pe = post(p, c, {drop = true})
	testing.expect(t, c.flight == nil, "a closed connection kept its flight after another pump")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_a_connection_whose_peer_closes_gives_its_flight_back :: proc(t: ^testing.T) {
	store := test_stream_store(1)
	defer test_stream_store_free(store)
	p := closing_holder(t, store)
	c := p.client
	testing.expect_value(
		t,
		quic.close_with_application_error(p.server, 0x100),
		quic.Connection_Error.None,
	)
	sent, pe := post(p, p.server, {})
	testing.expect(t, sent > 0 && pe == .None, "the peer's close was not sent")
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect(t, c.peer_closed)
	testing.expect_value(t, c.phase, quic.Connection_Phase.Draining)
	testing.expect(t, c.flight == nil, "a connection whose peer closed kept its flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

@(test)
conn_a_connection_that_fails_gives_its_flight_back_with_the_close :: proc(t: ^testing.T) {
	store := test_stream_store(1)
	defer test_stream_store_free(store)
	p := closing_holder(t, store)
	c := p.client
	quic.fail(c, "a test failed it")
	sent, pe := post(p, c, {drop = true})
	testing.expect(t, sent > 0 && pe == .None, "the close was not sent")
	testing.expect(t, c.close_sent && c.model.closed)
	testing.expect(t, c.flight == nil, "a connection that sent its close kept its flight")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	_, pe = post(p, c, {drop = true})
	testing.expect(t, c.flight == nil, "a failed connection kept its flight after another pump")
	testing.expect_value(t, store.flights.spares, TEST_STREAM_FLIGHTS)
	close_pair(p)
}

READER_STREAMS :: 8
READER_ROOM :: 4096

Test_Reader :: struct {
	octets: [READER_STREAMS][READER_ROOM]u8,
	taken:  [READER_STREAMS]int,
	room:   int,
}

test_reader_take :: proc(user: rawptr, id: u64, octets: []u8) -> int {
	r := cast(^Test_Reader)user
	at := int(id / raw.CLIENT_BIDI_STEP)
	assert(at < READER_STREAMS)
	taken := copy(r.octets[at][r.taken[at]:max(r.room, r.taken[at])], octets)
	r.taken[at] += taken

	return taken
}

test_reader_pair :: proc(t: ^testing.T, store: ^Test_Stream_Store, r: ^Test_Reader) -> ^Pair {
	r.room = READER_ROOM
	p := open_pair(t, wide_limits(), false, test_store_windows(store))
	settle(t, p)
	p.server.reader = {take = test_reader_take, user = r}

	return p
}

test_blocks_hold :: proc(t: ^testing.T, store: ^Test_Stream_Store, held: [][^]u8) -> [][^]u8 {
	n := 0

	for n < len(held) {
		block, failed := budget.block_take(&store.pool)

		if failed != nil {
			break
		}

		held[n] = block
		n += 1
	}

	testing.expect_value(t, store.pool.spares, 0)

	return held[:n]
}

test_blocks_give :: proc(store: ^Test_Stream_Store, held: [][^]u8) {
	for block in held {
		budget.block_give(&store.pool, block)
	}
}

@(test)
conn_octets_in_order_reach_the_reader_with_the_store_empty :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	r := new(Test_Reader)
	defer free(r)
	p := test_reader_pair(t, store, r)
	defer close_pair(p)
	data: [100]u8
	for &v, i in data {v = u8(i * 5)}

	for i in 0 ..< READER_STREAMS {
		n, e := quic.write(p.client, u64(i * 4), data[:], true)
		testing.expect(t, n == len(data) && e == .None)
	}

	granted := p.server.model.recv_max_data
	space: [64][^]u8
	held := test_blocks_hold(t, store, space[:])
	number := p.client.model.spaces[int(quic.Space.Application)].next_send
	sent, pe := post(p, p.client, {})
	testing.expect(t, sent > 0 && pe == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect_value(t, p.server.streams.held[.Recv], 0)
	testing.expect_value(t, p.server.model.recv_max_data, granted + READER_STREAMS * len(data))

	for i in 0 ..< READER_STREAMS {
		id := u64(i * 4)
		testing.expect_value(t, r.taken[i], len(data))
		testing.expect(t, string(r.octets[i][:len(data)]) == string(data[:]))
		testing.expect(t, quic.stream_readable(p.server, id), "the reader is told of the stream")
		rest: [8]u8
		n, fin, e := quic.read(p.server, id, rest[:])
		testing.expect(t, n == 0 && fin && e == .None, "only the end is left to read")
	}

	testing.expect(t, raw_acknowledged(t, p, number), "the packet was not acknowledged")
	test_blocks_give(store, held)
}

@(test)
conn_a_stream_its_reader_took_from_is_listed_until_it_is_read :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	r := new(Test_Reader)
	defer free(r)
	p := test_reader_pair(t, store, r)
	defer close_pair(p)
	data := [3]u8{1, 2, 3}
	listed: [quic.CONNECTION_STREAMS]u64
	testing.expect_value(t, inject_stream(t, p, 0, 0, data[:], false), quic.Connection_Error.None)
	testing.expect_value(t, len(quic.unsettled_ids(p.server, listed[:])), 1)
	testing.expect_value(t, len(quic.readable_ids(p.server, listed[:])), 1)
	rest: [8]u8
	n, fin, e := quic.read(p.server, 0, rest[:])
	testing.expect(t, n == 0 && !fin && e == .None)
	testing.expect_value(t, len(quic.unsettled_ids(p.server, listed[:])), 0)
	testing.expect_value(t, len(quic.readable_ids(p.server, listed[:])), 0)
}

@(test)
conn_the_frames_that_fill_a_gap_need_no_block :: proc(t: ^testing.T) {
	Case :: struct {
		filled: int,
		fin:    bool,
	}

	STEP :: 500
	AHEAD :: quic.POOL_BLOCK + 76
	WAITS :: 100
	END :: AHEAD + WAITS

	for sample in ([]Case{{AHEAD, false}, {AHEAD, true}, {AHEAD + 50, true}, {END, true}, {END + 50, false}}) {
		store := test_stream_store(64)
		defer test_stream_store_free(store)
		r := new(Test_Reader)
		defer free(r)
		p := test_reader_pair(t, store, r)
		defer close_pair(p)
		data: [END + 50]u8
		for &v, i in data {v = u8(i * 7)}

		ahead := inject_stream(t, p, 0, AHEAD, data[AHEAD:END], sample.fin)
		testing.expect_value(t, ahead, quic.Connection_Error.None)
		testing.expect_value(t, r.taken[0], 0)
		testing.expect_value(t, p.server.streams.held[.Recv], 1)
		own := p.server.streams.reserve_n
		space: [64][^]u8
		held := test_blocks_hold(t, store, space[:])

		for at := 0; at < sample.filled; at += STEP {
			piece := data[at:min(at + STEP, sample.filled)]
			gap := inject_stream(t, p, 0, u64(at), piece, false)
			testing.expect_value(t, gap, quic.Connection_Error.None)
			testing.expect(t, p.server.streams.held[.Recv] <= 1, "a frame in order took a block")
			testing.expect_value(t, p.server.streams.reserve_n, own)
		}

		testing.expect_value(t, r.taken[0], sample.filled)
		testing.expect(t, string(r.octets[0][:sample.filled]) == string(data[:sample.filled]))
		rest: [WAITS]u8
		n, fin, e := quic.read(p.server, 0, rest[:])
		waited := max(END - sample.filled, 0)
		testing.expect(t, e == .None && n == waited)
		testing.expect_value(t, fin, sample.fin)
		testing.expect(t, string(rest[:n]) == string(data[END - waited:END]))
		testing.expect_value(t, p.server.streams.held[.Recv], 0)
		read := u64(max(sample.filled, END))
		testing.expect_value(t, p.server.model.recv_max_data, 1 << 20 + read)
		test_blocks_give(store, held)
	}
}

@(test)
conn_octets_that_differ_from_those_that_wait_end_the_connection :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	r := new(Test_Reader)
	defer free(r)
	p := test_reader_pair(t, store, r)
	defer close_pair(p)
	one, other: [200]u8
	other[150] = 1
	testing.expect_value(t, inject_stream(t, p, 0, 100, one[:100], false), quic.Connection_Error.None)
	testing.expect_value(t, inject_stream(t, p, 0, 0, other[:], false), quic.Connection_Error.Protocol)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Failed)
}

@(test)
conn_a_uni_stream_that_ends_through_its_reader_is_counted_once :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	r := new(Test_Reader)
	defer free(r)
	p := test_reader_pair(t, store, r)
	defer close_pair(p)
	data: [200]u8
	testing.expect_value(t, inject_stream(t, p, 2, 100, data[100:], true), quic.Connection_Error.None)
	testing.expect_value(t, inject_stream(t, p, 2, 0, data[:150], false), quic.Connection_Error.None)
	testing.expect_value(t, inject_stream(t, p, 2, 0, data[:150], false), quic.Connection_Error.None)
	testing.expect_value(t, p.server.model.recv_data, u64(len(data)))
	rest: [200]u8
	n, fin, e := quic.read(p.server, 2, rest[:])
	testing.expect(t, n == 50 && fin && e == .None)
	testing.expect_value(t, inject_stream(t, p, 2, 0, data[:], true), quic.Connection_Error.None)
	testing.expect_value(t, p.server.model.recv_data, u64(len(data)))
	testing.expect_value(t, p.server.model.recv_max_data, 1 << 20 + u64(len(data)))
	testing.expect_value(t, p.server.model.live_streams, 0)
}

@(test)
conn_a_packet_with_no_room_is_sent_again_and_nothing_is_read_twice :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	r := new(Test_Reader)
	defer free(r)
	p := test_reader_pair(t, store, r)
	defer close_pair(p)
	data: [100]u8
	for &v, i in data {v = u8(i * 11)}
	r.room = 40

	for i in 0 ..< READER_STREAMS {
		n, e := quic.write(p.client, u64(i * 4), data[:], true)
		testing.expect(t, n == len(data) && e == .None)
	}

	space: [64][^]u8
	held := test_blocks_hold(t, store, space[:])
	received := p.server.model.spaces[int(quic.Space.Application)].largest_recv
	sent, pe := post(p, p.client, {})
	testing.expect(t, sent > 0 && pe == .None)
	testing.expect_value(t, deliver(p, i64(p.link.now)), quic.Connection_Error.None)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Established)
	after := p.server.model.spaces[int(quic.Space.Application)].largest_recv
	testing.expect_value(t, after, received)
	testing.expect_value(t, r.taken[0], r.room)

	r.room = READER_ROOM
	run_out(t, p)
	testing.expect_value(t, p.server.phase, quic.Connection_Phase.Established)

	for i in 0 ..< READER_STREAMS {
		testing.expect_value(t, r.taken[i], len(data))
		testing.expect(t, string(r.octets[i][:len(data)]) == string(data[:]))
		rest: [8]u8
		n, fin, e := quic.read(p.server, u64(i * 4), rest[:])
		testing.expect(t, n == 0 && fin && e == .None)
	}

	test_blocks_give(store, held)
}

@(test)
conn_octets_a_reader_has_no_room_for_wait_in_the_store :: proc(t: ^testing.T) {
	store := test_stream_store(64)
	defer test_stream_store_free(store)
	r := new(Test_Reader)
	defer free(r)
	p := test_reader_pair(t, store, r)
	defer close_pair(p)
	data: [300]u8
	for &v, i in data {v = u8(i * 13)}
	r.room = 120
	testing.expect_value(t, inject_stream(t, p, 0, 0, data[:200], false), quic.Connection_Error.None)
	testing.expect_value(t, r.taken[0], 120)
	testing.expect_value(t, p.server.streams.held[.Recv], 1)
	r.room = READER_ROOM
	testing.expect_value(t, inject_stream(t, p, 0, 200, data[200:], true), quic.Connection_Error.None)
	testing.expect_value(t, r.taken[0], 120)
	rest: [300]u8
	n, fin, e := quic.read(p.server, 0, rest[:])
	testing.expect(t, n == 180 && fin && e == .None, "what waits comes before what follows it")
	testing.expect(t, string(rest[:n]) == string(data[120:]))
	testing.expect_value(t, p.server.streams.held[.Recv], 0)
}

@(test)
conn_a_reader_takes_nothing_past_the_credit_or_the_end_of_a_stream :: proc(t: ^testing.T) {
	data: [200]u8

	{
		store := test_stream_store(64)
		defer test_stream_store_free(store)
		r := new(Test_Reader)
		defer free(r)
		p := test_reader_pair(t, store, r)
		defer close_pair(p)
		p.server.model.max_stream_data_recv = 100
		past := inject_stream(t, p, 0, 0, data[:], false)
		testing.expect_value(t, past, quic.Connection_Error.Flow_Control)
		testing.expect_value(t, r.taken[0], 0)
		testing.expect_value(t, p.server.fail_code, u64(0x3))
	}

	{
		store := test_stream_store(64)
		defer test_stream_store_free(store)
		r := new(Test_Reader)
		defer free(r)
		p := test_reader_pair(t, store, r)
		defer close_pair(p)
		p.server.model.recv_max_data = 100
		past := inject_stream(t, p, 0, 0, data[:], false)
		testing.expect_value(t, past, quic.Connection_Error.Flow_Control)
		testing.expect_value(t, p.server.fail_code, u64(0x3))
	}

	{
		store := test_stream_store(64)
		defer test_stream_store_free(store)
		r := new(Test_Reader)
		defer free(r)
		p := test_reader_pair(t, store, r)
		defer close_pair(p)
		ended := inject_stream(t, p, 0, 50, data[:50], true)
		testing.expect_value(t, ended, quic.Connection_Error.None)
		past := inject_stream(t, p, 0, 0, data[:], false)
		testing.expect_value(t, past, quic.Connection_Error.Protocol)
		testing.expect_value(t, r.taken[0], 0)
		testing.expect_value(t, p.server.fail_code, u64(0x6))
	}
}

@(test)
conn_a_reader_takes_bulk_through_loss_reordering_and_a_short_store :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	limits := wide_limits()
	limits.max_stream_data = BULK_WINDOW
	limits.recv_max_stream_data = BULK_WINDOW

	for blocks in ([]int{32, 96, 256}) {
		for run in 0 ..< 6 {
			store := test_stream_store(blocks)
			defer test_stream_store_free(store)
			p := open_pair(t, limits, false, test_store_windows(store))
			defer close_pair(p)
			settle(t, p)
			reader := new(Bulk_Reader)
			defer free(reader)
			p.server.reader = {take = bulk_reader_take, user = reader}
			bulk_transfer(t, p, reader, BULK_SEED + u64(run * 7919 + blocks))

			if !testing.expectf(t, reader.total > BULK_BYTES / 8, "%d blocks, run %d", blocks, run) {
				return
			}

			testing.expect(t, reader.total < BULK_BYTES, "nothing ever waited in the store")
		}
	}
}
