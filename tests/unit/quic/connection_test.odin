package quic

import "base:sanitizer"
import "core:log"
import "core:math/bits"
import "core:math/rand"
import "core:mem"
import "core:net"
import "core:testing"
import "shared:async/budget"

@(test)
stream_limit_violation_closes_with_stream_limit_error :: proc(t: ^testing.T) {
	for reset in ([2]bool{false, true}) {
		c: Connection
		cid_fixture(&c)
		c.recv_streams = {2, 2}
		p: Parsed
		if reset {
			p.reset_n = 1
			p.resets[0] = {id = 9}
		} else {
			p.stream_n = 1
			p.streams[0] = {id = 9, data = []u8{1}}
		}
		testing.expect(t, stream_limit_exceeded(&c, &p))
		testing.expect_value(t, apply_parsed(&c, .One_RTT, &p), Connection_Error.Flow_Control)
		testing.expect_value(t, c.phase, Connection_Phase.Failed)
		testing.expect_value(t, c.fail_code, u64(0x4))
	}
	c: Connection
	cid_fixture(&c)
	c.recv_streams = {2, 2}
	p: Parsed
	p.stream_n = 1
	p.streams[0] = {id = 5, data = []u8{1}}
	testing.expect(t, !stream_limit_exceeded(&c, &p), "the second stream is within the limit")
	q: Parsed
	q.stop_n = 1
	q.stops[0] = {id = 11}
	q.credit_n = 1
	q.credits[0] = {id = 11, value = 10}
	testing.expect(t, !stream_limit_exceeded(&c, &q), "a peer unidirectional stream past the limit in STOP_SENDING")
	q.stops[0] = {id = 9}
	testing.expect(t, stream_limit_exceeded(&c, &q), "a peer bidirectional stream past the limit in STOP_SENDING")
}

@(test)
max_stream_data_for_unopened_local_stream_is_an_error :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		credit_n        = 1,
		max_stream_data = true,
	}
	p.credits[0] = {
		id    = 0,
		value = 100,
	}
	testing.expect_value(t, apply_parsed(&c, .One_RTT, &p), Connection_Error.Protocol)
	testing.expect_value(t, c.reason, "MAX_STREAM_DATA for unopened stream")
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0x5))
}

@(test)
max_stream_data_opens_a_peer_stream_as_stream_would :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	p: Parsed
	p.credit_n = 1
	p.credits[0] = {id = 1, value = 100}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect_value(t, c.opened[1], u64(1))
	p.credits[0] = {id = 5, value = 200}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect_value(t, c.opened[1], u64(2))
	records := 0
	for record in 0 ..< buf_slots(c) {
		b := buf_at(c, record)^
		if b.used {
			records += 1
		}
	}
	testing.expect_value(t, records, 2)
	buf, closed, err := peer_record(c, 5)
	testing.expect(t, buf != nil && !closed && err == .None)
	testing.expect_value(t, buf.send_limit, u64(200))
	records = 0
	for record in 0 ..< buf_slots(c) {
		b := buf_at(c, record)^
		if b.used {
			records += 1
		}
	}
	testing.expect_value(t, records, 2)
	release_record(c, buf)
	testing.expect(t, stream_closed(c, 5))
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, find_buf(c, 5) == nil)
	p.credits[0] = {id = 9, value = 100}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.Flow_Control)
	testing.expect_value(t, c.fail_code, u64(0x4))
	testing.expect(t, find_buf(c, 9) == nil)

	uni := new(Connection)
	defer free(uni)
	cid_fixture(uni)
	uni.recv_streams = {2, 2}
	p.credits[0] = {id = 3, value = 100}
	testing.expect_value(t, apply_parsed(uni, .One_RTT, &p), Connection_Error.Protocol)
	testing.expect_value(t, uni.fail_code, u64(0x5))
	testing.expect(t, find_buf(uni, 3) == nil)
}

@(test)
stop_sending_opens_a_peer_bidirectional_stream :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	p: Parsed
	p.stop_n = 1
	p.stops[0] = {id = 1, error = 7}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
	buf := find_buf(c, 1)
	testing.expect(t, buf != nil)
	if buf != nil {
		testing.expect(t, buf.stop && buf.reset)
		testing.expect_value(t, buf.received_stop_error, u64(7))
		testing.expect_value(t, buf.reset_error, u64(7))
	}
	testing.expect_value(t, c.opened[1], u64(1))

	cases := [?]struct {
		id:   u64,
		code: u64,
	}{
		{3, 0x5},
		{0, 0x5},
		{9, 0x4},
	}
	for k in cases {
		d := new(Connection)
		defer free(d)
		cid_fixture(d)
		d.recv_streams = {2, 2}
		p.stops[0] = {id = k.id}
		testing.expect(t, apply_parsed(d, .One_RTT, &p) != .None)
		testing.expect_value(t, d.phase, Connection_Phase.Failed)
		testing.expect_value(t, d.fail_code, k.code)
	}
}

@(test)
stop_sending_after_a_fully_acknowledged_fin_resets_nothing :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	buf, oe := open_local(c, 0)
	testing.expect_value(t, oe, Connection_Error.None)
	buf.fin = true
	buf.fin_acked = true
	buf.send_base = 10
	p: Parsed
	p.stop_n = 1
	p.stops[0] = {id = 0, error = 7}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
	buf = find_buf(c, 0)
	if testing.expect(t, buf != nil, "the stream stays until its receiving part ends") {
		testing.expect(t, buf.stop && !buf.reset)
		testing.expect_value(t, buf.received_stop_error, u64(7))
	}
	d := new(Connection)
	defer free(d)
	cid_fixture(d)
	d.recv_streams = {2, 2}
	sent, se := open_local(d, 0)
	testing.expect_value(t, se, Connection_Error.None)
	sent.fin = true
	sent.fin_sent = true
	testing.expect_value(t, apply_parsed(d, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, sent.stop && sent.reset)
	testing.expect_value(t, sent.reset_error, u64(7))
}

@(test)
reset_stream_on_a_send_only_stream_is_a_state_error :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	_, oe := open_local(c, 2)
	testing.expect_value(t, oe, Connection_Error.None)
	p: Parsed
	p.reset_n = 1
	p.resets[0] = {id = 2, final = 0}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.Protocol)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0x5))
	buf := find_buf(c, 2)
	testing.expect(t, buf != nil && !buf.recv_reset)
}

@(test)
handshake_done_from_a_client_fails_the_connection :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.role = .Server
	p: Parsed
	p.handshake_done = true
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.Protocol)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0xa))
}

@(test)
one_rtt_only_frames_are_refused_below_one_rtt :: proc(t: ^testing.T) {
	refused := [?]Parsed {
		{handshake_done = true},
		{new_token = true},
		{close = true, close_application = true, close_error = 0x100},
		{stream = true, stream_n = 1},
		{max_data = true},
		{new_id_n = 1},
		{data_blocked_n = 1},
		{data_blocked_frame = true},
		{streams_blocked_frame = true},
	}
	for p in refused {
		testing.expect(t, !level_permits_frames(.Initial, p))
		testing.expect(t, !level_permits_frames(.Handshake, p))
		testing.expect(t, level_permits_frames(.One_RTT, p))
	}
	permitted := [?]Parsed{{close = true, close_error = 0xa}, {crypto = true, crypto_n = 1}, {ack = true, ack_n = 1}, {ping = true}, {}}
	for p in permitted {
		testing.expect(t, level_permits_frames(.Initial, p))
		testing.expect(t, level_permits_frames(.Handshake, p))
		testing.expect(t, level_permits_frames(.One_RTT, p))
	}
}

@(test)
two_path_challenges_are_both_answered :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.migration.enabled = false
	first := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	second := [8]u8{8, 7, 6, 5, 4, 3, 2, 1}
	third := [8]u8{9, 9, 9, 9, 9, 9, 9, 9}
	p := Parsed{path_n = 3}
	p.paths[0] = Path_Frame{token = first}
	p.paths[1] = Path_Frame{token = second}
	p.paths[2] = Path_Frame{response = true, token = third}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	queue := &c.path_responses

	for token in ([][8]u8{first, second}) {
		testing.expect_value(t, path_response_owed(queue, 0), 0)
		testing.expect_value(t, queue.items[0].token, token)
		path_response_drop(queue, 0)
	}

	testing.expect_value(t, queue^, Path_Responses{})

	for i in 0 ..< PATH_RESPONSE_SLOTS {
		testing.expect(t, path_response_push(queue, i % 2, {0 = u8(i)}))
	}

	testing.expect(t, !path_response_push(queue, 2, {0 = 0xff}))
	testing.expect_value(t, queue.n, PATH_RESPONSE_SLOTS)
	testing.expect_value(t, path_response_owed(queue, 2), -1)
	path_responses_forget(queue, 0)
	testing.expect_value(t, queue.n, PATH_RESPONSE_SLOTS / 2)

	for item, i in queue.items[:queue.n] {
		testing.expect_value(t, item, Path_Response{token = {0 = u8(2 * i + 1)}, path = 1})
	}

	path_responses_forget(queue, 1)
	testing.expect_value(t, queue^, Path_Responses{})
}

@(test)
new_token_from_a_client_fails_the_connection :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	p: Parsed
	p.new_token = true
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
	c.role = .Server
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.Protocol)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0xa))
}

@(test)
ack_deadline_follows_the_oldest_ack_eliciting_packet_held :: proc(t: ^testing.T) {
	U :: MICROS
	c := new(Connection)
	defer free(c)
	c.initialized = true
	c.phase = .Established
	c.role = .Server
	c.model.handshake_confirmed = true
	clock: Idle_State
	assert(idle_configure(&clock, 1000, 0, 0))
	c.idle = idle_rescaled(clock, U)
	held: [3]Recovery_Packet
	space := int(Space.Application)
	c.model.packets[space] = held[:]

	_, armed := ack_deadline(c)
	testing.expect(t, !armed, "nothing held, no deadline")

	held[0] = { active = true, number = 4, sent_at = 100 * U }
	held[1] = { active = true, number = 5, sent_at = 200 * U, ack_eliciting = true }
	held[2] = { active = true, number = 6, sent_at = 300 * U, ack_eliciting = true }
	c.model.order_slot[space][0] = 0
	c.model.order_n[space] = 1
	_, armed = ack_deadline(c)
	testing.expect(t, !armed, "a packet that asks for no acknowledgment sets no deadline")

	c.model.order_slot[space][1] = 1
	c.model.order_slot[space][2] = 2
	c.model.order_n[space] = 3
	at: i64
	at, armed = ack_deadline(c)
	testing.expect(t, armed)
	period := idle_period(&c.idle, recovery_base_pto(&c.model))
	testing.expect(t, period >= 1000 * U)
	testing.expect_value(t, at, 200 * U + period)

	c.idle_hold = true
	at, armed = ack_deadline(c)
	testing.expect(t, armed, "a held idle timer still reports the deadline")
	testing.expect_value(t, at, 200 * U + period)
	c.idle_hold = false

	c.model.handshake_confirmed = false
	_, armed = ack_deadline(c)
	testing.expect(t, !armed, "no deadline before the handshake is confirmed")
	c.model.handshake_confirmed = true

	c.role = .Client
	_, armed = ack_deadline(c)
	testing.expect(t, !armed, "a client waits for HANDSHAKE_DONE")
	c.seen_done = true
	_, armed = ack_deadline(c)
	testing.expect(t, armed)

	c.idle = {}
	_, armed = ack_deadline(c)
	testing.expect(t, !armed, "no idle timeout, no deadline")

	assert(idle_configure(&clock, 10, 0, 0))
	c.idle = idle_rescaled(clock, U)
	at, armed = ack_deadline(c)
	testing.expect(t, armed)
	testing.expect_value(t, at, 200 * U + 3 * recovery_base_pto(&c.model))
	c.model.packets[space] = nil
}

@(test)
ack_deadline_is_reported_under_the_idle_hold_and_judged_after_it :: proc(t: ^testing.T) {
	U :: MICROS
	c := new(Connection)
	defer free(c)
	c.initialized = true
	c.phase = .Established
	c.role = .Server
	c.model.handshake_confirmed = true
	clock: Idle_State
	assert(idle_configure(&clock, 5000, 0, 0))
	c.idle = idle_rescaled(clock, U)
	held := [1]Recovery_Packet {
		{active = true, number = 5, sent_at = 200 * U, ack_eliciting = true},
	}
	space := int(Space.Application)
	c.model.packets[space] = held[:]
	c.model.order_n[space] = 1
	idle_received(&c.idle, 900 * U)
	deadline := 200 * U + idle_period(&c.idle, recovery_base_pto(&c.model))
	unheld := connection_timer(c, 1000 * U)
	testing.expect_value(t, unheld, Connection_Timer{idle = true, armed = true, at = deadline})

	c.idle_hold = true
	testing.expect_value(t, connection_timer(c, 1000 * U), unheld)
	testing.expect_value(t, connection_timer(c, deadline), unheld)
	testing.expect_value(t, c.phase, Connection_Phase.Established)
	c.idle_hold = false

	testing.expect_value(t, connection_timer(c, deadline), Connection_Timer{})
	testing.expect(t, c.idle_expired, "the deadline is judged once the hold ends")
	testing.expect_value(t, c.reason, "no acknowledgment")
}

@(test)
stream_beyond_credit_reports_bytes_past_the_granted_credit :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	c.recv_streams = {4, 4}
	c.model.max_stream_data_recv = 100
	c.model.max_uni_stream_data_recv = 40
	data: [CONNECTION_STREAM_BYTES + 1]u8
	testing.expect(t, !stream_beyond_credit(c, {id = 1, data = data[:100]}))
	testing.expect(t, stream_beyond_credit(c, {id = 1, data = data[:101]}))
	testing.expect(t, !stream_beyond_credit(c, {id = 3, data = data[:40]}))
	testing.expect(t, stream_beyond_credit(c, {id = 3, data = data[:41]}))
	buf, _, _ := peer_record(c, 1)
	buf.recv_base = 50
	buf.recv_credit = 150
	testing.expect(t, !stream_beyond_credit(c, {id = 1, offset = 50, data = data[:100]}))
	testing.expect(t, stream_beyond_credit(c, {id = 1, offset = 50, data = data[:101]}))
	buf.recv_reset = true
	testing.expect(t, !stream_beyond_credit(c, {id = 1, offset = 50, data = data[:101]}))
}

@(test)
stream_fits_what_its_window_and_the_free_blocks_hold :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	c.recv_streams = {4, 4}
	c.model.max_stream_data_recv = 1000
	data: [CONNECTION_STREAM_BYTES + 1]u8

	fits :: proc(c: ^Connection, f: Stream_Frame) -> bool {
		blocks, inside := stream_need(c, f)
		has, _ := pool_has(c, .Recv, blocks)

		return inside && has
	}

	testing.expect(t, fits(c, {id = 1, data = data[:100]}))
	buf, _, _ := peer_record(c, 1)
	buf.recv_base = 50
	buf.recv_credit = 1000
	testing.expect(t, fits(c, {id = 1, offset = 50, data = data[:len(data) - 1]}))
	testing.expect(t, !fits(c, {id = 1, offset = 50, data = data[:]}), "past the window")
	testing.expect(t, fits(c, {id = 1, data = data[:50]}), "octets already read need no block")
}

@(test)
stream_table_holds_the_streams_http3_allows :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.streams.allocator = context.allocator
	defer stream_pages_give(c)
	cid_fixture(c)
	c.role = .Server
	c.recv_streams = {16, 16}
	for id in ([?]u64{3, 7, 11}) {
		_, e := open_local(c, id)
		testing.expect_value(t, e, Connection_Error.None)
	}
	for id in ([?]u64{15 * 4, 15 * 4 + 2}) {
		_, closed, e := peer_record(c, id)
		testing.expect_value(t, e, Connection_Error.None)
		testing.expect(t, !closed)
	}
	testing.expect_value(t, CONNECTION_STREAMS - c.used_count, CONNECTION_STREAMS - 35)
	testing.expect_value(t, c.page_count, 3)
}

@(test)
post_handshake_bytes_of_a_lost_packet_are_sent_again :: proc(t: ^testing.T) {
	for named in ([2]bool{true, false}) {
		c := new(Connection)
		defer free(c)
		testing.expect(t, test_flight_take(c))
		defer test_flight_give(c)
		defer post_handshake_clear(c)
		c.initialized = true
		c.model.packets[int(Space.Application)] = c.flight.app_pkts[:]
		bytes := [?]u8{1, 2, 3, 4, 5, 6, 7, 8, 9}
		testing.expect_value(t, queue_post_handshake(c, bytes[:]), .None)
		c.post_handshake.send_off = 9

		for pn, i in ([3]u64{7, 8, 9}) {
			testing.expect(t, post_handshake_room(&c.post_handshake))
			post_handshake_add(&c.post_handshake, {active = true, pn = pn, offset = 3 * u64(i), n = 3})
		}

		c.flight.app_pkts[0] = {active = true, number = 7, stream_slot = -1}
		c.flight.app_pkts[1] = {active = true, number = 9, stream_slot = -1}
		order_injected(&c.model, int(Space.Application))
		if named {
			post_handshake_lost(c, []u64{8})
		} else {
			post_handshake_sync(c)
		}

		testing.expect_value(t, c.post_handshake.send_off, 3)
		testing.expect(t, !c.post_handshake.packets[1].active)
		testing.expect(t, c.post_handshake.packets[0].active && c.post_handshake.packets[2].active)
		post_handshake_sync(c)
		post_handshake_lost(c, nil)
		testing.expect_value(t, c.post_handshake.send_off, 3)
	}
}

aead_fixture :: proc(t: ^testing.T, c: ^Connection, aead: Aead) {
	cid_fixture(c)
	c.hs.role = .Client
	c.hs.handshake_complete = true
	c.hs.have_one_rtt = true
	c.seen_done = true
	secret: [32]u8
	for &b, i in secret {
		b = u8(i)
	}
	if aead == .ChaCha20_Poly1305 {
		testing.expect_value(t, packet_keys_chacha(&c.hs.one_rtt_write, secret[:]), Protection_Error.None)
		testing.expect_value(t, packet_keys_chacha(&c.hs.one_rtt_read, secret[:]), Protection_Error.None)
	} else {
		key: [16]u8
		iv: [12]u8
		hp: [16]u8
		testing.expect_value(t, packet_keys_set_aes(&c.hs.one_rtt_write, key[:], iv[:], hp[:], secret[:], true), Protection_Error.None)
		testing.expect_value(t, packet_keys_set_aes(&c.hs.one_rtt_read, key[:], iv[:], hp[:], secret[:], true), Protection_Error.None)
	}
}

@(test)
aead_confidentiality_limit_updates_the_key_or_closes :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	aead_fixture(t, c, .AES_128_GCM)
	c.aead_sealed = AEAD_KEY_UPDATE_AT - 2
	aead_packet_sealed(c)
	testing.expect_value(t, c.hs.one_rtt_write.phase, u8(0))
	aead_packet_sealed(c)
	testing.expect_value(t, c.hs.one_rtt_write.phase, u8(1))
	testing.expect(t, c.hs.one_rtt_write.update_pending && c.await_update)
	testing.expect_value(t, c.aead_sealed, u64(0))
	c.aead_sealed = AEAD_CONFIDENTIALITY_LIMIT - 3
	aead_packet_sealed(c)
	testing.expect_value(t, c.phase, Connection_Phase.Established)
	aead_packet_sealed(c)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, AEAD_LIMIT_REACHED)

	chacha := new(Connection)
	defer free(chacha)
	aead_fixture(t, chacha, .ChaCha20_Poly1305)
	chacha.aead_sealed = AEAD_CONFIDENTIALITY_LIMIT
	aead_packet_sealed(chacha)
	testing.expect_value(t, chacha.phase, Connection_Phase.Established)
	testing.expect_value(t, chacha.hs.one_rtt_write.phase, u8(0))
}

@(test)
aead_integrity_limit_closes_the_connection :: proc(t: ^testing.T) {
	limits := [?]struct {
		aead:  Aead,
		limit: u64,
	}{{.AES_128_GCM, AEAD_INTEGRITY_LIMIT_AES_GCM}, {.ChaCha20_Poly1305, AEAD_INTEGRITY_LIMIT_CHACHA20}}
	for k in limits {
		c := new(Connection)
		defer free(c)
		aead_fixture(t, c, k.aead)
		c.aead_failed = k.limit - 2
		testing.expect(t, !aead_open_failed(c))
		testing.expect_value(t, c.phase, Connection_Phase.Established)
		testing.expect(t, aead_open_failed(c))
		testing.expect_value(t, c.phase, Connection_Phase.Failed)
		testing.expect_value(t, c.fail_code, AEAD_LIMIT_REACHED)
	}
}

@(test)
post_handshake_message_other_than_a_ticket_is_unexpected :: proc(t: ^testing.T) {
	ticket := [?]u8{4, 0, 0, 2, 7, 7}
	key_update := [?]u8{24, 0, 0, 1, 0}
	certificate_request := [?]u8{13, 0, 0, 0}
	for role in Role {
		c := new(Connection)
		defer free(c)
		defer post_handshake_clear(c)
		c.initialized = true
		c.role = role
		want := Connection_Error.None if role == .Client else .Handshake
		testing.expect_value(t, post_handshake_received(c, 0, ticket[:]), want)
	}
	for message in ([2][]u8{key_update[:], certificate_request[:]}) {
		c := new(Connection)
		defer free(c)
		defer post_handshake_clear(c)
		c.initialized = true
		c.role = .Client
		testing.expect_value(t, post_handshake_received(c, u64(len(ticket)), message), Connection_Error.None)
		testing.expect_value(t, post_handshake_received(c, 0, ticket[:]), Connection_Error.Handshake)
	}
	c := new(Connection)
	defer free(c)
	defer post_handshake_clear(c)
	cid_fixture(c)
	p: Parsed
	p.crypto_n = 1
	p.cryptos[0] = {0, key_update[:]}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.Handshake)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0x10a))
}

@(test)
post_handshake_peek_withholds_a_partial_header :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	defer post_handshake_clear(c)
	c.initialized = true
	c.role = .Client
	ticket := [?]u8{4, 0, 0, 1, 0}
	testing.expect_value(t, post_handshake_received(c, 0, ticket[:]), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 5)
	testing.expect_value(t, post_handshake_received(c, 5, []u8{4}), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 5)
	testing.expect_value(t, consume_post_handshake(c, 6), Connection_Error.Invalid)
	testing.expect_value(t, consume_post_handshake(c, 5), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	testing.expect_value(t, post_handshake_received(c, 6, []u8{0, 0, 1, 0}), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 5)
	testing.expect_value(t, consume_post_handshake(c, 5), Connection_Error.None)
	testing.expect_value(t, post_handshake_received(c, 10, []u8{24, 0, 0, 1, 0}), Connection_Error.Handshake)
}

@(test)
post_handshake_owned_reorder_overlap_and_consumption :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.initialized = true
	input := [?]u8{4, 0, 0, 3, 1, 2, 3}
	testing.expect_value(
		t,
		post_handshake_received(c, 3, input[3:]),
		.None,
	)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	testing.expect_value(
		t,
		post_handshake_received(c, 0, input[:4]),
		.None,
	)
	testing.expect_value(t, string(peek_post_handshake(c)), string(input[:]))
	input[0] = 99
	testing.expect_value(t, peek_post_handshake(c)[0], u8(4))
	bad := [?]u8{8, 9}
	testing.expect_value(
		t,
		post_handshake_received(c, 4, bad[:]),
		.Protocol,
	)
	testing.expect_value(t, peek_post_handshake(c)[4], u8(1))
	testing.expect_value(t, consume_post_handshake(c, 7), .None)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	testing.expect_value(t, post_handshake_received(c, 0, input[:]), .None)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	next := [?]u8{4, 9}
	testing.expect_value(t, post_handshake_received(c, 7, next[:]), .None)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	testing.expect_value(t, post_handshake_received(c, 9, []u8{0, 1}), .None)
	whole := [?]u8{4, 9, 0, 1}
	testing.expect_value(t, string(peek_post_handshake(c)), string(whole[:]))
	testing.expect_value(
		t,
		post_handshake_received(c, 7 + POST_HANDSHAKE_CAP, next[:]),
		.Capacity,
	)
	post_handshake_clear(c)
	testing.expect_value(t, c.post_handshake, Post_Handshake_State{})
}

@(test)
post_handshake_owned_ack_retirement_and_replay_window :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.initialized = true
	bytes := [?]u8{1, 2, 3, 4, 5, 6}
	testing.expect_value(t, queue_post_handshake(c, bytes[:]), .None)
	bytes[0] = 99
	testing.expect_value(t, c.post_handshake.send[0], u8(1))
	c.post_handshake.send_off = 6
	post_handshake_add(&c.post_handshake, {active = true, pn = 7, offset = 0, n = 3})
	post_handshake_add(&c.post_handshake, {active = true, pn = 8, offset = 3, n = 3})
	ack := Parsed {
		ack   = true,
		ack_n = 1,
	}
	ack.ack_ranges[0] = {8, 8}
	post_handshake_ack(c, &ack)
	testing.expect_value(t, c.post_handshake.send_n, 6)
	post_handshake_rewind(c)
	testing.expect_value(t, c.post_handshake.send_off, 0)
	ack.ack_ranges[0] = {7, 7}
	post_handshake_ack(c, &ack)
	testing.expect_value(t, c.post_handshake.send_n, 0)
	testing.expect_value(t, c.post_handshake.send_base, u64(6))
	testing.expect_value(t, queue_post_handshake(c, bytes[:]), .None)
	testing.expect_value(t, c.post_handshake.send_n, 6)
	old := c.post_handshake
	oversized: [POST_HANDSHAKE_CAP]u8
	testing.expect_value(t, queue_post_handshake(c, oversized[:]), .Capacity)
	testing.expect_value(t, c.post_handshake, old)
	post_handshake_clear(c)
	testing.expect_value(t, c.post_handshake, Post_Handshake_State{})
}

stage_closed_recv :: proc(c: ^Connection, payload: []u8) -> ^Buf {
	pool_small(c, context.allocator)
	c.initialized = true
	buf := new_record(c, 4)
	buf.recv_base = 0
	assert(win_reserve(c, buf, .Recv, 0, u64(len(payload))))
	win_write(c, buf, .Recv, 0, payload)
	assert(win_set(c, buf, .Recv, PRESENT, 0, len(payload), true) == len(payload))
	buf.recv_n = len(payload)
	buf.recv_held = len(payload)
	buf.recv_fin = true
	buf.recv_final = u64(len(payload))
	return buf
}

@(test)
read_delivers_buffered_bytes_after_close :: proc(t: ^testing.T) {
	payload := [?]u8{1, 2, 3, 4, 5}

	open := new(Connection)
	defer free(open)
	staged := stage_closed_recv(open, payload[:])
	defer pool_release(open)
	open.phase = .Established
	testing.expect(t, recv_pending(open, 4))
	code, application, closed := peer_close(open)
	testing.expect(t, !closed && code == 0 && !application)
	got: [8]u8
	n, fin, e := read(open, 4, got[:])
	testing.expect_value(t, e, Connection_Error.Protocol)
	testing.expect_value(t, n, 0)
	testing.expect(t, !fin)
	testing.expect_value(t, staged.recv_n, len(payload))
	testing.expect(t, !staged.credit_dirty && staged.recv_credit == 0)
	testing.expect(t, recv_pending(open, 4))

	shut := new(Connection)
	defer free(shut)
	staged = stage_closed_recv(shut, payload[:])
	defer pool_release(shut)
	shut.phase = .Draining
	shut.model.closed = true
	shut.peer_closed = true
	shut.peer_close_application = true
	shut.peer_close_error = 0x100
	code, application, closed = peer_close(shut)
	testing.expect(t, closed && application && code == 0x100)
	n, fin, e = read(shut, 4, got[:])
	testing.expect_value(t, e, Connection_Error.None)
	testing.expect_value(t, n, len(payload))
	testing.expect(t, fin)
	testing.expect(t, [5]u8{got[0], got[1], got[2], got[3], got[4]} == payload)
	testing.expect(t, !staged.credit_dirty && staged.recv_credit == 0)
	testing.expect_value(t, staged.recv_n, 0)
	testing.expect(t, !recv_pending(shut, 4))
}

@(test)
ack_delay_field_scales_by_the_exponent :: proc(t: ^testing.T) {
	testing.expect_value(t, ack_delay_field(0), u64(0))
	testing.expect_value(t, ack_delay_field(-5), u64(0))
	testing.expect_value(t, ack_delay_field(7), u64(0))
	testing.expect_value(t, ack_delay_field(1 * MICROS), u64(125))
	testing.expect_value(t, ack_delay_field(25 * MICROS), u64(3125))
	testing.expect_value(t, ack_delay_micros(125, 3), i64(1000))
	testing.expect_value(t, ack_delay_micros(124, 3), i64(992))
	testing.expect_value(t, ack_delay_micros(1000, 0), i64(1000))
	testing.expect_value(t, ack_delay_micros(1, 20), i64(1048576))
	testing.expect_value(t, ack_delay_micros(1, 21), i64(0))
	big := ack_delay_micros(max(u64), 20)
	testing.expect(t, big > 0, "a huge field stays positive")
	testing.expect(t, ack_delay_field(max(i64)) < u64(1) << 62, "a huge delay stays a varint")
}

@(test)
ack_sample_delay_ignores_only_the_initial_space :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.model.peer_ack_delay_exponent = 3
	p := Parsed {
		ack       = true,
		ack_delay = ack_delay_field(12 * MICROS),
	}
	testing.expect_value(t, ack_sample_delay(c, .Initial, p), i64(0))
	testing.expect_value(t, ack_sample_delay(c, .Handshake, p), 12 * MICROS)
	testing.expect_value(t, ack_sample_delay(c, .Application, p), 12 * MICROS)
	testing.expect_value(t, ack_sample_delay(c, .Application, {}), i64(0))
}

@(test)
already_received_treats_packets_below_the_window_as_duplicates :: proc(t: ^testing.T) {
	sp := Recovery_Space_State {
		has_recv         = true,
		recv_base        = 40,
		recv_bits        = (u64(1) << 60) | 1,
		largest_recv     = 100,
		has_largest_recv = true,
	}
	testing.expect(t, already_received(sp, 0), "70 below the largest is too old")
	testing.expect(t, already_received(sp, 30), "70 below the largest is too old")
	testing.expect(t, already_received(sp, 40), "bit 0 is set")
	testing.expect(t, !already_received(sp, 39), "61 below the largest, never received")
}

@(test)
stream_data_blocked_on_a_send_only_stream_is_a_state_error :: proc(t: ^testing.T) {
	cases := [?]struct {
		id:   u64,
		open: bool,
		code: u64,
	}{
		{2, true, 0x5},
		{6, false, 0x5},
		{0, false, 0x5},
		{9, false, 0x4},
	}
	for k in cases {
		c := new(Connection)
		defer free(c)
		cid_fixture(c)
		c.recv_streams = {2, 2}
		if k.open {
			_, oe := open_local(c, k.id)
			testing.expect_value(t, oe, Connection_Error.None)
		}
		p: Parsed
		p.data_blocked_n = 1
		p.data_blocked[0] = k.id
		testing.expect(t, apply_parsed(c, .One_RTT, &p) != .None)
		testing.expect_value(t, c.phase, Connection_Phase.Failed)
		testing.expect_value(t, c.fail_code, k.code)
	}
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	p: Parsed
	p.data_blocked_n = 2
	p.data_blocked[0] = 5
	p.data_blocked[1] = 3
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
	testing.expect_value(t, c.opened[1], u64(2))
	testing.expect_value(t, c.opened[3], u64(1))
	testing.expect(t, find_buf(c, 1) != nil && find_buf(c, 5) != nil && find_buf(c, 3) != nil)
	_, oe := open_local(c, 0)
	testing.expect_value(t, oe, Connection_Error.None)
	p.data_blocked_n = 1
	p.data_blocked[0] = 0
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
}

@(test)
smaller_limits_are_ignored :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	buf, oe := open_local(c, 0)
	testing.expect_value(t, oe, Connection_Error.None)
	if buf == nil {
		return
	}
	c.model.max_data = 1000
	buf.send_limit = 1000
	c.peer_bidi_streams = 10
	c.peer_uni_streams = 10
	p: Parsed
	p.max_data = true
	p.max_data_v = 500
	p.max_stream_data = true
	p.credit_n = 1
	p.credits[0] = {id = 0, value = 500}
	p.max_streams_bidi = true
	p.max_streams_bidi_value = 5
	p.max_streams_uni = true
	p.max_streams_uni_value = 5
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
	testing.expect_value(t, c.model.max_data, u64(1000))
	testing.expect_value(t, buf.send_limit, u64(1000))
	testing.expect_value(t, c.peer_bidi_streams, u64(10))
	testing.expect_value(t, c.peer_uni_streams, u64(10))
	p.max_data_v = 2000
	p.credits[0].value = 2000
	p.max_streams_bidi_value = 20
	p.max_streams_uni_value = 20
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect_value(t, c.model.max_data, u64(2000))
	testing.expect_value(t, buf.send_limit, u64(2000))
	testing.expect_value(t, c.peer_bidi_streams, u64(20))
	testing.expect_value(t, c.peer_uni_streams, u64(20))
}

@(test)
drain_lasts_three_ptos_with_the_ack_delay :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.model.initialized = true
	c.model.smoothed_rtt = 100
	c.model.rttvar = 10
	c.model.granularity = 1
	c.model.max_ack_delay = 25
	testing.expect_value(t, recovery_base_pto(&c.model, .Application), i64(165))
	enter_drain(c, 1000)
	testing.expect_value(t, c.phase, Connection_Phase.Draining)
	testing.expect_value(t, c.draining_until, i64(1000 + 3 * 165))
	timer := connection_timer(c, 1000)
	testing.expect(t, timer.armed && timer.at == 1000 + 3 * 165)
}

@(test)
used_records_follow_claims_and_releases :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)

	for id in 0 ..< u64(10) {
		_ = new_record(c, 4 * id)
	}

	release_record(c, find_buf(c, 0))
	release_record(c, find_buf(c, 20))
	release_record(c, find_buf(c, 36))
	_ = new_record(c, 400)
	testing.expect_value(t, CONNECTION_STREAMS - c.used_count, CONNECTION_STREAMS - 8)

	seen, last := 0, -1
	walk: Used_Walk

	for b in used_records(c, &walk) {
		testing.expect(t, b.used && int(b.slot) > last, "a used record, once")
		testing.expect(t, b.id != 0 && b.id != 20 && b.id != 36, "not a released one")
		last = int(b.slot)
		seen += 1
	}

	testing.expect_value(t, seen, 8)
	seen, walk = 0, {}

	for b in used_records(c, &walk) {
		testing.expect(t, b.used, "a record that was released during the walk")
		seen += 1

		if b.id == 4 {
			release_record(c, find_buf(c, 8))
		}
	}

	testing.expect_value(t, seen, 7)
}

@(test)
a_released_record_is_marked_no_more :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.streams.allocator = context.allocator
	defer stream_pages_give(c)

	for id in 0 ..< u64(STREAM_RESIDENT + 1) {
		_ = new_record(c, 4 * id)
	}

	reap_mark(c, find_buf(c, 0))
	last := find_buf(c, 4 * STREAM_RESIDENT)
	reap_mark(c, last)
	release_record(c, last)
	testing.expect_value(t, c.reap_mask, [USED_WORDS]u64{0 = 1})
	stream_pages_settle(c)
	testing.expect_value(t, c.page_count, 0)
	reap(c)

	reap_mark(c, find_buf(c, 4))
	streams_clear(c)
	testing.expect(t, c.reap_mask == {} && c.used_mask == {} && c.used_count == 0, "cleared streams left a mark")
}

@(test)
reap_releases_the_marked_records_that_are_done :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.streams.allocator = context.allocator
	defer stream_pages_give(c)

	for id in 0 ..< u64(100) {
		_ = new_record(c, 4 * id)
	}

	done := find_buf(c, 8)
	done.fin = true
	done.fin_acked = true
	done.recv_fin = true
	done.fin_read = true
	open := find_buf(c, 12)
	open.fin = true
	reap_mark(c, done)
	reap_mark(c, open)
	reap_mark(c, open)
	testing.expect_value(t, c.reap_mask, [USED_WORDS]u64{0 = 1 << 2 | 1 << 3})
	reap(c)
	testing.expect(t, find_buf(c, 8) == nil, "the done record is released")
	testing.expect(t, find_buf(c, 12) != nil, "the open one stays")
	testing.expect_value(t, c.used_count, 99)
	testing.expect_value(t, c.reap_mask, [USED_WORDS]u64{})

	open.fin_acked = true
	open.recv_fin = true
	open.fin_read = true
	reap_mark(c, open)
	reap(c)
	testing.expect(t, find_buf(c, 12) == nil, "marked again once done, released")
}

@(test)
pacer_wake_disarms_a_due_pacing_timer :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.model.initialized = true
	c.model.max_datagram_size = 1200
	c.model.congestion_window = 120000
	c.model.smoothed_rtt = 100
	c.model.pacer_at = 50
	c.model.pacer_tokens = 0
	c.model.pacer_blocked = true
	c.model.pacer_need = 1200

	testing.expect(t, pacer_wake(c, 50))
	testing.expect(t, c.model.pacer_blocked, "not due yet")
	at, armed := recovery_pacing_timer(&c.model)
	testing.expect(t, armed && at == 51)
	testing.expect(t, pacer_wake(c, 51))
	testing.expect(t, !c.model.pacer_blocked, "due: released")
	_, armed = recovery_pacing_timer(&c.model)
	testing.expect(t, !armed, "and disarmed")
}

@(test)
scratch_takes_buffers_only_as_needed :: proc(t: ^testing.T) {
	scratch_release()
	frame := scratch_take()
	plain := scratch_take()
	testing.expect_value(t, len(frame), CONNECTION_MAX_DATAGRAM)
	testing.expect_value(t, len(plain), CONNECTION_MAX_DATAGRAM)
	testing.expect(t, raw_data(frame) != raw_data(plain))
	testing.expect(t, thread_scratch.buffers[2] == nil, "a third was never needed")
	scratch_give(frame)
	again := scratch_take()
	testing.expect(t, raw_data(again) == raw_data(frame))
	scratch_give(again)
	scratch_give(plain)
	testing.expect(t, thread_scratch.taken == {})

	scratch_release()

	for buffer in thread_scratch.buffers {
		testing.expect(t, buffer == nil)
	}
}

@(test)
the_largest_close_past_the_initial_level_fits_a_connection :: proc(t: ^testing.T) {
	frame: [CLOSING_FRAME_MAX]u8
	n, ok := encode_close(frame[:], 0, 1 << 62 - 1)
	testing.expect(t, ok && n == CLOSING_FRAME_MAX)
	c := new(Connection)
	defer free(c)
	c.peer_cid_len, c.model.peer_cid_len = CID_CAP, CID_CAP
	c.local_cid_len, c.model.local_cid_len = CID_CAP, CID_CAP
	long := send_header_len(c, .Handshake, 4, n)
	testing.expect_value(t, long + n + 16, CLOSING_PACKET_MAX)
	c.hs.have_one_rtt = true
	short := send_header_len(c, .Application, 4, n)
	testing.expect(t, short > CID_CAP && short + n + 16 < CLOSING_PACKET_MAX)
}

@(test)
handshake_crypto_after_release_is_dropped :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	testing.expect(t, c.hs.levels == nil)
	finished := [4]u8{0x14, 0, 0, 0}
	p: Parsed
	p.crypto_n = 1
	p.cryptos[0] = {off = 0, data = finished[:]}
	testing.expect_value(t, apply_parsed(c, .Handshake, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed, c.reason)

	broken := new(Connection)
	defer free(broken)
	cid_fixture(broken)
	levels: Handshake_Levels
	broken.hs.levels = &levels
	levels.crypto[int(Encryption_Level.Handshake)].discarded = true
	testing.expect_value(t, apply_parsed(broken, .Handshake, &p), Connection_Error.Handshake)
	testing.expect_value(t, broken.reason, "crypto")
}

@(test)
reset_terminal_clears_the_journal_and_its_order :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)

	for pn in 10 ..< u64(13) {
		testing.expect(t, record_tx(c, {pn = pn, done = true}))
	}

	reset_terminal(c)
	testing.expect(t, c.stateless_reset)
	testing.expect(t, c.tx_used == 0 && c.tx_end == 0 && len(journal(c)) == 0)
	testing.expect(t, c.tx_order_lo == 0 && c.tx_order_n == 0)
	testing.expect(t, record_tx(c, {pn = 0, done = true}))
	testing.expect(t, c.tx_order_n == 1 && journal_order_live(c, 0))
}

ACK_WORK_FULL_PACKETS :: 16

ack_work_fixture_frames :: proc(i: int) -> int {
	if i < ACK_WORK_FULL_PACKETS {
		return PACKET_STREAM_FRAMES
	}

	return 4 if i < 2 * ACK_WORK_FULL_PACKETS else 2
}

#assert(PACKET_STREAM_FRAMES == 8 && CONNECTION_PACKETS == 64 && TX_FRAMES == 256)

ack_work_fixture :: proc(t: ^testing.T, c: ^Connection) {
	testing.expect_value(
		t,
		recovery_init(
			&c.model,
			.Server,
			[]u8{1},
			[]u8{2},
			nil,
			nil,
			c.flight.app_pkts[:],
			c.model_streams[:],
			1200,
		),
		Recovery_Error.None,
	)
	testing.expect_value(t, recovery_discard_space(&c.model, .Initial), Recovery_Error.None)
	testing.expect_value(t, recovery_confirm_handshake(&c.model), Recovery_Error.None)
	c.model.address_validated = true
	c.initialized = true
	c.migration.enabled = true
	pool_small(c, context.allocator)
	crypto_bytes: [CONNECTION_PACKETS]u8
	testing.expect_value(t, queue_post_handshake(c, crypto_bytes[:]), Connection_Error.None)
	c.post_handshake.send_off = CONNECTION_PACKETS
	sp := &c.model.spaces[int(Space.Application)]
	dst: [K_MIN_INITIAL_DATAGRAM]u8

	for i in 0 ..< CONNECTION_PACKETS {
		pn := 3 * u64(i)
		sp.next_send = pn
		_, e := recovery_emit(
			&c.model,
			1000 + i64(i),
			dst[:],
			{space = .Application, ping = true, probe = true},
		)
		testing.expect_value(t, e, Recovery_Error.None)

		b := new_record(c, 4 * u64(i))
		testing.expect(t, win_reserve(c, b, .Send, 0, u64(CONNECTION_STREAM_BYTES)))
		b.n = CONNECTION_STREAM_BYTES
		b.sent = b.n
		b.fin = true
		b.fin_sent = true
		frames := ack_work_fixture_frames(i)
		chunk := CONNECTION_STREAM_BYTES / frames

		for j in 0 ..< frames {
			frame := Tx_Packet {
				pn     = pn,
				id     = b.id,
				offset = u64(j * chunk),
				n      = u16(chunk),
				fin    = j == frames - 1,
			}
			testing.expect(t, record_tx(c, frame))
		}

		testing.expect(t, post_handshake_room(&c.post_handshake))
		post_handshake_add(&c.post_handshake, {active = true, pn = pn, offset = u64(i), n = 1})
		if i < len(c.migration.local) {
			c.migration.local[i] = {used = true, in_flight = true, pn = pn}
		}

		if i < len(c.migration.retire) {
			c.migration.retire[i] = {used = true, in_flight = true, pn = pn}
		}
	}

	sp.next_send = 3 * CONNECTION_PACKETS + 2
	testing.expect_value(t, c.model.live_packets, CONNECTION_PACKETS)
	testing.expect_value(t, c.tx_used, len(c.tx))
}

ack_work_search :: proc(n: int) -> int {
	return int(bits.log2(uint(n))) + 1
}

ACK_WORK_ENTRY_STEPS :: 8

ack_work_bound :: proc(ranges, packets, lost: int) -> int {
	search :: ack_work_search
	bound := ranges * (3 * search(K_MAX_PACKETS_PER_SPACE) + search(TX_ORDER))
	bound += (CID_SLOTS + CID_CONTROL_SLOTS + 1) * search(ranges)
	bound += search(K_MAX_PACKETS_PER_SPACE)
	bound += lost * (search(TX_ORDER) + search(CONNECTION_PACKETS))
	bound += 11 * K_MAX_PACKETS_PER_SPACE
	bound += 3 * CONNECTION_PACKETS + 2 * packets
	bound += min(packets * PACKET_STREAM_FRAMES, TX_FRAMES) * ACK_WORK_ENTRY_STEPS
	return bound
}

@(test)
ack_work_is_bounded_under_fragmented_ranges :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	defer post_handshake_clear(c)
	ack_work_fixture(t, c)
	defer pool_release(c)
	parsed := Parsed {
		ack = true,
	}

	for k in 0 ..< u64(len(parsed.ack_ranges)) {
		pn := 3 * k + (0 if k % 2 == 1 else 1)
		ack_range_add(&parsed, pn, pn)
		parsed.ack_largest = pn
	}

	testing.expect_value(t, parsed.ack_n, len(parsed.ack_ranges))
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	ack_steps = 0
	{
		context.allocator = mem.tracking_allocator(&tracker)
		e := take_ack(c, 1_000_000, .One_RTT, .Application, &parsed)
		testing.expect_value(t, e, Connection_Error.None)
	}

	log.infof("an ACK of %d ranges took %d steps", len(parsed.ack_ranges), ack_steps)
	bound := ack_work_bound(len(parsed.ack_ranges), CONNECTION_PACKETS, CONNECTION_PACKETS / 2)
	testing.expectf(t, ack_steps <= bound, "%d steps, bound %d", ack_steps, bound)
	testing.expect_value(t, tracker.total_allocation_count, 0)
	testing.expect_value(t, c.model.live_packets, 0)
	testing.expect_value(t, c.tx_used, 0)

	for sent in c.post_handshake.packets {
		testing.expect(t, !sent.active)
	}

	testing.expect_value(t, c.post_handshake.send_base, u64(0))
	testing.expect_value(t, c.post_handshake.send_head, 0)
	testing.expect_value(t, c.post_handshake.send_off, 0)

	for i in 0 ..< CONNECTION_PACKETS {
		testing.expect_value(t, c.post_handshake.acked[i], i % 2 == 1)
		b := find_buf(c, 4 * u64(i))

		if i % 2 == 1 {
			testing.expect(t, b.fin_acked && !b.fin_retry && !b.retry_pending)
			testing.expect_value(t, b.n, 0)
			testing.expect_value(t, b.send_base, u64(CONNECTION_STREAM_BYTES))
		} else {
			testing.expect(t, !b.fin_acked && b.fin_retry && b.retry_pending)
			testing.expect_value(t, b.n, CONNECTION_STREAM_BYTES)
			n := win_count(c, b, .Send, .Retry, 0, CONNECTION_STREAM_BYTES)
			testing.expect_value(t, n, CONNECTION_STREAM_BYTES)
		}
	}
}

@(test)
ack_work_of_one_range_walks_only_its_packets :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	defer post_handshake_clear(c)
	ack_work_fixture(t, c)
	defer pool_release(c)
	parsed := Parsed {
		ack         = true,
		ack_largest = 27,
	}
	ack_range_add(&parsed, 0, 27)
	ack_steps = 0
	e := take_ack(c, 2000, .One_RTT, .Application, &parsed)
	testing.expect_value(t, e, Connection_Error.None)
	log.infof("an ACK of one range of 10 packets took %d steps", ack_steps)
	testing.expect_value(t, c.model.live_packets, CONNECTION_PACKETS - 10)
	testing.expect_value(t, c.tx_used, len(c.tx) - 10 * PACKET_STREAM_FRAMES)
	for i in 0 ..< CONNECTION_PACKETS {
		b := find_buf(c, 4 * u64(i))
		testing.expect_value(t, b.fin_acked, i < 10)
		testing.expect_value(t, b.n, 0 if i < 10 else CONNECTION_STREAM_BYTES)
		testing.expect(t, !b.retry_pending && !b.fin_retry)
	}

	testing.expect_value(t, c.post_handshake.send_head, 10)
	testing.expect_value(t, c.post_handshake.send_off, CONNECTION_PACKETS)
	search :: ack_work_search
	searches := 4 * search(K_MAX_PACKETS_PER_SPACE) + search(TX_ORDER)
	searches += CID_SLOTS + CID_CONTROL_SLOTS + 1
	steps := 10 * (9 + PACKET_STREAM_FRAMES * ACK_WORK_ENTRY_STEPS)
	bound := searches + steps + K_MAX_PACKETS_PER_SPACE + 1
	testing.expectf(t, ack_steps <= bound, "%d steps, bound %d", ack_steps, bound)
}

@(test)
post_handshake_acknowledged_bytes_move_only_when_needed :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	defer post_handshake_clear(c)
	c.initialized = true
	bytes := [?]u8{1, 2, 3, 4, 5, 6}
	testing.expect_value(t, queue_post_handshake(c, bytes[:]), .None)
	state := &c.post_handshake
	state.send_off = 6
	post_handshake_add(state, {active = true, pn = 7, offset = 0, n = 3})
	post_handshake_add(state, {active = true, pn = 8, offset = 3, n = 3})
	ack := Parsed {
		ack = true,
	}
	ack_range_add(&ack, 7, 7)
	post_handshake_ack(c, &ack)
	testing.expect_value(t, state.send_head, 3)
	testing.expect_value(t, state.send_n, 6)
	testing.expect_value(t, state.send_base, u64(0))
	more: [POST_HANDSHAKE_CAP - 3]u8
	more[0] = 9
	testing.expect_value(t, queue_post_handshake(c, more[:]), .None)
	testing.expect_value(t, state.send_head, 0)
	testing.expect_value(t, state.send_n, POST_HANDSHAKE_CAP)
	testing.expect_value(t, state.send_base, u64(3))
	testing.expect_value(t, state.send_off, 3)
	testing.expect_value(t, state.send[0], u8(4))
	testing.expect_value(t, state.send[3], u8(9))
	testing.expect_value(t, queue_post_handshake(c, bytes[:1]), .Capacity)
	ack = {ack = true}
	ack_range_add(&ack, 8, 8)
	post_handshake_ack(c, &ack)
	testing.expect_value(t, state.send_head, 3)
	testing.expect_value(t, state.send_n, POST_HANDSHAKE_CAP)
}

ack_drop_fixture :: proc(t: ^testing.T, c: ^Connection, pns: []u64, next: u64) {
	testing.expect_value(
		t,
		recovery_init(
			&c.model,
			.Server,
			[]u8{1},
			[]u8{2},
			nil,
			nil,
			c.flight.app_pkts[:],
			c.model_streams[:],
			1200,
		),
		Recovery_Error.None,
	)
	testing.expect_value(t, recovery_discard_space(&c.model, .Initial), Recovery_Error.None)
	testing.expect_value(t, recovery_confirm_handshake(&c.model), Recovery_Error.None)
	c.model.address_validated = true
	c.initialized = true
	ecn_enable(c, true)

	for pn in pns {
		ack_drop_send(t, c, pn)
	}

	c.model.spaces[int(Space.Application)].next_send = next
}

ack_drop_send :: proc(t: ^testing.T, c: ^Connection, pn: u64) {
	dst: [K_MIN_INITIAL_DATAGRAM]u8
	c.model.spaces[int(Space.Application)].next_send = pn
	_, e := recovery_emit(&c.model, 1000, dst[:], {space = .Application, ping = true, probe = true})
	testing.expect_value(t, e, Recovery_Error.None)
	slot := recovery_last_packet(&c.model, int(Space.Application), pn)
	testing.expect(t, slot >= 0)
	c.model.packets[int(Space.Application)][slot].ecn_mark = u8(net.ECN_Codepoint.ECT_0)
	ecn_sent(&c.ecn.sender, int(Space.Application), .ECT_0)
}

ack_frame_put :: proc(
	dst: []u8,
	at: int,
	ranges: [][2]u64,
	delay: u64 = 0,
	ecn: Maybe(ECN_Counts) = nil,
) -> int {
	at := at
	dst[at] = 0x03 if ecn != nil else 0x02
	at += 1
	fields := [4]u64{ranges[0][1], delay, u64(len(ranges) - 1), ranges[0][1] - ranges[0][0]}

	for v in fields {
		at, _ = put_varint(dst, at, v)
	}

	for i in 1 ..< len(ranges) {
		at, _ = put_varint(dst, at, ranges[i - 1][0] - ranges[i][1] - 2)
		at, _ = put_varint(dst, at, ranges[i][1] - ranges[i][0])
	}

	if counts, ok := ecn.?; ok {
		for v in ([3]u64{counts.ect0, counts.ect1, counts.ce}) {
			at, _ = put_varint(dst, at, v)
		}
	}

	return at
}

ack_frames_spend_placements :: proc(dst: []u8, at: int, pn: u64) -> int {
	at := at

	for _ in 0 ..< ACK_RANGES {
		at = ack_frame_put(dst, at, [][2]u64{{pn, pn}})
	}

	return at
}

ack_parse :: proc(c: ^Connection, payload: []u8) -> (Parsed, bool) {
	return parse_frames(payload, &c.model, int(Space.Application))
}

ack_later_events :: proc(t: ^testing.T, c: ^Connection, now: i64, next: u64) -> int {
	lost: [CONNECTION_PACKETS]u64
	lost_n := 0
	timer := recovery_loss_detection_timer(&c.model, now)

	if timer.armed && timer.kind == .Loss {
		n, _, err := recovery_on_timeout(&c.model, max(now, timer.at), lost[:])
		testing.expect_value(t, err, Recovery_Error.None)
		lost_n += n
	}

	live := c.model.live_packets
	ack_drop_send(t, c, next)
	c.model.spaces[int(Space.Application)].next_send = next + 1
	payload: [64]u8
	at := ack_frame_put(payload[:], 0, [][2]u64{{next, next}})
	parsed, ok := ack_parse(c, payload[:at])
	testing.expect(t, ok)
	at_ack := max(now, timer.at) + 1
	testing.expect_value(t, take_ack(c, at_ack, .One_RTT, .Application, &parsed), Connection_Error.None)
	lost_n += live - c.model.live_packets
	return lost_n
}

@(test)
ack_of_a_middle_range_past_the_placements_loses_nothing :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	ack_drop_fixture(t, c, []u64{2, 5, 8, 11, 17, 20}, 21)
	window := c.model.congestion_window
	payload: [1024]u8
	at := ack_frame_put(payload[:], 0, [][2]u64{{20, 20}, {11, 11}, {8, 8}, {5, 5}, {2, 2}})
	at = ack_frames_spend_placements(payload[:], at, 20)
	at = ack_frame_put(payload[:], at, [][2]u64{{17, 17}})
	parsed, ok := ack_parse(c, payload[:at])
	testing.expect(t, ok)
	testing.expect_value(t, take_ack(c, 1_000_000, .One_RTT, .Application, &parsed), Connection_Error.None)
	testing.expect_value(t, c.model.live_packets, 0)
	testing.expect_value(t, ack_later_events(t, c, 1_000_000, 21), 0)
	testing.expect(t, !c.model.in_recovery)
	testing.expect_value(t, c.model.congestion_window, window)
}

@(test)
ack_frame_of_more_ranges_than_kept_loses_nothing :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	pns: [CONNECTION_PACKETS]u64

	for &pn, i in pns {
		pn = 2 * u64(i)
	}

	ack_drop_fixture(t, c, pns[:], 140)
	window := c.model.congestion_window
	ranges: [70][2]u64

	for &r, i in ranges {
		pn := 138 - 2 * u64(i)
		r = {pn, pn}
	}

	payload: [512]u8
	at := ack_frame_put(payload[:], 0, ranges[:])
	parsed, ok := ack_parse(c, payload[:at])
	testing.expect(t, ok)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{138, 138})
	testing.expect_value(t, take_ack(c, 2000, .One_RTT, .Application, &parsed), Connection_Error.None)
	testing.expect_value(t, c.model.live_packets, 0)
	testing.expect_value(t, ack_later_events(t, c, 2000, 140), 0)
	testing.expect(t, !c.model.in_recovery)
	testing.expect_value(t, c.model.congestion_window, window)
}

@(test)
ack_frames_keep_the_highest_range :: proc(t: ^testing.T) {
	payload: [1024]u8
	ranges: [ACK_RANGES][2]u64

	for &r, i in ranges {
		pn := 228 - 2 * u64(i)
		r = {pn, pn}
	}

	at := ack_frame_put(payload[:], 0, ranges[:], 3)
	at = ack_frames_spend_placements(payload[:], at, 228)
	at = ack_frame_put(payload[:], at, [][2]u64{{300, 300}}, 7)
	parsed, ok := parse_frames(payload[:at])
	testing.expect(t, ok)
	testing.expect_value(t, parsed.ack_ranges[0], [2]u64{300, 300})
	testing.expect_value(t, parsed.ack_largest, u64(300))
	testing.expect_value(t, parsed.ack_delay, u64(7))
}

@(test)
ecn_stays_validated_after_an_ack_of_many_frames :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	pns := [13]u64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	ack_drop_fixture(t, c, pns[:], 13)
	payload: [1024]u8
	counts := ECN_Counts {
		ect0 = 11,
	}
	at := ack_frame_put(payload[:], 0, [][2]u64{{12, 12}, {0, 8}}, 0, counts)
	at = ack_frames_spend_placements(payload[:], at, 12)
	at = ack_frame_put(payload[:], at, [][2]u64{{10, 10}})
	parsed, ok := ack_parse(c, payload[:at])
	testing.expect(t, ok)
	testing.expect_value(t, take_ack(c, 1_000_000, .One_RTT, .Application, &parsed), Connection_Error.None)
	testing.expect_value(t, c.ecn.sender.state, ECN_State.Capable)
	testing.expect_value(t, c.model.live_packets, 1)
	testing.expect(t, recovery_find_packet(&c.model, 2, 11) >= 0)
	ack_drop_send(t, c, 13)
	counts.ect0 = 12
	at = ack_frame_put(payload[:], 0, [][2]u64{{12, 13}, {0, 10}}, 0, counts)
	parsed, ok = ack_parse(c, payload[:at])
	testing.expect(t, ok)
	testing.expect_value(t, take_ack(c, 1_000_001, .One_RTT, .Application, &parsed), Connection_Error.None)
	testing.expect_value(t, c.ecn.sender.state, ECN_State.Capable)
	testing.expect_value(t, c.model.live_packets, 1)
}

ACK_WORK_PER_OCTET :: 44

ack_work_octet_bound :: proc(octets: int) -> int {
	take := ack_work_bound(ACK_RANGES, CONNECTION_PACKETS, CONNECTION_PACKETS)

	return ACK_WORK_PER_OCTET * octets + take
}

ack_work_of :: proc(t: ^testing.T, c: ^Connection, datagram: []u8) -> (steps, parse: int) {
	ack_steps = 0
	parsed, ok := parse_frames(datagram, &c.model, int(Space.Application))
	testing.expect(t, ok && parsed.ack)
	parse = ack_steps
	e := take_ack(c, 2000, .One_RTT, .Application, &parsed)
	testing.expect(t, e == .None)

	return ack_steps, parse
}

ACK_WORK_TOP :: u64(16000)

Ack_Fuzz :: enum {
	Easy,
	Rising,
	Gaps,
	Merging,
	Middle,
	Cycles,
}

ack_fuzz_frames :: proc(dst: []u8, kind: Ack_Fuzz, held: []u64) -> int {
	held_top := held[len(held) - 1]
	at := 0
	rising := held_top + 1
	pick :: proc(n: u64) -> u64 {
		return u64(rand.int_max(int(n) + 1))
	}

	merge_in_frame := rand.int_max(2) == 0
	plain := kind == .Cycles && rand.int_max(2) == 0
	if kind == .Cycles {
		at = ack_fuzz_seed(dst, held)
	}

	for {
		runs: [32][2]u64
		n := 0
		cycle_next: Maybe([2]u64)

		switch kind {
		case .Easy:
			largest := pick(held_top + 4)
			low := largest - pick(min(largest, 3))
			runs[0] = {low, largest}
			n = 1

			for n < len(runs) && rand.int_max(4) != 0 && low >= 2 {
				hi := low - pick(min(low - 2, 4)) - 2
				low = hi - pick(min(hi, 3))
				runs[n] = {low, hi}
				n += 1
			}
		case .Rising:
			rising = min(rising + 1 + pick(2), ACK_WORK_TOP)
			runs[0] = {rising, rising}
			n = 1

			if rand.int_max(2) == 0 {
				low := pick(held_top)
				runs[1] = {low, low}
				n = 2
			}
		case .Gaps:
			high := pick(held_top)
			runs[0] = {high, high}
			n = 1

			for n < len(runs) && runs[n - 1][0] >= 2 {
				hi := runs[n - 1][0] - pick(min(runs[n - 1][0] - 2, 63)) - 2
				runs[n] = {hi, hi}
				n += 1
			}
		case .Merging:
			high := pick(held_top)
			runs[0] = {high - pick(high), high}
			n = 1
		case .Middle:
			mid := held_top / 2 + pick(8) - min(held_top / 2, 4)
			runs[0] = {mid, mid}
			n = 1
		case .Cycles:
			rising = min(rising + 2, ACK_WORK_TOP)
			runs[0] = {rising, rising}
			n = 1
			low := held_top - pick(min(held_top, 4))

			if merge_in_frame && rising >= low + 2 {
				runs[1] = {low, rising - 2}
				n = 2
			} else {
				cycle_next = [2]u64{low, rising}
			}
		}

		frame: [32 * 16 + 64]u8
		ecn: Maybe(ECN_Counts)
		delay := pick(100)
		if plain {
			delay = 0
		} else if rand.int_max(4) == 0 {
			ecn = ECN_Counts{pick(8), 0, pick(1)}
		}

		size := ack_frame_put(frame[:], 0, runs[:n], delay, ecn)

		if next, ok := cycle_next.?; ok {
			size = ack_frame_put(frame[:], size, [][2]u64{next})
		}

		if at + size > len(dst) {
			return at
		}

		copy(dst[at:], frame[:size])
		at += size
	}
}

ack_fuzz_seed :: proc(dst: []u8, held: []u64) -> int {
	runs: [CONNECTION_PACKETS][2]u64
	n := 0

	#reverse for pn in held {
		if n == 0 || runs[n - 1][0] >= pn + 2 {
			runs[n] = {pn, pn}
			n += 1
		}
	}

	frame: [CONNECTION_PACKETS * 16 + 64]u8
	size := ack_frame_put(frame[:], 0, runs[:n])
	if size > len(dst) {
		return 0
	}

	copy(dst, frame[:size])
	return size
}

@(test)
ack_work_per_octet_is_bounded :: proc(t: ^testing.T) {
	datagram := make([]u8, K_MAX_DATAGRAM)
	defer delete(datagram)
	worst := 0.0

	measure :: proc(t: ^testing.T, name: string, pns: []u64, datagram: []u8, worst: ^f64) {
		c := new(Connection)
		defer free(c)
		testing.expect(t, test_flight_take(c))
		defer test_flight_give(c)
		ack_drop_fixture(t, c, pns, ACK_WORK_TOP + 1)
		steps, parse := ack_work_of(t, c, datagram)
		octets := len(datagram)
		if name != "" {
			log.infof("%s: %d octets, %d steps, %d of them the parse", name, octets, steps, parse)
		}

		testing.expectf(t, parse <= ACK_WORK_PER_OCTET * octets, "%s: parse %d", name, parse)
		bound := ack_work_octet_bound(octets)
		testing.expectf(t, steps <= bound, "%s: %d steps, bound %d", name, steps, bound)
		worst^ = max(worst^, f64(parse) / f64(octets))
	}

	pns: [CONNECTION_PACKETS]u64
	for &pn, i in pns {
		pn = 100 + u64(i)
	}

	at := 0

	for at + 9 <= len(datagram) {
		at = ack_frame_put(datagram, at, [][2]u64{{199, 199}, {0, 0}})
	}

	measure(t, "{199},{0} frames", pns[:], datagram[:at], &worst)
	for &pn, i in pns {
		pn = 10 + u64(i)
	}

	at = 0

	for at + 5 <= len(datagram) {
		at = ack_frame_put(datagram, at, [][2]u64{{41, 41}})
	}

	measure(t, "{41} frames", pns[:], datagram[:at], &worst)
	count := u64((K_MAX_DATAGRAM - 20) / 2)
	largest := 2 * count + 10
	at = 0
	datagram[at] = 0x02
	at += 1

	for v in ([4]u64{largest, 0, count, 0}) {
		at, _ = put_varint(datagram, at, v)
	}

	for _ in 0 ..< count {
		datagram[at] = 0
		datagram[at + 1] = 0
		at += 2
	}

	for &pn, i in pns {
		pn = largest - 2 * 500 * u64(CONNECTION_PACKETS - 1 - i)
	}

	big := new(Connection)
	defer free(big)
	testing.expect(t, test_flight_take(big))
	defer test_flight_give(big)
	ack_drop_fixture(t, big, pns[:], largest + 1)
	steps, parse := ack_work_of(t, big, datagram[:at])
	log.infof("tiny runs: %d octets, %d steps, %d of them the parse", at, steps, parse)
	testing.expect(t, parse <= ACK_WORK_PER_OCTET * at)
	testing.expect(t, steps <= ack_work_octet_bound(at))
	worst = max(worst, f64(parse) / f64(at))
	for &pn, i in pns {
		pn = 6 + 4 * u64(i)
	}

	at, _ = ack_frames_between_runs(datagram)
	measure(t, "one-run frames between runs", pns[:], datagram[:at], &worst)
	for &pn, i in pns {
		pn = 2 * u64(i)
	}

	runs: [CONNECTION_PACKETS][2]u64

	for &r, i in runs {
		pn := 126 - 2 * u64(i)
		r = {pn, pn}
	}

	at = ack_frame_put(datagram, 0, runs[:])

	for h := u64(128); at + 13 <= len(datagram); h += 2 {
		at = ack_frame_put(datagram, at, [][2]u64{{h, h}})
		at = ack_frame_put(datagram, at, [][2]u64{{126, h}})
	}

	measure(t, "new highest and merge cycles", pns[:], datagram[:at], &worst)
	at = ack_frame_put(datagram, 0, runs[:])

	for h := u64(130); at + 10 <= len(datagram); h += 2 {
		at = ack_frame_put(datagram, at, [][2]u64{{h, h}, {126, h - 2}})
	}

	measure(t, "new highest and merge cycles in one frame", pns[:], datagram[:at], &worst)
	known := worst
	fuzz := 0.0
	state := rand.create(20261216)
	context.random_generator = rand.default_random_generator(&state)

	for case_ in 0 ..< 1500 {
		kind := Ack_Fuzz(rand.int_max(len(Ack_Fuzz)))
		spacing := rand.int_max(3)
		held := 1 + rand.int_max(CONNECTION_PACKETS)
		if rand.int_max(4) == 0 {
			held = CONNECTION_PACKETS
		}

		next: u64 = 0

		for i in 0 ..< held {
			switch spacing {
			case 0:
				next += 1
			case 1:
				next += 2
			case:
				next += 1 + u64(rand.int_max(4))
			}

			pns[i] = next
		}

		size := 64 + rand.int_max(4096)
		if case_ % 8 == 0 {
			size = K_MAX_DATAGRAM
		}

		at = ack_fuzz_frames(datagram[:size], kind, pns[:held])
		if at == 0 {
			continue
		}

		measure(t, "", pns[:held], datagram[:at], &fuzz)
	}

	log.infof(
		"the parse took at most %.2f steps an octet (known shapes %.2f, the fuzz %.2f), against %d",
		max(known, fuzz),
		known,
		fuzz,
		ACK_WORK_PER_OCTET,
	)
}

@(test)
new_record_takes_the_lowest_free_record :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	seed := u64(0x9e3779b97f4a7c15)
	next_id := u64(0)
	c.streams.allocator = context.allocator
	defer stream_pages_give(c)

	for step in 0 ..< 5_000 {
		seed = seed * 6364136223846793005 + 1442695040888963407
		roll := seed >> 33

		if roll % 3 != 0 && c.used_count < CONNECTION_STREAMS {
			expected := c.used_count

			for i in 0 ..< buf_slots(c) {
				if !buf_at(c, i).used {
					expected = i
					break
				}
			}

			b := new_record(c, next_id)
			next_id += 4

			if !testing.expectf(t, b == buf_at(c, expected), "step %d: not record %d", step, expected) {
				return
			}
		} else if c.used_count > 0 {
			release_record(c, buf_at(c, used_from(c, int(roll / 3) % c.used_count)))
		}
	}
}

@(test)
stream_pages_back_the_records_past_the_resident_ones_until_they_are_released :: proc(
	t: ^testing.T,
) {
	c := new(Connection)
	defer free(c)
	c.streams.allocator = context.allocator
	defer stream_pages_give(c)
	records: [CONNECTION_STREAMS]^Buf

	for i in 0 ..< CONNECTION_STREAMS {
		records[i] = new_record(c, 4 * u64(i))
		testing.expect(t, records[i] != nil)
		paged := max(i + 1 - STREAM_RESIDENT, 0)
		testing.expect_value(t, c.page_count, (paged + STREAM_PAGE - 1) / STREAM_PAGE)
		testing.expect_value(t, buf_index(c, records[i]), i)
	}

	testing.expect(t, new_record(c, 4 * CONNECTION_STREAMS) == nil, "a record past the most")
	testing.expect_value(t, c.page_count, STREAM_PAGES)

	for i in 0 ..< CONNECTION_STREAMS {
		testing.expectf(t, find_buf(c, 4 * u64(i)) == records[i], "record %d moved", i)
	}

	LAST :: CONNECTION_STREAMS - 1

	for i in STREAM_RESIDENT ..< LAST {
		release_record(c, records[i])
	}

	stream_pages_settle(c)
	testing.expect_value(t, c.page_count, STREAM_PAGES)
	testing.expect(t, find_buf(c, 4 * LAST) == records[LAST], "a record in use keeps its page")

	release_record(c, records[LAST])
	beyond := new_record(c, 4 * CONNECTION_STREAMS)
	testing.expect_value(t, buf_index(c, beyond), STREAM_RESIDENT)
	stream_pages_settle(c)
	testing.expect_value(t, c.page_count, 1)
	release_record(c, beyond)
	stream_pages_settle(c)
	testing.expect_value(t, c.page_count, 0)
	testing.expect_value(t, buf_slots(c), STREAM_RESIDENT)
	testing.expect(t, find_buf(c, 0) == records[0], "a resident record did not move")
}

@(test)
stream_pages_follow_the_recovery_records :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	c.streams.allocator = context.allocator
	defer stream_pages_give(c)
	error := recovery_init(
		&c.model,
		.Server,
		[]u8{1},
		[]u8{2},
		nil,
		nil,
		c.flight.app_pkts[:],
		c.model_streams[:],
		1200,
	)
	testing.expect_value(t, error, Recovery_Error.None)
	stream_pages_wire(c)

	for i in 0 ..< STREAM_RESIDENT {
		testing.expect_value(t, alloc_stream(&c.model, 4 * u64(i)), i)
	}

	testing.expect_value(t, c.page_count, 0)
	testing.expect_value(t, free_stream_slots(&c.model), STREAM_PAGE)
	testing.expect(t, c.page_count == 1, "a full resident table takes a page")

	for i in STREAM_RESIDENT ..= STREAM_RESIDENT + STREAM_PAGE {
		testing.expect_value(t, alloc_stream(&c.model, 4 * u64(i)), i)
	}

	testing.expect_value(t, c.page_count, 2)
	testing.expect(t, stream_at(&c.model, STREAM_RESIDENT) == &c.pages[0].model[0])
	testing.expect(t, stream_at(&c.model, STREAM_RESIDENT + STREAM_PAGE) == &c.pages[1].model[0])

	for i in 0 ..< STREAM_PAGE {
		release_stream(&c.model, STREAM_RESIDENT + i)
	}

	stream_pages_settle(c)
	testing.expect(t, c.page_count == 2, "a recovery record in use keeps its page")
	release_stream(&c.model, STREAM_RESIDENT + STREAM_PAGE)
	stream_pages_settle(c)
	testing.expect_value(t, c.page_count, 0)

	for i in STREAM_RESIDENT ..< CONNECTION_STREAMS {
		testing.expect_value(t, alloc_stream(&c.model, 4 * u64(i)), i)
	}

	testing.expect_value(t, free_stream_slots(&c.model), 0)
	testing.expect_value(t, alloc_stream(&c.model, 4 * CONNECTION_STREAMS), -1)
	recovery_destroy(&c.model)
}

@(test)
stream_pages_come_back_clean_from_a_connection_that_ends_with_streams_open :: proc(
	t: ^testing.T,
) {
	f: Store_Fixture
	store_fixture(&f, 16, 1)
	defer store_fixture_destroy(&f)
	testing.expect_value(t, pool_setup(f.c, f.windows, 4096), Connection_Error.None)

	for i in 0 ..= u64(STREAM_RESIDENT) {
		testing.expect(t, new_record(f.c, 4 * i) != nil)
	}

	page := cast([^]u8)f.c.pages[0]
	pool_release(f.c)
	taken, failed := budget.block_take(&f.pages)
	testing.expect(t, failed == nil && taken == page, "the page did not come back")
	testing.expect(t, mem.check_zero(taken[size_of(budget.Block_Link):size_of(Stream_Page)]))
	budget.block_give(&f.pages, taken)
}

@(test)
stream_room_counts_every_stream_a_packet_opens :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 16, 1)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	c.recv_streams = {100, 100}
	testing.expect_value(t, pool_setup(c, f.windows, 4096), Connection_Error.None)
	defer pool_release(c)
	parsed: Parsed
	parsed.stream_n = 2
	parsed.streams[0] = {id = 4 * (STREAM_RESIDENT + STREAM_PAGE - 3)}
	parsed.streams[1] = {id = 4 * 1 + 2}
	testing.expect(t, stream_room_for(c, &parsed), "24 streams have 16 records and a page")
	testing.expect_value(t, c.page_count, 1)

	parsed.streams[1] = {id = 4 * 2 + 2}
	testing.expect(t, !stream_room_for(c, &parsed), "25 streams need a second page")
	stream_pages_settle(c)
	testing.expect(t, c.page_count == 0, "a packet that was dropped kept a page")
}

stream_room_failing_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	return nil, .Out_Of_Memory
}

@(test)
stream_room_drops_a_packet_that_opens_streams_past_a_missing_page :: proc(
	t: ^testing.T,
) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	c.role = .Server
	c.recv_streams = {100, 100}
	c.streams.allocator = {stream_room_failing_allocator, nil}
	error := recovery_init(
		&c.model,
		.Server,
		[]u8{1},
		[]u8{2},
		nil,
		nil,
		c.flight.app_pkts[:],
		c.model_streams[:],
		1200,
	)
	testing.expect_value(t, error, Recovery_Error.None)
	stream_pages_wire(c)
	defer recovery_destroy(&c.model)

	for i in 0 ..< STREAM_RESIDENT {
		_, closed, e := peer_record(c, 4 * u64(i))
		testing.expect(t, e == .None && !closed)
	}

	parsed: Parsed
	parsed.streams[0] = {id = 4 * (STREAM_RESIDENT - 1)}
	parsed.stream_n = 1
	testing.expect(t, stream_room_for(c, &parsed), "an open stream needs no room")

	parsed.streams[1] = {id = 4 * STREAM_RESIDENT}
	parsed.stream_n = 2
	testing.expect(t, !stream_room_for(c, &parsed), "a new stream past the resident records")
	testing.expect_value(t, c.page_count, 0)

	parsed.streams[1] = {id = 4 * 100}
	testing.expect(t, stream_room_for(c, &parsed), "a stream past the credit is left to its check")

	for i in 0 ..< STREAM_RESIDENT {
		release_record(c, find_buf(c, 4 * u64(i)))
	}
}

@(test)
post_handshake_buffers_are_held_only_while_a_ticket_is_outstanding :: proc(t: ^testing.T) {
	region, error := mem.alloc_bytes(size_of(Post_Handshake_Buffers), budget.BLOCK_ALIGNMENT)
	testing.expect_value(t, error, nil)
	defer {
		sanitizer.address_unpoison(region)
		mem.free_bytes(region)
	}
	pool: budget.Block_Pool
	initialized := budget.block_pool_init_fixed(&pool, region, size_of(Post_Handshake_Buffers), 1, nil)
	testing.expect_value(t, initialized, budget.Allocator_Error.None)
	defer budget.block_pool_destroy(&pool)
	c := new(Connection)
	defer free(c)
	defer post_handshake_clear(c)
	c.initialized = true
	c.role = .Server
	c.streams.store.post_handshakes = &pool
	ticket := [?]u8{4, 0, 0, 2, 7, 7}
	testing.expect(t, c.post_handshake.buffers == nil, "an idle connection holds no ticket buffers")
	testing.expect_value(t, queue_post_handshake(c, ticket[:]), Connection_Error.None)
	testing.expect(t, c.post_handshake.buffers != nil, "a queued ticket takes its buffers")
	testing.expect_value(t, pool.spares, 0)
	second := new(Connection)
	defer free(second)
	second.initialized = true
	second.role = .Server
	second.streams.store.post_handshakes = &pool
	testing.expect_value(t, queue_post_handshake(second, ticket[:]), Connection_Error.Allocation)
	testing.expect(t, second.post_handshake.buffers == nil, "a refused ticket holds nothing")
	post_handshake_settle(c)
	testing.expect(t, c.post_handshake.buffers != nil, "an unacknowledged ticket keeps its buffers")
	c.post_handshake.send_head = c.post_handshake.send_n
	post_handshake_drop_head(&c.post_handshake)
	post_handshake_settle(c)
	testing.expect(t, c.post_handshake.buffers == nil, "an acknowledged ticket gives its buffers back")
	testing.expect_value(t, c.post_handshake.send_base, u64(len(ticket)))
	testing.expect_value(t, pool.spares, 1)
	block, taken := budget.block_take(&pool)
	testing.expect_value(t, taken, nil)
	testing.expect(t, post_handshake_buffers_zero(cast(^Post_Handshake_Buffers)block), "given back wiped")
	budget.block_give(&pool, block)
}

@(test)
post_handshake_data_from_a_client_is_refused_before_it_is_held :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	defer post_handshake_clear(c)
	c.initialized = true
	c.role = .Server
	testing.expect_value(t, post_handshake_received(c, 100, []u8{4, 0}), Connection_Error.Handshake)
	testing.expect(t, c.post_handshake.buffers == nil, "nothing is held for a client's message")
	c.role = .Client
	testing.expect_value(t, post_handshake_received(c, 4, []u8{9}), Connection_Error.None)
	testing.expect(t, c.post_handshake.buffers != nil, "a client holds a ticket's bytes")
	post_handshake_settle(c)
	testing.expect(t, c.post_handshake.buffers != nil, "bytes not yet read keep the buffers")
	testing.expect_value(t, post_handshake_received(c, 0, []u8{4, 0, 0, 1}), Connection_Error.None)
	testing.expect_value(t, consume_post_handshake(c, 5), Connection_Error.None)
	post_handshake_settle(c)
	testing.expect(t, c.post_handshake.buffers == nil, "a read ticket gives the buffers back")
	testing.expect_value(t, c.post_handshake.receive_base, u64(5))
}

@(test)
post_handshake_data_past_the_cap_exceeds_the_crypto_buffer :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	defer post_handshake_clear(c)
	c.initialized = true
	c.role = .Client
	testing.expect_value(t, post_handshake_received(c, POST_HANDSHAKE_CAP - 1, []u8{1}), Connection_Error.None)
	testing.expect_value(t, post_handshake_received(c, POST_HANDSHAKE_CAP, []u8{1}), Connection_Error.Capacity)
	c.role = .Server
	testing.expect_value(t, post_handshake_received(c, POST_HANDSHAKE_CAP, []u8{1}), Connection_Error.Capacity)
}
