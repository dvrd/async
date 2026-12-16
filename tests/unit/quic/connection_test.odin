package quic

import "core:log"
import "core:math/bits"
import "core:math/rand"
import "core:mem"
import "core:net"
import "core:testing"

// A stream of the peer past the advertised MAX_STREAMS closes the connection
// with STREAM_LIMIT_ERROR (0x04), not FLOW_CONTROL_ERROR (RFC 9000 section
// 4.6), whether it comes as STREAM or RESET_STREAM.
@(test)
stream_limit_violation_closes_with_stream_limit_error :: proc(t: ^testing.T) {
	for reset in ([2]bool{false, true}) {
		c: Connection
		cid_fixture(&c)
		c.recv_streams = {2, 2}
		// The fixture is a client: the server's bidirectional streams are 1, 5,
		// 9, ...; 9 is the third, past the limit of two.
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
	// STOP_SENDING and MAX_STREAM_DATA name this endpoint's sending side: on
	// a unidirectional stream of the peer they are a state error, not a limit.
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

// MAX_STREAM_DATA for a bidirectional stream of the peer not seen yet opens
// it exactly as a STREAM frame would (RFC 9000 section 19.10): every lower
// stream of its kind with it, within the advertised limit, and once closed it
// stays closed.
@(test)
max_stream_data_opens_a_peer_stream_as_stream_would :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	// The fixture is a client: the server's bidirectional streams are 1, 5, 9.
	p: Parsed
	p.credit_n = 1
	p.credits[0] = {id = 1, value = 100}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect_value(t, c.opened[1], u64(1))
	p.credits[0] = {id = 5, value = 200}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect_value(t, c.opened[1], u64(2))
	records := 0
	for b in c.bufs {
		if b.used {
			records += 1
		}
	}
	testing.expect_value(t, records, 2)
	// A STREAM frame for 5 now finds the record the credit opened.
	buf, closed, err := peer_record(c, 5)
	testing.expect(t, buf != nil && !closed && err == .None)
	testing.expect_value(t, buf.send_limit, u64(200))
	records = 0
	for b in c.bufs {
		if b.used {
			records += 1
		}
	}
	testing.expect_value(t, records, 2)
	// Released, the stream is closed: a late frame for it opens nothing.
	release_record(c, buf)
	testing.expect(t, stream_closed(c, 5))
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, find_buf(c, 5) == nil)
	// Credit past the limit is STREAM_LIMIT_ERROR, and opens nothing.
	p.credits[0] = {id = 9, value = 100}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.Flow_Control)
	testing.expect_value(t, c.fail_code, u64(0x4))
	testing.expect(t, find_buf(c, 9) == nil)

	// A unidirectional stream of the peer has no sending part here.
	uni := new(Connection)
	defer free(uni)
	cid_fixture(uni)
	uni.recv_streams = {2, 2}
	p.credits[0] = {id = 3, value = 100}
	testing.expect_value(t, apply_parsed(uni, .One_RTT, &p), Connection_Error.Protocol)
	testing.expect_value(t, uni.fail_code, u64(0x5))
	testing.expect(t, find_buf(uni, 3) == nil)
}

// STOP_SENDING for a bidirectional stream of the peer not seen yet opens it
// and resets its sending part (RFC 9000 sections 3.2 and 19.5). For a stream
// with no sending part here, or one of this endpoint's not opened yet, it is
// STREAM_STATE_ERROR.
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
		{3, 0x5}, // the peer's unidirectional stream: receive-only here
		{0, 0x5}, // this endpoint's bidirectional stream, not opened
		{9, 0x4}, // past the limit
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

// STOP_SENDING for a stream whose sending part is fully acknowledged ("Data
// Recvd", a terminal state, RFC 9000 section 3.1) is noted and nothing more:
// no RESET_STREAM is owed from that state (section 3.5), and a stream the
// application saw complete does not become a reset one. A FIN not yet
// acknowledged ("Data Sent") is still reset.
@(test)
stop_sending_after_a_fully_acknowledged_fin_resets_nothing :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	// The fixture is a client: 0 is its first bidirectional stream.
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
	// Sent and not yet acknowledged: reset with the frame's code.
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

// RESET_STREAM for a unidirectional stream this endpoint opened, which has no
// receive side, is STREAM_STATE_ERROR (RFC 9000 section 19.4).
@(test)
reset_stream_on_a_send_only_stream_is_a_state_error :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.recv_streams = {2, 2}
	// The fixture is a client: 2 is its first unidirectional stream.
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

// HANDSHAKE_DONE from a client is a PROTOCOL_VIOLATION that closes the
// connection (RFC 9000 section 19.20).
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

// NEW_TOKEN, HANDSHAKE_DONE and an application CONNECTION_CLOSE (0x1d) belong
// to 1-RTT packets alone (RFC 9000 section 12.4, Table 3); in an Initial or
// Handshake packet each is a PROTOCOL_VIOLATION (section 12.5), as the stream
// and flow-control frames already were. A transport close (0x1c) and CRYPTO,
// ACK, PING and PADDING are permitted at every level.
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
	testing.expect_value(t, c.path_response_n, 2)
	testing.expect(t, c.path_response_pending)
	testing.expect_value(t, c.path_response_queue[0], first)
	testing.expect_value(t, c.path_response_queue[1], second)
	for token in c.path_response_queue[:c.path_response_n] {
		testing.expect(t, token != third)
	}
	got_first, ok_first := path_response_pop(&c.path_response_queue, &c.path_response_n)
	got_second, ok_second := path_response_pop(&c.path_response_queue, &c.path_response_n)
	testing.expect(t, ok_first && ok_second)
	testing.expect_value(t, got_first, first)
	testing.expect_value(t, got_second, second)
	testing.expect_value(t, c.path_response_n, 0)
	c.path_response_pending = c.path_response_n > 0
	testing.expect(t, !c.path_response_pending)

	full: [PATH_RESPONSE_SLOTS][8]u8
	n := 0
	for i in 0 ..< PATH_RESPONSE_SLOTS {
		token := [8]u8{0 = u8(i)}
		testing.expect(t, path_response_push(&full, &n, token))
	}
	extra := [8]u8{0 = 0xff}
	testing.expect(t, !path_response_push(&full, &n, extra))
	testing.expect_value(t, n, PATH_RESPONSE_SLOTS)
}

// A server that receives NEW_TOKEN closes with PROTOCOL_VIOLATION (RFC 9000
// section 19.7); a client takes it.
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

// Bytes past the stream credit this endpoint granted are a flow control
// violation; bytes within it that the window or pool cannot hold now are
// only dropped.
@(test)
stream_fits_recv_reports_bytes_past_the_granted_credit :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	c.recv_streams = {4, 4}
	c.model.max_stream_data_recv = 100
	data: [CONNECTION_STREAM_BYTES + 1]u8
	need := 0
	fits, beyond := stream_fits_recv(c, {id = 1, data = data[:100]}, &need)
	testing.expect(t, fits && !beyond)
	need = 0
	fits, beyond = stream_fits_recv(c, {id = 1, data = data[:101]}, &need)
	testing.expect(t, !fits && beyond)
	// A record whose reads raised the credit to 150 from recv_base 50.
	buf, _, _ := peer_record(c, 1)
	buf.recv_base = 50
	buf.recv_credit = 150
	need = 0
	fits, beyond = stream_fits_recv(c, {id = 1, offset = 50, data = data[:100]}, &need)
	testing.expect(t, fits && !beyond)
	need = 0
	fits, beyond = stream_fits_recv(c, {id = 1, offset = 50, data = data[:101]}, &need)
	testing.expect(t, !fits && beyond)
	// Within a larger credit, past the receive window: dropped, not an error.
	c.model.max_stream_data_recv = 1000
	buf.recv_credit = 1000
	need = 0
	fits, beyond = stream_fits_recv(c, {id = 1, offset = 50, data = data[:]}, &need)
	testing.expect(t, !fits && !beyond)
	// Already delivered bytes are a harmless retransmission.
	need = 0
	fits, beyond = stream_fits_recv(c, {id = 1, data = data[:50]}, &need)
	testing.expect(t, fits && !beyond)
}

// HTTP/3 lets the peer hold 16 streams of each kind open at once and opens
// three unidirectional streams of its own: the record table holds them all.
@(test)
stream_table_holds_the_streams_http3_allows :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.role = .Server
	c.recv_streams = {16, 16}
	for id in ([?]u64{3, 7, 11}) {
		_, e := open_local(c, id)
		testing.expect_value(t, e, Connection_Error.None)
	}
	// The client's 16th bidirectional and unidirectional streams open all below them.
	for id in ([?]u64{15 * 4, 15 * 4 + 2}) {
		_, closed, e := peer_record(c, id)
		testing.expect_value(t, e, Connection_Error.None)
		testing.expect(t, !closed)
	}
	testing.expect_value(t, free_records(c), CONNECTION_STREAMS - 35)
}

// A packet carrying post-handshake CRYPTO bytes that recovery declared lost
// sends its bytes again, without waiting for a PTO (RFC 9000 section 13.3),
// whether the ACK named it lost or a sweep finds the model no longer holds it.
@(test)
post_handshake_bytes_of_a_lost_packet_are_sent_again :: proc(t: ^testing.T) {
	for named in ([2]bool{true, false}) {
		c := new(Connection)
		defer free(c)
		c.initialized = true
		c.model.packets[int(Space.Application)] = c.app_pkts[:]
		bytes := [?]u8{1, 2, 3, 4, 5, 6, 7, 8, 9}
		testing.expect_value(t, queue_post_handshake(c, bytes[:]), .None)
		c.post_handshake.send_off = 9

		for pn, i in ([3]u64{7, 8, 9}) {
			testing.expect(t, post_handshake_room(&c.post_handshake))
			post_handshake_add(&c.post_handshake, {active = true, pn = pn, offset = 3 * u64(i), n = 3})
		}

		c.app_pkts[0] = {active = true, number = 7, stream_slot = -1}
		c.app_pkts[1] = {active = true, number = 9, stream_slot = -1}
		order_injected(&c.model, int(Space.Application))
		// Packet 8 is gone from recovery and was not acknowledged: lost.
		if named {
			post_handshake_lost(c, []u64{8})
		} else {
			post_handshake_sync(c)
		}

		testing.expect_value(t, c.post_handshake.send_off, 3)
		testing.expect(t, !c.post_handshake.packets[1].active)
		testing.expect(t, c.post_handshake.packets[0].active && c.post_handshake.packets[2].active)
		// Nothing more is lost: the position stays.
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

// RFC 9001 section 6.6: a connection starts a key update before it seals
// AES-GCM's confidentiality limit of packets under one key, and closes with
// AEAD_LIMIT_REACHED if it cannot.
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
	// The update is not confirmed yet, so the key cannot change again; at the
	// limit the connection closes.
	c.aead_sealed = AEAD_CONFIDENTIALITY_LIMIT - 3
	aead_packet_sealed(c)
	testing.expect_value(t, c.phase, Connection_Phase.Established)
	aead_packet_sealed(c)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, AEAD_LIMIT_REACHED)

	// ChaCha20-Poly1305 has no practical confidentiality limit.
	chacha := new(Connection)
	defer free(chacha)
	aead_fixture(t, chacha, .ChaCha20_Poly1305)
	chacha.aead_sealed = AEAD_CONFIDENTIALITY_LIMIT
	aead_packet_sealed(chacha)
	testing.expect_value(t, chacha.phase, Connection_Phase.Established)
	testing.expect_value(t, chacha.hs.one_rtt_write.phase, u8(0))
}

// RFC 9001 section 6.6: packets that fail authentication, across every key,
// close the connection with AEAD_LIMIT_REACHED at the integrity limit.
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

// QUIC carries one TLS message after the handshake, a server's
// NewSessionTicket. A KeyUpdate or CertificateRequest from the server, or
// anything from a client, is refused as it arrives, whether or not anything
// reads the buffer, and closes with unexpected_message (0x010a, RFC 9001
// sections 4.4 and 6).
@(test)
post_handshake_message_other_than_a_ticket_is_unexpected :: proc(t: ^testing.T) {
	ticket := [?]u8{4, 0, 0, 2, 7, 7}
	key_update := [?]u8{24, 0, 0, 1, 0}
	certificate_request := [?]u8{13, 0, 0, 0}
	for role in Role {
		c := new(Connection)
		defer free(c)
		c.initialized = true
		c.role = role
		want := Connection_Error.None if role == .Client else .Handshake
		testing.expect_value(t, post_handshake_received(c, 0, ticket[:]), want)
	}
	for message in ([2][]u8{key_update[:], certificate_request[:]}) {
		c := new(Connection)
		defer free(c)
		c.initialized = true
		c.role = .Client
		// The first message is a ticket; the one after it is checked although
		// nothing consumed the ticket, and although it arrives first.
		testing.expect_value(t, post_handshake_received(c, u64(len(ticket)), message), Connection_Error.None)
		testing.expect_value(t, post_handshake_received(c, 0, ticket[:]), Connection_Error.Handshake)
	}
	// Through apply_parsed the refusal is unexpected_message.
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	p: Parsed
	p.crypto_n = 1
	p.cryptos[0] = {0, key_update[:]}
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.Handshake)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0x10a))
}

// A message whose four-byte header has not wholly arrived is held back from
// peek_post_handshake, so a consumer cannot take part of a header before
// post_handshake_check has read its type and length. Were it consumed, the
// check would lose its place and never look at the messages after it.
@(test)
post_handshake_peek_withholds_a_partial_header :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.initialized = true
	c.role = .Client
	ticket := [?]u8{4, 0, 0, 1, 0}
	testing.expect_value(t, post_handshake_received(c, 0, ticket[:]), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 5)
	// The next message's type byte alone: present, but not offered.
	testing.expect_value(t, post_handshake_received(c, 5, []u8{4}), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 5)
	testing.expect_value(t, consume_post_handshake(c, 6), Connection_Error.Invalid)
	testing.expect_value(t, consume_post_handshake(c, 5), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	// The rest of its header arrives: the message is whole and offered.
	testing.expect_value(t, post_handshake_received(c, 6, []u8{0, 0, 1, 0}), Connection_Error.None)
	testing.expect_value(t, len(peek_post_handshake(c)), 5)
	testing.expect_value(t, consume_post_handshake(c, 5), Connection_Error.None)
	// The message after it is still checked: a KeyUpdate is refused.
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
	// Two bytes of the next header: present and type-checked, but withheld
	// from peek until the header is whole.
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

// Bytes already in the receive window, as receive_stream left them. The
// recovery model has no stream slot: a close drops those, and release then fails.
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

	// A live connection still reports the accounting failure and keeps the bytes.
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

	// After the peer's close the same bytes are delivered, with no window update.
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

// The field counts microseconds scaled by the exponent: 8 us units at the
// default 3. Out-of-range input stays bounded instead of overflowing.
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

// The ACK Delay of a Handshake-space ACK adjusts its RTT sample like a 1-RTT
// one; only the Initial space's is ignored (RFC 9002 section 5.3).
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
	// State after receiving 100 then 40: recv_base 40, bits 0 and 60 set.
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

// STREAM_DATA_BLOCKED names a stream whose receiving part is here. For a
// stream this endpoint only sends on, or one of its own not opened yet, it is
// STREAM_STATE_ERROR (RFC 9000 section 19.13); past the advertised limit it
// is STREAM_LIMIT_ERROR (section 4.6). For a stream of the peer not seen yet
// it opens the stream as STREAM would (section 3.2).
@(test)
stream_data_blocked_on_a_send_only_stream_is_a_state_error :: proc(t: ^testing.T) {
	cases := [?]struct {
		id:   u64,
		open: bool,
		code: u64,
	}{
		{2, true, 0x5}, // the client's own unidirectional stream: send-only here
		{6, false, 0x5}, // the same kind, not opened
		{0, false, 0x5}, // the client's own bidirectional stream, not opened
		{9, false, 0x4}, // past the limit of two bidirectional streams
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
	p.data_blocked[0] = 5 // the server's second bidirectional stream
	p.data_blocked[1] = 3 // and its first unidirectional one
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
	testing.expect_value(t, c.opened[1], u64(2))
	testing.expect_value(t, c.opened[3], u64(1))
	testing.expect(t, find_buf(c, 1) != nil && find_buf(c, 5) != nil && find_buf(c, 3) != nil)
	// The client's own open bidirectional stream has a receiving part.
	_, oe := open_local(c, 0)
	testing.expect_value(t, oe, Connection_Error.None)
	p.data_blocked_n = 1
	p.data_blocked[0] = 0
	testing.expect_value(t, apply_parsed(c, .One_RTT, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed)
}

// RFC 9000 section 4.1: "A sender MUST ignore any MAX_STREAM_DATA or MAX_DATA
// frames that do not increase flow control limits", and section 19.11 does
// the same for MAX_STREAMS. A lower value changes nothing and is no error.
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
	// A larger value still raises each limit.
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

// RFC 9000 section 10.2: the closing and draining states "SHOULD persist for
// at least three times the current PTO interval". After the handshake the
// PTO includes the peer's max_ack_delay.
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

// used_records names every claimed record once, whatever order records are
// claimed and released in, and free_records counts the rest.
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
	testing.expect_value(t, free_records(c), CONNECTION_STREAMS - 8)

	seen: [CONNECTION_STREAMS]bool
	for slot in used_records(c) {
		b := c.bufs[slot]
		testing.expect(t, b.used && !seen[slot], "a used record, once")
		testing.expect(t, b.id != 0 && b.id != 20 && b.id != 36, "not a released one")
		seen[slot] = true
	}

	testing.expect_value(t, len(used_records(c)), 8)
}

// reap looks only at the records marked since it last ran: a record done on
// both sides is released once marked, and one not yet done is passed over and
// may be marked again when it is. (A test build asserts that no record left
// unmarked was ready.)
@(test)
reap_releases_the_marked_records_that_are_done :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)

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
	testing.expect_value(t, c.reap_count, 2)
	reap(c)
	testing.expect(t, find_buf(c, 8) == nil, "the done record is released")
	testing.expect(t, find_buf(c, 12) != nil, "the open one stays")
	testing.expect_value(t, len(used_records(c)), 99)
	testing.expect_value(t, c.reap_count, 0)

	open.fin_acked = true
	open.recv_fin = true
	open.fin_read = true
	reap_mark(c, open)
	reap(c)
	testing.expect(t, find_buf(c, 12) == nil, "marked again once done, released")
}

// pacer_wake lets the held packet go once the pacer's timer is due: the
// timer disarms whether or not the pump that follows sends (a congestion
// window that is full holds it then, and its own timers take over).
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

// A thread's scratch gives each taker its own buffer of the largest
// datagram, taken from the heap only when that many are held at once, and
// the same one again once it is given back; released, it holds none.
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

// After connection_release_crypto the handshake's CRYPTO storage is the
// caller's: a peer that retransmits Handshake CRYPTO the handshake already
// took (its Finished, until it sees HANDSHAKE_DONE) has the octets dropped,
// its packet still processed. Before, the released reassembly refused them
// and the connection failed with "crypto". A reassembly discarded by an
// error still fails the connection.
@(test)
handshake_crypto_after_release_is_dropped :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	connection_release_crypto(c)
	finished := [4]u8{0x14, 0, 0, 0}
	p: Parsed
	p.crypto_n = 1
	p.cryptos[0] = {off = 0, data = finished[:]}
	testing.expect_value(t, apply_parsed(c, .Handshake, &p), Connection_Error.None)
	testing.expect(t, c.phase != .Failed, c.reason)

	broken := new(Connection)
	defer free(broken)
	cid_fixture(broken)
	broken.hs.crypto[int(Encryption_Level.Handshake)].discarded = true
	testing.expect_value(t, apply_parsed(broken, .Handshake, &p), Connection_Error.Handshake)
	testing.expect_value(t, broken.reason, "crypto")
}

// A stateless reset ends the connection with its journal: the entries and
// their order are gone, so nothing an ACK could name is left.
@(test)
reset_terminal_clears_the_journal_and_its_order :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)

	for pn in 10 ..< u64(13) {
		testing.expect(t, record_tx(c, {pn = pn, done = true}))
	}

	reset_terminal(c)
	testing.expect(t, c.stateless_reset)
	testing.expect(t, c.tx_used == 0 && c.tx_end == 0 && len(journal(c)) == 0)
	testing.expect(t, c.tx_order_lo == 0 && c.tx_order_n == 0)
	// A number below the ones recorded before is in order again.
	testing.expect(t, record_tx(c, {pn = 0, done = true}))
	testing.expect(t, c.tx_order_n == 1 && journal_order_live(c, 0))
}

// The STREAM frames packet i of ack_work_fixture carries: the first
// ACK_WORK_FULL_PACKETS as many as a packet may (8), the next as many four,
// the others two: 256 journal entries in all, the whole journal.
ACK_WORK_FULL_PACKETS :: 16

ack_work_fixture_frames :: proc(i: int) -> int {
	if i < ACK_WORK_FULL_PACKETS {
		return PACKET_STREAM_FRAMES
	}

	return 4 if i < 2 * ACK_WORK_FULL_PACKETS else 2
}

#assert(PACKET_STREAM_FRAMES == 8 && CONNECTION_PACKETS == 64 && TX_FRAMES == 256)

// A connection whose tables of sent 1-RTT packets are full: CONNECTION_PACKETS
// packets in the recovery model, numbered three apart, packet i carrying the
// whole of stream 4i in ack_work_fixture_frames(i) STREAM frames, the last
// with FIN, and CRYPTO byte i, and the first ones a connection ID control
// frame. The caller releases the stream pool.
ack_work_fixture :: proc(t: ^testing.T, c: ^Connection) {
	testing.expect_value(
		t,
		recovery_init(
			&c.model,
			.Server,
			[]u8{1},
			[]u8{2},
			c.initial_pkts[:],
			c.handshake_pkts[:],
			c.app_pkts[:],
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

// The steps a journal entry of ack_work_fixture, a STREAM frame of up to 128 octets,
// takes when acknowledged or lost: the walk, two lookups of its stream of up
// to two probes, a segment and up to two words of its bits, and the
// frontier check or a block given back.
ACK_WORK_ENTRY_STEPS :: 8

// The most steps take_ack takes for an ACK of ranges ranges over the
// ack_work_fixture tables that acknowledges or shows lost packets packets,
// lost of them lost, with their journal entries and one CRYPTO byte each.
ack_work_bound :: proc(ranges, packets, lost: int) -> int {
	search :: ack_work_search
	// A search per range: the model's order for ECN and for recovery, the
	// post-handshake entries and the journal's order.
	bound := ranges * (3 * search(K_MAX_PACKETS_PER_SPACE) + search(TX_ORDER))
	// A search of the ranges per connection ID entry and the path MTU probe.
	bound += (CID_SLOTS + CID_CONTROL_SLOTS + 1) * search(ranges)
	// A search for where the acknowledged packets start in the model's
	// order, and per lost packet in the journal and the post-handshake
	// entries.
	bound += search(K_MAX_PACKETS_PER_SPACE)
	bound += lost * (search(TX_ORDER) + search(CONNECTION_PACKETS))
	// A step per packet of the model: walked for ECN and for recovery, for
	// acked_after three times, twice more for the acknowledged, for loss,
	// for persistent congestion, and to take the retired ones out of the
	// order after the ACK and after the loss.
	bound += 11 * K_MAX_PACKETS_PER_SPACE
	// The post-handshake entries walked and trimmed twice, and each CRYPTO
	// byte marked and passed.
	bound += 3 * CONNECTION_PACKETS + 2 * packets
	// The journal entries acknowledged or lost.
	bound += min(packets * PACKET_STREAM_FRAMES, TX_FRAMES) * ACK_WORK_ENTRY_STEPS
	return bound
}

// The peer chooses an ACK's ranges. However it splits them, taking an ACK
// costs a search per range and a step per packet or entry it acknowledges or
// shows lost, in every table that holds sent packets, and takes no memory:
// here an ACK of the largest number of ranges, every other one acknowledging
// one of the packets and the others none, over full tables; the packets
// between are declared lost.
@(test)
ack_work_is_bounded_under_fragmented_ranges :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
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
	// The odd packets acknowledged, the even ones lost (three numbers below
	// the largest acknowledged, 189).
	testing.expect_value(t, c.model.live_packets, 0)
	testing.expect_value(t, c.tx_used, 0)

	for sent in c.post_handshake.packets {
		testing.expect(t, !sent.active)
	}

	// CRYPTO byte 0 was lost: nothing is dropped, and it is sent again from
	// there; the odd bytes are acknowledged.
	testing.expect_value(t, c.post_handshake.send_base, u64(0))
	testing.expect_value(t, c.post_handshake.send_head, 0)
	testing.expect_value(t, c.post_handshake.send_off, 0)

	for i in 0 ..< CONNECTION_PACKETS {
		testing.expect_value(t, c.post_handshake.acked[i], i % 2 == 1)
		b := find_buf(c, 4 * u64(i))

		if i % 2 == 1 {
			// Its stream wholly acknowledged, FIN with it.
			testing.expect(t, b.fin_acked && !b.fin_retry && !b.retry_pending)
			testing.expect_value(t, b.n, 0)
			testing.expect_value(t, b.send_base, u64(CONNECTION_STREAM_BYTES))
		} else {
			// Its stream to be sent again, every byte and the FIN.
			testing.expect(t, !b.fin_acked && b.fin_retry && b.retry_pending)
			testing.expect_value(t, b.n, CONNECTION_STREAM_BYTES)
			n := win_count(c, b, .Send, .Retry, 0, CONNECTION_STREAM_BYTES)
			testing.expect_value(t, n, CONNECTION_STREAM_BYTES)
		}
	}
}

// An ACK of one range costs a search per table and a step per packet the
// range holds, however full the tables, plus the model's look at its
// packets for loss: here ten packets over full tables, nothing lost.
@(test)
ack_work_of_one_range_walks_only_its_packets :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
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
	// The ten streams acknowledged, FIN with them, and their CRYPTO bytes.
	for i in 0 ..< CONNECTION_PACKETS {
		b := find_buf(c, 4 * u64(i))
		testing.expect_value(t, b.fin_acked, i < 10)
		testing.expect_value(t, b.n, 0 if i < 10 else CONNECTION_STREAM_BYTES)
		testing.expect(t, !b.retry_pending && !b.fin_retry)
	}

	testing.expect_value(t, c.post_handshake.send_head, 10)
	testing.expect_value(t, c.post_handshake.send_off, CONNECTION_PACKETS)
	search :: ack_work_search
	// A search per table, of the ranges per connection ID entry and the path
	// MTU probe, and of where the acknowledged packets start in the model.
	searches := 4 * search(K_MAX_PACKETS_PER_SPACE) + search(TX_ORDER)
	searches += CID_SLOTS + CID_CONTROL_SLOTS + 1
	// Each acknowledged packet: walked for ECN and recovery, in acked_after,
	// twice more in recovery, its post-handshake entry walked and trimmed,
	// its CRYPTO byte marked and passed, and its journal entries.
	steps := 10 * (9 + PACKET_STREAM_FRAMES * ACK_WORK_ENTRY_STEPS)
	// The order after them compacted, and the look for loss, which stops at
	// the first packet above the largest acknowledged.
	bound := searches + steps + K_MAX_PACKETS_PER_SPACE + 1
	testing.expectf(t, ack_steps <= bound, "%d steps, bound %d", ack_steps, bound)
}

// An ACK of the first post-handshake bytes leaves the bytes still in flight
// where they are: the acknowledged ones are dropped once all are, or when a
// queue needs their room.
@(test)
post_handshake_acknowledged_bytes_move_only_when_needed :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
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
	// Room for all but the bytes in flight: the acknowledged ones go.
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
	// The rest of the first bytes acknowledged: the head grows, and the bytes
	// queued after stay where they are.
	ack = {ack = true}
	ack_range_add(&ack, 8, 8)
	post_handshake_ack(c, &ack)
	testing.expect_value(t, state.send_head, 3)
	testing.expect_value(t, state.send_n, POST_HANDSHAKE_CAP)
}

// A connection holding the 1-RTT packets numbered pns, sent in that order
// with ECT(0), and ECN on; the next packet is numbered next.
ack_drop_fixture :: proc(t: ^testing.T, c: ^Connection, pns: []u64, next: u64) {
	testing.expect_value(
		t,
		recovery_init(
			&c.model,
			.Server,
			[]u8{1},
			[]u8{2},
			c.initial_pkts[:],
			c.handshake_pkts[:],
			c.app_pkts[:],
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

// Writes an ACK frame of ranges, descending {smallest, largest} runs, with
// ECN counts when ecn is set.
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

// Appends ACK_RANGES one-range frames of pn, which use up the ranges a
// packet may place among the kept ones.
ack_frames_spend_placements :: proc(dst: []u8, at: int, pn: u64) -> int {
	at := at

	for _ in 0 ..< ACK_RANGES {
		at = ack_frame_put(dst, at, [][2]u64{{pn, pn}})
	}

	return at
}

// Parses a packet's frames as ingest does, against the 1-RTT packets held.
ack_parse :: proc(c: ^Connection, payload: []u8) -> (Parsed, bool) {
	return parse_frames(payload, &c.model, int(Space.Application))
}

// What follows an ACK: the loss timer fires if it is armed, and the peer's
// next ACK acknowledges next alone. Returns how many packets either
// declared lost.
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
	// The new packet acknowledged; anything else that left was lost.
	lost_n += live - c.model.live_packets
	return lost_n
}

// A packet's ACK frames acknowledge 2, 5, 8, 11 and 20, then, past the runs
// a packet may place, 17: every one of them is acknowledged, so neither the
// loss timer nor the peer's next ACK declares any lost, and the congestion
// window stays.
@(test)
ack_of_a_middle_range_past_the_placements_loses_nothing :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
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

// A single ACK frame of 70 runs, the five highest above any packet sent:
// every held packet it acknowledges is taken, so nothing is declared lost
// then or later.
@(test)
ack_frame_of_more_ranges_than_kept_loses_nothing :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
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
	// Too soon after the sends for the time threshold.
	testing.expect_value(t, take_ack(c, 2000, .One_RTT, .Application, &parsed), Connection_Error.None)
	testing.expect_value(t, c.model.live_packets, 0)
	testing.expect_value(t, ack_later_events(t, c, 2000, 140), 0)
	testing.expect(t, !c.model.in_recovery)
	testing.expect_value(t, c.model.congestion_window, window)
}

// However many runs a packet's earlier ACK frames placed, a later frame
// whose largest is above them all keeps its run on top, so the largest
// acknowledged and the ACK Delay come from the frame that supplies it.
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

// A packet of many ACK frames acknowledges 0 to 8, 10 and 12 of packets 0 to
// 12, the peer having missed 9 and 11: all of them are taken, so only 9 is
// lost, nothing more later, and ECN stays validated through the next ACK.
@(test)
ecn_stays_validated_after_an_ack_of_many_frames :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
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
	// 9 lost by the packet threshold, 11 still held.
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

// The steps the parse of a datagram's ACK frames may take per octet,
// against the packets held, counting every step ack_range_add takes. From
// the code, per run:
// - a step on entry (ack_range_add);
// - for a frame's first run only, whether an old highest run holds a
//   packet (ack_run_holds, a search of the order: S = log2(64) + 1 = 7
//   probes) and the binary search of the order (ack_run_held, S); for a
//   further run, the galloping search instead, at most S probes down and
//   S - 1 between the last two: 13;
// - a search of the kept runs (log2(ACK_RANGES) + 1 = 7);
// - merging: a step for each kept run merged. A merge of k kept runs takes
//   k steps and removes k - 1 of them: each removed run is paid for by the
//   run that added it, and the step left over by the merging run, so two a
//   run;
// - the moves: an insertion among the kept runs, or the compaction after a
//   merge, moves at most ACK_RANGES - 1 = 64 runs, once a run.
// So a frame's first run costs at most 1 + 7 + 7 + 7 + 2 + 64 = 88 steps
// and a further run 1 + 13 + 7 + 2 + 64 = 87. A frame is at least five
// octets (type, Largest Acknowledged, ACK Delay, ACK Range Count, First ACK
// Range) and a further run at least two (Gap, ACK Range Length): 88 / 5 is
// under 18 and 87 / 2 under 44 an octet.
ACK_WORK_PER_OCTET :: 44

// The steps the whole ACK path may take for a datagram of octets octets:
// the parse, and take_ack, which does what ack_work_bound bounds for
// ACK_RANGES runs, however long the datagram.
ack_work_octet_bound :: proc(octets: int) -> int {
	take := ack_work_bound(ACK_RANGES, CONNECTION_PACKETS, CONNECTION_PACKETS)

	return ACK_WORK_PER_OCTET * octets + take
}

// The steps a datagram of ACK frames takes, parsed against the packets held
// and taken, as ingest does, and those of the parse alone.
ack_work_of :: proc(t: ^testing.T, c: ^Connection, datagram: []u8) -> (steps, parse: int) {
	ack_steps = 0
	parsed, ok := parse_frames(datagram, &c.model, int(Space.Application))
	testing.expect(t, ok && parsed.ack)
	parse = ack_steps
	e := take_ack(c, 2000, .One_RTT, .Application, &parsed)
	testing.expect(t, e == .None)

	return ack_steps, parse
}

// The largest number the ACK frames of ack_work_per_octet_is_bounded name:
// its packets are numbered below, and the next sent above.
ACK_WORK_TOP :: u64(16000)

Ack_Fuzz :: enum {
	// Random runs below the packets held and a little above.
	Easy,
	// Largest Acknowledged rising frame after frame: a new highest each.
	Rising,
	// Runs with gaps of up to 63 over dense packets held: long gallops.
	Gaps,
	// Runs wide enough to merge across kept runs.
	Merging,
	// One-run frames in the middle of the packets held.
	Middle,
	// A first frame of one run per packet held, as far as the gaps between
	// runs allow, then a new highest and a run from near the top of the
	// packets held up to it, over and over: each moves the dozens of kept
	// runs below.
	Cycles,
}

// Fills dst with ACK frames of the kind given, as far as whole frames go,
// over the packets held, numbered ascending. Returns the length.
ack_fuzz_frames :: proc(dst: []u8, kind: Ack_Fuzz, held: []u64) -> int {
	held_top := held[len(held) - 1]
	at := 0
	rising := held_top + 1
	pick :: proc(n: u64) -> u64 {
		return u64(rand.int_max(int(n) + 1))
	}

	// Chosen for the whole datagram, so that some datagrams are only the
	// costliest cycles: each merge in the next frame, without ACK Delay or
	// ECN counts to lengthen it.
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

			// The merge in the same frame, below the new highest, or in the
			// next.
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

// Writes into dst, if it fits, an ACK frame of a run for each packet held
// at least two below the last taken, from the highest down: one kept run
// each. Returns the length, 0 if it does not fit.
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

// Whatever the frames, the parse takes at most ACK_WORK_PER_OCTET steps per
// octet and the whole ACK path that and take_ack's bound: for the shapes
// that once looked worst, each filling the largest datagram, and for
// adversarial and easy random frames against random packets held.
@(test)
ack_work_per_octet_is_bounded :: proc(t: ^testing.T) {
	datagram := make([]u8, K_MAX_DATAGRAM)
	defer delete(datagram)
	worst := 0.0

	measure :: proc(t: ^testing.T, name: string, pns: []u64, datagram: []u8, worst: ^f64) {
		c := new(Connection)
		defer free(c)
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
	// Frames of a run above every packet held and one below them all.
	for &pn, i in pns {
		pn = 100 + u64(i)
	}

	at := 0

	for at + 9 <= len(datagram) {
		at = ack_frame_put(datagram, at, [][2]u64{{199, 199}, {0, 0}})
	}

	measure(t, "{199},{0} frames", pns[:], datagram[:at], &worst)
	// One-run frames landing in the middle of the packets held.
	for &pn, i in pns {
		pn = 10 + u64(i)
	}

	at = 0

	for at + 5 <= len(datagram) {
		at = ack_frame_put(datagram, at, [][2]u64{{41, 41}})
	}

	measure(t, "{41} frames", pns[:], datagram[:at], &worst)
	// One frame of tiny runs, two octets each.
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
	ack_drop_fixture(t, big, pns[:], largest + 1)
	steps, parse := ack_work_of(t, big, datagram[:at])
	log.infof("tiny runs: %d octets, %d steps, %d of them the parse", at, steps, parse)
	testing.expect(t, parse <= ACK_WORK_PER_OCTET * at)
	testing.expect(t, steps <= ack_work_octet_bound(at))
	worst = max(worst, f64(parse) / f64(at))
	// One-run frames between the runs of a first frame.
	for &pn, i in pns {
		pn = 6 + 4 * u64(i)
	}

	at, _ = ack_frames_between_runs(datagram)
	measure(t, "one-run frames between runs", pns[:], datagram[:at], &worst)
	// A first frame of the 64 packets held, 0, 2, ..., 126, then cycles of a
	// new highest h, which moves every kept run down, and a run from 126 up
	// to h, which merges them and moves the rest back.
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
	// The same in one frame: the new highest, then the run that merges the
	// kept runs below it.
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
		// Packets held one apart, two apart (a kept run each in a cycle's
		// first frame) or one to four apart.
		spacing := rand.int_max(3)
		// A full space a quarter of the time: the most kept runs.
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

// new_record takes the lowest free record, as a scan of the records finds it,
// through a random run of claims and releases that fills and thins the table.
@(test)
new_record_takes_the_lowest_free_record :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	seed := u64(0x9e3779b97f4a7c15)
	next_id := u64(0)

	for step in 0 ..< 5_000 {
		seed = seed * 6364136223846793005 + 1442695040888963407
		roll := seed >> 33

		if roll % 3 != 0 && c.used_count < len(c.bufs) {
			expected := -1
			for &b, i in c.bufs {
				if !b.used {
					expected = i
					break
				}
			}
			b := new_record(c, next_id)
			next_id += 4
			if !testing.expectf(t, b == &c.bufs[expected], "step %d: not record %d", step, expected) {
				return
			}
		} else if c.used_count > 0 {
			slot := used_records(c)[int(roll / 3) % c.used_count]
			release_record(c, &c.bufs[slot])
		}
	}
}
