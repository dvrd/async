package http3

import "core:crypto/aes"
import "core:mem"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

@(test)
h3_client_hello_carries_quic_params :: proc(t: ^testing.T) {
	client := new(Client)
	defer free(client)
	client.name = "127.0.0.1"
	client.scid_len = CLIENT_CID

	for i in 0 ..< CLIENT_CID {
		client.scid[i] = u8(i + 1)
	}

	testing.expect(t, client_write_hello(client))
	payload, found := h3_extension(client.hello[:client.hello_len], 57)
	testing.expect(t, found)
	if !found {
		return
	}
	testing.expect(t, string(payload) == string(client.params[:client.params_len]))
	testing.expect(t, !h3_param_id(payload, 0x00))
	testing.expect(t, h3_param_id(payload, 0x0f))
}

@(test)
h3_pool_evicts_fifth :: proc(t: ^testing.T) {
	pool: Pool
	origins := [?]string{"a.invalid", "b.invalid", "c.invalid", "d.invalid"}

	for origin in origins {
		index, reuse := pool_pick(&pool, origin, 443)
		testing.expect(t, !reuse)
		slot := &pool.slots[index]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], origin)
	}

	index, reuse := pool_pick(&pool, "e.invalid", 443)
	testing.expect(t, index == 0 && !reuse && pool.evict == 1)
	kept := new(Client)
	kept.authed = true
	pool.slots[1].client = kept
	again, live := pool_pick(&pool, "b.invalid", 443)
	testing.expect(t, again == 1 && live)
	pool_close(&pool)
}

h3_extension :: proc(hello: []u8, want: int) -> (payload: []u8, ok: bool) {
	if len(hello) < 50 {
		return
	}
	at := 4 + 34
	if at >= len(hello) {
		return
	}
	at += 1 + int(hello[at])
	if at + 2 > len(hello) {
		return
	}
	at += 2 + (int(hello[at]) << 8 | int(hello[at + 1]))
	if at + 1 > len(hello) {
		return
	}
	at += 1 + int(hello[at])
	if at + 2 > len(hello) {
		return
	}
	ext := int(hello[at]) << 8 | int(hello[at + 1])
	at += 2
	end := at + ext
	if end != len(hello) {
		return
	}

	for at + 4 <= end {
		kind := int(hello[at]) << 8 | int(hello[at + 1])
		size := int(hello[at + 2]) << 8 | int(hello[at + 3])
		at += 4
		if at + size > end {
			return
		}
		if kind == want {
			return hello[at:at + size], true
		}
		at += size
	}

	return
}

h3_param_id :: proc(src: []u8, id: u64) -> bool {
	at := 0

	for at < len(src) {
		pid, n, err := varint_decode(src[at:])
		if err != nil {
			return false
		}
		at += n
		length, m, lerr := varint_decode(src[at:])
		if lerr != nil {
			return false
		}
		at += m
		if at + int(length) > len(src) {
			return false
		}
		if pid == id {
			return true
		}
		at += int(length)
	}

	return false
}

// A full pool drains one lane for a new origin and keeps the others serving.
@(test)
h3_pool_drains_one_lane_for_a_new_origin :: proc(t: ^testing.T) {
	pool: Pool
	origins := [?]string{"a.invalid", "b.invalid", "c.invalid", "d.invalid"}
	clients: [4]^Client

	for origin, i in origins {
		index, reuse := pool_pick(&pool, origin, 443)
		testing.expect(t, !reuse)
		slot := &pool.slots[index]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], origin)
		clients[i] = new(Client)
		clients[i].authed = true
		slot.client = clients[i]
	}

	for _ in 0 ..< 3 {
		index, _ := pool_pick(&pool, "e.invalid", 443)
		testing.expect_value(t, index, -1)
	}

	draining := 0

	for c in clients {
		if c.shutdown.local_draining {
			draining += 1
		}
	}

	testing.expect_value(t, draining, 1)

	// A lane that can be reclaimed at once is taken before any is drained.
	clients[2].dead = true
	index, reuse := pool_pick(&pool, "e.invalid", 443)
	testing.expect(t, index == 2 && !reuse)
	pool_close(&pool)
}

// A lane draining past POOL_DRAIN_PATIENCE (counted on the monotonic clock)
// no longer holds the next victim back.
@(test)
pool_drain_patience_is_monotonic :: proc(t: ^testing.T) {
	pool: Pool
	origins := [?]string{"a.invalid", "b.invalid", "c.invalid", "d.invalid"}
	clients: [4]^Client

	for origin, i in origins {
		index, _ := pool_pick(&pool, origin, 443)
		slot := &pool.slots[index]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], origin)
		clients[i] = new(Client)
		clients[i].authed = true
		slot.client = clients[i]
	}

	index, _ := pool_pick(&pool, "e.invalid", 443)
	testing.expect_value(t, index, -1)

	draining := 0
	first: ^Client

	for c in clients {
		if c.shutdown.local_draining {
			draining += 1
			first = c
		}
	}

	testing.expect_value(t, draining, 1)

	if first != nil {
		first.drain_started = time.tick_add(time.tick_now(), -2 * POOL_DRAIN_PATIENCE)
	}

	_, _ = pool_pick(&pool, "e.invalid", 443)
	draining = 0

	for c in clients {
		if c.shutdown.local_draining {
			draining += 1
		}
	}

	testing.expect_value(t, draining, 2)
	pool_close(&pool)
}

// The slot of a retired exchange that failed before its stream ended is
// reused; a discarded stream of the server keeps its slot until it ends.
@(test)
h3_client_reclaims_slots_of_discarded_exchanges :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.want_id = 20

	for id, i in ([]u64{0, 4, 8, 20, 7, 11}) {
		c.streams[i] = {used = true, id = id, discard = true}
	}

	c.streams[1].cancel_pending = true
	c.streams[5].fin = true
	stream := client_stream(c, 24)
	testing.expect(t, stream != nil && stream.id == 24)
	held: [6]bool

	for slot in c.streams {
		for id, i in ([]u64{0, 4, 8, 20, 7, 11}) {
			if slot.used && slot.id == id {
				held[i] = true
			}
		}
	}

	testing.expect_value(t, held, [6]bool{false, true, false, true, true, false})
}

@(test)
h3_client_peer_terminal_detaches_borrowed_tunnels_preserves_metadata :: proc(t: ^testing.T) {
	for complete in ([]bool{false, true}) {
		pool := new(Pool)
		defer free(pool)
		c := new(Client)
		pool.have_allocator = true
		pool.allocator = context.allocator
		pool.slots[0] = {
			used   = true,
			client = c,
		}

		c.response_ready = complete
		c.handshakes = 2
		c.status = 200
		c.body_len = 3
		copy(c.body[:], "abc")
		assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
		tunnel := Client_Connect {
			owner = c,
			ready = true,
			stream = {transport = &c.transport, id = 4},
		}

		c.tunnels[0] = &tunnel
		testing.expect_value(t, client_peer_closed(c), complete)
		testing.expect(t, c.dead && tunnel.owner == nil && tunnel.stream.transport == nil && tunnel.stream.cancelled)
		result := client_result(c)
		testing.expect_value(t, result.error, .None if complete else .Network)
		testing.expect_value(t, result.handshakes, 2)
		testing.expect_value(t, result.status, 200)
		testing.expect_value(t, string(result.body[:result.body_len]), "abc")
		pool_close(pool)
		pool_close(pool)
		testing.expect(t, pool.slots[0].client == nil && tunnel.owner == nil)
	}
}

@(test)
h3_client_buffered_response_requires_FIN_before_peer_terminal_success :: proc(t: ^testing.T) {
	for fin in ([]bool{false, true}) {
		c := new(Client)
		defer free(c)
		assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
		defer qpack_transport_destroy(&c.qpack)
		c.request.method = "GET"
		c.handshakes = 2
		stream := &c.streams[0]
		stream.used = true
		stream.fin = fin
		stream.n = trailer_test_frame(
			c,
			stream.buf[:],
			[]Field{{":status", "200", false}, {"content-length", "3", false}, {"x-owned", "buffered", false}},
			.Response,
		)
		n, e := frame_encode(stream.buf[stream.n:], FRAME_DATA, []u8{'a', 'b', 'c'})
		assert(e == nil)
		stream.n += n
		client_parse_response(c, stream)
		testing.expect_value(t, c.response_ready, fin)
		before := client_result(c)
		testing.expect_value(t, client_peer_closed(c), fin)
		after := client_result(c)
		testing.expect_value(t, after.error, .None if fin else .Network)
		testing.expect_value(t, after.status, before.status)
		testing.expect_value(t, after.body_len, before.body_len)
		testing.expect_value(t, string(after.body[:after.body_len]), "abc")
		testing.expect_value(t, after.header_count, before.header_count)
		testing.expect_value(t, after.handshakes, before.handshakes)
		testing.expect(t, c.dead)
	}
}

@(test)
extended_stream_bounded_buffers_empty_data_halfclose_and_cancel :: proc(t: ^testing.T) {
	transport: quic.Connection
	s := Connect_Stream {
		transport = &transport,
	}

	testing.expect(t, connect_receive(&s, nil))
	buffer: [16]u8
	n, status := connect_read(&s, buffer[:])
	testing.expect(t, n == 0 && status == .Pending)
	payload: [CONNECT_BUFFER]u8
	testing.expect(t, connect_receive(&s, payload[:]))
	testing.expect(t, !connect_receive(&s, []u8{1}))
	s.remote_fin = true
	n, status = connect_read(&s, buffer[:])
	testing.expect(t, n == 16 && status == .None)
	for s.input_n > 0 {_, _ = connect_read(&s, buffer[:])}; _, status = connect_read(&s, buffer[:])
	testing.expect_value(t, status, .End)

	for {
		_, status = connect_write(&s, payload[:])

		if status == .Pending {
			break
		}

		assert(status == .None)
	}

	testing.expect(t, s.output_n <= CONNECT_BUFFER)
	_ = connect_finish(&s)
	_, status = connect_write(&s, []u8{1})
	testing.expect_value(t, status, .End)
	s.cancelled = true
	_, status = connect_read(&s, buffer[:])
	testing.expect_value(t, status, .Cancelled)
}

@(test)
extended_tunnel_large_data_header_is_incremental_and_bounded :: proc(t: ^testing.T) {
	transport: quic.Connection
	s := Connect_Stream {
		transport = &transport,
	}

	bytes: [4105]u8
	bytes[0] = 0
	length := [4]u8{0x80, 0x10, 0, 0}
	copy(bytes[1:], length[:])
	at := 0
	blocked, ok := connect_parse_tunnel(&s, bytes[:2], &at)
	testing.expect(t, ok && !blocked && at == 0)
	blocked, ok = connect_parse_tunnel(&s, bytes[:4101], &at)
	testing.expect(t, ok && !blocked && at == 4101 && s.input_n == 4096 && s.frame_remaining == 1048576 - 4096)
	chunk: [4096]u8
	at = 0
	blocked, ok = connect_parse_tunnel(&s, chunk[:], &at)
	testing.expect(t, ok && !blocked && s.input_n == CONNECT_BUFFER)
	one := [1]u8{1}
	at = 0
	blocked, ok = connect_parse_tunnel(&s, one[:], &at)
	testing.expect(t, ok && blocked && at == 0)
	_, _ = connect_read(&s, one[:])
	blocked, ok = connect_parse_tunnel(&s, one[:], &at)
	testing.expect(t, ok && !blocked && at == 1 && s.input_n == CONNECT_BUFFER)
}

@(test)
connect_stream_status_matches_connect_write :: proc(t: ^testing.T) {
	transport: quic.Connection
	data: [CONNECT_BUFFER + 64]u8

	for queued in ([]int{0, 1, 100, 1024, 4000, 8000, 8170, 8180, 8186, 8187, 8188, CONNECT_BUFFER}) {
		for flushed in ([]int{0, 1, queued / 2, queued}) {
			if flushed > queued {
				continue
			}
			s: Connect_Stream
			s.transport = &transport
			s.output_n = queued
			s.output_at = flushed
			readable, writable, remote_fin, cancelled := connect_stream_status(&s)
			testing.expect(t, readable == 0 && !remote_fin && !cancelled)

			total := 0
			for total < writable {
				n, status := connect_write(&s, data[:writable - total])
				if status != .None || n == 0 {
					break
				}
				total += n
			}
			testing.expectf(t, total == writable, "queued %d flushed %d: wrote %d of %d writable", queued, flushed, total, writable)
			n, status := connect_write(&s, data[:1])
			testing.expectf(t, n == 0 && status == .Pending, "queued %d flushed %d: one more octet is refused (%d %v)", queued, flushed, n, status)
			_, after, _, _ := connect_stream_status(&s)
			testing.expect_value(t, after, 0)
		}
	}

	s: Connect_Stream
	s.transport = &transport
	s.input_n = 7
	s.remote_fin = true
	readable, writable, remote_fin, cancelled := connect_stream_status(&s)
	testing.expect(t, readable == 7 && writable > 0 && remote_fin && !cancelled)
	_ = connect_finish(&s)
	_, writable, _, _ = connect_stream_status(&s)
	testing.expect_value(t, writable, 0)
	connect_reset_code(&s, 0x10c)
	_, _, _, cancelled = connect_stream_status(&s)
	testing.expect(t, cancelled && s.cancelled, "reset cancels the stream")
	_, _, _, cancelled = connect_stream_status(nil)
	testing.expect(t, cancelled, "no stream reads as cancelled")

	tunnel: Client_Connect
	testing.expect(t, !client_connect_open(&tunnel) && !client_connect_open(nil), "a detached handle is not open")
	testing.expect(t, client_connect_stream(&tunnel) == &tunnel.stream && client_connect_stream(nil) == nil)
	status, headers := client_connect_headers(&tunnel)
	testing.expect(t, status == 0 && headers == nil, "no answer yet")
	tunnel.ready = true
	tunnel.status = 200
	tunnel.headers[0] = {":status", "200", false}
	tunnel.headers[1] = {"sec-websocket-protocol", "chat", false}
	tunnel.header_count = 2
	status, headers = client_connect_headers(&tunnel)
	testing.expect(t, status == 200 && len(headers) == 1 && headers[0].name == "sec-websocket-protocol", "the regular fields")
}

grammar_test_keys :: proc(h: ^quic.Handshake) {
	key := [16]u8 {
		0 = 42,
	}

	iv: [12]u8
	hp := [16]u8 {
		0 = 43,
	}

	secret: [32]u8
	assert(quic.packet_keys_set_aes(&h.handshake_read, key[:], iv[:], hp[:], secret[:], false) == .None)
	h.handshake_write = h.handshake_read
	h.have_handshake = true
}
grammar_test_client :: proc() -> ^Client {
	c := new(Client)
	c.scid_len = copy(c.scid[:], "clientid")
	c.dcid_len = copy(c.dcid[:], "serverid")
	c.have_dcid = true
	c.accepted = true
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
			client_crypto_coverage(c),
		) ==
		.None,
	)
	grammar_test_keys(&c.hs)
	c.hs.have_largest[0] = true
	c.next_pn[0] = 3
	c.next_pn[1] = 3

	return c
}
grammar_test_live :: proc() -> ^Live {
	s := new(Live)
	assert(live_handshake_claim(s))
	copy(s.scid[:], "serverid")
	s.client_scid_len = copy(s.client_scid[:], "clientid")
	s.installed = true
	s.have_handshake = true
	s.next_pn[1] = 3
	assert(
		quic.handshake_init(
			&s.hs,
			.Server,
			[]string{"h3"},
			s.initial_mem[0][:],
			s.initial_mem[1][:],
			s.initial_mem[2][:],
		) ==
		.None,
	)
	grammar_test_keys(&s.hs)

	return s
}
grammar_test_packet :: proc(h: ^quic.Handshake, dst, source, plain, packet: []u8, pn: u64 = 0) -> int {
	hn, _, he := quic.long_header_encode_v1(
		packet,
		{
			kind = .Handshake,
			destination_id = dst,
			source_id = source,
			packet_number = u32(pn),
			packet_number_length = 4,
			ciphertext_length = u64(len(plain) + 16),
			length_width = 2,
		},
	)
	assert(he == .None)
	n, e := quic.handshake_payload_seal(h, packet[hn:], packet[:hn], plain, .Handshake, pn)
	assert(e == .None)
	assert(quic.handshake_header_protection_apply(h, packet[:hn + n], .Handshake) == .None)

	return hn + n
}

@(test)
handshake_protected_packet_rejection_is_atomic_and_bad_tag_allows_next_packet :: proc(t: ^testing.T) {
	c := grammar_test_client()
	defer {
		quic.handshake_fail(&c.hs)
		free(c)
	}

	c.flights[0] = {
		used       = true,
		level      = 1,
		sent_count = 1,
	}

	c.flights[0].sent_pn[0] = 0
	handshake_ecn_init(&c.handshake_ecn, true, true)
	handshake_ecn_sent(&c.handshake_ecn, 1, 0, .ECT_0)
	// A valid ACK followed by malformed CRYPTO cannot retire anything.
	plain := []u8{2, 0, 0, 0, 0, 6, 0, 2, 65}
	packet: [4096]u8
	n := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], plain, packet[:])
	bad := packet
	bad[n - 1] ~= 1
	ping: [4096]u8
	pn := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], []u8{1}, ping[:])
	copy(bad[n:], ping[:pn])
	testing.expect(t, client_ingest(c, bad[:n + pn]))
	testing.expect(t, !c.dead && c.ack_dirty[1] && !c.flights[0].acked && !c.handshake_ecn.packets[1][0].acked)
	c.ack_dirty[1] = false
	testing.expect(t, !client_ingest(c, packet[:n]) && c.dead)
	testing.expect(t, !c.flights[0].acked && !c.handshake_ecn.packets[1][0].acked && !c.ack_dirty[1])
	testing.expect_value(t, c.hs.crypto[1].contiguous, 0)
	testing.expect_value(t, c.hs.crypto[1].buf[0], u8(0))
	s := grammar_test_live()
	defer {
		quic.handshake_fail(&s.hs)
		live_handshake_free(s)
		free(s)
	}

	n = grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], plain, packet[:])
	testing.expect(t, !live_open_protected(s, packet[:n], .Handshake, 0) && s.dead)
	testing.expect(t, !s.hs.have_largest[1] && !s.ack_dirty[1])
	testing.expect_value(t, s.recv_n[1], 0)
	testing.expect_value(t, s.crypto_in[1].received_bytes, 0)
}

@(test)
handshake_wide_ack_streaming_and_noneliciting_packets_do_not_schedule_ack :: proc(t: ^testing.T) {
	c := grammar_test_client()
	defer {
		quic.handshake_fail(&c.hs)
		free(c)
	}

	c.next_pn[1] = 4001
	c.flights[0] = {
		used       = true,
		level      = 1,
		sent_count = 1,
	}

	c.flights[0].sent_pn[0] = 0
	handshake_ecn_init(&c.handshake_ecn, true, true)
	handshake_ecn_sent(&c.handshake_ecn, 1, 0, .ECT_0)
	plain: [4096]u8
	plain[0] = 3
	at := 1

	for value in ([]u64{4000, 0, 2000, 0}) {
		grammar_test_var(plain[:], &at, value)
	}

	for _ in 0 ..< 2000 {
		grammar_test_var(plain[:], &at, 0)
		grammar_test_var(plain[:], &at, 0)
	}

	for value in ([]u64{1, 0, 0}) {
		grammar_test_var(plain[:], &at, value)
	}

	ack, _, ok := handshake_ack_decode(plain[1:at], true)
	testing.expect(t, ok)
	testing.expect_value(t, ack.count, u64(2001))
	packet: [4096]u8
	n := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], plain[:at], packet[:])
	testing.expect(
		t,
		client_ingest(c, packet[:n]) && !c.dead && c.flights[0].acked && c.handshake_ecn.packets[1][0].acked,
	)
	testing.expect(t, c.ack_win[1].have && !c.ack_dirty[1])
	n = grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], []u8{0}, packet[:], 1)
	testing.expect(t, client_ingest(c, packet[:n]) && !c.ack_dirty[1])
	s := grammar_test_live()
	defer {
		quic.handshake_fail(&s.hs)
		live_handshake_free(s)
		free(s)
	}

	s.next_pn[1] = 4001
	n = grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], plain[:at], packet[:])
	testing.expect(t, live_open_protected(s, packet[:n], .Handshake, 0) && !s.dead && !s.ack_dirty[1])
	n = grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], []u8{0}, packet[:], 1)
	testing.expect(t, live_open_protected(s, packet[:n], .Handshake, 0) && !s.ack_dirty[1])
}

@(test)
handshake_initial_rejects_before_cid_and_continues_coalesced_good_initial :: proc(t: ^testing.T) {
	c := new(Client)
	defer {
		quic.handshake_fail(&c.hs)
		free(c)
	}

	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
			client_crypto_coverage(c),
		) ==
		.None,
	)
	_, e := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(e == .None)
	bad := auth_test_initial(
		t,
		.Server,
		c.scid[:8],
		transmute([]u8)string("attacker"),
		c.odcid[:8],
		payload = []u8{0x40, 1},
	)
	testing.expect(t, client_ingest(c, bad[:]) && !c.dead && !c.have_dcid && !c.hs.have_largest[0] && !c.ack_dirty[0])
	good := auth_test_initial(t, .Server, c.scid[:8], transmute([]u8)string("serverid"), c.odcid[:8])
	coalesced: [2400]u8
	copy(coalesced[:], bad[:])
	copy(coalesced[1200:], good[:])
	testing.expect(t, client_ingest(c, coalesced[:]) && !c.dead && c.have_dcid)
	testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
	s := new(Live)
	assert(live_handshake_claim(s))
	defer {
		quic.handshake_fail(&s.hs)
		live_handshake_free(s)
		free(s)
	}

	assert(
		quic.handshake_init(
			&s.hs,
			.Server,
			[]string{"h3"},
			s.initial_mem[0][:],
			s.initial_mem[1][:],
			s.initial_mem[2][:],
		) ==
		.None,
	)
	original := transmute([]u8)string("original")
	bad = auth_test_initial(
		t,
		.Client,
		original,
		transmute([]u8)string("attacker"),
		original,
		payload = []u8{0x1d, 0, 0},
	)
	good = auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	copy(coalesced[:], bad[:])
	copy(coalesced[1200:], good[:])
	live_ingest(s, coalesced[:])
	testing.expect(t, !s.dead && s.installed)
	testing.expect_value(t, string(s.client_scid[:s.client_scid_len]), "clientid")
}

@(test)
h3_initial_late_original_ack_retires_retransmission :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	flight := client_new_flight(c, 0, []u8{1}, true)
	assert(flight != nil)
	flight.pn = 19
	flight.sent_pn[0] = 7
	flight.sent_pn[1] = 19
	flight.sent_count = 2
	client_retire_range(c, 1, 7, 7)
	testing.expect(t, !flight.acked)
	client_retire_range(c, 0, 8, 18)
	testing.expect(t, !flight.acked)
	client_retire_range(c, 0, 7, 7)
	testing.expect(t, flight.acked)
}

@(test)
h3_initial_transport_parameters_unique :: proc(t: ^testing.T) {
	buf: [512]u8
	n := client_transport_parameters(buf[:], []u8{1, 2, 3})
	seen: [32]bool
	at := 0
	active := 0

	for at < n {
		id, width, e := quic.varint_decode(buf[at:n])
		assert(e == .None)
		at += width
		length, lw, le := quic.varint_decode(buf[at:n])
		assert(le == .None)
		at += lw
		assert(id < u64(len(seen)) && length <= u64(n - at))
		testing.expect(t, !seen[id])
		seen[id] = true

		if id == 0x0e {
			value, _, ve := quic.varint_decode(buf[at:at + int(length)])
			assert(ve == .None)
			testing.expect_value(t, value, 4)
			active += 1
		}

		at += int(length)
	}

	testing.expect_value(t, active, 1)
}

@(test)
h3_version_negotiation_checks_cids_offered_version_and_history :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	packet: [128]u8

	for scenario in 0 ..< 6 {
		c.dead = false
		c.err = .None
		c.hs.have_largest = {}
		c.retry.accepted = false
		destination := c.scid[:c.scid_len]
		source := c.odcid[:c.odcid_len]
		versions := []u32{0x7a7a7a7a}

		switch scenario {
		case 0:
			versions = []u32{1, 0x7a7a7a7a}
		case 1:
			destination = []u8{1, 2, 3}
		case 2:
			source = []u8{3, 2, 1}
		case 3:
			c.hs.have_largest[0] = true
		case 4:
			c.retry.accepted = true
		case 5:
		}

		n, e := quic.version_negotiation_encode(packet[:], destination, source, versions, 0)
		assert(e == .None)
		alive := client_ingest(c, packet[:n])
		testing.expect_value(t, alive, scenario != 5)
		testing.expect_value(t, c.dead, scenario == 5)

		if scenario == 5 {
			testing.expect_value(t, c.err, .Protocol)
			testing.expect_value(t, string(c.reason_buf[:c.reason_len]), "version negotiation")
		}
	}
}

@(test)
h3_coalesced_client_discards_bad_tag_and_different_destination :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
			client_crypto_coverage(c),
		) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	pe, qe := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(pe == .None && qe == .None)
	good := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	other := auth_test_initial(
		t,
		.Server,
		transmute([]u8)string("other-id"),
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	datagram: [2400]u8
	copy(datagram[:], other[:])
	copy(datagram[1200:], good[:])
	testing.expect(t, client_ingest(c, datagram[:]) && !c.hs.have_largest[0])
	bad := good
	bad[len(bad) - 1] ~= 1
	copy(datagram[:], bad[:])
	testing.expect(t, client_ingest(c, datagram[:]) && c.hs.have_largest[0] && !c.dead)
}

@(test)
h3_transport_parameter_admission_is_atomic :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.odcid_len = copy(c.odcid[:], "original")
	c.dcid_len = copy(c.dcid[:], "serverid")
	parameters: [512]u8
	n := live_transport_parameters(parameters[:], c.odcid[:c.odcid_len], c.dcid[:c.dcid_len])
	live_put_param_int(parameters[:], &n, 0x04, 1234)
	testing.expect(t, !client_check_peer_params(c, parameters[:n]) && c.dead)
	testing.expect(t, c.peer_data == 0 && !c.saw_odcid)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.client_scid_len = copy(s.client_scid[:], "clientid")
	n = client_transport_parameters(parameters[:], s.client_scid[:s.client_scid_len])
	live_put_param_int(parameters[:], &n, 0x04, 1234)
	testing.expect(t, !live_accept_peer_parameters(s, parameters[:n]) && s.dead)
	testing.expect(t, s.peer_max_data == 0 && !s.limits_set)
}

// A client's transport parameters are taken up to
// PEER_TRANSPORT_PARAMETERS_MAX octets and refused past it (.Limit,
// TRANSPORT_PARAMETER_ERROR): the bound is a constant of the parse, which
// reads them where TLS delivers them and keeps no copy.
@(test)
live_takes_transport_parameters_up_to_their_bound :: proc(t: ^testing.T) {
	block :: proc(dst: []u8, scid: []u8, total: int) -> int {
		n := client_transport_parameters(dst, scid)
		// A reserved parameter (RFC 9000 section 18.1: 31 * N + 27) that a
		// peer ignores, its value sized so the block is total octets: one
		// octet of ID and two of length.
		value := total - n - 3
		assert(value >= 0 && value < 1 << 14)
		dst[n] = 27
		dst[n + 1] = 0x40 | u8(value >> 8)
		dst[n + 2] = u8(value)
		return n + 3 + value
	}

	for total in ([]int{PEER_TRANSPORT_PARAMETERS_MAX, PEER_TRANSPORT_PARAMETERS_MAX + 1}) {
		s := new(Live)
		defer free(s)
		defer live_slots_free(s)
		s.client_scid_len = copy(s.client_scid[:], "clientid")
		parameters: [PEER_TRANSPORT_PARAMETERS_MAX + 1]u8
		n := block(parameters[:], s.client_scid[:s.client_scid_len], total)
		testing.expect_value(t, n, total)
		taken := live_accept_peer_parameters(s, parameters[:n])
		testing.expectf(t, taken == (total <= PEER_TRANSPORT_PARAMETERS_MAX), "%d octets taken %v", total, taken)
		testing.expect_value(t, s.dead, total > PEER_TRANSPORT_PARAMETERS_MAX)
	}
}

negotiation_test_client :: proc() -> ^Client {
	c := new(Client)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
			client_crypto_coverage(c),
		) ==
		.None,
	)
	pe, qe := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(pe == .None && qe == .None)

	return c
}

@(test)
h3_client_discards_server_initial_token_and_unreadable_zero_rtt :: proc(t: ^testing.T) {
	for scenario in 0 ..< 2 {
		c := negotiation_test_client()
		defer free(c)
		defer quic.handshake_fail(&c.hs)
		source := transmute([]u8)string("serverid")
		good := auth_test_initial(t, .Server, c.scid[:c.scid_len], source, c.odcid[:c.odcid_len])

		if scenario == 0 {
			datagram: [1400]u8
			header, _, e := quic.long_header_encode_v1(
				datagram[:],
				{
					kind = .Zero_RTT,
					destination_id = c.scid[:c.scid_len],
					source_id = source,
					packet_number_length = 2,
					ciphertext_length = 16,
				},
			)
			assert(e == .None)
			n := header + 16
			copy(datagram[n:], good[:])
			testing.expect(t, client_ingest(c, datagram[:n + len(good)]) && !c.dead && c.hs.have_largest[0])
		} else {
			bad := auth_test_initial(t, .Server, c.scid[:c.scid_len], source, c.odcid[:c.odcid_len], false, []u8{1})
			testing.expect(t, client_ingest(c, bad[:]) && !c.dead && !c.have_dcid && !c.hs.have_largest[0])
			testing.expect(t, client_ingest(c, good[:]) && c.hs.have_largest[0])
		}
	}
}

@(test)
h3_preferred_address_parameter_retains_declined_cid_identity :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.odcid_len = copy(c.odcid[:], "original")
	c.dcid_len = copy(c.dcid[:], "serverid")
	parameters: [512]u8
	n := live_transport_parameters(parameters[:], c.odcid[:c.odcid_len], c.dcid[:c.dcid_len])
	preferred: [49]u8
	preferred[0] = 127
	preferred[3] = 1
	preferred[4] = 1
	preferred[5] = 187
	preferred[24] = 8
	copy(preferred[25:33], "prefcid1")

	for &v in preferred[33:] {
		v = 9
	}

	live_put_param(parameters[:], &n, 0x0d, preferred[:])
	testing.expect(t, client_check_peer_params(c, parameters[:n]) && !c.dead)
	testing.expect_value(t, string(c.peer_preferred_cid[:c.peer_preferred_cid_len]), "prefcid1")

	for v in c.peer_preferred_token {
		testing.expect_value(t, v, 9)
	}

	testing.expect(t, !c.peer_preferred_retired)
	testing.expect_value(t, transport_parameter_error_code(.Limit), 0x0d)
	testing.expect_value(t, transport_parameter_error_code(.Invalid_Context), 0x01)
}

@(test)
h3_client_source_binding_survives_initial_key_discard :: proc(t: ^testing.T) {
	c := negotiation_test_client()
	defer free(c)
	defer quic.handshake_fail(&c.hs)
	first := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	assert(client_ingest(c, first[:]))
	// Model the completed ServerHello and real Initial-key discard. Handshake
	// traffic remains protected by independently installed deterministic keys.
	c.accepted = true
	c.hs.have_handshake = true
	secret: [32]u8
	secret[0] = 7
	assert(quic.packet_keys_from_tls(&c.hs.handshake_read, secret, .Handshake) == .None)
	assert(quic.handshake_discard_initial(&c.hs) == .None)
	testing.expect(t, !c.hs.have_largest[0])
	peer := quic.Handshake {
		role            = .Server,
		have_handshake  = true,
		handshake_write = c.hs.handshake_read,
	}

	defer quic.handshake_fail(&peer)

	for scenario in 0 ..< 2 {
		source := transmute([]u8)string("changed!")

		if scenario == 1 {
			source = transmute([]u8)string("serverid")
		}

		packet: [128]u8
		header, _, he := quic.long_header_encode_v1(
			packet[:],
			{
				kind = .Handshake,
				destination_id = c.scid[:c.scid_len],
				source_id = source,
				packet_number_length = 2,
				ciphertext_length = 20,
			},
		)
		assert(he == .None)
		// HANDSHAKE_DONE is forbidden at this level, so accepting this authenticated
		// payload from a different source CID would terminate the valid connection.
		payload := [4]u8{0x1e, 0, 0, 0}
		n, e := quic.handshake_payload_seal(&peer, packet[header:], packet[:header], payload[:], .Handshake, 0)
		assert(e == .None)
		assert(quic.handshake_header_protection_apply(&peer, packet[:header + n], .Handshake) == .None)
		alive := client_ingest(c, packet[:header + n])

		if scenario == 0 {
			testing.expect(t, alive && !c.dead && !c.hs.have_largest[1])
			testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
		} else {
			testing.expect(t, !alive && c.dead && c.err == .Protocol)
		}
	}
}

// Authenticated PING/PADDING avoids depending on a TLS peer. This exercises the
// exact ingress path before any handshake state or connection ID is accepted.
auth_test_initial :: proc(
	t: ^testing.T,
	role: quic.Role,
	dst, source, original: []u8,
	reserved: bool = false,
	token: []u8 = nil,
	payload: []u8 = nil,
) -> [1200]u8 {
	h: quic.Handshake
	buffers: [3][64]u8
	assert(quic.handshake_init(&h, role, []string{"h3"}, buffers[0][:], buffers[1][:], buffers[2][:]) == .None)
	defer quic.handshake_fail(&h)
	p, e := quic.handshake_install_initial(&h, original)
	assert(p == .None && e == .None)
	packet: [1200]u8
	token_width, _ := quic.varint_size(u64(len(token)))
	hn, _, he := quic.long_header_encode_v1(
		packet[:],
		{
			kind = .Initial,
			destination_id = dst,
			source_id = source,
			packet_number = 0,
			packet_number_length = 2,
			ciphertext_length = u64(1200 - (7 + len(dst) + len(source) + token_width + len(token) + 2 + 2)),
			length_width = 2,
			token_length_width = token_width,
			token = token,
		},
	)
	assert(he == .None)
	if reserved {
		packet[0] |= 4
	}
	plain: [1200]u8
	plain[0] = 1
	if len(payload) > 0 {
		copy(plain[:], payload)
	}
	if reserved {
		// Production seal rejects reserved bits; craft the invalid peer packet with
		// raw GCM so its tag still authenticates the deliberately invalid header.
		keys := &h.initial.client

		if role == .Server {
			keys = &h.initial.server
		}

		nonce, ne := quic.initial_nonce(keys, 0)
		assert(ne == .None)
		gcm: aes.Context_GCM
		aes.init_gcm(&gcm, keys.key[:])
		defer aes.reset_gcm(&gcm)
		aes.seal_gcm(&gcm, packet[hn:1184], packet[1184:], nonce[:], packet[:hn], plain[:1184 - hn])
	} else {
		n, se := quic.handshake_payload_seal(&h, packet[hn:], packet[:hn], plain[:1200 - hn - 16], .Initial, 0)
		assert(se == .None && n + hn == 1200)
	}
	assert(quic.handshake_header_protection_apply(&h, packet[:], .Initial) == .None)
	return packet
}

@(test)
h3_unauthenticated_initial_does_not_poison_client :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = 8
	copy(c.scid[:], "clientid")
	c.odcid_len = 8
	copy(c.odcid[:], "original")
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
			client_crypto_coverage(c),
		) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	_, e := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(e == .None)
	packet := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	bad := packet
	bad[len(bad) - 1] ~= 1
	testing.expect(t, client_ingest(c, bad[:]))
	testing.expect(t, !c.dead && !c.have_dcid && !c.hs.have_largest[0] && !c.ack_dirty[0])
	testing.expect(t, client_ingest(c, packet[:]))
	testing.expect(t, !c.dead && c.have_dcid && c.hs.have_largest[0])
	testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
	// A valid Initial from a different server CID cannot replace the accepted CID.
	other := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("attacker"),
		c.odcid[:c.odcid_len],
	)
	testing.expect(t, client_ingest(c, other[:]))
	testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
}

@(test)
h3_reserved_bits_checked_only_after_authentication :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = 8
	copy(c.scid[:], "clientid")
	c.odcid_len = 8
	copy(c.odcid[:], "original")
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
			client_crypto_coverage(c),
		) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	_, e := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(e == .None)
	packet := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
		true,
	)
	bad := packet
	bad[len(bad) - 1] ~= 1
	testing.expect(t, client_ingest(c, bad[:]) && !c.dead)
	testing.expect(t, !client_ingest(c, packet[:]) && c.dead)
}

// A full pool where one lane is already draining because its server sent
// GOAWAY: a request for a new origin waits for that lane and leaves the
// healthy one alone.
@(test)
probe_pool_waits_for_a_server_drained_lane :: proc(t: ^testing.T) {
	pool := new(Pool)
	defer free(pool)
	pool.config.max_lanes = 2
	a := new(Client)
	defer free(a)
	b := new(Client)
	defer free(b)

	for c, i in ([]^Client{a, b}) {
		slot := &pool.slots[i]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], "a.example" if i == 0 else "b.example")
		slot.client = c
	}

	// What client_goaway_frame does when the server's GOAWAY arrives.
	client_begin_shutdown(a)
	testing.expect(t, a.shutdown.local_draining)
	index, reuse := pool_pick(pool, "c.example", 443)
	testing.expect(t, index == -1 && !reuse)
	testing.expect(t, !b.shutdown.local_draining, "the healthy lane was drained while another was already draining")
}

@(test)
h3_retry_source_parameter_cannot_be_omitted_forged_or_repeated :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)

	for mode in 0 ..< 5 {
		c^ = {}
		c.odcid_len = 8
		c.odcid[0] = 1
		c.dcid_len = 8
		c.dcid[0] = 2
		c.retry.accepted = mode != 4
		c.retry.source_id_len = 8
		c.retry.source_id[0] = 2
		params: [256]u8
		at := 0
		live_put_param(params[:], &at, 0x00, c.odcid[:c.odcid_len])
		live_put_param(params[:], &at, 0x0f, c.dcid[:c.dcid_len])

		if mode != 0 {
			value := c.retry.source_id

			if mode == 2 {
				value[0] = 3
			}

			live_put_param(params[:], &at, 0x10, value[:8])

			if mode == 3 {
				live_put_param(params[:], &at, 0x10, value[:8])
			}
		}

		accepted := client_check_peer_params(c, params[:at])
		testing.expect_value(t, accepted, mode == 1)

		if mode != 1 {
			testing.expect_value(t, c.err, .Protocol)
		}
	}
}

@(test)
h3_retry_malformed_packets_are_discarded_before_state_changes :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	packets := [][]u8 {
		{0xf0, 0, 0, 0, 1, 255},
		{0xf0, 0, 0, 0, 1, 0, 0},
		{0xc0, 0, 0, 0, 1, 255},
		{0xc0, 0, 0, 0, 1, 0, 0},
	}

	for packet in packets {
		testing.expect(t, client_ingest(c, packet))
		testing.expect(t, !c.dead && !c.retry.accepted && !c.have_dcid)
		testing.expect_value(t, c.err, .None)
	}
}

// A correctly tagged Retry is still discarded, with no state change, after
// the client processed a server Initial, and when its token is empty (RFC
// 9000 section 17.2.5.2: at most one Retry, none after progress, and never a
// zero-length Retry Token).
@(test)
h3_retry_after_progress_or_without_a_token_is_discarded :: proc(t: ^testing.T) {
	// A Retry to the client's source connection ID, tagged for odcid.
	retry :: proc(dst: []u8, scid, odcid, token: string) -> []u8 {
		at := 0
		header := [5]u8{0xf0, 0, 0, 0, 1}
		at += copy(dst[at:], header[:])
		dst[at] = u8(len(scid))
		at += 1
		at += copy(dst[at:], scid)
		source := "retry-source"
		dst[at] = u8(len(source))
		at += 1
		at += copy(dst[at:], source)
		at += copy(dst[at:], token)
		tag: [16]u8
		assert(quic.retry_integrity_tag(tag[:], transmute([]u8)odcid, dst[:at]) == .None)
		at += copy(dst[at:], tag[:])
		return dst[:at]
	}
	for progress in ([2]bool{true, false}) {
		c := new(Client)
		defer free(c)
		c.scid_len = copy(c.scid[:], "clientid")
		c.odcid_len = copy(c.odcid[:], "original")
		token := "" if !progress else "a-token"
		if progress {
			c.hs.have_largest[0] = true
		}
		buf: [128]u8
		packet := retry(buf[:], "clientid", "original", token)
		testing.expect(t, client_ingest(c, packet))
		testing.expectf(t, !c.dead && !c.retry.accepted && !c.have_dcid, "progress %v: the Retry was taken", progress)
		testing.expect_value(t, c.err, Client_Error.None)
		testing.expect_value(t, c.dcid_len, 0)
	}
	// The same Retry with a token and before any progress is taken.
	c := new(Client)
	defer free(c)
	defer quic.handshake_fail(&c.hs)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	buf: [128]u8
	_ = client_ingest(c, retry(buf[:], "clientid", "original", "a-token"))
	testing.expect(t, c.retry.accepted && string(c.dcid[:c.dcid_len]) == "retry-source")
}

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

// A CONNECT response head that passes the 8192-octet cap but, with its
// 3-octet frame header, cannot fit the 8192-octet stream buffer (8190 to 8192
// octets) is decided on its header: the tunnel fails, as a larger head does,
// instead of the buffer filling and the connection ending with Body_Limit.
// One that fits (8189 octets) waits for its payload.
@(test)
h3_client_tunnel_head_that_cannot_fit_the_buffer_fails_only_the_tunnel :: proc(t: ^testing.T) {
	for length in ([]int{8189, 8190, 8191, 8192}) {
		c := new(Client)
		defer free(c)
		tunnel := new(Client_Connect)
		defer free(tunnel)
		tunnel.owner = c
		c.tunnels[0] = tunnel
		s := &c.streams[0]
		s.used = true
		s.message.class = .Request
		// HEADERS, a two-octet length varint, and the first payload octets.
		wire := [8]u8{u8(FRAME_HEADERS), 0x40 | u8(length >> 8), u8(length), 0, 0, 0, 0, 0}
		s.n = copy(s.buf[:], wire[:])
		handled, ok := extended_client_receive(c, s)
		fits := length <= len(s.buf) - 3
		testing.expectf(t, handled && ok && !c.dead, "%d: connection ended", length)
		testing.expectf(t, tunnel.stream.failed != fits && tunnel.stream.cancelled != fits, "%d: tunnel failed %v, expected %v", length, tunnel.stream.failed, !fits)
		testing.expectf(t, s.discard != fits, "%d: discard %v", length, s.discard)
	}
}

// A PUSH_PROMISE on a CONNECT stream is refused on its type: this client
// never sends MAX_PUSH_ID, so the connection closes with H3_ID_ERROR whatever
// the frame's length (RFC 9114 section 7.2.5), a payload that would never fit
// the stream buffer included.
@(test)
h3_client_tunnel_push_promise_closes_the_connection_before_its_payload :: proc(t: ^testing.T) {
	// Length 2 with the whole payload, and length 16384 with its first octet.
	for wire, i in ([][]u8{{u8(FRAME_PUSH_PROMISE), 0x02, 0x00, 0x00}, {u8(FRAME_PUSH_PROMISE), 0x80, 0x00, 0x40, 0x00, 0x00}}) {
		c := new(Client)
		defer free(c)
		tunnel := new(Client_Connect)
		defer free(tunnel)
		tunnel.owner = c
		c.tunnels[0] = tunnel
		s := &c.streams[0]
		s.used = true
		s.message.class = .Request
		s.n = copy(s.buf[:], wire)
		handled, ok := extended_client_receive(c, s)
		testing.expectf(t, handled && !ok && c.dead && c.err == .Protocol, "%d: ok %v dead %v", i, ok, c.dead)
		testing.expectf(t, string(c.reason_buf[:c.reason_len]) == "push promise", "%d: %q", i, string(c.reason_buf[:c.reason_len]))
	}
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

// Room for a frame header alone holds nothing of the content: the write waits
// instead of queueing an empty frame and reporting no progress as success.
@(test)
h3_tunnel_write_without_room_for_content_waits :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	c := Connect_Stream {
		transport = &s.transport,
	}
	c.output_n = CONNECT_BUFFER - 4
	n, st := connect_write(&c, []u8{1, 2, 3})
	testing.expectf(t, !(n == 0 && st == .None), "n %v status %v output grew by %v", n, st, c.output_n - (CONNECT_BUFFER - 4))
}

// A 2xx answer to CONNECT opens the tunnel even when it carries a
// Content-Length: the client MUST ignore it (RFC 9110 section 9.3.6).
@(test)
h3_client_tunnel_ignores_content_length_in_a_2xx_connect_response :: proc(t: ^testing.T) {
	for field in ([]Field{{"content-length", "0", false}, {"content-length", "12", false}}) {
		c := new(Client)
		defer free(c)
		assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
		defer qpack_transport_destroy(&c.qpack)
		tunnel := new(Client_Connect)
		defer free(tunnel)
		tunnel.owner = c
		c.tunnels[0] = tunnel
		s := &c.streams[0]
		s.used = true
		s.message.class = .Request
		block: [256]u8
		fields := []Field{{":status", "200", false}, field}
		bn, be, _ := headers_encode(&c.enc, 0, block[:], fields, .Response)
		assert(be == nil)
		n, fe := frame_encode(s.buf[:], FRAME_HEADERS, block[:bn])
		assert(fe == nil)
		s.n = n
		handled, ok := extended_client_receive(c, s)
		testing.expectf(t, handled && ok && !c.dead, "%s: the connection ended", field.name)
		testing.expectf(
			t,
			tunnel.ready && tunnel.status == 200 && tunnel.stream.accepted && !tunnel.stream.failed && !tunnel.stream.cancelled,
			"%s: tunnel ready %v status %d accepted %v failed %v cancelled %v",
			field.name,
			tunnel.ready,
			tunnel.status,
			tunnel.stream.accepted,
			tunnel.stream.failed,
			tunnel.stream.cancelled,
		)
	}
}

@(test)
h3_client_tunnel_rejects_status_101_before_a_later_success :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
	defer qpack_transport_destroy(&c.qpack)
	tunnel := new(Client_Connect)
	defer free(tunnel)
	tunnel.owner = c
	c.tunnels[0] = tunnel
	s := &c.streams[0]
	s.used = true
	s.message.class = .Request

	first: [64]u8
	second: [64]u8
	fields_101 := [?]Field{{":status", "101", false}}
	fields_200 := [?]Field{{":status", "200", false}}
	first_n, first_error, _ := headers_encode(&c.enc, 0, first[:], fields_101[:], .Response)
	assert(first_error == nil)
	second_n, second_error, _ := headers_encode(&c.enc, 0, second[:], fields_200[:], .Response)
	assert(second_error == nil)
	frame_n, frame_error := frame_encode(s.buf[:], FRAME_HEADERS, first[:first_n])
	assert(frame_error == nil)
	second_frame_n, second_frame_error := frame_encode(s.buf[frame_n:], FRAME_HEADERS, second[:second_n])
	assert(second_frame_error == nil)
	s.n = frame_n + second_frame_n

	handled, ok := extended_client_receive(c, s)
	testing.expect(t, handled && ok && !c.dead, "the tunnel response ended the connection")
	testing.expect(t, !tunnel.ready && !tunnel.stream.accepted, "status 101 opened the tunnel")
	testing.expect(t, tunnel.stream.failed && tunnel.stream.cancelled, "status 101 did not fail and reset the tunnel")
	testing.expect(t, s.discard && s.parsed == s.n, "the later status 200 was not discarded")
}

// An exchange in flight holds its lane whether or not it was begun with a
// holder: a second exchange for the origin never shares it (it would take
// over the first's request and response), while a tunnel may.
@(test)
h3_pool_pick_never_shares_a_lane_with_an_exchange_in_flight :: proc(t: ^testing.T) {
	pool := new(Pool)
	defer free(pool)
	busy := new(Client)
	defer free(busy)
	busy.authed = true
	busy.request_queued = true
	slot := &pool.slots[0]
	slot.used = true
	slot.port = 443
	slot.origin_len = copy(slot.origin[:], "a.example")
	slot.client = busy
	index, reuse := pool_pick(pool, "a.example", 443)
	testing.expectf(t, !(index == 0 && reuse), "a second exchange took the busy lane")
	testing.expect(t, !busy.shutdown.local_draining, "the busy lane was drained")
	index, reuse = pool_pick(pool, "a.example", 443, tunnel = true)
	testing.expect(t, index == 0 && reuse, "a tunnel may share a lane with an exchange")
	busy.request_queued = false
	index, reuse = pool_pick(pool, "a.example", 443)
	testing.expect(t, index == 0 && reuse, "the lane is reused once its exchange ended")
}

// A lane that fails takes its tunnels with it, each with the lane's error,
// so that the dead lane holds none and can be retired.
@(test)
h3_client_fail_detaches_tunnels_with_the_lane_error :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	holder: int
	slot := Pool_Slot {
		client = c,
		holder = &holder,
		holds  = 1,
	}
	tunnel := new(Client_Connect)
	defer free(tunnel)
	tunnel^ = {
		owner  = c,
		ready  = true,
		slot   = &slot,
		holder = &holder,
	}
	tunnel.stream.transport = &c.transport
	tunnel.stream.accepted = true
	tunnel.stream.input_n = 4
	c.tunnels[0] = tunnel
	testing.expect(t, !client_fail(c, .Protocol, "tunnel frame"))
	testing.expect(t, c.dead && c.err == .Protocol)
	testing.expect(t, tunnel.owner == nil && tunnel.error == .Protocol && tunnel.stream.cancelled, "the tunnel kept its lane")
	testing.expect(t, slot.holds == 0 && slot.holder == nil, "the tunnel's hold was kept")
	testing.expect(t, client_retire_ready(c), "the dead lane cannot be retired")
	buffer: [8]u8
	_, status := connect_read(&tunnel.stream, buffer[:])
	testing.expect_value(t, status, Connect_IO_Status.Cancelled)
}

// A clean close of the peer's in the flight that carried a tunnel's last
// data and FIN leaves the tunnel that data, then its end, as a response is
// left its body; an error close ends the tunnel at once.
@(test)
h3_client_peer_close_leaves_a_tunnel_its_received_data :: proc(t: ^testing.T) {
	for clean in ([]bool{true, false}) {
		for fin in ([]bool{true, false}) {
			c := new(Client)
			defer free(c)
			c.transport.initialized = true
			c.transport.peer_closed = true
			c.transport.peer_close_application = true
			c.transport.peer_close_error = u64(Error_Code.H3_No_Error) if clean else u64(Error_Code.H3_Internal_Error)
			tunnel := new(Client_Connect)
			defer free(tunnel)
			tunnel.owner = c
			tunnel.ready = true
			tunnel.status = 200
			tunnel.stream.transport = &c.transport
			tunnel.stream.accepted = true
			tunnel.stream.remote_fin = fin
			tunnel.stream.input_n = copy(tunnel.stream.input[:], "\x88\x00")
			c.tunnels[0] = tunnel
			_ = client_peer_closed(c)
			testing.expect(t, c.dead && tunnel.owner == nil && !client_has_tunnels(c))
			buffer: [8]u8
			n, status := connect_read(&tunnel.stream, buffer[:])

			if !clean {
				testing.expectf(t, status == .Cancelled && tunnel.error == .Network, "fin %v: read %v error %v", fin, status, tunnel.error)
				continue
			}

			testing.expectf(t, n == 2 && status == .None, "fin %v: read %d %v", fin, n, status)
			readable, writable, _, cancelled := connect_stream_status(&tunnel.stream)
			testing.expectf(t, readable == 0 && writable == 0 && cancelled, "fin %v: status after the data: %d %d %v", fin, readable, writable, cancelled)
			_, status = connect_read(&tunnel.stream, buffer[:])
			testing.expect_value(t, status, Connect_IO_Status.End if fin else Connect_IO_Status.Cancelled)
			_, status = connect_write(&tunnel.stream, buffer[:])
			testing.expect_value(t, status, Connect_IO_Status.Cancelled)
			testing.expect_value(t, tunnel.error, Client_Error.Peer_Closed)
		}
	}
}

// A lane that already failed sends nothing more when a protocol error is
// found: client_fail_code tells the server only on a live, adopted lane.
@(test)
h3_client_fail_code_sends_nothing_on_a_dead_or_unadopted_lane :: proc(t: ^testing.T) {
	for dead in ([]bool{true, false}) {
		c := new(Client)
		defer free(c)
		c.dead = dead
		c.err = .Network if dead else .None
		testing.expect(t, !client_fail_code(c, .Protocol, "settings", .H3_Settings_Error))
		testing.expect(t, c.dead && !c.transport.close_sent && c.pending_output.n == 0)
		testing.expect_value(t, c.err, Client_Error.Network if dead else Client_Error.Protocol)
	}
	testing.expect_value(t, error_code_or(Error_Code.H3_Id_Error, .Connection, .H3_Frame_Error), Error_Code.H3_Id_Error)
	testing.expect_value(t, error_code_or(HTTP3_Error.Limit_Exceeded, .Connection, .H3_Frame_Error), Error_Code.H3_Excessive_Load)
	testing.expect_value(t, error_code_or(HTTP3_Error.Invalid_Input, .None, .H3_Frame_Error), Error_Code.H3_Frame_Error)
}

// A server that grants no bidirectional stream (initial_max_streams_bidi 0,
// or credit not yet raised) leaves the client nothing to open (RFC 9000
// section 4.6): the request is refused at once with .Capacity, without
// waiting for its deadline, its stream ID is not taken and nothing is queued.
@(test)
h3_client_without_stream_credit_refuses_the_request_at_once :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}) == nil)
	defer qpack_transport_destroy(&c.qpack)
	c.authed = true
	c.adopted = true
	c.transport.initialized = true
	c.transport.role = .Client
	c.transport.directional_limits = true
	c.transport.peer_bidi_streams = 0
	testing.expect_value(t, quic.stream_admission(&c.transport, 0), quic.Connection_Error.Flow_Control)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "example.org",
	}
	began := client_request_open(c, request, time.time_add(time.now(), time.Hour))
	reason := string(c.reason_buf[:c.reason_len])
	testing.expectf(t, !began && c.err == .Capacity && reason == "stream admission", "%v %v %q", began, c.err, reason)
	testing.expect(t, c.next_bidi == 0 && !c.request_queued && !c.dead)

	for stream in c.streams {
		testing.expect(t, !stream.used, "a stream slot was taken")
	}
}

// pool_lanes_held: true only when every lane the pool may keep is in use and
// held; a free slot, or one lane nobody holds, leaves room.
@(test)
pool_lanes_held_needs_every_lane_held :: proc(t: ^testing.T) {
	pool := new(Pool)
	defer free(pool)
	testing.expect(t, !pool_lanes_held(nil))
	pool.config.max_lanes = 2
	testing.expect(t, !pool_lanes_held(pool), "an empty pool")
	pool.slots[0].used, pool.slots[0].holds = true, 1
	testing.expect(t, !pool_lanes_held(pool), "a free slot")
	pool.slots[1].used = true
	testing.expect(t, !pool_lanes_held(pool), "a lane nobody holds")
	pool.slots[1].holds = 2
	testing.expect(t, pool_lanes_held(pool), "both lanes held")
	// Slots past max_lanes do not count.
	pool.config.max_lanes = 3
	testing.expect(t, !pool_lanes_held(pool), "a third slot free")
	pool.config.max_lanes = 0
	testing.expect_value(t, DEFAULT_POOL_LANES, 4)
	testing.expect(t, !pool_lanes_held(pool), "the default of four lanes")
}

// A lane counts as stale for a new request once it has been quiet for the
// negotiated idle timeout less one PTO (RFC 9000 section 10.1.2): with a PTO
// of 325 ms (RTT 100 ms, deviation 50 ms, max_ack_delay 25 ms) a 400 ms
// timeout leaves 75 ms. A PTO of the timeout or more makes every lane stale.
@(test)
client_idle_stale_leaves_a_pto_before_the_negotiated_timeout :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.adopted = true
	// The connection counts microseconds; client_idle_stale is handed
	// transport_now's milliseconds.
	testing.expect(t, quic.idle_configure(&c.transport.idle, 400, 30_000, 1000))
	c.transport.idle = quic.idle_rescaled(c.transport.idle, quic.MICROS)
	c.transport.model.initialized = true
	c.transport.model.granularity = quic.K_GRANULARITY
	c.transport.model.smoothed_rtt = 100 * quic.MICROS
	c.transport.model.rttvar = 50 * quic.MICROS
	c.transport.model.max_ack_delay = 25 * quic.MICROS
	testing.expect_value(t, quic.recovery_base_pto(&c.transport.model), 325 * quic.MICROS)
	testing.expect(t, !client_idle_stale(c, 1000 + 74), "quiet for 74 ms")
	testing.expect(t, client_idle_stale(c, 1000 + 75), "quiet for 75 ms")

	c.transport.model.smoothed_rtt = 400 * quic.MICROS
	testing.expect(t, client_idle_stale(c, 1000), "a PTO past the timeout")

	c.transport.idle.local_ms = 0
	c.transport.idle.peer_ms = 0
	testing.expect(t, !client_idle_stale(c, 1_000_000), "no idle timeout")
}

// pool_exchange_retry_allowed sends a request again only from a reused lane
// that was lost, before any response octet (an interim head included), when the request never reached
// the wire, or reached it unacknowledged with an idempotent method and a body
// that can be sent again, and only within its deadline and uncancelled.
@(test)
pool_exchange_retry_allowed_only_for_a_request_the_server_cannot_have_read :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.lost = true
	c.dead = true
	result := new(Client_Result)
	defer free(result)
	result.sent = true
	get := Client_Request {
		method = "GET",
	}
	later := time.time_add(time.now(), time.Minute)
	testing.expect(t, pool_exchange_retry_allowed(c, true, get, later, result), "a GET on a lost reused lane")
	testing.expect(t, !pool_exchange_retry_allowed(c, false, get, later, result), "a new lane")
	testing.expect(t, !pool_exchange_retry_allowed(c, true, get, time.time_add(time.now(), -time.Second), result), "past its deadline")

	post := Client_Request {
		method = "POST",
	}
	testing.expect(t, !pool_exchange_retry_allowed(c, true, post, later, result), "a POST that reached the wire")
	result.sent = false
	testing.expect(t, pool_exchange_retry_allowed(c, true, post, later, result), "a POST that never left")
	result.sent = true

	c.request_acknowledged = true
	testing.expect(t, !pool_exchange_retry_allowed(c, true, get, later, result), "the server acknowledged it")
	c.request_acknowledged = false

	result.status = 200
	testing.expect(t, !pool_exchange_retry_allowed(c, true, get, later, result), "a response arrived")
	result.status = 0

	// An interim head (100 or 103) shows the server read the request.
	c.informational = 1
	testing.expect(t, !pool_exchange_retry_allowed(c, true, get, later, result), "an interim response arrived")
	c.informational = 0

	source: Upload_Source
	upload := get
	upload.upload = &source
	testing.expect(t, !pool_exchange_retry_allowed(c, true, upload, later, result), "an upload source")

	cancelled := get
	cancelled.cancel = proc(data: rawptr) -> bool {return true}
	testing.expect(t, !pool_exchange_retry_allowed(c, true, cancelled, later, result), "cancelled")

	c.lost = false
	testing.expect(t, !pool_exchange_retry_allowed(c, true, get, later, result), "a lane that failed otherwise")
}

// The methods RFC 9110 section 9.2.2 calls idempotent are, and no other.
@(test)
client_method_idempotent_follows_rfc_9110 :: proc(t: ^testing.T) {
	for method in ([]string{"GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE"}) {
		testing.expect(t, client_method_idempotent(method), method)
	}

	for method in ([]string{"POST", "PATCH", "CONNECT", "get", ""}) {
		testing.expect(t, !client_method_idempotent(method), method)
	}
}

// What the peer acknowledged of the request in flight is noted as packets
// arrive, and stays noted once the transport has forgotten the stream.
@(test)
client_request_acknowledged_note_latches_the_acknowledgement :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.want_id = 4
	c.request_queued = true
	client_request_acknowledged_note(c)
	testing.expect(t, !c.request_acknowledged, "no stream record")

	quic.new_record(&c.transport, 4)^ = {
		used = true,
		id   = 4,
		n    = 30,
	}
	client_request_acknowledged_note(c)
	testing.expect(t, !c.request_acknowledged, "nothing acknowledged")

	c.transport.bufs[0].send_base = 10
	client_request_acknowledged_note(c)
	testing.expect(t, c.request_acknowledged, "a prefix acknowledged")

	quic.release_record(&c.transport, &c.transport.bufs[0])
	client_request_acknowledged_note(c)
	testing.expect(t, c.request_acknowledged, "kept once the stream is forgotten")

	client_lane_lost(c)
	testing.expect(t, c.lost, "the lane is lost")
}

// A tunnel its lane's clean close detached with only the peer's FIN left is
// not reported closed until connect_read has handed over the End.
@(test)
client_connect_step_lets_a_clean_close_s_end_be_read :: proc(t: ^testing.T) {
	later := time.time_add(time.now(), time.Minute)
	tunnel: Client_Connect
	tunnel.ready = true
	tunnel.error = .Peer_Closed
	tunnel.stream.accepted = true
	tunnel.stream.remote_fin = true
	testing.expect_value(t, client_connect_step(&tunnel, later), Client_Error.None)
	testing.expect_value(t, client_connect_step(&tunnel, later), Client_Error.None)

	buffer: [8]u8
	n, status := connect_read(&tunnel.stream, buffer[:])
	testing.expect_value(t, n, 0)
	testing.expect_value(t, status, Connect_IO_Status.End)
	testing.expect_value(t, client_connect_step(&tunnel, later), Client_Error.Cancelled)
}

// Two certificate objects at one address, the first destroyed before the
// second was loaded, are keyed apart: the key is the leaf's content.
@(test)
client_certificates_key_survives_address_reuse :: proc(t: ^testing.T) {
	buffer := make([]u8, 256 * mem.Kilobyte)
	defer delete(buffer)
	arena: mem.Arena
	mem.arena_init(&arena, buffer)
	alloc := mem.arena_allocator(&arena)

	first, first_error := tls.certificate_from_pem(
		#load("../../../tests/testdata/credentials/p256-valid.pem"),
		#load("../../../tests/testdata/credentials/p256.pem"),
		alloc,
	)
	if !testing.expectf(t, first_error == nil, "first certificate: %v", first_error) {
		return
	}
	first_list := [1]^tls.Certificate{first}
	first_key, first_key_error := client_certificates_key({certificates = first_list[:]})
	testing.expect_value(t, first_key_error, Client_Error.None)
	testing.expect_value(t, tls.certificate_destroy(first), tls.Error(nil))
	mem.arena_free_all(&arena)

	second, second_error := tls.certificate_from_pem(
		#load("../../../tests/testdata/credentials/p256-other-valid.pem"),
		#load("../../../tests/testdata/credentials/p256-other.pem"),
		alloc,
	)
	if !testing.expectf(t, second_error == nil, "second certificate: %v", second_error) {
		return
	}
	defer _ = tls.certificate_destroy(second)
	if !testing.expect(t, second == first, "the second certificate takes the first one's address") {
		return
	}
	second_list := [1]^tls.Certificate{second}
	second_key, second_key_error := client_certificates_key({certificates = second_list[:]})
	testing.expect_value(t, second_key_error, Client_Error.None)
	testing.expect(t, first_key != second_key, "another leaf at the same address has another key")
}

// A reuse_only pick touches no other lane: it drains none, closes no stale
// lane and hands out no slot, not even a dead lane's.
@(test)
h3_pool_reuse_only_touches_no_lane :: proc(t: ^testing.T) {
	pool: Pool
	origins := [?]string{"a.invalid", "b.invalid", "c.invalid", "d.invalid"}
	clients: [4]^Client

	for origin, i in origins {
		index, reuse := pool_pick(&pool, origin, 443)
		testing.expect(t, !reuse)
		slot := &pool.slots[index]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], origin)
		clients[i] = new(Client)
		clients[i].authed = true
		slot.client = clients[i]
	}

	for _ in 0 ..< 3 {
		index, _ := pool_pick(&pool, "e.invalid", 443, reuse_only = true)
		testing.expect_value(t, index, -1)
	}

	for c in clients {
		testing.expect(t, !c.shutdown.local_draining, "no lane is drained")
	}

	pool_close(&pool)

	// A stale lane of the origin is neither closed nor given up, and a dead
	// one is not handed out for recycling.
	origin := "e.invalid"
	stale := new(Client)
	stale.authed = true
	stale.idle = {
		initialized   = true,
		local_ms      = 1000,
		last_activity = transport_now() - 2000,
	}
	dead := new(Client)
	dead.dead = true

	for c, i in ([]^Client{stale, dead}) {
		slot := &pool.slots[i]
		slot.used = true
		slot.port = 443
		slot.origin_len = copy(slot.origin[:], origin)
		slot.client = c
	}

	testing.expect(t, client_idle_stale(stale, transport_now()), "the lane is stale")
	index, reuse := pool_pick(&pool, origin, 443, reuse_only = true)
	testing.expect(t, index == -1 && !reuse, "nothing is picked")
	testing.expect(t, !stale.dead, "the stale lane is not closed")
	testing.expect(t, !stale.shutdown.local_draining, "the stale lane is not drained")
	pool_close(&pool)
}
