package http3

import "shared:async/tls"
import "core:fmt"
import credential_store "shared:async/tls/credentials/store"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Peer_Close_Server :: struct {
	listener:                            Listener,
	stop:                                bool,
	polls, releases:                     int,
	mode:                                Peer_Close_Mode,
	prepared, release_auth, forged_sent: bool,
	auth_sent:                           int,
	packet:                              [1200]u8,
	packet_n:                            int,
	response_packet:                     [1200]u8,
	response_n:                          int,
	destination:                         net.Endpoint,
}
peer_close_pending :: proc(user: rawptr, _: ^Server_Request, _: ^Server_Response) -> Response_Status {
	sync.atomic_add(&(cast(^Peer_Close_Server)user).polls, 1)

	return .Pending
}
peer_close_release :: proc(user: rawptr, _: ^Server_Request) {
	sync.atomic_add(&(cast(^Peer_Close_Server)user).releases, 1)
}
Peer_Close_Mode :: enum {
	Timer,
	Complete,
	Missing_FIN,
	Bad_Length,
	Forged,
}
peer_close_seal :: proc(p: ^Live, packet, plain: []u8) -> int {
	pn := p.transport.model.spaces[2].next_send
	p.transport.model.spaces[2].next_send += 1
	hn, _, he := quic.short_header_encode_v1(
		packet,
		{
			destination_id = p.transport.peer_cid[:p.transport.peer_cid_len],
			packet_number = u32(pn),
			packet_number_length = 4,
			key_phase = p.transport.hs.one_rtt_write.phase != 0,
		},
	)
	assert(he == .None)
	n, e := quic.handshake_payload_seal(&p.transport.hs, packet[hn:], packet[:hn], plain, .One_RTT, pn)
	assert(e == .None)
	assert(
		quic.handshake_header_protection_apply(&p.transport.hs, packet[:hn + n], .One_RTT, p.transport.peer_cid_len) ==
		.None,
	)

	return hn + n
}
peer_close_packet :: proc(s: ^Peer_Close_Server, p: ^Live, id: u64) {
	plain: [1200]u8
	at := 0

	if s.mode != .Forged {
		wire: [512]u8
		block: [256]u8
		length := "3"

		if s.mode == .Bad_Length {
			length = "6"
		}

		bn, be := headers_encode(
			&p.enc,
			id,
			block[:],
			[]Field{{":status", "200", false}, {"content-length", length, false}, {"x-owned", "close", false}},
			.Response,
		)
		assert(be.kind == .None)
		wn, we := frame_encode(wire[:], FRAME_HEADERS, block[:bn])
		assert(we.kind == .None)
		dn, de := frame_encode(wire[wn:], FRAME_DATA, []u8{'a', 'b', 'c'})
		assert(de.kind == .None)
		wn += dn
		plain[at] = 0x0f

		if s.mode == .Missing_FIN {
			plain[at] = 0x0e
		}

		at += 1
		grammar_test_var(plain[:], &at, id)
		grammar_test_var(plain[:], &at, 0)
		grammar_test_var(plain[:], &at, u64(wn))
		at += copy(plain[at:], wire[:wn])
		s.response_n = peer_close_seal(p, s.response_packet[:], plain[:at])
		at = 0
	}

	plain[at] = 0x1d
	at += 1
	grammar_test_var(plain[:], &at, u64(Error_Code.H3_Request_Cancelled))
	grammar_test_var(plain[:], &at, 0)
	s.packet_n = peer_close_seal(p, s.packet[:], plain[:at])
	s.destination = p.peer
	s.prepared = true

	if s.response_n > 0 {
		count, error := net.send_udp(s.listener.socket, s.response_packet[:s.response_n], s.destination)
		assert(error == nil && count == s.response_n)
	}

	if s.mode == .Forged {
		bad := s.packet
		bad[s.packet_n - 1] ~= 1
		count, error := net.send_udp(s.listener.socket, bad[:s.packet_n], s.destination)
		assert(error == nil && count == s.packet_n)
		sync.atomic_store(&s.forged_sent, true)
	}
}
peer_close_worker :: proc(s: ^Peer_Close_Server) {
	for !sync.atomic_load(&s.stop) {
		if !s.prepared {
			listener_step(&s.listener)

			if s.mode != .Timer && sync.atomic_load(&s.polls) > 0 {
				for p in s.listener.peers {
					if p != nil && p.adopted {
						for slot in p.in_streams {
							if slot.dispatched && !slot.released {
								peer_close_packet(s, p, slot.id)
								break
							}
						}

						if s.prepared {
							break
						}
					}
				}
			}
		}

		if s.prepared &&
		   sync.atomic_load(&s.auth_sent) == 0 &&
		   (s.mode != .Forged || sync.atomic_load(&s.release_auth)) {
			// Recorded before the send: on Linux the client can read the close,
			// finish and let the test check auth_sent before this thread runs
			// again after send_udp returns.
			sync.atomic_store(&s.auth_sent, 1)
			count, error := net.send_udp(s.listener.socket, s.packet[:s.packet_n], s.destination)
			assert(error == nil && count == s.packet_n)
		}

		thread.yield()
	}
}

@(test)
h3_client_authenticated_peer_close_ends_pending_request_before_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	identity := retry_test_store(t)
	defer credential_store.destroy(&identity)
	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	server := new(Peer_Close_Server)
	defer free(server)
	server.listener.config = {
		endpoint = {net.IP4_Loopback, 0},
		credentials = identity,
		idle = {timeout = 10 * time.Second},
		request_timeout = 200 * time.Millisecond,
		on_request = peer_close_pending,
		on_request_release = peer_close_release,
		on_request_user = server,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	worker := thread.create_and_start_with_poly_data(server, peer_close_worker)
	assert(worker != nil)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		listener_close(&server.listener)
	}

	pool := new(Pool)
	defer {
		pool_close(pool)
		free(pool)
	}

	started := time.tick_now()
	result := pool_exchange_request(
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/pending", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 4 * time.Second),
	)
	testing.expect_value(t, result.error, .Network)
	testing.expect(t, time.tick_diff(started, time.tick_now()) < 2 * time.Second)
	testing.expect(t, result.sent && sync.atomic_load(&server.polls) > 0)
	testing.expect_value(t, sync.atomic_load(&server.releases), 1)
	testing.expect(t, pool.slots[0].client != nil && pool.slots[0].client.dead)
	pool_close(pool)
	pool_close(pool)
	testing.expect(t, pool.slots[0].client == nil)
}

Peer_Close_Client :: struct {
	pool:     Pool,
	endpoint: net.Endpoint,
	roots:    ^tls.Root_Pool,
	result:   Client_Result,
	done:     bool,
	elapsed:  time.Duration,
}
peer_close_client_worker :: proc(c: ^Peer_Close_Client) {
	started := time.tick_now()
	c.result = pool_exchange_request(
		&c.pool,
		c.endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/pending", authority = "synthetic.invalid"},
		c.roots.roots[:c.roots.count],
		time.time_add(time.now(), 4 * time.Second),
	)
	// A public exchange may finish before its later close datagram. Consume that
	// close explicitly to verify a completed result is retained on lane retirement.
	owner := c.pool.slots[0].client
	until := time.tick_add(time.tick_now(), time.Second)

	for owner != nil && !owner.dead && time.tick_diff(time.tick_now(), until) > 0 {
		bytes: [4096]u8
		n, from, metadata, error := net.recv_udp_metadata(owner.socket, bytes[:])

		if error == .Timeout || error == .Would_Block || error == .Interrupted {
			continue
		}

		assert(error == nil && n > 0 && from == owner.peer)
		owner.incoming_peer = from
		owner.incoming_metadata = metadata
		_ = client_ingest(owner, bytes[:n])
	}

	if owner != nil {
		c.result = client_result(owner)
	}

	c.elapsed = time.tick_diff(started, time.tick_now())
	sync.atomic_store(&c.done, true)
}

@(test)
h3_client_close_wire_preserves_FIN_completion_and_ignores_forgery :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	identity := retry_test_store(t)
	defer credential_store.destroy(&identity)
	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	allocator := context.allocator

	for mode in ([]Peer_Close_Mode{.Complete, .Missing_FIN, .Bad_Length, .Forged}) {
		server := new(Peer_Close_Server)
		server.mode = mode
		server.listener.config = {
			endpoint = {net.IP4_Loopback, 0},
			credentials = identity,
			idle = {timeout = 10 * time.Second},
			request_timeout = 10 * time.Second,
			on_request = peer_close_pending,
			on_request_release = peer_close_release,
			on_request_user = server,
		}

		port, ok := listener_listen(&server.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(server, peer_close_worker)
		assert(worker != nil)
		client := new(Peer_Close_Client)
		client.roots = &roots
		client.endpoint = {net.IP4_Loopback, port}
		peer := thread.create_and_start_with_poly_data(client, peer_close_client_worker)
		assert(peer != nil)

		if mode == .Forged {
			until := time.tick_add(time.tick_now(), 2 * time.Second)

			for !sync.atomic_load(&server.forged_sent) && time.tick_diff(time.tick_now(), until) > 0 {
				thread.yield()
			}

			testing.expect(t, sync.atomic_load(&server.forged_sent))
			time.sleep(100 * time.Millisecond)
			testing.expect(t, !sync.atomic_load(&client.done))
			sync.atomic_store(&server.release_auth, true)
		}

		thread.join(peer)
		thread.destroy(peer)
		testing.expect(t, client.elapsed < 2 * time.Second)
		expected := Client_Error.Network

		if mode == .Complete {
			expected = .None
		}

		if mode == .Bad_Length {
			expected = .Protocol
		}

		fmt.printf(
			"owned close mode=%v error=%v reason=%s\n",
			mode,
			client.result.error,
			string(client.result.reason[:client.result.reason_len]),
		)
		fmt.printf(
			"owned transport phase=%v reason=%s\n",
			client.pool.slots[0].client.transport.phase,
			client.pool.slots[0].client.transport.reason,
		)
		testing.expect_value(t, client.result.error, expected)
		testing.expect(t, client.result.sent && client.pool.slots[0].client.dead)
		testing.expect_value(t, client.result.requests, 1)
		testing.expect_value(t, sync.atomic_load(&server.auth_sent), 1)

		if mode == .Complete {
			testing.expect_value(t, client.result.status, 200)
			testing.expect_value(t, string(client.result.body[:client.result.body_len]), "abc")
			testing.expect_value(t, client.result.header_count, 2)
		}

		pool_close(&client.pool)
		pool_close(&client.pool)
		context.allocator = allocator
		free(client, allocator)
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		listener_close(&server.listener)
		listener_close(&server.listener)
		testing.expect_value(t, sync.atomic_load(&server.releases), 1)
		free(server)
	}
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
		assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}).kind == .None)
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
		assert(qpack_transport_init(&c.qpack, &c.enc, &c.dec, {}).kind == .None)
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
		assert(e.kind == .None)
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
