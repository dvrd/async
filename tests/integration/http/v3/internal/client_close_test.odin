package http3

import "shared:async/tls"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Peer_Close_Server :: struct {
	listener:                            Server,
	stop:                                bool,
	polls, releases:                     int,
	held_past_due:                       int,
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

		bn, be, _ := headers_encode(
			&p.enc,
			id,
			block[:],
			[]Field{{":status", "200", false}, {"content-length", length, false}, {"x-owned", "close", false}},
			.Response,
		)
		assert(be == nil)
		wn, we := frame_encode(wire[:], FRAME_HEADERS, block[:bn])
		assert(we == nil)
		dn, de := frame_encode(wire[wn:], FRAME_DATA, []u8{'a', 'b', 'c'})
		assert(de == nil)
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
peer_close_past_due :: proc(s: ^Peer_Close_Server, now: i64) -> bool {
	for c in s.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted {
			continue
		}

		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(p, slot_at) or_continue

			if slot.used && !slot.released && live_deadline_bounds(slot) && slot.deadline_us <= now {
				return true
			}
		}
	}

	return false
}
peer_close_worker :: proc(s: ^Peer_Close_Server) {
	for !sync.atomic_load(&s.stop) {
		if !s.prepared {
			now := transport_now_us()
			past_due := s.mode == .Timer && peer_close_past_due(s, now)
			listener_step(&s.listener)

			if past_due && peer_close_past_due(s, now) {
				sync.atomic_add(&s.held_past_due, 1)
			}

			if s.mode != .Timer && sync.atomic_load(&s.polls) > 0 {
				for c in s.listener.peers {
					p := live_of(c)

					if p != nil && p.adopted {
						for slot_at in 0 ..< LIVE_STREAMS {
							slot := live_slot_at(p, slot_at) or_continue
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
			sync.atomic_store(&s.auth_sent, 1)
			count, error := net.send_udp(s.listener.socket, s.packet[:s.packet_n], s.destination)
			assert(error == nil && count == s.packet_n)
		}

		thread.yield()
	}
}

@(test)
h3_client_pending_request_past_the_server_deadline_is_reset_alone :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer tls.certificate_destroy(identity)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	server := new(Peer_Close_Server)
	defer free(server)
	server.listener.config = {
		endpoint = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = identity,
		idle = {timeout = E2E_OUT_OF_REACH},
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
	pool.config.idle = {timeout = E2E_OUT_OF_REACH}
	defer {
		pool_close(pool)
		free(pool)
	}

	result: Client_Result
	pool_exchange_request(
		&result,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/pending", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, result.error, .Peer_Reset)
	testing.expect_value(t, sync.atomic_load(&server.held_past_due), 0)
	testing.expect(t, result.sent && sync.atomic_load(&server.polls) > 0)
	testing.expect_value(t, sync.atomic_load(&server.releases), 1)
	testing.expect(t, pool.slots[0].client != nil && !pool.slots[0].client.dead, "the lane lives on")
	pool_close(pool)
	pool_close(pool)
	testing.expect(t, pool.slots[0].client == nil)
}

Peer_Close_Client :: struct {
	pool:     Pool,
	endpoint: net.Endpoint,
	roots:    ^tls.Cert_Pool,
	result:   Client_Result,
	done:     bool,
}
peer_close_client_worker :: proc(c: ^Peer_Close_Client) {
	pool_exchange_request(
		&c.result,
		&c.pool,
		c.endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/pending", authority = "synthetic.invalid"},
		c.roots.roots[:c.roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	owner := c.pool.slots[0].client
	until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)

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

	sync.atomic_store(&c.done, true)
}

@(test)
h3_client_close_wire_preserves_FIN_completion_and_ignores_forgery :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer tls.certificate_destroy(identity)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	allocator := context.allocator

	for mode in ([]Peer_Close_Mode{.Complete, .Missing_FIN, .Bad_Length, .Forged}) {
		server := new(Peer_Close_Server)
		server.mode = mode
		server.listener.config = {
			endpoint = {net.IP4_Loopback, 0},
			get_certificate = h3_test_get_certificate,
			get_certificate_user = identity,
			idle = {timeout = E2E_OUT_OF_REACH},
			request_timeout = E2E_OUT_OF_REACH,
			on_request = peer_close_pending,
			on_request_release = peer_close_release,
			on_request_user = server,
		}

		port, ok := listener_listen(&server.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(server, peer_close_worker)
		assert(worker != nil)
		client := new(Peer_Close_Client)
		client.pool.config.idle = {timeout = E2E_OUT_OF_REACH}
		client.roots = &roots
		client.endpoint = {net.IP4_Loopback, port}
		peer := thread.create_and_start_with_poly_data(client, peer_close_client_worker)
		assert(peer != nil)

		if mode == .Forged {
			until := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT)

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
			testing.expect_value(t, client.result.status, .OK)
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

Closing_Server :: struct {
	listener: Server,
	stop:     bool,
}

closing_worker :: proc(s: ^Closing_Server) {
	for !sync.atomic_load(&s.stop) {
		listener_step(&s.listener)
		thread.yield()
	}
}

closing_ok :: proc(_: rawptr, _: ^Server_Request, response: ^Server_Response) -> Response_Status {
	response^ = {
		status = .OK,
		body   = transmute([]u8)string("ok"),
	}
	return .Ready
}

closing_request :: proc(s: ^Closing_Server, pool: ^Pool, port: int, roots: ^tls.Cert_Pool) -> Client_Result {
	sync.atomic_store(&s.stop, false)
	worker := thread.create_and_start_with_poly_data(s, closing_worker)
	r: Client_Result
	pool_exchange_request(
		&r,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	sync.atomic_store(&s.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	return r
}

closing_peer_present :: proc(s: ^Closing_Server, peer: ^Live) -> bool {
	for p in s.listener.peers {
		if p == peer {
			return true
		}
	}
	return false
}

@(test)
h3_client_closed_lane_resends_its_close_until_drained :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Closing_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = closing_ok,
		idle                 = {timeout = 30 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := new(tls.Cert_Pool)
	defer free(roots)
	added, roots_error := tls.cert_pool_parse(roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)

	first := closing_request(server, pool, port, roots)
	if !testing.expectf(t, first.error == .None && first.status == .OK, "setup request: %v %d", first.error, first.status) {
		return
	}
	c := pool.slots[0].client
	peer: ^Live
	for p in server.listener.peers {
		if p != nil && p.adopted {
			peer = live_of(p)
		}
	}
	if !testing.expect(t, c != nil && peer != nil) {
		return
	}

	c.transport.model.smoothed_rtt = 500 * quic.MICROS
	c.transport.model.rttvar = 0
	_ = client_fail_code(c, .Protocol, "test close", .H3_Internal_Error)
	testing.expect(t, client_closing(c), "the closed lane is not closing")

	buf: [4096]u8
	lost := false
	for deadline := time.tick_add(time.tick_now(), 100 * time.Millisecond); time.tick_diff(time.tick_now(), deadline) > 0; {
		n, _, e := net.recv_udp(server.listener.socket, buf[:])
		lost ||= e == nil && n > 0
	}
	testing.expect(t, lost, "the client sent no close")
	_, _, closed := quic.peer_close(&peer.transport)
	testing.expect(t, !closed)

	_ = quic.queue_ping(&peer.transport)
	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT); !closed && time.tick_diff(time.tick_now(), deadline) > 0; {
		listener_step(&server.listener)
		_ = pool_maintain(pool, time.time_add(time.now(), time.Second))
		if !closing_peer_present(server, peer) {
			break
		}
		_, _, closed = quic.peer_close(&peer.transport)
	}
	code: u64
	application: bool
	if closing_peer_present(server, peer) {
		code, application, _ = quic.peer_close(&peer.transport)
	}
	testing.expectf(t, closed && application && code == u64(Error_Code.H3_Internal_Error), "peer close: %v %v %#x", closed, application, code)
	testing.expect(t, client_closing(c), "the closing lane left its state early")

	second := closing_request(server, pool, port, roots)
	testing.expectf(t, second.error == .None && second.status == .OK, "second request: %v %d", second.error, second.status)
	testing.expect(t, pool.slots[0].client == c && pool.slots[1].client != nil && pool.slots[1].client != c)
	testing.expect(t, c.have_socket || !client_closing(c), "the closing lane gave up its socket early")

	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT); c.have_socket && time.tick_diff(time.tick_now(), deadline) > 0; {
		_ = pool_maintain(pool, time.time_add(time.now(), time.Second))
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, !c.have_socket, "the closing lane was never released")
	testing.expect(t, !c.adopted)
}

closing_loopback_settle :: proc(sender: net.UDP_Socket) {
	mark, mark_error := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	assert(mark_error == nil)
	defer net.close(mark)
	to, to_error := net.bound_endpoint(mark)
	assert(to_error == nil)
	to.address = net.IP4_Loopback
	_, send_error := net.send_udp(sender, []u8{1}, to)
	assert(send_error == nil)
	got: [8]u8
	n, _, receive_error := net.recv_udp(mark, got[:])
	assert(receive_error == nil && n == 1)
}

@(test)
h3_client_closing_lane_reads_large_datagrams_and_skips_oversized_ones :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Closing_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = closing_ok,
		idle                 = {timeout = 30 * time.Second},
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	roots := new(tls.Cert_Pool)
	defer free(roots)
	added, roots_error := tls.cert_pool_parse(roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)

	first := closing_request(server, pool, port, roots)
	if !testing.expectf(t, first.error == .None && first.status == .OK, "setup request: %v %d", first.error, first.status) {
		return
	}
	c := pool.slots[0].client
	if !testing.expect(t, c != nil) {
		return
	}

	c.transport.model.smoothed_rtt = 500 * quic.MICROS
	c.transport.model.rttvar = 0
	_ = client_fail_code(c, .Protocol, "test close", .H3_Internal_Error)
	if !testing.expect(t, client_closing(c), "the closed lane is not closing") {
		return
	}

	local, endpoint_error := net.bound_endpoint(c.socket)
	assert(endpoint_error == nil)
	local.address = net.IP4_Loopback
	sender, sender_error := net.make_unbound_udp_socket(.IP4)
	assert(sender_error == nil)
	defer net.close(sender)
	closing_loopback_settle(sender)
	client_closing_service(c)
	before := c.transport.closing_received
	datagram: [5000]u8

	for size in ([]int{3000, 5000, 1200}) {
		_, send_error := net.send_udp(sender, datagram[:size], local)
		assert(send_error == nil)
	}

	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT);
	    c.transport.closing_received < before + 2 && time.tick_diff(time.tick_now(), deadline) > 0; {
		client_closing_service(c)
		time.sleep(5 * time.Millisecond)
	}

	testing.expectf(t, c.transport.closing_received == before + 2, "closing datagrams counted: %d, expected %d", c.transport.closing_received - before, 2)
	testing.expect(t, client_closing(c), "the closing lane left its state early")
}

Closing_Live_Run :: struct {
	live: ^Live,
	stop: bool,
}

closing_live_worker :: proc(r: ^Closing_Live_Run) {
	for !sync.atomic_load(&r.stop) && !r.live.dead {
		_ = live_step(r.live)
	}
}

@(test)
h3_standalone_live_resends_its_close_until_drained :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	s := new(Live)
	defer free(s)
	defer live_slots_free(s)
	s.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = closing_ok,
		idle                 = {timeout = 30 * time.Second},
	}
	port, ok := live_listen(s)
	assert(ok)
	defer live_close(s)
	roots := new(tls.Cert_Pool)
	defer free(roots)
	added, roots_error := tls.cert_pool_parse(roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem"))
	assert(added && roots_error == nil)
	defer tls.cert_pool_destroy(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)

	run := Closing_Live_Run{live = s}
	worker := thread.create_and_start_with_poly_data(&run, closing_live_worker)
	r: Client_Result
	pool_exchange_request(
		&r,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	sync.atomic_store(&run.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	if !testing.expectf(t, r.error == .None && r.status == .OK, "setup request: %v %d", r.error, r.status) {
		return
	}
	c := pool.slots[0].client
	assert(c != nil && net.set_blocking(c.socket, false) == nil)

	s.transport.model.smoothed_rtt = 500 * quic.MICROS
	s.transport.model.rttvar = 0
	live_die(s, "test close", nil, .H3_Internal_Error)

	buf: [4096]u8
	lost := false
	for deadline := time.tick_add(time.tick_now(), 100 * time.Millisecond); time.tick_diff(time.tick_now(), deadline) > 0; {
		n, _, e := net.recv_udp(c.socket, buf[:])
		lost ||= e == nil && n > 0
	}
	testing.expect(t, lost, "the server sent no close")

	_ = quic.queue_ping(&c.transport)
	out: [1200]u8
	if n, to, e := application_pump(&c.transport, c.migration_ready, c.peer, transport_now_us(), out[:]); e == .None && n > 0 {
		_, _ = net.send_udp(c.socket, out[:n], to)
	}
	closed := false
	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT); !closed && time.tick_diff(time.tick_now(), deadline) > 0; {
		testing.expect(t, live_step(s), "the closing connection stopped early")
		for {
			n, _, e := net.recv_udp(c.socket, buf[:])
			if e != nil || n <= 0 {
				break
			}
			_ = quic.ingest(&c.transport, transport_now_us(), c.transport.model.path, buf[:n])
		}
		_, _, closed = quic.peer_close(&c.transport)
	}
	code, application, _ := quic.peer_close(&c.transport)
	testing.expectf(t, closed && application && code == u64(Error_Code.H3_Internal_Error), "peer close: %v %v %#x", closed, application, code)

	stepping := true
	for deadline := time.tick_add(time.tick_now(), E2E_EXCHANGE_WAIT); stepping && time.tick_diff(time.tick_now(), deadline) > 0; {
		stepping = live_step(s)
	}
	testing.expect(t, !stepping, "the closing connection never ended")
}
