package http3
import "shared:async/tls"
import "core:crypto/x509"
import credential_store "shared:async/tls/credentials/store"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
h3_pool_rotates_before_lifetime_stream_exhaustion :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)

	for _ in 0 ..< 64 {
		result := pool_exchange_request(
			pool,
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), 4 * time.Second),
		)

		if !testing.expect_value(t, result.error, .None) {
			break
		}

		testing.expect_value(t, string(result.body[:result.body_len]), "retry-validated")
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, probe.calls, 64)
}

Capacity_Job :: struct {
	pool:     Pool,
	endpoint: net.Endpoint,
	roots:    []^x509.Certificate,
	result:   Client_Result,
}
capacity_job :: proc(j: ^Capacity_Job) {
	j.result = pool_exchange_request(
		&j.pool,
		j.endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		j.roots,
		time.time_add(time.now(), 6 * time.Second),
	)
}
// Sixteen clients, each on its own pool, hold a live connection to a listener
// bounded at 16. Each client connects once the one before it was answered,
// and its connection stays live in its pool until the end: sixteen handshakes
// at once overflowed the listener's socket on a loaded Linux machine (the
// system's 208 KiB receive buffer, a starved listener thread), and the client
// whose handshake packets were dropped ran out its deadline on the 1 s, 2 s,
// 4 s retransmission backoff. The listener now asks for 4 MiB, but a stock
// Linux kernel caps that at 208 KiB (net.core.rmem_max), so the test does not
// count on the grant.
@(test)
h3_listener_admits_more_than_eight_live_clients_with_explicit_bound :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		max_connections = 16,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	jobs := make([]Capacity_Job, 16)
	defer delete(jobs)

	for &j, i in jobs {
		j.endpoint = {net.IP4_Loopback, port}
		j.roots = roots.roots[:roots.count]
		assert(pool_init(&j.pool, {}, context.allocator) == .None)
		capacity_job(&j)
		testing.expectf(t, j.result.error == .None, "client %d: %v %q", i, j.result.error, j.result.reason)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	count := 0

	for p in server.listener.peers {
		if p != nil {
			count += 1
		}
	}

	testing.expect_value(t, count, 16)
	testing.expect_value(t, probe.calls, 16)

	for &j in jobs {
		pool_close(&j.pool)
	}
}

capacity_echo :: proc(data: rawptr, s: ^Connect_Stream) -> Duplex_Status {
	bytes: [64]u8
	n, e := connect_read(s, bytes[:])

	if e == .End {
		return .Done
	}

	if e == .Pending {
		return .Pending
	}

	if e != .None {
		return .Failed
	}

	wrote, we := connect_write(s, bytes[:n])

	if we != .None || wrote != n {
		return .Failed
	}

	return .Pending
}
capacity_ws_handler :: proc(data: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	if r.protocol == "websocket" {
		response^ = {
			status = 200,
			duplex = {resume = capacity_echo},
		}
	} else {
		response^ = {
			status = 200,
			body   = transmute([]u8)string("ok"),
		}
	}

	return .Ready
}
@(test)
h3_pinned_websocket_lane_serves_requests_past_the_old_stream_lifetime :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint                = {net.IP4_Loopback, 0},
		credentials             = store,
		enable_connect_protocol = true,
		on_request              = capacity_ws_handler,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true); thread.join(worker)
	}

	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	assert(pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	tunnel: Client_Connect
	defer client_connect_abort(&tunnel)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	opened := pool_connect_open(
		pool,
		endpoint,
		"synthetic.invalid",
		{method = "CONNECT", protocol = "websocket", target = "/socket", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 4 * time.Second),
		&tunnel,
	)

	if !testing.expect_value(t, opened, .None) {
		return
	}; pinned := tunnel.owner
	// A server connection used to be spent after sixteen request streams, so
	// the one lane this tunnel pins ran out and further requests were refused
	// with Capacity. Streams are now reused: the pinned lane keeps serving.
	for _ in 0 ..< 24 {
		result := pool_exchange_request(
			pool,
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), 4 * time.Second),
		)

		if !testing.expect_value(t, result.error, .None) {
			return
		}
	}

	testing.expect(t, tunnel.owner == pinned && !tunnel.stream.cancelled)
	pool.config.max_lanes = 2

	for _ in 0 ..< 64 {
		result := pool_exchange_request(
			pool,
			endpoint,
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), 4 * time.Second),
		)

		if !testing.expect_value(t, result.error, .None) {
			return
		}
	}

	testing.expect(t, tunnel.owner == pinned && !tunnel.stream.cancelled)
	n, we := connect_write(&tunnel.stream, []u8{'p', 'i', 'n', 'g'})
	testing.expect(t, n == 4 && we == .None)
	got: [16]u8
	count := 0
	deadline := time.time_add(time.now(), 2 * time.Second)

	for count == 0 && time.diff(time.now(), deadline) > 0 {
		if e := client_connect_step(&tunnel, deadline); e != .None {
			break
		}; count, _ = connect_read(&tunnel.stream, got[:])
	}

	testing.expect_value(t, string(got[:count]), "ping")
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
}

@(test)
h3_listener_overload_recovers_after_graceful_lane_retirement :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 12 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		max_connections = 1,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true); thread.join(worker)
	}

	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	first, other: Pool
	defer pool_close(&first)
	defer pool_close(&other)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}

	ready := pool_exchange_request(
		&first,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 4 * time.Second),
	)
	assert(ready.error == .None)
	denied := pool_exchange_request(
		&other,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 120 * time.Millisecond),
	)
	// A full table answers a newcomer with the listener's own Retry, and the
	// newcomer that proved its address takes the slot of the connection that
	// holds no request: first's, closed with H3_NO_ERROR.
	testing.expect_value(t, denied.error, .None)
	testing.expect_value(t, server.listener.evicted_idle, u64(1))
	pool_drain(&first)
	deadline := time.time_add(time.now(), 2 * time.Second)

	for !client_retire_ready(first.slots[0].client) && time.diff(time.now(), deadline) > 0 {
		_ = pool_maintain(&first, deadline)
	}

	testing.expect(t, client_retire_ready(first.slots[0].client))
	time.sleep(50 * time.Millisecond)
	recovered := pool_exchange_request(
		&other,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 4 * time.Second),
	)
	testing.expect_value(t, recovered.error, .None)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, probe.calls, 3)
	testing.expect_value(t, len(server.listener.peers), 1)
}

// A closed unidirectional stream of the peer gives its slot back: the
// transport raises that stream limit as such streams close, so slots kept
// for them would run the table out. Other slots wait for their own release.
@(test)
h3_closed_peer_unidirectional_streams_return_their_slots :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	s.adopted = true

	for id, i in ([]u64{2, 6, 0, 4, 3}) {
		s.in_streams[i].used = true
		s.in_streams[i].id = id
	}

	// Stream 6 is still among the transport's records; request 4 was released.
	s.transport.bufs[0].used = true
	s.transport.bufs[0].id = 6
	s.in_streams[3].released = true
	live_recycle_streams(s)
	testing.expect(t, !s.in_streams[0].used, "closed unidirectional stream kept its slot")
	testing.expect(t, s.in_streams[1].used, "open unidirectional stream lost its slot")
	testing.expect(t, s.in_streams[2].used, "unreleased request lost its slot")
	testing.expect(t, !s.in_streams[3].used, "released request kept its slot")
	testing.expect(t, s.in_streams[4].used, "local unidirectional stream lost its slot")
}

// A request whose field section is within the advertised
// SETTINGS_MAX_FIELD_SECTION_SIZE and the configured field octets is decoded,
// whatever the QPACK decoder's own default ceiling is.
@(test)
h3_request_section_within_the_advertised_size_is_accepted :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
	assert(
		qpack_transport_init(&s.qpack, &s.enc, &s.dec, {}, request_section_size(s.config), request_field_bytes(s.config)).kind ==
		.None,
	)
	defer qpack_transport_destroy(&s.qpack)
	sender: Qpack_Transport
	enc: Encoder
	unused: Decoder
	assert(qpack_transport_init(&sender, &enc, &unused, {}).kind == .None)
	defer qpack_transport_destroy(&sender)
	cookie := make([]u8, 9000)
	defer delete(cookie)

	for &octet in cookie {
		octet = 'a'
	}

	fields := [5]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":authority", "example.invalid", false},
		{":path", "/", false},
		{"cookie", string(cookie), false},
	}

	slot := &s.in_streams[0]
	slot.used = true
	assert(live_slot_buffer(s, slot))
	defer live_slot_free(s, slot)
	block := make([]u8, 16000)
	defer delete(block)
	bn, be := headers_encode(&enc, 0, block, fields[:], .Request)
	assert(be.kind == .None)
	fn, fe := frame_encode(slot.buf, FRAME_HEADERS, block[:bn])
	assert(fe.kind == .None)
	slot.contig = fn
	slot.fin = true
	_ = live_request_frames(s, slot)
	testing.expect_value(t, slot.refused, 0)
	testing.expect_value(t, slot.request.method, "GET")
	live_release(s, slot)
}
