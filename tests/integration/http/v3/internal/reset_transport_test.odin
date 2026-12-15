package http3
import "core:crypto"
import "shared:async/tls"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:os"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Reset_Server :: struct {
	listener:                          Server,
	stop, forget, forgotten, captured: bool,
	// The worker moves the adopted connection onto a fresh client-issued ID,
	// then records the token of that ID (in use) and of one still unused.
	peer_token, unused_token:          [16]u8,
	calls, releases, live:             int,
	// The worker's steps, for h3_test_wait_read.
	steps:                             int,
}
reset_test_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	s := cast(^Reset_Server)user
	s.calls += 1
	response^ = {
		status = 200,
		body   = transmute([]u8)string("reset-owned"),
	}; return .Ready
}
reset_test_release :: proc(user: rawptr, r: ^Server_Request) {
	s := cast(^Reset_Server)user
	s.releases += 1
}
reset_test_worker :: proc(s: ^Reset_Server) {
	for !sync.atomic_load(&s.stop) {
		if sync.atomic_load(&s.forget) && !sync.atomic_load(&s.forgotten) {
			// Each connection is let go as the listener lets one go: out of
			// its schedule and its table, then closed.
			for c, i in s.listener.peers {
				p := live_of(c)

				if p != nil {
					server_ready_forget(&s.listener, p)
					quic.listener_slot_leave(&s.listener.ln, i)
					live_close(p)
					free(p, s.listener.allocator)
				}
			}

			sync.atomic_store(&s.forgotten, true)
		}

		listener_step(&s.listener)
		live := 0
		for p in s.listener.peers {
			if p != nil {
				live += 1
			}
		}
		sync.atomic_store(&s.live, live)

		if !sync.atomic_load(&s.captured) {
			for p in s.listener.peers {
				if p != nil && p.adopted && reset_test_capture(s, &p.transport) {
					sync.atomic_store(&s.captured, true)
					break
				}
			}
		}

		sync.atomic_add(&s.steps, 1)
		thread.yield()
	}
}
// RFC 9000 section 10.3.1: a reset is recognised only by the token of an ID
// the endpoint uses. The handshake ID the client chose carries no token, so
// the server first rotates onto an ID the client issued with NEW_CONNECTION_ID.
reset_test_capture :: proc(s: ^Reset_Server, transport: ^quic.Connection) -> bool {
	unused := 0
	for entry in transport.migration.peer {
		if entry.used && entry.has_token && !entry.bound {
			unused += 1
		}
	}
	// One unused ID to rotate onto and one left unused for the negative case.
	if unused < 2 || quic.rotate_peer_id(transport) != .None {
		return false
	}
	tokens: [4][16]u8
	if quic.peer_reset_tokens(transport, tokens[:]) != 1 {
		return false
	}
	for entry in transport.migration.peer {
		if entry.used && entry.has_token && !entry.bound {
			s.peer_token = tokens[0]
			s.unused_token = entry.token
			return true
		}
	}
	return false
}
reset_test_init :: proc(s: ^Reset_Server, secrets: ^quic.Reset_Secrets, store: ^tls.Certificate) -> int {
	key: [32]u8
	crypto.rand_bytes(key[:])
	defer crypto.zero_explicit(&key, size_of(key))
	assert(quic.reset_secrets_init(secrets, key[:], 57, {}, reset_wall_now()) == .None)
	s.listener.config = {
		endpoint           = {net.IP4_Loopback, 0},
		get_certificate        = h3_test_get_certificate,
		get_certificate_user = store,
		reset              = secrets,
		on_request         = reset_test_handler,
		on_request_release = reset_test_release,
		on_request_user    = s,
	}

	port, ok := listener_listen(&s.listener)
	assert(ok)

	return port
}
@(test)
h3_reset_after_peer_removed_terminates_client_and_releases_pool_owners :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	secrets: quic.Reset_Secrets
	server := new(Reset_Server)
	defer free(server)
	port := reset_test_init(server, &secrets, store)
	defer {
		listener_close(&server.listener)
		testing.expect_value(t, quic.reset_secrets_destroy(&secrets), .None)
	}

	worker := thread.create_and_start_with_poly_data(server, reset_test_worker)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	certificates := [1]^tls.Certificate{store}
	request := Client_Request {
		method             = "GET",
		target             = "/",
		authority          = "synthetic.invalid",
		certificates       = certificates[:],
	}

	first: Client_Result
	pool_exchange_request(
		&first,
		&pool,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)

	if !testing.expect_value(t, first.error, .None) {
		return
	}

	// The lane sends what it still owes (the acknowledgement of the first
	// response, due within max_ack_delay) while the server still knows the
	// connection. The POST below is then the only datagram the forgotten
	// server answers with a stateless reset, and it is on the wire when the
	// reset arrives: a lane takes in what its socket holds before it sends
	// (client_take_queued), so a reset that answered an earlier datagram would
	// end the lane before the POST left, and the pool would rightly send the
	// POST once on a new lane.
	lane := pool.slots[0].client
	for flushed := time.tick_now(); time.tick_since(flushed) < 200 * time.Millisecond; {
		_ = client_pump(lane)
		thread.yield()
	}
	sync.atomic_store(&server.forget, true)
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	for !sync.atomic_load(&server.forgotten) && time.diff(time.now(), deadline) > 0 {thread.yield()}
	assert(sync.atomic_load(&server.forgotten))
	// A lane pins no generation of its client certificate: the handshake
	// held its pin only while it signed.
	pins, pe := tls.certificate_stats(store)
	testing.expect_value(t, pe, nil)
	testing.expect_value(t, pins.active_leases, 0)
	// A POST: the pool sends an idempotent request on a lost lane again on a
	// new one (pool_exchange_retry_allowed), and this test is about the lane
	// the reset ends.
	posted := request
	posted.method = "POST"
	second: Client_Result
	pool_exchange_request(
		&second,
		&pool,
		endpoint,
		"synthetic.invalid",
		posted,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect(t, !second.retried, "a POST that reached the wire was sent again")
	testing.expect_value(t, second.error, .Network)
	testing.expect_value(t, string(second.reason[:second.reason_len]), "stateless reset")
	c := pool.slots[0].client
	testing.expect(t, c != nil && c.dead && !c.adopted && !c.have_socket && !c.qpack.ready)
	pins, pe = tls.certificate_stats(store)
	testing.expect_value(t, pe, nil)
	testing.expect_value(t, pins.active_leases, 0)
	sync.atomic_store(&server.forget, false)
	third: Client_Result
	pool_exchange_request(
		&third,
		&pool,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, third.error, .None)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, server.calls, 2)
	testing.expect_value(t, server.releases, 2)
}
@(test)
h3_server_detects_unknown_prefix_reset_of_id_in_use_and_releases_request_once :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	secrets: quic.Reset_Secrets
	server := new(Reset_Server)
	defer free(server)
	port := reset_test_init(server, &secrets, store)
	defer {
		listener_close(&server.listener)
		testing.expect_value(t, quic.reset_secrets_destroy(&secrets), .None)
	}

	worker := thread.create_and_start_with_poly_data(server, reset_test_worker)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	first: Client_Result
	pool_exchange_request(
		&first,
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)

	if !testing.expect_value(t, first.error, .None) {
		return
	}

	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)

	for !sync.atomic_load(&server.captured) && time.diff(time.now(), deadline) > 0 {
		thread.yield()
	}

	assert(sync.atomic_load(&server.captured))
	socket, e := net.make_unbound_udp_socket(.IP4)
	assert(e == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	packet: [21]u8
	packet[0] = 0x40
	// The token of an ID the client issued but the server never used is not
	// checked (RFC 9000 section 10.3.1): the connection survives it.
	copy(packet[5:], server.unused_token[:])
	n, se := net.send_udp(socket, packet[:], {net.IP4_Loopback, port})
	assert(se == nil && n == 21)
	testing.expect(t, h3_test_wait_read(&server.steps, server.listener.socket), "the server read the reset")
	testing.expect_value(t, sync.atomic_load(&server.live), 1)
	copy(packet[5:], server.peer_token[:])
	n, se = net.send_udp(socket, packet[:], {net.IP4_Loopback, port})
	assert(se == nil && n == 21)

	// The listener ends the connection when its thread next reads, which a
	// loaded host delays past any fixed wait (40 ms was not always enough).
	for until := time.tick_now(); sync.atomic_load(&server.live) > 0 && time.tick_since(until) < E2E_EXCHANGE_WAIT; {
		time.sleep(time.Millisecond)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	active := 0

	for p in server.listener.peers {
		if p != nil {
			active += 1
		}
	}

	testing.expect_value(t, active, 0)
	testing.expect_value(t, server.calls, 1)
	testing.expect_value(t, server.releases, 1)
}

@(test)
// No per-test time limit: most of this test is compiling the peer, which
// took 24 s of wall clock for 1.4 s of CPU at load 157 and more than the
// former 30 s limit at load 350. The suite deadline guards against a hang.
h3_independent_odin_peer_validates_reset_token_and_loop_guards :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	secrets: quic.Reset_Secrets
	key: [32]u8

	for &value, i in key {
		value = u8(i + 1)
	}

	assert(quic.reset_secrets_init(&secrets, key[:], 57, {}, reset_wall_now()) == .None)
	server := new(Reset_Server)
	defer free(server)
	server.listener.config = {
		endpoint    = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = store,
		reset       = &secrets,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer {
		listener_close(&server.listener)
		testing.expect_value(t, quic.reset_secrets_destroy(&secrets), .None)
	}

	cid: [16]u8
	lease, e := quic.reset_cid_issue(&secrets, cid[:], reset_wall_now())
	assert(e == .None)
	assert(quic.reset_cid_release(&secrets, &lease, reset_wall_now()) == .None)
	worker := thread.create_and_start_with_poly_data(server, reset_test_worker)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	port_buf: [16]u8
	port_text := fmt.bprintf(port_buf[:], "%d", port)
	hex: [32]u8
	alphabet := "0123456789abcdef"

	for value, i in cid {
		hex[i * 2] = alphabet[value >> 4]
		hex[i * 2 + 1] = alphabet[value & 15]
	}

	// The peer is its own program so that the stateless reset crosses a real
	// process and socket boundary. It imports nothing from this package.
	compiler := os.get_env("ODIN", context.temp_allocator)

	if compiler == "" {
		compiler = "odin"
	}

	temporary, _ := os.temp_directory(context.temp_allocator)
	peer := fmt.tprintf("%s/http3-reset-peer-%d", temporary, port)
	defer os.remove(peer)
	built, _, build_output, be := os.process_exec(
		{
			command = []string {
				compiler,
				"build",
				#directory + "/../../../tests/integration/http/v3/reset_peer",
				"-thread-count:1",
				"-warnings-as-errors",
				fmt.tprintf("-out:%s", peer),
			},
		},
		context.temp_allocator,
	)
	testing.expectf(t, be == nil && built.exit_code == 0, "building the reset peer: %s", string(build_output))
	process, pe := os.process_start({command = []string{peer, port_text, string(hex[:])}})
	assert(pe == nil)
	// A hang guard: the peer waits at most 20 s (RESET_PEER_ANSWER_WAIT) for the
	// reset, then a fraction of a second for the silences it checks.
	status, we := os.process_wait(process, 60 * time.Second)

	if we != nil || !status.exited {
		_ = os.process_kill(process)
		_, _ = os.process_wait(process, 5 * time.Second)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect(t, we == nil && status.exit_code == 0)
	count := 0

	for p in server.listener.peers {
		if p != nil {
			count += 1
		}
	}; testing.expect_value(t, count, 0)
}

@(test)
h3_independent_curl_accepts_reset_transport_parameter_and_keyed_cid :: proc(t: ^testing.T) {
	// curl's --max-time is 90 s for each of its runs, a hang guard.
	testing.set_fail_timeout(t, 240 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	secrets: quic.Reset_Secrets
	server := new(Reset_Server)
	defer free(server)
	port := reset_test_init(server, &secrets, store)
	defer {
		listener_close(&server.listener)
		testing.expect_value(t, quic.reset_secrets_destroy(&secrets), .None)
	}

	worker := thread.create_and_start_with_poly_data(server, reset_test_worker)
	defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	path := temp_path(fmt.tprintf("webtools387-curl-%d.txt", port))
	output, oe := os.open(path, {.Read, .Write, .Create, .Trunc})
	assert(oe == nil)
	defer os.close(output)
	url_buf: [96]u8
	url := fmt.bprintf(url_buf[:], "https://127.0.0.1:%d/", port)
	process, pe := os.process_start(
		{
			command = []string {
				curl,
				"--http3-only",
				"--insecure",
				"--noproxy",
				"*",
				"--max-time",
				"90",
				"--connect-timeout",
				"60",
				"-sS",
				url,
			},
			stdout = output,
			stderr = output,
		},
	); assert(pe == nil)
	status, we := os.process_wait(process)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	_, _ = os.seek(output, 0, .Start)
	body: [2048]u8
	n, _ := os.read(output, body[:])
	testing.expect(t, we == nil && status.exit_code == 0, string(body[:n]))
	testing.expect_value(t, string(body[:n]), "reset-owned")
	testing.expect_value(t, server.calls, 1)
	testing.expect_value(t, server.releases, 1)
}
