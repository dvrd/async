package http3
import "core:crypto"
import "shared:async/tls"
import credential_store "shared:async/tls/credentials/store"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "shared:async/quic/conn"
import "core:os"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Reset_Server :: struct {
	listener:                          Listener,
	stop, forget, forgotten, captured: bool,
	peer_token:                        [16]u8,
	calls, releases:                   int,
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
			for &p in s.listener.peers {
				if p != nil {
					live_close(p)
					free(p, s.listener.allocator)
					p = nil
				}
			}

			sync.atomic_store(&s.forgotten, true)
		}

		listener_step(&s.listener)

		if !sync.atomic_load(&s.captured) {
			for p in s.listener.peers {
				if p != nil && p.adopted {
					tokens: [4][16]u8

					if conn.peer_reset_tokens(&p.transport, tokens[:]) > 0 {
						s.peer_token = tokens[0]
						sync.atomic_store(&s.captured, true)
						break
					}
				}
			}
		}

		thread.yield()
	}
}
reset_test_init :: proc(s: ^Reset_Server, secrets: ^quic.Reset_Secrets, store: ^credential_store.Store) -> int {
	key: [32]u8
	crypto.rand_bytes(key[:])
	defer crypto.zero_explicit(&key, size_of(key))
	assert(quic.reset_secrets_init(secrets, key[:], 57, {}, reset_wall_now()) == .None)
	s.listener.config = {
		endpoint           = {net.IP4_Loopback, 0},
		credentials        = store,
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
	testing.set_fail_timeout(t, 15 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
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

	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	request := Client_Request {
		method             = "GET",
		target             = "/",
		authority          = "synthetic.invalid",
		client_credentials = store,
	}

	first := pool_exchange_request(
		&pool,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)

	if !testing.expect_value(t, first.error, .None) {
		return
	}

	sync.atomic_store(&server.forget, true)
	deadline := time.time_add(time.now(), time.Second)
	for !sync.atomic_load(&server.forgotten) && time.diff(time.now(), deadline) > 0 {thread.yield()}
	assert(sync.atomic_load(&server.forgotten))
	pins, pe := credential_store.stats(store)
	testing.expect_value(t, pe.kind, .None)
	testing.expect_value(t, pins.active_leases, 1)
	second := pool_exchange_request(
		&pool,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 4 * time.Second),
	)
	testing.expect_value(t, second.error, .Network)
	testing.expect_value(t, string(second.reason[:second.reason_len]), "stateless reset")
	c := pool.slots[0].client
	testing.expect(t, c != nil && c.dead && !c.adopted && !c.have_socket && !c.qpack.ready)
	pins, pe = credential_store.stats(store)
	testing.expect_value(t, pe.kind, .None)
	testing.expect_value(t, pins.active_leases, 0)
	sync.atomic_store(&server.forget, false)
	third := pool_exchange_request(
		&pool,
		endpoint,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), 4 * time.Second),
	)
	testing.expect_value(t, third.error, .None)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, server.calls, 2)
	testing.expect_value(t, server.releases, 2)
}
@(test)
h3_listener_detects_unknown_prefix_reset_and_releases_request_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 12 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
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

	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	first := pool_exchange_request(
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)

	if !testing.expect_value(t, first.error, .None) {
		return
	}

	deadline := time.time_add(time.now(), time.Second)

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
	copy(packet[5:], server.peer_token[:])
	n, se := net.send_udp(socket, packet[:], {net.IP4_Loopback, port})
	assert(se == nil && n == 21)
	time.sleep(40 * time.Millisecond)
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
h3_independent_odin_peer_validates_reset_token_and_loop_guards :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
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
		credentials = store,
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
	status, we := os.process_wait(process, 30 * time.Second)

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
	testing.set_fail_timeout(t, 10 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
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
				"6",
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

@(test)
h3_reset_key_retention_must_cover_retry_token_lifetime :: proc(t: ^testing.T) {
	key: [32]u8
	crypto.rand_bytes(key[:])
	secrets: quic.Reset_Secrets
	retry: quic.Retry_Tokens
	assert(quic.reset_secrets_init(&secrets, key[:], 1, {retention_ms = 1000}, reset_wall_now()) == .None)
	defer quic.reset_secrets_destroy(&secrets)
	assert(quic.retry_tokens_init(&retry, key[:], 1, 30, time.to_unix_seconds(time.now())) == .None)
	defer quic.retry_tokens_destroy(&retry)
	testing.expect(t, !reset_config_valid(&secrets, &retry))
	testing.expect(t, reset_config_valid(&secrets, nil))
	testing.expect(t, reset_config_valid(nil, &retry))
}
