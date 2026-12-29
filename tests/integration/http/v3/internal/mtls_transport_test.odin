package http3

import "shared:async/tls"
import "core:net"
import "core:fmt"
import "shared:async/quic"
import "core:os"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

H3_Mutual_Probe :: struct {
	calls, authenticated, anonymous: int,
	valid:                           bool,
	allowed:                         [2][32]u8,
}
h3_mutual_handler :: proc(data: rawptr, request: ^Server_Request, response: ^Server_Response) -> Response_Status {
	p := cast(^H3_Mutual_Probe)data
	p.calls += 1

	if request.peer_identity.authenticated {
		p.authenticated += 1
		digest := request.peer_identity.certificate_sha256
		p.valid = p.valid && (digest == p.allowed[0] || digest == p.allowed[1])
		response^ = {
			status = .OK,
			body   = transmute([]u8)string("authenticated"),
		}
	} else {
		p.anonymous += 1
		response^ = {
			status = .OK,
			body   = transmute([]u8)string("anonymous"),
		}
	}

	return .Ready
}
h3_mutual_store :: proc(cert, key: []u8) -> ^tls.Certificate {
	s, se := tls.certificate_from_pem(cert, key)
	assert(se == nil)

	return s
}
h3_mutual_digest :: proc(s: ^tls.Certificate) -> [32]u8 {
	if s == nil {
		return {}
	}

	digest, fe := tls.certificate_fingerprint(s)
	assert(fe == nil)

	return digest
}
@(test)
h3_mutual_tls_full_auth_flight_identity_and_rejections :: proc(t: ^testing.T) {
	server := h3_mutual_store(#load("../../../tests/testdata/mtls/server.pem"), #load("../../../tests/testdata/mtls/server-key.pem"))
	defer tls.certificate_destroy(server)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	certs := [][]u8 {
		#load("../../../tests/testdata/mtls/client.pem"),
		#load("../../../tests/testdata/mtls/client-large.pem"),
		nil,
		nil,
		#load("../../../tests/testdata/mtls/rogue.pem"),
		#load("../../../tests/testdata/mtls/wrong-eku.pem"),
		#load("../../../tests/testdata/mtls/expired.pem"),
	}

	keys := [][]u8 {
		#load("../../../tests/testdata/mtls/client-key.pem"),
		#load("../../../tests/testdata/mtls/client-large-key.pem"),
		nil,
		nil,
		#load("../../../tests/testdata/mtls/rogue-key.pem"),
		#load("../../../tests/testdata/mtls/wrong-eku-key.pem"),
		#load("../../../tests/testdata/mtls/expired-key.pem"),
	}

	for cert, i in certs {
		identity: ^tls.Certificate

		if cert != nil {
			identity = h3_mutual_store(cert, keys[i])
		}

		probe := H3_Mutual_Probe {
			valid = true,
		}

		probe.allowed[0] = h3_mutual_digest(identity)
		policy := tls.Client_Auth_Config {
			client_auth  = .Require_And_Verify_Client_Cert,
			client_cas = roots.roots[:roots.count],
		}

		if i == 2 {
			policy.client_auth = .Verify_Client_Cert_If_Given
		}

		state := new(Application_Server)
		qpack: Qpack_Config

		if i == 0 {
			qpack = {
				table_capacity  = 4096,
				blocked_streams = 4,
			}
		}

		state.listener.config = {
			endpoint        = {net.IP4_Loopback, 0},
			get_certificate     = h3_test_get_certificate,
			get_certificate_user = server,
			client_auth     = &policy,
			on_request      = h3_mutual_handler,
			on_request_user = &probe,
			qpack           = qpack,
		}

		port, ok := listener_listen(&state.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(
			state,
			proc(s: ^Application_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener)}},
		)
		endpoint := net.Endpoint{net.IP4_Loopback, port}
		relay: Mutual_Auth_Relay
		relay_worker: ^thread.Thread

		if i == 1 {
			fd, e := net.make_unbound_udp_socket(.IP4)
			assert(e == nil)
			assert(net.bind(fd, {net.IP4_Loopback, 0}) == .None)
			_ = net.set_option(fd, .Receive_Timeout, 10 * time.Millisecond)
			ep, _ := net.bound_endpoint(fd)
			relay.socket = fd
			relay.server = endpoint
			endpoint = ep
			relay_worker = thread.create_and_start_with_poly_data(&relay, mutual_auth_relay_run)
		}

		pool: Pool
		result: Client_Result
		pool_exchange_request(
			&result,
			&pool,
			endpoint,
			"localhost",
			{
				method = "GET",
				target = "/private",
				authority = "localhost",
				certificates = []^tls.Certificate{identity} if identity != nil else nil,
				qpack = qpack,
			},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)

		if result.error != .None {
			fmt.printf(
				"mTLS H3 case %d error=%v reason=%s\n",
				i,
				result.error,
				string(result.reason[:result.reason_len]),
			)
		}

		pool_close(&pool)

		if i == 1 {
			sync.atomic_store(&relay.stop, true)
			thread.join(relay_worker)
			thread.destroy(relay_worker)
			net.close(relay.socket)
			testing.expect(t, relay.auth_dropped && relay.auth_reordered && relay.app_dropped)
		}

		sync.atomic_store(&state.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		listener_close(&state.listener)
		free(state)

		if i < 3 {
			testing.expect_value(t, result.error, .None)
			expected := "authenticated" if i < 2 else "anonymous"
			testing.expect_value(t, string(result.body[:result.body_len]), expected)
			testing.expect(t, probe.valid && probe.calls == 1)
		} else {
			testing.expect(t, result.error != .None)
			testing.expect_value(t, probe.calls, 0)
		}

		if identity != nil {
			tls.certificate_destroy(identity)
		}
	}
}
@(test)
h3_mutual_tls_lane_keeps_its_identity_and_no_certificate_after_authentication :: proc(t: ^testing.T) {
	server := h3_mutual_store(#load("../../../tests/testdata/mtls/server.pem"), #load("../../../tests/testdata/mtls/server-key.pem"))
	defer tls.certificate_destroy(server)
	client := h3_mutual_store(#load("../../../tests/testdata/mtls/client.pem"), #load("../../../tests/testdata/mtls/client-key.pem"))
	want := h3_mutual_digest(client)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	probe := H3_Mutual_Probe {
		valid = true,
	}

	probe.allowed[0] = want
	policy := tls.Client_Auth_Config {
		client_auth = .Require_And_Verify_Client_Cert,
		client_cas  = roots.roots[:roots.count],
	}

	state := new(Application_Server)
	defer free(state)
	state.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = server,
		client_auth          = &policy,
		on_request           = h3_mutual_handler,
		on_request_user      = &probe,
	}

	port, ok := listener_listen(&state.listener)
	assert(ok)
	defer listener_close(&state.listener)
	worker := thread.create_and_start_with_poly_data(
		state,
		proc(s: ^Application_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener)}},
	)
	pool: Pool
	result: Client_Result
	pool_exchange_request(
		&result,
		&pool,
		{net.IP4_Loopback, port},
		"localhost",
		{
			method = "GET",
			target = "/private",
			authority = "localhost",
			certificates = []^tls.Certificate{client},
		},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	sync.atomic_store(&state.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	defer pool_close(&pool)

	destroyed := tls.certificate_destroy(client)
	testing.expect_value(t, destroyed, nil)
	testing.expect_value(t, result.error, Client_Error.None)
	lane := pool.slots[0].client
	if !testing.expect(t, lane != nil && lane.authed && !lane.dead, "the pool keeps the authenticated lane") {
		return
	}

	testing.expect_value(t, lane.client_certificate_count, 0)
	testing.expect(t, lane.client_certificates == {}, "the lane holds no certificate after authentication")
	testing.expect(t, lane.get_client_certificate == nil && lane.get_client_certificate_user == nil)

	ticket := [?]u8{4, 0, 0, 18, 0, 0, 0, 60, 0, 0, 0, 0, 1, 7, 0, 4, 1, 2, 3, 4, 0, 0}
	session: tls.Session
	defer tls.session_clear(&session)
	remembered := quic.handshake_remember_ticket(
		&lane.transport.hs,
		ticket[:],
		&session,
		client_session_scope(lane),
		time.now(),
	)
	testing.expect_value(t, remembered, nil)
	testing.expect(t, session.has_client_identity && session.client_identity == want, "a late ticket is bound to the identity the lane opened with")
}
@(test)
h3_mutual_tls_pool_does_not_reuse_authenticated_identity_for_anonymous_request :: proc(t: ^testing.T) {
	server := h3_mutual_store(#load("../../../tests/testdata/mtls/server.pem"), #load("../../../tests/testdata/mtls/server-key.pem"))
	defer tls.certificate_destroy(server)
	client := h3_mutual_store(#load("../../../tests/testdata/mtls/client.pem"), #load("../../../tests/testdata/mtls/client-key.pem"))
	defer tls.certificate_destroy(client)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	probe := H3_Mutual_Probe {
		valid = true,
	}

	probe.allowed[0] = h3_mutual_digest(client)
	policy := tls.Client_Auth_Config {
		client_auth  = .Verify_Client_Cert_If_Given,
		client_cas = roots.roots[:roots.count],
	}

	state := new(Application_Server)
	defer free(state)
	state.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = server,
		client_auth     = &policy,
		on_request      = h3_mutual_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&state.listener)
	assert(ok)
	defer listener_close(&state.listener)
	worker := thread.create_and_start_with_poly_data(
		state,
		proc(s: ^Application_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener)}},
	)
	pool: Pool

	for identity in ([]^tls.Certificate{client, nil, client}) {
		result: Client_Result
		pool_exchange_request(
			&result,
			&pool,
			{net.IP4_Loopback, port},
			"localhost",
			{
				method = "GET",
				target = "/private",
				authority = "localhost",
				certificates = []^tls.Certificate{identity} if identity != nil else nil,
			},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)
		testing.expect_value(t, result.error, .None)
		testing.expect_value(
			t,
			string(result.body[:result.body_len]),
			"authenticated" if identity != nil else "anonymous",
		)
	}

	pool_close(&pool)
	sync.atomic_store(&state.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, probe.valid && probe.calls == 3 && probe.authenticated == 2 && probe.anonymous == 1)
}

Mutual_Auth_Relay :: struct {
	socket:                                                                  net.UDP_Socket,
	server, client:                                                          net.Endpoint,
	have_client, stop, auth_dropped, auth_held, auth_reordered, app_dropped: bool,
	held:                                                                    [4096]u8,
	held_n:                                                                  int,
}
mutual_auth_relay_run :: proc(r: ^Mutual_Auth_Relay) {
	for !sync.atomic_load(&r.stop) {
		packet: [4096]u8
		n, from, e := net.recv_udp(r.socket, packet[:])

		if e != nil || n <= 0 {
			continue
		}

		if from.port == r.server.port {
			if r.have_client {
				_, _ = net.send_udp(r.socket, packet[:n], r.client)
			}; continue
		}

		r.client = from
		r.have_client = true
		view, _, de := quic.packet_decode_v1(packet[:n], 8)

		if de == .None && view.kind == .Handshake && n > 500 {
			if !r.auth_dropped {
				r.auth_dropped = true
				continue
			}

			if !r.auth_held {
				r.auth_held = true
				r.held_n = copy(r.held[:], packet[:n])
				continue
			}
		}

		if packet[0] & 0x80 == 0 && !r.app_dropped {
			r.app_dropped = true
			continue
		}

		_, _ = net.send_udp(r.socket, packet[:n], r.server)

		if r.held_n > 0 {
			_, _ = net.send_udp(r.socket, r.held[:r.held_n], r.server)
			_, _ = net.send_udp(r.socket, r.held[:r.held_n], r.server)
			r.held_n = 0
			r.auth_reordered = true
		}
	}
}

@(test)
h3_mutual_tls_independent_curl_authenticates_and_rejects_missing_identity :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	server := h3_mutual_store(#load("../../../tests/testdata/mtls/server.pem"), #load("../../../tests/testdata/mtls/server-key.pem"))
	defer tls.certificate_destroy(server)
	client := h3_mutual_store(#load("../../../tests/testdata/mtls/client.pem"), #load("../../../tests/testdata/mtls/client-key.pem"))
	defer tls.certificate_destroy(client)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)

	for present in ([]bool{true, false}) {
		probe := H3_Mutual_Probe {
			valid = true,
		}

		probe.allowed[0] = h3_mutual_digest(client)
		policy := tls.Client_Auth_Config {
			client_auth  = .Require_And_Verify_Client_Cert,
			client_cas = roots.roots[:roots.count],
		}

		state := new(Application_Server)
		state.listener.config = {
			endpoint        = {net.IP4_Loopback, 0},
			get_certificate     = h3_test_get_certificate,
			get_certificate_user = server,
			client_auth     = &policy,
			on_request      = h3_mutual_handler,
			on_request_user = &probe,
		}

		port, ok := listener_listen(&state.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(
			state,
			proc(s: ^Application_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener)}},
		)
		path := temp_path(fmt.tprintf("webtools-mtls-h3-curl-%v-%d.txt", present, port))
		file, oe := os.open(path, {.Read, .Write, .Create, .Trunc})
		assert(oe == nil)
		command := []string {
			curl,
			"--http3-only",
			"--noproxy",
			"*",
			"--fail",
			"--max-time",
			"90",
			"--connect-timeout",
			"60",
			"--cacert",
			#directory + "/../../../tests/testdata/mtls/root.pem",
			"--resolve",
			fmt.tprintf("localhost:%d:127.0.0.1", port),
			fmt.tprintf("https://localhost:%d/private", port),
		}

		with_identity := []string {
			curl,
			"--http3-only",
			"--noproxy",
			"*",
			"--fail",
			"--max-time",
			"90",
			"--connect-timeout",
			"60",
			"--cacert",
			#directory + "/../../../tests/testdata/mtls/root.pem",
			"--cert",
			#directory + "/../../../tests/testdata/mtls/client.pem",
			"--key",
			#directory + "/../../../tests/testdata/mtls/client-key.pem",
			"--resolve",
			fmt.tprintf("localhost:%d:127.0.0.1", port),
			fmt.tprintf("https://localhost:%d/private", port),
		}

		if present {
			command = with_identity
		}

		child, e := os.process_start({command = command, stdout = file, stderr = file})
		assert(e == nil)
		result, we := os.process_wait(child)
		sync.atomic_store(&state.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		listener_close(&state.listener)
		free(state)
		_, _ = os.seek(file, 0, .Start)
		output: [4096]u8
		n, _ := os.read(file, output[:])
		os.close(file)
		os.remove(path)

		if present {
			testing.expect(t, we == nil && result.exit_code == 0, string(output[:n]))
			testing.expect(t, probe.valid && probe.authenticated == 1)
		} else {
			testing.expect(t, we == nil && result.exit_code != 0)
			testing.expect_value(t, probe.calls, 0)
		}
	}
}

@(test)
h3_mutual_tls_missing_identity_is_closed_with_certificate_required :: proc(t: ^testing.T) {
	server := h3_mutual_store(#load("../../../tests/testdata/mtls/server.pem"), #load("../../../tests/testdata/mtls/server-key.pem"))
	defer tls.certificate_destroy(server)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	probe: H3_Mutual_Probe
	policy := tls.Client_Auth_Config {
		client_auth = .Require_And_Verify_Client_Cert,
		client_cas  = roots.roots[:roots.count],
	}
	state := new(Application_Server)
	defer free(state)
	state.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = server,
		client_auth          = &policy,
		on_request           = h3_mutual_handler,
		on_request_user      = &probe,
	}
	port, ok := listener_listen(&state.listener)
	assert(ok)
	worker := thread.create_and_start_with_poly_data(
		state,
		proc(s: ^Application_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener)}},
	)
	pool: Pool
	start := time.tick_now()
	result: Client_Result
	pool_exchange_request(
		&result,
		&pool,
		{net.IP4_Loopback, port},
		"localhost",
		{method = "GET", target = "/private", authority = "localhost"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	elapsed := time.tick_since(start)
	pool_close(&pool)
	sync.atomic_store(&state.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	listener_close(&state.listener)
	testing.expect_value(t, result.error, Client_Error.Protocol)
	testing.expect_value(t, string(result.reason[:result.reason_len]), "peer close 372")
	testing.expectf(t, elapsed < E2E_PROMPT, "the client waited %v", elapsed)
	testing.expect_value(t, probe.calls, 0)
}
