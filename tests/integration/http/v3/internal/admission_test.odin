package http3

import "shared:async/tls"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

admission_strangers :: proc(t: ^testing.T, sender: net.UDP_Socket, port, count: int, tag: u8) {
	for index in 0 ..< count {
		name: [8]u8
		id := transmute([]u8)fmt.bprintf(name[:], "str%c%04d", tag, index)
		packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, u8(index)}, id)
		sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(packet))
	}
}

ADMISSION_WAIT :: 5 * time.Second

admission_retries :: proc(server: ^Server, sender: net.UDP_Socket) -> int {
	count := 0

	for {
		packet: [4096]u8
		n, error := listener_reply_recv(server, sender, packet[:])

		if error != nil || n <= 0 {
			return count
		}

		view, _, decoded := quic.packet_decode_v1(packet[:n], LIVE_SCID_LEN)

		if decoded == .None && view.kind == .Retry {
			count += 1
		}
	}
}

admission_request :: proc(pool: ^Pool, port: int, roots: ^tls.Cert_Pool) -> (result: Client_Result) {
	pool_exchange_request(
		&result,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)

	return result
}

@(test)
h3_full_table_evicts_an_unfinished_handshake_for_a_new_client :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint          = {net.IP4_Loopback, 0},
		get_certificate       = h3_test_get_certificate,
		get_certificate_user = store,
		on_request        = retry_test_handler,
		on_request_user   = &probe,
		max_connections   = 4,
		handshake_timeout = 30 * time.Second,
		retry_above       = -1,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	sender := batch_test_socket()
	defer net.close(sender)
	admission_strangers(t, sender, port, 4, 'a')

	start := time.now()

	for server.listener.admitted < 4 && time.since(start) < ADMISSION_WAIT {
		listener_step(&server.listener)
		thread.yield()
	}

	testing.expect_value(t, server.listener.admitted, u64(4))
	testing.expect_value(t, listener_occupied(&server.listener), 4)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	result := admission_request(pool, port, &roots)
	testing.expect(t, result.error == .None && result.status == .OK, "the new client was shut out of a full table")

	other := new(Pool)
	defer free(other)
	second := admission_request(other, port, &roots)
	testing.expect(t, second.error == .None && second.status == .OK)
	again := admission_request(pool, port, &roots)
	testing.expect(t, again.error == .None && again.status == .OK && again.handshakes == 1)
	pool_close(pool)
	pool_close(other)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect_value(t, probe.calls, 3)
	testing.expect_value(t, server.listener.evicted, u64(2))
	testing.expect_value(t, server.listener.admitted, u64(6))
}

Admission_Exchange :: struct {
	port:   int,
	roots:  ^tls.Cert_Pool,
	result: Client_Result,
	done:   bool,
}

admission_exchange :: proc(exchange: ^Admission_Exchange) {
	pool := new(Pool)
	defer free(pool)
	exchange.result = admission_request(pool, exchange.port, exchange.roots)
	pool_close(pool)
	sync.atomic_store(&exchange.done, true)
}

admission_place_take :: proc(user: rawptr) -> quic.Handshake_Admission {
	free := cast(^int)user

	if free^ == 0 {
		return .Deferred
	}

	free^ -= 1

	return .Admitted
}

admission_place_give :: proc(user: rawptr) {
	(cast(^int)user)^ += 1
}

@(test)
h3_proven_client_waits_for_a_handshake_place :: proc(t: ^testing.T) {
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	places := 0
	server := new(Server)
	defer free(server)
	server.config = {
		endpoint          = {net.IP4_Loopback, 0},
		get_certificate       = h3_test_get_certificate,
		get_certificate_user = store,
		on_request        = retry_test_handler,
		on_request_user   = &probe,
		max_connections   = 4,
		handshake_timeout = 30 * time.Second,
		retry             = &tokens,
		handshake_admit   = admission_place_take,
		handshake_release = admission_place_give,
		handshake_user    = &places,
	}

	port, ok := listener_listen(server)
	assert(ok)
	defer listener_close(server)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	exchange := Admission_Exchange{ port = port, roots = &roots }
	client := thread.create_and_start_with_poly_data(&exchange, admission_exchange)
	defer thread.destroy(client)
	start := time.now()

	for server.line.count == 0 && time.since(start) < ADMISSION_WAIT {
		listener_step(server)
		thread.yield()
	}

	testing.expect(t, server.line.count > 0, "the client waits")
	testing.expect_value(t, server.admitted, u64(0))
	places = 1
	quic.listener_line_wake(&server.ln)
	listener_step(server)
	listener_step(server)
	testing.expect_value(t, server.admitted, u64(1))

	for !sync.atomic_load(&exchange.done) {
		listener_step(server)
		thread.yield()
	}

	thread.join(client)
	testing.expect(t, exchange.result.error == .None && exchange.result.status == .OK)
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, places, 1)
	testing.expect_value(t, server.admitted, u64(1))
}

@(test)
h3_server_limits_connections_per_address :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	listener := new(Server)
	defer free(listener)
	listener.config = {
		endpoint                    = {net.IP4_Loopback, 0},
		get_certificate                 = h3_test_get_certificate,
		get_certificate_user = store,
		max_connections             = 8,
		max_connections_per_address = 2,
	}

	port, ok := listener_listen(listener)
	assert(ok)
	defer listener_close(listener)
	sender := batch_test_socket()
	defer net.close(sender)
	admission_strangers(t, sender, port, 5, 'b')
	start := time.now()

	for listener.admitted + listener.refused_address < 5 && time.since(start) < ADMISSION_WAIT {
		listener_step(listener)
		thread.yield()
	}

	testing.expect_value(t, listener.admitted, u64(2))
	testing.expect_value(t, listener_occupied(listener), 2)
	testing.expect_value(t, listener.refused_address, u64(3))
	testing.expect_value(t, listener.evicted, u64(0))
	bad := new(Server)
	defer free(bad)
	bad.config = {
		endpoint                    = {net.IP4_Loopback, 0},
		get_certificate                 = h3_test_get_certificate,
		get_certificate_user = store,
		max_connections_per_address = -1,
	}

	_, valid := listener_listen(bad)
	testing.expect(t, !valid)
}

@(test)
h3_address_at_its_limit_yields_to_a_validated_client :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint                    = {net.IP4_Loopback, 0},
		get_certificate                 = h3_test_get_certificate,
		get_certificate_user = store,
		on_request                  = retry_test_handler,
		on_request_user             = &probe,
		retry                       = &tokens,
		retry_above                 = 8,
		max_connections             = 8,
		max_connections_per_address = 2,
		handshake_timeout           = 30 * time.Second,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	sender := batch_test_socket()
	defer net.close(sender)
	admission_strangers(t, sender, port, 5, 'e')
	start := time.now()
	retries := 0

	for (server.listener.admitted < 2 || retries < 3) && time.since(start) < ADMISSION_WAIT {
		listener_step(&server.listener)
		retries += admission_retries(&server.listener, sender)
		thread.yield()
	}

	testing.expect_value(t, retries, 3)

	testing.expect_value(t, server.listener.admitted, u64(2))
	testing.expect_value(t, server.listener.evicted, u64(0))
	testing.expect_value(t, server.listener.refused_address, u64(0))
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)

	pools: [3]^Pool

	for &pool in pools {
		pool = new(Pool)
	}

	defer for pool in pools {
		pool_close(pool)
		free(pool)
	}

	for pool in pools[:2] {
		result := admission_request(pool, port, &roots)
		testing.expect(t, result.error == .None && result.status == .OK)
	}

	third := admission_request(pools[2], port, &roots)
	testing.expect(t, third.error != .None)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect_value(t, server.listener.admitted, u64(4))
	testing.expect_value(t, server.listener.evicted, u64(2))
	testing.expect_value(t, listener_occupied(&server.listener), 2)
	testing.expect(t, server.listener.refused_address >= 1)
}

@(test)
h3_retry_is_required_only_above_the_pressure_threshold :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint          = {net.IP4_Loopback, 0},
		get_certificate       = h3_test_get_certificate,
		get_certificate_user = store,
		on_request        = retry_test_handler,
		on_request_user   = &probe,
		retry             = &tokens,
		retry_above       = 3,
		max_connections   = 8,
		handshake_timeout = 30 * time.Second,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	sender := batch_test_socket()
	defer net.close(sender)
	admission_strangers(t, sender, port, 2, 'c')
	start := time.now()

	for server.listener.admitted < 2 && time.since(start) < ADMISSION_WAIT {
		listener_step(&server.listener)
		thread.yield()
	}

	testing.expect_value(t, server.listener.admitted, u64(2))
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)

	direct := new(Pool)
	defer free(direct)
	first := admission_request(direct, port, &roots)
	testing.expect(t, first.error == .None && first.status == .OK)

	challenged := new(Pool)
	defer free(challenged)
	second := admission_request(challenged, port, &roots)
	testing.expect(t, second.error == .None && second.status == .OK)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	unchallenged, validated := 0, 0

	for peer in server.listener.peers {
		if peer == nil || !peer.complete {
			continue
		}

		if peer.retry.validated {
			validated += 1
		} else {
			unchallenged += 1
		}
	}

	testing.expect_value(t, unchallenged, 1)
	testing.expect_value(t, validated, 1)
	admitted := server.listener.admitted
	_ = admission_retries(&server.listener, sender)
	admission_strangers(t, sender, port, 3, 'd')
	start = time.now()
	retries := 0

	for retries < 3 && time.since(start) < ADMISSION_WAIT {
		listener_step(&server.listener)
		retries += admission_retries(&server.listener, sender)
		thread.yield()
	}

	testing.expect_value(t, retries, 3)

	testing.expect_value(t, server.listener.admitted, admitted)
	pool_close(direct)
	pool_close(challenged)
}
