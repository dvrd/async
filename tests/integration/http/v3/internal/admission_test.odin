package http3

import "shared:async/tls"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// Sends count authenticated Initials, each for a connection of its own, from
// one socket. Nothing ever answers the server's handshake flights.
@(private = "file")
admission_strangers :: proc(t: ^testing.T, sender: net.UDP_Socket, port, count: int, tag: u8) {
	for index in 0 ..< count {
		name: [8]u8
		id := transmute([]u8)fmt.bprintf(name[:], "str%c%04d", tag, index)
		packet := auth_test_initial(t, .Client, id, []u8{1, 2, 3, 4, 5, 6, 7, u8(index)}, id)
		sent, error := net.send_udp(sender, packet[:], {net.IP4_Loopback, port})
		assert(error == nil && sent == len(packet))
	}
}

// How long a test steps the listener for datagrams it sent: on a loaded
// machine they may not have reached the listener's socket yet when the test
// starts stepping, so a fixed number of steps can see none of them.
@(private = "file")
ADMISSION_WAIT :: 5 * time.Second

// Reads what the listener sent to sender and counts the Retry packets among it.
@(private = "file")
admission_retries :: proc(server: ^Listener, sender: net.UDP_Socket) -> int {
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

@(private = "file")
admission_request :: proc(pool: ^Pool, port: int, roots: ^tls.Cert_Pool) -> Client_Result {
	return pool_exchange_request(
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
}

// A table filled by handshakes that never finish does not shut out a client
// that will finish its own. The listener's own Retry is off, so the strangers
// fill the table; a newcomer waits until they are older than about one probe
// timeout (LISTENER_EVICT_QUIET) and then takes the slot of one.
@(test)
h3_full_table_evicts_an_unfinished_handshake_for_a_new_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 40 * time.Second)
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
	testing.expect(t, result.error == .None && result.status == 200, "the new client was shut out of a full table")

	// A second client takes another stale slot; the first, now established,
	// is not the one given up.
	other := new(Pool)
	defer free(other)
	second := admission_request(other, port, &roots)
	testing.expect(t, second.error == .None && second.status == 200)
	again := admission_request(pool, port, &roots)
	testing.expect(t, again.error == .None && again.status == 200 && again.handshakes == 1)
	pool_close(pool)
	pool_close(other)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect_value(t, probe.calls, 3)
	testing.expect_value(t, server.listener.evicted, u64(2))
	testing.expect_value(t, server.listener.admitted, u64(6))
}

@(test)
h3_listener_limits_connections_per_address :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	listener := new(Listener)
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
	// Without Retry nothing proves an address, so every Initial counts and
	// none is given up for another.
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
	bad := new(Listener)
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

// Spoofed Initials cannot hold an address against its owner: at the limit the
// address is challenged, and a client that returns the token replaces a
// handshake that never proved the address. Connections that did are kept.
@(test)
h3_address_at_its_limit_yields_to_a_validated_client :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 40 * time.Second)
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
	// Two strangers are admitted unchallenged and fill the address's limit.
	// More of them are challenged: they displace nothing and hold nothing.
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

	// Two real clients each answer the challenge and replace a stranger.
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
		testing.expect(t, result.error == .None && result.status == 200)
	}

	// Both held connections proved the address: a third is refused.
	third := admission_request(pools[2], port, &roots)
	testing.expect(t, third.error != .None)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect_value(t, server.listener.admitted, u64(4))
	testing.expect_value(t, server.listener.evicted, u64(2))
	testing.expect_value(t, listener_occupied(&server.listener), 2)
	testing.expect(t, server.listener.refused_address >= 1)
}

// With a threshold, Retry is the answer to pressure and not a tax on every
// connection: an idle listener admits directly, a busy one challenges first.
@(test)
h3_retry_is_required_only_above_the_pressure_threshold :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 40 * time.Second)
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
	// Two strangers are admitted unchallenged; the table then holds two.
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

	// The third connection is still below the threshold: no Retry.
	direct := new(Pool)
	defer free(direct)
	first := admission_request(direct, port, &roots)
	testing.expect(t, first.error == .None && first.status == 200)

	// The table now holds three, so the next one is challenged and validated.
	challenged := new(Pool)
	defer free(challenged)
	second := admission_request(challenged, port, &roots)
	testing.expect(t, second.error == .None && second.status == 200)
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
	// Strangers above the threshold are answered with a Retry and hold nothing.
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
