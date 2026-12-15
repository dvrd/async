package http3

import "shared:async/tls"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// A connection is not spent after sixteen requests: stream slots are reused
// and the peer's stream limit is raised as its streams close.
@(test)
h3_one_connection_serves_a_hundred_sequential_requests :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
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

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	handshakes := 0

	for index in 0 ..< 100 {
		result: Client_Result
		pool_exchange_request(
			&result,
			pool,
			{net.IP4_Loopback, port},
			"synthetic.invalid",
			{method = "GET", target = "/", authority = "synthetic.invalid"},
			roots.roots[:roots.count],
			time.time_add(time.now(), E2E_EXCHANGE_WAIT),
		)

		if !testing.expectf(t, result.error == .None && result.status == 200, "request %d: %v", index, result.error) {
			break
		}

		handshakes = max(handshakes, result.handshakes)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, probe.calls, 100)
	testing.expect_value(t, handshakes, 1)
	testing.expect_value(t, server.listener.admitted, u64(1))
	connections, used := 0, 0

	for c in server.listener.peers {
		peer := live_of(c)

		if peer == nil {
			continue
		}

		connections += 1

		for slot_at in 0 ..< LIVE_STREAMS {
			slot := live_slot_at(peer, slot_at) or_continue
			if slot.used {
				used += 1
			}
		}
	}

	// One connection on the server, and its slot table did not fill up.
	testing.expect_value(t, connections, 1)
	testing.expect(t, used < LIVE_STREAMS / 2, "finished streams still hold their slots")
}
