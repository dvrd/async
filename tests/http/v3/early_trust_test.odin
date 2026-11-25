package http3
import "shared:async/tls"
import credential_store "shared:async/tls/credentials/store"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
early_pool_trust_policy_isolation_and_root_snapshot_lifetime :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	identity := retry_test_store(t)
	defer credential_store.destroy(&identity)
	server := new(Retry_Server)
	defer free(server)
	probe: Retry_Probe
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = identity,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ready := listener_listen(&server.listener)
	assert(ready)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
	}

	first, same, wrong: tls.Root_Pool
	assert(tls.root_pool_parse(&first, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&first)
	assert(tls.root_pool_parse(&same, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&same)
	assert(tls.root_pool_parse(&wrong, #load("../../../tests/e2e/http/v3/testdata/mtls/root.pem")) == nil)
	defer tls.root_pool_destroy(&wrong)
	pool: Pool
	defer pool_close(&pool)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}

	result := pool_exchange_request(
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		first.roots[:first.count],
		time.time_add(time.now(), 5 * time.Second),
	)
	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, result.status, 200)
	original := pool.slots[0].client
	// Simulate the caller destroying its HTTPClient/root pool while a pooled
	// transport survives. Session scope must use only its admitted digest.
	scope_snapshot := client_session_scope(original)
	tls.root_pool_destroy(&first)
	session := tls.Session {
		usable         = true,
		name_len       = 17,
		ticket_len     = 1,
		lifetime_sec   = 60,
		received       = time.now(),
		is_quic        = true,
		alpn_len       = 2,
		roots_identity = original.roots_identity,
		quic_port      = u16(port),
	}

	copy(session.name[:], "synthetic.invalid")
	copy(session.alpn[:], "h3")
	session.ticket[0] = 1
	testing.expect(t, tls.quic_session_scope_matches(&session, scope_snapshot, time.now()))
	tls.session_clear(&session)
	result = pool_exchange_request(
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		same.roots[:same.count],
		time.time_add(time.now(), 5 * time.Second),
	)
	testing.expect_value(t, result.error, .None)
	testing.expect(t, pool.slots[0].client == original)
	testing.expect_value(t, result.handshakes, 1)
	denied := pool_exchange_request(
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		wrong.roots[:wrong.count],
		time.time_add(time.now(), 5 * time.Second),
	)
	testing.expect_value(t, denied.error, .Certificate)
	testing.expect(t, !denied.sent)
	testing.expect_value(t, sync.atomic_load(&probe.calls), 2)
}
