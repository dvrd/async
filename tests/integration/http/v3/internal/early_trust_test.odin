package http3
import "shared:async/tls"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
early_pool_trust_policy_isolation_and_root_snapshot_lifetime :: proc(t: ^testing.T) {
	identity := retry_test_store(t)
	defer tls.certificate_destroy(identity)
	server := new(Retry_Server)
	defer free(server)
	probe: Retry_Probe
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = identity,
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

	first, same, wrong: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&first, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&first)
	if added, roots_error := tls.cert_pool_parse(&same, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&same)
	if added, roots_error := tls.cert_pool_parse(&wrong, #load("../../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&wrong)
	pool: Pool
	defer pool_close(&pool)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}

	result: Client_Result
	pool_exchange_request(
		&result,
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		first.roots[:first.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, result.status, 200)
	original := pool.slots[0].client
	// Simulate the caller destroying its HTTPClient/root pool while a pooled
	// transport survives. Session scope must use only its admitted digest.
	scope_snapshot := client_session_scope(original)
	tls.cert_pool_destroy(&first)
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
		// A QUIC session carries the expiry of the leaf its connection verified.
		peer_not_after = time.time_add(time.now(), time.Hour),
	}

	copy(session.name[:], "synthetic.invalid")
	copy(session.alpn[:], "h3")
	session.ticket[0] = 1
	testing.expect(t, tls.quic_session_scope_matches(&session, scope_snapshot, time.now()))
	tls.session_clear(&session)
	pool_exchange_request(
		&result,
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		same.roots[:same.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, result.error, .None)
	testing.expect(t, pool.slots[0].client == original)
	testing.expect_value(t, result.handshakes, 1)
	denied: Client_Result
	pool_exchange_request(
		&denied,
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		wrong.roots[:wrong.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, denied.error, .Certificate)
	testing.expect(t, !denied.sent)
	testing.expect_value(t, sync.atomic_load(&probe.calls), 2)
}
