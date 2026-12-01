package http3

import "shared:async/tls"
import "core:net"
import "shared:async/quic"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
h3_server_tickets_reach_owned_quic_session_cache :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 12 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	config := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}

	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		tickets         = &config,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}

	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Retry_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	defer thread.destroy(worker)
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	result := pool_exchange_request(
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, result.status, 200)
	client := pool.slots[0].client

	if !testing.expect(t, client != nil && client.adopted) {
		return
	}

	// The live client now consumes authenticated NST bytes into its owned cache.
	// Core's separate protected-packet tests cover raw peek/consume/loss replay.
	session := tls.session_cache_lookup(&pool.sessions, "synthetic.invalid", time.now())

	if testing.expect(t, session != nil) {
		testing.expect(t, session.usable && session.is_quic && session.ticket_len > 0)
		testing.expect_value(t, string(session.alpn[:session.alpn_len]), "h3")
		testing.expect(t, !session.saw_early_data)
	}

	testing.expect_value(t, len(quic.peek_post_handshake(&client.transport)), 0)
}
