package http3

import "shared:async/quic"
import "shared:async/tls"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Wildcard_Server :: struct {
	listener: Server,
	stop:     bool,
}

when ODIN_OS == .Linux {
	WILDCARD_SECOND_IP4 :: net.IP4_Address{127, 0, 0, 2}
} else {
	WILDCARD_SECOND_IP4 :: net.IP4_Loopback
}

@(test)
h3_ipv4_wildcard_listener_answers_from_the_dialed_address :: proc(t: ^testing.T) {
	wildcard_exchange(t, net.IP4_Any, WILDCARD_SECOND_IP4, WILDCARD_SECOND_IP4, false)
}

@(test)
h3_ipv4_wildcard_listener_sends_retry_from_the_dialed_address :: proc(t: ^testing.T) {
	wildcard_exchange(t, net.IP4_Any, WILDCARD_SECOND_IP4, WILDCARD_SECOND_IP4, true)
}

@(test)
h3_ipv6_wildcard_listener_answers_from_the_dialed_address :: proc(t: ^testing.T) {
	wildcard_exchange(t, net.IP6_Any, net.IP6_Loopback, net.IP6_Loopback, false)
}

@(test)
h3_dual_stack_wildcard_listener_answers_ipv4_from_the_dialed_address :: proc(t: ^testing.T) {
	v4 := WILDCARD_SECOND_IP4
	mapped := net.IP6_Address {
		0,
		0,
		0,
		0,
		0,
		0xffff,
		u16be(v4[0]) << 8 | u16be(v4[1]),
		u16be(v4[2]) << 8 | u16be(v4[3]),
	}
	wildcard_exchange(t, net.IP6_Any, v4, mapped, false)
}

wildcard_exchange :: proc(
	t: ^testing.T,
	bound, dialed: net.Address,
	recorded: net.Address,
	retry: bool,
) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Wildcard_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {bound, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		on_request           = retry_test_handler,
		on_request_user      = &probe,
	}

	if retry {
		server.listener.config.retry = &tokens
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}

	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Wildcard_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	defer thread.destroy(worker)
	roots: tls.Cert_Pool
	pem := #load("../../../tests/testdata/credentials/rsa2048-valid.pem")

	if added, roots_error := tls.cert_pool_parse(&roots, pem); !added || roots_error != nil {
		panic("the trust roots did not load")
	}

	defer tls.cert_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	result: Client_Result
	pool_exchange_request(
		&result,
		&pool,
		{dialed, port},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)

	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, probe.calls, 1)
	testing.expect_value(t, listener_occupied(&server.listener), 1)

	for conn in server.listener.ln.peers {
		if conn != nil {
			testing.expect_value(t, conn.local, recorded)
		}
	}
}
