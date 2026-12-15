package http3

// Two listeners bound to one port (quic.Listener.shards). The test decides
// which one reads the port's datagrams, as the kernel's hash would: first
// the second listener, which admits the connection, then the first, which
// must hand the connection's datagrams over to the second.

import "shared:async/quic"
import "shared:async/tls"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Shard_Pair :: struct {
	servers:   [2]Server,
	// The listener that reads both sockets; the other reads none. With
	// alternate set they take turns, one datagram each.
	steer:     int,
	alternate: bool,
	forwarded: int,
	stop:      bool,
}

// The pair the hooks below serve, on the thread that steps it: the hooks
// take no user, and tests run in parallel.
@(thread_local)
shard_pair: ^Shard_Pair

shard_receive :: proc(
	socket: net.UDP_Socket,
	batch: []quic.Received_Datagram,
) -> (int, net.UDP_Recv_Error) {
	pair := shard_pair
	steer := sync.atomic_load(&pair.steer)

	if socket != pair.servers[steer].socket {
		return 0, .Would_Block
	}

	for &server in pair.servers {
		n, from, metadata, e := net.recv_udp_metadata(server.socket, batch[0].bytes)

		if e == nil || n > 0 {
			if pair.alternate {
				sync.atomic_store(&pair.steer, 1 - steer)
			}

			quic.receive_batch_put(&batch[0], n, from, metadata, e)
			return 1, nil
		}
	}

	return 0, .Would_Block
}

shard_forward :: proc(
	user: rawptr,
	shard: int,
	packet: []u8,
	from: net.Endpoint,
	metadata: net.UDP_Metadata,
) -> bool {
	pair := shard_pair
	sync.atomic_add(&pair.forwarded, 1)
	_ = quic.listener_deliver(&pair.servers[shard].ln, packet, from, metadata)
	return true
}

@(test)
h3_listeners_sharing_a_port_hand_over_a_connection_by_its_id :: proc(t: ^testing.T) {
	shard_pair_run(t, false)
}

// The listeners take turns with every datagram, as if the client's address
// kept changing: Initials, Handshake packets and 1-RTT packets of new
// connections reach the listener that did not issue their ids, which hands
// them over, and every request completes.
@(test)
h3_listeners_sharing_a_port_complete_handshakes_split_between_them :: proc(t: ^testing.T) {
	shard_pair_run(t, true)
}

shard_pair_run :: proc(t: ^testing.T, alternate: bool) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	pair := new(Shard_Pair)
	defer free(pair)
	pair.steer = 1
	pair.alternate = alternate
	port := 0

	for &server, i in pair.servers {
		server.config = {
			endpoint             = {net.IP4_Loopback, port},
			get_certificate      = h3_test_get_certificate,
			get_certificate_user = store,
			on_request           = retry_test_handler,
			on_request_user      = &probe,
		}
		server.shard, server.shards = i, 2
		bound, ok := listener_listen(&server)
		assert(ok)
		port = bound
		server.hooks.receive = shard_receive
		server.hooks.forward = shard_forward
	}

	defer for &server in pair.servers {
		listener_close(&server)
	}

	worker := thread.create_and_start_with_poly_data(pair, proc(pair: ^Shard_Pair) {
		shard_pair = pair

		for !sync.atomic_load(&pair.stop) {
			for &server in pair.servers {
				listener_step(&server)
			}

			thread.yield()
		}
	})
	joined := false
	defer if !joined {
		sync.atomic_store(&pair.stop, true)
		thread.join(worker)
	}
	defer thread.destroy(worker)

	roots: tls.Cert_Pool
	pem := #load("../../../tests/testdata/credentials/rsa2048-valid.pem")

	if added, roots_error := tls.cert_pool_parse(&roots, pem); !added || roots_error != nil {
		panic("the trust roots did not load")
	}

	defer tls.cert_pool_destroy(&roots)

	if alternate {
		shard_pair_fresh_connections(t, pair, &roots, port)
		sync.atomic_store(&pair.stop, true)
		thread.join(worker)
		joined = true
		testing.expect_value(t, probe.calls, SHARD_CONNECTIONS)
		testing.expect(t, pair.forwarded > 0, "datagrams were handed over")
		return
	}

	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}

	first: Client_Result
	pool_exchange_request(
		&first,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, first.error, .None)
	testing.expect_value(t, sync.atomic_load(&pair.forwarded), 0)

	// The client's address now hashes to the first listener: it knows
	// nothing of the connection, whose ids name the second.
	sync.atomic_store(&pair.steer, 0)
	second: Client_Result
	pool_exchange_request(
		&second,
		pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, second.error, .None)
	sync.atomic_store(&pair.stop, true)
	thread.join(worker)
	joined = true

	testing.expect_value(t, probe.calls, 2)
	testing.expect(t, pair.forwarded > 0, "the first listener handed datagrams over")
	testing.expect_value(t, listener_occupied(&pair.servers[0]), 0)
	testing.expect_value(t, listener_occupied(&pair.servers[1]), 1)
}

SHARD_CONNECTIONS :: 4

// One request on each of SHARD_CONNECTIONS new connections.
shard_pair_fresh_connections :: proc(
	t: ^testing.T,
	pair: ^Shard_Pair,
	roots: ^tls.Cert_Pool,
	port: int,
) {
	for _ in 0 ..< SHARD_CONNECTIONS {
		pool := new(Pool)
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
		testing.expect_value(t, result.error, .None)
		pool_close(pool)
		free(pool)
	}
}
