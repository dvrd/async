package http3
import "shared:async/tls"
import "core:fmt"
import "core:net"
import "core:os"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
h3_pool_migration_preserves_connection_and_request :: proc(t: ^testing.T) {
	migration_pool_test(t, false)
}
@(test)
h3_pool_migration_ipv6_preserves_connection :: proc(t: ^testing.T) {
	migration_pool_test(t, true)
}
migration_pool_test :: proc(t: ^testing.T, ipv6: bool) {
	local := net.Endpoint{net.IP4_Loopback, 0}

	if ipv6 {
		local.address = net.IP6_Loopback
	}

	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = local,
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}; defer listener_close(&server.listener)
	testing.expect_value(
		t,
		net.udp_fragmentation_policy(server.listener.socket, net.family_from_endpoint(local)).status,
		.Configured,
	)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Retry_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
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
	pool: Pool
	defer pool_close(&pool)
	address := local
	address.port = port
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}

	first: Client_Result
	pool_exchange_request(
		&first,
		&pool,
		address,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)

	if !testing.expect_value(t, first.error, .None) {
		return
	}

	old, _ := net.bound_endpoint(pool.slots[0].client.socket)
	testing.expect_value(
		t,
		net.udp_fragmentation_policy(pool.slots[0].client.socket, net.family_from_endpoint(local)).status,
		.Configured,
	)
	testing.expect(t, udp_close_on_exec(pool.slots[0].client.socket), "the client's socket is close-on-exec")
	testing.expect_value(t, pool_migrate(&pool, "synthetic.invalid", port), .None)
	current, _ := net.bound_endpoint(pool.slots[0].client.socket)
	testing.expect(t, udp_close_on_exec(pool.slots[0].client.socket), "the migrated client's socket is close-on-exec")
	// The new socket asks for the receive buffer the first one asked for.
	migrated_buffer, _ := receive_buffer_of(pool.slots[0].client.socket)
	testing.expect_value(t, migrated_buffer, receive_buffer_granted(t, RECEIVE_BUFFER))
	testing.expect_value(
		t,
		net.udp_fragmentation_policy(pool.slots[0].client.socket, net.family_from_endpoint(local)).status,
		.Configured,
	)
	testing.expect(t, current.port != old.port)
	second: Client_Result
	pool_exchange_request(
		&second,
		&pool,
		address,
		"synthetic.invalid",
		request,
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	testing.expect_value(t, second.error, .None)
	testing.expect_value(t, second.handshakes, 1)
	testing.expect_value(t, string(second.body[:second.body_len]), "retry-validated")
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	testing.expect_value(t, probe.calls, 2)
	count := 0

	for p in server.listener.peers {
		if p != nil {
			count += 1
			testing.expect_value(
				t,
				p.transport.migration.paths[p.transport.migration.active].endpoint.port,
				current.port,
			)
		}
	}

	testing.expect_value(t, count, 1)
}

Migration_Server :: struct {
	listener:        Server,
	stop, validated: bool,
	rebound_port:    int,
	// The worker's steps, for h3_test_wait_read.
	steps:           int,
}
Migration_Relay :: struct {
	front, old_path, new_path: net.UDP_Socket,
	server, client:            net.Endpoint,
	stop, moved:               bool,
	steps:                     int,
}
migration_relay_socket :: proc() -> net.UDP_Socket {
	socket, e := net.make_unbound_udp_socket(.IP4)
	assert(e == nil)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_blocking(socket, false) == nil)

	return socket
}
migration_relay_step :: proc(r: ^Migration_Relay) {
	buf: [4096]u8
	n, from, e := net.recv_udp(r.front, buf[:])

	if e == nil && n > 0 {
		r.client = from
		// Rebind only application traffic: the handshake source stays stable.
		if buf[0] & 0x80 == 0 {
			r.moved = true
		}

		socket := r.old_path

		if r.moved {
			socket = r.new_path
		}

		_, _ = net.send_udp(socket, buf[:n], r.server)
	}

	sockets := [2]net.UDP_Socket{r.old_path, r.new_path}

	for socket in sockets {
		count, _, receive_error := net.recv_udp(socket, buf[:])

		if receive_error == nil && count > 0 && r.client.address != nil {
			_, _ = net.send_udp(r.front, buf[:count], r.client)
		}
	}
}
@(test)
h3_independent_curl_survives_real_udp_nat_rebinding :: proc(t: ^testing.T) {
	// curl's --max-time is 90 s for each of its runs, a hang guard.
	testing.set_fail_timeout(t, 240 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	probe: Retry_Probe
	server := new(Migration_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}; defer listener_close(&server.listener)
	relay := Migration_Relay {
		front    = migration_relay_socket(),
		old_path = migration_relay_socket(),
		new_path = migration_relay_socket(),
		server   = {net.IP4_Loopback, port},
	}

	defer net.close(relay.front); defer net.close(relay.old_path); defer net.close(relay.new_path)
	relay_address, _ := net.bound_endpoint(relay.front)
	rebound, _ := net.bound_endpoint(relay.new_path)
	server.rebound_port = rebound.port
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Migration_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)

			for p in s.listener.peers {
				if p != nil && p.adopted {
					active := p.transport.migration.paths[p.transport.migration.active]

					if active.validated && active.endpoint.port == s.rebound_port {
						s.validated = true
					}
				}
			}; sync.atomic_add(&s.steps, 1); thread.yield()
		}
	}); defer thread.destroy(worker)
	joined := false

	defer if !joined {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	relay_worker := thread.create_and_start_with_poly_data(&relay, proc(r: ^Migration_Relay) {
		for !sync.atomic_load(&r.stop) {
			migration_relay_step(r)
			sync.atomic_add(&r.steps, 1)
			thread.yield()
		}
	}); defer thread.destroy(relay_worker)
	relay_joined := false

	defer if !relay_joined {
		sync.atomic_store(&relay.stop, true)
		thread.join(relay_worker)
	}

	// The relay's port names the file: another run of this suite on the host
	// shares the temporary directory, and its O_TRUNC must not empty this one.
	output_path := temp_path(fmt.tprintf("webtools-h3-migration-curl-%d.txt", relay_address.port))
	defer os.remove(output_path)
	output, oe := os.open(output_path, {.Read, .Write, .Create, .Trunc})
	assert(oe == nil)
	defer os.close(output)
	url_buf: [96]u8
	url := fmt.bprintf(url_buf[:], "https://127.0.0.1:%d/", relay_address.port)
	process, pe := os.process_start(
		{
			command = []string {
				curl,
				"--http3-only",
				"--insecure",
				"--noproxy",
				"*",
				"--max-time",
				"90",
				"--connect-timeout",
				"60",
				"-sS",
				url,
				url,
			},
			stdout = output,
			stderr = output,
		},
	)

	if !testing.expect(t, pe == nil) {
		return
	}

	status, we := os.process_wait(process)
	// The relay passes on, and the server reads, the path-validation
	// responses curl sent after the body.
	testing.expect(t, h3_test_wait_read(&relay.steps, relay.front, relay.old_path, relay.new_path), "the relay read what curl sent")
	sync.atomic_store(&relay.stop, true)
	thread.join(relay_worker)
	relay_joined = true
	testing.expect(t, h3_test_wait_read(&server.steps, server.listener.socket), "the server read what the relay passed on")
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	joined = true
	_, _ = os.seek(output, 0, .Start)
	body: [4096]u8
	n, _ := os.read(output, body[:])
	testing.expect(t, we == nil && status.exit_code == 0, string(body[:n]))
	testing.expect_value(t, string(body[:n]), "retry-validatedretry-validated")
	testing.expect(t, relay.moved)
	testing.expect_value(t, probe.calls, 2)
	testing.expect(t, server.validated, "independent peer path was never validated")
}
