package http3
import "shared:async/tls"
import "core:net"
import "core:fmt"
import "core:os"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

ECN_Relay :: struct {
	socket:                                 net.UDP_Socket,
	server, client:                         net.Endpoint,
	mode:                                   int,
	stop:                                   bool,
	marked, ce, unmarked, handshake_marked: int,
}
ecn_relay_step :: proc(r: ^ECN_Relay) {
	data: [4096]u8
	n, from, metadata, error := net.recv_udp_metadata(r.socket, data[:])

	if error != nil || n == 0 {
		return
	}

	destination := r.server

	if from == r.server {
		if r.client.address == nil {
			return
		}; destination = r.client
	} else {
		r.client = from
	}

	mark := metadata.ecn

	if !metadata.ecn_valid {
		mark = .Not_ECT
	}

	if mark != .Not_ECT {
		r.marked += 1

		if data[0] & 0x80 != 0 {
			r.handshake_marked += 1
		}
	}

	if data[0] & 0x80 == 0 {
		if r.mode == 1 && mark != .Not_ECT {
			mark = .CE
			r.ce += 1
		}

		if r.mode == 2 {
			mark = .Not_ECT
			r.unmarked += 1
		}
	}

	_, _ = net.send_udp_ecn(r.socket, data[:n], destination, mark)
}
@(test)
h3_native_ecn_wire_ce_bleaching_and_unmarked_fallback :: proc(t: ^testing.T) {

	for mode in 0 ..< 4 {
		store := retry_test_store(t)
		server := new(Retry_Server)
		probe: Retry_Probe
		server.listener.config = {
			endpoint        = {net.IP4_Loopback, 0},
			get_certificate     = h3_test_get_certificate,
			get_certificate_user = store,
			on_request      = retry_test_handler,
			on_request_user = &probe,
			ecn             = mode != 3,
		}

		port, ok := listener_listen(&server.listener)
		assert(ok)
		worker := thread.create_and_start_with_poly_data(
			server,
			proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
		)
		relay := ECN_Relay {
			socket = migration_relay_socket(),
			server = {net.IP4_Loopback, port},
			mode   = mode,
		}

		assert(net.udp_enable_ecn(relay.socket, .IP4))
		endpoint, ee := net.bound_endpoint(relay.socket)
		assert(ee == .None)
		relay_worker := thread.create_and_start_with_poly_data(
			&relay,
			proc(r: ^ECN_Relay) {for !sync.atomic_load(&r.stop) {ecn_relay_step(r); thread.yield()}},
		)
		roots: tls.Cert_Pool
		if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
			panic("the trust roots did not load")
		}
		pool: Pool
		request := Client_Request {
			method    = "GET",
			target    = "/",
			authority = "synthetic.invalid",
			ecn       = mode != 3,
		}

		for _ in 0 ..< 2 {
			result: Client_Result
			pool_exchange_request(
				&result,
				&pool,
				endpoint,
				"synthetic.invalid",
				request,
				roots.roots[:roots.count],
				time.time_add(time.now(), E2E_EXCHANGE_WAIT),
			)
			testing.expect_value(t, result.error, .None)
			testing.expect_value(t, string(result.body[:result.body_len]), "retry-validated")
		}

		client := pool.slots[0].client

		if mode != 3 {
			testing.expect(t, client.handshake_ecn.received[0].ect0 > 0 && client.handshake_ecn.received[1].ect0 > 0)
		}

		if mode == 1 {
			testing.expect(t, client.transport.ecn.received[2].ce > 0)
			testing.expect_value(t, client.transport.ecn.sender.state, .Capable)
			// The CE marks the server reported started a congestion event
			// (RFC 9002 section 7.1). in_recovery is no record of it: losses
			// start events too, and persistent congestion ends the recovery
			// period (Appendix B.8).
			testing.expectf(
				t,
				client.transport.model.ecn_congestion_events > 0,
				"no congestion event for the CE marks: window %d, ssthresh %d, recovery %v",
				client.transport.model.congestion_window,
				client.transport.model.ssthresh,
				client.transport.model.in_recovery,
			)
		} else if mode == 2 {
			testing.expect_value(t, client.transport.ecn.sender.state, .Failed)
		} else if mode == 3 {
			testing.expect_value(t, client.transport.ecn.sender.state, .Disabled)
		} else {
			testing.expect_value(t, client.transport.ecn.sender.state, .Capable)
		}

		sync.atomic_store(&relay.stop, true)
		thread.join(relay_worker)
		thread.destroy(relay_worker)
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
		testing.expect_value(t, probe.calls, 2)

		if mode != 3 {
			testing.expect(t, relay.marked > 0 && relay.handshake_marked > 0)
		}

		if mode == 1 {
			testing.expect(t, relay.ce > 0)
		}

		if mode == 2 {
			testing.expect(t, relay.unmarked > 0)
		}

		pool_close(&pool)
		tls.cert_pool_destroy(&roots)
		net.close(relay.socket)
		listener_close(&server.listener)
		free(server)
		tls.certificate_destroy(store)
	}
}

@(test)
h3_independent_curl_ecn_marked_handshake_and_payload :: proc(t: ^testing.T) {
	// curl's --max-time is 90 s for each of its runs, a hang guard.
	testing.set_fail_timeout(t, 240 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Retry_Server)
	defer free(server)
	probe: Retry_Probe
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
		on_request      = retry_test_handler,
		on_request_user = &probe,
		ecn             = true,
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(
		server,
		proc(s: ^Retry_Server) {for !sync.atomic_load(&s.stop) {listener_step(&s.listener); thread.yield()}},
	)
	defer thread.destroy(worker)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	relay := ECN_Relay {
		socket = migration_relay_socket(),
		server = {net.IP4_Loopback, port},
		mode   = 1,
	}

	defer net.close(relay.socket); assert(net.udp_enable_ecn(relay.socket, .IP4))
	endpoint, ee := net.bound_endpoint(relay.socket)
	assert(ee == .None)
	relay_worker := thread.create_and_start_with_poly_data(
		&relay,
		proc(r: ^ECN_Relay) {for !sync.atomic_load(&r.stop) {ecn_relay_step(r); thread.yield()}},
	)
	defer thread.destroy(relay_worker)
	defer {
		sync.atomic_store(&relay.stop, true)
		thread.join(relay_worker)
	}

	// The relay's port names the file: another run of this suite on the host
	// shares the temporary directory, and its O_TRUNC must not empty this one.
	output_path := temp_path(fmt.tprintf("webtools388-curl-ecn-%d.txt", endpoint.port))
	defer os.remove(output_path)
	output, oe := os.open(output_path, {.Read, .Write, .Create, .Trunc})
	assert(oe == nil)
	defer os.close(output)
	storage: [96]u8
	url := fmt.bprintf(storage[:], "https://127.0.0.1:%d/", endpoint.port)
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
	assert(pe == nil)
	status, we := os.process_wait(process)
	sync.atomic_store(&relay.stop, true)
	thread.join(relay_worker)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	_, _ = os.seek(output, 0, .Start)
	body: [4096]u8
	n, _ := os.read(output, body[:])
	testing.expect(t, we == nil && status.exit_code == 0, string(body[:n]))
	testing.expect_value(t, string(body[:n]), "retry-validatedretry-validated")
	testing.expect_value(t, probe.calls, 2)
	testing.expect(t, relay.marked > 0 && relay.handshake_marked > 0)
}
