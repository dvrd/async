package http3

import "core:crypto"
import "shared:async/tls"
import credentials "shared:async/tls/credentials"
import credential_store "shared:async/tls/credentials/store"
import "core:fmt"
import "core:net"
import "shared:async/quic"
import "core:os"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

Retry_Probe :: struct {
	calls: int,
}
Retry_Server :: struct {
	listener: Listener,
	stop:     bool,
}
retry_test_store :: proc(t: ^testing.T) -> ^credential_store.Store {
	credential, ce := credentials.create(
		#load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem"),
		#load("../../../tests/e2e/http/v3/testdata/rsa2048.pem"),
		{},
		context.allocator,
	)
	assert(ce == .None)
	store, se := credential_store.create({}, context.allocator)
	assert(se.kind == .None)
	assert(credential_store.replace(store, &credential).kind == .None)

	return store
}
retry_test_handler :: proc(user: rawptr, r: ^Server_Request, response: ^Server_Response) -> Response_Status {
	p := cast(^Retry_Probe)user
	p.calls += 1
	response^ = {
		status = 200,
		body   = transmute([]u8)string("retry-validated"),
	}

	return .Ready
}
retry_test_tokens :: proc(tokens: ^quic.Retry_Tokens) {
	secret: [32]u8
	crypto.rand_bytes(secret[:])
	defer crypto.zero_explicit(&secret, size_of(secret))
	assert(quic.retry_tokens_init(tokens, secret[:], 17, 30, time.to_unix_seconds(time.now())) == .None)
}
@(test)
h3_retry_native_client_and_listener_preserve_request :: proc(t: ^testing.T) {
	retry_test_loopback(t, false)
}
@(test)
h3_retry_loss_repeated_retry_and_token_initial_recover :: proc(t: ^testing.T) {
	retry_test_loopback(t, true)
}
retry_test_loopback :: proc(t: ^testing.T, loss: bool) {
	testing.set_fail_timeout(t, 12 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		retry           = &tokens,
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
	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	endpoint := net.Endpoint{net.IP4_Loopback, port}
	relay: Retry_Relay
	relay_worker: ^thread.Thread

	if loss {
		socket, se := net.make_unbound_udp_socket(.IP4)
		assert(se == nil)
		assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
		assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)
		relay.socket = socket
		relay.server = endpoint
		endpoint, _ = net.bound_endpoint(socket)
		relay_worker = thread.create_and_start_with_poly_data(&relay, proc(r: ^Retry_Relay) {
			for !sync.atomic_load(&r.stop) {
				buf: [4096]u8
				n, from, e := net.recv_udp(r.socket, buf[:])

				if e == nil && n > 0 {
					retry_test_relay_packet(r, buf[:n], from)
				}
			}
		})
	}

	pool: Pool
	defer pool_close(&pool)
	result := pool_exchange_request(
		&pool,
		endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)

	if loss {
		sync.atomic_store(&relay.stop, true)
		thread.join(relay_worker)
		thread.destroy(relay_worker)
		net.close(relay.socket)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)

	if loss {
		testing.expect(t, relay.retry_dropped && relay.initial_dropped && relay.duplicated)
	}

	testing.expect_value(t, result.error, .None)
	testing.expect_value(t, result.status, 200)
	testing.expect_value(t, string(result.body[:result.body_len]), "retry-validated")
	testing.expect_value(t, probe.calls, 1)
	testing.expect(
		t,
		pool.slots[0].client != nil && pool.slots[0].client.retry.accepted && pool.slots[0].client.retry.saw_parameter,
	)

	if pool.slots[0].client != nil {
		c := pool.slots[0].client
		testing.expect(t, c.next_pn[0] >= 2, "Initial PN was reused after Retry")
		testing.expect_value(t, string(c.retry.source_id[:c.retry.source_id_len]), string(c.dcid[:c.dcid_len]))
	}

	count := 0

	for p in server.listener.peers {
		if p != nil {
			count += 1
			testing.expect(t, p.retry.validated && p.validated)
		}
	}

	testing.expect_value(t, count, 1)
}
@(test)
h3_retry_independent_curl_validates_before_tls_admission :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 12 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		retry           = &tokens,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}; defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Retry_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	defer thread.destroy(worker)
	output, error := os.open(temp_path("webtools-h3-retry-curl.txt"), {.Read, .Write, .Create, .Trunc})

	if !testing.expect(t, error == nil) {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		return
	}; defer os.close(output)
	url_buf: [96]u8
	url := fmt.bprintf(url_buf[:], "https://127.0.0.1:%d/", port)
	process, pe := os.process_start(
		{
			command = []string {
				curl,
				"--http3-only",
				"--insecure",
				"--noproxy",
				"*",
				"--max-time",
				"8",
				"-sS",
				url,
			},
			stdout = output,
			stderr = output,
		},
	)

	if !testing.expect(t, pe == nil) {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		return
	}

	state, we := os.process_wait(process)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	_, _ = os.seek(output, 0, .Start)
	bytes: [2048]u8
	n, _ := os.read(output, bytes[:])
	testing.expect(t, we == nil && state.exit_code == 0, string(bytes[:n]))
	testing.expect_value(t, string(bytes[:n]), "retry-validated")
	testing.expect_value(t, probe.calls, 1)

	for p in server.listener.peers {
		if p != nil {
			testing.expect(t, p.retry.validated && p.validated)
		}
	}
}

retry_test_initial :: proc(dst: []u8, destination, source, token: []u8, total: int) -> int {
	width, _ := quic.varint_size(u64(len(token)))
	header := 7 + len(destination) + len(source) + width + len(token) + 2 + 2

	if total < header + 20 || total > len(dst) {
		return 0
	}

	n, _, e := quic.long_header_encode_v1(
		dst,
		{
			kind = .Initial,
			destination_id = destination,
			source_id = source,
			token = token,
			packet_number_length = 2,
			token_length_width = width,
			length_width = 2,
			ciphertext_length = u64(total - header),
		},
	)

	if e != .None || n != header {
		return 0
	}

	for i in n ..< total {
		dst[i] = 0
	}

	return total
}
@(test)
h3_retry_invalid_tokens_never_allocate_peer_state :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	server := new(Listener)
	defer free(server)
	server.config = {
		endpoint    = {net.IP4_Loopback, 0},
		credentials = store,
		retry       = &tokens,
	}

	port, ok := listener_listen(server)

	if !testing.expect(t, ok) {
		return
	}; defer listener_close(server)
	client, e := net.make_unbound_udp_socket(.IP4)

	if !testing.expect(t, e == nil) {
		return
	}; defer net.close(client)
	assert(net.bind(client, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_blocking(client, false) == nil)
	destination, source: [8]u8
	destination[0] = 1
	source[0] = 2
	packet: [1200]u8
	n := retry_test_initial(packet[:], destination[:], source[:], nil, 1200)
	assert(n == 1200)
	raw_view, raw_consumed, raw_error := quic.packet_decode_v1(packet[:n])
	testing.expect_value(t, raw_error, .None)
	testing.expect_value(t, raw_consumed, n)
	testing.expect_value(t, raw_view.kind, .Initial)
	sent, se := net.send_udp(client, packet[:n], {net.IP4_Loopback, port})
	assert(se == nil && sent == n)
	received: [1200]u8
	rn, re := retry_test_poll(server, client, received[:])

	if !testing.expect(t, re == nil && rn > 0) {
		return
	}

	view, _, de := quic.packet_decode_v1(received[:rn])
	testing.expect(t, de == .None && view.kind == .Retry)
	testing.expect_value(t, quic.retry_integrity_verify(destination[:], received[:rn]), .None)

	for p in server.peers {
		testing.expect(t, p == nil)
	}

	// A token returned from the right endpoint is still useless if altered.
	returned: [quic.RETRY_TOKEN_CAP]u8
	tn := copy(returned[:], view.token)

	returned[tn - 1] ~= 1
	n = retry_test_initial(packet[:], view.invariant.source_id, source[:], returned[:tn], 1200)
	_, _ = net.send_udp(client, packet[:n], {net.IP4_Loopback, port})
	negative_n, silence := retry_test_poll(server, client, received[:])
	testing.expect(t, negative_n == 0 && (silence == .Would_Block || silence == .Timeout))

	for p in server.peers {
		testing.expect(t, p == nil)
	}

	// Too-small Initials do not elicit an amplifying Retry or allocate TLS state.
	n = retry_test_initial(packet[:], destination[:], source[:], nil, 80)
	_, _ = net.send_udp(client, packet[:n], {net.IP4_Loopback, port})
	small_n, small := retry_test_poll(server, client, received[:])
	testing.expect(t, small_n == 0 && (small == .Would_Block || small == .Timeout))

	for p in server.peers {
		testing.expect(t, p == nil)
	}
}

@(test)
h3_retry_client_preserves_packet_numbers_and_hello :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.name = "synthetic.invalid"
	c.scid_len = 8
	c.odcid_len = 8
	c.scid[0] = 1
	c.odcid[0] = 2
	assert(
		quic.handshake_init(
			&c.hs,
			.Client,
			[]string{"h3"},
			c.crypto_buf[0][:],
			c.crypto_buf[1][:],
			c.crypto_buf[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	p, e := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(p == .None && e == .None)
	assert(client_write_hello(c))
	saved := c.hello
	private := c.private_key
	peer, pe := net.make_unbound_udp_socket(.IP4)
	assert(pe == nil)
	defer net.close(peer)
	assert(net.bind(peer, {net.IP4_Loopback, 0}) == .None)
	c.peer, _ = net.bound_endpoint(peer)
	socket, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	c.socket = socket
	c.have_socket = true
	assert(client_send_initial(c))
	testing.expect_value(t, c.next_pn[0], 1)
	retry_source: [8]u8
	retry_source[0] = 3
	token := [3]u8{4, 5, 6}
	tag: [16]u8
	packet: [256]u8
	n, ee := quic.retry_encode_v1(packet[:], c.scid[:c.scid_len], retry_source[:], token[:], tag[:])
	assert(ee == .None)
	assert(quic.retry_integrity_tag(tag[:], c.odcid[:c.odcid_len], packet[:n - 16]) == .None)
	copy(packet[n - 16:n], tag[:])
	view, _, de := quic.packet_decode_v1(packet[:n])
	assert(de == .None)
	bad := packet
	bad[n - 1] ~= 1
	testing.expect(t, client_receive_retry(c, bad[:n], view))
	testing.expect(t, !c.retry.accepted)
	testing.expect_value(t, c.next_pn[0], 1)
	testing.expect(t, client_receive_retry(c, packet[:n], view))
	testing.expect(t, c.retry.accepted)
	testing.expect_value(t, c.next_pn[0], 2)
	testing.expect_value(t, c.hello, saved)
	testing.expect_value(t, c.private_key, private)
	testing.expect(t, client_receive_retry(c, packet[:n], view))
	testing.expect_value(t, c.next_pn[0], 2)
	// The transmitted post-Retry Initial retains the new token and packet number1.
	assert(net.set_option(peer, .Receive_Timeout, 100 * time.Millisecond) == nil)
	datagram: [1400]u8
	_, _, _ = net.recv_udp(peer, datagram[:])
	rn, _, re := net.recv_udp(peer, datagram[:])
	assert(re == nil)
	retry_initial, _, ie := quic.packet_decode_v1(datagram[:rn])
	testing.expect(t, ie == .None && string(retry_initial.token) == string(token[:]))
	assert(quic.initial_header_protection_remove(datagram[:rn], &c.hs.initial.client) == .None)
	opened, _, oe := quic.packet_decode_v1(datagram[:rn])
	assert(oe == .None)
	fields, fe := quic.unprotected_fields_decode(opened, datagram[:rn])
	testing.expect_value(t, fe, .None)
	testing.expect_value(t, fields.packet_number, 1)
}

retry_test_poll :: proc(server: ^Listener, socket: net.UDP_Socket, dst: []u8) -> (int, net.UDP_Recv_Error) {
	until := time.tick_add(time.tick_now(), 100 * time.Millisecond)

	for {
		listener_step(server)
		n, _, error := net.recv_udp(socket, dst)

		if error == nil && n > 0 {
			return n, nil
		}

		if error != nil && error != .Would_Block && error != .Timeout && error != .Interrupted {
			return 0, error
		}

		if time.tick_diff(time.tick_now(), until) <= 0 {
			return 0, error
		}

		thread.yield()
	}
}

Retry_Relay :: struct {
	socket:                                                        net.UDP_Socket,
	server, client:                                                net.Endpoint,
	stop, have_client, retry_dropped, initial_dropped, duplicated: bool,
}
retry_test_relay_packet :: proc(r: ^Retry_Relay, packet: []u8, from: net.Endpoint) {
	view, _, e := quic.packet_decode_v1(packet, CLIENT_CID)

	if from == r.server {
		if !r.have_client {
			return
		}

		if e == .None && view.kind == .Retry {
			if !r.retry_dropped {
				r.retry_dropped = true
				return
			}

			if !r.duplicated {
				r.duplicated = true
				_, _ = net.send_udp(r.socket, packet, r.client)
			}
		}

		_, _ = net.send_udp(r.socket, packet, r.client)
	} else {
		r.client = from
		r.have_client = true

		if e == .None && view.kind == .Initial && len(view.token) > 0 && !r.initial_dropped {
			r.initial_dropped = true
			return
		}

		_, _ = net.send_udp(r.socket, packet, r.server)
	}
}

@(test)
h3_retry_source_parameter_cannot_be_omitted_forged_or_repeated :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)

	for mode in 0 ..< 5 {
		c^ = {}
		c.odcid_len = 8
		c.odcid[0] = 1
		c.dcid_len = 8
		c.dcid[0] = 2
		c.retry.accepted = mode != 4
		c.retry.source_id_len = 8
		c.retry.source_id[0] = 2
		params: [256]u8
		at := 0
		live_put_param(params[:], &at, 0x00, c.odcid[:c.odcid_len])
		live_put_param(params[:], &at, 0x0f, c.dcid[:c.dcid_len])

		if mode != 0 {
			value := c.retry.source_id

			if mode == 2 {
				value[0] = 3
			}

			live_put_param(params[:], &at, 0x10, value[:8])

			if mode == 3 {
				live_put_param(params[:], &at, 0x10, value[:8])
			}
		}

		accepted := client_check_peer_params(c, params[:at])
		testing.expect_value(t, accepted, mode == 1)

		if mode != 1 {
			testing.expect_value(t, c.err, .Protocol)
		}
	}
}
Retry_Cancel :: struct {
	pool:      ^Pool,
	saw_retry: bool,
}
retry_cancel_after_retry :: proc(data: rawptr) -> bool {
	state := cast(^Retry_Cancel)data
	c := state.pool.slots[0].client

	if c != nil && c.retry.accepted {
		state.saw_retry = true
		return true
	}

	return false
}
@(test)
h3_retry_cancellation_is_observed_before_application_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 12 * time.Second)
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		credentials     = store,
		retry           = &tokens,
		on_request      = retry_test_handler,
		on_request_user = &probe,
	}

	port, ok := listener_listen(&server.listener)

	if !testing.expect(t, ok) {
		return
	}; defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Retry_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	defer thread.destroy(worker)
	roots: tls.Root_Pool
	assert(tls.root_pool_parse(&roots, #load("../../../tests/e2e/http/v3/testdata/rsa2048-valid.pem")) == nil)
	defer tls.root_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	cancel := Retry_Cancel {
		pool = &pool,
	}

	result := pool_exchange_request(
		&pool,
		{net.IP4_Loopback, port},
		"synthetic.invalid",
		{
			method = "POST",
			target = "/",
			authority = "synthetic.invalid",
			cancel = retry_cancel_after_retry,
			cancel_data = &cancel,
		},
		roots.roots[:roots.count],
		time.time_add(time.now(), 8 * time.Second),
	)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect(t, cancel.saw_retry)
	testing.expect_value(t, result.error, .Cancelled)
	testing.expect(t, !result.sent)
	testing.expect_value(t, probe.calls, 0)
}

@(test)
h3_retry_malformed_packets_are_discarded_before_state_changes :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	packets := [][]u8 {
		{0xf0, 0, 0, 0, 1, 255},
		{0xf0, 0, 0, 0, 1, 0, 0},
		{0xc0, 0, 0, 0, 1, 255},
		{0xc0, 0, 0, 0, 1, 0, 0},
	}

	for packet in packets {
		testing.expect(t, client_ingest(c, packet))
		testing.expect(t, !c.dead && !c.retry.accepted && !c.have_dcid)
		testing.expect_value(t, c.err, .None)
	}
}
