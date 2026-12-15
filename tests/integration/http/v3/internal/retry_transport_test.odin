package http3

import "core:crypto"
import "core:crypto/x25519"
import "shared:async/tls"
import "core:fmt"
import "core:log"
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
	listener: Server,
	stop:     bool,
}
retry_test_store :: proc(t: ^testing.T) -> ^tls.Certificate {
	store, se := tls.certificate_from_pem(
		#load("../../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../../tests/testdata/credentials/rsa2048.pem"),
	)
	assert(se == nil)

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
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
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
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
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
	result: Client_Result
	pool_exchange_request(
		&result,
		&pool,
		endpoint,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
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
	// curl's --max-time is 90 s for each of its runs, a hang guard.
	testing.set_fail_timeout(t, 240 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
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
	// The listener's port names the file: another run of this suite on the
	// host shares the temporary directory, and its O_TRUNC must not empty this one.
	output_path := temp_path(fmt.tprintf("webtools-h3-retry-curl-%d.txt", port))
	defer os.remove(output_path)
	output, error := os.open(output_path, {.Read, .Write, .Create, .Trunc})

	if !testing.expectf(t, error == nil, "open %s: %v", output_path, error) {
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
				"90",
				"--connect-timeout",
				"60",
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
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	server := new(Server)
	defer free(server)
	server.config = {
		endpoint    = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = store,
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
	rn, re := retry_test_poll(server, client, received[:], RETRY_TEST_REPLY_WAIT)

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

// RFC 9000 section 8.1.2: a Retry token the listener issued that has since
// expired is answered with an Initial CONNECTION_CLOSE(INVALID_TOKEN), not a
// second Retry the client must ignore, and still allocates nothing.
@(test)
h3_retry_expired_token_is_closed_with_invalid_token :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	secret: [32]u8
	crypto.rand_bytes(secret[:])
	issued_at := time.to_unix_seconds(time.now()) - 100
	assert(quic.retry_tokens_init(&tokens, secret[:], 17, 30, issued_at) == .None)
	defer quic.retry_tokens_destroy(&tokens)
	server := new(Server)
	defer free(server)
	server.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		retry                = &tokens,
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
	from, _ := net.bound_endpoint(client)
	original: [8]u8
	original[0] = 1
	retry_source: [LIVE_SCID_LEN]u8
	retry_source[0] = 3
	source := [8]u8{2, 0, 0, 0, 0, 0, 0, 0}
	token: [quic.RETRY_TOKEN_CAP]u8
	tn, te := quic.retry_token_issue(&tokens, token[:], from, original[:], retry_source[:], issued_at)
	assert(te == .None)
	packet: [1200]u8
	n := retry_test_initial(packet[:], retry_source[:], source[:], token[:tn], 1200)
	assert(n == 1200)
	_, _ = net.send_udp(client, packet[:n], {net.IP4_Loopback, port})
	received: [1200]u8
	rn, re := retry_test_poll(server, client, received[:], RETRY_TEST_REPLY_WAIT)

	if !testing.expect(t, re == nil && rn > 0) {
		return
	}

	view, _, de := quic.packet_decode_v1(received[:rn])
	testing.expect(t, de == .None && view.kind == .Initial)
	testing.expect_value(t, string(view.invariant.destination_id), string(source[:]))
	pair, ke := quic.initial_keys_derive_v1(retry_source[:])
	defer quic.initial_key_pair_clear(&pair)
	assert(ke == .None)
	testing.expect_value(t, quic.initial_header_protection_remove(received[:rn], &pair.server), quic.Protection_Error.None)
	header_end := view.packet_number_offset + int(received[0] & 3) + 1
	plain: [64]u8
	pn, oe := quic.initial_payload_open(plain[:], received[:header_end], received[header_end:rn], &pair.server, 0)
	testing.expect_value(t, oe, quic.Protection_Error.None)
	parsed, pok := quic.parse_frames(plain[:pn])
	testing.expect(t, pok && parsed.close)
	testing.expect_value(t, parsed.close_error, u64(0x0b))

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
			client_crypto_coverage(c),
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

// How long retry_test_poll waits for a datagram the test expects: a hang
// guard, which only decides how soon a listener that never answers is
// reported. A loaded host delivers the datagram to the listener's socket,
// or runs the stepping thread, late (up to a second measured at load 340),
// and the listener answers within a millisecond of reading it.
RETRY_TEST_REPLY_WAIT :: 60 * time.Second
// How long retry_test_poll listens for a datagram the test expects never to
// come.
RETRY_TEST_SILENCE :: 100 * time.Millisecond

// Receives one datagram that the listener server sent to socket. The test
// sockets sit on loopback ports that another test or a parallel run may have
// used a moment ago, so a datagram from any other source is logged and
// dropped: a stray can neither satisfy nor fail an assertion about the
// listener's answer. The listener's replies come from its bound port.
listener_reply_recv :: proc(
	server: ^Server,
	socket: net.UDP_Socket,
	dst: []u8,
	loc := #caller_location,
) -> (
	int,
	net.UDP_Recv_Error,
) {
	listening, listening_ok := listener_socket(server)
	assert(listening_ok, "the listener is not listening", loc)
	bound, bound_error := net.bound_endpoint(listening)
	assert(bound_error == nil, "the listener has no bound endpoint", loc)

	for {
		n, from, error := net.recv_udp(socket, dst)

		if error != nil || n <= 0 || from.port == bound.port {
			return n, error
		}

		log.warnf(
			"ignored a %d-byte datagram from %s: the listener is at port %d",
			n,
			net.endpoint_to_string(from, context.temp_allocator),
			bound.port,
			location = loc,
		)
	}
}

// Steps the listener until a datagram from it reaches socket, for at most
// within.
retry_test_poll :: proc(
	server: ^Server,
	socket: net.UDP_Socket,
	dst: []u8,
	within := RETRY_TEST_SILENCE,
) -> (
	int,
	net.UDP_Recv_Error,
) {
	until := time.tick_add(time.tick_now(), within)

	for {
		listener_step(server)
		n, error := listener_reply_recv(server, socket, dst)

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
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	probe: Retry_Probe
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint        = {net.IP4_Loopback, 0},
		get_certificate     = h3_test_get_certificate,
		get_certificate_user = store,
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
	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	cancel := Retry_Cancel {
		pool = &pool,
	}

	result: Client_Result
	pool_exchange_request(
		&result,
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
		time.time_add(time.now(), E2E_EXCHANGE_WAIT),
	)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	testing.expect(t, cancel.saw_retry)
	testing.expect_value(t, result.error, .Cancelled)
	testing.expect(t, !result.sent)
	testing.expect_value(t, probe.calls, 0)
}

// RFC 9000 section 7.2: the Destination Connection ID of a client's first
// Initial is at least 8 bytes. A padded, correctly protected Initial with a
// ClientHello and a 7-byte one gets no answer (no Retry, no Version
// Negotiation, no handshake) and no peer slot, with Retry configured or not;
// the same Initial with 8 bytes is answered.
@(test)
h3_short_original_destination_is_dropped_without_state :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	hello_buf: [2048]u8
	hello: tls.Client_Hello
	private_key := [32]u8{0 = 1, 31 = 0x40}
	x25519.scalarmult_basepoint(hello.x25519_public_key[:], private_key[:])
	hello.server_name = "localhost"
	hello.alpn_protocols = []string{"h3"}
	written, he := tls.client_hello_encode(hello_buf[:], hello)
	assert(he == nil && written > 0)
	params: [256]u8
	params_n := client_transport_parameters(params[:], transmute([]u8)string("clientid"))
	hello_len, aok := client_append_quic_params(hello_buf[:], written, params[:params_n])
	assert(aok)
	plain: [1200]u8
	_ = live_write_crypto(plain[:], 0, hello_buf[:hello_len])

	for with_retry in ([2]bool{false, true}) {
		for odcid in ([2]string{"7-bytes", "8-bytes!"}) {
			tokens: quic.Retry_Tokens
			server := new(Server)
			defer free(server)
			server.config = {
				endpoint             = {net.IP4_Loopback, 0},
				get_certificate      = h3_test_get_certificate,
				get_certificate_user = store,
			}
			if with_retry {
				retry_test_tokens(&tokens)
				server.config.retry = &tokens
			}
			port, ok := listener_listen(server)
			assert(ok)
			client, e := net.make_unbound_udp_socket(.IP4)
			assert(e == nil)
			assert(net.bind(client, {net.IP4_Loopback, 0}) == .None)
			assert(net.set_blocking(client, false) == nil)
			h: quic.Handshake
			crypto_mem: [3][4096]u8
			assert(quic.handshake_init(&h, .Client, []string{"h3"}, crypto_mem[0][:], crypto_mem[1][:], crypto_mem[2][:]) == .None)
			pe, qe := quic.handshake_install_initial(&h, transmute([]u8)odcid)
			assert(pe == .None && qe == .None)
			packet: [1200]u8
			raw_client_initial(&h, odcid, plain[:], 0, packet[:])
			sent, se := net.send_udp(client, packet[:], {net.IP4_Loopback, port})
			assert(se == nil && sent == 1200)
			received: [1500]u8
			rn := 0

			// The listener takes the datagram in and finds its socket empty:
			// whatever it answers on that datagram is sent by then. Then an
			// answer is waited for (8 bytes) or found absent (7 bytes). The
			// bounds are hang guards: the listener's step does not take 100
			// ms when it is scheduled, but under load it may not be.
			guard := time.tick_add(time.tick_now(), 5 * time.Second)
			taken := false

			for time.tick_diff(time.tick_now(), guard) > 0 {
				_, consumed, _ := quic.listener_step_once(&server.ln, true)

				if taken && !consumed {
					break
				}

				taken ||= consumed
			}

			testing.expectf(t, taken, "retry %v: the listener never took the Initial in", with_retry)

			for time.tick_diff(time.tick_now(), guard) > 0 {
				n, _, re := net.recv_udp(client, received[:])

				if re == nil && n > 0 {
					rn = n
					break
				}

				if len(odcid) < 8 {
					break
				}

				listener_step(server)
				thread.yield()
			}

			peers := 0
			for p in server.peers {
				if p != nil {
					peers += 1
				}
			}
			if len(odcid) < 8 {
				testing.expectf(t, rn == 0, "retry %v: %d bytes answered a 7-byte connection ID", with_retry, rn)
				testing.expectf(t, peers == 0, "retry %v: a peer slot for a 7-byte connection ID", with_retry)
			} else {
				testing.expectf(t, rn > 0, "retry %v: no answer to an 8-byte connection ID", with_retry)
			}
			quic.handshake_fail(&h)
			net.close(client)
			listener_close(server)
			if with_retry {
				quic.retry_tokens_destroy(&tokens)
			}
		}
	}
}

// Forwards a client's datagrams to a server until the server's first flight
// after its Retry, then hears the server alone: what it sends after is
// sent on its own timers.
Flight_Relay :: struct {
	socket:         net.UDP_Socket,
	server, client: net.Endpoint,
	stop, cut:      bool,
	// When the server last sent; whether it sent again after half a second
	// of silence, after the cut.
	last_at:        time.Tick,
	resent:         bool,
	cut_at:         time.Tick,
}

flight_relay_run :: proc(r: ^Flight_Relay) {
	for !sync.atomic_load(&r.stop) {
		buf: [4096]u8
		n, from, e := net.recv_udp(r.socket, buf[:])

		if e != nil || n == 0 {
			continue
		}

		view, _, de := quic.packet_decode_v1(buf[:n], CLIENT_CID)

		if from == r.server {
			if !r.cut {
				if de == .None && view.kind != .Retry {
					r.cut_at = time.tick_now()
					r.last_at = r.cut_at
					sync.atomic_store(&r.cut, true)
				}

				_, _ = net.send_udp(r.socket, buf[:n], r.client)
			} else {
				if time.tick_since(r.last_at) >= 500 * time.Millisecond {
					sync.atomic_store(&r.resent, true)
				}

				r.last_at = time.tick_now()
			}
		} else if !r.cut {
			r.client = from
			_, _ = net.send_udp(r.socket, buf[:n], r.server)
		}
	}
}

// A handshake whose address a Retry proved sends its flight again when its
// client says nothing (live_send's flight_pto, 1 s at first), though the
// listener passes it by: the resend is one of its due times, and the server
// is heard again after its flight and a silence. Without it the handshake
// waited for its idle timer, and the server stayed silent.
@(test)
h3_passed_over_handshake_resends_its_flight :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	tokens: quic.Retry_Tokens
	retry_test_tokens(&tokens)
	defer quic.retry_tokens_destroy(&tokens)
	server := new(Retry_Server)
	defer free(server)
	server.listener.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
		retry                = &tokens,
	}
	port, ok := listener_listen(&server.listener)
	assert(ok)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, proc(s: ^Retry_Server) {
		for !sync.atomic_load(&s.stop) {
			listener_step(&s.listener)
			thread.yield()
		}
	})
	defer thread.destroy(worker)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
	}

	relay: Flight_Relay
	socket, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)
	defer net.close(socket)
	relay.socket = socket
	relay.server = {net.IP4_Loopback, port}
	through, _ := net.bound_endpoint(socket)
	relay_worker := thread.create_and_start_with_poly_data(&relay, flight_relay_run)
	defer thread.destroy(relay_worker)
	defer {
		sync.atomic_store(&relay.stop, true)
		thread.join(relay_worker)
	}

	roots: tls.Cert_Pool
	if added, roots_error := tls.cert_pool_parse(&roots, #load("../../../tests/testdata/credentials/rsa2048-valid.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer tls.cert_pool_destroy(&roots)
	pool: Pool
	defer pool_close(&pool)
	// The exchange cannot finish: the client is cut off after the flight.
	result: Client_Result
	pool_exchange_request(
		&result,
		&pool,
		through,
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		roots.roots[:roots.count],
		time.time_add(time.now(), 2500 * time.Millisecond),
	)

	cut := sync.atomic_load(&relay.cut)
	testing.expect(t, cut, "the server sent a flight after its Retry")

	// The server is heard for 2.5 s from the cut, however long the handshake
	// took to get there.
	if cut {
		for time.tick_since(relay.cut_at) < 2500 * time.Millisecond {
			time.sleep(10 * time.Millisecond)
		}
	}

	testing.expect(t, sync.atomic_load(&relay.resent), "the server sent again after half a second of silence")
}
