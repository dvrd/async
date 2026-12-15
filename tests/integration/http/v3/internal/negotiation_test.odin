package http3

import "core:crypto/x25519"
import "core:net"
import "core:strings"
import "shared:async/quic"
import "shared:async/tls"
import "core:testing"
import "core:time"

@(test)
h3_server_version_negotiation_is_stateless_and_version_independent :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Server)
	defer free(server)
	server.config = {
		endpoint    = {net.IP4_Loopback, 0},
		get_certificate = h3_test_get_certificate,
		get_certificate_user = store,
	}

	port, ok := listener_listen(server)
	assert(ok)
	defer listener_close(server)
	socket, e := net.make_unbound_udp_socket(.IP4)
	assert(e == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)
	destination, source: [255]u8

	for &v, i in destination {
		v = u8(i)
	}

	for &v, i in source {
		v = u8(255 - i)
	}

	packet: [1201]u8
	n, ee := quic.version_negotiation_encode(packet[:], destination[:], source[:], []u32{1}, 0)
	assert(ee == .None && n == 521)

	for i in 1 ..= 4 {
		packet[i] = 0x7a
	}

	sent, se := net.send_udp(socket, packet[:1200], {net.IP4_Loopback, port})
	assert(se == nil && sent == 1200)
	received: [1200]u8
	rn, re := retry_test_poll(server, socket, received[:], RETRY_TEST_REPLY_WAIT)
	assert(re == nil && rn == 521)
	view, used, de := quic.packet_decode_v1(received[:rn])
	assert(de == .None && used == rn && view.kind == .Version_Negotiation)
	testing.expect_value(t, string(view.invariant.destination_id), string(source[:]))
	testing.expect_value(t, string(view.invariant.source_id), string(destination[:]))
	version, found := quic.version_at(view, 0)
	testing.expect(t, found && version == 1)

	for p in server.peers {
		testing.expect(t, p == nil)
	}

	// No amplification reply to undersized datagrams, or even a valid padded VN.
	_, _ = net.send_udp(socket, packet[:1199], {net.IP4_Loopback, port})
	small, _ := retry_test_poll(server, socket, received[:])
	testing.expect_value(t, small, 0)

	for i in 1 ..= 4 {
		packet[i] = 0
	}

	_, _ = net.send_udp(socket, packet[:], {net.IP4_Loopback, port})
	loop, _ := retry_test_poll(server, socket, received[:])
	testing.expect_value(t, loop, 0)

	for p in server.peers {
		testing.expect(t, p == nil)
	}
}

parameter_test_close :: proc(t: ^testing.T, packet: []u8, keys: ^quic.Initial_Keys) {
	assert(quic.initial_header_protection_remove(packet, keys) == .None)
	view, _, de := quic.packet_decode_v1(packet)
	assert(de == .None)
	fields, fe := quic.unprotected_fields_decode(view, packet)
	assert(fe == .None)
	header := view.packet_number_offset + fields.packet_number_length
	plain: [1200]u8
	n, e := quic.initial_payload_open(plain[:], packet[:header], packet[header:], keys, u64(fields.packet_number))
	assert(e == .None)
	at := 0
	frame, ok := live_read_var(plain[:n], &at)
	code, cok := live_read_var(plain[:n], &at)
	testing.expect(t, ok && cok && frame == 0x1c && code == TRANSPORT_PARAMETER_ERROR)
}

@(test)
h3_parameter_errors_emit_protected_transport_close_before_teardown :: proc(t: ^testing.T) {
	receiver, re := net.make_unbound_udp_socket(.IP4)
	assert(re == nil)
	defer net.close(receiver)
	assert(net.bind(receiver, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(receiver, .Receive_Timeout, 100 * time.Millisecond) == nil)
	endpoint, be := net.bound_endpoint(receiver)
	assert(be == .None)
	sender, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	defer net.close(sender)
	assert(net.bind(sender, {net.IP4_Loopback, 0}) == .None)
	c := new(Client)
	defer free(c)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	c.dcid_len = copy(c.dcid[:], "serverid")
	c.have_dcid = true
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
	pe, qe := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(pe == .None && qe == .None)
	c.socket = sender
	c.have_socket = true
	c.peer = endpoint
	parameters: [512]u8
	n := live_transport_parameters(parameters[:], c.odcid[:c.odcid_len], c.dcid[:c.dcid_len])
	live_put_param_int(parameters[:], &n, 0x04, 1234)
	testing.expect(t, !client_check_peer_params(c, parameters[:n]) && c.dead)
	packet: [1200]u8
	rn, _, error := net.recv_udp(receiver, packet[:])
	assert(error == nil && rn == 1200)
	parameter_test_close(t, packet[:rn], &c.hs.initial.client)
	s := new(Live)
	assert(live_handshake_claim(s))
	defer free(s)
	defer live_handshake_free(s)
	s.client_scid_len = copy(s.client_scid[:], "clientid")
	copy(s.scid[:], "server-id-16byte!")
	assert(
		quic.handshake_init(
			&s.hs,
			.Server,
			[]string{"h3"},
			s.initial_mem[0][:],
			s.initial_mem[1][:],
			s.initial_mem[2][:],
		) ==
		.None,
	)
	defer quic.handshake_fail(&s.hs)
	pe, qe = quic.handshake_install_initial(&s.hs, c.odcid[:c.odcid_len])
	assert(pe == .None && qe == .None)
	s.installed = true
	s.have_peer = true
	s.peer = endpoint
	s.socket = sender
	s.bytes_in = 1200
	n = client_transport_parameters(parameters[:], s.client_scid[:s.client_scid_len])
	live_put_param_int(parameters[:], &n, 0x04, 1234)
	testing.expect(t, !live_accept_peer_parameters(s, parameters[:n]) && s.dead)
	rn, _, error = net.recv_udp(receiver, packet[:])
	assert(error == nil && rn == 1200)
	parameter_test_close(t, packet[:rn], &s.hs.initial.server)
	testing.expect_value(t, s.bytes_out, 1200)
}

// The frames of the first packet of datagram, at level, opened with h's keys
// (the server's Initial keys for an Initial packet); the length of that packet.
crypto_close_open :: proc(t: ^testing.T, h: ^quic.Handshake, keys: ^quic.Initial_Keys, datagram: []u8, plain: []u8) -> (frames: []u8, used: int) {
	view, consumed, de := quic.packet_decode_v1(datagram)
	if !testing.expect_value(t, de, quic.Error.None) {
		return
	}
	packet: [1200]u8
	n := copy(packet[:], datagram[:consumed])
	if view.kind == .Initial {
		assert(quic.initial_header_protection_remove(packet[:n], keys) == .None)
	} else {
		assert(quic.handshake_header_protection_remove(h, packet[:n], .Handshake) == .None)
	}
	opened, _, oe := quic.packet_decode_v1(packet[:n])
	assert(oe == .None)
	fields, fe := quic.unprotected_fields_decode(opened, packet[:n])
	assert(fe == .None)
	header := opened.packet_number_offset + fields.packet_number_length
	got: int
	pe: quic.Protection_Error
	if view.kind == .Initial {
		got, pe = quic.initial_payload_open(plain, packet[:header], packet[header:n], keys, u64(fields.packet_number))
	} else {
		got, pe = quic.handshake_payload_open(h, plain, packet[:header], packet[header:n], .Handshake, u64(fields.packet_number))
	}
	testing.expect_value(t, pe, quic.Protection_Error.None)
	return plain[:got], consumed
}

// A handshake TLS refused is closed with CRYPTO_ERROR, 0x0100 plus the alert
// (RFC 9001 section 4.8). Until a Handshake packet of the client arrived, the
// server sends it in an Initial and a Handshake packet of one datagram, padded
// to 1200 bytes, since it cannot know which keys the client has (RFC 9000
// section 10.2.3); afterwards in a Handshake packet alone. The client sends it
// at the level it has keys for.
@(test)
h3_tls_failure_closes_with_crypto_error_at_each_level_the_peer_reads :: proc(t: ^testing.T) {
	receiver, re := net.make_unbound_udp_socket(.IP4)
	assert(re == nil)
	defer net.close(receiver)
	assert(net.bind(receiver, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(receiver, .Receive_Timeout, 100 * time.Millisecond) == nil)
	endpoint, be := net.bound_endpoint(receiver)
	assert(be == .None)
	sender, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	defer net.close(sender)
	assert(net.bind(sender, {net.IP4_Loopback, 0}) == .None)
	odcid := "original"
	want := [?]u8{0x1c, 0x41, 0x74, 0x06, 0x00}

	for seen in ([2]bool{false, true}) {
		s := grammar_test_live()
		defer free(s)
		defer live_handshake_free(s)
		defer quic.handshake_fail(&s.hs)
		pe, qe := quic.handshake_install_initial(&s.hs, transmute([]u8)odcid)
		assert(pe == .None && qe == .None)
		s.have_peer = true
		s.peer = endpoint
		s.socket = sender
		s.bytes_in = 1200
		s.handshake_seen = seen
		s.validated = seen
		live_crypto_error(s, "tls fatal", 0x174)
		testing.expect(t, s.dead)
		datagram: [1500]u8
		rn, _, error := net.recv_udp(receiver, datagram[:])
		if !testing.expect(t, error == nil && rn > 0) {
			continue
		}
		plain: [1200]u8
		frames, used := crypto_close_open(t, &s.hs, &s.hs.initial.server, datagram[:rn], plain[:])
		if !seen {
			testing.expect_value(t, rn, 1200)
			view, _, _ := quic.packet_decode_v1(datagram[:rn])
			testing.expect_value(t, view.kind, quic.Packet_Kind.Initial)
			testing.expect(t, len(frames) >= len(want) && string(frames[:len(want)]) == string(want[:]))
			frames, used = crypto_close_open(t, &s.hs, nil, datagram[used:rn], plain[:])
		} else {
			testing.expect(t, rn < 1200)
		}
		testing.expect_value(t, string(frames), string(want[:]))
	}

	// A client with Initial keys only closes in an Initial packet.
	c := new(Client)
	defer free(c)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], odcid)
	c.dcid_len = copy(c.dcid[:], "serverid")
	c.have_dcid = true
	assert(
		quic.handshake_init(&c.hs, .Client, []string{"h3"}, c.crypto_buf[0][:], c.crypto_buf[1][:], c.crypto_buf[2][:], client_crypto_coverage(c)) ==
		.None,
	)
	defer quic.handshake_fail(&c.hs)
	pe, qe := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(pe == .None && qe == .None)
	c.socket = sender
	c.have_socket = true
	c.peer = endpoint
	client_crypto_error(c, .Protocol, "server hello", 0x132)
	testing.expect(t, c.dead)
	datagram: [1500]u8
	rn, _, error := net.recv_udp(receiver, datagram[:])
	assert(error == nil && rn == 1200)
	plain: [1200]u8
	frames, _ := crypto_close_open(t, &c.hs, &c.hs.initial.client, datagram[:rn], plain[:])
	expected := [?]u8{0x1c, 0x41, 0x32, 0x06, 0x00}
	testing.expect(t, len(frames) >= len(expected) && string(frames[:len(expected)]) == string(expected[:]))
}

// A client Initial packet from h with plain as its frames (PADDING after
// them), filling a 1200-byte datagram in dst.
raw_client_initial :: proc(h: ^quic.Handshake, odcid: string, plain: []u8, pn: u64, dst: []u8) {
	// The header: type, version, both connection IDs, an empty token, a
	// 2-byte Length and a 4-byte packet number.
	header_size := 7 + len(odcid) + 8 + 1 + 2 + 4
	header_len, _, ee := quic.long_header_encode_v1(
		dst,
		{
			kind = .Initial,
			destination_id = transmute([]u8)odcid,
			source_id = transmute([]u8)string("clientid"),
			packet_number = u32(pn),
			packet_number_length = 4,
			token_length_width = 1,
			length_width = 2,
			ciphertext_length = u64(1200 - header_size),
		},
	)
	assert(ee == .None && header_len == header_size)
	body: [1200]u8
	copy(body[:], plain)
	sealed, se := quic.handshake_payload_seal(h, dst[header_len:], dst[:header_len], body[:1200 - header_len - 16], .Initial, pn)
	assert(se == .None && header_len + sealed == 1200)
	assert(quic.handshake_header_protection_apply(h, dst[:1200], .Initial) == .None)
}

// A ClientHello without quic_transport_parameters is refused with
// missing_extension, CRYPTO_ERROR 0x016d (RFC 9001 section 8.2), in an Initial
// packet the client can read; the listener keeps no state for it.
@(test)
h3_client_hello_without_transport_parameters_is_refused :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Server)
	defer free(server)
	server.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
	}
	port, ok := listener_listen(server)
	assert(ok)
	defer listener_close(server)
	socket, e := net.make_unbound_udp_socket(.IP4)
	assert(e == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, 10 * time.Millisecond) == nil)

	hello_buf: [1024]u8
	hello: tls.Client_Hello
	hello.random[0] = 1
	hello.x25519_public_key[0] = 9
	hello.server_name = "localhost"
	hello.alpn_protocols = []string{"h3"}
	hello_len, he := tls.client_hello_encode(hello_buf[:], hello)
	assert(he == nil && hello_len > 0)

	odcid := "original-dcid"
	h: quic.Handshake
	crypto_mem: [3][4096]u8
	assert(quic.handshake_init(&h, .Client, []string{"h3"}, crypto_mem[0][:], crypto_mem[1][:], crypto_mem[2][:]) == .None)
	defer quic.handshake_fail(&h)
	pe, qe := quic.handshake_install_initial(&h, transmute([]u8)odcid)
	assert(pe == .None && qe == .None)
	plain: [1200]u8
	_ = live_write_crypto(plain[:], 0, hello_buf[:hello_len])
	packet: [1200]u8
	raw_client_initial(&h, odcid, plain[:], 0, packet[:])
	sent, sende := net.send_udp(socket, packet[:], {net.IP4_Loopback, port})
	assert(sende == nil && sent == 1200)

	received: [1500]u8
	rn, re := retry_test_poll(server, socket, received[:], RETRY_TEST_REPLY_WAIT)
	if !testing.expect(t, re == nil && rn > 0, "the listener sent nothing") {
		return
	}
	frames: [1200]u8
	got, _ := crypto_close_open(t, &h, &h.initial.server, received[:rn], frames[:])
	want := [?]u8{0x1c, 0x41, 0x6d, 0x06, 0x00}
	testing.expect(t, len(got) >= len(want) && string(got[:len(want)]) == string(want[:]))
	for _ in 0 ..< 4 {
		listener_step(server)
	}
	for p in server.peers {
		testing.expect(t, p == nil || p.dead)
	}
}

// Bytes the listener sends to socket while it steps for wait.
// Steps the listener and counts the bytes it sends to socket: until more
// than at_least arrived (or deadline passes, a hang guard), then for after
// more, the window in which anything past a limit would show. How soon the
// bytes come is not the point: a loaded host signs the RSA 4096 flight
// seconds late (2.8 s measured at load 300).
amplification_drain :: proc(
	server: ^Server,
	socket: net.UDP_Socket,
	at_least: int,
	deadline: time.Tick,
	after: time.Duration,
) -> int {
	total := 0
	until := deadline
	reached := false

	for time.tick_diff(time.tick_now(), until) > 0 {
		listener_step(server)
		datagram: [1500]u8
		n, error := listener_reply_recv(server, socket, datagram[:])
		if error == nil && n > 0 {
			total += n
		}
		if !reached && total > at_least {
			reached = true
			until = time.tick_add(time.tick_now(), after)
		}
	}
	return total
}

// RFC 9000 section 8: before it validates the client's address a server sends
// at most three times the bytes it received. A spoofed client that sends one
// 1200-byte Initial and nothing more gets at most 3600 bytes, however large
// the certificate flight and however many probe timeouts pass; one more
// 1200-byte datagram from the address raises the limit to 7200.
@(test)
h3_server_unvalidated_flight_stays_within_three_times :: proc(t: ^testing.T) {
	// A hang guard for both drains, not a latency bound.
	deadline := time.tick_add(time.tick_now(), 60 * time.Second)
	// The RSA 4096 leaf with three more certificates behind it: the flight
	// is several datagrams more than three.
	chain := strings.concatenate(
		{
			string(#load("../../../tests/testdata/credentials/rsa4096-valid.pem")),
			string(#load("../../../tests/testdata/credentials/rsa2048-valid.pem")),
			string(#load("../../../tests/testdata/credentials/rsa1024-valid.pem")),
			string(#load("../../../tests/testdata/credentials/p384-valid.pem")),
		},
	)
	defer delete(chain)
	store, se := tls.certificate_from_pem(transmute([]u8)chain, #load("../../../tests/testdata/credentials/rsa4096.pem"))
	assert(se == nil)
	defer tls.certificate_destroy(store)
	server := new(Server)
	defer free(server)
	server.config = {
		endpoint             = {net.IP4_Loopback, 0},
		get_certificate      = h3_test_get_certificate,
		get_certificate_user = store,
	}
	port, ok := listener_listen(server)
	assert(ok)
	defer listener_close(server)
	socket, e := net.make_unbound_udp_socket(.IP4)
	assert(e == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, 5 * time.Millisecond) == nil)

	hello_buf: [2048]u8
	hello: tls.Client_Hello
	hello.random[0] = 1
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

	odcid := "original-dcid"
	h: quic.Handshake
	crypto_mem: [3][4096]u8
	assert(quic.handshake_init(&h, .Client, []string{"h3"}, crypto_mem[0][:], crypto_mem[1][:], crypto_mem[2][:]) == .None)
	defer quic.handshake_fail(&h)
	pe, qe := quic.handshake_install_initial(&h, transmute([]u8)odcid)
	assert(pe == .None && qe == .None)
	plain: [1200]u8
	_ = live_write_crypto(plain[:], 0, hello_buf[:hello_len])
	packet: [1200]u8
	raw_client_initial(&h, odcid, plain[:], 0, packet[:])
	sent, sende := net.send_udp(socket, packet[:], {net.IP4_Loopback, port})
	assert(sende == nil && sent == 1200)

	// The flight, then past two probe timeouts of it.
	first := amplification_drain(server, socket, 2 * 1200, deadline, 2500 * time.Millisecond)
	testing.expectf(t, first > 2 * 1200 && first <= 3 * 1200, "%d bytes for one datagram", first)

	// A PING from the same address: three times 2400 bytes in all.
	ping := [?]u8{0x01}
	raw_client_initial(&h, odcid, ping[:], 1, packet[:])
	sent, sende = net.send_udp(socket, packet[:], {net.IP4_Loopback, port})
	assert(sende == nil && sent == 1200)
	second := amplification_drain(server, socket, 3 * 1200 - first, deadline, 1500 * time.Millisecond)
	testing.expectf(
		t,
		first + second > 3 * 1200 && first + second <= 3 * 2400,
		"%d then %d bytes for two datagrams",
		first,
		second,
	)
}
