package http3

import "core:net"
import "shared:async/quic"
import "shared:async/tls"
import "core:testing"
import "core:time"

@(test)
h3_listener_version_negotiation_is_stateless_and_version_independent :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	server := new(Listener)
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
	rn, re := retry_test_poll(server, socket, received[:])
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

@(private)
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
	defer free(s)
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
