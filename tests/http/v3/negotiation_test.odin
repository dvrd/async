package http3

import "core:net"
import "shared:async/quic"
import "shared:async/quic/conn"
import credential_store "shared:async/tls/credentials/store"
import "core:testing"
import "core:time"

@(test)
h3_version_negotiation_checks_cids_offered_version_and_history :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	packet: [128]u8

	for scenario in 0 ..< 6 {
		c.dead = false
		c.err = .None
		c.hs.have_largest = {}
		c.retry.accepted = false
		destination := c.scid[:c.scid_len]
		source := c.odcid[:c.odcid_len]
		versions := []u32{0x7a7a7a7a}

		switch scenario {
		case 0:
			versions = []u32{1, 0x7a7a7a7a}
		case 1:
			destination = []u8{1, 2, 3}
		case 2:
			source = []u8{3, 2, 1}
		case 3:
			c.hs.have_largest[0] = true
		case 4:
			c.retry.accepted = true
		case 5:
		}

		n, e := quic.version_negotiation_encode(packet[:], destination, source, versions, 0)
		assert(e == .None)
		alive := client_ingest(c, packet[:n])
		testing.expect_value(t, alive, scenario != 5)
		testing.expect_value(t, c.dead, scenario == 5)

		if scenario == 5 {
			testing.expect_value(t, c.err, .Protocol)
			testing.expect_value(t, string(c.reason_buf[:c.reason_len]), "version negotiation")
		}
	}
}

@(test)
h3_listener_version_negotiation_is_stateless_and_version_independent :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	server := new(Listener)
	defer free(server)
	server.config = {
		endpoint    = {net.IP4_Loopback, 0},
		credentials = store,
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

@(test)
h3_coalesced_bad_initial_does_not_hide_later_packet :: proc(t: ^testing.T) {
	original := transmute([]u8)string("original")
	client := transmute([]u8)string("clientid")
	packet := auth_test_initial(t, .Client, original, client, original)
	damaged := packet
	damaged[len(damaged) - 1] ~= 1
	datagram: [2400]u8
	copy(datagram[:], damaged[:])
	copy(datagram[1200:], packet[:])
	view, admitted := initial_datagram_authenticated(datagram[:])
	testing.expect(t, admitted)
	testing.expect_value(t, string(view.invariant.destination_id), "original")
	s := new(Live)
	defer free(s)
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
	live_ingest(s, datagram[:])
	testing.expect(t, !s.dead && s.installed && s.hs.have_largest[0])
	// The connection selected by the first destination cannot change mid-datagram.
	other := auth_test_initial(
		t,
		.Client,
		transmute([]u8)string("other-id"),
		client,
		transmute([]u8)string("other-id"),
	)
	other[len(other) - 1] ~= 1
	copy(datagram[:], other[:])
	copy(datagram[1200:], packet[:])
	_, wrong := initial_datagram_authenticated(datagram[:])
	testing.expect(t, !wrong)
}

@(test)
h3_coalesced_client_discards_bad_tag_and_different_destination :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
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
	good := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	other := auth_test_initial(
		t,
		.Server,
		transmute([]u8)string("other-id"),
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	datagram: [2400]u8
	copy(datagram[:], other[:])
	copy(datagram[1200:], good[:])
	testing.expect(t, client_ingest(c, datagram[:]) && !c.hs.have_largest[0])
	bad := good
	bad[len(bad) - 1] ~= 1
	copy(datagram[:], bad[:])
	testing.expect(t, client_ingest(c, datagram[:]) && c.hs.have_largest[0] && !c.dead)
}

@(test)
h3_transport_parameter_admission_is_atomic :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.odcid_len = copy(c.odcid[:], "original")
	c.dcid_len = copy(c.dcid[:], "serverid")
	parameters: [512]u8
	n := live_transport_parameters(parameters[:], c.odcid[:c.odcid_len], c.dcid[:c.dcid_len])
	live_put_param_int(parameters[:], &n, 0x04, 1234)
	testing.expect(t, !client_check_peer_params(c, parameters[:n]) && c.dead)
	testing.expect(t, c.peer_data == 0 && !c.saw_odcid)
	s := new(Live)
	defer free(s)
	s.client_scid_len = copy(s.client_scid[:], "clientid")
	n = client_transport_parameters(parameters[:], s.client_scid[:s.client_scid_len])
	live_put_param_int(parameters[:], &n, 0x04, 1234)
	testing.expect(t, !live_accept_peer_parameters(s, parameters[:n]) && s.dead)
	testing.expect(t, s.peer_max_data == 0 && !s.limits_set && s.peer_raw_n == 0)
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

@(private)
negotiation_test_client :: proc() -> ^Client {
	c := new(Client)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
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
	pe, qe := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(pe == .None && qe == .None)

	return c
}

@(test)
h3_client_discards_server_initial_token_and_unreadable_zero_rtt :: proc(t: ^testing.T) {
	for scenario in 0 ..< 2 {
		c := negotiation_test_client()
		defer free(c)
		defer quic.handshake_fail(&c.hs)
		source := transmute([]u8)string("serverid")
		good := auth_test_initial(t, .Server, c.scid[:c.scid_len], source, c.odcid[:c.odcid_len])

		if scenario == 0 {
			datagram: [1400]u8
			header, _, e := quic.long_header_encode_v1(
				datagram[:],
				{
					kind = .Zero_RTT,
					destination_id = c.scid[:c.scid_len],
					source_id = source,
					packet_number_length = 2,
					ciphertext_length = 16,
				},
			)
			assert(e == .None)
			n := header + 16
			copy(datagram[n:], good[:])
			testing.expect(t, client_ingest(c, datagram[:n + len(good)]) && !c.dead && c.hs.have_largest[0])
		} else {
			bad := auth_test_initial(t, .Server, c.scid[:c.scid_len], source, c.odcid[:c.odcid_len], false, []u8{1})
			testing.expect(t, client_ingest(c, bad[:]) && !c.dead && !c.have_dcid && !c.hs.have_largest[0])
			testing.expect(t, client_ingest(c, good[:]) && c.hs.have_largest[0])
		}
	}
}

@(test)
h3_server_discards_changed_initial_source_before_frame_effects :: proc(t: ^testing.T) {
	s := new(Live)
	defer free(s)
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
	original := transmute([]u8)string("original")
	first := auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	live_ingest(s, first[:])
	assert(s.installed && !s.dead)
	poison := auth_test_initial(
		t,
		.Client,
		original,
		transmute([]u8)string("changed!"),
		original,
		false,
		nil,
		[]u8{0x1e},
	)
	live_ingest(s, poison[:])
	testing.expect(t, !s.dead)
	testing.expect_value(t, string(s.client_scid[:s.client_scid_len]), "clientid")
}

@(test)
h3_preferred_address_parameter_retains_declined_cid_identity :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.odcid_len = copy(c.odcid[:], "original")
	c.dcid_len = copy(c.dcid[:], "serverid")
	parameters: [512]u8
	n := live_transport_parameters(parameters[:], c.odcid[:c.odcid_len], c.dcid[:c.dcid_len])
	preferred: [49]u8
	preferred[0] = 127
	preferred[3] = 1
	preferred[4] = 1
	preferred[5] = 187
	preferred[24] = 8
	copy(preferred[25:33], "prefcid1")

	for &v in preferred[33:] {
		v = 9
	}

	live_put_param(parameters[:], &n, 0x0d, preferred[:])
	testing.expect(t, client_check_peer_params(c, parameters[:n]) && !c.dead)
	testing.expect_value(t, string(c.peer_preferred_cid[:c.peer_preferred_cid_len]), "prefcid1")

	for v in c.peer_preferred_token {
		testing.expect_value(t, v, 9)
	}

	testing.expect(t, !c.peer_preferred_retired)
	testing.expect_value(t, transport_parameter_error_code(.Limit), 0x0d)
	testing.expect_value(t, transport_parameter_error_code(.Invalid_Context), 0x01)
}

@(test)
h3_client_source_binding_survives_initial_key_discard :: proc(t: ^testing.T) {
	c := negotiation_test_client()
	defer free(c)
	defer quic.handshake_fail(&c.hs)
	first := auth_test_initial(
		t,
		.Server,
		c.scid[:c.scid_len],
		transmute([]u8)string("serverid"),
		c.odcid[:c.odcid_len],
	)
	assert(client_ingest(c, first[:]))
	// Model the completed ServerHello and real Initial-key discard. Handshake
	// traffic remains protected by independently installed deterministic keys.
	c.accepted = true
	c.hs.have_handshake = true
	secret: [32]u8
	secret[0] = 7
	assert(quic.packet_keys_from_tls(&c.hs.handshake_read, secret, .Handshake) == .None)
	assert(quic.handshake_discard_initial(&c.hs) == .None)
	testing.expect(t, !c.hs.have_largest[0])
	peer := quic.Handshake {
		role            = .Server,
		have_handshake  = true,
		handshake_write = c.hs.handshake_read,
	}

	defer quic.handshake_fail(&peer)

	for scenario in 0 ..< 2 {
		source := transmute([]u8)string("changed!")

		if scenario == 1 {
			source = transmute([]u8)string("serverid")
		}

		packet: [128]u8
		header, _, he := quic.long_header_encode_v1(
			packet[:],
			{
				kind = .Handshake,
				destination_id = c.scid[:c.scid_len],
				source_id = source,
				packet_number_length = 2,
				ciphertext_length = 20,
			},
		)
		assert(he == .None)
		// HANDSHAKE_DONE is forbidden at this level, so accepting this authenticated
		// payload from a different source CID would terminate the valid connection.
		payload := [4]u8{0x1e, 0, 0, 0}
		n, e := quic.handshake_payload_seal(&peer, packet[header:], packet[:header], payload[:], .Handshake, 0)
		assert(e == .None)
		assert(quic.handshake_header_protection_apply(&peer, packet[:header + n], .Handshake) == .None)
		alive := client_ingest(c, packet[:header + n])

		if scenario == 0 {
			testing.expect(t, alive && !c.dead && !c.hs.have_largest[1])
			testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
		} else {
			testing.expect(t, !alive && c.dead && c.err == .Protocol)
		}
	}
}

// The peer's ack_delay_exponent transport parameter reaches the transport on
// both sides: a peer advertising 5 counts its ACK Delay in units of 32
// microseconds, not the default 8.
@(test)
h3_peer_ack_delay_exponent_scales_its_ack_delay :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.peer_ack_delay_ms = 25
	c.peer_ack_delay_exponent = 3
	c.odcid_len = copy(c.odcid[:], "original")
	c.dcid_len = copy(c.dcid[:], "serverid")
	parameters: [512]u8
	n := live_transport_parameters(parameters[:], c.odcid[:c.odcid_len], c.dcid[:c.dcid_len])
	live_put_param_int(parameters[:], &n, 0x0a, 5)
	testing.expect(t, client_check_peer_params(c, parameters[:n]) && !c.dead)
	testing.expect_value(t, c.peer_ack_delay_exponent, 5)
	c.transport.initialized = true
	testing.expect(t, client_timing_adopt(c))
	testing.expect_value(t, c.transport.model.peer_ack_delay_exponent, 5)
	testing.expect_value(t, conn.ack_delay_ms(1000, c.transport.model.peer_ack_delay_exponent), i64(32))

	s := new(Live)
	defer free(s)
	s.peer_ack_delay_ms = 25
	s.peer_ack_delay_exponent = 3
	client_parameters: [512]u8
	m := client_transport_parameters(client_parameters[:], []u8{1, 2})
	live_parse_params(s, client_parameters[:m])
	testing.expect_value(t, s.peer_ack_delay_exponent, 3)
	live_put_param_int(client_parameters[:], &m, 0x0a, 5)
	live_parse_params(s, client_parameters[:m])
	testing.expect_value(t, s.peer_ack_delay_exponent, 5)
	s.transport.initialized = true
	testing.expect(t, live_timing_adopt(s))
	testing.expect_value(t, s.transport.model.peer_ack_delay_exponent, 5)
}
