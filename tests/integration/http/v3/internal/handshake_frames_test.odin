package http3

import "core:net"
import "shared:async/quic"
import "core:testing"
import "core:time"

grammar_test_keys :: proc(h: ^quic.Handshake) {
	key := [16]u8 {
		0 = 42,
	}

	iv: [12]u8
	hp := [16]u8 {
		0 = 43,
	}

	secret: [32]u8
	assert(quic.packet_keys_set_aes(&h.handshake_read, key[:], iv[:], hp[:], secret[:], false) == .None)
	h.handshake_write = h.handshake_read
	h.have_handshake = true
}
grammar_test_client :: proc() -> ^Client {
	c := new(Client)
	c.scid_len = copy(c.scid[:], "clientid")
	c.dcid_len = copy(c.dcid[:], "serverid")
	c.have_dcid = true
	c.accepted = true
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
	grammar_test_keys(&c.hs)
	c.hs.have_largest[0] = true
	c.next_pn[0] = 3
	c.next_pn[1] = 3

	return c
}
grammar_test_live :: proc() -> ^Live {
	s := new(Live)
	assert(live_handshake_claim(s))
	copy(s.scid[:], "serverid")
	s.client_scid_len = copy(s.client_scid[:], "clientid")
	s.installed = true
	s.have_handshake = true
	s.next_pn[1] = 3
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
	grammar_test_keys(&s.hs)

	return s
}
// Frees a connection grammar_test_live made: what the library gives back of
// a connection (live_release_application, its CRYPTO buffers among them),
// then its handshake. The test owns and closes its socket.
// live_release_application ends the handshake and frees its state.
grammar_test_live_free :: proc(s: ^Live) {
	live_release_application(s)
	free(s)
}
grammar_test_packet :: proc(h: ^quic.Handshake, dst, source, plain, packet: []u8, pn: u64 = 0) -> int {
	hn, _, he := quic.long_header_encode_v1(
		packet,
		{
			kind = .Handshake,
			destination_id = dst,
			source_id = source,
			packet_number = u32(pn),
			packet_number_length = 4,
			ciphertext_length = u64(len(plain) + 16),
			length_width = 2,
		},
	)
	assert(he == .None)
	n, e := quic.handshake_payload_seal(h, packet[hn:], packet[:hn], plain, .Handshake, pn)
	assert(e == .None)
	assert(quic.handshake_header_protection_apply(h, packet[:hn + n], .Handshake) == .None)

	return hn + n
}
grammar_test_var :: proc(dst: []u8, at: ^int, value: u64) {
	n, e := quic.varint_encode(dst[at^:], value)
	assert(e == .None)
	at^ += n
}

@(test)
handshake_empty_four_pn_packet_sends_well_formed_protected_close :: proc(t: ^testing.T) {
	socket, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, time.Second) == nil)
	endpoint, be := net.bound_endpoint(socket)
	assert(be == .None)

	for server in ([]bool{false, true}) {
		c := grammar_test_client()
		s := grammar_test_live()
		outbound, oe := net.make_unbound_udp_socket(.IP4)
		assert(oe == nil)
		packet: [4096]u8

		if server {
			s.socket = outbound; s.have_peer = true; s.peer = endpoint; s.validated = true
			n := grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], nil, packet[:])
			testing.expect(t, !live_open_protected(s, packet[:n], .Handshake, 0) && s.dead && !s.ack_dirty[1])
		} else {
			c.socket = outbound
			c.have_socket = true
			c.peer = endpoint
			n := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], nil, packet[:])
			testing.expect(t, !client_ingest(c, packet[:n]) && c.dead && !c.ack_dirty[1])
		}

		n, _, re := net.recv_udp(socket, packet[:])
		testing.expect(t, re == nil && n > 0)
		h := &c.hs

		if server {
			h = &s.hs
		}

		testing.expect_value(t, quic.handshake_header_protection_remove(h, packet[:n], .Handshake), .None)
		view, _, ve := quic.packet_decode_v1(packet[:n])
		testing.expect_value(t, ve, .None)
		fields, fe := quic.unprotected_fields_decode(view, packet[:n])
		testing.expect_value(t, fe, .None)
		hn := view.packet_number_offset + fields.packet_number_length
		plain: [4096]u8
		got, pe := quic.handshake_payload_open(
			h,
			plain[:],
			packet[:hn],
			packet[hn:n],
			.Handshake,
			u64(fields.packet_number),
		)
		testing.expect_value(t, pe, .None)
		expected := [?]u8{0x1c, 0x0a, 0, 0}
		testing.expect_value(t, string(plain[:got]), string(expected[:]))
		net.close(outbound)
		quic.handshake_fail(&c.hs)
		grammar_test_live_free(s)
		free(c)
	}
}

@(test)
handshake_valid_peer_close_stops_before_trailing_bytes_and_never_responds :: proc(t: ^testing.T) {
	socket, se := net.make_unbound_udp_socket(.IP4)
	assert(se == nil)
	defer net.close(socket)
	assert(net.bind(socket, {net.IP4_Loopback, 0}) == .None)
	assert(net.set_option(socket, .Receive_Timeout, 20 * time.Millisecond) == nil)
	endpoint, be := net.bound_endpoint(socket)
	assert(be == .None)
	// Earlier valid CRYPTO stays uncommitted when a valid close selects draining.
	// Bytes after that complete close do not provoke a competing error response.
	plain := []u8{6, 0, 1, 65, 0x1c, 0, 0, 0, 0xff}

	for server in ([]bool{false, true}) {
		c := grammar_test_client()
		s := grammar_test_live()
		outbound, oe := net.make_unbound_udp_socket(.IP4)
		assert(oe == nil)
		packet: [4096]u8

		if server {
			s.socket = outbound; s.have_peer = true; s.peer = endpoint; s.validated = true
			n := grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], plain, packet[:])
			testing.expect(
				t,
				!live_open_protected(s, packet[:n], .Handshake, 0) && s.dead && s.graceful && !s.ack_dirty[1],
			); testing.expect_value(t, s.crypto_in[1].contiguous, 0)
		} else {
			c.socket = outbound
			c.have_socket = true
			c.peer = endpoint
			n := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], plain, packet[:])
			testing.expect(t, !client_ingest(c, packet[:n]) && c.dead && !c.ack_dirty[1])
			testing.expect_value(t, c.hs.crypto[1].contiguous, 0)
		}

		n, _, re := net.recv_udp(socket, packet[:])
		testing.expect(t, (re == .Timeout || re == .Would_Block) && n <= 0)
		net.close(outbound)
		quic.handshake_fail(&c.hs)
		grammar_test_live_free(s)
		free(c)
	}
}
