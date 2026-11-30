package http3

import "core:net"
import "core:fmt"
import "shared:async/quic"
import "core:testing"
import "core:time"

@(private)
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
@(private)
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
		) ==
		.None,
	)
	grammar_test_keys(&c.hs)
	c.hs.have_largest[0] = true
	c.next_pn[0] = 3
	c.next_pn[1] = 3

	return c
}
@(private)
grammar_test_live :: proc() -> ^Live {
	s := new(Live)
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

	for i in 0 ..< 3 {
		assert(quic.crypto_reassembly_init(&s.crypto_in[i], s.recv[i][:]) == .None)
	}

	return s
}
@(private)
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
@(private)
grammar_test_var :: proc(dst: []u8, at: ^int, value: u64) {
	n, e := quic.varint_encode(dst[at^:], value)
	assert(e == .None)
	at^ += n
}

@(test)
handshake_frame_grammar_minimality_levels_close_and_crypto_ranges :: proc(t: ^testing.T) {
	storage: [128]u8
	r: quic.Crypto_Reassembly
	assert(quic.crypto_reassembly_init(&r, storage[:]) == .None)
	cases := []struct {
		bytes: []u8,
		code:  u64,
	} {
		{nil, 10},
		{[]u8{0x40, 0}, 7},
		{[]u8{0x40, 1}, 7},
		{[]u8{0x40, 6, 0, 0}, 7},
		{[]u8{0x1d, 0, 0}, 10},
		{[]u8{0x08}, 10},
		{[]u8{0x1e}, 10},
		{[]u8{0x40, 0x40}, 7},
		{[]u8{0x1c}, 7},
		{[]u8{0x1c, 0}, 7},
		{[]u8{0x1c, 0, 0}, 7},
		{[]u8{0x1c, 0, 0, 2, 65}, 7},
		{[]u8{2, 3, 0, 0, 0}, 10},
		{[]u8{2, 2, 0, 0, 3}, 7},
		{[]u8{6, 0, 2, 65}, 7},
		{[]u8{6, 0, 1, 65, 6, 0, 1, 66}, 10},
	}

	for item in cases {
		for level in 0 ..< 2 {
			check := handshake_frames_validate(item.bytes, level, 3, &r)
			testing.expect_value(t, check.error_code, item.code)
			testing.expect_value(t, r.contiguous, 0)
			testing.expect_value(t, storage[0], u8(0))
		}
	}

	bytes: [32]u8
	bytes[0] = 6
	at := 1
	grammar_test_var(bytes[:], &at, quic.MAX_VARINT)
	grammar_test_var(bytes[:], &at, 1)
	bytes[at] = 65
	at += 1
	testing.expect_value(t, handshake_frames_validate(bytes[:at], 1, 3, &r).error_code, u64(7))
	at = 1
	grammar_test_var(bytes[:], &at, quic.MAX_VARINT)
	grammar_test_var(bytes[:], &at, 0)
	check := handshake_frames_validate(bytes[:at], 1, 3, &r)
	testing.expect_value(t, check.error_code, u64(0))
	testing.expect(t, check.eliciting)
	at = 1
	grammar_test_var(bytes[:], &at, 128)
	grammar_test_var(bytes[:], &at, 1)
	bytes[at] = 65
	at += 1
	testing.expect_value(t, handshake_frames_validate(bytes[:at], 1, 3, &r).error_code, u64(13))
	close := handshake_frames_validate([]u8{0x1c, 0, 0, 2, 65, 66}, 1, 3, &r)
	testing.expect(t, close.close && !close.eliciting)
	testing.expect_value(t, close.error_code, u64(0))

	for i in 0 ..< quic.CRYPTO_SPAN_CAP {
		assert(quic.crypto_reassembly_write(&r, u64(i * 2), []u8{65}) == .None)
	}

	bytes[0] = 6
	at = 1
	grammar_test_var(bytes[:], &at, 64)
	grammar_test_var(bytes[:], &at, 1)
	bytes[at] = 65
	at += 1
	testing.expect_value(t, handshake_frames_validate(bytes[:at], 1, 3, &r).error_code, u64(0))
	testing.expect_value(t, r.span_count, quic.CRYPTO_SPAN_CAP)
	testing.expect_value(t, storage[0], u8(65))
	testing.expect_value(t, storage[64], u8(0))
}

@(test)
handshake_protected_packet_rejection_is_atomic_and_bad_tag_allows_next_packet :: proc(t: ^testing.T) {
	c := grammar_test_client()
	defer {
		quic.handshake_fail(&c.hs)
		free(c)
	}

	c.flights[0] = {
		used       = true,
		level      = 1,
		sent_count = 1,
	}

	c.flights[0].sent_pn[0] = 0
	handshake_ecn_init(&c.handshake_ecn, true, true)
	handshake_ecn_sent(&c.handshake_ecn, 1, 0, .ECT_0)
	// A valid ACK followed by malformed CRYPTO cannot retire anything.
	plain := []u8{2, 0, 0, 0, 0, 6, 0, 2, 65}
	packet: [4096]u8
	n := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], plain, packet[:])
	bad := packet
	bad[n - 1] ~= 1
	ping: [4096]u8
	pn := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], []u8{1}, ping[:])
	copy(bad[n:], ping[:pn])
	testing.expect(t, client_ingest(c, bad[:n + pn]))
	testing.expect(t, !c.dead && c.ack_dirty[1] && !c.flights[0].acked && !c.handshake_ecn.packets[1][0].acked)
	c.ack_dirty[1] = false
	testing.expect(t, !client_ingest(c, packet[:n]) && c.dead)
	testing.expect(t, !c.flights[0].acked && !c.handshake_ecn.packets[1][0].acked && !c.ack_dirty[1])
	testing.expect_value(t, c.hs.crypto[1].contiguous, 0)
	testing.expect_value(t, c.hs.crypto[1].buf[0], u8(0))
	s := grammar_test_live()
	defer {
		quic.handshake_fail(&s.hs)
		free(s)
	}

	n = grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], plain, packet[:])
	testing.expect(t, !live_open_protected(s, packet[:n], .Handshake, 0) && s.dead)
	testing.expect(t, !s.hs.have_largest[1] && !s.ack_dirty[1])
	testing.expect_value(t, s.recv_n[1], 0)
	testing.expect_value(t, s.recv[1][0], u8(0))
}

@(test)
handshake_wide_ack_streaming_and_noneliciting_packets_do_not_schedule_ack :: proc(t: ^testing.T) {
	c := grammar_test_client()
	defer {
		quic.handshake_fail(&c.hs)
		free(c)
	}

	c.next_pn[1] = 4001
	c.flights[0] = {
		used       = true,
		level      = 1,
		sent_count = 1,
	}

	c.flights[0].sent_pn[0] = 0
	handshake_ecn_init(&c.handshake_ecn, true, true)
	handshake_ecn_sent(&c.handshake_ecn, 1, 0, .ECT_0)
	plain: [4096]u8
	plain[0] = 3
	at := 1

	for value in ([]u64{4000, 0, 2000, 0}) {
		grammar_test_var(plain[:], &at, value)
	}

	for _ in 0 ..< 2000 {
		grammar_test_var(plain[:], &at, 0)
		grammar_test_var(plain[:], &at, 0)
	}

	for value in ([]u64{1, 0, 0}) {
		grammar_test_var(plain[:], &at, value)
	}

	ack, _, ok := handshake_ack_decode(plain[1:at], true)
	testing.expect(t, ok)
	testing.expect_value(t, ack.count, u64(2001))
	packet: [4096]u8
	n := grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], plain[:at], packet[:])
	testing.expect(
		t,
		client_ingest(c, packet[:n]) && !c.dead && c.flights[0].acked && c.handshake_ecn.packets[1][0].acked,
	)
	testing.expect(t, c.ack_win[1].have && !c.ack_dirty[1])
	n = grammar_test_packet(&c.hs, c.scid[:c.scid_len], c.dcid[:c.dcid_len], []u8{0}, packet[:], 1)
	testing.expect(t, client_ingest(c, packet[:n]) && !c.ack_dirty[1])
	s := grammar_test_live()
	defer {
		quic.handshake_fail(&s.hs)
		free(s)
	}

	s.next_pn[1] = 4001
	n = grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], plain[:at], packet[:])
	testing.expect(t, live_open_protected(s, packet[:n], .Handshake, 0) && !s.dead && !s.ack_dirty[1])
	n = grammar_test_packet(&s.hs, s.scid[:], s.client_scid[:s.client_scid_len], []u8{0}, packet[:], 1)
	testing.expect(t, live_open_protected(s, packet[:n], .Handshake, 0) && !s.ack_dirty[1])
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
		quic.handshake_fail(&s.hs)
		free(c)
		free(s)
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
		quic.handshake_fail(&s.hs)
		free(c)
		free(s)
	}
}

@(test)
handshake_initial_rejects_before_cid_and_continues_coalesced_good_initial :: proc(t: ^testing.T) {
	c := new(Client)
	defer {
		quic.handshake_fail(&c.hs)
		free(c)
	}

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
	_, e := quic.handshake_install_initial(&c.hs, c.odcid[:c.odcid_len])
	assert(e == .None)
	bad := auth_test_initial(
		t,
		.Server,
		c.scid[:8],
		transmute([]u8)string("attacker"),
		c.odcid[:8],
		payload = []u8{0x40, 1},
	)
	testing.expect(t, client_ingest(c, bad[:]) && !c.dead && !c.have_dcid && !c.hs.have_largest[0] && !c.ack_dirty[0])
	good := auth_test_initial(t, .Server, c.scid[:8], transmute([]u8)string("serverid"), c.odcid[:8])
	coalesced: [2400]u8
	copy(coalesced[:], bad[:])
	copy(coalesced[1200:], good[:])
	testing.expect(t, client_ingest(c, coalesced[:]) && !c.dead && c.have_dcid)
	testing.expect_value(t, string(c.dcid[:c.dcid_len]), "serverid")
	s := new(Live)
	defer {
		quic.handshake_fail(&s.hs)
		free(s)
	}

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
	original := transmute([]u8)string("original")
	bad = auth_test_initial(
		t,
		.Client,
		original,
		transmute([]u8)string("attacker"),
		original,
		payload = []u8{0x1d, 0, 0},
	)
	good = auth_test_initial(t, .Client, original, transmute([]u8)string("clientid"), original)
	copy(coalesced[:], bad[:])
	copy(coalesced[1200:], good[:])
	live_ingest(s, coalesced[:])
	testing.expect(t, !s.dead && s.installed)
	testing.expect_value(t, string(s.client_scid[:s.client_scid_len]), "clientid")
}

@(test)
handshake_protected_sparse_crypto_accepts_minimum_and_preview_is_independent :: proc(t: ^testing.T) {
	fmt.printf(
		"CRYPTO owner=%d Handshake=%d Client=%d Live=%d transactional_preview=%d\n",
		size_of(quic.Crypto_Reassembly),
		size_of(quic.Handshake),
		size_of(Client),
		size_of(Live),
		size_of(quic.Crypto_Reassembly) + LIVE_CAP,
	)

	for server in ([]bool{false, true}) {
		c := grammar_test_client()
		s := grammar_test_live()
		defer {
			quic.handshake_fail(&c.hs)
			quic.handshake_fail(&s.hs)
			free(c)
			free(s)
		}

		r := &c.hs.crypto[1]

		if server {
			r = &s.crypto_in[1]
		}

		packet: [4096]u8
		plain: [2048]u8

		for batch in 0 ..< 32 {
			at := 0

			for j in 0 ..< 128 {
				i := batch * 128 + j
				plain[at] = 6
				at += 1
				grammar_test_var(plain[:], &at, u64(4096 + i * 2))
				grammar_test_var(plain[:], &at, 1)
				plain[at] = 65
				at += 1
			}

			if server {
				n := grammar_test_packet(
					&s.hs,
					s.scid[:],
					s.client_scid[:s.client_scid_len],
					plain[:at],
					packet[:],
					u64(batch),
				); testing.expect(t, live_open_protected(s, packet[:n], .Handshake, 0) && !s.dead)
			} else {
				n := grammar_test_packet(
					&c.hs,
					c.scid[:c.scid_len],
					c.dcid[:c.dcid_len],
					plain[:at],
					packet[:],
					u64(batch),
				)
				testing.expect(t, client_ingest(c, packet[:n]) && !c.dead)
			}
		}

		testing.expect_value(t, r.received_bytes, 4096)
		testing.expect_value(t, r.span_count, 4096)
		testing.expect_value(t, r.contiguous, 0)
		// A new byte followed by a conflicting overlap must leave all original
		// payload and coverage intact: preview owns independent bitmap metadata.
		at := 0
		plain[at] = 6
		at += 1
		grammar_test_var(plain[:], &at, 4097)
		grammar_test_var(plain[:], &at, 1)
		plain[at] = 65
		at += 1
		plain[at] = 6
		at += 1
		grammar_test_var(plain[:], &at, 4096)
		grammar_test_var(plain[:], &at, 1)
		plain[at] = 66
		at += 1
		check := handshake_frames_validate(plain[:at], 1, 3, r)
		testing.expect_value(t, check.error_code, u64(10))
		testing.expect_value(t, r.received_bytes, 4096)
		testing.expect_value(t, r.span_count, 4096)
		testing.expect_value(t, r.buf[4097], u8(0))
		testing.expect_value(t, r.buf[4096], u8(65))
	}
}
