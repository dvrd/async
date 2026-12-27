package quic

import "core:crypto/aes"
import "core:mem"
import "core:net"
import "core:testing"
import "shared:async/tls"

early_protocol_fixture :: proc() -> ^Connection {
	c := new(Connection)
	h := Handshake {
		role          = .Server,
		have_zero_rtt = true,
	}
	secret: [32]u8
	secret[0] = 42
	keys, e := tls.quic_packet_keys_derive(secret, .Application)
	assert(e == nil)
	assert(
		packet_keys_set_aes(&h.zero_rtt, keys.key[:], keys.iv[:], keys.hp[:], keys.secret[:], false) ==
		.None,
	)
	h.zero_rtt.zero_rtt = true
	tls.quic_direction_keys_clear(&keys)
	assert(
		adopt_early(
			c,
			&h,
			{
				role = .Server,
				local_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				peer_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				max_datagram = 1200,
				limits = {
					max_data = 8192,
					max_stream_data = 8192,
					max_streams = 16,
					recv_max_data = 8192,
					recv_max_stream_data = 256,
					recv_max_streams = 16,
				},
			},
		) ==
		.None,
	)
	handshake_fail(&h)
	return c
}

server_handshake_with_every_key :: proc(levels: ^Handshake_Levels) -> (h: Handshake) {
	h = {
		levels             = levels,
		role               = .Server,
		have_initial       = true,
		have_handshake     = true,
		have_one_rtt       = true,
		handshake_complete = true,
		peer_authenticated = true,
	}
	h.handshake_secret = 5
	mem.set(&h.initial, 6, size_of(h.initial))
	key, hp := [16]u8{0 = 1}, [16]u8{0 = 2}
	iv, secret := [12]u8{0 = 3}, [32]u8{0 = 4}
	for keys, index in ([]^Packet_Keys{&h.handshake_read, &h.handshake_write, &h.one_rtt_read, &h.one_rtt_write}) {
		assert(packet_keys_set_aes(keys, key[:], iv[:], hp[:], secret[:], index >= 2) == .None)
	}
	return h
}

expect_handshake_keys_erased :: proc(t: ^testing.T, h: ^Handshake, levels: ^Handshake_Levels, loc := #caller_location) {
	testing.expect(t, h.initial_discarded && h.handshake_discarded, "both levels are discarded", loc = loc)
	testing.expect(t, h.levels == nil, "a server's connection points at its handshake", loc = loc)
	testing.expect(t, mem.check_zero_ptr(&levels.initial, size_of(levels.initial)), "Initial keys left", loc = loc)
	testing.expect(t, mem.check_zero_ptr(&levels.handshake_read, size_of(Packet_Keys)), "read keys left", loc = loc)
	testing.expect(t, mem.check_zero_ptr(&levels.handshake_write, size_of(Packet_Keys)), "write keys left", loc = loc)
	testing.expect(t, levels.handshake_secret == {}, "the handshake secret left", loc = loc)
	testing.expect(t, h.one_rtt_read.initialized && h.one_rtt_write.initialized, "1-RTT keys lost", loc = loc)
}

@(test)
a_server_erases_its_handshake_keys_when_early_data_is_confirmed :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	levels: Handshake_Levels
	owner := server_handshake_with_every_key(&levels)
	local, remote := c.local_cid, c.peer_cid
	cfg := Adopt_Config{role = .Server, local_cid = local[:8], peer_cid = remote[:8]}
	testing.expect_value(t, confirm_early(c, &owner, cfg, true, 2), .None)
	expect_handshake_keys_erased(t, &c.hs, &levels)
	testing.expect(t, c.hs.zero_rtt.initialized, "late 0-RTT packets are still read")
}

early_protocol_packet :: proc(
	c: ^Connection,
	dst, plain: []u8,
	pn: u64,
	reserved: bool = false,
	bad_tag: bool = false,
	destination: []u8 = nil,
) -> int {
	target := destination
	if target == nil {
		target = c.local_cid[:c.local_cid_len]
	}
	hn, _, he := long_header_encode_v1(
		dst,
		{
			kind = .Zero_RTT,
			destination_id = target,
			source_id = c.peer_cid[:c.peer_cid_len],
			packet_number = u32(pn),
			packet_number_length = 4,
			ciphertext_length = u64(len(plain) + 16),
			length_width = 2,
		},
	); assert(he == .None)
	if reserved {
		dst[0] |= 4
	}
	keys := &c.hs.zero_rtt
	nonce, ne := packet_nonce(keys, pn)
	assert(ne == .None)
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, keys.key[:16])
	defer aes.reset_gcm(&ctx)
	aes.seal_gcm(&ctx, dst[hn:hn + len(plain)], dst[hn + len(plain):hn + len(plain) + 16], nonce[:], dst[:hn], plain)
	n := hn + len(plain) + 16
	if bad_tag {
		dst[n - 1] ~= 1
	}
	assert(header_protection_apply(dst[:n], keys, .Zero_RTT) == .None)
	return n
}

@(test)
early_authenticated_frame_admission_and_reserved_bits :: proc(t: ^testing.T) {
	forbidden := [][]u8 {
		[]u8{2, 0, 0, 0, 0},
		[]u8{6, 0, 0},
		[]u8{7, 1, 9},
		[]u8{0x1e},
		[]u8{0x19, 0},
		[]u8{0x1b, 1, 2, 3, 4, 5, 6, 7, 8},
		nil,
	}
	for plain in forbidden {
		c := early_protocol_fixture()
		packet: [CONNECTION_MAX_DATAGRAM]u8
		n := early_protocol_packet(c, packet[:], plain, 0)
		testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .Protocol)
		testing.expect_value(t, c.phase, .Failed)
		connection_destroy(c)
		free(c)
	}
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	packet: [CONNECTION_MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], []u8{1}, 0, true, true)
	testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .Discarded)
	testing.expect(t, early(c) && c.phase != .Failed)
	n = early_protocol_packet(c, packet[:], []u8{1}, 0, true, false)
	testing.expect_value(t, ingest(c, 2, 0, packet[:n]), .Protocol)
	testing.expect_value(t, c.phase, .Failed)
}

@(test)
early_padding_is_nonempty_and_not_ack_eliciting :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	packet: [CONNECTION_MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], []u8{0}, 0)
	testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .None)
	testing.expect(t, !c.model.ack_pending[2])
}

@(test)
early_owned_cid_and_challenge_defer_until_confirmation :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	frames := [?]u8 {
		0x18,
		1,
		0,
		8,
		9,
		9,
		9,
		9,
		9,
		9,
		9,
		9,
		1,
		2,
		3,
		4,
		5,
		6,
		7,
		8,
		9,
		10,
		11,
		12,
		13,
		14,
		15,
		16,
		0x1a,
		21,
		22,
		23,
		24,
		25,
		26,
		27,
		28,
	}
	original := [8]u8{9, 9, 9, 9, 9, 9, 9, 9}
	copy(c.early_state.original[:], original[:])
	c.early_state.original_n = 8
	peer := net.Endpoint{net.IP4_Loopback, 4000}
	packet: [CONNECTION_MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], frames[:], 0, false, false, original[:])
	testing.expect(t, c.early_state.controls == nil, "no control is held before one is deferred")
	testing.expect_value(t, ingest_early_ecn(c, 1, peer, packet[:n], .Not_ECT, false), .None)
	testing.expect_value(t, c.early_state.control_n, 2)
	testing.expect(t, c.early_state.controls != nil, "deferred controls are held")
	testing.expect(t, !c.migration.enabled)
	second := [?]u8{0x1a, 31, 32, 33, 34, 35, 36, 37, 38}
	n = early_protocol_packet(c, packet[:], second[:], 1)
	testing.expect_value(t, ingest_early_ecn(c, 1, peer, packet[:n], .Not_ECT, false), .None)
	packet = {}
	frames = {}
	owner := Handshake {
		role                = .Server,
		have_one_rtt        = true,
		handshake_complete  = true,
		peer_authenticated  = true,
		handshake_discarded = true,
	}
	owner.one_rtt_write = c.hs.zero_rtt
	owner.one_rtt_write.zero_rtt = false
	owner.one_rtt_write.one_rtt = true
	local := c.local_cid
	remote := c.peer_cid
	testing.expect_value(
		t,
		confirm_early(c, &owner, {role = .Server, local_cid = local[:8], peer_cid = remote[:8]}, true, 2),
		.None,
	)
	testing.expect_value(t, c.early_state.control_n, 3)
	testing.expect_value(t, migration_enable(c, peer, 4), .None)
	testing.expect_value(t, c.early_state.control_n, 0)
	testing.expect(t, c.early_state.controls == nil, "applied controls are given back")
	found := false
	initial_kept := false
	for entry in c.migration.peer {
		if entry.used && entry.sequence == 1 {
			found = true
			testing.expect_value(t, entry.n, 8)
			testing.expect_value(t, entry.id[0], u8(9))
			testing.expect_value(t, entry.token[15], u8(16))
		}
	}
	for entry in c.migration.local {
		if entry.used && entry.sequence == 0 {
			initial_kept = true
		}
	}
	testing.expect(t, found && initial_kept)
	path := c.migration.paths[0]
	testing.expect(t, path.response_pending && path.validated && path.endpoint == peer)
	testing.expect_value(t, path.response_n, 2)
	testing.expect_value(t, path.responses[0], [8]u8{21, 22, 23, 24, 25, 26, 27, 28})
	testing.expect_value(t, path.responses[1], [8]u8{31, 32, 33, 34, 35, 36, 37, 38})
	testing.expect_value(t, c.migration.active, 0)
	early_protocol_expect_response(t, c, peer, [8]u8{21, 22, 23, 24, 25, 26, 27, 28}, 3)
	testing.expect(t, c.migration.paths[0].response_pending)
	testing.expect_value(t, c.migration.paths[0].response_n, 1)
	testing.expect_value(t, c.migration.paths[0].responses[0], [8]u8{31, 32, 33, 34, 35, 36, 37, 38})
	early_tick(c, 4)
	testing.expect_value(t, c.early_state.control_n, 0)
	testing.expect_value(t, c.migration.paths[0].response_n, 1)
	testing.expect_value(t, c.migration.paths[0].responses[0], [8]u8{31, 32, 33, 34, 35, 36, 37, 38})
	testing.expect_value(t, c.migration.paths[0].endpoint, peer)
	early_protocol_expect_response(t, c, peer, [8]u8{31, 32, 33, 34, 35, 36, 37, 38}, 5)
	testing.expect_value(t, c.migration.paths[0].response_n, 0)
}

Early_Reader :: struct {
	id:     u64,
	octets: [64]u8,
	n:      int,
}

early_reader_take :: proc(user: rawptr, id: u64, octets: []u8) -> int {
	r := cast(^Early_Reader)user
	r.id = id
	r.n += copy(r.octets[r.n:], octets)

	return len(octets)
}

@(test)
early_octets_in_order_go_to_the_reader :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	c.recv_streams = {4, 4}
	c.model.max_streams_recv = 4
	c.model.max_stream_data_recv = 200
	c.model.recv_max_data = 200
	reader := Early_Reader{}
	c.reader = {take = early_reader_take, user = &reader}
	octets := [5]u8{1, 2, 3, 4, 5}
	frame: [64]u8
	at, encoded := encode_stream(frame[:], 0, 4, 0, octets[:], false)
	assert(encoded)
	packet: [CONNECTION_MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], frame[:at], 0)
	e := ingest_early_ecn(c, 1, {net.IP4_Loopback, 4000}, packet[:n], .Not_ECT, false)
	testing.expect_value(t, e, Connection_Error.None)
	testing.expect(t, reader.id == 4 && string(reader.octets[:reader.n]) == string(octets[:]))
	testing.expect_value(t, c.streams.held[.Recv], 0)
	testing.expect_value(t, c.model.recv_max_data, 205)
	testing.expect(t, stream_readable(c, 4))
}

@(test)
early_packet_with_no_room_is_dropped_and_the_connection_stays :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	c.recv_streams = {4, 4}
	c.model.max_streams_recv = 4
	c.model.max_stream_data_recv = 1 << 20
	c.model.recv_max_data = 1 << 20
	octet := [1]u8{1}
	frame: [64]u8
	past := u64(c.streams.window[.Recv])
	at, encoded := encode_stream(frame[:], 0, 0, past, octet[:], false)
	assert(encoded)
	packet: [CONNECTION_MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], frame[:at], 0)
	e := ingest_early_ecn(c, 1, {net.IP4_Loopback, 4000}, packet[:n], .Not_ECT, false)
	testing.expect_value(t, e, Connection_Error.Discarded)
	testing.expect_value(t, c.phase, Connection_Phase.Established)
	testing.expect(t, !c.model.spaces[2].has_recv, "a packet that was dropped is not acknowledged")
}

@(test)
early_control_retention_is_bounded_before_effects :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	packet: [CONNECTION_MAX_DATAGRAM]u8
	for i in 0 ..< EARLY_CONTROL_CAP + 1 {
		frame := [9]u8 {
			0 = 0x1a,
		}
		frame[1] = u8(i)
		n := early_protocol_packet(c, packet[:], frame[:], u64(i))
		e := ingest_early_ecn(c, i64(i + 1), {net.IP4_Loopback, 4000}, packet[:n], .Not_ECT, false)
		if i < EARLY_CONTROL_CAP {
			testing.expect_value(t, e, .None)
		} else {
			testing.expect_value(t, e, .Protocol)
		}
	}
	testing.expect_value(t, c.early_state.control_n, EARLY_CONTROL_CAP)
	testing.expect(t, !c.migration.enabled)
}

@(test)
early_deferred_controls_keep_destination_and_endpoint_constraints :: proc(t: ^testing.T) {
	for challenge in ([]bool{false, true}) {
		c := early_protocol_fixture()
		frame := []u8{0x19, 0}
		if challenge {
			frame = []u8{0x1a, 1, 2, 3, 4, 5, 6, 7, 8}
		}
		packet: [CONNECTION_MAX_DATAGRAM]u8
		n := early_protocol_packet(c, packet[:], frame, 0)
		e := ingest_early_ecn(c, 1, {net.IP4_Loopback, 4000}, packet[:n], .Not_ECT, false)
		if !challenge {
			testing.expect_value(t, e, .Protocol)
			connection_destroy(c)
			free(c)
			continue
		}
		testing.expect_value(t, e, .None)
		owner := Handshake {
			role                = .Server,
			have_one_rtt        = true,
			handshake_complete  = true,
			peer_authenticated  = true,
			handshake_discarded = true,
		}
		local := c.local_cid
		remote := c.peer_cid
		testing.expect_value(
			t,
			confirm_early(c, &owner, {role = .Server, local_cid = local[:8], peer_cid = remote[:8]}, true, 2),
			.None,
		)
		endpoint := net.Endpoint{net.IP4_Loopback, 5000}
		testing.expect_value(t, migration_enable(c, endpoint, 4), .Protocol)
		testing.expect(t, !c.migration.paths[0].response_pending)
		testing.expect_value(t, c.migration.paths[0].endpoint, endpoint)
		testing.expect_value(t, c.migration.active, 0)
		connection_destroy(c)
		free(c)
	}
}

@(test)
early_zero_length_cids_cannot_gain_or_retire_connection_ids :: proc(t: ^testing.T) {
	for new_id in ([]bool{false, true}) {
		c := early_protocol_fixture()
		frame := []u8{0x19, 0}
		if new_id {
			c.peer_cid_len = 0
			c.model.peer_cid_len = 0
			frame = []u8{0x18, 1, 0, 1, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		} else {
			c.local_cid_len = 0
			c.model.local_cid_len = 0
		}
		packet: [CONNECTION_MAX_DATAGRAM]u8
		n := early_protocol_packet(c, packet[:], frame, 0)
		testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .Protocol)
		testing.expect_value(t, c.early_state.control_n, 0)
		connection_destroy(c)
		free(c)
	}
}

early_protocol_expect_response :: proc(t: ^testing.T, c: ^Connection, peer: net.Endpoint, want: [8]u8, now: i64) {
	packet: [CONNECTION_MAX_DATAGRAM]u8
	n: int
	to: net.Endpoint
	e: Connection_Error
	if c.migration.enabled {
		n, to, e = pump_to(c, now, packet[:])
	} else {
		n, e = pump(c, now, packet[:])
		to = c.early_state.endpoint
	}
	testing.expect_value(t, e, .None)
	testing.expect(t, n > 0)
	testing.expect_value(t, to, peer)
	if n <= 0 {
		return
	}
	testing.expect_value(
		t,
		header_protection_remove(packet[:n], &c.hs.one_rtt_write, .One_RTT, c.peer_cid_len),
		.None,
	)
	view, _, ve := packet_decode_v1(packet[:n], c.peer_cid_len)
	testing.expect_value(t, ve, .None)
	fields, fe := unprotected_fields_decode(view, packet[:n])
	testing.expect_value(t, fe, .None)
	hn := 1 + c.peer_cid_len + fields.packet_number_length
	plain: [CONNECTION_MAX_DATAGRAM]u8
	pn, pe := payload_open(plain[:], packet[:hn], packet[hn:n], &c.hs.one_rtt_write, u64(fields.packet_number))
	testing.expect_value(t, pe, .None)
	parsed, ok := parse_frames(plain[:pn])
	testing.expect(t, ok)
	testing.expect_value(t, parsed.path_n, 1)
	testing.expect(t, parsed.paths[0].response)
	testing.expect_value(t, parsed.paths[0].token, want)
	testing.expect_value(t, c.migration.paths[0].response_pending, c.migration.paths[0].response_n > 0)
	testing.expect_value(t, c.path_response_pending, c.path_response_n > 0)
}

@(test)
early_zero_cid_challenges_respond_after_confirmation_without_migration :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {connection_destroy(c); free(c)}
	c.local_cid_len = 0
	c.peer_cid_len = 0
	c.model.local_cid_len = 0
	c.model.peer_cid_len = 0
	frames := []u8{0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0x1a, 11, 12, 13, 14, 15, 16, 17, 18}
	peer := net.Endpoint{net.IP4_Loopback, 4000}
	packet: [CONNECTION_MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], frames, 0)
	testing.expect_value(t, ingest_early_ecn(c, 1, peer, packet[:n], .Not_ECT, false), .None)
	testing.expect(t, !c.path_response_pending)
	testing.expect_value(t, c.early_state.control_n, 2)
	owner := Handshake {
		role                = .Server,
		have_one_rtt        = true,
		handshake_complete  = true,
		peer_authenticated  = true,
		handshake_discarded = true,
	}
	owner.one_rtt_write = c.hs.zero_rtt
	owner.one_rtt_write.zero_rtt = false
	owner.one_rtt_write.one_rtt = true
	testing.expect_value(t, confirm_early(c, &owner, {role = .Server}, true, 2, peer), .None)
	early_protocol_expect_response(t, c, peer, [8]u8{1, 2, 3, 4, 5, 6, 7, 8}, 3)
	early_protocol_expect_response(t, c, peer, [8]u8{11, 12, 13, 14, 15, 16, 17, 18}, 4)
	testing.expect_value(t, c.early_state.control_n, 0)
	testing.expect(t, !c.migration.enabled)
}

early_protocol_application_packet :: proc(c: ^Connection, dst, plain: []u8, pn: u64) -> int {
	hn, _, he := short_header_encode_v1(
		dst,
		{destination_id = c.local_cid[:c.local_cid_len], packet_number = u32(pn), packet_number_length = 4},
	); assert(he == .None)
	n, e := payload_seal(dst[hn:], dst[:hn], plain, &c.hs.one_rtt_read, pn)
	assert(e == .None)
	assert(header_protection_apply(dst[:hn + n], &c.hs.one_rtt_read, .One_RTT, c.local_cid_len) == .None)
	return hn + n
}

@(test)
early_ack_valid_sees_a_rejected_0rtt_run_the_parse_gave_up :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	ack_drop_fixture(t, c, []u64{10, 11, 12}, 13)
	c.early_state.confirmed = true
	c.early_state.first_pn = 0
	c.early_state.rejected_end = 5
	payload: [64]u8
	at := ack_frame_put(payload[:], 0, [][2]u64{{12, 12}, {0, 3}})
	refuse := early_refused(c)
	testing.expect_value(t, refuse, [2]u64{0, 5})

	held, ok := parse_frames(payload[:at], &c.model, int(Space.Application), refuse)
	testing.expect(t, ok)
	testing.expect_value(t, held.ack_n, 1)
	testing.expect(t, held.ack_refused)
	testing.expect(t, !early_ack_valid(c, held))

	plain, pok := parse_frames(payload[:at])
	testing.expect(t, pok)
	testing.expect_value(t, plain.ack_n, 2)
	testing.expect(t, !early_ack_valid(c, plain))

	at = ack_frame_put(payload[:], 0, [][2]u64{{10, 12}})
	held, ok = parse_frames(payload[:at], &c.model, int(Space.Application), refuse)
	testing.expect(t, ok && early_ack_valid(c, held))
	plain, pok = parse_frames(payload[:at])
	testing.expect(t, pok && early_ack_valid(c, plain))
}

@(test)
early_ack_valid_bounds_of_the_rejected_numbers :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	testing.expect(t, test_flight_take(c))
	defer test_flight_give(c)
	ack_drop_fixture(t, c, []u64{12, 13, 14}, 15)
	c.early_state.confirmed = true
	c.early_state.first_pn = 3
	c.early_state.rejected_end = 8
	refuse := early_refused(c)
	cases := [?]struct {
		run:   [2]u64,
		valid: bool,
	} {
		{{0, 2}, true},
		{{1, 3}, false},
		{{6, 7}, false},
		{{7, 9}, false},
		{{8, 10}, true},
	}

	for item in cases {
		payload: [64]u8
		at := ack_frame_put(payload[:], 0, [][2]u64{{14, 14}, item.run})
		held, ok := parse_frames(payload[:at], &c.model, int(Space.Application), refuse)
		testing.expect(t, ok)
		testing.expectf(t, early_ack_valid(c, held) == item.valid, "%v with the packets held", item.run)
		plain, pok := parse_frames(payload[:at])
		testing.expect(t, pok)
		testing.expectf(t, early_ack_valid(c, plain) == item.valid, "%v without", item.run)
	}
}

@(test)
early_stream_packets_carry_no_limits :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	h := Handshake {
		role          = .Client,
		have_zero_rtt = true,
	}
	secret: [32]u8
	secret[0] = 42
	keys, e := tls.quic_packet_keys_derive(secret, .Application)
	assert(e == nil)
	assert(
		packet_keys_set_aes(&h.zero_rtt, keys.key[:], keys.iv[:], keys.hp[:], keys.secret[:], false) ==
		.None,
	)
	h.zero_rtt.zero_rtt = true
	tls.quic_direction_keys_clear(&keys)
	assert(
		adopt_early(
			c,
			&h,
			{
				role = .Client,
				local_cid = []u8{1, 2, 3, 4, 5, 6, 7, 8},
				peer_cid = []u8{8, 7, 6, 5, 4, 3, 2, 1},
				max_datagram = 1200,
				limits = {
					max_data = 8192,
					max_stream_data = 8192,
					max_streams = 16,
					recv_max_data = 8192,
					recv_max_stream_data = 256,
					recv_max_streams = 16,
				},
			},
		) ==
		.None,
	)
	handshake_fail(&h)
	defer connection_destroy(c)
	testing.expect(t, early(c), "the client sends 0-RTT")

	body := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	n, we := write(c, 0, body[:], true)
	testing.expect(t, n == len(body) && we == .None)
	c.max_data_dirty = true
	tx := c.tx_used
	packet: [CONNECTION_MAX_DATAGRAM]u8
	sent, pe := early_pump(c, 1, packet[:])
	testing.expect(t, sent > 0 && pe == .None, "the stream went in 0-RTT")
	testing.expect(t, c.max_data_dirty, "MAX_DATA rode in a 0-RTT packet")
	testing.expect_value(t, c.tx_used - tx, 1)
}
