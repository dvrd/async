package conn

import "core:crypto/aes"
import "core:net"
import "core:testing"
import "shared:async/quic"
import "shared:async/tls"

@(private)
early_protocol_fixture :: proc() -> ^Connection {
	c := new(Connection)
	h := quic.Handshake {
		role          = .Server,
		have_zero_rtt = true,
	}
	secret: [32]u8
	secret[0] = 42
	keys, e := tls.quic_packet_keys_derive(secret, .Application)
	assert(e == nil)
	assert(
		quic.packet_keys_set_aes(&h.zero_rtt_read, keys.key[:], keys.iv[:], keys.hp[:], keys.secret[:], false) ==
		.None,
	)
	h.zero_rtt_read.zero_rtt = true
	h.zero_rtt_write = h.zero_rtt_read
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
	quic.handshake_fail(&h)
	return c
}

@(private)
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
	hn, _, he := quic.long_header_encode_v1(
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
	keys := &c.hs.zero_rtt_read
	nonce, ne := quic.packet_nonce(keys, pn)
	assert(ne == .None)
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, keys.key[:16])
	defer aes.reset_gcm(&ctx)
	aes.seal_gcm(&ctx, dst[hn:hn + len(plain)], dst[hn + len(plain):hn + len(plain) + 16], nonce[:], dst[:hn], plain)
	n := hn + len(plain) + 16
	if bad_tag {
		dst[n - 1] ~= 1
	}
	assert(quic.header_protection_apply(dst[:n], keys, .Zero_RTT) == .None)
	return n
}

@(test)
early_authenticated_frame_admission_and_reserved_bits :: proc(t: ^testing.T) {
	forbidden := [][]u8 {
		[]u8{2, 0, 0, 0, 0},
		[]u8{6, 0, 0},
		[]u8{7, 1, 9},
		[]u8{0x1e},
		[]u8{0x1b, 1, 2, 3, 4, 5, 6, 7, 8},
		nil,
	}
	for plain in forbidden {
		c := early_protocol_fixture()
		packet: [MAX_DATAGRAM]u8
		n := early_protocol_packet(c, packet[:], plain, 0)
		testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .Protocol)
		testing.expect_value(t, c.phase, .Failed)
		destroy(c)
		free(c)
	}
	c := early_protocol_fixture()
	defer {destroy(c); free(c)}
	packet: [MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], []u8{1}, 0, true, true)
	testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .Discarded)
	testing.expect(t, early(c) && c.phase != .Failed)
	n = early_protocol_packet(c, packet[:], []u8{1}, 0, true, false)
	testing.expect_value(t, ingest(c, 2, 0, packet[:n]), .Protocol)
	testing.expect_value(t, c.phase, .Failed)
}

@(test)
encode_close_writes_the_error_code :: proc(t: ^testing.T) {
	buf: [8]u8
	n, ok := encode_close(buf[:], 0, 0x7)
	testing.expect(t, ok)
	testing.expect_value(t, n, 4)
	want := [4]u8{0x1c, 0x07, 0x00, 0x00}
	testing.expect_value(t, [4]u8{buf[0], buf[1], buf[2], buf[3]}, want)
}

@(test)
early_padding_is_nonempty_and_not_ack_eliciting :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {destroy(c); free(c)}
	packet: [MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], []u8{0}, 0)
	testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .None)
	testing.expect(t, !c.model.ack_pending[2])
}

@(test)
early_owned_cid_retirement_and_challenge_defer_until_confirmation :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {destroy(c); free(c)}
	// NEW_CONNECTION_ID sequence1, RETIRE_CONNECTION_ID initial sequence0, challenge.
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
		0x19,
		0,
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
	packet: [MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], frames[:], 0, false, false, original[:])
	testing.expect_value(t, ingest_early_ecn(c, 1, peer, packet[:n], .Not_ECT, false), .None)
	testing.expect_value(t, c.early_state.control_n, 3)
	testing.expect(t, !c.migration.enabled)
	second := [?]u8{0x1a, 31, 32, 33, 34, 35, 36, 37, 38}
	n = early_protocol_packet(c, packet[:], second[:], 1)
	testing.expect_value(t, ingest_early_ecn(c, 1, peer, packet[:n], .Not_ECT, false), .None)
	packet = {}
	frames = {}
	owner := quic.Handshake {
		role                = .Server,
		have_one_rtt        = true,
		handshake_complete  = true,
		peer_authenticated  = true,
		handshake_discarded = true,
	}
	owner.one_rtt_write = c.hs.zero_rtt_read
	owner.one_rtt_write.zero_rtt = false
	owner.one_rtt_write.one_rtt = true
	local := c.local_cid
	remote := c.peer_cid
	testing.expect_value(
		t,
		confirm_early(c, &owner, {role = .Server, local_cid = local[:8], peer_cid = remote[:8]}, true, 2),
		.None,
	)
	testing.expect_value(t, c.early_state.control_n, 4)
	testing.expect_value(t, migration_enable(c, peer, 4), .None)
	testing.expect_value(t, c.early_state.control_n, 1)
	found := false
	retired := true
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
			retired = false
		}
	}
	testing.expect(t, found && retired)
	path := c.migration.paths[0]
	testing.expect(t, path.response_pending && path.validated && path.endpoint == peer)
	testing.expect_value(t, path.response, [8]u8{21, 22, 23, 24, 25, 26, 27, 28})
	testing.expect_value(t, c.migration.active, 0)
	// A second challenge remains owned until the first response has been sent.
	early_protocol_expect_response(t, c, peer, [8]u8{21, 22, 23, 24, 25, 26, 27, 28}, 3)
	early_tick(c, 4)
	testing.expect_value(t, c.early_state.control_n, 0)
	testing.expect_value(t, c.migration.paths[0].response, [8]u8{31, 32, 33, 34, 35, 36, 37, 38})
	testing.expect_value(t, c.migration.paths[0].endpoint, peer)
	early_protocol_expect_response(t, c, peer, [8]u8{31, 32, 33, 34, 35, 36, 37, 38}, 5)
}

@(test)
early_control_retention_is_bounded_before_effects :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {destroy(c); free(c)}
	packet: [MAX_DATAGRAM]u8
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
		packet: [MAX_DATAGRAM]u8
		n := early_protocol_packet(c, packet[:], frame, 0)
		testing.expect_value(t, ingest_early_ecn(c, 1, {net.IP4_Loopback, 4000}, packet[:n], .Not_ECT, false), .None)
		owner := quic.Handshake {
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
		endpoint := net.Endpoint{net.IP4_Loopback, 4000}
		if challenge {
			endpoint.port = 5000
		}
		e := migration_enable(c, endpoint, 4)
		// Retiring the containing packet's destination remains invalid. A replayed
		// challenge cannot cause a response on a newly admitted different endpoint.
		testing.expect_value(t, e, .Protocol)
		testing.expect(t, !c.migration.paths[0].response_pending)
		testing.expect_value(t, c.migration.paths[0].endpoint, endpoint)
		testing.expect_value(t, c.migration.active, 0)
		destroy(c)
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
		packet: [MAX_DATAGRAM]u8
		n := early_protocol_packet(c, packet[:], frame, 0)
		testing.expect_value(t, ingest(c, 1, 0, packet[:n]), .Protocol)
		testing.expect_value(t, c.early_state.control_n, 0)
		destroy(c)
		free(c)
	}
}

@(private)
early_protocol_expect_response :: proc(t: ^testing.T, c: ^Connection, peer: net.Endpoint, want: [8]u8, now: i64) {
	packet: [MAX_DATAGRAM]u8
	n: int
	to: net.Endpoint
	e: Error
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
		quic.header_protection_remove(packet[:n], &c.hs.one_rtt_write, .One_RTT, c.peer_cid_len),
		.None,
	)
	view, _, ve := quic.packet_decode_v1(packet[:n], c.peer_cid_len)
	testing.expect_value(t, ve, .None)
	fields, fe := quic.unprotected_fields_decode(view, packet[:n])
	testing.expect_value(t, fe, .None)
	hn := 1 + c.peer_cid_len + fields.packet_number_length
	plain: [MAX_DATAGRAM]u8
	pn, pe := quic.payload_open(plain[:], packet[:hn], packet[hn:n], &c.hs.one_rtt_write, u64(fields.packet_number))
	testing.expect_value(t, pe, .None)
	parsed, ok := parse_frames(plain[:pn])
	testing.expect(t, ok)
	testing.expect_value(t, parsed.path_n, 1)
	testing.expect(t, parsed.paths[0].response)
	testing.expect_value(t, parsed.paths[0].token, want)
	testing.expect(t, !c.migration.paths[0].response_pending)
	testing.expect(t, c.migration.enabled || !c.path_response_pending)
}

@(test)
early_zero_cid_challenges_respond_after_confirmation_without_migration :: proc(t: ^testing.T) {
	c := early_protocol_fixture()
	defer {destroy(c); free(c)}
	c.local_cid_len = 0
	c.peer_cid_len = 0
	c.model.local_cid_len = 0
	c.model.peer_cid_len = 0
	frames := []u8{0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0x1a, 11, 12, 13, 14, 15, 16, 17, 18}
	peer := net.Endpoint{net.IP4_Loopback, 4000}
	packet: [MAX_DATAGRAM]u8
	n := early_protocol_packet(c, packet[:], frames, 0)
	testing.expect_value(t, ingest_early_ecn(c, 1, peer, packet[:n], .Not_ECT, false), .None)
	testing.expect(t, !c.path_response_pending)
	testing.expect_value(t, c.early_state.control_n, 2)
	owner := quic.Handshake {
		role                = .Server,
		have_one_rtt        = true,
		handshake_complete  = true,
		peer_authenticated  = true,
		handshake_discarded = true,
	}
	owner.one_rtt_write = c.hs.zero_rtt_read
	owner.one_rtt_write.zero_rtt = false
	owner.one_rtt_write.one_rtt = true
	testing.expect_value(t, confirm_early(c, &owner, {role = .Server}, true, 2, peer), .None)
	early_protocol_expect_response(t, c, peer, [8]u8{1, 2, 3, 4, 5, 6, 7, 8}, 3)
	early_protocol_expect_response(t, c, peer, [8]u8{11, 12, 13, 14, 15, 16, 17, 18}, 4)
	testing.expect_value(t, c.early_state.control_n, 0)
	testing.expect(t, !c.migration.enabled)
}

@(private)
early_protocol_application_packet :: proc(c: ^Connection, dst, plain: []u8, pn: u64) -> int {
	hn, _, he := quic.short_header_encode_v1(
		dst,
		{destination_id = c.local_cid[:c.local_cid_len], packet_number = u32(pn), packet_number_length = 4},
	); assert(he == .None)
	n, e := quic.payload_seal(dst[hn:], dst[:hn], plain, &c.hs.one_rtt_read, pn)
	assert(e == .None)
	assert(quic.header_protection_apply(dst[:hn + n], &c.hs.one_rtt_read, .One_RTT, c.local_cid_len) == .None)
	return hn + n
}

@(test)
zero_cid_manager_supports_normal_application_and_nonzero_cid_retirement :: proc(t: ^testing.T) {
	for local_zero in ([]bool{false, true}) {
		c := early_protocol_fixture()
		if local_zero {
			c.local_cid_len = 0
			c.model.local_cid_len = 0
		} else {
			c.peer_cid_len = 0
			c.model.peer_cid_len = 0
		}
		owner := quic.Handshake {
			role                = .Server,
			have_one_rtt        = true,
			handshake_complete  = true,
			peer_authenticated  = true,
			handshake_discarded = true,
		}
		owner.one_rtt_write = c.hs.zero_rtt_read
		owner.one_rtt_write.zero_rtt = false
		owner.one_rtt_write.one_rtt = true
		owner.one_rtt_read = owner.one_rtt_write
		local := c.local_cid
		remote := c.peer_cid
		peer := net.Endpoint{net.IP4_Loopback, 4000}
		testing.expect_value(
			t,
			confirm_early(
				c,
				&owner,
				{role = .Server, local_cid = local[:c.local_cid_len], peer_cid = remote[:c.peer_cid_len]},
				true,
				2,
				peer,
			),
			.None,
		)
		testing.expect_value(t, migration_enable(c, peer, 4), .None)
		packet: [MAX_DATAGRAM]u8
		pn := u64(0)
		if local_zero {
			testing.expect_value(t, c.migration.local_next, u64(1))
			testing.expect(t, !c.migration.local[0].pending)
			n := early_protocol_application_packet(c, packet[:], []u8{1}, pn)
			testing.expect_value(t, ingest_from(c, 3, {net.IP4_Loopback, 5000}, packet[:n]), .Discarded)
			testing.expect_value(t, c.migration.active, 0)
		} else {
			// The peer can retire an ID only after an actual NEW_CONNECTION_ID emit.
			for _ in 0 ..< 3 {
				sent, se, ready := migration_control(c, 2, packet[:])
				assert(se == .None && ready && sent > 0)
			}
			n := early_protocol_application_packet(c, packet[:], []u8{0x19, 1}, pn)
			testing.expect_value(t, ingest_from(c, 3, peer, packet[:n]), .None)
			pn += 1
			found := false
			for entry in c.migration.local {
				if entry.used && entry.sequence == 1 {
					found = true
				}
			}
			testing.expect(t, !found)
			testing.expect_value(t, c.migration.local_next, u64(5))
			testing.expect_value(t, migrate(c, 4, {net.IP4_Loopback, 5000}), .Invalid)
		}
		n := early_protocol_application_packet(c, packet[:], []u8{0x0b, 0, 1, 42}, pn)
		testing.expect_value(t, ingest_from(c, 5, peer, packet[:n]), .None)
		pn += 1
		output: [4]u8
		rn, fin, re := read(c, 0, output[:])
		testing.expect_value(t, re, .None)
		testing.expect(t, rn == 1 && fin && output[0] == 42)
		invalid := []u8{0x19, 0}
		if !local_zero {
			invalid = []u8{0x18, 1, 0, 1, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		}
		n = early_protocol_application_packet(c, packet[:], invalid, pn)
		testing.expect_value(t, ingest_from(c, 6, peer, packet[:n]), .Protocol)
		destroy(c)
		free(c)
	}
}

@(private)
cid_fixture :: proc(c: ^Connection) {
	c.initialized = true
	c.phase = .Established
	c.local_cid_len = 8
	c.peer_cid_len = 8
	copy(c.local_cid[:], []u8{1, 2, 3, 4, 5, 6, 7, 8})
	copy(c.peer_cid[:], []u8{8, 7, 6, 5, 4, 3, 2, 1})
	assert(migration_enable(c, {net.IP4_Loopback, 1234}, 4) == .None)
}

@(test)
cid_retire_prior_rotates_and_rejects_conflicting_reuse :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		new_id_n = 1,
	}
	p.new_ids[0] = CID_Frame {
		sequence = 1,
		retire_prior_to = 1,
		id = []u8{9, 9, 9, 9, 9, 9, 9, 9},
		token = {0 = 1},
	}
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .None)
	testing.expect_value(t, c.migration.peer_sequence, 1)
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .None)
	p.new_ids[0].token[0] = 2
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .Protocol)
}

@(test)
cid_retirement_rejects_unissued_and_packet_destination :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		retire_id_n = 1,
	}
	p.retire_ids[0] = c.migration.local_next
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .Protocol)
	p.retire_ids[0] = 0
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .Protocol)
	current := c.migration.local[1].id
	testing.expect_value(t, apply_ids(&c, p, current[:8]), .None)
	testing.expect(t, !accepts_destination_id(&c, c.local_cid[:8]))
	count := 0
	for entry in c.migration.local {
		if entry.used {
			count += 1
		}
	}
	testing.expect_value(t, count, 4)
}

@(test)
cid_retirement_rejects_allocated_but_never_sent_sequence :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		retire_id_n = 1,
	}
	p.retire_ids[0] = 1
	testing.expect(t, c.migration.local[1].used && !c.migration.local[1].sent_once)
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .Protocol)
	testing.expect(t, c.migration.local[1].used)
}

@(test)
preferred_address_decline_retires_without_selection_and_remembers_duplicates :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	before := c.peer_cid
	id := [8]u8{9, 9, 9, 9, 9, 9, 9, 9}
	token := [16]u8 {
		0 = 19,
	}
	testing.expect_value(t, decline_preferred_address(&c, id[:], token[:]), .None)
	testing.expect_value(t, c.peer_cid, before)
	testing.expect_value(t, c.migration.peer_sequence, u64(0))
	testing.expect(t, c.migration.declined_preferred.used && peer_was_retired(&c, 1))
	testing.expect_value(t, peer_id_index(&c, 1), -1)
	for &retired in c.migration.retire {
		if retired.used && retired.sequence == 1 {
			retired.in_flight = true
			retired.pn = 5
		}
	}
	ack := Parsed {
		ack   = true,
		ack_n = 1,
	}
	ack.ack_ranges[0] = {5, 5}
	migration_ack(&c, ack)
	p := Parsed {
		new_id_n = 1,
	}
	p.new_ids[0] = {
		sequence = 1,
		id       = id[:],
		token    = token,
	}
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .None)
	testing.expect_value(t, peer_id_index(&c, 1), -1)
	queued := false
	for retired in c.migration.retire {
		if retired.used && retired.sequence == 1 {
			queued = true
		}
	}
	testing.expect(t, queued)
	p.new_ids[0].token[0] ~= 1
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .Protocol)
	testing.expect_value(t, c.peer_cid, before)
	testing.expect_value(t, decline_preferred_address(&c, id[:], token[:]), .None)
	id[0] ~= 1
	testing.expect_value(t, decline_preferred_address(&c, id[:], token[:]), .Protocol)
}

@(test)
retired_peer_history_merges_holes_and_never_forgets_a_retired_id :: proc(t: ^testing.T) {
	r: Retired_Peer_Ids
	for value in ([]u64{2, 4, 1, 0}) {testing.expect_value(t, retired_peer_record(&r, value), .None)}
	testing.expect_value(t, r.base, u64(3))
	testing.expect_value(t, r.n, 1)
	testing.expect_value(t, r.values[0], u64(4))
	testing.expect_value(t, retired_peer_record(&r, 3), .None)
	testing.expect_value(t, r.base, u64(5))
	testing.expect_value(t, r.n, 0)
	for i in 0 ..< CID_CONTROL_SLOTS {testing.expect_value(t, retired_peer_record(&r, u64(100 + i * 2)), .None)}
	before := r
	testing.expect_value(t, retired_peer_record(&r, 1000), .Capacity)
	testing.expect_value(t, r, before)
	retired_peer_advance(&r, 1000)
	testing.expect_value(t, r.base, u64(1000))
	testing.expect_value(t, r.n, 0)
}

@(test)
cid_limit_and_stale_new_ids_are_bounded :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		new_id_n = 1,
	}
	for seq in 1 ..< 4 {
		id := [8]u8 {
			0 = u8(seq),
		}
		p.new_ids[0] = CID_Frame {
			sequence = u64(seq),
			id = id[:],
			token = {0 = u8(seq)},
		}
		testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .None)
	}
	p.new_ids[0] = CID_Frame {
		sequence = 4,
		id = []u8{99},
		token = {0 = 99},
	}
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .Protocol)
	p.new_ids[0].retire_prior_to = 4
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .None)
	p.new_ids[0] = CID_Frame {
		sequence = 2,
		id = []u8{2},
		token = {0 = 2},
	}
	testing.expect_value(t, apply_ids(&c, p, c.local_cid[:8]), .None)
	testing.expect_value(t, c.migration.peer_sequence, 4)
}

// A NEW_CONNECTION_ID past active_connection_id_limit closes the connection
// with CONNECTION_ID_LIMIT_ERROR (0x09), not PROTOCOL_VIOLATION (RFC 9000
// section 5.1.1).
@(test)
cid_limit_violation_closes_with_connection_id_limit_error :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		new_id_n = 1,
	}
	for seq in 1 ..< 4 {
		id := [8]u8 {
			0 = u8(seq),
		}
		p.new_ids[0] = CID_Frame {
			sequence = u64(seq),
			id = id[:],
			token = {0 = u8(seq)},
		}
		testing.expect_value(t, migration_receive(&c, 10, 1, .One_RTT, u64(seq), p, c.local_cid[:8]), Error.None)
	}
	p.new_ids[0] = CID_Frame {
		sequence = 4,
		id = []u8{99},
		token = {0 = 99},
	}
	testing.expect_value(t, migration_receive(&c, 10, 1, .One_RTT, 4, p, c.local_cid[:8]), Error.Protocol)
	testing.expect_value(t, c.phase, Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0x9))
}

// A stream of the peer past the advertised MAX_STREAMS closes the connection
// with STREAM_LIMIT_ERROR (0x04), not FLOW_CONTROL_ERROR (RFC 9000 section
// 4.6), whether it comes as STREAM or RESET_STREAM.
@(test)
stream_limit_violation_closes_with_stream_limit_error :: proc(t: ^testing.T) {
	for reset in ([2]bool{false, true}) {
		c: Connection
		cid_fixture(&c)
		c.recv_streams = {2, 2}
		// The fixture is a client: the server's bidirectional streams are 1, 5,
		// 9, ...; 9 is the third, past the limit of two.
		p: Parsed
		if reset {
			p.reset_n = 1
			p.resets[0] = {id = 9}
		} else {
			p.stream_n = 1
			p.streams[0] = {id = 9, data = []u8{1}}
		}
		testing.expect(t, stream_limit_exceeded(&c, p))
		testing.expect_value(t, apply_parsed(&c, .One_RTT, p), Error.Flow_Control)
		testing.expect_value(t, c.phase, Phase.Failed)
		testing.expect_value(t, c.fail_code, u64(0x4))
	}
	c: Connection
	cid_fixture(&c)
	c.recv_streams = {2, 2}
	p: Parsed
	p.stream_n = 1
	p.streams[0] = {id = 5, data = []u8{1}}
	testing.expect(t, !stream_limit_exceeded(&c, p), "the second stream is within the limit")
	// STOP_SENDING and MAX_STREAM_DATA name this endpoint's sending side: on
	// a unidirectional stream of the peer they are a state error, not a limit.
	q: Parsed
	q.stop_n = 1
	q.stops[0] = {id = 11}
	q.credit_n = 1
	q.credits[0] = {id = 11, value = 10}
	testing.expect(t, !stream_limit_exceeded(&c, q), "a peer unidirectional stream past the limit in STOP_SENDING")
	q.stops[0] = {id = 9}
	testing.expect(t, stream_limit_exceeded(&c, q), "a peer bidirectional stream past the limit in STOP_SENDING")
}

@(test)
path_response_validates_sent_challenge_origin_on_any_arrival_path :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	m := &c.migration
	m.paths[1] = {
		used = true,
		endpoint = {net.IP4_Loopback, 2345},
		activate = true,
		challenge_pending = true,
		challenge = {0 = 4, 1 = 5},
		attempts = 1,
		expires_at = 100,
	}
	m.paths[2] = {
		used = true,
		endpoint = {net.IP4_Loopback, 3456},
		challenge_pending = true,
		challenge = {0 = 6},
		expires_at = 100,
	}
	m.paths[3] = {
		used = true,
		endpoint = {net.IP4_Loopback, 4567},
		activate = true,
		challenge_pending = true,
		challenge = {0 = 7},
		attempts = 1,
		expires_at = 5,
	}
	p := Parsed {
		path_n = 1,
	}
	p.paths[0] = {
		response = true,
		token = {0 = 4, 1 = 6},
	}
	testing.expect_value(t, migration_receive(&c, 10, 3, .One_RTT, 1, p, c.local_cid[:8]), .None)
	testing.expect_value(t, m.active, 0)
	testing.expect(t, !m.paths[1].validated && !m.paths[2].validated)
	p.paths[0].token = {
		0 = 6,
	}
	_ = migration_receive(&c, 10, 3, .One_RTT, 2, p, c.local_cid[:8])
	testing.expect(t, !m.paths[2].validated)
	p.paths[0].token = {
		0 = 7,
	}
	_ = migration_receive(&c, 10, 3, .One_RTT, 3, p, c.local_cid[:8])
	testing.expect(t, !m.paths[3].validated)
	p.paths[0].token = {
		0 = 4,
		1 = 5,
	}
	testing.expect_value(t, migration_receive(&c, 10, 3, .One_RTT, 4, p, c.local_cid[:8]), .None)
	testing.expect_value(t, m.active, 1)
	testing.expect(t, m.paths[1].validated && !m.paths[1].challenge_pending)
	testing.expect(t, !m.paths[2].validated)
	testing.expect_value(t, m.paths[1].endpoint.port, 2345)
	// A replay of the consumed token cannot validate its new arrival path.
	_ = migration_receive(&c, 11, 3, .One_RTT, 5, p, c.local_cid[:8])
	testing.expect(t, !m.paths[2].validated)
	// A small initial probe validates only its origin address; a fresh expanded
	// challenge is still necessary before promotion/MTU admission.
	m.paths[3].expires_at = 100
	m.paths[3].small_challenge = true
	p.paths[0].token = {
		0 = 7,
	}
	_ = migration_receive(&c, 12, 3, .One_RTT, 6, p, c.local_cid[:8])
	testing.expect(t, m.paths[3].validated && m.paths[3].challenge_pending && !m.paths[3].small_challenge)
	testing.expect_value(t, m.paths[3].attempts, 0)
	testing.expect_value(t, m.active, 1)
}

@(test)
path_frames_parse_all_nonces_and_reject_invalid_ids :: proc(t: ^testing.T) {
	frame := [18]u8{0x1a, 1, 2, 3, 4, 5, 6, 7, 8, 0x1b, 8, 7, 6, 5, 4, 3, 2, 1}
	p, ok := parse_frames(frame[:])
	testing.expect(t, ok)
	testing.expect_value(t, p.path_n, 2)
	testing.expect(t, !p.paths[0].response && p.paths[1].response)
	_, ok = parse_frames([]u8{0x18, 0, 1, 1, 9})
	testing.expect(t, !ok)
	_, ok = parse_frames([]u8{0x18, 0, 0, 0})
	testing.expect(t, !ok)
}

@(test)
parse_accepts_two_crypto_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	ok: bool
	frame[at] = 0x06
	at += 1
	at, _ = put_varint(frame[:], at, 0)
	at, _ = put_varint(frame[:], at, 5)
	copy(frame[at:], []u8{1, 2, 3, 4, 5})
	at += 5
	frame[at] = 0x06
	at += 1
	at, _ = put_varint(frame[:], at, 5)
	at, _ = put_varint(frame[:], at, 3)
	copy(frame[at:], []u8{6, 7, 8})
	at += 3
	p: Parsed
	p, ok = parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.crypto_n, 2)
}

@(test)
parse_accepts_two_reset_stream_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for id in ([2]u64{0, 4}) {
		frame[at] = 0x04
		at += 1
		at, _ = put_varint(frame[:], at, id)
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.reset_n, 2)
}

@(test)
parse_accepts_two_stop_sending_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for id in ([2]u64{0, 4}) {
		frame[at] = 0x05
		at += 1
		at, _ = put_varint(frame[:], at, id)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.stop_n, 2)
}

@(test)
parse_accepts_two_max_data_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for value in ([2]u64{1000, 2000}) {
		frame[at] = 0x10
		at += 1
		at, _ = put_varint(frame[:], at, value)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.max_data_v, 2000)
}

@(test)
parse_accepts_two_ack_frames :: proc(t: ^testing.T) {
	frame: [32]u8
	at := 0
	for _ in 0 ..< 2 {
		frame[at] = 0x02
		at += 1
		at, _ = put_varint(frame[:], at, 10)
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.ack_largest, 10)
}

@(test)
parse_accepts_an_ack_with_70_ranges :: proc(t: ^testing.T) {
	frame: [256]u8
	at := 0
	frame[at] = 0x02
	at += 1
	at, _ = put_varint(frame[:], at, 1000)
	at, _ = put_varint(frame[:], at, 0)
	at, _ = put_varint(frame[:], at, 70)
	at, _ = put_varint(frame[:], at, 0)
	for _ in 0 ..< 70 {
		at, _ = put_varint(frame[:], at, 0)
		at, _ = put_varint(frame[:], at, 0)
	}
	p, ok := parse_frames(frame[:at])
	testing.expect(t, ok)
	testing.expect_value(t, p.ack_n, 65)
	testing.expect_value(t, p.ack_largest, 1000)
}

@(test)
max_stream_data_for_unopened_local_stream_is_an_error :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		credit_n        = 1,
		max_stream_data = true,
	}
	p.credits[0] = {
		id    = 0,
		value = 100,
	}
	testing.expect_value(t, apply_parsed(&c, .One_RTT, p), Error.Protocol)
	testing.expect_value(t, c.reason, "MAX_STREAM_DATA for unopened stream")
}

@(test)
path_candidate_budget_expiry_and_active_path_survive_exhaustion :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	for i in 1 ..< PATH_SLOTS {
		c.migration.paths[i] = Path {
			used              = true,
			endpoint          = {net.IP4_Loopback, 2000 + i},
			challenge_pending = true,
			expires_at        = 10,
		}
	}
	testing.expect_value(t, candidate_slot(&c), -1)
	buf: [MAX_DATAGRAM]u8
	_, _, _ = pump_to(&c, 11, buf[:])
	testing.expect(t, candidate_slot(&c) > 0)
	testing.expect_value(t, active_endpoint(&c).port, 1234)
}

@(test)
post_handshake_owned_reorder_overlap_and_consumption :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.initialized = true
	input := [?]u8{4, 0, 0, 3, 1, 2, 3}
	testing.expect_value(
		t,
		post_handshake_received(c, 3, input[3:]),
		.None,
	)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	testing.expect_value(
		t,
		post_handshake_received(c, 0, input[:4]),
		.None,
	)
	testing.expect_value(t, string(peek_post_handshake(c)), string(input[:]))
	input[0] = 99
	testing.expect_value(t, peek_post_handshake(c)[0], u8(4))
	bad := [?]u8{8, 9}
	testing.expect_value(
		t,
		post_handshake_received(c, 4, bad[:]),
		.Protocol,
	)
	testing.expect_value(t, peek_post_handshake(c)[4], u8(1))
	testing.expect_value(t, consume_post_handshake(c, 7), .None)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	testing.expect_value(t, post_handshake_received(c, 0, input[:]), .None)
	testing.expect_value(t, len(peek_post_handshake(c)), 0)
	testing.expect_value(t, post_handshake_received(c, 7, bad[:]), .None)
	testing.expect_value(t, string(peek_post_handshake(c)), string(bad[:]))
	testing.expect_value(
		t,
		post_handshake_received(c, 7 + POST_HANDSHAKE_CAP, bad[:]),
		.Capacity,
	)
	post_handshake_clear(c)
	testing.expect_value(t, c.post_handshake, Post_Handshake_State{})
}

@(test)
post_handshake_owned_ack_retirement_and_replay_window :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.initialized = true
	bytes := [?]u8{1, 2, 3, 4, 5, 6}
	testing.expect_value(t, queue_post_handshake(c, bytes[:]), .None)
	bytes[0] = 99
	testing.expect_value(t, c.post_handshake.send[0], u8(1))
	c.post_handshake.send_off = 6
	c.post_handshake.packets[0] = {
		active = true,
		pn     = 7,
		offset = 0,
		n      = 3,
	}
	c.post_handshake.packets[1] = {
		active = true,
		pn     = 8,
		offset = 3,
		n      = 3,
	}
	ack := Parsed {
		ack   = true,
		ack_n = 1,
	}
	ack.ack_ranges[0] = {8, 8}
	post_handshake_ack(c, ack)
	testing.expect_value(t, c.post_handshake.send_n, 6)
	post_handshake_rewind(c)
	testing.expect_value(t, c.post_handshake.send_off, 0)
	ack.ack_ranges[0] = {7, 7}
	post_handshake_ack(c, ack)
	testing.expect_value(t, c.post_handshake.send_n, 0)
	testing.expect_value(t, c.post_handshake.send_base, u64(6))
	testing.expect_value(t, queue_post_handshake(c, bytes[:]), .None)
	testing.expect_value(t, c.post_handshake.send_n, 6)
	old := c.post_handshake
	oversized: [POST_HANDSHAKE_CAP]u8
	testing.expect_value(t, queue_post_handshake(c, oversized[:]), .Capacity)
	testing.expect_value(t, c.post_handshake, old)
	post_handshake_clear(c)
	testing.expect_value(t, c.post_handshake, Post_Handshake_State{})
}

@(test)
stream_pool_blocks_follow_buffered_bytes :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	windows := Stream_Windows {
		send      = 4096,
		recv      = 4096,
		send_pool = 4096,
		recv_pool = 4096,
		allocator = context.allocator,
	}
	testing.expect_value(t, pool_setup(c, windows, 1 << 20), Error.None)
	defer pool_release(c)
	p := &c.streams
	testing.expect(t, p.heap && p.quota[.Recv] == 5 && p.slots[.Recv] == 5)

	// Out-of-order bytes take only the blocks they touch, at any base offset.
	a := &c.bufs[3]
	a.used = true
	a.recv_base = 900
	testing.expect_value(t, win_missing(c, a, .Recv, 1000, 3000), 3)
	testing.expect(t, win_reserve(c, a, .Recv, 1000, 3000) && p.held[.Recv] == 3)
	data: [2000]u8
	for &v, i in data {v = u8(i * 7)}
	win_write(c, a, .Recv, 1000, data[:])
	testing.expect_value(t, win_set(c, a, .Recv, PRESENT, 1000, 2000, true), 2000)
	testing.expect_value(t, win_set(c, a, .Recv, PRESENT, 1000, 2000, true), 0)
	testing.expect_value(t, win_run(c, a, .Recv, PRESENT, 900, 4096, false), 100)
	testing.expect_value(t, win_run(c, a, .Recv, PRESENT, 1000, 3996, true), 2000)
	testing.expect(t, win_bit(c, a, .Recv, PRESENT, 2999) && !win_bit(c, a, .Recv, PRESENT, 3000))
	got: [2000]u8
	win_read(c, a, .Recv, 1000, got[:])
	testing.expect(t, got == data)

	// Moving the base returns whole blocks; the survivors keep their bytes.
	win_advance(c, a, .Recv, 2100)
	a.recv_base = 2100
	testing.expect_value(t, p.held[.Recv], 1)
	win_read(c, a, .Recv, 2100, got[:900])
	testing.expect(t, got[0] == data[1100] && got[899] == data[1999])
	// The window reaches base + 4096 and wraps around the ring.
	testing.expect(t, win_reserve(c, a, .Recv, 2100, 2100 + 4096) && p.held[.Recv] == 5)
	testing.expect_value(t, win_missing(c, a, .Recv, 2100, 2100 + 4096), 0)

	// The pool is shared: a second record finds it empty until the first lets go.
	b := &c.bufs[4]
	b.used = true
	testing.expect_value(t, win_missing(c, b, .Recv, 0, 10), 1)
	testing.expect(t, !win_reserve(c, b, .Recv, 0, 10) && pool_room(c, .Recv) == 0)
	// Receive blocks do not come out of the send quota.
	testing.expect(t, win_reserve(c, b, .Send, 0, 10) && p.held[.Send] == 1)
	win_clear(c, a, .Recv)
	testing.expect(t, p.held[.Recv] == 0 && win_reserve(c, b, .Recv, 0, 10))
	// A returned block comes back zeroed, bitmaps included.
	testing.expect(t, !win_bit(c, b, .Recv, PRESENT, 5))
	win_read(c, b, .Recv, 0, got[:10])
	for v in got[:10] {testing.expect_value(t, v, u8(0))}
}

@(test)
stream_pool_acknowledgment_and_retry_bits_stay_disjoint :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	pool_inline(c)
	p := &c.streams
	testing.expect(t, !p.heap && p.window[.Send] == STREAM_BYTES && p.quota[.Send] == STREAMS * INLINE_SLOTS)
	b := &c.bufs[0]
	b.used = true
	b.send_base = 1000
	b.n = 256
	testing.expect(t, win_reserve(c, b, .Send, 1000, 1256))
	win_retry(c, b, 1100, 50)
	testing.expect(t, b.retry_pending)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, false), 100)
	// Acknowledging clears the retry mark, and an acknowledged byte is not marked again.
	testing.expect_value(t, win_ack(c, b, 1090, 30), 30)
	testing.expect_value(t, win_ack(c, b, 1090, 40), 10)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, false), 130)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1130, 126, true), 20)
	win_retry(c, b, 1000, 256)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1000, 256, true), 90)
	testing.expect_value(t, win_run(c, b, .Send, .Retry, 1090, 166, false), 40)
	// Compaction releases the acknowledged prefix and an idle stream holds nothing.
	testing.expect_value(t, win_ack(c, b, 1000, 256), 216)
	compact_send(c, b)
	testing.expect(t, b.n == 0 && b.send_base == 1256 && p.held[.Send] == 0)
	// Every record can hold a full default window in both directions at once.
	for &r in c.bufs {
		r = {
			used      = true,
			send_base = 77,
			recv_base = 131,
		}
		testing.expect(t, win_reserve(c, &r, .Send, 77, 77 + STREAM_BYTES))
		testing.expect(t, win_reserve(c, &r, .Recv, 131, 131 + STREAM_BYTES))
	}
	pool_reset(c)
	testing.expect(t, p.held[.Send] == 0 && p.held[.Recv] == 0)
}

@(test)
close_frame_keeps_the_error_code :: proc(t: ^testing.T) {
	// Application close, H3_NO_ERROR (0x100), no reason.
	parsed, ok := parse_frames([]u8{0x1d, 0x41, 0x00, 0x00})
	testing.expect(t, ok)
	testing.expect(t, parsed.close && parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(0x100))
	// Transport close: error 7, frame type 0, no reason. encode_close writes this.
	parsed, ok = parse_frames([]u8{0x1c, 0x07, 0x00, 0x00})
	testing.expect(t, ok)
	testing.expect(t, parsed.close && !parsed.close_application)
	testing.expect_value(t, parsed.close_error, u64(7))
}

// Bytes already in the receive window, as receive_stream left them. The
// harness has no stream slot: a close drops those, and release then fails.
@(private)
stage_closed_recv :: proc(c: ^Connection, payload: []u8) -> ^Buf {
	pool_inline(c)
	c.initialized = true
	buf := &c.bufs[0]
	buf.used = true
	buf.id = 4
	buf.recv_base = 0
	assert(win_reserve(c, buf, .Recv, 0, u64(len(payload))))
	win_write(c, buf, .Recv, 0, payload)
	assert(win_set(c, buf, .Recv, PRESENT, 0, len(payload), true) == len(payload))
	buf.recv_n = len(payload)
	buf.recv_held = len(payload)
	buf.recv_fin = true
	buf.recv_final = u64(len(payload))
	return buf
}

@(test)
read_delivers_buffered_bytes_after_close :: proc(t: ^testing.T) {
	payload := [?]u8{1, 2, 3, 4, 5}

	// A live connection still reports the accounting failure and keeps the bytes.
	open := new(Connection)
	defer free(open)
	staged := stage_closed_recv(open, payload[:])
	open.phase = .Established
	testing.expect(t, recv_pending(open, 4))
	code, application, closed := peer_close(open)
	testing.expect(t, !closed && code == 0 && !application)
	got: [8]u8
	n, fin, e := read(open, 4, got[:])
	testing.expect_value(t, e, Error.Protocol)
	testing.expect_value(t, n, 0)
	testing.expect(t, !fin)
	testing.expect_value(t, staged.recv_n, len(payload))
	testing.expect(t, !staged.credit_dirty && staged.recv_credit == 0)
	testing.expect(t, recv_pending(open, 4))

	// After the peer's close the same bytes are delivered, with no window update.
	shut := new(Connection)
	defer free(shut)
	staged = stage_closed_recv(shut, payload[:])
	shut.phase = .Draining
	shut.model.closed = true
	shut.peer_closed = true
	shut.peer_close_application = true
	shut.peer_close_error = 0x100
	code, application, closed = peer_close(shut)
	testing.expect(t, closed && application && code == 0x100)
	n, fin, e = read(shut, 4, got[:])
	testing.expect_value(t, e, Error.None)
	testing.expect_value(t, n, len(payload))
	testing.expect(t, fin)
	testing.expect(t, [5]u8{got[0], got[1], got[2], got[3], got[4]} == payload)
	testing.expect(t, !staged.credit_dirty && staged.recv_credit == 0)
	testing.expect_value(t, staged.recv_n, 0)
	testing.expect(t, !recv_pending(shut, 4))
}
