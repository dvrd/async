package quic

import "core:net"
import "core:testing"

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
		packet: [CONNECTION_MAX_DATAGRAM]u8
		pn := u64(0)
		if local_zero {
			testing.expect_value(t, c.migration.local_next, u64(1))
			testing.expect(t, !c.migration.local[0].pending)
			n := early_protocol_application_packet(c, packet[:], []u8{1}, pn)
			testing.expect_value(t, ingest_from(c, 3, {net.IP4_Loopback, 5000}, packet[:n]), .Discarded)
			testing.expect_value(t, c.migration.active, 0)
		} else {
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
		connection_destroy(c)
		free(c)
	}
}

@(test)
two_path_challenges_on_one_path_are_both_queued :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	cid_fixture(c)
	c.migration.enabled = true
	c.migration.paths[0].used = true
	c.migration.paths[0].endpoint = net.Endpoint{net.IP4_Loopback, 9}
	first := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	second := [8]u8{8, 7, 6, 5, 4, 3, 2, 1}
	third := [8]u8{9, 9, 9, 9, 9, 9, 9, 9}
	p := Parsed{path_n = 3}
	p.paths[0] = Path_Frame{token = first}
	p.paths[1] = Path_Frame{token = second}
	p.paths[2] = Path_Frame{response = true, token = third}
	testing.expect_value(t, migration_receive(c, 0, 1, .One_RTT, 0, &p, nil), Connection_Error.None)
	testing.expect_value(t, c.path_responses.n, 2)
	testing.expect_value(t, c.path_responses.items[0], Path_Response{token = first})
	testing.expect_value(t, c.path_responses.items[1], Path_Response{token = second})
}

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
only_a_frame_that_does_not_probe_moves_the_connection :: proc(t: ^testing.T) {
	Row :: struct {
		frame: []u8,
		moves: bool,
	}

	for row in ([]Row {
		{{0x1a, 1, 2, 3, 4, 5, 6, 7, 8}, false},
		{{0x01}, true},
		{{0x14, 9}, true},
		{{0x15, 4, 9}, true},
		{{0x16, 9}, true},
	}) {
		c := new(Connection)
		defer free(c)
		cid_fixture(c)
		c.role = .Server
		p, ok := frames_parsed(row.frame)
		testing.expect(t, ok)
		testing.expect_value(t, migration_receive(c, 0, 2, .One_RTT, 7, &p, c.local_cid[:8]), Connection_Error.None)
		path := c.migration.paths[1]
		testing.expect(t, path.used && path.challenge_pending)
		testing.expectf(t, path.activate == row.moves, "%x: activate %v", row.frame, path.activate)
	}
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
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .None)
	testing.expect_value(t, c.migration.peer_sequence, 1)
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .None)
	p.new_ids[0].token[0] = 2
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .Protocol)
}

@(test)
cid_retirement_rejects_unissued_and_packet_destination :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	p := Parsed {
		retire_id_n = 1,
	}
	p.retire_ids[0] = c.migration.local_next
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .Protocol)
	p.retire_ids[0] = 0
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .Protocol)
	current := c.migration.local[1].id
	testing.expect_value(t, apply_ids(&c, &p, current[:8]), .None)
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
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .Protocol)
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
	testing.expect(t, c.migration.declined_preferred.used && peer_was_retired(c.migration.retired_peer, 1))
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
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .None)
	testing.expect_value(t, peer_id_index(&c, 1), -1)
	queued := false
	for retired in c.migration.retire {
		if retired.used && retired.sequence == 1 {
			queued = true
		}
	}
	testing.expect(t, queued)
	p.new_ids[0].token[0] ~= 1
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .Protocol)
	testing.expect_value(t, c.peer_cid, before)
	testing.expect_value(t, decline_preferred_address(&c, id[:], token[:]), .None)
	id[0] ~= 1
	testing.expect_value(t, decline_preferred_address(&c, id[:], token[:]), .Protocol)
}

@(test)
retired_peer_history_merges_holes_and_never_forgets_a_retired_id :: proc(t: ^testing.T) {
	r: Retired_Peer_Ids
	retired :: proc(r: Retired_Peer_Ids) -> (set: bit_set[0 ..< 128]) {
		for sequence in 0 ..< 128 {
			if peer_was_retired(r, u64(sequence)) do set += {sequence}
		}

		return
	}

	for value in ([]u64{2, 4, 1, 0}) do retired_peer_record(&r, value)
	testing.expect_value(t, r.base, 3)
	testing.expect_value(t, retired(r), bit_set[0 ..< 128]{0, 1, 2, 4})
	retired_peer_record(&r, 1)
	retired_peer_record(&r, 3)
	testing.expect_value(t, r, Retired_Peer_Ids{base = 5})
	last := 5 + RETIRED_PEER_WINDOW - 1
	retired_peer_record(&r, u64(last))
	testing.expect_value(t, retired(r), bit_set[0 ..< 128]{0, 1, 2, 3, 4, last})
	testing.expect(t, !peer_was_retired(r, u64(last + 1)) && !peer_was_retired(r, max(u64)))
	retired_peer_advance(&r, 4)
	testing.expect_value(t, r.base, 5)
	retired_peer_advance(&r, u64(last - 1))
	testing.expect_value(t, retired(r), retired({base = u64(last - 1)}) + {last})
	retired_peer_advance(&r, u64(last))
	testing.expect_value(t, r, Retired_Peer_Ids{base = u64(last + 1)})
	retired_peer_record(&r, u64(last + 3))
	retired_peer_advance(&r, 1000)
	testing.expect_value(t, r, Retired_Peer_Ids{base = 1000})
}

@(test)
cid_numbered_past_what_a_peer_can_have_issued_is_refused :: proc(t: ^testing.T) {
	for past in 0 ..= 1 {
		c: Connection
		cid_fixture(&c)
		retired_peer_advance(&c.migration.retired_peer, 7)
		p := Parsed { new_id_n = 1 }
		p.new_ids[0] = CID_Frame {
			sequence = u64(7 + RETIRED_PEER_WINDOW - 1 + past),
			id       = []u8{9, 9, 9, 9},
			token    = {0 = 9},
		}
		e := migration_receive(&c, 10, 1, .One_RTT, 1, &p, c.local_cid[:8])
		testing.expect_value(t, e, Connection_Error.None if past == 0 else Connection_Error.Protocol)
		testing.expect_value(t, c.fail_code, u64(0) if past == 0 else u64(0x9))
	}
}

@(test)
path_answers_stay_with_their_path :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)

	for i in 1 ..< PATH_SLOTS {
		c.migration.paths[i] = Path {
			used       = true,
			validated  = true,
			endpoint   = {net.IP4_Loopback, 2000 + i},
			expires_at = 10,
		}
	}

	for path, i in ([?]int{2, 1, 2, 3, 2}) {
		p := Parsed { path_n = 1 }
		p.paths[0] = Path_Frame{token = {0 = u8(i + 1)}}
		testing.expect_value(t, migration_receive(&c, 5, u32(path + 1), .One_RTT, u64(i), &p, c.local_cid[:8]), Connection_Error.None)
	}

	testing.expect_value(t, c.path_responses.n, 5)
	testing.expect_value(t, candidate_slot(&c), -1)
	path_response_drop(&c.path_responses, path_response_owed(&c.path_responses, 1))
	testing.expect_value(t, path_response_owed(&c.path_responses, 1), -1)
	testing.expect_value(t, candidate_slot(&c), 1)
	c.migration.paths[2].challenge_pending = true
	buf: [CONNECTION_MAX_DATAGRAM]u8
	_, _, _ = pump_to(&c, 11, buf[:])
	testing.expect(t, !c.migration.paths[2].used)
	testing.expect_value(t, c.path_responses.n, 1)
	testing.expect_value(t, c.path_responses.items[0], Path_Response{token = {0 = 4}, path = 3})
	testing.expect_value(t, c.path_responses.items[1], Path_Response{})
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
		testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .None)
	}
	p.new_ids[0] = CID_Frame {
		sequence = 4,
		id = []u8{99},
		token = {0 = 99},
	}
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .Protocol)
	p.new_ids[0].retire_prior_to = 4
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .None)
	p.new_ids[0] = CID_Frame {
		sequence = 2,
		id = []u8{2},
		token = {0 = 2},
	}
	testing.expect_value(t, apply_ids(&c, &p, c.local_cid[:8]), .None)
	testing.expect_value(t, c.migration.peer_sequence, 4)
}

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
		testing.expect_value(t, migration_receive(&c, 10, 1, .One_RTT, u64(seq), &p, c.local_cid[:8]), Connection_Error.None)
	}
	p.new_ids[0] = CID_Frame {
		sequence = 4,
		id = []u8{99},
		token = {0 = 99},
	}
	testing.expect_value(t, migration_receive(&c, 10, 1, .One_RTT, 4, &p, c.local_cid[:8]), Connection_Error.Protocol)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0x9))
}

@(test)
retirement_queue_overflow_closes_with_connection_id_limit_error :: proc(t: ^testing.T) {
	c: Connection
	cid_fixture(&c)
	for &entry, i in c.migration.retire {
		entry = {used = true, sequence = u64(100 + i)}
	}
	p := Parsed {
		new_id_n = 1,
	}
	p.new_ids[0] = CID_Frame {
		sequence = 1,
		retire_prior_to = 1,
		id = []u8{9, 9, 9, 9, 9, 9, 9, 9},
		token = {0 = 1},
	}
	testing.expect_value(t, migration_receive(&c, 10, 1, .One_RTT, 1, &p, c.local_cid[:8]), Connection_Error.Protocol)
	testing.expect_value(t, c.phase, Connection_Phase.Failed)
	testing.expect_value(t, c.fail_code, u64(0x9))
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
	testing.expect_value(t, migration_receive(&c, 10, 3, .One_RTT, 1, &p, c.local_cid[:8]), .None)
	testing.expect_value(t, m.active, 0)
	testing.expect(t, !m.paths[1].validated && !m.paths[2].validated)
	p.paths[0].token = {
		0 = 6,
	}
	_ = migration_receive(&c, 10, 3, .One_RTT, 2, &p, c.local_cid[:8])
	testing.expect(t, !m.paths[2].validated)
	p.paths[0].token = {
		0 = 7,
	}
	_ = migration_receive(&c, 10, 3, .One_RTT, 3, &p, c.local_cid[:8])
	testing.expect(t, !m.paths[3].validated)
	p.paths[0].token = {
		0 = 4,
		1 = 5,
	}
	testing.expect_value(t, migration_receive(&c, 10, 3, .One_RTT, 4, &p, c.local_cid[:8]), .None)
	testing.expect_value(t, m.active, 1)
	testing.expect(t, m.paths[1].validated && !m.paths[1].challenge_pending)
	testing.expect(t, !m.paths[2].validated)
	testing.expect_value(t, m.paths[1].endpoint.port, 2345)
	_ = migration_receive(&c, 11, 3, .One_RTT, 5, &p, c.local_cid[:8])
	testing.expect(t, !m.paths[2].validated)
	m.paths[3].expires_at = 100
	m.paths[3].small_challenge = true
	p.paths[0].token = {
		0 = 7,
	}
	_ = migration_receive(&c, 12, 3, .One_RTT, 6, &p, c.local_cid[:8])
	testing.expect(t, m.paths[3].validated && m.paths[3].challenge_pending && !m.paths[3].small_challenge)
	testing.expect_value(t, m.paths[3].attempts, u8(0))
	testing.expect_value(t, m.active, 1)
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
	buf: [CONNECTION_MAX_DATAGRAM]u8
	_, _, _ = pump_to(&c, 11, buf[:])
	testing.expect(t, candidate_slot(&c) > 0)
	testing.expect_value(t, active_endpoint(&c).port, 1234)
}

reset_token_cid_fixture :: proc(c: ^Connection) {
	c.initialized = true
	c.phase = .Established
	c.role = .Client
	c.seen_done = true
	c.local_cid_len = 8
	c.peer_cid_len = 8
	copy(c.local_cid[:], []u8{1, 2, 3, 4, 5, 6, 7, 8})
	copy(c.peer_cid[:], []u8{8, 7, 6, 5, 4, 3, 2, 1})
	handshake_token := [16]u8 {
		0 = 0xa0,
	}
	assert(migration_enable(c, {net.IP4_Loopback, 1234}, 4, false, nil, handshake_token[:]) == .None)
	p := Parsed {
		new_id_n = 2,
	}
	p.new_ids[0] = CID_Frame {
		sequence = 1,
		id = []u8{9, 9, 9, 9, 9, 9, 9, 1},
		token = {0 = 0xa1},
	}
	p.new_ids[1] = CID_Frame {
		sequence = 2,
		id = []u8{9, 9, 9, 9, 9, 9, 9, 2},
		token = {0 = 0xa2},
	}
	assert(apply_ids(c, &p, c.local_cid[:8]) == .None)
}

reset_token_firsts :: proc(c: ^Connection) -> (firsts: [CID_SLOTS]u8, n: int) {
	tokens: [CID_SLOTS][16]u8
	n = peer_reset_tokens(c, tokens[:])
	for i in 0 ..< n {
		firsts[i] = tokens[i][0]
	}
	return
}

reset_token_listed :: proc(firsts: [CID_SLOTS]u8, n: int, first: u8) -> bool {
	for i in 0 ..< n {
		if firsts[i] == first {
			return true
		}
	}
	return false
}

@(test)
reset_tokens_cover_only_peer_ids_in_use :: proc(t: ^testing.T) {
	c: Connection
	reset_token_cid_fixture(&c)
	firsts, n := reset_token_firsts(&c)
	testing.expect_value(t, n, 1)
	testing.expect(t, reset_token_listed(firsts, n, 0xa0), "the active ID's token is checked")
	testing.expect(t, !reset_token_listed(firsts, n, 0xa1), "an unused ID's token is checked")
	testing.expect(t, !reset_token_listed(firsts, n, 0xa2), "an unused ID's token is checked")

	testing.expect_value(t, rotate_peer_id(&c), .None)
	firsts, n = reset_token_firsts(&c)
	testing.expect_value(t, n, 1)
	testing.expect(t, !reset_token_listed(firsts, n, 0xa0), "a retired ID's token is checked")
	testing.expect(t, reset_token_listed(firsts, n, 0xa1), "the ID put to use is not checked")
	testing.expect(t, !reset_token_listed(firsts, n, 0xa2), "an unused ID's token is checked")
}

@(test)
reset_tokens_cover_the_id_of_a_probed_path :: proc(t: ^testing.T) {
	c: Connection
	reset_token_cid_fixture(&c)
	testing.expect_value(t, migrate(&c, 10, {net.IP4_Loopback, 5678}), .None)
	firsts, n := reset_token_firsts(&c)
	testing.expect_value(t, n, 2)
	testing.expect(t, reset_token_listed(firsts, n, 0xa0), "the active ID's token is not checked")
	testing.expect(t, reset_token_listed(firsts, n, 0xa1), "the probed path's ID is not checked")
	testing.expect(t, !reset_token_listed(firsts, n, 0xa2), "an unused ID's token is checked")
}

@(test)
migrate_refuses_when_the_peer_disables_migration :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.initialized = true
	c.phase = .Established
	c.role = .Client
	c.seen_done = true
	c.local_cid_len = 8
	c.peer_cid_len = 8
	copy(c.local_cid[:], []u8{1, 2, 3, 4, 5, 6, 7, 8})
	copy(c.peer_cid[:], []u8{8, 7, 6, 5, 4, 3, 2, 1})
	assert(migration_enable(c, {net.IP4_Loopback, 1234}, 4, true) == .None)
	p := Parsed {
		new_id_n = 1,
	}
	p.new_ids[0] = CID_Frame {
		sequence = 1,
		id = []u8{9, 9, 9, 9, 9, 9, 9, 1},
		token = {0 = 0xa1},
	}
	assert(apply_ids(c, &p, c.local_cid[:8]) == .None)
	m := &c.migration
	testing.expect(t, m.peer_disables)
	testing.expect_value(t, migrate(c, 10, {net.IP4_Loopback, 5678}), Connection_Error.Invalid)
	for path, i in m.paths {
		testing.expectf(t, i == m.active || !path.used, "path %d was opened", i)
		testing.expect(t, !path.challenge_pending)
	}

	m.paths[1] = {
		used     = true,
		endpoint = {net.IP4_Loopback, 4321},
	}
	q := Parsed {
		path_n = 1,
	}
	q.paths[0] = {
		token = {0 = 3},
	}
	testing.expect_value(t, migration_receive(c, 10, 2, .One_RTT, 1, &q, c.local_cid[:8]), Connection_Error.None)
	testing.expect_value(t, c.path_responses.n, 1)
	testing.expect_value(t, c.path_responses.items[0], Path_Response{token = {0 = 3}, path = 1})
}
