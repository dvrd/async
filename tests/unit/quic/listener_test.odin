package quic

import "core:testing"

@(test)
server_conn_owns_its_source_id :: proc(t: ^testing.T) {
	c := new(Server_Conn)
	defer free(c)
	c.scid = [SERVER_CID_LEN]u8 {
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	}
	testing.expect(t, server_conn_owns(c, c.scid[:], .Initial))
	testing.expect(t, !server_conn_owns(c, []u8{9}, .Initial))
	testing.expect(t, !server_conn_owns(nil, c.scid[:], .Initial))

	c.odcid_len = copy(c.odcid[:], []u8{9, 8, 7, 6, 5, 4, 3, 2})
	testing.expect(t, server_conn_owns(c, c.odcid[:c.odcid_len], .Initial))
	testing.expect(t, !server_conn_owns(c, c.odcid[:c.odcid_len], .Handshake))

	admission: Retry_Admission
	testing.expect(t, !admission.validated && !admission.refused)
}

@(test)
listener_cid_index_notes_source_and_original_ids :: proc(t: ^testing.T) {
	peers := [2]^Server_Conn{new(Server_Conn), new(Server_Conn)}
	defer free(peers[0])
	defer free(peers[1])
	s: Listener
	s.peers = peers[:]
	copy(peers[0].scid[:], "peer-a-scid-0001")
	peers[0].odcid_len = copy(peers[0].odcid[:], "peer-a-original")
	copy(peers[1].scid[:], "peer-b-scid-0001")
	peers[1].odcid_len = copy(peers[1].odcid[:], "peer-b-original")

	listener_cid_note(&s, 0)
	listener_cid_note(&s, 1)
	testing.expect_value(t, listener_cid_lookup(&s, peers[0].scid[:]), 0)
	testing.expect_value(t, listener_cid_lookup(&s, peers[0].odcid[:peers[0].odcid_len]), 0)
	testing.expect_value(t, listener_cid_lookup(&s, peers[1].scid[:]), 1)
	testing.expect_value(t, listener_cid_lookup(&s, peers[1].odcid[:peers[1].odcid_len]), 1)
}

@(test)
listener_cid_index_forget_keeps_other_peer :: proc(t: ^testing.T) {
	peers := [2]^Server_Conn{new(Server_Conn), new(Server_Conn)}
	defer free(peers[0])
	defer free(peers[1])
	s: Listener
	s.peers = peers[:]
	copy(peers[0].scid[:], "peer-a-scid-0001")
	peers[0].odcid_len = copy(peers[0].odcid[:], "peer-a-original")
	copy(peers[1].scid[:], "peer-b-scid-0001")
	peers[1].odcid_len = copy(peers[1].odcid[:], "peer-b-original")
	listener_cid_note(&s, 0)
	listener_cid_note(&s, 1)

	listener_cid_forget(&s, 0)
	testing.expect_value(t, listener_cid_lookup(&s, peers[0].scid[:]), -1)
	testing.expect_value(t, listener_cid_lookup(&s, peers[0].odcid[:peers[0].odcid_len]), -1)
	testing.expect_value(t, listener_cid_lookup(&s, peers[1].scid[:]), 1)
	testing.expect_value(t, listener_cid_lookup(&s, peers[1].odcid[:peers[1].odcid_len]), 1)
}

@(test)
listener_cid_index_ignores_cleared_peer :: proc(t: ^testing.T) {
	peers := [1]^Server_Conn{new(Server_Conn)}
	peer := peers[0]
	defer free(peer)
	s: Listener
	s.peers = peers[:]
	copy(peers[0].scid[:], "peer-a-scid-0001")
	listener_cid_note(&s, 0)
	cid: [16]u8
	copy(cid[:], peers[0].scid[:])
	peers[0] = nil
	testing.expect_value(t, listener_cid_lookup(&s, cid[:]), -1)
}

@(test)
listener_cid_index_rechecks_current_peer_ids :: proc(t: ^testing.T) {
	peers := [1]^Server_Conn{new(Server_Conn)}
	defer free(peers[0])
	s: Listener
	s.peers = peers[:]
	copy(peers[0].scid[:], "peer-a-scid-0001")
	listener_cid_note(&s, 0)
	old_cid: [16]u8
	copy(old_cid[:], peers[0].scid[:])
	copy(peers[0].scid[:], "peer-z-scid-0001")
	testing.expect_value(t, listener_cid_lookup(&s, peers[0].scid[:]), -1)
	testing.expect_value(t, listener_cid_lookup(&s, old_cid[:]), -1)
}

// A connection that leaves takes its entries with it: a slot that is
// reused for connection after connection leaves the index empty, so a
// lookup that misses still ends at the first empty slot.
@(test)
listener_cid_index_empties_after_churn :: proc(t: ^testing.T) {
	peers := [1]^Server_Conn{new(Server_Conn)}
	defer free(peers[0])
	s: Listener
	s.peers = peers[:]

	for serial in 0 ..< 4 * LISTENER_CID_SLOTS {
		peers[0]^ = {}
		peers[0].scid[0] = u8(serial)
		peers[0].scid[1] = u8(serial >> 8)
		peers[0].odcid_len = 8
		peers[0].odcid[0] = u8(serial)
		peers[0].odcid[1] = u8(serial >> 8)
		peers[0].odcid[2] = 0xaa
		listener_cid_note(&s, 0)
		testing.expect_value(t, listener_cid_lookup(&s, peers[0].scid[:]), 0)
		listener_cid_forget(&s, 0)
	}

	for slot in s.cid_index {
		testing.expect(t, !slot.occupied, "every entry was forgotten")
	}
}

// Removing an entry from the middle of a probe chain moves the entries after
// it back, and their peers follow them: each stays reachable and forgettable.
@(test)
listener_cid_index_forget_shifts_a_chain_back :: proc(t: ^testing.T) {
	peers := [4]^Server_Conn{new(Server_Conn), new(Server_Conn), new(Server_Conn), new(Server_Conn)}
	defer for p in peers { free(p) }
	s: Listener
	s.peers = peers[:]

	// Four source ids with the same home slot.
	home := -1
	found := 0
	for candidate in 0 ..< 1 << 16 {
		id: [SERVER_CID_LEN]u8
		id[0] = u8(candidate)
		id[1] = u8(candidate >> 8)
		if home < 0 {
			home = listener_cid_hash(id[:])
		}
		if listener_cid_hash(id[:]) == home {
			peers[found].scid = id
			found += 1
			if found == len(peers) {
				break
			}
		}
	}
	testing.expect_value(t, found, len(peers))

	for i in 0 ..< len(peers) {
		listener_cid_note(&s, i)
	}

	listener_cid_forget(&s, 1)
	testing.expect_value(t, listener_cid_lookup(&s, peers[1].scid[:]), -1)
	for i in ([]int{0, 2, 3}) {
		testing.expect_value(t, listener_cid_lookup(&s, peers[i].scid[:]), i)
	}

	listener_cid_forget(&s, 0)
	listener_cid_forget(&s, 3)
	testing.expect_value(t, listener_cid_lookup(&s, peers[2].scid[:]), 2)
	listener_cid_forget(&s, 2)

	for slot in s.cid_index {
		testing.expect(t, !slot.occupied, "every entry was forgotten")
	}
}
