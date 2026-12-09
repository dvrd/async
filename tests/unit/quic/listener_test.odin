package quic

import "core:net"
import "core:testing"
import "core:time"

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

// A listener of its own marks nothing; one of several marks its index at
// LISTENER_SHARD_BYTE and leaves the reset key id before it alone.
@(test)
listener_marks_connection_ids_with_its_shard :: proc(t: ^testing.T) {
	s: Listener
	testing.expect(t, listener_cid_shard(&s) == nil)
	s.shards = 1
	testing.expect(t, listener_cid_shard(&s) == nil)
	s.shard, s.shards = 3, 4
	shard, marked := listener_cid_shard(&s).?
	testing.expect(t, marked && shard == 3)

	cid: [SERVER_CID_LEN]u8
	for &b, i in cid {
		b = u8(0xa0 + i)
	}

	before := cid
	cid_mark(cid[:], nil)
	testing.expect(t, cid == before)
	cid_mark(cid[:], listener_cid_shard(&s))
	expected := before
	expected[LISTENER_SHARD_BYTE] = 3
	testing.expect(t, cid == expected)
}

// The inbox hands datagrams back in the order they came, with their
// addresses, and drops what arrives while it is full.
@(test)
listener_inbox_keeps_order_and_drops_when_full :: proc(t: ^testing.T) {
	inbox := new(Listener_Inbox)
	defer free(inbox)
	s: Listener
	s.inbox = inbox
	buf: [CONNECTION_MAX_DATAGRAM]u8

	_, _, _, taken := listener_inbox_take(&s, buf[:])
	testing.expect(t, !taken)

	for i in 0 ..< LISTENER_INBOX {
		packet := [3]u8{u8(i), 1, 2}
		from := net.Endpoint{net.IP4_Loopback, 1000 + i}
		testing.expect(t, listener_deliver(&s, packet[:], from, {}))
	}

	testing.expect(t, !listener_deliver(&s, []u8{9}, {}, {}))
	too_big: [CONNECTION_MAX_DATAGRAM + 1]u8
	_, _, _, taken = listener_inbox_take(&s, buf[:])
	testing.expect(t, taken)
	testing.expect(t, !listener_deliver(&s, too_big[:], {}, {}))

	for i in 1 ..< LISTENER_INBOX {
		n, from, _, ok := listener_inbox_take(&s, buf[:])
		testing.expect(t, ok && n == 3 && buf[0] == u8(i))
		testing.expect_value(t, from.port, 1000 + i)
	}

	_, _, _, taken = listener_inbox_take(&s, buf[:])
	testing.expect(t, !taken)
}

Forward_Probe :: struct {
	calls:   int,
	shard:   int,
	n:       int,
	missing: bool,
}

forward_probe :: proc(
	user: rawptr,
	shard: int,
	packet: []u8,
	from: net.Endpoint,
	metadata: net.UDP_Metadata,
) -> bool {
	probe := cast(^Forward_Probe)user
	probe.calls += 1
	probe.shard = shard
	probe.n = len(packet)
	return !probe.missing
}

// A datagram of any kind whose server-length connection id names another
// listener of the port is handed over; one that names this listener, none in
// range, or that is shorter, stays here.
@(test)
listener_forwards_ids_marked_for_another_shard :: proc(t: ^testing.T) {
	probe: Forward_Probe
	s: Listener
	s.shard, s.shards = 1, 3
	s.hooks.user = &probe
	s.hooks.forward = forward_probe

	cid: [SERVER_CID_LEN]u8
	cid[LISTENER_SHARD_BYTE] = 2
	view := Packet_View {
		kind = .One_RTT,
	}
	view.invariant.destination_id = cid[:]
	packet := [5]u8{}

	testing.expect(t, listener_forward(&s, view, packet[:], {}, {}))
	testing.expect(t, probe.calls == 1 && probe.shard == 2 && probe.n == 5)

	cid[LISTENER_SHARD_BYTE] = 1
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, {}))
	cid[LISTENER_SHARD_BYTE] = 3
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, {}))
	cid[LISTENER_SHARD_BYTE] = 0
	view.invariant.destination_id = cid[:8]
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, {}))
	view.invariant.destination_id = cid[:]
	cid[LISTENER_SHARD_BYTE] = 2
	view.kind = .Handshake
	testing.expect(t, listener_forward(&s, view, packet[:], {}, {}))
	view.kind = .Initial
	testing.expect(t, listener_forward(&s, view, packet[:], {}, {}))
	view.kind = .One_RTT
	// A listener that is not running leaves the datagram here to answer.
	probe.missing = true
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, {}))
	probe.missing = false
	s.shards = 1
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, {}))
	testing.expect_value(t, probe.calls, 4)
}

// Inside a turn both clocks hold the read turn_begin made; a nested turn
// gives the outer one back at its end, and outside any turn each call reads
// the clock.
@(test)
turn_clocks_hold_one_read_per_turn :: proc(t: ^testing.T) {
	testing.expect(t, turn_tick == {} && turn_wall == {}, "no turn")
	testing.expect(t, turn_clock_tick() != {} && turn_clock_wall() != {}, "a fresh read")

	outer_tick, outer_wall := turn_begin()
	tick, wall := turn_clock_tick(), turn_clock_wall()
	time.sleep(2 * time.Millisecond)
	testing.expect(t, turn_clock_tick() == tick && turn_clock_wall() == wall, "one read")

	inner_tick, inner_wall := turn_begin()
	testing.expect(t, inner_tick == tick && inner_wall == wall, "the outer turn")
	testing.expect(t, time.tick_diff(tick, turn_clock_tick()) > 0, "the inner turn read anew")
	turn_end(inner_tick, inner_wall)
	testing.expect(t, turn_clock_tick() == tick && turn_clock_wall() == wall, "the outer turn again")

	turn_refresh()
	testing.expect(t, time.tick_diff(tick, turn_clock_tick()) > 0, "a refresh reads anew")

	turn_end(outer_tick, outer_wall)
	testing.expect(t, turn_tick == {} && turn_wall == {}, "no turn after")
	turn_refresh()
	testing.expect(t, turn_tick == {} && turn_wall == {}, "a refresh starts no turn")
}

@(thread_local)
fed_datagram: []u8

feed_receive :: proc(
	socket: net.UDP_Socket,
	batch: []Received_Datagram,
) -> (int, net.UDP_Recv_Error) {
	n := copy(batch[0].bytes, fed_datagram)
	fed_datagram = nil
	receive_batch_put(&batch[0], n, {net.IP4_Loopback, 4433}, {}, nil)
	return 1, nil
}

@(thread_local)
reset_ended: ^Server_Conn

// A stateless reset for a connection of this listener ends it here even when
// its random connection id names another listener: it is not handed on.
@(test)
listener_matches_a_reset_before_handing_it_on :: proc(t: ^testing.T) {
	token := [16]u8{0 = 77, 15 = 123}
	conn := new(Server_Conn)
	defer free(conn)
	conn.adopted = true
	c := &conn.transport
	c.initialized = true
	c.phase = .Established
	c.hs.have_one_rtt = true
	c.migration.peer[0] = {used = true, bound = true, has_token = true, token = token}

	peers: [1]^Server_Conn
	peers[0] = conn
	probe: Forward_Probe
	s: Listener
	s.have_socket = true
	s.peers = peers[:]
	s.shard, s.shards = 0, 2
	s.hooks.user = &probe
	s.hooks.forward = forward_probe
	s.hooks.receive = feed_receive
	s.hooks.reset_terminal = proc(conn: ^Server_Conn) {
		reset_ended = conn
	}

	packet: [40]u8
	packet[0] = 0x40
	packet[1 + LISTENER_SHARD_BYTE] = 1
	copy(packet[len(packet) - 16:], token[:])
	fed_datagram = packet[:]
	reset_ended = nil
	_, _, _ = listener_step_once(&s, false)
	testing.expect_value(t, probe.calls, 0)
	testing.expect(t, reset_ended == conn, "the reset ended the connection")
}

// A full inbox does not keep the socket from being read: they take turns,
// and either one gives the turn to the other when it holds nothing.
@(test)
listener_receive_takes_inbox_and_socket_in_turn :: proc(t: ^testing.T) {
	inbox := new(Listener_Inbox)
	defer free(inbox)
	s: Listener
	s.inbox = inbox
	s.hooks.receive = proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		if socket_left == 0 {
			return 0, .Would_Block
		}

		socket_left -= 1
		batch[0].bytes[0] = 's'
		receive_batch_put(&batch[0], 1, {}, {}, nil)
		return 1, nil
	}

	for _ in 0 ..< LISTENER_INBOX {
		assert(listener_deliver(&s, []u8{'i'}, {}, {}))
	}

	socket_left = 3
	buf: [CONNECTION_MAX_DATAGRAM]u8
	got: [8]u8

	for &g in got {
		n, _, _, e := listener_receive(&s, buf[:])
		assert(e == nil && n == 1)
		g = buf[0]
	}

	testing.expectf(t, string(got[:]) == "sisisiii", "order %s", string(got[:]))
	refill := LISTENER_INBOX - 5
	testing.expect_value(t, int(inbox.count), refill)

	for _ in 0 ..< refill {
		n, _, _, e := listener_receive(&s, buf[:])
		testing.expect(t, e == nil && n == 1 && buf[0] == 'i')
	}

	_, _, _, e := listener_receive(&s, buf[:])
	testing.expect(t, e != nil, "nothing left anywhere")
}

@(thread_local)
socket_left: int

// A listener publishes the address of each counted peer, so the port's other
// listeners count it against max_per_address: a peer that came counts, one
// that died or left does not, and the port's count adds what the others
// report through hooks.address_count.
@(test)
listener_counts_an_address_across_the_port :: proc(t: ^testing.T) {
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	there := net.Endpoint{net.IP4_Address{10, 0, 0, 2}, 1000}
	v6 := net.Endpoint{net.IP6_Address{1, 0, 0, 0, 0, 0, 0, 1}, 1000}
	mark := listener_address_mark(here.address)
	testing.expect(t, mark != 0)
	testing.expect(t, mark != listener_address_mark(there.address))
	testing.expect(t, mark != listener_address_mark(v6.address))

	conns: [3]Server_Conn
	peers: [3]^Server_Conn
	marks: [3]u32
	s: Listener
	s.peers = peers[:]
	s.address_marks = marks[:]

	for &c, i in conns {
		c.have_peer = true
		c.peer = here if i < 2 else there
		peers[i] = &c
		listener_address_publish(&s, i)
	}

	testing.expect_value(t, listener_address_marked(&s, mark), 2)
	conns[0].dead = true
	listener_address_publish(&s, 0)
	testing.expect_value(t, listener_address_marked(&s, mark), 1)
	peers[1] = nil
	listener_peer_gone(&s, 1)
	testing.expect_value(t, listener_address_marked(&s, mark), 0)
	testing.expect_value(t, listener_address_marked(&s, listener_address_mark(there.address)), 1)

	conns[0] = {have_peer = true, peer = here}
	listener_address_publish(&s, 0)
	s.hooks.address_count = proc(user: rawptr, mark: u32) -> int {
		return 5
	}
	testing.expect_value(t, listener_port_address_count(&s, here), 1 + 5)
}
