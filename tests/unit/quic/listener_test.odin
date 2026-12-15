package quic

import "base:runtime"
import "core:mem"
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

// Places conn in a slot of s's table, as admission does.
listener_test_place :: proc(s: ^Listener, conn: ^Server_Conn) -> int {
	i := listener_slot_take(s)
	assert(i >= 0)
	listener_slot_fill(s, i, conn)
	return i
}

// A connection is found by its source id and, for its Initial packets, by
// the client's original destination id; one that leaves takes its keys with
// it and leaves the others' in place.
@(test)
listener_index_routes_by_source_and_original_ids :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conns: [2]Server_Conn
	copy(conns[0].scid[:], "peer-a-scid-0001")
	conns[0].odcid_len = copy(conns[0].odcid[:], "peer-a-original")
	copy(conns[1].scid[:], "peer-b-scid-0001")
	conns[1].odcid_len = copy(conns[1].odcid[:], "peer-b-original")
	from := net.Endpoint{net.IP4_Loopback, 1}
	conns[0].peer, conns[1].peer = from, from
	a := listener_test_place(&s, &conns[0])
	b := listener_test_place(&s, &conns[1])

	for c, i in ([2]int{a, b}) {
		index, owned := listener_route(&s, conns[i].scid[:], .Handshake, from)
		testing.expect(t, owned && index == c)
		index, owned = listener_route(&s, conns[i].odcid[:conns[i].odcid_len], .Initial, from)
		testing.expect(t, owned && index == c)
		// The original id is the connection's for its Initial packets only.
		index, owned = listener_route(&s, conns[i].odcid[:conns[i].odcid_len], .Handshake, from)
		testing.expect(t, !owned && index == -1)
	}

	// The right id from another source is owned, not routed.
	index, owned := listener_route(&s, conns[0].scid[:], .Handshake, {net.IP4_Loopback, 2})
	testing.expect(t, owned && index == -1)

	listener_slot_leave(&s, a)
	index, owned = listener_route(&s, conns[0].scid[:], .Handshake, from)
	testing.expect(t, !owned && index == -1)
	index, owned = listener_route(&s, conns[1].scid[:], .Handshake, from)
	testing.expect(t, owned && index == b)
	testing.expect_value(t, index_count(&s.index), 2)
}

// The index follows the ids a connection has now: one it changed is found
// by its new id only.
@(test)
listener_index_follows_changed_ids :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conn: Server_Conn
	copy(conn.scid[:], "peer-a-scid-0001")
	i := listener_test_place(&s, &conn)
	old: [SERVER_CID_LEN]u8 = conn.scid
	copy(conn.scid[:], "peer-z-scid-0001")
	listener_slot_update(&s, i)
	index, owned := listener_route(&s, conn.scid[:], .Handshake, {})
	testing.expect(t, owned && index == i)
	index, owned = listener_route(&s, old[:], .Handshake, {})
	testing.expect(t, !owned && index == -1)
	testing.expect_value(t, index_count(&s.index), 1)
}

// Connection after connection through one slot leaves the index empty and
// the table one slot large.
@(test)
listener_index_empties_after_churn :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conn: Server_Conn

	for serial in 0 ..< 4096 {
		conn = {}
		conn.scid[0] = u8(serial)
		conn.scid[1] = u8(serial >> 8)
		conn.odcid_len = 8
		conn.odcid[0] = u8(serial)
		conn.odcid[1] = u8(serial >> 8)
		conn.odcid[2] = 0xaa
		i := listener_test_place(&s, &conn)
		index, _ := listener_route(&s, conn.scid[:], .Handshake, {})
		testing.expect_value(t, index, i)
		listener_slot_leave(&s, i)
	}

	testing.expect_value(t, index_count(&s.index), 0)
	testing.expect_value(t, len(s.peers), 1)
	testing.expect_value(t, listener_occupied(&s), 0)
}

// The table makes slots as connections come, up to its capacity, and a slot
// a connection left is taken again first.
@(test)
listener_table_grows_to_capacity_and_reuses_slots :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 100
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conns := make([]Server_Conn, 100)
	defer delete(conns)
	testing.expect_value(t, len(s.peers), 0)

	for &c, i in conns {
		c.scid[0], c.scid[1] = u8(i), u8(i >> 8)
		testing.expect_value(t, listener_test_place(&s, &c), i)
	}

	testing.expect_value(t, listener_slot_take(&s), -1)
	testing.expect_value(t, listener_occupied(&s), 100)
	testing.expect_value(t, listener_unvalidated(&s), 100)
	listener_slot_leave(&s, 37)
	testing.expect_value(t, listener_occupied(&s), 99)
	testing.expect_value(t, listener_slot_take(&s), 37)
}

// Counters and lists follow each connection's class: validated, complete,
// established idle or busy, closing; a full table gives up the least
// recently touched handshake that never proved its address first, a quiet
// validated one next, and an idle established one, quiet the longest, last.
@(test)
listener_classes_order_eviction :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	s.hooks.in_flight = proc(c: ^Server_Conn) -> bool {
		return c.bytes_in > 0
	}
	conns: [6]Server_Conn
	old := time.tick_add(time.tick_now(), -2 * LISTENER_EVICT_QUIET)

	for &c, i in conns {
		c.scid[0] = u8(i + 1)
		c.admitted = old
		listener_test_place(&s, &c)
		s.touched[i] = old
	}

	testing.expect_value(t, listener_unvalidated(&s), 6)
	// 0 is touched again: 1 is now the least recently touched.
	listener_slot_update(&s, 0, touched = true)
	testing.expect_value(t, listener_evict_candidate(&s), 1)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), 1)

	// Every handshake proves its address; the validated ones moving lately are
	// kept, one quiet long enough is not.
	for &c, i in conns {
		c.validated = true
		s.touched[i] = time.tick_now()
		listener_slot_update(&s, i)
	}

	testing.expect_value(t, listener_unvalidated(&s), 0)
	testing.expect_value(t, listener_evict_candidate(&s), -1)
	s.touched[list_front(s.lists[.Validated])] = old
	testing.expect_value(t, listener_evict_candidate(&s), int(list_front(s.lists[.Validated])))

	// Established: idle ones may go for a proven newcomer, busy ones never.
	for &c, i in conns {
		c.adopted = true
		c.bytes_in = 1 if i < 4 else 0
		listener_slot_update(&s, i)
	}

	testing.expect_value(t, s.lists[.Busy].count, 4)
	testing.expect_value(t, s.lists[.Idle].count, 2)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
	testing.expect_value(t, listener_evict_candidate(&s), 4)
	conns[4].bytes_in = 1
	listener_slot_update(&s, 4)
	conns[4].bytes_in = 0
	listener_slot_update(&s, 4)
	// 4 went quiet again after 5: 5 has been quiet the longest.
	testing.expect_value(t, listener_evict_candidate(&s), 5)

	conns[5].dead = true
	listener_slot_update(&s, 5)
	testing.expect_value(t, listener_occupied(&s), 5)
	testing.expect_value(t, int(list_front(s.lists[.Dead])), 5)
}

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
	too_big: [CONNECTION_MAX_RECEIVE + 1]u8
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

	probe: Forward_Probe
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	listener_test_place(&s, conn)
	s.have_socket = true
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

// A listener counts the connections at each address, so the port's other
// listeners count them against max_per_address: a connection that came
// counts, one that died or left does not, and the port's count adds what
// the others report through hooks.address_count. The least recently touched
// handshake at an address that never proved it is the one a proven
// newcomer there may replace.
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
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)

	for &c, i in conns {
		c.scid[0] = u8(i + 1)
		c.have_peer = true
		c.peer = here if i < 2 else there
		listener_test_place(&s, &c)
	}

	testing.expect_value(t, listener_address_marked(&s, mark), 2)
	testing.expect_value(t, listener_address_victim(&s, here), 0)
	listener_slot_update(&s, 0, touched = true)
	testing.expect_value(t, listener_address_victim(&s, here), 1)
	conns[0].dead = true
	listener_slot_update(&s, 0)
	testing.expect_value(t, listener_address_marked(&s, mark), 1)
	listener_slot_leave(&s, 1)
	testing.expect_value(t, listener_address_marked(&s, mark), 0)
	testing.expect_value(t, listener_address_victim(&s, here), -1)
	testing.expect_value(t, listener_address_marked(&s, listener_address_mark(there.address)), 1)

	conns[0] = {have_peer = true, peer = here}
	listener_slot_update(&s, 0)
	s.shards = 2
	s.hooks.address_count = proc(user: rawptr, mark: u32) -> int {
		return 5
	}
	testing.expect_value(t, listener_port_address_count(&s, here), 1 + 5)
}

// A table of 25,000 connections routes each datagram, admits and chooses a
// victim without walking it: every connection is found by each of its ids
// in a few probes, though the clients chose their original ids alike, and
// a choice of victim weighs at most a list's front.
@(test)
listener_table_holds_many_connections_without_walks :: proc(t: ^testing.T) {
	COUNT :: 25_000
	s: Listener
	s.max_connections = COUNT
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conns := make([]Server_Conn, COUNT)
	defer delete(conns)
	now := time.tick_now()
	listener_table_visits = 0

	for &c, i in conns {
		c.scid[0], c.scid[1], c.scid[2] = u8(i), u8(i >> 8), u8(i >> 16)
		// Client-chosen original ids: one prefix, a counter at the end.
		c.odcid_len = copy(c.odcid[:], "aaaaaaaaaaaaaaaaaa")
		c.odcid[c.odcid_len - 2], c.odcid[c.odcid_len - 1] = u8(i), u8(i >> 8)
		c.admitted = now
		listener_test_place(&s, &c)
		s.touched[i] = now
	}

	testing.expect_value(t, listener_table_visits, 0)
	testing.expect_value(t, listener_occupied(&s), COUNT)
	testing.expect_value(t, listener_slot_take(&s), -1)
	index_probes = 0

	for &c, i in conns {
		index, _ := listener_route(&s, c.scid[:], .Handshake, {})
		testing.expect_value(t, index, i)
		index, _ = listener_route(&s, c.odcid[:c.odcid_len], .Initial, {})
		testing.expect_value(t, index, i)
	}

	testing.expectf(t, index_probes <= 3 * 2 * COUNT, "%d probes for %d lookups", index_probes, 2 * COUNT)
	// The choice is judged in a turn whose clock reads when the handshakes
	// began: placing and routing them all can take longer than
	// LISTENER_EVICT_QUIET on a busy machine.
	tick, wall := turn_begin()
	defer turn_end(tick, wall)
	turn_tick = now
	// Every handshake began just now: an unproven newcomer displaces none,
	// and finds that out from the front alone.
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
	testing.expect_value(t, listener_evict_candidate(&s), 0)
	// Two fronts for the unproven newcomer (touch and admission), one for
	// the proven.
	testing.expect(t, listener_table_visits <= 3, "a choice of victim weighs list fronts only")
}

// An idle connection that took request bytes in since the last pass of
// service is not given up: the walk files it as busy and goes on.
@(test)
listener_eviction_files_newly_busy_connections :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	s.hooks.in_flight = proc(c: ^Server_Conn) -> bool {
		return c.bytes_in > 0
	}
	conns: [3]Server_Conn

	for &c, i in conns {
		c.scid[0] = u8(i + 1)
		c.adopted = true
		listener_test_place(&s, &c)
	}

	testing.expect_value(t, s.lists[.Idle].count, 3)
	conns[0].bytes_in = 1
	conns[1].bytes_in = 1
	testing.expect_value(t, listener_evict_candidate(&s), 2)
	testing.expect_value(t, s.lists[.Busy].count, 2)
	conns[2].bytes_in = 1
	testing.expect_value(t, listener_evict_candidate(&s), -1)
	testing.expect_value(t, s.lists[.Idle].count, 0)
}

@(thread_local)
table_refuse: bool
// Allocations table_gate refused.
@(thread_local)
table_refusals: int

// The table's allocator, refusing while table_refuse is set.
table_gate :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	location := #caller_location,
) -> ([]byte, mem.Allocator_Error) {
	if table_refuse && (mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize) {
		table_refusals += 1
		return nil, .Out_Of_Memory
	}

	return runtime.heap_allocator_proc(data, mode, size, alignment, old, old_size, location)
}

// A connection that leaves gives its slot back without the allocator: when it
// refuses, every slot the table made is still taken again.
@(test)
listener_slots_come_back_without_the_allocator :: proc(t: ^testing.T) {
	COUNT :: 100
	s: Listener
	s.max_connections = 1000
	{
		context.allocator = mem.Allocator{ table_gate, nil }
		listener_table_init(&s)
	}
	defer listener_table_destroy(&s)
	conns := make([]Server_Conn, COUNT)
	defer delete(conns)

	for &c, i in conns {
		c.scid[0] = u8(i + 1)
		listener_test_place(&s, &c)
	}

	table_refuse = true
	defer table_refuse = false

	for i in 0 ..< COUNT {
		listener_slot_leave(&s, i)
	}

	for _ in 0 ..< COUNT {
		testing.expect(t, listener_slot_take(&s) >= 0, "a slot came back")
	}
}

// A connection's address mark is hashed once, not on every update: a slot
// updated after each datagram and pass reuses it, and the next connection
// in the slot hashes its own.
@(test)
listener_slot_update_hashes_an_address_once :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conn: Server_Conn
	conn.scid[0] = 1
	conn.have_peer = true
	conn.peer = {net.IP4_Address{10, 0, 0, 1}, 1000}
	i := listener_test_place(&s, &conn)
	address_marks_hashed = 0

	for _ in 0 ..< 100 {
		listener_slot_update(&s, i, touched = true)
	}

	testing.expect_value(t, address_marks_hashed, 0)
	listener_slot_leave(&s, i)
	conn = {}
	conn.scid[0] = 2
	conn.have_peer = true
	conn.peer = {net.IP4_Address{10, 0, 0, 2}, 1000}
	testing.expect_value(t, listener_test_place(&s, &conn), i)
	testing.expect_value(t, address_marks_hashed, 1)
	testing.expect_value(t, listener_address_count(&s, conn.peer), 1)
	testing.expect_value(t, listener_address_count(&s, {net.IP4_Address{10, 0, 0, 1}, 1000}), 0)
}

// Connections whose peers gave the same reset token: the index holds the
// token for the first, and for the next once the first left. A reset with
// it ends the one it names only.
@(test)
listener_indexes_a_shared_reset_token_once :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 50
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	token := [16]u8{0 = 77, 15 = 123}
	conns := make([]Server_Conn, 50)
	defer delete(conns)

	for &c, i in conns {
		c.scid[0], c.scid[1] = u8(i), 0xee
		c.adopted = true
		c.transport.initialized = true
		c.transport.migration.peer[0] = {used = true, bound = true, has_token = true, token = token}
		listener_test_place(&s, &c)
	}

	found: [INDEX_KEY_SLOTS]u32
	testing.expect_value(t, index_lookup(&s.index, .Reset_Token, token[:], found[:]), 1)
	testing.expect_value(t, int(found[0]), 0)
	listener_slot_leave(&s, 0)
	listener_slot_update(&s, 1)
	testing.expect_value(t, index_lookup(&s.index, .Reset_Token, token[:], found[:]), 1)
	testing.expect_value(t, int(found[0]), 1)
	testing.expect_value(t, s.unindexed, 0)
}

// A connection id the index has no room for (the allocator refused its
// grow) is counted, so that no stateless reset answers a datagram that may
// be the connection's, and is indexed at a later update once it can be.
@(test)
listener_counts_ids_the_index_lacks :: proc(t: ^testing.T) {
	s: Listener
	{
		context.allocator = mem.Allocator{ table_gate, nil }
		listener_table_init(&s)
	}
	defer listener_table_destroy(&s)
	conn: Server_Conn
	copy(conn.scid[:], "peer-a-scid-0001")
	table_refuse = true
	at := listener_slot_take(&s)
	table_refuse = false
	testing.expect(t, at < 0, "no slot without the allocator")
	at = listener_slot_take(&s)
	// The table grew; the index, still empty, cannot.
	table_refuse = true
	listener_slot_fill(&s, at, &conn)
	testing.expect_value(t, s.unindexed, 1)
	index, owned := listener_route(&s, conn.scid[:], .Handshake, {})
	testing.expect(t, !owned && index == -1)
	table_refuse = false
	listener_slot_update(&s, at)
	testing.expect_value(t, s.unindexed, 0)
	index, owned = listener_route(&s, conn.scid[:], .Handshake, {})
	testing.expect(t, owned && index == at)
	listener_slot_leave(&s, at)
	testing.expect_value(t, s.unindexed, 0)
}

// An unproven newcomer displaces the handshake admitted longest ago when it
// began LISTENER_EVICT_QUIET ago or more, whatever the order of touches: B,
// admitted 5 s ago and sent again 0.1 s ago, is given up, though A, admitted
// 0.5 s ago and not touched since, was touched less recently. Before, the
// front of the touch order (A) was young and nobody was displaced. A proven
// newcomer takes the least recently touched (A).
@(test)
listener_eviction_ages_handshakes_by_admission :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	now := time.tick_now()
	conns: [2]Server_Conn
	b, a := &conns[0], &conns[1]
	b.scid[0], a.scid[0] = 1, 2
	b.admitted = time.tick_add(now, -5 * time.Second)
	a.admitted = time.tick_add(now, -500 * time.Millisecond)
	bi := listener_test_place(&s, b)
	ai := listener_test_place(&s, a)
	s.touched[ai] = a.admitted
	s.touched[bi] = time.tick_add(now, -100 * time.Millisecond)
	listener_slot_update(&s, bi, touched = true)
	testing.expect_value(t, int(list_front(s.lists[.Unvalidated])), ai)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), bi)
	testing.expect_value(t, listener_evict_candidate(&s), ai)

	// Both young: nobody.
	b.admitted = time.tick_add(now, -200 * time.Millisecond)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
}

// A Listener never readied (listener_table_init) holds nothing to give up:
// its lists, whose heads are zero, are empty, and no slot 0 is taken as a
// victim or a closing connection. Before, a head of zero named slot 0.
@(test)
listener_zero_value_has_no_victim :: proc(t: ^testing.T) {
	s: Listener
	testing.expect_value(t, listener_evict_candidate(&s), -1)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
	testing.expect_value(t, listener_slot_take(&s), -1)
}

// What admit_* hooks of a listener under test do.
Admit_Probe :: struct {
	conns:         []Server_Conn,
	next:          int,
	from:          net.Endpoint,
	validated:     bool,
	refuse_admit:  bool,
	refuse_accept: bool,
}

@(thread_local)
admit_probe: ^Admit_Probe

// A minimal Initial for dcid: the header and padding, nothing a test
// listener decrypts.
admit_initial :: proc(dst: []u8, dcid: u8) -> []u8 {
	header := []u8{0xc3, 0, 0, 0, 1, 8, dcid, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 9, 9, 9, 9, 0, 0x44, 0x96}
	n := copy(dst, header)

	for i in n ..< 1200 {
		dst[i] = 0
	}

	return dst[:1200]
}

admit_listener :: proc(s: ^Listener, probe: ^Admit_Probe) {
	admit_probe = probe
	s.have_socket = true
	s.hooks.receive = proc(socket: net.UDP_Socket, batch: []Received_Datagram) -> (int, net.UDP_Recv_Error) {
		n := copy(batch[0].bytes, fed_datagram)
		fed_datagram = nil
		receive_batch_put(&batch[0], n, admit_probe.from, {}, nil)
		return 1, nil
	}
	s.hooks.authenticated = proc(datagram: []u8) -> (Packet_View, bool) {
		view, _, e := packet_decode_v1(datagram, SERVER_CID_LEN)
		return view, e == .None
	}
	s.hooks.admit_retry = proc(
		tokens: ^Retry_Tokens,
		socket: net.UDP_Socket,
		view: Packet_View,
		peer: net.Endpoint,
		datagram_size: int,
		reset: ^Reset_Secrets,
		shard: Maybe(u8),
	) -> (Retry_Admission, bool) {
		return {validated = admit_probe.validated}, true
	}
	s.hooks.may_admit = proc(user: rawptr, reserved: ^bool) -> bool {
		return !admit_probe.refuse_admit
	}
	s.hooks.accept = proc(user: rawptr, admission: Retry_Admission, relaxed, reserved: bool) -> ^Server_Conn {
		if admit_probe.refuse_accept {
			return nil
		}

		c := &admit_probe.conns[admit_probe.next]
		c.scid[0], c.scid[1] = u8(admit_probe.next), 0xad
		admit_probe.next += 1
		return c
	}
}

// Admission through listener_step_once: each Initial from an address takes
// a slot and counts under its address, up to max_per_address; a newcomer
// refused (by may_admit, or by accept failing to allocate) gives its slot
// back, and with the allocator refusing every slot still comes back.
@(test)
listener_step_admits_by_address_and_gives_slots_back :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 8
	s.max_per_address = 2
	{
		context.allocator = mem.Allocator{ table_gate, nil }
		listener_table_init(&s)
	}
	defer listener_table_destroy(&s)
	probe := Admit_Probe { conns = make([]Server_Conn, 8) }
	defer delete(probe.conns)
	admit_listener(&s, &probe)
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	there := net.Endpoint{net.IP4_Address{10, 0, 0, 2}, 1000}
	packet: [1200]u8

	step :: proc(s: ^Listener, from: net.Endpoint, dcid: u8, packet: []u8) {
		admit_probe.from = from
		fed_datagram = admit_initial(packet, dcid)
		_, _, _ = listener_step_once(s, true)
	}

	step(&s, here, 1, packet[:])
	step(&s, here, 2, packet[:])
	testing.expect_value(t, listener_occupied(&s), 2)
	testing.expect_value(t, listener_address_count(&s, here), 2)
	// The third from the same address is past its limit, and unproven.
	step(&s, here, 3, packet[:])
	testing.expect_value(t, listener_occupied(&s), 2)
	testing.expect_value(t, s.refused_address, u64(1))

	// Refused by may_admit, then by accept, with the allocator refusing: the
	// slot each took comes back.
	table_refuse = true
	defer table_refuse = false
	made := len(s.peers)
	probe.refuse_admit = true
	step(&s, there, 4, packet[:])
	probe.refuse_admit = false
	probe.refuse_accept = true
	step(&s, there, 5, packet[:])
	probe.refuse_accept = false
	testing.expect_value(t, listener_occupied(&s), 2)
	testing.expect_value(t, listener_address_count(&s, there), 0)
	// One slot was made for them, and is free again.
	testing.expect_value(t, len(s.peers), made + 1)
	testing.expect_value(t, len(s.free), 1)
	step(&s, there, 6, packet[:])
	testing.expect_value(t, listener_occupied(&s), 3)
	testing.expect_value(t, len(s.free), 0)
	testing.expect_value(t, listener_address_count(&s, there), 1)
}

@(thread_local)
evicted_probe: ^Server_Conn

// A full table gives a newcomer the slot of a connection in its closing
// state, before any handshake or idle connection, and tells the owner.
@(test)
listener_step_takes_a_closing_connections_slot_first :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 2
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	probe := Admit_Probe { conns = make([]Server_Conn, 4), validated = true }
	defer delete(probe.conns)
	admit_listener(&s, &probe)
	s.hooks.evict = proc(user: rawptr, conn: ^Server_Conn) {
		evicted_probe = conn
	}
	packet: [1200]u8
	probe.from = {net.IP4_Address{10, 0, 0, 1}, 1000}

	for dcid in u8(1) ..= 2 {
		fed_datagram = admit_initial(packet[:], dcid)
		_, _, _ = listener_step_once(&s, true)
	}

	testing.expect_value(t, listener_occupied(&s), 2)
	probe.conns[1].dead = true
	listener_slot_update(&s, 1)
	evicted_probe = nil
	fed_datagram = admit_initial(packet[:], 3)
	_, _, _ = listener_step_once(&s, true)
	testing.expect(t, evicted_probe == &probe.conns[1], "the closing connection gave its slot up")
	testing.expect(t, s.peers[1] == &probe.conns[2], "the newcomer took it")
	testing.expect(t, s.peers[0] == &probe.conns[0], "the handshake stayed")
	testing.expect_value(t, s.evicted, u64(0))
}

// Two addresses whose marks are equal count together, but the handshake a
// proven newcomer at one of them displaces is one of its own address.
@(test)
listener_address_victim_keeps_to_its_address :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	there := net.Endpoint{net.IP4_Address{10, 0, 0, 2}, 1000}
	conns: [2]Server_Conn
	shared := listener_address_mark(here.address)

	for &c, i in conns {
		c.scid[0] = u8(i + 1)
		c.have_peer = true
		c.peer = there if i == 0 else here
		at := listener_slot_take(&s)
		// The mark both addresses share, as if they hashed alike.
		s.slots[at].peer_mark = shared
		listener_slot_fill(&s, at, &c)
	}

	testing.expect_value(t, listener_address_marked(&s, shared), 2)
	// there's handshake is the older at the shared mark; here's is chosen.
	testing.expect_value(t, listener_address_victim(&s, here), 1)
	listener_slot_leave(&s, 1)
	testing.expect_value(t, listener_address_victim(&s, here), -1)
}

// The index follows the ids an initialised transport issues and retires
// (NEW_CONNECTION_ID, RETIRE_CONNECTION_ID: migration.local), and the
// original id of 0-RTT while it is in use.
@(test)
listener_index_follows_the_transports_ids :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conn := new(Server_Conn)
	defer free(conn)
	conn.scid[0] = 1
	c := &conn.transport
	c.initialized = true
	c.migration.enabled = true
	c.migration.local[0] = {used = true, n = 8}
	c.migration.local[0].id[0] = 0x11
	c.migration.local[1] = {used = true, n = 8}
	c.migration.local[1].id[0] = 0x22
	i := listener_test_place(&s, conn)
	first := c.migration.local[0].id
	second := c.migration.local[1].id

	found: [INDEX_KEY_SLOTS]u32
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, first[:8], found[:]), 1)
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, second[:8], found[:]), 1)
	testing.expect_value(t, int(found[0]), i)

	// The peer retires the first; a third is issued.
	c.migration.local[0] = {}
	c.migration.local[2] = {used = true, n = 8}
	c.migration.local[2].id[0] = 0x33
	third := c.migration.local[2].id
	listener_slot_update(&s, i)
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, first[:8], found[:]), 0)
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, third[:8], found[:]), 1)

	// 0-RTT under the client's original id, while it is in use.
	c.early_state.active = true
	c.early_state.original_n = copy(c.early_state.original[:], "early-original")
	listener_slot_update(&s, i)
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, transmute([]u8)string("early-original"), found[:]), 1)
	c.early_state.active = false
	listener_slot_update(&s, i)
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, transmute([]u8)string("early-original"), found[:]), 0)
	listener_slot_leave(&s, i)
	testing.expect_value(t, index_count(&s.index), 0)
}

// A connection id the allocator kept out of the index is tried again at the
// listener's next step, though no datagram or pass reaches its connection:
// while one is missing no stateless reset goes out, so the listener does
// not wait for that connection's next update. Before, it did.
@(test)
listener_step_indexes_missing_ids_again :: proc(t: ^testing.T) {
	s: Listener
	{
		context.allocator = mem.Allocator{ table_gate, nil }
		listener_table_init(&s)
	}
	defer listener_table_destroy(&s)
	s.have_socket = true
	s.hooks.receive = proc(socket: net.UDP_Socket, batch: []Received_Datagram) -> (int, net.UDP_Recv_Error) {
		return 0, .Would_Block
	}
	conn: Server_Conn
	copy(conn.scid[:], "peer-a-scid-0001")
	at := listener_slot_take(&s)
	table_refuse = true
	listener_slot_fill(&s, at, &conn)
	_, _, _ = listener_step_once(&s, true)
	testing.expect_value(t, s.unindexed, 1)
	table_refuse = false
	_, _, _ = listener_step_once(&s, true)
	testing.expect_value(t, s.unindexed, 0)
	testing.expect_value(t, s.retrying.count, 0)
	index, owned := listener_route(&s, conn.scid[:], .Handshake, {})
	testing.expect(t, owned && index == at)
	listener_slot_leave(&s, at)
}

// Any number of connections lacking an id are tried again at the steps:
// with the allocator refusing, a step tries only the first; once it gives,
// one step indexes all of them, and stateless resets come back. Before,
// a list of 16 left the rest to their own updates, and resets stayed off
// until those came.
@(test)
listener_step_indexes_every_connection_lacking_an_id :: proc(t: ^testing.T) {
	COUNT :: 40
	s: Listener
	s.max_connections = COUNT
	{
		context.allocator = mem.Allocator{ table_gate, nil }
		listener_table_init(&s)
	}
	defer listener_table_destroy(&s)
	s.have_socket = true
	s.hooks.receive = proc(socket: net.UDP_Socket, batch: []Received_Datagram) -> (int, net.UDP_Recv_Error) {
		return 0, .Would_Block
	}
	conns := make([]Server_Conn, COUNT)
	defer delete(conns)
	slots: [COUNT]int

	for &c, i in conns {
		c.scid[0], c.scid[1] = u8(i), 0x51
		slots[i] = listener_slot_take(&s)
	}

	table_refuse = true

	for &c, i in conns {
		listener_slot_fill(&s, slots[i], &c)
	}

	testing.expect_value(t, s.unindexed, COUNT)

	// While the allocator refuses, a step tries one connection: the 40 cost
	// it no more than one's attempts.
	for _ in 0 ..< 3 {
		table_refusals = 0
		_, _, _ = listener_step_once(&s, true)
		testing.expectf(t, table_refusals <= 2, "a step under refusal tried %d allocations", table_refusals)
	}

	testing.expect_value(t, s.unindexed, COUNT)
	table_refuse = false
	_, _, _ = listener_step_once(&s, true)
	testing.expect_value(t, s.unindexed, 0)

	for &c, i in conns {
		index, owned := listener_route(&s, c.scid[:], .Handshake, {})
		testing.expect(t, owned && index == slots[i])
	}

	for i in slots {
		listener_slot_leave(&s, i)
	}
}

// After most connections left, the listener's steps give the index's record
// pages back, moving the records left on the last ones: each connection's
// chain follows its moved records, so it is still found by each of its ids
// and leaves the index whole.
@(test)
listener_steps_give_record_pages_back :: proc(t: ^testing.T) {
	COUNT :: 4000
	KEPT :: 50
	s: Listener
	s.max_connections = COUNT
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	s.have_socket = true
	s.hooks.receive = proc(socket: net.UDP_Socket, batch: []Received_Datagram) -> (int, net.UDP_Recv_Error) {
		return 0, .Would_Block
	}
	conns := make([]Server_Conn, COUNT)
	defer delete(conns)
	slots := make([]int, COUNT)
	defer delete(slots)

	for &c, i in conns {
		c.scid[0], c.scid[1], c.scid[2] = u8(i), u8(i >> 8), 0x77
		c.odcid_len = 8
		c.odcid[0], c.odcid[1], c.odcid[2] = u8(i), u8(i >> 8), 0x55
		slots[i] = listener_test_place(&s, &c)
	}

	peak := index_record_bytes(&s.index)

	// The last ones stay: their records sit on the last pages.
	for i in 0 ..< COUNT - KEPT {
		listener_slot_leave(&s, slots[i])
	}

	for _ in 0 ..< 2000 {
		_, _, _ = listener_step_once(&s, true)
	}

	records := index_record_bytes(&s.index)
	testing.expectf(t, records < peak / 10, "%d bytes of records for %d connections, %d at the peak", records, KEPT, peak)

	for i in COUNT - KEPT ..< COUNT {
		c := &conns[i]
		index, owned := listener_route(&s, c.scid[:], .Handshake, {})
		testing.expect(t, owned && index == slots[i])
		index, owned = listener_route(&s, c.odcid[:c.odcid_len], .Initial, {})
		testing.expect(t, owned && index == slots[i])
		listener_slot_leave(&s, slots[i])
	}

	testing.expect_value(t, index_count(&s.index), 0)
	testing.expect_value(t, s.index.live, 0)
}

// A handshake's age is on the monotonic clock: a step of the wall clock an
// hour on does not make a handshake admitted just now old enough for an
// unproven newcomer to displace. Before, its admission was a wall-clock
// time, and the step aged it an hour.
@(test)
listener_eviction_ages_survive_a_wall_clock_step :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	outer_tick, outer_wall := turn_begin()
	defer turn_end(outer_tick, outer_wall)
	tick, wall := turn_clock_tick(), turn_clock_wall()
	conn: Server_Conn
	conn.scid[0] = 1
	conn.admitted = tick
	i := listener_test_place(&s, &conn)
	s.touched[i] = tick
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
	turn_end(tick, time.time_add(wall, time.Hour))
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
	turn_end(time.tick_add(tick, 2 * LISTENER_EVICT_QUIET), wall)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), i)
}

// A newcomer whose address the listener cannot count (the address map has no
// room for it) is refused, as at a full table, and its slot comes back: it is
// never admitted under no address, where max_per_address could not bound it.
// Once the map has room the next one is admitted and counted. Before, a
// failed insert left the connection admitted and counted under no address.
@(test)
listener_step_refuses_a_newcomer_whose_address_cannot_be_counted :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 8
	s.max_per_address = 2
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	// The address map takes its room from the gate, the rest from the heap.
	delete(s.addresses)
	s.addresses = make(map[u32]Listener_Address, mem.Allocator{ table_gate, nil })
	probe := Admit_Probe { conns = make([]Server_Conn, 8) }
	defer delete(probe.conns)
	admit_listener(&s, &probe)
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	packet: [1200]u8

	step :: proc(s: ^Listener, from: net.Endpoint, dcid: u8, packet: []u8) {
		admit_probe.from = from
		fed_datagram = admit_initial(packet, dcid)
		_, _, _ = listener_step_once(s, true)
	}

	table_refuse = true
	step(&s, here, 1, packet[:])
	table_refuse = false
	testing.expect_value(t, listener_occupied(&s), 0)
	testing.expect_value(t, listener_address_count(&s, here), 0)
	testing.expect_value(t, len(s.addresses), 0)

	step(&s, here, 2, packet[:])
	testing.expect_value(t, listener_occupied(&s), 1)
	testing.expect_value(t, listener_address_count(&s, here), 1)
}

// The address entry admission reserved for a connection is given back when
// the connection is filed, whether or not it was filed under its address (a
// connection that is dead or has no peer yet counts under none): no entry
// outlives what it holds. Before, the reservation was given back only on a
// first filing under the address, and these entries stayed for good.
@(test)
listener_fill_gives_its_address_reservation_back :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 8
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	mark := listener_address_mark(here.address)

	// Filed under its address: the reservation becomes its count.
	alive: Server_Conn
	alive.peer, alive.have_peer = here, true
	copy(alive.scid[:], "peer-a-scid-0001")
	testing.expect(t, listener_address_reserve(&s, mark))
	at := listener_slot_take(&s)
	listener_slot_fill(&s, at, &alive, mark)
	testing.expect_value(t, listener_address_count(&s, here), 1)
	testing.expect_value(t, s.addresses[mark].reserved, 0)
	listener_slot_leave(&s, at)
	testing.expect_value(t, len(s.addresses), 0)

	// Filed with no peer: under no address, and the entry goes.
	lost: Server_Conn
	copy(lost.scid[:], "peer-b-scid-0002")
	testing.expect(t, listener_address_reserve(&s, mark))
	at = listener_slot_take(&s)
	listener_slot_fill(&s, at, &lost, mark)
	testing.expect_value(t, len(s.addresses), 0)
	listener_slot_leave(&s, at)
}

// Each address spends its own refusal budget before the listener's. A full
// table of LISTENER_REFUSAL_ADDRESSES gives the entry spent from the longest
// ago to a newcomer, and its address starts again from a full budget: the
// table never grows, and never leaves an address without one.
@(test)
listener_refusal_budgets_by_address_in_a_fixed_table :: proc(t: ^testing.T) {
	s: Listener
	// Milliseconds of the monotonic clock, far from its zero.
	start :: i64(1_000_000)
	busy := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}

	for _ in 0 ..< LISTENER_ADDRESS_REFUSAL_BURST {
		testing.expect(t, listener_refusal_take(&s, busy, start))
	}

	testing.expect(t, !listener_refusal_take(&s, busy, start))
	// A refill is a second for one: the listener's budget refills faster
	// (LISTENER_REFUSAL_PER_SECOND), so 20 ms between the others keeps it.
	for i in 1 ..< LISTENER_REFUSAL_ADDRESSES {
		other := net.Endpoint{net.IP4_Address{10, 0, 1, u8(i)}, 1000}
		testing.expect(t, listener_refusal_take(&s, other, start + i64(i) * 20))
	}

	for entry in s.refusal_addresses {
		testing.expect(t, entry.used)
	}

	// busy's entry, spent from at start, is the one a newcomer takes.
	now := start + i64(LISTENER_REFUSAL_ADDRESSES) * 20
	newcomer := net.Endpoint{net.IP4_Address{10, 0, 2, 1}, 1000}
	testing.expect(t, listener_refusal_take(&s, newcomer, now))
	testing.expect_value(t, s.refusal_addresses[0].peer.address, newcomer.address)
	// busy takes the next oldest, the first other's, with its whole burst.
	for _ in 0 ..< LISTENER_ADDRESS_REFUSAL_BURST {
		testing.expect(t, listener_refusal_take(&s, busy, now))
	}

	testing.expect(t, !listener_refusal_take(&s, busy, now))
	testing.expect_value(t, s.refusal_addresses[1].peer.address, busy.address)
}

// A refusal the listener's budget cannot pay for is not sent, and the
// address keeps what it would have spent.
@(test)
listener_refusal_spent_budget_costs_an_address_nothing :: proc(t: ^testing.T) {
	s: Listener
	start :: i64(1_000_000)
	per_address :: LISTENER_ADDRESS_REFUSAL_BURST
	addresses :: LISTENER_REFUSAL_BURST / per_address
	#assert(addresses * per_address == LISTENER_REFUSAL_BURST)
	#assert(addresses < LISTENER_REFUSAL_ADDRESSES)

	for i in 0 ..< addresses {
		from := net.Endpoint{net.IP4_Address{10, 0, 0, u8(i)}, 1000}

		for _ in 0 ..< per_address {
			testing.expect(t, listener_refusal_take(&s, from, start))
		}
	}

	late := net.Endpoint{net.IP4_Address{10, 0, 1, 1}, 1000}
	testing.expect(t, !listener_refusal_take(&s, late, start))
	testing.expect_value(t, s.refusal_addresses[addresses].peer.address, late.address)
	testing.expect_value(t, s.refusal_addresses[addresses].tokens, u64(per_address) * 1000)
}
