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
	old := time.time_add(time.now(), -2 * LISTENER_EVICT_QUIET)

	for &c, i in conns {
		c.scid[0] = u8(i + 1)
		c.admitted_at = old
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
		s.touched[i] = time.now()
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
	now := time.now()
	listener_table_visits = 0

	for &c, i in conns {
		c.scid[0], c.scid[1], c.scid[2] = u8(i), u8(i >> 8), u8(i >> 16)
		// Client-chosen original ids: one prefix, a counter at the end.
		c.odcid_len = copy(c.odcid[:], "aaaaaaaaaaaaaaaaaa")
		c.odcid[c.odcid_len - 2], c.odcid[c.odcid_len - 1] = u8(i), u8(i >> 8)
		c.admitted_at = now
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

// A connection's address mark is hashed when its address changes, not on
// every update: a slot updated after each datagram and pass reuses it.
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
	conn.peer = {net.IP4_Address{10, 0, 0, 2}, 1000}
	listener_slot_update(&s, i)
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
	now := time.now()
	conns: [2]Server_Conn
	b, a := &conns[0], &conns[1]
	b.scid[0], a.scid[0] = 1, 2
	b.admitted_at = time.time_add(now, -5 * time.Second)
	a.admitted_at = time.time_add(now, -500 * time.Millisecond)
	bi := listener_test_place(&s, b)
	ai := listener_test_place(&s, a)
	s.touched[ai] = a.admitted_at
	s.touched[bi] = time.time_add(now, -100 * time.Millisecond)
	listener_slot_update(&s, bi, touched = true)
	testing.expect_value(t, int(list_front(s.lists[.Unvalidated])), ai)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), bi)
	testing.expect_value(t, listener_evict_candidate(&s), ai)

	// Both young: nobody.
	b.admitted_at = time.time_add(now, -200 * time.Millisecond)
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
