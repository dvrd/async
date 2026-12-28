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

listener_test_place :: proc(s: ^Listener, conn: ^Server_Conn) -> int {
	i := listener_slot_take(s)
	assert(i >= 0)
	listener_slot_fill(s, i, conn)
	return i
}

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
		index, owned = listener_route(&s, conns[i].odcid[:conns[i].odcid_len], .Handshake, from)
		testing.expect(t, !owned && index == -1)
	}

	index, owned := listener_route(&s, conns[0].scid[:], .Handshake, {net.IP4_Loopback, 2})
	testing.expect(t, owned && index == -1)

	listener_slot_leave(&s, a)
	index, owned = listener_route(&s, conns[0].scid[:], .Handshake, from)
	testing.expect(t, !owned && index == -1)
	index, owned = listener_route(&s, conns[1].scid[:], .Handshake, from)
	testing.expect(t, owned && index == b)
	testing.expect_value(t, index_count(&s.index), 2)
}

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

@(test)
listener_pressure_counts_its_own_table_and_what_the_host_holds :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 4
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conns: [4]Server_Conn
	host := false

	testing.expect(t, !listener_pressed(&s), "an empty table without a host")
	s.hooks.user = &host
	s.hooks.pressed = proc(user: rawptr) -> bool {
		return (cast(^bool)user)^
	}
	testing.expect(t, !listener_pressed(&s), "the host has room")
	host = true
	testing.expect(t, listener_pressed(&s), "the host ran short with the listener's table empty")
	host = false

	for &c, i in conns[:3] {
		c.scid[0] = u8(i + 1)
		listener_test_place(&s, &c)
		testing.expect_value(t, listener_pressed(&s), i == 2)
	}

	conns[0].validated = true
	listener_slot_update(&s, 0)
	testing.expect(t, !listener_pressed(&s), "one of the three proved its address")
	conns[3].scid[0], conns[3].validated = 4, true
	listener_test_place(&s, &conns[3])
	testing.expect(t, listener_pressed(&s), "a full table")
}

@(test)
listener_retry_above_yields_to_a_pressed_host :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 8
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	conns: [2]Server_Conn
	host := false

	testing.expect(t, !listener_below_retry(&s), "zero asks everyone")
	s.retry_above = 2
	testing.expect(t, listener_below_retry(&s), "below the host's threshold")
	s.hooks.user = &host
	s.hooks.pressed = proc(user: rawptr) -> bool {
		return (cast(^bool)user)^
	}
	testing.expect(t, listener_below_retry(&s), "the host has room")
	host = true
	testing.expect(t, !listener_below_retry(&s), "the host ran short below the threshold")
	host = false

	for &c, i in conns {
		c.scid[0] = u8(i + 1)
		listener_test_place(&s, &c)
	}

	testing.expect(t, !listener_below_retry(&s), "at the threshold")
}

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
	listener_slot_update(&s, 0, touched = true)
	testing.expect_value(t, listener_evict_candidate(&s), 1)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), 1)

	for &c, i in conns {
		c.validated = true
		s.touched[i] = time.tick_now()
		listener_slot_update(&s, i)
	}

	testing.expect_value(t, listener_unvalidated(&s), 0)
	testing.expect_value(t, listener_evict_candidate(&s), -1)
	s.touched[list_front(s.lists[.Validated])] = old
	testing.expect_value(t, listener_evict_candidate(&s), int(list_front(s.lists[.Validated])))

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

@(test)
listener_inbox_keeps_order_and_drops_when_full :: proc(t: ^testing.T) {
	inbox := new(Listener_Inbox)
	defer free(inbox)
	s: Listener
	s.inbox = inbox
	buf: [CONNECTION_MAX_DATAGRAM]u8

	_, _, _, _, taken := listener_inbox_take(&s, buf[:])
	testing.expect(t, !taken)

	for i in 0 ..< LISTENER_INBOX {
		packet := [3]u8{u8(i), 1, 2}
		from := net.Endpoint{net.IP4_Loopback, 1000 + i}
		testing.expect(t, listener_deliver(&s, packet[:], from, nil, {}))
	}

	testing.expect(t, !listener_deliver(&s, []u8{9}, {}, nil, {}))
	too_big: [CONNECTION_MAX_RECEIVE + 1]u8
	_, _, _, _, taken = listener_inbox_take(&s, buf[:])
	testing.expect(t, taken)
	testing.expect(t, !listener_deliver(&s, too_big[:], {}, nil, {}))

	for i in 1 ..< LISTENER_INBOX {
		n, from, _, _, ok := listener_inbox_take(&s, buf[:])
		testing.expect(t, ok && n == 3 && buf[0] == u8(i))
		testing.expect_value(t, from.port, 1000 + i)
	}

	_, _, _, _, taken = listener_inbox_take(&s, buf[:])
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
	local: net.Address,
	metadata: net.UDP_Metadata,
) -> bool {
	probe := cast(^Forward_Probe)user
	probe.calls += 1
	probe.shard = shard
	probe.n = len(packet)
	return !probe.missing
}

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

	testing.expect(t, listener_forward(&s, view, packet[:], {}, nil, {}))
	testing.expect(t, probe.calls == 1 && probe.shard == 2 && probe.n == 5)

	cid[LISTENER_SHARD_BYTE] = 1
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, nil, {}))
	cid[LISTENER_SHARD_BYTE] = 3
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, nil, {}))
	cid[LISTENER_SHARD_BYTE] = 0
	view.invariant.destination_id = cid[:8]
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, nil, {}))
	view.invariant.destination_id = cid[:]
	cid[LISTENER_SHARD_BYTE] = 2
	view.kind = .Handshake
	testing.expect(t, listener_forward(&s, view, packet[:], {}, nil, {}))
	view.kind = .Initial
	testing.expect(t, listener_forward(&s, view, packet[:], {}, nil, {}))
	view.kind = .One_RTT
	probe.missing = true
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, nil, {}))
	probe.missing = false
	s.shards = 1
	testing.expect(t, !listener_forward(&s, view, packet[:], {}, nil, {}))
	testing.expect_value(t, probe.calls, 4)
}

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
	receive_batch_put(&batch[0], n, {net.IP4_Loopback, 4433}, nil, {}, nil)
	return 1, nil
}

@(thread_local)
reset_ended: ^Server_Conn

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
		receive_batch_put(&batch[0], 1, {}, nil, {}, nil)
		return 1, nil
	}

	for _ in 0 ..< LISTENER_INBOX {
		assert(listener_deliver(&s, []u8{'i'}, {}, nil, {}))
	}

	socket_left = 3
	buf: [CONNECTION_MAX_DATAGRAM]u8
	got: [8]u8

	for &g in got {
		n, _, _, _, e := listener_receive(&s, buf[:])
		assert(e == nil && n == 1)
		g = buf[0]
	}

	testing.expectf(t, string(got[:]) == "sisisiii", "order %s", string(got[:]))
	refill := LISTENER_INBOX - 5
	testing.expect_value(t, int(inbox.count), refill)

	for _ in 0 ..< refill {
		n, _, _, _, e := listener_receive(&s, buf[:])
		testing.expect(t, e == nil && n == 1 && buf[0] == 'i')
	}

	_, _, _, _, e := listener_receive(&s, buf[:])
	testing.expect(t, e != nil, "nothing left anywhere")
}

@(thread_local)
socket_left: int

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
	tick, wall := turn_begin()
	defer turn_end(tick, wall)
	turn_tick = now
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
	testing.expect_value(t, listener_evict_candidate(&s), 0)
	testing.expect(t, listener_table_visits <= 3, "a choice of victim weighs list fronts only")
}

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
@(thread_local)
table_refusals: int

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

	b.admitted = time.tick_add(now, -200 * time.Millisecond)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
}

@(test)
listener_zero_value_has_no_victim :: proc(t: ^testing.T) {
	s: Listener
	testing.expect_value(t, listener_evict_candidate(&s), -1)
	testing.expect_value(t, listener_evict_candidate(&s, newcomer_validated = false), -1)
	testing.expect_value(t, listener_slot_take(&s), -1)
}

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
		receive_batch_put(&batch[0], n, admit_probe.from, nil, {}, nil)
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
		local: net.Address,
		datagram_size: int,
		reset: ^Reset_Secrets,
		shard: Maybe(u8),
	) -> (Retry_Admission, bool) {
		return {validated = admit_probe.validated}, true
	}
	s.hooks.may_admit = proc(user: rawptr, reserved: ^bool) -> Handshake_Admission {
		return .Refused if admit_probe.refuse_admit else .Admitted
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
	step(&s, here, 3, packet[:])
	testing.expect_value(t, listener_occupied(&s), 2)
	testing.expect_value(t, s.refused_address, u64(1))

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
	testing.expect_value(t, len(s.peers), made + 1)
	testing.expect_value(t, len(s.free), 1)
	step(&s, there, 6, packet[:])
	testing.expect_value(t, listener_occupied(&s), 3)
	testing.expect_value(t, len(s.free), 0)
	testing.expect_value(t, listener_address_count(&s, there), 1)
}

@(thread_local)
evicted_probe: ^Server_Conn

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
		s.slots[at].peer_mark = shared
		listener_slot_fill(&s, at, &c)
	}

	testing.expect_value(t, listener_address_marked(&s, shared), 2)
	testing.expect_value(t, listener_address_victim(&s, here), 1)
	listener_slot_leave(&s, 1)
	testing.expect_value(t, listener_address_victim(&s, here), -1)
}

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

	c.migration.local[0] = {}
	c.migration.local[2] = {used = true, n = 8}
	c.migration.local[2].id[0] = 0x33
	third := c.migration.local[2].id
	listener_slot_update(&s, i)
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, first[:8], found[:]), 0)
	testing.expect_value(t, index_lookup(&s.index, .Connection_Id, third[:8], found[:]), 1)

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

@(test)
listener_step_counts_an_ipv6_prefix_as_one_address :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 8
	s.max_per_address = 2
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	probe := Admit_Probe { conns = make([]Server_Conn, 8) }
	defer delete(probe.conns)
	admit_listener(&s, &probe)
	first := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 1}, 1000}
	second := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 2}, 1000}
	third := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 9, 9, 9, 9}, 1000}
	elsewhere := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 3, 0, 0, 0, 1}, 1000}
	packet: [1200]u8

	step :: proc(s: ^Listener, from: net.Endpoint, dcid: u8, packet: []u8) {
		admit_probe.from = from
		fed_datagram = admit_initial(packet, dcid)
		_, _, _ = listener_step_once(s, true)
	}

	step(&s, first, 1, packet[:])
	step(&s, second, 2, packet[:])
	testing.expect_value(t, listener_occupied(&s), 2)
	testing.expect_value(t, listener_address_count(&s, first), 2)
	testing.expect_value(t, listener_address_count(&s, third), 2)
	step(&s, third, 3, packet[:])
	testing.expect_value(t, listener_occupied(&s), 2)
	testing.expect_value(t, s.refused_address, u64(1))

	testing.expect_value(t, listener_address_count(&s, elsewhere), 0)
	step(&s, elsewhere, 4, packet[:])
	testing.expect_value(t, listener_occupied(&s), 3)
	testing.expect_value(t, listener_address_count(&s, elsewhere), 1)
	testing.expect_value(t, s.refused_address, u64(1))
}

@(test)
listener_address_victim_is_any_unvalidated_slot_of_the_ipv6_prefix :: proc(t: ^testing.T) {
	s: Listener
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	spoofed := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 1}, 1000}
	proven := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, 2}, 1000}
	elsewhere := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 3, 0, 0, 0, 1}, 1000}
	conn: Server_Conn
	conn.scid[0] = 1
	conn.have_peer = true
	conn.peer = spoofed
	at := listener_test_place(&s, &conn)
	testing.expect_value(t, listener_address_victim(&s, proven), at)
	testing.expect_value(t, listener_address_victim(&s, elsewhere), -1)
}

@(test)
listener_refusal_budgets_an_ipv6_prefix_as_one_address :: proc(t: ^testing.T) {
	s: Listener
	start :: i64(1_000_000)

	for i in 0 ..< LISTENER_ADDRESS_REFUSAL_BURST {
		from := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 0, 0, 0, u16be(i + 1)}, 1000}
		testing.expect(t, listener_refusal_take(&s, from, start))
	}

	late := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 2, 7, 7, 7, 7}, 1000}
	testing.expect(t, !listener_refusal_take(&s, late, start))
	testing.expect(t, !s.refusal_addresses[1].used)
	elsewhere := net.Endpoint{net.IP6_Address{0x2001, 0xdb8, 1, 3, 0, 0, 0, 1}, 1000}
	testing.expect(t, listener_refusal_take(&s, elsewhere, start))
	v4 := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	neighbour := net.Endpoint{net.IP4_Address{10, 0, 0, 2}, 1000}

	for _ in 0 ..< LISTENER_ADDRESS_REFUSAL_BURST {
		testing.expect(t, listener_refusal_take(&s, v4, start))
	}

	testing.expect(t, !listener_refusal_take(&s, v4, start))
	testing.expect(t, listener_refusal_take(&s, neighbour, start))
}

@(test)
listener_step_refuses_a_newcomer_whose_address_cannot_be_counted :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 8
	s.max_per_address = 2
	listener_table_init(&s)
	defer listener_table_destroy(&s)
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

@(test)
listener_fill_gives_its_address_reservation_back :: proc(t: ^testing.T) {
	s: Listener
	s.max_connections = 8
	listener_table_init(&s)
	defer listener_table_destroy(&s)
	here := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}
	mark := listener_address_mark(here.address)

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

	lost: Server_Conn
	copy(lost.scid[:], "peer-b-scid-0002")
	testing.expect(t, listener_address_reserve(&s, mark))
	at = listener_slot_take(&s)
	listener_slot_fill(&s, at, &lost, mark)
	testing.expect_value(t, len(s.addresses), 0)
	listener_slot_leave(&s, at)
}

@(test)
listener_refusal_budgets_by_address_in_a_fixed_table :: proc(t: ^testing.T) {
	s: Listener
	start :: i64(1_000_000)
	busy := net.Endpoint{net.IP4_Address{10, 0, 0, 1}, 1000}

	for _ in 0 ..< LISTENER_ADDRESS_REFUSAL_BURST {
		testing.expect(t, listener_refusal_take(&s, busy, start))
	}

	testing.expect(t, !listener_refusal_take(&s, busy, start))
	for i in 1 ..< LISTENER_REFUSAL_ADDRESSES {
		other := net.Endpoint{net.IP4_Address{10, 0, 1, u8(i)}, 1000}
		testing.expect(t, listener_refusal_take(&s, other, start + i64(i) * 20))
	}

	for entry in s.refusal_addresses {
		testing.expect(t, entry.used)
	}

	now := start + i64(LISTENER_REFUSAL_ADDRESSES) * 20
	newcomer := net.Endpoint{net.IP4_Address{10, 0, 2, 1}, 1000}
	testing.expect(t, listener_refusal_take(&s, newcomer, now))
	testing.expect_value(t, s.refusal_addresses[0].peer.address, newcomer.address)
	for _ in 0 ..< LISTENER_ADDRESS_REFUSAL_BURST {
		testing.expect(t, listener_refusal_take(&s, busy, now))
	}

	testing.expect(t, !listener_refusal_take(&s, busy, now))
	testing.expect_value(t, s.refusal_addresses[1].peer.address, busy.address)
}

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

@(test)
turn_clocks_read_lazily_and_anchor_the_wall :: proc(t: ^testing.T) {
	outer_tick, outer_wall := turn_begin()
	defer turn_end(outer_tick, outer_wall)
	tick, wall := turn_clock_tick(), turn_clock_wall()

	turn_refresh()
	testing.expect(t, turn_stale, "the refresh did not leave the read to the next use")
	testing.expect(t, turn_tick == tick, "the refresh read the clock")
	time.sleep(time.Millisecond)
	testing.expect(t, time.tick_diff(tick, turn_clock_tick()) > 0, "the next use read anew")
	testing.expect(t, !turn_stale, "a stale read left")
	testing.expect(t, turn_clock_wall() == wall, "the wall clock moved within the turn")

	turn_anchor_tick = {}
	defer turn_anchor_tick = {}
	_, _ = turn_begin()
	testing.expect(t, turn_anchor_tick == turn_tick, "a turn without an anchor took none")
	testing.expect(t, turn_wall == turn_anchor_wall)

	anchor_tick, anchor_wall := turn_anchor_tick, turn_anchor_wall
	last := TURN_WALL_ANCHOR - 1
	testing.expect_value(t, turn_wall_at(time.tick_add(anchor_tick, last)), time.time_add(anchor_wall, last))
	testing.expect(t, turn_anchor_tick == anchor_tick, "the wall clock was read again too early")
	late := time.tick_add(anchor_tick, TURN_WALL_ANCHOR)
	testing.expect(t, turn_wall_at(late) == turn_anchor_wall)
	testing.expect(t, turn_anchor_tick == late, "the wall clock was not read again")
}

@(test)
listener_past_its_planned_reserve_refuses_and_allocates_nothing :: proc(t: ^testing.T) {
	RESERVE :: 3
	s: Listener
	s.max_connections = 8
	{
		context.allocator = mem.Allocator{ table_gate, nil }
		listener_table_init(&s)
	}
	defer listener_table_destroy(&s)
	testing.expect(t, listener_table_reserve(&s, RESERVE))
	testing.expect_value(t, s.capacity, RESERVE)
	probe := Admit_Probe { conns = make([]Server_Conn, 8) }
	defer delete(probe.conns)
	admit_listener(&s, &probe)
	refusals = 0
	s.hooks.refuse = proc(
		user: rawptr,
		packet: []u8,
		from: net.Endpoint,
		local: net.Address,
		metadata: net.UDP_Metadata,
		admission: Retry_Admission,
	) {
		refusals += 1
	}
	packet: [1200]u8
	table_refuse = true
	defer table_refuse = false
	table_refusals = 0

	for i in 0 ..< RESERVE + 2 {
		admit_probe.from = net.Endpoint{net.IP4_Address{10, 0, 1, u8(i + 1)}, 1000}
		fed_datagram = admit_initial(packet[:], u8(i + 1))
		_, _, _ = listener_step_once(&s, true)
	}

	testing.expect_value(t, listener_occupied(&s), RESERVE)
	testing.expect_value(t, s.refused_capacity, u64(2))
	testing.expect_value(t, refusals, 2)
	testing.expect_value(t, table_refusals, 0)
}

@(thread_local)
refusals: int
