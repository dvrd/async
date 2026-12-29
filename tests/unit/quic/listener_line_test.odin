package quic

import "core:net"
import "core:testing"
import "core:time"

LINE_CONNECTIONS :: 8

Line_Fed :: struct {
	client: int,
	mark:   u8,
}

Line_Seen :: struct {
	conn: int,
	mark: u8,
}

Line_Probe :: struct {
	listener:    Listener,
	conns:       [LINE_CONNECTIONS]Server_Conn,
	made:        int,
	fed:         [dynamic; 32]Line_Fed,
	seen:        [dynamic; 32]Line_Seen,
	places:      int,
	asked:       int,
	released:    int,
	refused:     int,
	noise:       int,
	refuses:     bool,
	unvalidated: bool,
	expired:     bool,
	tick:        time.Tick,
	wall:        time.Time,
}

@(thread_local)
line_probe: ^Line_Probe

line_client :: proc(client: int) -> net.Endpoint {
	return {net.IP4_Address{10, 0, 0, u8(client % 10)}, 1000}
}

line_probe_make :: proc(connections := LINE_CONNECTIONS) -> ^Line_Probe {
	p := new(Line_Probe)
	line_probe = p
	p.tick, p.wall = turn_begin()
	s := &p.listener
	s.max_connections = connections
	listener_table_init(s)
	s.have_socket = true
	s.hooks.receive = proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		p := line_probe

		if len(p.fed) == 0 {
			if p.noise == 0 {
				return 0, .Would_Block
			}

			p.noise -= 1
			receive_batch_put(&batch[0], 1, line_client(0), nil, {}, nil)

			return 1, nil
		}

		next := p.fed[0]
		ordered_remove(&p.fed, 0)
		datagram := admit_initial(batch[0].bytes, u8(next.client))
		datagram[len(datagram) - 1] = next.mark
		receive_batch_put(&batch[0], len(datagram), line_client(next.client), nil, {}, nil)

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
		if line_probe.expired {
			return {refused = true}, false
		}

		return {validated = !line_probe.unvalidated}, true
	}
	s.hooks.may_admit = proc(user: rawptr, reserved: ^bool) -> Handshake_Admission {
		p := line_probe
		p.asked += 1

		if p.refuses {
			return .Refused
		}

		if p.places == 0 {
			return .Deferred
		}

		p.places -= 1
		reserved^ = true

		return .Admitted
	}
	s.hooks.release_reservation = proc(user: rawptr, reserved: bool) {
		assert(reserved)
		line_probe.places += 1
		line_probe.released += 1
	}
	s.hooks.accept = proc(
		user: rawptr,
		admission: Retry_Admission,
		relaxed, reserved: bool,
	) -> ^Server_Conn {
		assert(reserved)
		p := line_probe
		conn := &p.conns[p.made]
		conn.scid[0], conn.scid[1] = u8(p.made), 0xad
		p.made += 1

		return conn
	}
	s.hooks.ingest = proc(conn: ^Server_Conn, datagram: []u8) {
		p := line_probe

		if conn.odcid_len == 0 {
			view, _, _ := packet_decode_v1(datagram, SERVER_CID_LEN)
			conn.odcid_len = copy(conn.odcid[:], view.invariant.destination_id)
		}

		append(&p.seen, Line_Seen{conn.index, datagram[len(datagram) - 1]})
	}
	s.hooks.refuse = proc(
		user: rawptr,
		packet: []u8,
		from: net.Endpoint,
		local: net.Address,
		metadata: net.UDP_Metadata,
		admission: Retry_Admission,
	) {
		line_probe.refused += 1
	}

	return p
}

line_probe_free :: proc(p: ^Line_Probe) {
	listener_line_end(&p.listener)
	listener_table_destroy(&p.listener)
	turn_end(p.tick, p.wall)
	free(p)
}

line_feed :: proc(p: ^Line_Probe, client: int, mark: u8 = 0) {
	append(&p.fed, Line_Fed{client, mark})
	line_run(p)
}

line_run :: proc(p: ^Line_Probe) {
	for _ in 0 ..< 64 {
		if _, drained := listener_step_drained(&p.listener); drained {
			return
		}
	}

	panic("the listener never came to rest")
}

line_open :: proc(p: ^Line_Probe, places: int) {
	p.places += places
	listener_line_wake(&p.listener)
	line_run(p)
}

line_later :: proc(wait: time.Duration) {
	assert(turn_tick != {})
	turn_tick._nsec += i64(wait)
}

@(test)
listener_line_holds_a_proven_client_until_a_place_is_free :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line_feed(p, 1, 7)
	testing.expect_value(t, p.listener.line.count, 1)
	testing.expect_value(t, listener_occupied(&p.listener), 0)
	testing.expect_value(t, len(p.listener.free), 1)

	line_open(p, 1)
	testing.expect_value(t, p.listener.line.count, 0)
	testing.expect_value(t, listener_occupied(&p.listener), 1)
	testing.expect_value(t, p.conns[0].peer, line_client(1))
	testing.expect_value(t, p.conns[0].bytes_in, 1200)
	testing.expect_value(t, len(p.seen), 1)
	testing.expect_value(t, p.seen[0], Line_Seen{0, 7})
	testing.expect_value(t, p.places, 0)
	testing.expect_value(t, p.released, 0)
}

@(test)
listener_line_takes_only_clients_that_proved_their_address :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	p.unvalidated = true
	line_feed(p, 1)
	testing.expect_value(t, p.listener.line.count, 0)

	p.unvalidated = false
	p.listener.draining = true
	line_feed(p, 1)
	testing.expect_value(t, p.listener.line.count, 0)

	p.listener.draining = false
	line_feed(p, 1)
	testing.expect_value(t, p.listener.line.count, 1)
}

@(test)
listener_line_serves_clients_in_the_order_they_came :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)

	for client in 1 ..= 3 {
		line_feed(p, client)
	}

	p.places = 1
	listener_line_wake(&p.listener)
	line_feed(p, 4)
	testing.expect_value(t, p.made, 1)
	testing.expect_value(t, p.listener.line.count, 3)

	for made in 2 ..= 4 {
		line_open(p, 1)
		testing.expect_value(t, p.made, made)
	}

	for client in 1 ..= 4 {
		testing.expect_value(t, p.conns[client - 1].peer, line_client(client))
	}

	testing.expect_value(t, p.places, 0)
	testing.expect_value(t, p.listener.line.count, 0)
}

@(test)
listener_line_hands_a_client_all_it_sent_with_one_place :: proc(t: ^testing.T) {
	p := line_probe_make(connections = 16)
	defer line_probe_free(p)

	for mark in u8(1) ..= 3 {
		for client in 1 ..= 3 {
			line_feed(p, client, mark)
		}
	}

	testing.expect_value(t, p.listener.line.count, 9)

	for client in 1 ..= 3 {
		line_open(p, 1)
		testing.expect_value(t, p.made, client)
		testing.expect_value(t, p.listener.line.count, 9 - 3 * client)
		testing.expect_value(t, len(p.seen), 3 * client)
	}

	for seen, i in p.seen {
		testing.expect_value(t, seen, Line_Seen{i / 3, u8(i % 3) + 1})
	}

	testing.expect_value(t, p.places, 0)
	testing.expect(t, p.listener.line.last == nil, "nobody is last in an empty line")
	line_feed(p, 4)
	line_feed(p, 5)
	testing.expect(t, p.listener.line.first.next == p.listener.line.last, "the line goes on")
}

@(test)
listener_line_gather_keeps_the_order_of_the_others :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line := &p.listener.line

	for client in ([]int{1, 2, 1, 3, 1, 2, 1}) {
		line_feed(p, client)
	}

	listener_line_gather(line)
	waiter := line.first

	for client in ([]int{1, 1, 1, 1, 2, 3, 2}) {
		testing.expect_value(t, waiter.from, line_client(client))
		testing.expect(t, waiter.next != nil || waiter == line.last)
		waiter = waiter.next
	}

	testing.expect(t, waiter == nil, "nobody was added")
}

@(test)
listener_line_tells_connections_of_one_address_apart :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	testing.expect_value(t, line_client(11), line_client(1))

	for client, i in ([]int{1, 2, 11, 1}) {
		line_feed(p, client, u8(i))
	}

	for _ in 0 ..< 3 {
		line_open(p, 1)
	}

	testing.expect_value(t, p.made, 3)
	testing.expect_value(t, len(p.seen), 4)

	for seen, i in ([]Line_Seen{{0, 0}, {0, 3}, {1, 1}, {2, 2}}) {
		testing.expect_value(t, p.seen[i], seen)
	}
}

@(test)
listener_line_takes_turns_with_a_busy_socket :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line_feed(p, 1)
	p.noise = 1000
	p.places = 1
	listener_line_wake(&p.listener)

	for _ in 0 ..< 2 {
		_, _ = listener_step_drained(&p.listener)
	}

	testing.expect_value(t, p.made, 1)
	testing.expect(t, p.noise < 1000, "the socket was read as well")
	testing.expect(t, p.noise > 0, "the socket never ran dry")
}

@(test)
listener_line_leaves_the_socket_its_turn_while_places_are_free :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)

	for client in 1 ..= 5 {
		line_feed(p, client)
	}

	p.noise = 1000
	p.places = 5
	listener_line_wake(&p.listener)

	for _ in 0 ..< 2 {
		_, _ = listener_step_drained(&p.listener)
	}

	testing.expect(t, p.listener.line.count > 0, "the line is not over yet")
	testing.expect(t, p.noise < 1000, "the socket was read")
}

@(test)
listener_line_lets_a_client_pass_that_needs_no_proof :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line_feed(p, 1)
	p.places = 1
	p.unvalidated = true
	line_feed(p, 2)
	testing.expect_value(t, p.made, 1)
	testing.expect_value(t, p.conns[0].peer, line_client(2))
	testing.expect_value(t, p.listener.line.count, 1)
}

@(test)
listener_line_asks_for_a_place_every_few_milliseconds :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	_, waits := listener_line_due(&p.listener)
	testing.expect(t, !waits, "nobody waits")

	line_feed(p, 1)
	asked := p.asked
	wait: time.Duration
	wait, waits = listener_line_due(&p.listener)
	testing.expect(t, waits && wait == LISTENER_LINE_RETRY)

	line_later(LISTENER_LINE_RETRY - 1)
	line_run(p)
	testing.expect_value(t, p.asked, asked)
	wait, waits = listener_line_due(&p.listener)
	testing.expect(t, waits && wait == 1)

	line_later(1)
	wait, waits = listener_line_due(&p.listener)
	testing.expect(t, waits && wait == 0)
	line_run(p)
	testing.expect_value(t, p.asked, asked + 1)

	listener_line_wake(&p.listener)
	wait, waits = listener_line_due(&p.listener)
	testing.expect(t, waits && wait == 0)
	line_run(p)
	testing.expect_value(t, p.asked, asked + 2)
}

@(test)
listener_line_lets_a_client_go_that_waited_too_long :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line_feed(p, 1)
	line_feed(p, 2)
	p.listener.line.first.since = turn_clock_tick()
	p.listener.line.last.since = turn_clock_tick()
	p.listener.line.last.since._nsec += 1
	line_later(LISTENER_LINE_WAIT)
	line_open(p, 2)
	testing.expect_value(t, p.listener.line.count, 0)
	testing.expect_value(t, p.made, 1)
	testing.expect_value(t, p.conns[0].peer, line_client(2))
	testing.expect_value(t, p.places, 1)
}

@(test)
listener_line_has_room_for_two_packets_for_each_free_connection :: proc(t: ^testing.T) {
	p := line_probe_make(connections = 3)
	defer line_probe_free(p)
	p.places = 1

	for client in 1 ..= 6 {
		line_feed(p, client)
	}

	testing.expect_value(t, listener_occupied(&p.listener), 1)
	testing.expect_value(t, p.listener.line.count, 4)
}

@(test)
listener_line_has_a_limit_of_its_own :: proc(t: ^testing.T) {
	p := line_probe_make(connections = 2 * LISTENER_LINE)
	defer line_probe_free(p)
	datagram := [4]u8{1, 2, 3, 4}

	for client in 0 ..< LISTENER_LINE {
		from := net.Endpoint{net.IP4_Loopback, client}
		testing.expect(t, listener_line_join(&p.listener, datagram[:], from, nil, {}))
	}

	testing.expect(t, !listener_line_join(&p.listener, datagram[:], line_client(1), nil, {}))
	testing.expect_value(t, p.listener.line.count, LISTENER_LINE)
	testing.expect_value(t, p.listener.line.last.from.port, LISTENER_LINE - 1)
	listener_line_end(&p.listener)
	testing.expect_value(t, p.listener.line, Listener_Line{})
}

@(test)
listener_line_ends_with_its_listener :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line_feed(p, 1)
	line_feed(p, 2)
	testing.expect_value(t, p.listener.line.count, 2)
	p.listener.have_socket = false
	listener_close(&p.listener)
	testing.expect_value(t, p.listener.line, Listener_Line{})
}

@(test)
listener_line_ends_before_the_proof_of_an_address_is_too_old :: proc(t: ^testing.T) {
	third_repeat := (1 + 2 + 4) * time.Second
	oldest := third_repeat + LISTENER_LINE_WAIT
	testing.expect(t, LISTENER_RETRY_MAX_AGE > i64(oldest / time.Second))
}

@(test)
listener_line_without_memory_leaves_a_client_out :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	allocator := p.listener.allocator
	p.listener.allocator = { table_gate, nil }
	table_refuse = true
	datagram := [4]u8{1, 2, 3, 4}
	testing.expect(t, !listener_line_join(&p.listener, datagram[:], line_client(1), nil, {}))
	testing.expect_value(t, p.listener.line, Listener_Line{})
	table_refuse = false
	p.listener.allocator = allocator
	testing.expect(t, listener_line_join(&p.listener, datagram[:], line_client(1), nil, {}))
	testing.expect_value(t, string(listener_waiter_datagram(p.listener.line.first)), "\x01\x02\x03\x04")
}

@(test)
listener_line_gives_a_place_back_that_nobody_took :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line_feed(p, 1)
	p.expired = true
	line_open(p, 1)
	testing.expect_value(t, p.listener.line.count, 0)
	testing.expect_value(t, p.made, 0)
	testing.expect_value(t, p.released, 1)
	testing.expect_value(t, p.places, 1)
}

@(test)
listener_line_tells_clients_that_are_refused :: proc(t: ^testing.T) {
	p := line_probe_make()
	defer line_probe_free(p)
	line_feed(p, 1)
	line_feed(p, 2)
	testing.expect_value(t, p.refused, 0)
	p.refuses = true
	line_open(p, 0)
	testing.expect_value(t, p.refused, 2)
	testing.expect_value(t, p.listener.line.count, 0)
	testing.expect_value(t, p.made, 0)
}
