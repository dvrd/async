#+build darwin, linux
package tests

import "core:net"
import "core:testing"
import "core:time"
import "shared:async/quic"

Refusal_Probe :: struct {
	conns:        [8]quic.Server_Conn,
	next:         int,
	datagram:     []u8,
	from:         net.Endpoint,
	admission:    quic.Handshake_Admission,
	refuse_accept: bool,
	unvalidated:  bool,
	size:         int,
	tick:         time.Tick,
	wall:         time.Time,
	listeners:    []quic.Listener,
}

@(thread_local)
refusal_probe: ^Refusal_Probe

refusal_probe_make :: proc() -> ^Refusal_Probe {
	probe := new(Refusal_Probe)
	tick, wall := quic.turn_begin()
	probe.tick, probe.wall = quic.turn_clock_tick(), quic.turn_clock_wall()
	quic.turn_end(tick, wall)
	refusal_probe = probe

	return probe
}

refusal_listen :: proc(s: ^quic.Listener, port: int) -> int {
	s.endpoint = {net.IP4_Loopback, port}
	s.hooks.user = s
	s.hooks.receive = proc(
		socket: net.UDP_Socket,
		batch: []quic.Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		probe := refusal_probe

		if probe.datagram == nil {
			return 0, .Would_Block
		}

		n := copy(batch[0].bytes, probe.datagram)
		probe.datagram = nil
		quic.receive_batch_put(&batch[0], n, probe.from, nil, {}, nil)

		return 1, nil
	}
	s.hooks.authenticated = proc(datagram: []u8) -> (quic.Packet_View, bool) {
		view, _, e := quic.packet_decode_v1(datagram, quic.SERVER_CID_LEN)

		return view, e == .None
	}
	s.hooks.admit_retry = proc(
		tokens: ^quic.Retry_Tokens,
		socket: net.UDP_Socket,
		view: quic.Packet_View,
		peer: net.Endpoint,
		local: net.Address,
		datagram_size: int,
		reset: ^quic.Reset_Secrets,
		shard: Maybe(u8),
	) -> (quic.Retry_Admission, bool) {
		return {validated = !refusal_probe.unvalidated}, true
	}
	s.hooks.may_admit = proc(user: rawptr, reserved: ^bool) -> quic.Handshake_Admission {
		return refusal_probe.admission
	}
	s.hooks.accept = proc(
		user: rawptr,
		admission: quic.Retry_Admission,
		relaxed, reserved: bool,
	) -> ^quic.Server_Conn {
		probe := refusal_probe

		if probe.refuse_accept {
			return nil
		}

		conn := &probe.conns[probe.next]
		conn.scid[0], conn.scid[1] = u8(probe.next), 0xad
		conn.adopted = true
		probe.next += 1

		return conn
	}
	s.hooks.in_flight = proc(conn: ^quic.Server_Conn) -> bool {
		return true
	}
	s.hooks.refuse = proc(
		user: rawptr,
		packet: []u8,
		from: net.Endpoint,
		local: net.Address,
		metadata: net.UDP_Metadata,
		admission: quic.Retry_Admission,
	) {
		probe := refusal_probe
		tick, wall := quic.turn_begin()
		quic.turn_end(probe.tick, probe.wall)
		_ = quic.listener_refuse_stateless(cast(^quic.Listener)user, packet, from, local)
		quic.turn_end(tick, wall)
	}
	s.hooks.address_count = proc(user: rawptr, mark: u32) -> int {
		count := 0

		for &other in refusal_probe.listeners {
			if rawptr(&other) != user {
				count += quic.listener_address_marked(&other, mark)
			}
		}

		return count
	}
	bound, ok := quic.listener_listen(s)
	assert(ok)

	return bound
}

refusal_feed :: proc(s: ^quic.Listener, from: net.Endpoint) {
	packet: [1200]u8
	header := []u8{
		0xc3, 0, 0, 0, 1,
		8, 0x83, 1, 2, 3, 4, 5, 6, 7,
		8, 9, 9, 9, 9, 9, 9, 9, 9,
		0, 0x44, 0x96,
	}
	copy(packet[:], header)
	size := refusal_probe.size if refusal_probe.size > 0 else len(packet)
	refusal_probe.datagram = packet[:size]
	defer refusal_probe.datagram = nil
	refusal_probe.from = from
	_, _, _ = quic.listener_step_once(s, true)
	assert(refusal_probe.datagram == nil)
}

REFUSAL_BUSY :: net.Endpoint{net.IP4_Address{127, 0, 0, 1}, 4433}
REFUSAL_OTHER :: net.Endpoint{net.IP4_Address{127, 0, 0, 2}, 4433}
REFUSAL_HOLDER :: net.Endpoint{net.IP4_Address{127, 0, 0, 3}, 4433}

refusal_expect_own_budget :: proc(t: ^testing.T, s: ^quic.Listener, loc := #caller_location) {
	admitted := s.admitted

	for _ in 0 ..= quic.LISTENER_ADDRESS_REFUSAL_BURST {
		refusal_feed(s, REFUSAL_BUSY)
	}

	burst := u64(quic.LISTENER_ADDRESS_REFUSAL_BURST)
	left := u64(quic.LISTENER_REFUSAL_BURST - quic.LISTENER_ADDRESS_REFUSAL_BURST)
	testing.expect_value(t, s.refusals_sent, burst, loc = loc)
	testing.expect_value(t, s.refusals_limited, u64(1), loc = loc)
	testing.expect_value(t, s.refusals.tokens, left * 1000, loc = loc)
	testing.expect_value(t, s.admitted, admitted, loc = loc)
}

refusal_expect_other_told :: proc(t: ^testing.T, s: ^quic.Listener, loc := #caller_location) {
	sent := s.refusals_sent
	refusal_feed(s, REFUSAL_OTHER)
	testing.expect_value(t, s.refusals_sent, sent + 1, loc = loc)
}

@(test)
listener_refusals_at_an_address_limit_spend_the_address_budget :: proc(t: ^testing.T) {
	probe := refusal_probe_make()
	defer free(probe)
	s := new(quic.Listener)
	defer free(s)
	s.max_per_address = 1
	refusal_listen(s, 0)
	defer quic.listener_close(s)
	refusal_feed(s, REFUSAL_BUSY)
	testing.expect_value(t, quic.listener_address_count(s, REFUSAL_BUSY), 1)

	refusal_expect_own_budget(t, s)
	testing.expect_value(t, s.refused_address, u64(quic.LISTENER_ADDRESS_REFUSAL_BURST) + 1)
}

@(test)
listener_refusals_at_a_full_table_spend_the_address_budget :: proc(t: ^testing.T) {
	probe := refusal_probe_make()
	defer free(probe)
	s := new(quic.Listener)
	defer free(s)
	s.max_connections = 1
	refusal_listen(s, 0)
	defer quic.listener_close(s)
	refusal_feed(s, REFUSAL_HOLDER)
	testing.expect_value(t, quic.listener_occupied(s), 1)

	refusal_expect_own_budget(t, s)
	refusal_expect_other_told(t, s)
	testing.expect_value(t, quic.listener_occupied(s), 1)
	testing.expect_value(t, s.refused_address, u64(0))
}

@(test)
listener_refusals_of_a_refused_admission_spend_the_address_budget :: proc(t: ^testing.T) {
	probe := refusal_probe_make()
	defer free(probe)
	probe.admission = .Refused
	s := new(quic.Listener)
	defer free(s)
	refusal_listen(s, 0)
	defer quic.listener_close(s)

	refusal_expect_own_budget(t, s)
	refusal_expect_other_told(t, s)
	testing.expect_value(t, quic.listener_occupied(s), 0)
	testing.expect_value(t, s.refused_address, u64(0))
}

@(test)
listener_refusals_at_a_port_wide_limit_spend_the_address_budget :: proc(t: ^testing.T) {
	SHARDS :: 3
	probe := refusal_probe_make()
	defer free(probe)
	listeners := make([]quic.Listener, SHARDS)
	defer delete(listeners)
	probe.listeners = listeners
	port := 0

	for &s, i in listeners {
		s.max_per_address = SHARDS
		s.shard, s.shards = i, SHARDS
		port = refusal_listen(&s, port)
	}

	defer for &s in listeners {
		quic.listener_close(&s)
	}

	for &s in listeners {
		refusal_feed(&s, REFUSAL_BUSY)
		testing.expect_value(t, quic.listener_address_count(&s, REFUSAL_BUSY), 1)
	}

	refusing := &listeners[0]
	testing.expect_value(t, quic.listener_port_address_count(refusing, REFUSAL_BUSY), SHARDS)
	refusal_expect_own_budget(t, refusing)
	testing.expect_value(t, refusing.refused_address, u64(quic.LISTENER_ADDRESS_REFUSAL_BURST) + 1)
}

@(test)
listener_refuses_an_unvalidated_initial_at_the_memory_stop_line :: proc(t: ^testing.T) {
	probe := refusal_probe_make()
	defer free(probe)
	probe.admission = .Refused
	probe.unvalidated = true
	s := new(quic.Listener)
	defer free(s)
	refusal_listen(s, 0)
	defer quic.listener_close(s)

	refusal_expect_own_budget(t, s)
	refusal_expect_other_told(t, s)
	testing.expect_value(t, quic.listener_occupied(s), 0)
}

@(test)
listener_leaves_an_initial_unanswered_at_the_handshake_cap :: proc(t: ^testing.T) {
	probe := refusal_probe_make()
	defer free(probe)
	s := new(quic.Listener)
	defer free(s)
	refusal_listen(s, 0)
	defer quic.listener_close(s)
	probe.admission = .Deferred

	for unvalidated in ([2]bool{ true, false }) {
		probe.unvalidated = unvalidated
		refusal_feed(s, REFUSAL_BUSY)
		testing.expect_value(t, s.refusals_sent, u64(0))
		testing.expect_value(t, quic.listener_occupied(s), 0)
		testing.expect_value(t, s.line.count, 0 if unvalidated else 1)
	}

	probe.admission = .Admitted
	quic.listener_line_wake(s)
	testing.expect(t, quic.listener_step(s))
	testing.expect_value(t, quic.listener_occupied(s), 1)
	testing.expect_value(t, s.line.count, 0)
	testing.expect_value(t, s.refusals_sent, u64(0))
}

@(test)
listener_refuses_an_initial_whose_connection_cannot_be_made :: proc(t: ^testing.T) {
	probe := refusal_probe_make()
	defer free(probe)
	probe.refuse_accept = true
	probe.unvalidated = true
	s := new(quic.Listener)
	defer free(s)
	refusal_listen(s, 0)
	defer quic.listener_close(s)

	refusal_expect_own_budget(t, s)
	testing.expect_value(t, quic.listener_occupied(s), 0)
}

@(test)
listener_does_not_refuse_a_datagram_smaller_than_an_initial_must_be :: proc(t: ^testing.T) {
	probe := refusal_probe_make()
	defer free(probe)
	probe.admission = .Refused
	probe.unvalidated = true
	probe.size = quic.K_MIN_INITIAL_DATAGRAM - 1
	s := new(quic.Listener)
	defer free(s)
	refusal_listen(s, 0)
	defer quic.listener_close(s)
	refusal_feed(s, REFUSAL_BUSY)

	testing.expect_value(t, s.refusals_sent, u64(0))
	testing.expect_value(t, s.refusals_limited, u64(0))
}
