package quic

import "core:crypto"
import "core:net"
import async "shared:async/runtime"

// One call admits at most one datagram and receives at most one. A pending or
// partial send retries the Udp_Hold and does not admit another packet. send_udp
// success is not a peer acknowledgment. Truncation consumes the message and
// does not decode it. Caller owns recv_buf and send_buf for the call.
// A different peer endpoint is a new path and restarts anti-amplification.
// That restart is not connection migration.

// The largest datagram exchange_udp holds while its send is pending: a
// connection it drives keeps its datagrams this small (pmtu_cap).
UDP_HOLD_BYTES :: 4096

// The datagram exchange_udp holds while its send is pending, the caller's:
// one for each connection it drives. A host that sends a connection's
// datagrams itself (the HTTP/3 server keeps its own pending datagram) has
// none, so the connection carries none. Wiped when its connection is found
// cancelled or closed.
Udp_Hold :: struct {
	bytes:     [UDP_HOLD_BYTES]u8,
	len:       int,
	eliciting: bool,
	peer:      net.Endpoint,
	ecn:       net.ECN_Codepoint,
}

exchange_udp :: proc(
	c: ^Connection,
	hold: ^Udp_Hold,
	socket: async.Datagram_Socket,
	peer: net.Endpoint,
	recv_buf, send_buf: []u8,
	now: i64,
	deadline: async.Deadline = {},
) -> (
	int,
	int,
	Connection_Error,
) {
	if c == nil || hold == nil || !c.initialized || now < 0 || peer.address == nil {
		return 0, 0, .Invalid
	}

	// A connection that ended sends nothing it held.
	if c.cancelled {
		crypto.zero_explicit(hold, size_of(hold^))
		return 0, 0, .Cancelled
	}

	if idle_tick(c, now) {
		crypto.zero_explicit(hold, size_of(hold^))
		return 0, 0, .Closed
	}

	if c.phase == .Closed {
		crypto.zero_explicit(hold, size_of(hold^))
	}

	if _, policy_error := configure_udp(socket); policy_error != .None {
		return 0, 0, policy_error
	}

	sent, blocked, serr := flush_udp(c, hold, socket, peer, send_buf, now, deadline)

	if blocked {
		return sent, 0, serr
	}

	if len(recv_buf) == 0 {
		return sent, 0, serr
	}

	n, from, metadata, rerr := async.receive_udp_metadata(socket, recv_buf, deadline)

	switch rerr {
	case nil:
		if n == 0 {
			return sent, 0, serr
		}

		e: Connection_Error
		if c.migration.enabled {
			e = ingest_from_ecn(
				c,
				now,
				from,
				recv_buf[:n],
				metadata.ecn,
				metadata.ecn_valid && !metadata.control_truncated,
			)
		} else {
			e = ingest(c, now, path_of(from), recv_buf[:n])
		}

		if e != .None {
			return sent, n, e
		}

		return sent, n, serr
	case .Pending:
		return sent, 0, .Pending
	case .Datagram_Truncated:
		return sent, n, .Truncated
	case .Host_Cancelled:
		return sent, 0, .Cancelled
	case .Deadline_Exceeded:
		return sent, 0, .Not_Ready
	case .Handle_Closed, .EOF:
		return sent, 0, .Closed
	case:
		return sent, 0, .Failed
	}
}

flush_udp :: proc(
	c: ^Connection,
	hold: ^Udp_Hold,
	socket: async.Datagram_Socket,
	peer: net.Endpoint,
	send_buf: []u8,
	now: i64,
	deadline: async.Deadline,
) -> (
	int,
	bool,
	Connection_Error,
) {
	if hold.len > 0 {
		n, err := send_hold(c, hold, socket, peer, deadline, now)

		return n, err != .None, err
	}

	// The hold takes the datagram while its send is pending: none may be
	// larger, so a packet the recovery model admitted always fits it.
	pmtu_cap(c, UDP_HOLD_BYTES)

	// A closing connection sends only the CONNECTION_CLOSE it owes.
	if len(send_buf) == 0 { return 0, false, .None }
	if c.phase == .Closed { return 0, false, .None }

	if (c.phase == .Draining || c.phase == .Failed && !c.fail_close_pending) && !c.closing_due {
		return 0, false, .None
	}

	target := peer
	n: int
	err: Connection_Error
	if c.migration.enabled {
		n, target, err = pump_to(c, now, send_buf)
	} else {
		n, err = pump(c, now, send_buf)
	}

	if err != .None || n <= 0 {
		soft :=
			err == .None ||
				err == .Congestion ||
				err == .Anti_Amplification ||
				err == .Discarded ||
				err == .Not_Ready
		return 0, !soft, err
	}

	assert(n <= len(hold.bytes))
	copy(hold.bytes[:n], send_buf[:n])
	hold.len = n
	hold.peer = target
	hold.ecn = output_ecn(c)
	hold.eliciting = output_ack_eliciting(c)
	sent, serr := send_hold(c, hold, socket, peer, deadline, now)

	return sent, serr != .None, serr
}

send_hold :: proc(
	c: ^Connection,
	hold: ^Udp_Hold,
	socket: async.Datagram_Socket,
	peer: net.Endpoint,
	deadline: async.Deadline,
	now: i64,
) -> (
	int,
	Connection_Error,
) {
	target := peer

	if hold.peer.address != nil {
		target = hold.peer
	}

	n, err := async.send_udp_ecn(socket, target, hold.bytes[:hold.len], hold.ecn, deadline)

	switch err {
	case nil:
		output_sent(c, now, hold.eliciting)
		hold.len = 0
		return n, .None
	case .Pending:
		return 0, .Pending
	case .Host_Cancelled:
		return 0, .Cancelled
	case .Deadline_Exceeded:
		return 0, .Not_Ready
	case:
		return 0, .Failed
	}
}

path_of :: proc(peer: net.Endpoint) -> u32 {
	h: u32 = 2166136261
	switch a in peer.address {
	case net.IP4_Address:
		for b in a {
			h = (h ~ u32(b)) * 16777619
		}
	case net.IP6_Address:
		for w in a {
			h = (h ~ u32(w)) * 16777619
		}
	}

	return h ~ u32(peer.port)
}

// The facade borrows caller-owned UDP sockets; it cannot assume that their
// creation enabled QUIC's no-fragment requirement. Discover the socket family
// (not the peer family) so mapped IPv4 retains an IPv6 dual-stack socket.
configure_udp :: proc(
	socket: async.Datagram_Socket,
) -> (net.UDP_Fragmentation_Result, Connection_Error) {
	endpoint, error := async.udp_bound_endpoint(socket)

	if error != nil {
		if error == .Handle_Closed {
			return { status = .Invalid_Socket }, .Closed
		}

		return { status = .Invalid_Socket }, .Invalid
	}

	family := net.family_from_endpoint(endpoint)
	policy, query_error := async.udp_fragmentation_policy(socket, family)

	if query_error == nil && policy.status == .Configured {
		return policy, .None
	}

	if query_error == nil && policy.status == .Not_Configured {
		policy, query_error = async.udp_disable_fragmentation(socket, family)
	}

	if query_error == nil && policy.status == .Configured {
		return policy, .None
	}

	if policy.status == .Unsupported || query_error == .Unsupported {
		return policy, .Unsupported
	}

	if query_error == .Handle_Closed {
		return policy, .Closed
	}

	if policy.status == .Invalid_Family || policy.status == .Invalid_Socket {
		return policy, .Invalid
	}

	return policy, .Failed
}

ECN_Transport :: struct {
	sender:           ECN_Sender,
	received:         [3]ECN_Counts,
	receive_valid:    [3]bool,
	incoming, output: net.ECN_Codepoint,
	incoming_valid:   bool,
	started:          i64,
}

ecn_enable :: proc(c: ^Connection, enabled: bool, now: i64 = 0) {
	if c != nil {
		ecn_init(&c.ecn.sender, enabled)
		c.ecn.started = now
	}
}

// Carries the ECN accounting of a handshake packet number space (Initial or
// Handshake) that an owner ran before it adopted the connection: what it sent
// and what its peer reported (sent), and what it received. The counts are
// cumulative over the space (RFC 9000 §13.4.2.1), and an adopted connection
// keeps numbering the space where the owner stopped, so an ACK it reads there
// reports the owner's packets too: without them the counts exceed what this
// side recorded as sent, and validation fails. Call after ecn_enable, which
// starts the accounting over.
ecn_continue_space :: proc(
	c: ^Connection,
	space: int,
	sent: ECN_Space,
	received: ECN_Counts,
	receive_valid: bool,
) {
	if c == nil || space < 0 || space >= 2 {
		return
	}

	c.ecn.sender.spaces[space] = sent
	c.ecn.received[space] = received
	c.ecn.receive_valid[space] = receive_valid
}

output_ecn :: proc(c: ^Connection) -> net.ECN_Codepoint {
	if c == nil {
		return .Not_ECT
	}

	return c.ecn.output
}

ingest_from_ecn :: proc(
	c: ^Connection,
	now: i64,
	from: net.Endpoint,
	datagram: []u8,
	mark: net.ECN_Codepoint,
	valid: bool,
) -> Connection_Error {
	if c == nil {
		return .Invalid
	}

	c.ecn.incoming = mark
	c.ecn.incoming_valid = valid
	defer c.ecn.incoming_valid = false
	return ingest_from(c, now, from, datagram)
}

ecn_received :: proc(c: ^Connection, space: int) {
	if c.ecn.incoming_valid {
		ecn_receive(&c.ecn.received[space], c.ecn.incoming, true)
		c.ecn.receive_valid[space] = true
	}
}

// Counts the ECN marks of the packets an ACK newly acknowledges, found by
// number (Packet_Walk), and validates the peer's counts against them. The
// packets of runs the ACK gave up may be in the peer's counts already, so
// their marks are forgotten: a later ACK that acknowledges them does not
// count them again.
ecn_ack :: proc(c: ^Connection, now: i64, space: int, p: ^Parsed) {
	if !p.ack {
		return
	}

	newly: ECN_Counts
	epoch := c.model.path_epoch
	ranges := p.ack_ranges[:p.ack_n]
	walk := packet_walk_start(space, ranges)
	acked := 0

	for slot in packet_walk_next(&c.model, &walk) {
		packet := &c.model.packets[space][slot]
		acked += 1

		if packet.path_epoch == epoch && packet.path == c.model.path {
			ecn_receive(&newly, net.ECN_Codepoint(packet.ecn_mark), true)
		}
	}

	when ODIN_TEST {
		assert(acked == acked_by_scan(&c.model, space, ranges), "the order missed a packet")
	}

	for k := 0; p.ack_dropped && k < c.model.order_n[space]; k += 1 {
		ack_step()
		packet := &c.model.packets[space][c.model.order_slot[space][k]]

		if packet.number > p.ack_dropped_high {
			break
		}

		packet.ecn_mark = u8(net.ECN_Codepoint.Not_ECT)
	}

	feedback := ecn_validate(&c.ecn.sender, space, p.ack_largest, newly, p.ack_ecn, p.ecn_counts)

	if feedback.congestion {
		recovery_ecn_congestion(&c.model, now, space, p.ack_largest)
	}
}

// The largest ACK frame encode_transport_ack writes: type, Largest
// Acknowledged, ACK Delay, the range count and the first range, at most one
// octet each for the gaps and lengths of the 31 further ranges the receive
// bitmap can hold, and the three ECN counts.
ACK_FRAME_MAX :: 1 + 8 + 8 + 1 + 1 + 2 * (K_RECV_WINDOW / 2 - 1) + 3 * 8

// encode_transport_ack writes the ACK for largest down to smallest and every
// further run the space's receive bitmap holds below them (RFC 9000 section
// 13.2.3), so packets past a gap are not acknowledged only by earlier ACKs
// that may have been lost.
encode_transport_ack :: proc(
	c: ^Connection,
	dst: []u8,
	start: int,
	space: int,
	largest, smallest: u64,
	delay: u64 = 0,
) -> (
	int,
	bool,
) {
	ranges: [K_RECV_WINDOW / 2][2]u64
	count := 0
	sp := &c.model.spaces[space]
	// The runs below smallest, when smallest is the bottom of a run inside the
	// bitmap: each bit below it is a packet received or not.
	if sp.has_recv && smallest > sp.recv_base && smallest - sp.recv_base < K_RECV_WINDOW {
		i := int(smallest - sp.recv_base) - 1

		if sp.recv_bits & (u64(1) << uint(i)) == 0 {
			for i >= 0 && count < len(ranges) {
				for i >= 0 && sp.recv_bits & (u64(1) << uint(i)) == 0 {
					i -= 1
				}

				if i < 0 {
					break
				}

				hi := i

				for i >= 0 && sp.recv_bits & (u64(1) << uint(i)) != 0 {
					i -= 1
				}

				ranges[count] = { sp.recv_base + u64(hi), sp.recv_base + u64(i + 1) }
				count += 1
			}
		}
	}

	at, ok := encode_ack(dst, start, largest, smallest, delay, ranges[:count])

	if !ok || !c.ecn.receive_valid[space] {
		return at, ok
	}

	dst[start] = 0x03
	counts := c.ecn.received[space]
	values := [3]u64{ counts.ect0, counts.ect1, counts.ce }

	for value in values {
		at, ok = put_varint(dst, at, value)
		if !ok {
			return at, false
		}
	}

	return at, true
}
