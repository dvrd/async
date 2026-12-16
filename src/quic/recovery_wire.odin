package quic

import "core:bytes"
import "core:mem"

// The recovery model's own datagram body. This is not a QUIC frame encoding and it is not
// authenticated. The UDP payload begins with a real unprotected v1 header so
// packet number spaces are visible to the codec; the bytes after the packet
// number are this private layout.
RECOVERY_WIRE_MAGIC :: u32(0x4841524e)
RECOVERY_WIRE_VERSION :: u8(1)

RECOVERY_FLAG_ACK :: u8(1)
RECOVERY_FLAG_PING :: u8(2)
RECOVERY_FLAG_STREAM :: u8(4)
RECOVERY_FLAG_RESET :: u8(8)
RECOVERY_FLAG_MAX_DATA :: u8(16)
RECOVERY_FLAG_STOP :: u8(32)
RECOVERY_FLAG_CLOSE :: u8(64)
RECOVERY_FLAG_CONFIRM :: u8(128)

get_u16 :: proc(src: []u8) -> (u16, bool) {
	if len(src) < 2 {
		return 0, false
	}

	return u16(src[0]) << 8 | u16(src[1]), true
}

get_u32 :: proc(src: []u8) -> (u32, bool) {
	if len(src) < 4 {
		return 0, false
	}

	v: u32
	for b in src[:4] {
		v = v << 8 | u32(b)
	}

	return v, true
}

get_u64 :: proc(src: []u8) -> (u64, bool) {
	if len(src) < 8 {
		return 0, false
	}

	v: u64
	for b in src[:8] {
		v = v << 8 | u64(b)
	}

	return v, true
}

ack_eliciting_emit :: proc(req: Recovery_Emit) -> bool {
	return req.ping ||
		req.stream ||
		req.reset ||
		req.stop_sending ||
		req.max_data ||
		req.handshake_confirmed
}

free_packet :: proc(m: ^Recovery, space: int) -> int {
	for p, i in m.packets[space] {
		if !p.active {
			return i
		}
	}

	return -1
}

storage_alias :: proc(m: ^Recovery, data: []u8) -> bool {
	if len(data) == 0 {
		return false
	}

	owner := (cast([^]u8)m)[:size_of(Recovery)]

	if bytes.alias(data, owner) {
		return true
	}

	for i in 0 ..< 3 {
		if bytes.alias(data, mem.slice_to_bytes(m.packets[i])) {
			return true
		}
	}

	return bytes.alias(data, mem.slice_to_bytes(m.streams))
}

long_header_size :: proc(m: ^Recovery, space: Space, pn_len, body: int) -> (int, Recovery_Error) {
	token: int
	if space == .Initial {
		token = 1
	}

	length := u64(pn_len + body)
	lw, err := varint_size(length)

	if err != .None {
		return 0, .Invalid_Input
	}

	return 7 + m.peer_cid_len + m.local_cid_len + token + lw + pn_len, .None
}

recovery_emit :: proc(
	m: ^Recovery,
	now: i64,
	dst: []u8,
	req: Recovery_Emit,
) -> (int, Recovery_Error) {
	if m == nil || !m.initialized {
		return 0, .Invalid_State
	}

	if m.closed {
		return 0, .Closed
	}

	if now < 0 || int(req.space) > 2 {
		return 0, .Invalid_Input
	}

	sp := &m.spaces[int(req.space)]

	if sp.discarded {
		return 0, .Discarded
	}

	if req.connection_close &&
	   (
	       req.stream ||
	           req.ping ||
	           req.reset ||
	           req.attach_ack ||
	           req.max_data ||
	           req.handshake_confirmed ||
	           req.stop_sending
	   ) {
		return 0, .Invalid_Input
	}

	if req.attach_ack && req.ack_largest < req.ack_smallest || req.ack_delay < 0 {
		return 0, .Invalid_Input
	}

	if req.space == .Handshake && !m.handshake_armed {
		return 0, .Invalid_Input
	}

	if req.zero_rtt && (m.role != .Client || req.space != .Application || m.handshake_confirmed) {
		return 0, .Invalid_Input
	}

	if req.space == .Application &&
	   !m.handshake_confirmed &&
	   !req.zero_rtt &&
	   !req.connection_close {
		return 0, .Invalid_Input
	}

	eliciting := ack_eliciting_emit(req)
	in_flight := eliciting || req.padding
	// Every byte of body[:at] and of wire[:target] is written below: neither
	// is cleared first, a cost that would grow with K_MAX_DATAGRAM, not with
	// the packet. Both are the thread's (scratch_take), off the stack.
	body := scratch_take()

	if body == nil {
		return 0, .Allocation
	}

	defer scratch_give(body)
	flags: u8
	at := 6
	put_u32(body[:], RECOVERY_WIRE_MAGIC)
	body[4] = RECOVERY_WIRE_VERSION
	if req.attach_ack {
		flags |= RECOVERY_FLAG_ACK
		if at + 33 > len(body) {
			return 0, .Invalid_Input
		}

		put_u64(body[at:], req.ack_largest)
		put_u64(body[at + 8:], req.ack_smallest)
		put_u64(body[at + 16:], u64(req.ack_delay))
		body[at + 24] = 1 if req.ack_ecn else 0
		put_u64(body[at + 25:], req.ack_ecn_ce)
		at += 33
	}

	if req.ping {
		flags |= RECOVERY_FLAG_PING
	}

	stream_slot := -1
	stream_fresh := false

	if req.stream || req.reset {
		if req.stream && req.reset {
			return 0, .Invalid_Input
		}

		slot, fresh, err := plan_send_stream(
			m,
			req.stream_id,
			req.stream_len,
			req.fin,
			req.reset,
			req.reset_final,
		)

		if err == .Flow_Control {
			m.flow_limited = true
		}

		// A full stream table is still an admission. Injection wins over Capacity.
		when ODIN_TEST {
			if err == .Capacity && m.allocation_failures > 0 {
				m.allocation_failures -= 1
				return 0, .Allocation
			}
		}

		if err != .None {
			return 0, err
		}

		stream_slot, stream_fresh = slot, fresh
		if req.reset {
			flags |= RECOVERY_FLAG_RESET
			if at + 16 > K_MAX_DATAGRAM {
				return 0, .Invalid_Input
			}

			put_u64(body[at:], req.stream_id)
			put_u64(body[at + 8:], req.reset_final)
			at += 16
		} else {
			if req.stream_len > 65535 || at + 19 + req.stream_len > K_MAX_DATAGRAM {
				return 0, .Invalid_Input
			}

			flags |= RECOVERY_FLAG_STREAM
			put_u64(body[at:], req.stream_id)
			put_u64(body[at + 8:], 0)
			if stream_slot >= 0 {
				put_u64(body[at + 8:], m.streams[stream_slot].next_offset)
			}

			put_u16(body[at + 16:], u16(req.stream_len))
			body[at + 18] = 1 if req.fin else 0
			mem.zero_slice(body[at + 19:at + 19 + req.stream_len])
			at += 19 + req.stream_len
		}
	}

	if req.stop_sending {
		flags |= RECOVERY_FLAG_STOP
		if at + 8 > K_MAX_DATAGRAM {
			return 0, .Invalid_Input
		}

		put_u64(body[at:], req.stream_id)
		at += 8
	}

	if req.max_data {
		flags |= RECOVERY_FLAG_MAX_DATA
		if at + 8 > K_MAX_DATAGRAM {
			return 0, .Invalid_Input
		}

		put_u64(body[at:], req.max_data_value)
		at += 8
	}

	if req.connection_close {
		flags |= RECOVERY_FLAG_CLOSE
	}

	if req.handshake_confirmed {
		flags |= RECOVERY_FLAG_CONFIRM
	}

	body[5] = flags
	structured := at
	pn_len, trunc, pn_err := pn_wire_length(sp.next_send, sp.has_largest_acked, sp.largest_acked)

	if pn_err != .None {
		return 0, pn_err
	}

	min_size := 0

	if req.space == .Initial && (m.role == .Client || eliciting) {
		min_size = K_MIN_INITIAL_DATAGRAM
	}

	body_len := structured
	header := 0
	target := req.bytes

	if req.space == .Application && (m.handshake_confirmed||req.connection_close) {
		header = 1 + m.peer_cid_len + pn_len
		if header > max(int) - body_len {
			return 0, .Invalid_Input
		}

		natural := header + body_len

		if target == 0 {
			target = natural
			if target < min_size {
				target = min_size
			}
		}

		if target < natural || target < min_size || target > m.max_datagram_size {
			return 0, .Datagram_Too_Small
		}

	} else {
		for _ in 0 ..< 4 {
			sized, err := long_header_size(m, req.space, pn_len, body_len)

			if err != .None {
				return 0, err
			}

			header = sized
			natural := header + body_len
			want := target

			if want == 0 {
				want = natural
				if want < min_size {
					want = min_size
				}
			}

			if want < min_size || want > m.max_datagram_size || want < header + structured {
				return 0, .Datagram_Too_Small
			}

			target = want
			if natural == want {
				break
			}

			body_len = want - header
		}

		if header + body_len != target {
			return 0, .Datagram_Too_Small
		}
	}

	if len(dst) < target {
		return 0, .Destination_Undersized
	}

	if storage_alias(m, dst[:target]) {
		return 0, .Overlap
	}

	if in_flight && !req.probe && m.bytes_in_flight > max(int) - target {
		return 0, .Congestion_Limited
	}

	if in_flight && !req.probe && m.bytes_in_flight + target > m.congestion_window {
		return 0, .Congestion_Limited
	}

	// A probe, the CONNECTION_CLOSE and a path MTU probe (which waits for a
	// full bucket instead, recovery_mtu_probe_ready) are not paced; every
	// other packet in flight waits for the pacer.
	if in_flight && !req.probe && !req.connection_close && !req.mtu_probe {
		pacer_refill(m, now)
		if target > m.pacer_tokens {
			// A batch already waited for (pacer_batch) stands; a probe's
			// wait does not.
			if !m.pacer_blocked || m.pacer_probe {
				m.pacer_need = target
				m.pacer_probe = false
			}

			if req.urgent {
				m.pacer_need = min(m.pacer_need, target)
				m.pacer_urgent = true
			}

			m.pacer_blocked = true
			return 0, .Congestion_Limited
		}
	}

	if m.role == .Server && !m.address_validated && target > recovery_amplification_budget(m) {
		return 0, .Anti_Amplification
	}

	when ODIN_TEST {
		needs_slot := in_flight || stream_fresh

		if needs_slot && m.allocation_failures > 0 {
			m.allocation_failures -= 1
			return 0, .Allocation
		}
	}

	packet_index := -1

	if in_flight {
		packet_index = free_packet(m, int(req.space))
		if packet_index < 0 {
			return 0, .Capacity
		}
	}

	wire := scratch_take()

	if wire == nil {
		return 0, .Allocation
	}

	defer scratch_give(wire)
	dcid := m.peer_cid[:m.peer_cid_len]
	scid := m.local_cid[:m.local_cid_len]

	if req.space == .Application && (m.handshake_confirmed||req.connection_close) {
		n, _, err := short_header_encode_v1(wire[:], {
			destination_id = dcid,
			packet_number = u32(trunc),
			packet_number_length = pn_len,
		})
		if err != .None || n != header {
			return 0, .Protocol
		}

		copy(wire[n:], body[:structured])
		for i in n + structured ..< target {
			wire[i] = 0
		}

	} else {
		kind := Packet_Kind.Initial

		if req.space == .Handshake {
			kind = .Handshake
		} else if req.zero_rtt {
			kind = .Zero_RTT
		}

		pad := body_len - structured
		n, _, err := long_header_encode_v1(wire[:], {
			kind = kind,
			destination_id = dcid,
			source_id = scid,
			packet_number = u32(trunc),
			packet_number_length = pn_len,
			ciphertext_length = u64(body_len),
		})
		if err != .None || n != header {
			return 0, .Protocol
		}

		copy(wire[n:], body[:structured])
		for i in n + structured ..< n + structured + pad {
			wire[i] = 0
		}
	}

	if req.stream || req.reset {
		stream_slot = commit_send_stream(
			m,
			req.stream_id,
			req.stream_len if !req.reset else 0,
			req.fin,
			req.reset,
			req.reset_final,
		)
		m.flow_limited = false
	}

	if m.in_recovery &&
	   m.recovery_first[int(req.space)] == RECOVERY_FIRST_UNSET &&
	   now > m.recovery_start {
		m.recovery_first[int(req.space)] = sp.next_send
	}

	if in_flight {
		p := &m.packets[int(req.space)][packet_index]
		p^ = {}
		p.active = true
        p.path_epoch=m.path_epoch;p.path=m.path
		p.number = sp.next_send
		p.sent_at = now
		p.sent_bytes = target
		p.ack_eliciting = eliciting
		p.in_flight = true
		p.zero_rtt = req.zero_rtt
		p.off_network = m.off_network
		p.stream_slot = -1
		p.retires_reset = req.reset
		if (req.reset || req.stream) && stream_slot >= 0 {
			p.stream_slot = stream_slot
			m.streams[stream_slot].packets += 1
		}

		if req.stream && !req.reset {
			p.stream_bytes = req.stream_len
		}

		packet_order_add(m, int(req.space), packet_index)
		m.live_packets += 1
		m.bytes_in_flight += target
		m.pacer_tokens = max(m.pacer_tokens - target, 0)
		m.pacer_blocked = false
		m.pacer_urgent = false
		m.pacer_probe = false
		if eliciting {
			sp.ack_eliciting_flight += 1
			sp.last_ack_eliciting_at = now
		}

		observe_time(m, now)
		rearm_timer(m)
		note_peaks(m)
		// The window is in use once half of it is in flight (as Linux's
		// tcp_is_cwnd_limited in slow start): a sender handed its data a piece
		// at a time empties its buffer with many of its packets, yet keeps the
		// window busy, and must not be held at its initial window.
		if !req.more_data && m.bytes_in_flight < m.congestion_window / 2 {
			m.app_limited = true
		} else if m.bytes_in_flight >= m.congestion_window / 2 {
			m.app_limited = false
		}
	}

	sp.next_send += 1
	if m.role == .Server {
		m.path_sent += target
	}

	if req.attach_ack {
		m.ack_pending[int(req.space)] = false
	}

	copy(dst[:target], wire[:target])
	if req.connection_close {
		release_all(m)
	}

	observe_time(m, now)
	if m.role == .Client && req.space == .Handshake {
		_ = recovery_discard_space(m, .Initial)
	}

	return target, .None
}

recovery_pending_ack :: proc(m: ^Recovery, space: Space) -> (smallest, largest: u64, ok: bool) {
	if m == nil || !m.initialized || int(space) > 2 {
		return 0, 0, false
	}

	sp := m.spaces[int(space)]

	if !sp.has_recv || !m.ack_pending[int(space)] {
		return 0, 0, false
	}

	top := -1

	for i := K_RECV_WINDOW - 1; i >= 0; i -= 1 {
		if sp.recv_bits & (u64(1) << uint(i)) != 0 {
			top = i
			break
		}
	}

	if top < 0 {
		return 0, 0, false
	}

	bot := top

	for bot > 0 && sp.recv_bits & (u64(1) << uint(bot - 1)) != 0 {
		bot -= 1
	}

	return sp.recv_base + u64(bot), sp.recv_base + u64(top), true
}

// pending_ack_delay is the ACK Delay, in microseconds, of an ACK sent at now for
// the packets pending_ack names: the time since the largest of them arrived.
// Initial and Handshake ACKs are sent at once and report 0 (RFC 9000 section
// 13.2.1, RFC 9002 section 5.3), as does a space whose arrival time is unknown.
recovery_pending_ack_delay :: proc(m: ^Recovery, space: Space, now: i64) -> i64 {
	if m == nil || !m.initialized || space != .Application {
		return 0
	}

	sp := m.spaces[int(space)]

	if !sp.has_largest_recv_at || now <= sp.largest_recv_at {
		return 0
	}

	return now - sp.largest_recv_at
}

mark_received :: proc(sp: ^Recovery_Space_State, pn: u64) -> bool {
	if !sp.has_recv {
		sp.has_recv = true
		sp.recv_base = pn
		sp.recv_bits = 1
		sp.largest_recv = pn
		sp.has_largest_recv = true
		return false
	}

	if pn < sp.recv_base {
		// Too old to place without losing the largest packet: a duplicate.
		if sp.largest_recv - pn >= u64(K_RECV_WINDOW) {
			return true
		}

		shift := sp.recv_base - pn
		sp.recv_bits <<= uint(shift)
		sp.recv_base -= shift
	}

	if pn >= sp.recv_base + K_RECV_WINDOW {
		shift := pn - (sp.recv_base + u64(K_RECV_WINDOW) - 1)

		if shift >= u64(K_RECV_WINDOW) {
			sp.recv_bits = 0
		} else {
			sp.recv_bits >>= uint(shift)
		}

		sp.recv_base += shift
	}

	bit := uint(pn - sp.recv_base)
	mask := u64(1) << bit

	if sp.recv_bits & mask != 0 {
		return true
	}

	sp.recv_bits |= mask
	if !sp.has_largest_recv || pn > sp.largest_recv {
		sp.largest_recv = pn
		sp.has_largest_recv = true
	}

	return false
}

recovery_receive :: proc(m: ^Recovery, now: i64, path: u32, datagram: []u8) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_State
	}

	if now < 0 {
		return .Invalid_Input
	}

	observe_time(m, now)
	if storage_alias(m, datagram) {
		return .Overlap
	}

	packet, consumed, err := packet_decode_v1(datagram, m.local_cid_len)

	if err != .None || consumed != len(datagram) {
		return .Protocol
	}

	if !cid_equal(m.local_cid[:m.local_cid_len], packet.invariant.destination_id) {
		return .Discarded
	}

	if packet.invariant.long_header &&
	   !cid_equal(m.peer_cid[:m.peer_cid_len], packet.invariant.source_id) {
		return .Discarded
	}

	space: Space
	zero_rtt := false

	switch packet.kind {
	case .Initial:
		space = .Initial
	case .Handshake:
		space = .Handshake
	case .Zero_RTT:
		space = .Application
		zero_rtt = true
	case .One_RTT:
		space = .Application
	case .Retry, .Version_Negotiation:
		return .Discarded
	}

	if !m.has_path {
		// What was sent before the first datagram arrived went out on this path.
		// Left on path zero, those packets would never leave bytes_in_flight.
		for &packets in m.packets {
			for &p in packets {
				if p.active && p.path_epoch == m.path_epoch {
					p.path = path
				}
			}
		}
	}

	if !m.has_path || path != m.path {
		m.has_path = true
		m.path = path
		m.address_validated = false
		m.path_received = 0
		m.path_sent = 0
	}

	if len(datagram) > max(int) - m.path_received {
		return .Protocol
	}

	m.path_received += len(datagram)
	if m.closed {
		return .Closed
	}

	if m.role == .Server && space == .Initial && len(datagram) < K_MIN_INITIAL_DATAGRAM {
		return .Datagram_Too_Small
	}

	if m.spaces[int(space)].discarded || (zero_rtt && m.handshake_confirmed) {
		return .Discarded
	}

	fields, ferr := unprotected_fields_decode(packet, datagram[:consumed])

	if ferr != .None {
		return .Protocol
	}

	full, ok := pn_decode(
		m.spaces[int(space)].has_largest_recv,
		m.spaces[int(space)].largest_recv,
		u64(fields.packet_number),
		fields.packet_number_length * 8,
	)

	if !ok {
		return .Protocol
	}

	if mark_received(&m.spaces[int(space)], full) {
		return .None
	}

	if m.spaces[int(space)].largest_recv == full {
		m.spaces[int(space)].largest_recv_at = now
		m.spaces[int(space)].has_largest_recv_at = true
	}

	body := datagram[packet.packet_number_offset + fields.packet_number_length:consumed]
	magic, mok := get_u32(body)

	if !mok || magic != RECOVERY_WIRE_MAGIC || len(body) < 6 || body[4] != RECOVERY_WIRE_VERSION {
		return .Protocol
	}

	flags := body[5]
	at := 6
	ack_largest, ack_smallest: u64
	ack_delay: i64
	has_ack := flags & RECOVERY_FLAG_ACK != 0
	has_ecn := false
	ecn: u64
	if has_ack {
		a, aok := get_u64(body[at:])
		b, bok := get_u64(body[at + 8:])
		d, dok := get_u64(body[at + 16:])

		if !aok || !bok || !dok || len(body) < at + 33 || d > u64(max(i64)) {
			return .Protocol
		}

		has_ecn = body[at + 24] != 0
		e, eok := get_u64(body[at + 25:])

		if !eok {
			return .Protocol
		}

		ack_largest, ack_smallest, ack_delay, ecn = a, b, i64(d), e
		at += 33
	}

	stream_id, stream_off, reset_final, max_data_v, stop_id: u64
	stream_len: int
	fin := false

	if flags & RECOVERY_FLAG_STREAM != 0 {
		id, idok := get_u64(body[at:])
		off, ook := get_u64(body[at + 8:])
		ln, lok := get_u16(body[at + 16:])

		if !idok || !ook || !lok || len(body) < at + 19 + int(ln) {
			return .Protocol
		}

		stream_id, stream_off, stream_len = id, off, int(ln)
		fin = body[at + 18] != 0
		at += 19 + int(ln)
	}

	if flags & RECOVERY_FLAG_RESET != 0 {
		id, idok := get_u64(body[at:])
		final, fok := get_u64(body[at + 8:])

		if !idok || !fok {
			return .Protocol
		}

		stream_id, reset_final = id, final
		at += 16
	}

	if flags & RECOVERY_FLAG_MAX_DATA != 0 {
		v, vok := get_u64(body[at:])

		if !vok {
			return .Protocol
		}

		max_data_v = v
		at += 8
	}

	if flags & RECOVERY_FLAG_STOP != 0 {
		id, idok := get_u64(body[at:])

		if !idok {
			return .Protocol
		}

		stop_id = id
		at += 8
	}

	if at > len(body) {
		return .Protocol
	}

	for b in body[at:] {
		if b != 0 {
			return .Protocol
		}
	}

	if flags &
	   (
	       RECOVERY_FLAG_PING |
	           RECOVERY_FLAG_STREAM |
	           RECOVERY_FLAG_RESET |
	           RECOVERY_FLAG_MAX_DATA |
	           RECOVERY_FLAG_STOP |
	           RECOVERY_FLAG_CONFIRM
	   ) != 0 {
		m.ack_pending[int(space)] = true
	}

	if flags & RECOVERY_FLAG_MAX_DATA != 0 && max_data_v > m.max_data {
		limits := Recovery_Limits {
			max_data = max_data_v,
			max_stream_data = m.max_stream_data_send,
			max_streams = m.max_streams_send,
			recv_max_data = m.recv_max_data,
			recv_max_stream_data = m.max_stream_data_recv,
			recv_max_streams = m.max_streams_recv,
		}

		if err := recovery_configure(m, limits); err != .None {
			return err
		}
	}

	if flags & RECOVERY_FLAG_RESET != 0 {
		if err := commit_recv_reset(m, stream_id, reset_final); err != .None {
			return err
		}
	}

	if flags & RECOVERY_FLAG_STOP != 0 {
		if err := recovery_abandon_send(m, stop_id); err != .None {
			return err
		}
	}

	if flags & RECOVERY_FLAG_STREAM != 0 {
		if err := commit_recv_data(m, stream_id, stream_off, stream_len, fin); err != .None {
			return err
		}
	}

	if has_ack {
		if _, err := recovery_acknowledge(
			m,
			now,
			space,
			ack_smallest,
			ack_largest,
			ack_delay,
			has_ecn,
			ecn,
			nil,
		);
		   err != .None {
			return err
		}
	}

	if flags & RECOVERY_FLAG_CONFIRM != 0 {
		if err := recovery_confirm_handshake(m); err != .None {
			return err
		}
	}

	if flags & RECOVERY_FLAG_CLOSE != 0 {
		release_all(m)
	}

	if space == .Handshake {
		if !m.handshake_armed {
			m.handshake_armed = true
			rearm_timer(m)
		}

		if m.role == .Server {
			m.address_validated = true
		}

		if err := recovery_discard_space(m, .Initial); err != .None {
			return err
		}
	}

	return .None
}

// The authenticated connection owns actual byte/range storage. These accounting
// calls admit unique bytes independently of packet transmissions, so a retry
// never consumes flow credit or retention twice. All calls are serialized with
// the owning connection; allocation injection is checked before mutation.
recovery_stream_send_admit :: proc(
	m: ^Recovery,
	id: u64,
	n: int,
	fin: bool,
	limit,
	count_limit: u64,
) -> Recovery_Error {
	if m == nil || !m.initialized || m.closed || n < 0 || id >= u64(1) << 62 {
		return .Invalid_Input
	}

	slot := find_stream(m, id)
	local := id % 2 == u64(m.role)

	if !local && (id & 2 != 0 || slot < 0) {
		return .Protocol
	}

	if local && id / 4 >= count_limit {
		return .Flow_Control
	}

	high: u64
	if slot >= 0 {
		s := &m.streams[slot]
		high = s.next_offset
		if s.send == .Data_Sent { return .Protocol }
		if s.send == .Data_Recvd { return .Protocol }
		if s.send == .Reset_Sent { return .Protocol }
		if s.send == .Reset_Recvd { return .Protocol }
	}

	if u64(n) > max(u64) - high { return .Flow_Control }
	if high + u64(n) > limit { return .Flow_Control }
	if u64(n) > max(u64) - m.data_sent { return .Flow_Control }
	if m.data_sent + u64(n) > m.max_data { return .Flow_Control }

	if slot < 0 {
		when ODIN_TEST {
			if m.allocation_failures > 0 {
				m.allocation_failures -= 1
				return .Allocation
			}
		}

		if free_stream_slots(m) == 0 {
			return .Capacity
		}

		slot = alloc_stream(m, id)
		m.streams[slot].recv_max = m.max_stream_data_recv
	}

	s := &m.streams[slot]
	s.externally_owned = true
	s.max_send = limit
	s.send = .Send
	s.next_offset = high + u64(n)
	m.data_sent += u64(n)
	add_send_retained(m, s, n)
	if fin {
		s.fin_sent = true
		s.send = .Data_Sent
	}

	if local && id & 2 == 0 && id >= m.next_send_stream {
		m.next_send_stream = id + 4
	}

	return .None
}

recovery_stream_send_ack :: proc(
	m: ^Recovery,
	id: u64,
	n: int,
	fin,
	reset: bool,
) -> Recovery_Error {
	if m == nil || !m.initialized || n < 0 {
		return .Invalid_Input
	}

	slot := find_stream(m, id)

	if slot < 0 {
		return .None
	}

	s := &m.streams[slot]

	if n > s.send_retained {
		return .Invalid_Input
	}

	sub_send_retained(m, s, n)
	s.acked += u64(n)
	if fin {
		s.fin_acked = true
	}

	if reset {
		s.send = .Reset_Recvd
		sub_send_retained(m, s, s.send_retained)
	}

	if s.fin_sent && s.fin_acked && s.send_retained == 0 && s.send == .Data_Sent {
		s.send = .Data_Recvd
	}

	maybe_free_stream(m, slot)
	return .None
}

recovery_stream_send_reset :: proc(m: ^Recovery, id, final_size: u64) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_Input
	}

	slot := find_stream(m, id)

	if slot < 0 {
		return .Invalid_Input
	}

	s := &m.streams[slot]

	if final_size != s.next_offset {
		return .Protocol
	}

	sub_send_retained(m, s, s.send_retained)
	s.send = .Reset_Sent
	return .None
}

// unique is the count of newly retained bytes in the connection's bounded
// receive bitmap. contiguous is its absolute contiguous frontier, not the
// highest offset. Flow credit counts highest offsets, including gaps.
recovery_stream_receive_admit :: proc(
	m: ^Recovery,
	id,
	offset: u64,
	n,
	unique: int,
	contiguous: u64,
	fin: bool,
) -> Recovery_Error {
	if m == nil { return .Invalid_Input }
	if !m.initialized { return .Invalid_Input }
	if m.closed { return .Invalid_Input }
	if n < 0 { return .Invalid_Input }
	if unique < 0 { return .Invalid_Input }
	if unique > n { return .Invalid_Input }
	if id >= u64(1) << 62 { return .Invalid_Input }
	if u64(n) > max(u64) - offset { return .Invalid_Input }

	end := offset + u64(n)
	slot := find_stream(m, id)
	local := id % 2 == u64(m.role)

	if local && (id & 2 != 0 || slot < 0) {
		return .Protocol
	}

	if !local && id / 4 >= m.max_streams_recv {
		return .Flow_Control
	}

	high, old_contiguous: u64
	limit := m.max_stream_data_recv

	if slot >= 0 {
		s := &m.streams[slot]
		high = s.recv_highest
		old_contiguous = s.recv_got
		limit = s.recv_max
		if s.recv == .Reset_Recvd {
			return .None
		}

		if s.recv_fin && (end > s.recv_final || fin && end != s.recv_final) {
			return .Protocol
		}
	}

	if fin && end < high {
		return .Protocol
	}

	if end > limit || contiguous < old_contiguous || contiguous > max(high, end) {
		return .Flow_Control
	}

	extra := max(high, end) - high

	if extra > max(u64) - m.recv_data || m.recv_data + extra > m.recv_max_data {
		return .Flow_Control
	}

	if slot < 0 {
		when ODIN_TEST {
			if m.allocation_failures > 0 {
				m.allocation_failures -= 1
				return .Allocation
			}
		}

		if free_stream_slots(m) == 0 {
			return .Capacity
		}

		slot = alloc_stream(m, id)
		m.streams[slot].recv_max = limit
	}

	s := &m.streams[slot]
	s.externally_owned = true
	s.recv_highest = max(high, end)
	s.recv_got = contiguous
	m.recv_data += extra
	add_recv_retained(m, s, unique)
	if s.recv == .Empty {
		s.recv = .Recv
	}

	if fin {
		s.recv_fin = true
		s.recv_final = end
		s.recv = .Size_Known
	}

	// FIN is complete only when every preceding byte has arrived and been read.
	if s.recv_fin && s.recv_got == s.recv_final && s.recv_retained == 0 {
		s.recv = .Data_Recvd
	}

	return .None
}

recovery_stream_receive_reset :: proc(m: ^Recovery, id, final_size: u64) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_Input
	}

	// A unidirectional stream this endpoint opened has no receive side
	// (RFC 9000 section 19.4).
	if id % 2 == u64(m.role) && id & 2 != 0 {
		return .Protocol
	}

	slot := find_stream(m, id)

	if slot < 0 {
		if e := recovery_stream_receive_admit(m, id, final_size, 0, 0, 0, false); e != .None {
			return e
		}

		slot = find_stream(m, id)
	}

	s := &m.streams[slot]

	if final_size < s.recv_highest { return .Protocol }
	if s.recv_fin && final_size != s.recv_final { return .Protocol }
	if final_size > s.recv_max { return .Protocol }

	extra := final_size - s.recv_highest

	if extra > m.recv_max_data - m.recv_data {
		return .Flow_Control
	}

	m.recv_data += extra
	s.recv_highest = final_size
	s.recv_final = final_size
	s.recv_fin = true
	sub_recv_retained(m, s, s.recv_retained)
	s.recv = .Reset_Recvd
	maybe_free_stream(m, slot)
	return .None
}

recovery_stream_receive_release :: proc(m: ^Recovery, id: u64, n: int) -> Recovery_Error {
	if m == nil || !m.initialized || n < 0 {
		return .Invalid_Input
	}

	slot := find_stream(m, id)

	if slot < 0 {
		return .Invalid_Input
	}

	if u64(n) > (u64(1) << 62) - 1 - m.recv_max_data { return .Invalid_Input }
	if u64(n) > (u64(1) << 62) - 1 - m.streams[slot].recv_max { return .Invalid_Input }

	stream_limit := m.streams[slot].recv_max + u64(n)

	if e := recovery_consume_recv(m, id, n); e != .None {
		return e
	}

	m.recv_max_data += u64(n)
	if resumed_slot := find_stream(m, id); resumed_slot >= 0 {
		m.streams[resumed_slot].recv_max = stream_limit
	}

	return .None
}

// Frees the slot of an externally owned stream that its owner has closed in
// both directions. Received bytes the application never consumed, including
// the unseen remainder of a reset stream, are returned as connection credit;
// credit is how far the connection receive limit rose.
recovery_stream_release :: proc(m: ^Recovery, id: u64) -> (credit: u64, err: Recovery_Error) {
	if m == nil || !m.initialized {
		return 0, .Invalid_Input
	}

	slot := find_stream(m, id)

	if slot < 0 {
		return 0, .None
	}

	s := &m.streams[slot]

	if s.recv_highest > s.consumed {
		credit = min(s.recv_highest - s.consumed, (u64(1) << 62) - 1 - m.recv_max_data)
	}

	m.recv_max_data += credit
	sub_send_retained(m, s, s.send_retained)
	sub_recv_retained(m, s, s.recv_retained)
	stream_detach_packets(m, slot)
	release_stream(m, s)
	return credit, .None
}
