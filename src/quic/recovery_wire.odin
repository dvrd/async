package quic

import "base:intrinsics"

ack_eliciting_emit :: proc(req: Recovery_Emit) -> bool {
	return req.ping || req.handshake_confirmed
}

free_packet :: proc(m: ^Recovery, space: int) -> int {
	free := ~m.packet_active[space]

	if free == 0 {
		return -1
	}

	i := int(intrinsics.count_trailing_zeros(free))

	if i >= len(m.packets[space]) {
		return -1
	}

	assert(!m.packets[space][i].active, "a packet entry active without its bit")
	return i
}

recovery_least_bytes :: proc(m: ^Recovery, req: Recovery_Emit) -> int {
	if req.space == .Initial && (m.role == .Client || ack_eliciting_emit(req)) {
		return K_MIN_INITIAL_DATAGRAM
	}

	return 1
}

recovery_emit :: proc(m: ^Recovery, now: i64, req: Recovery_Emit) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_State
	}

	if m.closed {
		return .Closed
	}

	if now < 0 || int(req.space) > 2 {
		return .Invalid_Input
	}

	sp := &m.spaces[int(req.space)]

	if sp.discarded {
		return .Discarded
	}

	eliciting := ack_eliciting_emit(req)

	if req.connection_close && (eliciting || req.attach_ack) {
		return .Invalid_Input
	}

	if req.attach_ack && req.ack_largest < req.ack_smallest || req.ack_delay < 0 {
		return .Invalid_Input
	}

	if req.space == .Handshake && !m.handshake_armed {
		return .Invalid_Input
	}

	if req.zero_rtt && (m.role != .Client || req.space != .Application || m.handshake_confirmed) {
		return .Invalid_Input
	}

	if req.space == .Application &&
	   !m.handshake_confirmed &&
	   !req.zero_rtt &&
	   !req.connection_close {
		return .Invalid_Input
	}

	if req.bytes < recovery_least_bytes(m, req) || req.bytes > m.max_datagram_size {
		return .Datagram_Too_Small
	}

	if eliciting && !req.probe && m.bytes_in_flight + req.bytes > m.congestion_window {
		return .Congestion_Limited
	}

	if eliciting && !req.probe && !req.mtu_probe {
		pacer_refill(m, now)
		if req.bytes > m.pacer_tokens {
			if !m.pacer_blocked || m.pacer_probe {
				m.pacer_need = req.bytes
				m.pacer_probe = false
			}

			if req.urgent {
				m.pacer_need = min(m.pacer_need, req.bytes)
				m.pacer_urgent = true
			}

			m.pacer_blocked = true
			return .Congestion_Limited
		}
	}

	if m.role == .Server &&
	   !m.address_validated &&
	   req.bytes > recovery_amplification_budget(m) {
		return .Anti_Amplification
	}

	when ODIN_TEST {
		if eliciting && m.allocation_failures > 0 {
			m.allocation_failures -= 1
			return .Allocation
		}
	}

	packet_index := -1

	if eliciting {
		if req.space == .Application && m.packets_take != nil && !m.packets_take(m) {
			return .Capacity
		}

		packet_index = free_packet(m, int(req.space))
		if packet_index < 0 {
			return .Capacity
		}
	}

	if m.in_recovery &&
	   m.recovery_first[int(req.space)] == RECOVERY_FIRST_UNSET &&
	   now > m.recovery_start {
		m.recovery_first[int(req.space)] = sp.next_send
	}

	if eliciting {
		p := &m.packets[int(req.space)][packet_index]
		p^ = {
			active        = true,
			path_epoch    = m.path_epoch,
			path          = m.path,
			number        = sp.next_send,
			sent_at       = now,
			sent_bytes    = req.bytes,
			ack_eliciting = true,
			in_flight     = true,
			zero_rtt      = req.zero_rtt,
			off_network   = m.off_network,
		}

		m.packet_active[int(req.space)] |= u64(1) << uint(packet_index)
		packet_order_add(m, int(req.space), packet_index)
		m.live_packets += 1
		m.bytes_in_flight += req.bytes
		m.pacer_tokens = max(m.pacer_tokens - req.bytes, 0)
		m.pacer_blocked = false
		m.pacer_urgent = false
		m.pacer_probe = false
		sp.ack_eliciting_flight += 1
		sp.last_ack_eliciting_at = now

		observe_time(m, now)
		rearm_timer(m)
		note_peaks(m)
		if !req.more_data && m.bytes_in_flight < m.congestion_window / 2 {
			m.app_limited = true
		} else if m.bytes_in_flight >= m.congestion_window / 2 {
			m.app_limited = false
		}
	}

	sp.next_send += 1
	if m.role == .Server {
		m.path_sent += req.bytes
	}

	if req.attach_ack {
		m.ack_pending[int(req.space)] = false
	}

	if req.connection_close {
		release_all(m)
	}

	observe_time(m, now)
	if m.role == .Client && req.space == .Handshake {
		_ = recovery_discard_space(m, .Initial)
	}

	return .None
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

recovery_follow_path :: proc(m: ^Recovery, path: u32) {
	if m.has_path && path == m.path {
		return
	}

	if !m.has_path {
		for &packets in m.packets {
			for &p in packets {
				if p.active && p.path_epoch == m.path_epoch {
					p.path = path
				}
			}
		}
	}

	m.has_path = true
	m.path = path
	m.address_validated = false
	m.path_received = 0
	m.path_sent = 0
}

recovery_receive :: proc(m: ^Recovery, now: i64, got: Recovery_Arrival) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_State
	}

	if now < 0 || got.bytes < 0 {
		return .Invalid_Input
	}

	observe_time(m, now)
	recovery_follow_path(m, got.path)

	if got.bytes > max(int) - m.path_received {
		return .Protocol
	}

	m.path_received += got.bytes
	if m.closed {
		return .Closed
	}

	if m.role == .Server && got.space == .Initial && got.bytes < K_MIN_INITIAL_DATAGRAM {
		return .Datagram_Too_Small
	}

	sp := &m.spaces[int(got.space)]

	if sp.discarded {
		return .Discarded
	}

	if mark_received(sp, got.number) {
		return .None
	}

	if sp.largest_recv == got.number {
		sp.largest_recv_at = now
		sp.has_largest_recv_at = true
	}

	if got.eliciting {
		m.ack_pending[int(got.space)] = true
	}

	if got.handshake_confirmed {
		if err := recovery_confirm_handshake(m); err != .None {
			return err
		}
	}

	if got.connection_close {
		release_all(m)
	}

	if got.space != .Handshake {
		return .None
	}

	if !m.handshake_armed {
		m.handshake_armed = true
		rearm_timer(m)
	}

	if m.role == .Server {
		m.address_validated = true
	}

	return recovery_discard_space(m, .Initial)
}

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
		s := stream_at(m, slot)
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
		stream_at(m, slot).recv_max = recovery_receive_start(m, id)
	}

	s := stream_at(m, slot)
	s.max_send = limit
	s.send = .Send
	s.next_offset = high + u64(n)
	m.data_sent += u64(n)
	add_send_retained(m, s, n)
	if fin {
		s.fin_sent = true
		s.send = .Data_Sent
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

	s := stream_at(m, slot)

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

	s := stream_at(m, slot)

	if final_size != s.next_offset {
		return .Protocol
	}

	sub_send_retained(m, s, s.send_retained)
	s.send = .Reset_Sent
	return .None
}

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
	limit := recovery_receive_start(m, id)

	if slot >= 0 {
		s := stream_at(m, slot)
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
		stream_at(m, slot).recv_max = limit
	}

	s := stream_at(m, slot)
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

	if s.recv_fin && s.recv_got == s.recv_final && s.recv_retained == 0 {
		s.recv = .Data_Recvd
	}

	return .None
}

recovery_stream_receive_reset :: proc(m: ^Recovery, id, final_size: u64) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_Input
	}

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

	s := stream_at(m, slot)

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

	if e := recovery_consume_recv(m, id, n); e != .None {
		return e
	}

	_ = recovery_receive_grant(m, u64(n))

	return .None
}

recovery_stream_receive_discard :: proc(m: ^Recovery, id: u64) -> (highest, granted: u64) {
	slot := find_stream(m, id)

	if slot < 0 {
		return 0, 0
	}

	s := stream_at(m, slot)
	assert(s.recv_highest >= s.consumed)
	unread := min(s.recv_highest - s.consumed, (u64(1) << 62) - 1 - m.recv_max_data)
	sub_recv_retained(m, s, s.recv_retained)
	s.consumed = s.recv_highest
	s.recv_got = s.recv_highest

	if s.recv == .Size_Known {
		s.recv = .Data_Recvd
	}

	return s.recv_highest, recovery_receive_grant(m, unread)
}

recovery_stream_receive_allow :: proc(m: ^Recovery, id: u64, limit: u64) {
	assert(limit < u64(1) << 62)
	slot := find_stream(m, id)

	if slot < 0 {
		return
	}

	s := stream_at(m, slot)
	s.recv_max = max(s.recv_max, limit)
}

recovery_receive_grant :: proc(m: ^Recovery, n: u64) -> (granted: u64) {
	paid := min(n, m.recv_withheld)
	m.recv_withheld -= paid
	m.recv_max_data += n - paid

	return n - paid
}

recovery_receive_withhold :: proc(m: ^Recovery, n: u64) {
	m.recv_withheld += n
}

recovery_receive_lend :: proc(m: ^Recovery, n: u64) {
	if n > (u64(1) << 62) - 1 - m.recv_max_data {
		return
	}

	m.recv_max_data += n
	m.recv_withheld += n
}

recovery_stream_release :: proc(m: ^Recovery, id: u64) -> (credit: u64, err: Recovery_Error) {
	if m == nil || !m.initialized {
		return 0, .Invalid_Input
	}

	slot := find_stream(m, id)

	if slot < 0 {
		return 0, .None
	}

	s := stream_at(m, slot)

	if s.recv_highest > s.consumed {
		credit = min(s.recv_highest - s.consumed, (u64(1) << 62) - 1 - m.recv_max_data)
	}

	credit = recovery_receive_grant(m, credit)
	sub_send_retained(m, s, s.send_retained)
	sub_recv_retained(m, s, s.recv_retained)
	release_stream(m, slot)
	return credit, .None
}
