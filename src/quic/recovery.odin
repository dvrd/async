package quic

import "base:intrinsics"

peer_completed :: proc(m: ^Recovery) -> bool {
	if m.role == .Server {
		return true
	}

	return m.peer_validated_us || m.handshake_confirmed
}

any_ack_eliciting :: proc(m: ^Recovery) -> bool {
	for s in m.spaces {
		if s.ack_eliciting_flight > 0 {
			return true
		}
	}

	return false
}

server_at_amp_limit :: proc(m: ^Recovery) -> bool {
	if m.role != .Server || m.address_validated {
		return false
	}

	return recovery_amplification_budget(m) <= 0
}

recovery_amplification_budget :: proc(m: ^Recovery) -> int {
	if m == nil || !m.initialized {
		return 0
	}

	if m.role != .Server || m.address_validated {
		return max(int)
	}

	if m.path_received > max(int) / K_ANTI_AMPLIFICATION {
		return max(int) - m.path_sent
	}

	room := K_ANTI_AMPLIFICATION * m.path_received - m.path_sent

	if room < 0 {
		return 0
	}

	return room
}

recovery_saturating_add :: proc(a, b: i64) -> i64 {
	if b < 0 {
		return a
	}

	if a > max(i64) - b {
		return max(i64)
	}

	return a + b
}

// Every event procedure that is handed a time records it, so an event that
// is not (keys discarded, the handshake armed) happens at the latest one.
observe_time :: proc(m: ^Recovery, now: i64) {
	if now > m.clock {
		m.clock = now
	}
}

// The events at which RFC 9002 calls SetLossDetectionTimer anchor the
// anti-deadlock timer, which then runs one PTO from that event.
rearm_timer :: proc(m: ^Recovery) {
	m.timer_anchor = m.clock
	m.has_timer_anchor = true
}

pto_duration :: proc(m: ^Recovery, space: Space) -> i64 {
	varied := m.rttvar

	if varied > max(i64) / 4 {
		varied = max(i64) / 4
	}

	varied *= 4
	if varied < m.granularity {
		varied = m.granularity
	}

	base := recovery_saturating_add(m.smoothed_rtt, varied)
	shift := m.pto_count

	if shift < 0 {
		shift = 0
	}

	if shift > 30 {
		shift = 30
	}

	duration := base

	for _ in 0 ..< shift {
		if duration > max(i64) / 2 {
			duration = max(i64)
			break
		}

		duration *= 2
	}

	if space == .Application {
		extra := m.max_ack_delay

		for _ in 0 ..< shift {
			if extra > max(i64) / 2 {
				extra = max(i64)
				break
			}

			extra *= 2
		}

		duration = recovery_saturating_add(duration, extra)
	}

	if duration < m.granularity {
		duration = m.granularity
	}

	return duration
}

recovery_loss_detection_timer :: proc(
	m: ^Recovery,
	now: i64,
	allow_application_pto: bool = true,
) -> Recovery_Timer {
	if m == nil || !m.initialized || m.closed {
		return {}
	}

	earliest: i64
	have := false
	space := Space.Initial

	for i in 0 ..< 3 {
		sp := m.spaces[i]

		if sp.has_loss_at && (!have || sp.loss_at < earliest) {
			have = true
			earliest = sp.loss_at
			space = Space(i)
		}
	}

	if have {
		return { armed = true, at = earliest, space = space, kind = .Loss }
	}

	if server_at_amp_limit(m) {
		return {}
	}

	if !any_ack_eliciting(m) && peer_completed(m) {
		return {}
	}

	if !any_ack_eliciting(m) {
		kind := Recovery_Timer_Kind.Anti_Deadlock_Initial
		sp := Space.Initial

		if m.handshake_armed {
			kind = .Anti_Deadlock_Handshake
			sp = .Handshake
		}

		// From the event that armed it (RFC 9002 Appendix A.8), so a later
		// query does not push it back. A model with no such event yet runs
		// from the query.
		from := now

		if m.has_timer_anchor {
			from = m.timer_anchor
		}

		return {
			armed = true,
			at = recovery_saturating_add(from, pto_duration(m, sp)),
			space = sp,
			kind = kind,
		}
	}

	best: i64
	best_space: Space
	found := false

	for i in 0 ..< 3 {
		sp := m.spaces[i]
		s := Space(i)

		if sp.ack_eliciting_flight <= 0 || sp.discarded {
			continue
		}

		if s == .Application && (!m.handshake_confirmed || !allow_application_pto) {
			if !found {
				return {}
			}

			return { armed = true, at = best, space = best_space, kind = .Probe }
		}

		at := recovery_saturating_add(sp.last_ack_eliciting_at, pto_duration(m, s))

		if !found || at < best {
			found = true
			best = at
			best_space = s
		}
	}

	if !found {
		return {}
	}

	return { armed = true, at = best, space = best_space, kind = .Probe }
}

loss_delay :: proc(m: ^Recovery) -> i64 {
	hi := m.latest_rtt

	if m.smoothed_rtt > hi {
		hi = m.smoothed_rtt
	}

	delay := hi

	if hi > max(i64) / K_TIME_NUM {
		delay = max(i64)
	} else {
		delay = (hi * K_TIME_NUM) / K_TIME_DEN
	}

	if delay < m.granularity {
		delay = m.granularity
	}

	return delay
}

retire_packet :: proc(m: ^Recovery, space, index: int) -> Recovery_Packet {
	assert(m.packets[space][index].active)
	packet_order_remove(m, space, index)

	return retire_held(m, space, index)
}

// retire_packet for a caller that retires several packets of a space and
// then takes them out of its order in one pass (packet_order_compact): until
// then the order still names them.
retire_held :: proc(m: ^Recovery, space, index: int) -> Recovery_Packet {
	p := &m.packets[space][index]
	assert(p.active)
	copy := p^

	if p.stream_slot >= 0 {
		s := &m.streams[p.stream_slot]
		assert(s.active && s.packets > 0, "a stream lost count of its packets")
		s.packets -= 1
	}

	if p.in_flight && p.path_epoch == m.path_epoch && p.path == m.path {
		m.bytes_in_flight -= p.sent_bytes
		if m.bytes_in_flight < 0 {
			m.bytes_in_flight = 0
		}
	}

	sp := &m.spaces[space]

	if p.ack_eliciting && sp.ack_eliciting_flight > 0 {
		sp.ack_eliciting_flight -= 1
	}

	if m.live_packets > 0 {
		m.live_packets -= 1
	}

	p^ = {}
	p.stream_slot = -1
	return copy
}

// Adds the packet in slot to the end of its space's order: every packet is
// numbered after the last (recovery_emit), so the order stays sorted.
packet_order_add :: proc(m: ^Recovery, space, slot: int) {
	n := m.order_n[space]
	assert(slot >= 0 && slot < len(m.packets[space]) && m.packets[space][slot].active)
	assert(n < len(m.packets[space]), "the order holds a packet no longer held")
	assert(
		n == 0 || packet_order_number(m, space, n - 1) < m.packets[space][slot].number,
		"a packet numbered out of order",
	)
	m.order_slot[space][n] = u8(slot)
	m.order_n[space] = n + 1
}

// Takes the packet in slot, which is being retired, out of its space's
// order: a search, then the slots after it move down one.
packet_order_remove :: proc(m: ^Recovery, space, slot: int) {
	n := m.order_n[space]
	k := packet_order_search(m, space, 0, m.packets[space][slot].number)
	assert(k < n && int(m.order_slot[space][k]) == slot, "a packet held is not in the order")
	ack_step(n - 1 - k)
	copy(m.order_slot[space][k:n - 1], m.order_slot[space][k + 1:n])
	m.order_n[space] = n - 1
}

// Takes the packets retire_held retired out of a space's order, from entry
// from on, which is below every one of them: a step per entry.
packet_order_compact :: proc(m: ^Recovery, space, from: int) {
	kept := from

	for k in from ..< m.order_n[space] {
		ack_step()
		slot := m.order_slot[space][k]

		if m.packets[space][slot].active {
			m.order_slot[space][kept] = slot
			kept += 1
		}
	}

	m.order_n[space] = kept
}

// The number of the packet at entry k of a space's order.
packet_order_number :: proc(m: ^Recovery, space, k: int) -> u64 {
	return m.packets[space][m.order_slot[space][k]].number
}

// The first entry of a space's order from at on whose number is at least
// number, or order_n.
packet_order_search :: proc(m: ^Recovery, space, at: int, number: u64) -> int {
	assert(at >= 0 && at <= m.order_n[space])
	lo, hi := at, m.order_n[space]

	for lo < hi {
		ack_step()
		mid := lo + (hi - lo) / 2

		if packet_order_number(m, space, mid) < number {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	assert(lo == m.order_n[space] || packet_order_number(m, space, lo) >= number)
	return lo
}

// Whether a space's order holds exactly the packets held, by number.
packet_order_valid :: proc(m: ^Recovery, space: int) -> bool {
	held := 0

	for p in m.packets[space] {
		held += 1 if p.active else 0
	}

	ok := m.order_n[space] == held

	for k in 0 ..< m.order_n[space] {
		ok = ok && m.packets[space][m.order_slot[space][k]].active
		if k > 0 {
			ok = ok && packet_order_number(m, space, k - 1) < packet_order_number(m, space, k)
		}
	}

	return ok
}

// The slot of a space's packet numbered number, or -1 when the model no
// longer holds it: one search of the order.
recovery_find_packet :: proc(m: ^Recovery, space: int, number: u64) -> int {
	k := packet_order_search(m, space, 0, number)

	if k == m.order_n[space] || packet_order_number(m, space, k) != number {
		return -1
	}

	return int(m.order_slot[space][k])
}

// The slot of the packet recovery_emit last put in a space's table, if it
// is numbered number and still held, or -1: a packet sent but not in
// flight (an ACK alone) is not held.
recovery_last_packet :: proc(m: ^Recovery, space: int, number: u64) -> int {
	n := m.order_n[space]

	if n == 0 || packet_order_number(m, space, n - 1) != number {
		return -1
	}

	return int(m.order_slot[space][n - 1])
}

// Walks the packets of a space that an ACK frame's ranges acknowledge,
// lowest number first. The ranges are descending and disjoint, as the frame
// lists them, so they are taken from the lowest up and each one's packets are
// found in the space's order by a search from where the last range ended: the
// work is a search per range and a step per packet acknowledged, however the
// peer splits its ranges. The walk reads the order: a caller retires the
// packets it found after the walk.
Packet_Walk :: struct {
	space:  int,
	ranges: [][2]u64,
	// The next range to search, counted down from the lowest, the last.
	next:   int,
	at:     int,
	// The top of the range being walked, while open.
	high:   u64,
	open:   bool,
}

packet_walk_start :: proc(space: int, ranges: [][2]u64) -> Packet_Walk {
	return { space = space, ranges = ranges, next = len(ranges) - 1 }
}

// The slot of the next packet held that the walk's ranges acknowledge,
// lowest number first.
packet_walk_next :: proc(m: ^Recovery, w: ^Packet_Walk) -> (slot: int, ok: bool) {
	for {
		if !w.open {
			if w.next < 0 {
				return -1, false
			}

			r := w.ranges[w.next]
			assert(r[0] <= r[1])
			assert(w.next == len(w.ranges) - 1 || r[0] > w.ranges[w.next + 1][1])
			w.at = packet_order_search(m, w.space, w.at, r[0])
			w.high = r[1]
			w.open = true
			w.next -= 1
		}

		if w.at < m.order_n[w.space] && packet_order_number(m, w.space, w.at) <= w.high {
			ack_step()
			w.at += 1
			return int(m.order_slot[w.space][w.at - 1]), true
		}

		w.open = false
	}
}

update_rtt :: proc(m: ^Recovery, now, ack_delay: i64, sent_at: i64) {
	if sent_at > now {
		return
	}

	m.latest_rtt = now - sent_at
	if !m.has_first_rtt {
		m.min_rtt = m.latest_rtt
		m.smoothed_rtt = m.latest_rtt
		m.rttvar = m.latest_rtt / 2
		m.first_rtt_sample = now
		m.has_first_rtt = true
		return
	}

	if m.latest_rtt < m.min_rtt {
		m.min_rtt = m.latest_rtt
	}

	delay := ack_delay

	if delay < 0 {
		delay = 0
	}

	if m.handshake_confirmed && delay > m.max_ack_delay {
		delay = m.max_ack_delay
	}

	adjusted := m.latest_rtt

	if m.latest_rtt >= recovery_saturating_add(m.min_rtt, delay) {
		adjusted = m.latest_rtt - delay
	}

	// rttvar uses the previous smoothed_rtt, matching Appendix A.7's order.
	diff := m.smoothed_rtt - adjusted

	if diff < 0 {
		diff = -diff
	}

	m.rttvar = (3 * m.rttvar + diff) / 4
	m.smoothed_rtt = (7 * m.smoothed_rtt + adjusted) / 8
}

detect_lost :: proc(
	m: ^Recovery,
	now: i64,
	space: int,
	lost_out: []u64,
) -> (n: int, err: Recovery_Error) {
	if lost_out != nil && len(lost_out) < len(m.packets[space]) {
		return 0, .Destination_Undersized
	}

	sp := &m.spaces[space]
	sp.has_loss_at = false
	if !sp.has_largest_acked {
		return 0, .None
	}

	delay := loss_delay(m)
	lost_before := now - delay
	lost: [K_MAX_PACKETS_PER_SPACE]u8
	count := 0
	// The order entry of the first packet lost.
	from := 0

	// The packets up to the largest acknowledged, in send order: retired
	// after the walk, so lost holds them in that order (note_persistent).
	for k in 0 ..< m.order_n[space] {
		ack_step()
		i := int(m.order_slot[space][k])
		p := m.packets[space][i]

		if p.number > sp.largest_acked {
			break
		}

		by_pn :=
			p.number <= max(u64) - u64(K_PACKET_THRESHOLD) &&
				sp.largest_acked >= p.number + u64(K_PACKET_THRESHOLD)
		by_time := p.sent_at <= lost_before

		if by_pn || by_time {
			from = k if count == 0 else from
			lost[count] = u8(i)
			count += 1
			continue
		}

		at := recovery_saturating_add(p.sent_at, delay)

		if !sp.has_loss_at || at < sp.loss_at {
			sp.loss_at = at
			sp.has_loss_at = true
		}
	}

	// Left unset: only copies[:count] is read, each entry written first.
	copies: [K_MAX_PACKETS_PER_SPACE]Recovery_Packet = ---
	for i in 0 ..< count {
		copies[i] = retire_held(m, space, int(lost[i]))
		if lost_out != nil {
			lost_out[i] = copies[i].number
		}
	}

	if count > 0 {
		packet_order_compact(m, space, from)
	}

	on_packets_lost_cc(m, now, copies[:count])
	return count, .None
}

recovery_acknowledge :: proc(
	m: ^Recovery,
	now: i64,
	space: Space,
	smallest, largest: u64,
	ack_delay: i64,
	has_ecn: bool,
	ecn_ce: u64,
	lost_out: []u64,
) -> (
	lost_n: int,
	err: Recovery_Error,
) {
	ranges := [1][2]u64{{ smallest, largest }}

	return recovery_acknowledge_ranges(
		m,
		now,
		space,
		ranges[:],
		ack_delay,
		has_ecn,
		ecn_ce,
		lost_out,
	)
}

// Applies one ACK frame. ranges are its acknowledged intervals {smallest,
// largest}, the one holding the frame's Largest Acknowledged first, as the
// frame lists them. The frame takes at most one RTT sample: only when its
// largest acknowledged packet is newly acknowledged and some packet it newly
// acknowledges is ack-eliciting, with ack_delay (RFC 9002 section 5.1). Every
// range is retired before loss detection runs, so a packet a lower range
// acknowledges is never declared lost by the same frame.
recovery_acknowledge_ranges :: proc(
	m: ^Recovery,
	now: i64,
	space: Space,
	ranges: [][2]u64,
	ack_delay: i64,
	has_ecn: bool,
	ecn_ce: u64,
	lost_out: []u64,
) -> (
	lost_n: int,
	err: Recovery_Error,
) {
	if m == nil || !m.initialized {
		return 0, .Invalid_State
	}

	if m.closed {
		return 0, .Closed
	}

	if now < 0 || ack_delay < 0 || len(ranges) == 0 || int(space) > 2 {
		return 0, .Invalid_Input
	}

	largest := ranges[0][1]

	for r, i in ranges {
		if r[1] < r[0] {
			return 0, .Invalid_Input
		}

		if i > 0 && r[1] >= ranges[i - 1][0] {
			return 0, .Invalid_Input
		}
	}

	si := int(space)

	if m.spaces[si].discarded {
		return 0, .Discarded
	}

	observe_time(m, now)
	if lost_out != nil && len(lost_out) < len(m.packets[si]) {
		return 0, .Destination_Undersized
	}

	sp := &m.spaces[si]

	if !sp.has_largest_acked || largest > sp.largest_acked {
		sp.largest_acked = largest
		sp.has_largest_acked = true
	}

	if space == .Handshake && m.role == .Client {
		m.peer_validated_us = true
	}

	// The count starts at zero: only an increase is a congestion signal.
	// Applied before the packets this ACK acknowledges are retired, which
	// on_ecn_congestion reads.
	if has_ecn && ecn_ce > m.ecn_ce[si] {
		m.ecn_ce[si] = ecn_ce
		on_ecn_congestion(m, now, si, largest)
	}

	when ODIN_TEST {
		expected := acked_by_scan(m, si, ranges)
	}

	// Found lowest number first, so acked is in number order, then retired.
	// Left unset (5.7 KB a received ACK): only acked[:acked_n] and
	// slots[:acked_n] are read, each entry written first.
	acked: [K_MAX_PACKETS_PER_SPACE]Recovery_Packet = ---
	slots: [K_MAX_PACKETS_PER_SPACE]u8 = ---
	acked_n := 0
	walk := packet_walk_start(si, ranges)

	for slot in packet_walk_next(m, &walk) {
		assert(acked_n < len(acked))
		slots[acked_n] = u8(slot)
		acked_n += 1
	}

	if acked_n > 0 {
		from := packet_order_search(m, si, 0, m.packets[si][slots[0]].number)

		for i in 0 ..< acked_n {
			acked[i] = retire_held(m, si, int(slots[i]))
		}

		packet_order_compact(m, si, from)
	}

	when ODIN_TEST {
		assert(acked_n == expected, "the order missed an acknowledged packet")
	}

	if acked_n == 0 {
		// A frame that newly acknowledges nothing keeps the PTO backoff (RFC
		// 9002 Appendix A.7 returns before the reset), so a repeated old ACK
		// cannot hold this endpoint at the base PTO.
		return detect_lost(m, now, si, lost_out)
	}

	note_acked_after(m, si, acked[:acked_n])
	largest_i := acked_n - 1
	eliciting := false

	for i in 0 ..< acked_n {
		ack_step()
		eliciting ||= acked[i].ack_eliciting
	}

	if eliciting &&
	   acked[largest_i].number == largest &&
	   acked[largest_i].path_epoch == m.path_epoch &&
	   acked[largest_i].path == m.path {
		update_rtt(m, now, ack_delay, acked[largest_i].sent_at)
	}

	lost_n, err = detect_lost(m, now, si, lost_out)
	if err != .None {
		return lost_n, err
	}

	for i in 0 ..< acked_n {
		ack_step()
		// The path carries datagrams of this size: losses counted before
		// it, this ACK's among them, say nothing of the path MTU.
		if acked[i].sent_bytes > K_MIN_INITIAL_DATAGRAM {
			m.oversize_lost = 0
		}

		if acked[i].path_epoch == m.path_epoch && acked[i].path == m.path {
			on_packet_acked_cc(m, acked[i].sent_at, acked[i].sent_bytes)
		}

		retire_stream_ack(m, acked[i])
	}

	if peer_completed(m) {
		m.pto_count = 0
	}

	rearm_timer(m)
	return lost_n, .None
}

// Marks each packet still held that is numbered below one of acked, which
// is in number order and retired, as acknowledged after, at the earliest
// send time of the acknowledged packets above it (Recovery_Packet.acked_after).
// The earliest from each acknowledged packet up is taken from the top down,
// then the packets below the largest acknowledged are walked in number
// order: a step per acknowledged packet and per packet held below the largest.
note_acked_after :: proc(m: ^Recovery, space: int, acked: []Recovery_Packet) {
	// Left unset: earliest[:n] is written below, from the top, before any read.
	earliest: [K_MAX_PACKETS_PER_SPACE]i64 = ---
	n := len(acked)
	assert(n > 0 && n <= len(earliest))
	earliest[n - 1] = acked[n - 1].sent_at

	for i := n - 2; i >= 0; i -= 1 {
		ack_step()
		assert(acked[i].number < acked[i + 1].number)
		earliest[i] = min(acked[i].sent_at, earliest[i + 1])
	}

	top := acked[n - 1].number
	j := 0

	for k in 0 ..< m.order_n[space] {
		number := packet_order_number(m, space, k)

		if number >= top {
			break
		}

		ack_step()
		for acked[j].number < number {
			ack_step()
			j += 1
		}

		p := &m.packets[space][m.order_slot[space][k]]

		if !p.acked_after || earliest[j] < p.acked_after_at {
			p.acked_after = true
			p.acked_after_at = earliest[j]
		}
	}

	when ODIN_TEST {
		for p in m.packets[space] {
			for a in acked {
				if p.active && a.number > p.number {
					assert(p.acked_after && p.acked_after_at <= a.sent_at)
				}
			}
		}
	}
}

when ODIN_TEST {
	// The packets of a space that ranges acknowledge, found by the scan of
	// every packet against every range that Packet_Walk replaced.
	acked_by_scan :: proc(m: ^Recovery, space: int, ranges: [][2]u64) -> int {
		count := 0

		for p in m.packets[space] {
			for r in ranges {
				if p.active && p.number >= r[0] && p.number <= r[1] {
					count += 1
				}
			}
		}

		return count
	}
}

recovery_on_timeout :: proc(
	m: ^Recovery,
	now: i64,
	lost_out: []u64,
	allow_application_pto: bool = true,
) -> (
	lost_n: int,
	kind: Recovery_Timer_Kind,
	err: Recovery_Error,
) {
	timer := recovery_loss_detection_timer(m, now, allow_application_pto)

	if !timer.armed {
		return 0, .None, .Invalid_State
	}

	if now < timer.at {
		return 0, .None, .Invalid_Input
	}

	observe_time(m, now)
	if timer.kind == .Loss {
		lost_n, err = detect_lost(m, now, int(timer.space), lost_out)
		rearm_timer(m)
		return lost_n, .Loss, err
	}

	// The packet a probe takes the slot of is reported in lost_out, as the
	// loss path's are.
	if lost_out != nil && len(lost_out) < len(m.packets[int(timer.space)]) {
		return 0, timer.kind, .Destination_Undersized
	}

	m.pto_count += 1
	if number, retired := probe_room(m, int(timer.space)); retired {
		lost_n = 1
		if lost_out != nil {
			lost_out[0] = number
		}
	}

	rearm_timer(m)
	return lost_n, timer.kind, .None
}

// A PTO sends an ack-eliciting probe (RFC 9002 section 6.2.4), which needs a
// free packet slot in its space. When every slot holds a packet in flight
// whose acknowledgement was lost, the oldest gives its slot up as a lost
// packet does, and its frames are sent again: otherwise no probe could go
// out, the peer, which acknowledged those packets already, would have
// nothing to answer, and the connection would wait out its idle timeout.
// The packet given up is reported as lost (recovery_on_timeout's lost_out).
// The oldest is the first of the space's order.
probe_room :: proc(m: ^Recovery, space: int) -> (number: u64, retired: bool) {
	if m.order_n[space] < len(m.packets[space]) {
		return 0, false
	}

	oldest := retire_packet(m, space, int(m.order_slot[space][0]))

	return oldest.number, true
}

recovery_discard_space :: proc(m: ^Recovery, space: Space) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_State
	}

	if space == .Application {
		return .Invalid_Input
	}

	si := int(space)
	sp := &m.spaces[si]

	if sp.discarded {
		return .None
	}

	for i in 0 ..< len(m.packets[si]) {
		if m.packets[si][i].active {
			copy := retire_packet(m, si, i)

			if copy.stream_slot >= 0 {
				// Key discard abandons this space's payload count.
				if copy.stream_slot < len(m.streams) && m.streams[copy.stream_slot].active {
					sub_send_retained(m, &m.streams[copy.stream_slot], copy.stream_bytes)
				}
			}
		}
	}

	assert(m.order_n[si] == 0)
	sp.discarded = true
	sp.has_loss_at = false
	sp.ack_eliciting_flight = 0
	m.pto_count = 0
	rearm_timer(m)
	return .None
}

recovery_arm_handshake :: proc(m: ^Recovery) -> Recovery_Error {
	if m == nil || !m.initialized || m.closed {
		return .Invalid_State
	}

	if !m.handshake_armed {
		m.handshake_armed = true
		rearm_timer(m)
	}

	return .None
}

recovery_confirm_handshake :: proc(m: ^Recovery) -> Recovery_Error {
	if m == nil || !m.initialized || m.closed {
		return .Invalid_State
	}

	m.handshake_confirmed = true
	m.peer_validated_us = true
	return recovery_discard_space(m, .Handshake)
}

recovery_reject_zero_rtt :: proc(m: ^Recovery) -> Recovery_Error {
	if m == nil || !m.initialized {
		return .Invalid_State
	}

	si := int(Space.Application)

	for i in 0 ..< len(m.packets[si]) {
		if m.packets[si][i].active && m.packets[si][i].zero_rtt {
			retire_packet(m, si, i)
		}
	}

	return .None
}

// RFC 9002 section 7.7: "Senders MUST either use pacing or limit such bursts.
// Senders SHOULD limit bursts to the initial congestion window". The pacer is
// a token bucket that holds the initial window and refills at N = 5/4 times
// the congestion window per smoothed RTT, the rate section 7.7 suggests. A
// sender that has been idle starts with a full bucket, one initial window.
pacer_refill :: proc(m: ^Recovery, now: i64) {
	if m.pacer_at < 0 || now < m.pacer_at {
		m.pacer_at = max(m.pacer_at, now)
		return
	}

	capacity := initial_window(m.max_datagram_size)
	elapsed := now - m.pacer_at
	srtt := max(m.smoothed_rtt, 1)
	cwnd := i64(max(m.congestion_window, 1))
	// From 4/5 of an RTT on the refill is at least one window, so the bucket
	// is full whatever the arithmetic would say.
	if elapsed >= srtt || elapsed > max(i64) / (5 * cwnd) {
		m.pacer_tokens = capacity
		m.pacer_at = now
		return
	}

	add := elapsed * 5 * cwnd / (4 * srtt)

	if add <= 0 {
		// Keep the elapsed time: a slow rate still adds up.
		return
	}

	m.pacer_tokens = int(min(i64(m.pacer_tokens) + add, i64(capacity)))
	m.pacer_at = now
}

// Whether a path MTU probe of size bytes may go now: the congestion window
// has room for it, and the pacer's bucket is full, the sender having paused
// long enough to refill it. The probe then goes whatever its size against
// the bucket, which a probe above the initial window could never wait for,
// and takes its tokens, all of them when it is the larger: it is the burst
// one bucket allows. Until then it is not tried at all, so it neither costs
// a sealing nor makes other packets wait for its tokens.
recovery_mtu_probe_ready :: proc(m: ^Recovery, now: i64, size: int) -> bool {
	if m.bytes_in_flight > m.congestion_window - size {
		return false
	}

	pacer_refill(m, now)

	return m.pacer_tokens >= initial_window(m.max_datagram_size)
}

// A probe that recovery_mtu_probe_ready holds waits for the bucket to fill
// while nothing else waits for the pacer: the pacing timer then wakes the
// sender for it, so an idle connection goes on with its search. A packet the
// pacer holds later replaces the wait with its own (recovery_emit).
recovery_mtu_probe_wait :: proc(m: ^Recovery) {
	if m.pacer_blocked {
		return
	}

	m.pacer_blocked = true
	m.pacer_need = initial_window(m.max_datagram_size)
	m.pacer_probe = true
}

// The most datagrams one pacer release lets go, as one GSO train: quinn's
// MAX_TRANSMIT_SEGMENTS.
PACER_BATCH :: 10

// Lets the packet the pacer holds wait for a batch rather than its own
// tokens: as many of the ready bytes as one release may send, at most
// PACER_BATCH datagrams, the bucket (one initial window, the burst bound) and
// what the congestion window has room for. A batch that cannot fill is not
// waited for: with fewer bytes ready, the release waits only for those. The
// long-run rate is unchanged; the sender wakes once per batch instead of once
// per datagram.
pacer_batch :: proc(m: ^Recovery, ready: int) {
	if !m.pacer_blocked || m.pacer_urgent || m.pacer_probe {
		return
	}

	batch := min(
		PACER_BATCH * m.max_datagram_size,
		initial_window(m.max_datagram_size),
		m.congestion_window - m.bytes_in_flight,
		ready,
	)

	// Before the address is validated no more may be sent than the
	// anti-amplification limit allows.
	if m.role == .Server && !m.address_validated {
		batch = min(batch, recovery_amplification_budget(m))
	}

	m.pacer_need = max(m.pacer_need, batch)
}

// When a packet the pacer held back may go: once a full datagram's worth of
// tokens has come in. Not armed while nothing waits for the pacer.
recovery_pacing_timer :: proc(m: ^Recovery) -> (at: i64, armed: bool) {
	if m == nil || !m.initialized || m.closed || !m.pacer_blocked || m.pacer_at < 0 {
		return 0, false
	}

	need := i64(max(m.pacer_need, m.max_datagram_size) - m.pacer_tokens)

	if need <= 0 {
		return m.pacer_at, true
	}

	srtt := max(m.smoothed_rtt, 1)
	cwnd := i64(max(m.congestion_window, 1))
	wait := srtt

	if need <= max(i64) / 4 / srtt {
		wait = min((need * 4 * srtt + 5 * cwnd - 1) / (5 * cwnd), srtt)
	}

	return recovery_saturating_add(m.pacer_at, max(wait, 1)), true
}

// The idle floor uses the current RTT-based PTO, independently of loss backoff.
recovery_base_pto :: proc(m: ^Recovery, space: Space = .Application) -> i64 {
	if m == nil || !m.initialized {
		return 1000 * MICROS
	}

	varied := max(m.granularity, 4 * min(m.rttvar, max(i64) / 4))
	result := recovery_saturating_add(m.smoothed_rtt, varied)

	if space == .Application {
		result = recovery_saturating_add(result, m.max_ack_delay)
	}

	return max(result, m.granularity)
}

// RFC 9002 Appendix B.7: an increase of the ECN-CE count an ACK reports is a
// congestion event unless the recovery period running began after the ACK's
// largest acknowledged packet was sent. Within a space, packet numbers rise
// with send time, so the largest's number tells it, whether the model keeps
// that packet (in flight) or not (ACK-only): it was sent after the period
// began if it is numbered at or above recovery_first, the first number sent
// after recovery_start.
//
// Congestion control is per path (RFC 9000 sections 9.4 and 13.4.2), and a
// path is its peer address: a largest sent before the current path epoch
// began (path_first) or to another address (a kept packet marked off_network,
// a probe or a PATH_RESPONSE) gives no event. A port-only rebind keeps the
// address, the epoch and the congestion state, so its packets count.
// Whether it started an event, counted in ecn_congestion_events.
on_ecn_congestion :: proc(m: ^Recovery, now: i64, space: int, largest: u64) -> bool {
	if largest < m.spaces[space].path_first {
		return false
	}

	// The largest acknowledged went to another address: its CE marks say
	// nothing of the active path.
	slot := recovery_find_packet(m, space, largest)

	if slot >= 0 && m.packets[space][slot].off_network {
		return false
	}

	if m.in_recovery && largest < m.recovery_first[space] {
		return false
	}

	enter_recovery(m, now)
	m.ecn_congestion_events += 1
	return true
}

in_recovery_at :: proc(m: ^Recovery, sent_at: i64) -> bool {
	return m.in_recovery && sent_at <= m.recovery_start
}

// RFC 9002 Appendix B.6. Half the congestion window, not bytes in flight.
// in_recovery stays set so a later loss of an older packet does not reduce again.
// Whether it started an event: false when the recovery period covers sent_at.
on_congestion_event :: proc(m: ^Recovery, now, sent_at: i64) -> bool {
	if in_recovery_at(m, sent_at) {
		return false
	}

	enter_recovery(m, now)
	return true
}

// Starts a recovery period at now and halves the window, to its floor at most.
enter_recovery :: proc(m: ^Recovery, now: i64) {
	m.in_recovery = true
	m.recovery_start = now

	m.recovery_first = { RECOVERY_FIRST_UNSET, RECOVERY_FIRST_UNSET, RECOVERY_FIRST_UNSET }

	half := m.congestion_window / 2
	m.ssthresh = i64(half)
	floor := minimum_window(m.max_datagram_size)

	if half < floor {
		m.congestion_window = floor
	} else {
		m.congestion_window = half
	}
}

on_packet_acked_cc :: proc(m: ^Recovery, sent_at: i64, sent_bytes: int) {
	if m.app_limited || m.flow_limited || sent_bytes <= 0 {
		return
	}

	if in_recovery_at(m, sent_at) {
		return
	}

	if m.ssthresh < 0 || i64(m.congestion_window) < m.ssthresh {
		if m.congestion_window <= max(int) - sent_bytes {
			m.congestion_window += sent_bytes
		}

		return
	}

	if m.congestion_window <= 0 {
		return
	}

	grow := m.max_datagram_size * sent_bytes / m.congestion_window

	if grow < 0 {
		return
	}

	if m.congestion_window <= max(int) - grow {
		m.congestion_window += grow
	}
}

persistent_duration :: proc(m: ^Recovery) -> i64 {
	varied := m.rttvar

	if varied > max(i64) / 4 {
		varied = max(i64) / 4
	}

	varied *= 4
	if varied < m.granularity {
		varied = m.granularity
	}

	base := m.smoothed_rtt + varied + m.max_ack_delay

	return base * K_PERSISTENT_CONGESTION_THRESHOLD
}

// RFC 9002 section 7.6.2: persistent congestion is two lost ack-eliciting
// packets, sent after the first RTT sample, more than the persistent-congestion
// duration apart, with no packet sent between them acknowledged. lost is in
// send order, as detect_lost walks the packets; an acknowledged packet
// between two of them starts a new period at the later one.
note_persistent :: proc(m: ^Recovery, lost: []Recovery_Packet) {
	if !m.has_first_rtt {
		return
	}

	duration := persistent_duration(m)
	// The first and the last packet of the period that counts.
	start, prev := -1, -1

	for p, i in lost {
		ack_step()
		if p.path_epoch != m.path_epoch { continue }
		if p.path != m.path { continue }
		if !p.ack_eliciting { continue }
		if p.mtu_probe { continue }
		if p.sent_at <= m.first_rtt_sample { continue }

		if prev < 0 || lost[prev].acked_after && lost[prev].acked_after_at < p.sent_at {
			start, prev = i, i
			continue
		}

		if p.sent_at - lost[start].sent_at > duration {
			m.congestion_window = minimum_window(m.max_datagram_size)
			m.in_recovery = false
			// RFC 9002 section 5.2: min_rtt restarts from the newest sample.
			m.min_rtt = m.latest_rtt
			return
		}

		prev = i
	}
}

on_packets_lost_cc :: proc(m: ^Recovery, now: i64, lost: []Recovery_Packet) {
	last := i64(-1)

	for p in lost {
		if p.mtu_probe {
			continue
		}

		if p.sent_bytes > K_MIN_INITIAL_DATAGRAM {
			m.oversize_lost += 1
		}

		if p.path_epoch == m.path_epoch && p.path == m.path && p.in_flight && p.sent_at > last {
			last = p.sent_at
		}
	}

	if last >= 0 {
		on_congestion_event(m, now, last)
	}

	note_persistent(m, lost)
}

recovery_configure :: proc(m: ^Recovery, limits: Recovery_Limits) -> Recovery_Error {
	if m == nil || !m.initialized || m.closed {
		return .Invalid_State
	}

	if limits.max_data < m.max_data { return .Protocol }
	if limits.max_stream_data < m.max_stream_data_send { return .Protocol }
	if limits.max_streams < m.max_streams_send { return .Protocol }
	if limits.recv_max_data < m.recv_max_data { return .Protocol }
	if limits.recv_max_stream_data < m.max_stream_data_recv { return .Protocol }
	if limits.recv_max_streams < m.max_streams_recv { return .Protocol }

	m.max_data = limits.max_data
	m.max_stream_data_send = limits.max_stream_data
	m.max_streams_send = limits.max_streams
	m.recv_max_data = limits.recv_max_data
	m.max_stream_data_recv = limits.recv_max_stream_data
	m.max_streams_recv = limits.recv_max_streams
	for &s in m.streams {
		if !s.active {
			continue
		}

		if m.max_stream_data_send > s.max_send {
			s.max_send = m.max_stream_data_send
		}

		if m.max_stream_data_recv > s.recv_max {
			s.recv_max = m.max_stream_data_recv
		}
	}

	return .None
}

note_peaks :: proc(m: ^Recovery) {
	if m.live_packets > m.peak_packets {
		m.peak_packets = m.live_packets
	}

	if m.live_streams > m.peak_streams {
		m.peak_streams = m.live_streams
	}

	if m.retained > m.peak_retained {
		m.peak_retained = m.retained
	}
}

add_retained :: proc(m: ^Recovery, s: ^Recovery_Stream, n: int) {
	s.retained += n
	m.retained += n
	note_peaks(m)
}

sub_retained :: proc(m: ^Recovery, s: ^Recovery_Stream, n: int) {
	drop := n

	if drop > s.retained {
		drop = s.retained
	}

	s.retained -= drop
	m.retained -= drop
	if m.retained < 0 {
		m.retained = 0
	}
}

add_send_retained :: proc(m: ^Recovery, s: ^Recovery_Stream, n: int) {
	s.send_retained += n; add_retained(m, s, n)
}

sub_send_retained :: proc(m: ^Recovery, s: ^Recovery_Stream, n: int) {
	drop := min(n, s.send_retained); s.send_retained -= drop; sub_retained(m, s, drop)
}

add_recv_retained :: proc(m: ^Recovery, s: ^Recovery_Stream, n: int) {
	s.recv_retained += n; add_retained(m, s, n)
}

sub_recv_retained :: proc(m: ^Recovery, s: ^Recovery_Stream, n: int) {
	drop := min(n, s.recv_retained); s.recv_retained -= drop; sub_retained(m, s, drop)
}

find_stream :: proc(m: ^Recovery, id: u64) -> int {
	slot := id_index_find(&m.stream_index, id)
	assert(slot < 0 || m.streams[slot].active && m.streams[slot].id == id)

	return slot
}

// Releases an active stream's slot: zero again, and out of the index.
release_stream :: proc(m: ^Recovery, s: ^Recovery_Stream) {
	assert(s.active)
	assert(s.packets == 0, "a stream released with a packet in flight")
	index := intrinsics.ptr_sub(s, &m.streams[0])
	assert(index >= 0 && index < len(m.streams))
	id_index_remove(&m.stream_index, s.id)
	s^ = {}
	m.stream_active[index / 64] &~= u64(1) << uint(index % 64)
	m.live_streams -= 1
}

free_stream_slots :: proc(m: ^Recovery) -> int {
	return len(m.streams) - m.live_streams
}

alloc_stream :: proc(m: ^Recovery, id: u64) -> int {
	for w in 0 ..< STREAM_ACTIVE_WORDS {
		free := ~m.stream_active[w]

		if free == 0 {
			continue
		}

		i := w * 64 + int(intrinsics.count_trailing_zeros(free))

		if i >= len(m.streams) {
			break
		}

		s := &m.streams[i]
		// A stream not active is all zero (release_stream, release_all).
		assert(!s.active)
		s^ = { active = true, id = id }
		m.stream_active[w] |= u64(1) << uint(i % 64)
		id_index_insert(&m.stream_index, id, i)
		m.live_streams += 1
		note_peaks(m)
		return i
	}

	return -1
}

// Lets the packets in flight that name stream index stop naming it, for an
// owner that frees the stream before they are acknowledged or lost: their
// fate then concerns no stream, and the slot may be reused.
stream_detach_packets :: proc(m: ^Recovery, index: int) {
	s := &m.streams[index]

	if s.packets == 0 {
		return
	}

	for space in 0 ..< 3 {
		for &p in m.packets[space] {
			if s.packets > 0 && p.active && p.stream_slot == index {
				p.stream_slot = -1
				s.packets -= 1
			}
		}
	}

	assert(s.packets == 0)
}

stream_in_flight :: proc(m: ^Recovery, index: int) -> bool {
	ack_step()
	when ODIN_TEST {
		held := 0

		for space in 0 ..< 3 {
			for p in m.packets[space] {
				held += 1 if p.active && p.stream_slot == index else 0
			}
		}

		assert(held == int(m.streams[index].packets), "a stream lost count of its packets")
	}

	return m.streams[index].packets > 0
}

maybe_free_stream :: proc(m: ^Recovery, index: int) {
	s := &m.streams[index]

	if !s.active || s.externally_owned || stream_in_flight(m, index) {
		return
	}

	send_done := s.send == .Empty || s.send == .Data_Recvd || s.send == .Reset_Recvd
	recv_done := s.recv == .Empty || s.recv == .Data_Recvd || s.recv == .Reset_Recvd

	if send_done && recv_done && s.retained == 0 {
		release_stream(m, s)
	}
}

release_all :: proc(m: ^Recovery) {
	for space in 0 ..< 3 {
		for &p in m.packets[space] {
			p = {}
			p.stream_slot = -1
		}

		m.order_n[space] = 0

		m.spaces[space].ack_eliciting_flight = 0
		m.spaces[space].has_loss_at = false
	}

	for &s in m.streams {
		s = {}
	}

	m.stream_active = {}
	id_index_clear(&m.stream_index)
	m.live_packets = 0
	m.live_streams = 0
	m.retained = 0
	m.bytes_in_flight = 0
	m.closed = true
}

our_bidi :: proc(role: Recovery_Role, id: u64) -> bool {
	return id % 4 == (0 if role == .Client else 1)
}

peer_bidi :: proc(role: Recovery_Role, id: u64) -> bool {
	return id % 4 == (1 if role == .Client else 0)
}

// Dry-run. Does not allocate. Gaps are rejected; lower ids are not implied open.
plan_send_stream :: proc(
	m: ^Recovery,
	id: u64,
	n: int,
	fin, reset: bool,
	reset_final: u64,
) -> (
	slot: int,
	fresh: bool,
	err: Recovery_Error,
) {
	if reset && (n != 0 || fin) {
		return -1, false, .Invalid_Input
	}

	slot = find_stream(m, id)
	fresh = slot < 0
	if fresh {
		if !our_bidi(m.role, id) || id != m.next_send_stream {
			return -1, false, .Protocol
		}

		if m.max_streams_send == 0 || id / 4 >= m.max_streams_send {
			return -1, false, .Flow_Control
		}

		if free_stream_slots(m) < 1 {
			return -1, false, .Capacity
		}
	}

	high := u64(0)

	if slot >= 0 {
		s := m.streams[slot]

		if s.send == .Reset_Recvd { return -1, false, .Protocol }
		if s.send == .Data_Recvd { return -1, false, .Protocol }
		if (s.send == .Data_Sent && !reset) { return -1, false, .Protocol }
		if (s.send == .Reset_Sent && !reset) { return -1, false, .Protocol }

		high = s.next_offset
	}

	if reset {
		if reset_final < high {
			return -1, false, .Protocol
		}

		extra := reset_final - high

		if m.data_sent > max(u64) - extra || m.data_sent + extra > m.max_data {
			return -1, false, .Flow_Control
		}

		return slot, fresh, .None
	}

	if n < 0 || (n == 0 && !fin) {
		return -1, false, .Invalid_Input
	}

	add := u64(n)

	if high > max(u64) - add {
		return -1, false, .Protocol
	}

	end := high + add
	limit := m.max_stream_data_send

	if slot >= 0 && m.streams[slot].max_send > limit {
		limit = m.streams[slot].max_send
	}

	if end > limit || m.data_sent > max(u64) - add || m.data_sent + add > m.max_data {
		return -1, false, .Flow_Control
	}

	return slot, fresh, .None
}

commit_send_stream :: proc(
	m: ^Recovery,
	id: u64,
	n: int,
	fin,
	reset: bool,
	reset_final: u64,
) -> int {
	slot := find_stream(m, id)

	if slot < 0 {
		slot = alloc_stream(m, id)
		s := &m.streams[slot]
		s.max_send = m.max_stream_data_send
		s.recv_max = m.max_stream_data_recv
		s.send = .Send
		m.next_send_stream = id + 4
	}

	s := &m.streams[slot]

	if reset {
		extra := reset_final - s.next_offset
		m.data_sent += extra
		s.next_offset = reset_final
		sub_send_retained(m, s, s.send_retained)
		s.send = .Reset_Sent
		s.fin_sent = false
		return slot
	}

	if n > 0 {
		add_send_retained(m, s, n)
		m.data_sent += u64(n)
		s.next_offset += u64(n)
		if s.send == .Empty {
			s.send = .Send
		}
	}

	if fin {
		s.fin_sent = true
		s.send = .Data_Sent
	}

	return slot
}

retire_stream_ack :: proc(m: ^Recovery, p: Recovery_Packet) {
	if p.stream_slot < 0 || p.stream_slot >= len(m.streams) {
		return
	}

	s := &m.streams[p.stream_slot]

	if !s.active {
		return
	}

	if p.retires_reset {
		if s.send == .Reset_Sent {
			s.send = .Reset_Recvd
			sub_send_retained(m, s, s.send_retained)
			maybe_free_stream(m, p.stream_slot)
		}

		return
	}

	if p.stream_bytes > 0 {
		sub_send_retained(m, s, p.stream_bytes)
		s.acked += u64(p.stream_bytes)
		if s.acked > s.next_offset {
			s.acked = s.next_offset
		}
	}

	if s.fin_sent && s.retained == 0 && s.send == .Data_Sent {
		s.send = .Data_Recvd
		maybe_free_stream(m, p.stream_slot)
	}
}

// Local STOP_SENDING reaction: drop payload retention immediately. The RESET
// frame is a later emit and is what the peer acknowledges.
recovery_abandon_send :: proc(m: ^Recovery, id: u64) -> Recovery_Error {
	if m == nil || !m.initialized || m.closed {
		return .Invalid_State
	}

	slot := find_stream(m, id)

	if slot < 0 {
		return .Invalid_Input
	}

	s := &m.streams[slot]

	if s.send == .Reset_Sent || s.send == .Reset_Recvd || s.send == .Data_Recvd {
		return .None
	}

	sub_send_retained(m, s, s.send_retained)
	s.send = .Reset_Sent
	return .None
}

recovery_consume_recv :: proc(m: ^Recovery, id: u64, n: int) -> Recovery_Error {
	if m == nil || !m.initialized || n < 0 {
		return .Invalid_State
	}

	slot := find_stream(m, id)

	if slot < 0 {
		return .Invalid_Input
	}

	s := &m.streams[slot]

	if n > s.recv_retained {
		return .Invalid_Input
	}

	sub_recv_retained(m, s, n)
	s.consumed += u64(n)
	if s.recv_fin && s.recv_got == s.recv_final && s.recv_retained == 0 && s.recv == .Size_Known {
		s.recv = .Data_Recvd
		maybe_free_stream(m, slot)
	}

	if s.recv == .Reset_Recvd && s.retained == 0 {
		maybe_free_stream(m, slot)
	}

	return .None
}

accept_recv_stream :: proc(m: ^Recovery, id: u64) -> (int, Recovery_Error) {
	slot := find_stream(m, id)

	if slot >= 0 {
		return slot, .None
	}

	if !peer_bidi(m.role, id) || id != m.next_recv_stream {
		return -1, .Protocol
	}

	if m.max_streams_recv == 0 || id / 4 >= m.max_streams_recv {
		return -1, .Flow_Control
	}

	if free_stream_slots(m) < 1 {
		return -1, .Capacity
	}

	return -1, .None
}

open_recv_stream :: proc(m: ^Recovery, id: u64) -> int {
	slot := find_stream(m, id)

	if slot >= 0 {
		return slot
	}

	slot = alloc_stream(m, id)
	s := &m.streams[slot]
	s.max_send = m.max_stream_data_send
	s.recv_max = m.max_stream_data_recv
	s.recv = .Recv
	m.next_recv_stream = id + 4
	return slot
}

commit_recv_data :: proc(m: ^Recovery, id: u64, offset: u64, n: int, fin: bool) -> Recovery_Error {
	if n < 0 || u64(n) > max(u64) - offset {
		return .Invalid_Input
	}

	end := offset + u64(n)
	slot := find_stream(m, id)

	if slot < 0 {
		_, err := accept_recv_stream(m, id)
		// Capacity is an admission. Injection wins over a full stream table.
		// Flow-control and stream-id rejection above are not admissions.
		when ODIN_TEST {
			if err == .Capacity && m.allocation_failures > 0 {
				m.allocation_failures -= 1
				return .Allocation
			}
		}

		if err != .None {
			return err
		}

		if offset != 0 {
			return .Protocol
		}

		if u64(n) > m.max_stream_data_recv { return .Flow_Control }
		if m.recv_data > max(u64) - u64(n) { return .Flow_Control }
		if m.recv_data + u64(n) > m.recv_max_data { return .Flow_Control }

		when ODIN_TEST {
			if m.allocation_failures > 0 {
				m.allocation_failures -= 1
				return .Allocation
			}
		}

		slot = open_recv_stream(m, id)
	}

	s := &m.streams[slot]

	if s.recv == .Reset_Recvd || s.recv == .Data_Recvd {
		return .Protocol
	}

	if s.recv_fin && end > s.recv_final {
		return .Protocol
	}

	if s.recv_fin && fin && end != s.recv_final {
		return .Protocol
	}

	if end < s.recv_got || (end == s.recv_got && n > 0) {
		return .None
	}

	if end > s.recv_got {
		if offset != s.recv_got {
			return .Protocol
		}

		if end > s.recv_max { return .Flow_Control }
		if m.recv_data > max(u64) - u64(n) { return .Flow_Control }
		if m.recv_data + u64(n) > m.recv_max_data { return .Flow_Control }

		add_recv_retained(m, s, n)
		s.recv_got = end
		m.recv_data += u64(n)
		if s.recv == .Empty {
			s.recv = .Recv
		}
	}

	if fin {
		s.recv_fin = true
		s.recv_final = s.recv_got
		s.recv = .Size_Known
		if s.retained == 0 {
			s.recv = .Data_Recvd
			maybe_free_stream(m, slot)
		}
	}

	return .None
}

commit_recv_reset :: proc(m: ^Recovery, id, final_size: u64) -> Recovery_Error {
	slot, err := accept_recv_stream(m, id)
	when ODIN_TEST {
		if err == .Capacity && m.allocation_failures > 0 {
			m.allocation_failures -= 1
			return .Allocation
		}
	}

	if err != .None {
		return err
	}

	if slot >= 0 {
		s := m.streams[slot]

		if s.recv == .Reset_Recvd {
			if final_size != s.recv_final {
				return .Protocol
			}

			return .None
		}

		if final_size < s.recv_got || (s.recv_fin && final_size != s.recv_final) {
			return .Protocol
		}

		extra := final_size - s.recv_got

		if m.recv_data > max(u64) - extra || m.recv_data + extra > m.recv_max_data {
			return .Flow_Control
		}

	} else if final_size > m.recv_max_data - m.recv_data || final_size > m.max_stream_data_recv {
		return .Flow_Control
	}

	when ODIN_TEST {
		if slot < 0 && m.allocation_failures > 0 {
			m.allocation_failures -= 1
			return .Allocation
		}
	}

	slot = open_recv_stream(m, id)
	s := &m.streams[slot]
	extra := final_size - s.recv_got
	m.recv_data += extra
	s.recv_final = final_size
	s.recv_got = final_size
	sub_recv_retained(m, s, s.recv_retained)
	s.recv = .Reset_Recvd
	maybe_free_stream(m, slot)
	return .None
}
