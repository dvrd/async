package quic

import "core:sync"

CREDIT_STREAM_STEP :: 4
CREDIT_SPARE_PART :: 4
CREDIT_NEEDED_PART :: 4
CREDIT_DELIVERY_EARNS :: 2
STREAM_REST_UNKNOWN :: max(u64)

Credit_Limits :: struct {
	window:            u64,
	stream_window:     u64,
	uni_stream_window: u64,
	streams:           [2]u64,
}

Credit :: struct {
	window:          u64,
	delivered:       u64,
	reaped:          [4]u64,
	start:           Credit_Limits,
	most:            Credit_Limits,
	local_uni:       u64,
	refused_packets: ^u64,
}

credit_stream_limits :: proc(streams: [2]u64, both: u64) -> (limits: [2]u64, valid: bool) {
	if streams == {} {
		return { both, both }, true
	}

	return streams, streams[0] <= both && streams[1] <= both
}

credit_limits :: proc(limits: Recovery_Limits, streams: [2]u64) -> Credit_Limits {
	uni := limits.recv_max_uni_stream_data

	return {
		window = limits.recv_max_data,
		stream_window = limits.recv_max_stream_data,
		uni_stream_window = uni if uni != 0 else limits.recv_max_stream_data,
		streams = streams,
	}
}

credit_begin :: proc(
	start: Credit_Limits,
	most: Credit_Limits,
	local_uni: u64 = 0,
) -> (credit: Credit, valid: bool) {
	limit := start

	if most.window != 0 {
		limit.window = most.window
	}

	if most.stream_window != 0 {
		limit.stream_window = most.stream_window
	}

	for streams, kind in most.streams {
		if streams != 0 {
			limit.streams[kind] = streams
		}
	}

	credit = { window = start.window, start = start, most = limit, local_uni = local_uni }

	if local_uni > CONNECTION_STREAMS { return {}, false }
	if limit == start { return credit, true }
	if limit.window < start.window { return {}, false }
	if limit.window >= u64(1) << 62 { return {}, false }
	if limit.stream_window < start.stream_window { return {}, false }
	if limit.stream_window >= u64(1) << 62 { return {}, false }

	for streams, kind in limit.streams {
		if streams < start.streams[kind] { return {}, false }
		if streams > CONNECTION_STREAMS { return {}, false }
	}

	if limit.streams == start.streams { return credit, true }

	return credit, start.streams[0] + start.streams[1] + local_uni <= STREAM_RESIDENT
}

credit_grows :: proc(c: ^Connection) -> bool {
	return c.credit.most.streams != c.credit.start.streams
}

credit_peer :: proc(c: ^Connection, kind: int) -> int {
	return kind << 1 | 1 - int(c.role)
}

credit_records :: proc(c: ^Connection) -> int {
	k := &c.credit
	role := int(c.role)
	live := c.recv_streams[0] - k.reaped[credit_peer(c, 0)]
	live += c.recv_streams[1] - k.reaped[credit_peer(c, 1)]
	live += c.opened[role] - k.reaped[role]
	live += max(c.opened[2 + role], k.local_uni) - k.reaped[2 + role]

	return int(live)
}

credit_covered :: proc(c: ^Connection) -> bool {
	return !credit_grows(c) || credit_records(c) <= buf_slots(c)
}

credit_opens :: proc(c: ^Connection, id: u64) -> bool {
	if !credit_grows(c) {
		return true
	}

	reserved := id & 2 != 0 && c.opened[2 + int(c.role)] < c.credit.local_uni

	return credit_records(c) + int(!reserved) <= buf_slots(c)
}

credit_earned :: proc(c: ^Connection) -> u64 {
	return c.credit.start.window + c.credit.delivered * CREDIT_DELIVERY_EARNS
}

credit_unread :: proc(c: ^Connection) -> u64 {
	settled := c.model.recv_max_data - c.model.recv_withheld - c.credit.window

	return c.model.recv_data - settled
}

credit_read :: proc(c: ^Connection) {
	credit_window_follow(c)
	max_data_mark(c)
	credit_spare(c)
}

credit_window_next :: proc(c: ^Connection) -> u64 {
	k := &c.credit
	p := &c.streams

	if p.store.pool == nil {
		return k.most.window
	}

	share := u64(pool_share(p))
	window := min((share - share / 4) * POOL_BLOCK, credit_earned(c))

	return clamp(window, k.start.window, k.most.window)
}

credit_window_follow :: proc(c: ^Connection) {
	k := &c.credit

	if k.most.window == k.start.window {
		return
	}

	next := credit_window_next(c)

	if next < k.window {
		recovery_receive_withhold(&c.model, k.window - next)
		k.window = next
		return
	}

	if next - k.window > (u64(1) << 62) - 1 - c.model.recv_max_data {
		return
	}

	_ = recovery_receive_grant(&c.model, next - k.window)
	k.window = next
}

credit_room :: proc(c: ^Connection) -> u64 {
	received := c.model.recv_data

	return max(max_data_told(c), received) - received
}

credit_spare :: proc(c: ^Connection) {
	received := c.model.recv_data
	spare := c.credit.start.window / CREDIT_SPARE_PART
	told := credit_room(c)

	if told >= spare / 2 {
		return
	}

	room := c.model.recv_max_data - received
	stored := credit_storable(c, spare)

	if room < stored {
		recovery_receive_lend(&c.model, stored - room)
		room = stored
	}

	if room - told >= spare / 2 {
		max_data_owe(c)
	}
}

credit_peer_waits :: proc(c: ^Connection) {
	credit_spare(c)
	max_data_owe(c)
}

credit_storable :: proc(c: ^Connection, wanted: u64) -> u64 {
	p := &c.streams

	if p.store.pool == nil {
		return 0
	}

	earned, unread := credit_earned(c), credit_unread(c)

	if earned <= unread {
		return 0
	}

	return min(wanted, earned - unread, u64(max(pool_room(p, .Recv), 0)) * POOL_BLOCK)
}

credit_stored :: proc(c: ^Connection) {
	window := c.credit.window

	if credit_room(c) >= window / 2 {
		return
	}

	credit_window_follow(c)

	if c.credit.window > window {
		max_data_owe(c)
	}

	credit_spare(c)
}

credit_stream_window :: proc(c: ^Connection, id, read: u64) -> u64 {
	k := &c.credit

	if id & 2 != 0 {
		return k.start.uni_stream_window
	}

	start := k.start.stream_window
	most := max(min(k.most.stream_window, k.window / 2), start)

	return min(start + read, most)
}

credit_stream_step :: proc(c: ^Connection, id, rest: u64) -> u64 {
	k := &c.credit

	if id & 2 != 0 {
		return max(k.start.uni_stream_window, 1)
	}

	step := min(k.start.stream_window, k.most.stream_window / 2)

	if rest != STREAM_REST_UNKNOWN {
		step /= CREDIT_NEEDED_PART
	}

	return max(step, 1)
}

credit_stream_follow :: proc(c: ^Connection, b: ^Buf, read, rest: u64) {
	limit := read + credit_stream_window(c, b.id, read)
	allowed := b.recv_credit - read

	if limit <= b.recv_credit { return }
	if limit >= u64(1) << 62 { return }
	if allowed >= rest { return }

	step := credit_stream_step(c, b.id, rest)
	marked := limit / step != b.recv_credit / step

	if !marked && allowed > recovery_receive_start(&c.model, b.id) / 2 {
		return
	}

	b.recv_credit = limit
	b.credit_dirty = true
	recovery_stream_receive_allow(&c.model, b.id, limit)
}

stream_allow :: proc(c: ^Connection, id: u64, unread: int, rest: u64) {
	b := find_buf(c, id)

	if b == nil { return }
	if b.want_stop { return }
	if b.recv_credit == 0 { return }
	if stream_size_known(b) { return }

	assert(unread >= 0 && u64(unread) <= b.recv_base, "a reader holds octets it was never given")
	credit_stream_follow(c, b, b.recv_base - u64(unread), rest)
}

credit_refuse :: proc(c: ^Connection) {
	if c.credit.refused_packets != nil {
		sync.atomic_add(c.credit.refused_packets, 1)
	}
}

credit_streams_short :: proc(c: ^Connection, kind: int) -> bool {
	k := &c.credit
	type := credit_peer(c, kind)
	open := c.opened[type] - k.reaped[type]
	allowed := c.recv_streams[kind] - k.reaped[type]

	return allowed < clamp(2 * open, k.start.streams[kind], k.most.streams[kind])
}

credit_reap_grants :: proc(c: ^Connection, kind: int) -> bool {
	return !credit_grows(c) || credit_streams_short(c, kind)
}

credit_opened :: proc(c: ^Connection, kind: int) {
	k := &c.credit

	if !c.raise_stream_limits { return }
	if !credit_grows(c) { return }

	for credit_streams_short(c, kind) {
		allowed := c.recv_streams[kind] - k.reaped[credit_peer(c, kind)]
		step := min(CREDIT_STREAM_STEP, k.most.streams[kind] - allowed)
		records := credit_records(c) + int(step)

		if records > CONNECTION_STREAMS { return }
		if records > STREAM_RESIDENT && !stream_extension_take(c) { return }

		c.recv_streams[kind] += step
		c.max_streams_dirty[kind] = true
		c.model.max_streams_recv = max(c.recv_streams[0], c.recv_streams[1])
	}
}
