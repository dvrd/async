package quic

import "core:sync"
import "shared:async/budget"

CREDIT_STREAM_STEP :: POOL_RING_RECORDS
CREDIT_FAST :: 4
CREDIT_SLOW :: 16

Credit_Limits :: struct {
	window:  u64,
	streams: [2]u64,
}

Credit_Stats :: struct {
	refused: u64,
	lent:    int,
}

Credit :: struct {
	window:     u64,
	reaped:     [4]u64,
	floor:      Credit_Limits,
	limit:      Credit_Limits,
	round_at:   i64,
	round_read: u64,
	local_uni:  u64,
	stats:      ^Credit_Stats,
}

credit_need :: proc(window: u64, receivers: int) -> int {
	return int((window + POOL_BLOCK - 1) / POOL_BLOCK) + 2 * receivers
}

credit_stream_limits :: proc(streams: [2]u64, both: u64) -> (limits: [2]u64, valid: bool) {
	if streams == {} {
		return { both, both }, true
	}

	return streams, streams[0] <= both && streams[1] <= both
}

credit_begin :: proc(
	window: u64,
	streams: [2]u64,
	lease: Credit_Limits,
	resident: Stream_Resident,
	local_uni: u64 = 0,
) -> (credit: Credit, valid: bool) {
	floor := Credit_Limits{ window, streams }
	limit := floor

	if lease.window != 0 {
		limit.window = lease.window
	}

	for most, kind in lease.streams {
		if most != 0 {
			limit.streams[kind] = most
		}
	}

	credit = { window = window, floor = floor, limit = limit, local_uni = local_uni }
	records := streams[0] + streams[1] + local_uni

	if local_uni > CONNECTION_STREAMS { return {}, false }

	if stream_resident_backs(resident) && records > u64(resident.ring_groups * POOL_RING_RECORDS) {
		return {}, false
	}

	if limit == floor { return credit, true }
	if !stream_resident_backs(resident) { return {}, false }
	if limit.window < floor.window { return {}, false }
	if limit.window >= u64(1) << 62 { return {}, false }

	for most, kind in limit.streams {
		if most < floor.streams[kind] { return {}, false }
		if most > CONNECTION_STREAMS { return {}, false }
	}

	return credit, true
}

credit_backed :: proc(c: ^Connection) -> bool {
	return stream_resident_backs(c.streams.resident)
}

credit_peer :: proc(c: ^Connection, kind: int) -> int {
	return kind << 1 | 1 - int(c.role)
}

credit_receivers :: proc(c: ^Connection) -> int {
	role := int(c.role)
	live := c.recv_streams[0] - c.credit.reaped[credit_peer(c, 0)]
	live += c.recv_streams[1] - c.credit.reaped[credit_peer(c, 1)]
	live += c.opened[role] - c.credit.reaped[role]

	return int(live)
}

credit_records :: proc(c: ^Connection) -> int {
	role := int(c.role)

	local := max(c.opened[2 + role], c.credit.local_uni) - c.credit.reaped[2 + role]

	return credit_receivers(c) + int(local)
}

credit_outstanding :: proc(c: ^Connection) -> u64 {
	return c.credit.window + c.model.recv_withheld
}

credit_blocks :: proc(c: ^Connection) -> int {
	return c.streams.resident.blocks + c.streams.lent
}

credit_ring_groups :: proc(c: ^Connection) -> int {
	return c.streams.ring_kept
}

credit_covers :: proc(c: ^Connection, window: u64, receivers, records: int) -> bool {
	if credit_need(window, receivers) > credit_blocks(c) {
		return false
	}

	return records <= credit_ring_groups(c) * POOL_RING_RECORDS
}

credit_covered :: proc(c: ^Connection) -> bool {
	if !credit_backed(c) {
		return true
	}

	return credit_covers(c, credit_outstanding(c), credit_receivers(c), credit_records(c))
}

credit_opens :: proc(c: ^Connection, id: u64) -> bool {
	if !credit_backed(c) {
		return true
	}

	receivers := credit_receivers(c)

	if id & 2 == 0 {
		receivers += 1
	}

	records := credit_records(c)
	reserved := id & 2 != 0 && c.opened[2 + int(c.role)] < c.credit.local_uni

	if !reserved {
		records += 1
	}

	return credit_covers(c, credit_outstanding(c), receivers, records)
}

credit_count :: proc(c: ^Connection, refused: u64, lent: int) {
	stats := c.credit.stats

	if stats == nil {
		return
	}

	sync.atomic_add(&stats.refused, refused)
	sync.atomic_add(&stats.lent, lent)
}

credit_stats_read :: proc(stats: ^Credit_Stats) -> Credit_Stats {
	return { refused = sync.atomic_load(&stats.refused), lent = sync.atomic_load(&stats.lent) }
}

credit_lends :: proc(c: ^Connection, blocks, groups, records: int) -> bool {
	p := &c.streams

	if records > CONNECTION_STREAMS { return false }
	if blocks > 0 && !budget.block_pool_ready(p.store.pool, blocks) { return false }
	if groups > 0 && !budget.block_pool_ready(p.store.rings, groups) { return false }

	return records <= STREAM_RESIDENT || stream_extension_take(c)
}

credit_lease :: proc(c: ^Connection, window: u64, receivers, records: int) -> bool {
	assert(credit_backed(c), "a lease is taken by a connection with a resident part")
	p := &c.streams
	blocks := max(credit_need(window, receivers) - credit_blocks(c), 0)
	groups := max((records + POOL_RING_RECORDS - 1) / POOL_RING_RECORDS - p.ring_kept, 0)

	if !credit_lends(c, blocks, groups, records) {
		credit_count(c, 1, 0)
		return false
	}

	for _ in 0 ..< blocks {
		entry := pool_store_take(p)
		assert(entry != 0, "a block the store had ready was not there")
		lease_push(p, entry)
	}

	for _ in 0 ..< groups {
		assert(p.rings[p.ring_kept] == nil, "a ring group past the kept ones is in use")
		p.rings[p.ring_kept] = pool_ring_take(p)
		assert(p.rings[p.ring_kept] != nil, "a ring group the store had ready was not there")
		p.ring_kept += 1
	}

	p.lent += blocks
	credit_count(c, 0, blocks)

	return true
}

credit_group_used :: proc(c: ^Connection, group: int) -> bool {
	for slot in group * POOL_RING_RECORDS ..< (group + 1) * POOL_RING_RECORDS {
		if c.used_mask[slot / 64] & (u64(1) << uint(slot % 64)) != 0 {
			return true
		}
	}

	return false
}

credit_settle :: proc(c: ^Connection) {
	p := &c.streams

	if p.lent == 0 && p.ring_kept == p.resident.ring_groups {
		return
	}

	keep := max(credit_need(credit_outstanding(c), credit_receivers(c)) - p.resident.blocks, 0)
	returned := 0

	for p.lent - returned > keep && p.lease_n > 0 {
		budget.block_give(p.store.pool, raw_data(pool_block(p, lease_pop(p))))
		returned += 1
	}

	p.lent -= returned
	credit_count(c, 0, -returned)
	records := credit_records(c)

	for p.ring_kept > p.resident.ring_groups {
		top := p.ring_kept - 1

		if records > top * POOL_RING_RECORDS { break }
		if credit_group_used(c, top) { break }

		p.ring_kept = top
		win_ring_drop(c, top)
	}
}

credit_release :: proc(c: ^Connection) {
	credit_count(c, 0, -c.streams.lent)
}

credit_window_next :: proc(window, read: u64, elapsed, srtt: i64, floor, limit: u64) -> u64 {
	spent := u128(max(elapsed, 0)) * u128(window)
	paced := u128(read) * u128(max(srtt, 1))

	if spent < CREDIT_FAST * paced {
		return min(2 * window, limit)
	}

	if spent > CREDIT_SLOW * paced {
		return max(window / 2, floor)
	}

	return window
}

credit_window_raise :: proc(c: ^Connection, next: u64) {
	k := &c.credit

	if next - k.window > (u64(1) << 62) - 1 - c.model.recv_max_data {
		return
	}

	if !credit_lease(c, next, credit_receivers(c), credit_records(c)) {
		return
	}

	_ = recovery_receive_grant(&c.model, next - k.window)
	k.window = next
	c.max_data_dirty = true
}

credit_room :: proc(c: ^Connection) -> u64 {
	received := c.model.recv_data

	return max(max_data_told(c), received) - received
}

credit_window_short :: proc(c: ^Connection) -> bool {
	k := &c.credit

	return k.window < k.limit.window &&
		c.model.recv_max_data - c.model.recv_data < k.floor.window / 2
}

credit_window_spare :: proc(c: ^Connection, parked: u64) {
	k := &c.credit
	next := min(k.floor.window + parked, k.limit.window)

	if next > k.window {
		credit_window_raise(c, next)
	}
}

credit_read :: proc(c: ^Connection, n: int) {
	k := &c.credit

	if k.limit.window == k.floor.window {
		return
	}

	k.round_read += u64(n)

	if k.round_read <= k.window / 2 { return }
	if !c.model.has_first_rtt { return }

	now := c.model.clock
	next := credit_window_next(
		k.window,
		k.round_read,
		now - k.round_at,
		c.model.smoothed_rtt,
		k.floor.window,
		k.limit.window,
	)
	k.round_at = now
	k.round_read = 0

	if next > k.window {
		credit_window_raise(c, next)
	}

	if next < k.window {
		recovery_receive_withhold(&c.model, k.window - next)
		k.window = next
	}
}

credit_streams_short :: proc(c: ^Connection, kind: int) -> bool {
	k := &c.credit
	type := credit_peer(c, kind)
	open := c.opened[type] - k.reaped[type]
	allowed := c.recv_streams[kind] - k.reaped[type]

	return allowed < clamp(2 * open, k.floor.streams[kind], k.limit.streams[kind])
}

credit_reap_grants :: proc(c: ^Connection, kind: int) -> bool {
	return !credit_backed(c) || credit_streams_short(c, kind)
}

credit_opened :: proc(c: ^Connection, kind: int) {
	k := &c.credit

	if !c.raise_stream_limits { return }
	if !credit_backed(c) { return }

	for credit_streams_short(c, kind) {
		allowed := c.recv_streams[kind] - k.reaped[credit_peer(c, kind)]
		step := min(CREDIT_STREAM_STEP, k.limit.streams[kind] - allowed)
		receivers := credit_receivers(c) + int(step)
		records := credit_records(c) + int(step)

		if !credit_lease(c, credit_outstanding(c), receivers, records) {
			return
		}

		c.recv_streams[kind] += step
		c.max_streams_dirty[kind] = true
		c.model.max_streams_recv = max(c.recv_streams[0], c.recv_streams[1])
	}
}
