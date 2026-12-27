package quic

import "base:intrinsics"
import "core:crypto"
import "core:mem"
import "core:slice"
import "shared:async/budget"

Adopt_Config :: struct {
	role:                                                             Role,
	local_cid, peer_cid:                                              []u8,
	limits:                                                           Recovery_Limits,
	max_datagram:                                                     int,
	next_send_pn, next_handshake_send_pn, largest_recv_pn, recv_bits: u64,
	have_largest_recv:                                                bool,
	directional_limits:                                               bool,
	peer_max_data, peer_bidi_local, peer_bidi_remote, peer_uni:       u64,
	peer_bidi_streams, peer_uni_streams:                              u64,
	windows:                                                          Stream_Windows,
	raise_stream_limits:                                              bool,
	recv_streams:                                                     [2]u64,
	local_uni_streams:                                                u64,
	lease:                                                            Credit_Limits,
	credit_stats:                                                     ^Credit_Stats,
	cid_shard:                                                        Maybe(u8),
	reader:                                                           Stream_Reader,
}

Stream_Reader :: struct {
	take: proc(user: rawptr, id: u64, octets: []u8) -> int,
	user: rawptr,
}

connection_release_crypto :: proc(c: ^Connection) {
	for &r in c.hs.crypto {
		crypto_reassembly_discard(&r)
		r = { discarded = true, released = true }
	}
}

connection_release_streams :: proc(c: ^Connection) {
	assert(c.model.closed, "the streams of an open connection were released")
	assert(c.model.stream_active == {}, "a closed connection's recovery kept a stream")
	streams_clear(c)
	stream_extension_give(c)
}

streams_clear :: proc(c: ^Connection) {
	for slot in 0 ..< buf_slots(c) {
		buf_at(c, slot)^ = {}
	}

	id_index_clear(&c.buf_index)
	c.used_count = 0
	c.used_mask = {}
	c.reap_count = 0
	c.reap_listed = {}
	pool_reset(c)
}

adopt_established :: proc(
	c: ^Connection,
	owner: ^Handshake,
	cfg: Adopt_Config,
) -> (
	result: Connection_Error,
) {
	if c == nil { return .Invalid }
	if owner == nil { return .Invalid }
	if c.initialized { return .Invalid }
	if owner.failed { return .Invalid }
	if !owner.have_one_rtt { return .Invalid }
	if !owner.handshake_complete { return .Invalid }
	if !owner.peer_authenticated { return .Invalid }
	if owner.role != cfg.role { return .Invalid }

	if len(cfg.local_cid) > CID_CAP { return .Invalid }
	if len(cfg.peer_cid) > CID_CAP { return .Invalid }
	if cfg.next_send_pn >= u64(1) << 62 { return .Invalid }

	recv_window := cfg.windows.recv if cfg.windows.recv != 0 else CONNECTION_STREAM_BYTES

	if recv_window < 0 || cfg.limits.recv_max_stream_data > u64(recv_window) {
		return .Invalid
	}

	size := cfg.max_datagram

	if size == 0 {
		size = K_MIN_INITIAL_DATAGRAM
	}

	c^ = {}
	c.role = cfg.role
	c.max_datagram = size
	copy(c.local_cid[:], cfg.local_cid)
	copy(c.peer_cid[:], cfg.peer_cid)
	c.local_cid_len = len(cfg.local_cid)
	c.peer_cid_len = len(cfg.peer_cid)
	role := Recovery_Role.Client

	if cfg.role == .Server {
		role = .Server
	}

	defer if result != .None {
		spaces_release(c)
	}

	initial_pkts := c.discarded_spaces[0][:]
	handshake_pkts := c.discarded_spaces[1][:]

	if cfg.role == .Client && !owner.handshake_discarded {
		if !spaces_take(c, context.allocator) {
			return .Allocation
		}

		initial_pkts = c.spaces.initial_pkts[:]
		handshake_pkts = c.spaces.handshake_pkts[:]
	}

	if e := recovery_init(
		&c.model,
		role,
		cfg.local_cid,
		cfg.peer_cid,
		initial_pkts,
		handshake_pkts,
		c.floor.app_pkts[:],
		c.model_streams[:],
		size,
	); e != .None {
		return map_recovery(e)
	}

	stream_extension_wire(c)
	flight_wire(c)

	if e := recovery_configure(&c.model, cfg.limits); e != .None {
		recovery_destroy(&c.model)
		return map_recovery(e)
	}

	streams, valid := credit_stream_limits(cfg.recv_streams, cfg.limits.recv_max_streams)
	credit: Credit

	if valid {
		credit, valid = credit_begin(
			cfg.limits.recv_max_data,
			streams,
			cfg.lease,
			cfg.windows.resident,
			cfg.local_uni_streams,
		)
	}

	if !valid {
		recovery_destroy(&c.model)
		return .Invalid
	}

	if e := pool_setup(c, cfg.windows, cfg.limits.recv_max_data, streams); e != .None {
		recovery_destroy(&c.model)
		return e
	}

	_ = recovery_discard_space(&c.model, .Initial)
	_ = recovery_confirm_handshake(&c.model)
	c.model.address_validated = true
	c.model.has_path = true
	c.raise_stream_limits = cfg.raise_stream_limits
	c.cid_shard = cfg.cid_shard
	c.reader = cfg.reader
	c.recv_streams = streams
	c.credit = credit
	c.credit.round_at = c.model.clock
	c.credit.stats = cfg.credit_stats
	c.directional_limits = cfg.directional_limits
	c.peer_bidi_local = cfg.peer_bidi_local
	c.peer_bidi_remote = cfg.peer_bidi_remote
	c.peer_uni = cfg.peer_uni
	c.peer_bidi_streams = cfg.peer_bidi_streams
	c.peer_uni_streams = cfg.peer_uni_streams
	if cfg.directional_limits {
		c.model.max_data = cfg.peer_max_data
	}

	sp := &c.model.spaces[2]
	sp.next_send = cfg.next_send_pn
	if cfg.have_largest_recv {
		sp.has_recv = true
		sp.has_largest_recv = true
		sp.largest_recv = cfg.largest_recv_pn
		sp.recv_base = cfg.largest_recv_pn - min(cfg.largest_recv_pn, u64(63))
		for i in 0 ..< 64 {
			if cfg.recv_bits & (u64(1) << uint(i)) != 0 && u64(i) <= cfg.largest_recv_pn {
				sp.recv_bits |= u64(1) << uint(cfg.largest_recv_pn - u64(i) - sp.recv_base)
			}
		}

		c.model.ack_pending[2] = true
	}

	c.hs = owner^
	owner^ = {}
	if cfg.role == .Server do handshake_server_confirm(&c.hs)
	one_rtt_ciphers_key(&c.ciphers, &c.hs)
	if cfg.role == .Client && !c.hs.handshake_discarded {
		c.model.handshake_armed = true
		c.model.spaces[1].discarded = false
		c.model.spaces[1].next_send = cfg.next_handshake_send_pn
	}

	c.initialized = true
	c.phase = .Established
	c.server_keys = true
	c.accepted = true
	c.authed = true
	c.finished_marked = true
	c.got_finished = true
	c.seen_done = cfg.role == .Server || c.hs.handshake_discarded
	if c.seen_done {
		c.fin_off = c.hs.client_finished_len
	}

	c.done_sent = cfg.role == .Client
	c.noted_send = true
	c.noted_recv = true
	return .None
}

buf_readable :: proc(b: Buf) -> bool {
	return b.used && (b.recv_n > 0 || b.recv_fin || b.recv_reset || b.delivered)
}

stream_readable :: proc(c: ^Connection, id: u64) -> bool {
	b := find_buf(c, id)

	return b != nil && buf_readable(b^)
}

readable_ids :: proc(c: ^Connection, dst: []u64) -> []u64 {
	assert(len(dst) >= CONNECTION_STREAMS)
	n := 0

	for slot in used_records(c) {
		if b := buf_at(c, int(slot))^; buf_readable(b) {
			dst[n] = b.id
			n += 1
		}
	}

	ids := dst[:n]
	slice.sort(ids)

	return ids
}

buf_unsettled :: proc(b: ^Buf) -> bool {
	if !b.used {
		return false
	}

	if b.recv_n > 0 || b.delivered {
		return true
	}

	return b.recv_fin && !b.fin_read || b.recv_reset && !b.reset_read || b.stop
}

unsettled_ids :: proc(c: ^Connection, dst: []u64) -> []u64 {
	assert(len(dst) >= CONNECTION_STREAMS)
	n := 0

	for slot in used_records(c) {
		if b := buf_at(c, int(slot)); buf_unsettled(b) {
			dst[n] = b.id
			n += 1
		}
	}

	ids := dst[:n]
	slice.sort(ids)

	return ids
}

next_readable :: proc(c: ^Connection, after: Maybe(u64)) -> (u64, bool) {
	best := max(u64)
	found := false

	for slot in 0 ..< buf_slots(c) {
		if b := buf_at(c, slot)^; buf_readable(b) {
			if a, ok := after.?; ok && b.id <= a {
				continue
			}

			if b.id < best {
				best = b.id
				found = true
			}
		}
	}

	return best, found
}

Tx_Packet :: struct {
	pn, id, offset:                 u64,
	n:                              u16,
	active:                         bool,
	fin, reset, credit, done, stop: bool,
	max_data:                       bool,
	max_streams:                    [2]bool,
	data_blocked, stream_blocked:   bool,
	streams_blocked:                [2]bool,
}

send_direction :: proc(c: ^Connection, id: u64) -> bool {
	if id >= u64(1) << 62 {
		return false
	}

	local := id % 2 == u64(c.role)

	return local || id & 2 == 0 && find_buf(c, id) != nil
}

send_acknowledged :: proc(c: ^Connection, id: u64) -> (acknowledged: bool, known: bool) {
	assert(c != nil)
	buf := find_buf(c, id)

	if buf == nil {
		return false, false
	}

	assert(buf.used)
	assert(buf.id == id)

	if buf.send_base > 0 || buf.fin_acked {
		return true, true
	}

	assert(send_frontier_open(c, buf))
	return false, true
}

send_limits :: proc(c: ^Connection, id: u64) -> (u64, u64) {
	if !c.directional_limits {
		raised := c.peer_uni_streams if id & 2 != 0 else c.peer_bidi_streams

		return c.model.max_stream_data_send, max(c.model.max_streams_send, raised)
	}

	if id & 2 != 0 {
		return c.peer_uni, c.peer_uni_streams
	}

	if id % 2 == u64(c.role) {
		return c.peer_bidi_remote, c.peer_bidi_streams
	}

	return c.peer_bidi_local, c.peer_bidi_streams
}

compact_send :: proc(c: ^Connection, b: ^Buf) {
	if b.send_acked == 0 {
		return
	}

	n := win_run(c, b, .Send, .Acked, b.send_base, b.n, true)

	if n == 0 {
		return
	}

	b.send_acked -= n
	send_advance(c, b, n)
}

send_advance :: proc(c: ^Connection, b: ^Buf, n: int) {
	assert(n > 0 && n <= b.n)

	if n == b.n {
		win_clear(c, b, .Send)
	} else {
		win_advance(c, b, .Send, b.send_base + u64(n))
	}

	b.n -= n
	b.sent = max(0, b.sent - n)
	b.send_base += u64(n)
	reap_mark(c, b)
}

streams_deliver :: proc(c: ^Connection, parsed: ^Parsed) -> Connection_Error {
	if c.reader.take == nil || c.model.closed {
		return .None
	}

	streams_walk: Parsed_Walk = ---
	walk_start(&streams_walk, parsed)

	for f in walk_streams(&streams_walk) {
		if e := stream_deliver(c, f); e != .None {
			return stream_receive_failed(c, e)
		}
	}

	return .None
}

stream_deliver :: proc(c: ^Connection, f: Stream_Frame) -> Connection_Error {
	if f.id % 2 == u64(c.role) && f.id & 2 != 0 {
		return .None
	}

	b := find_buf(c, f.id)
	base := b.recv_base if b != nil else 0
	end := f.offset + u64(len(f.data))

	if f.offset > base || end <= base {
		return .None
	}

	if b == nil {
		closed: bool
		e: Connection_Error
		b, closed, e = peer_record(c, f.id)

		if e != .None || closed {
			return e
		}
	}

	if b.recv_reset { return .None }
	if b.recv_n > 0 { return .None }
	if b.recv_fin && end > b.recv_final { return .None }

	octets := f.data[int(base - f.offset):]
	taken := c.reader.take(c.reader.user, f.id, octets)
	assert(taken >= 0 && taken <= len(octets), "a reader took octets it was not given")

	if taken == 0 {
		return .None
	}

	return stream_account(c, b, octets[:taken])
}

stream_account :: proc(c: ^Connection, b: ^Buf, octets: []u8) -> Connection_Error {
	assert(len(octets) > 0)
	assert(b.recv_n == 0)
	unique, same := stream_unique(c, b, b.recv_base, octets)

	if !same {
		return .Protocol
	}

	end := b.recv_base + u64(len(octets))
	contiguous := end

	if b.held[.Recv] > 0 {
		ahead := max(c.streams.window[.Recv] - len(octets), 0)
		contiguous += u64(win_run(c, b, .Recv, PRESENT, end, ahead, true))
	}

	admitted := recovery_stream_receive_admit(
		&c.model,
		b.id,
		b.recv_base,
		len(octets),
		unique,
		contiguous,
		false,
	)

	if admitted != .None {
		c.reason = "stream receive accounting"
		return map_recovery(admitted)
	}

	if b.recv_credit == 0 {
		b.recv_credit = c.model.max_stream_data_recv
	}

	released, e := stream_release(c, b.id, len(octets))

	if e != .None {
		return e
	}

	b.recv_held -= len(octets) - unique
	stream_advance(c, b, len(octets), released)
	b.recv_n = int(contiguous - end)
	b.delivered = true
	reap_mark(c, b)

	return .None
}

stream_release :: proc(c: ^Connection, id: u64, n: int) -> (released: bool, err: Connection_Error) {
	e := recovery_stream_receive_release(&c.model, id, n)

	if e == .None {
		return true, .None
	}

	if c.model.closed || c.phase == .Draining || c.phase == .Closed {
		return false, .None
	}

	return false, map_recovery(e)
}

stream_advance :: proc(c: ^Connection, b: ^Buf, n: int, released: bool) {
	if b.recv_held <= 0 {
		win_clear(c, b, .Recv)
	} else {
		win_advance(c, b, .Recv, b.recv_base + u64(n))
	}

	b.recv_base += u64(n)

	if released {
		credit_read(c, n)
	}

	credit_settle(c)
	assert(credit_covered(c), "a connection grants credit it holds no blocks for")

	if !released {
		return
	}

	b.recv_credit += u64(n)
	max_data_mark(c)

	if !stream_size_known(b) && stream_credit_due(c, b.recv_credit, n) {
		b.credit_dirty = true
	}
}

stream_unique :: proc(
	c: ^Connection,
	b: ^Buf,
	from: u64,
	octets: []u8,
) -> (unique: int, same: bool) {
	if b.held[.Recv] == 0 {
		return len(octets), true
	}

	for done := 0; done < len(octets); {
		block, at, count := win_segment(c, b, .Recv, from + u64(done), len(octets) - done)

		if block == nil {
			unique += count
		} else {
			present := win_bitmap(c, block, PRESENT)

			for i in 0 ..< count {
				bit := at + i

				if present[bit >> 3] & (1 << uint(bit & 7)) == 0 {
					unique += 1
				} else if block[bit] != octets[done + i] {
					return 0, false
				}
			}
		}

		done += count
	}

	return unique, true
}

stream_receive_failed :: proc(c: ^Connection, e: Connection_Error) -> Connection_Error {
	if c.reason == "" {
		c.reason = "receive stream"
	}

	if c.phase != .Failed && e != .Discarded {
		code: u64 = 0xa
		#partial switch e {
		case .Flow_Control:
			code = 0x3
		case .Capacity, .Allocation:
			code = 0x1
		}

		fail(c, c.reason, code)
	}

	return e
}

receive_stream :: proc(c: ^Connection, f: Stream_Frame) -> Connection_Error {
	if f.id % 2 == u64(c.role) && f.id & 2 != 0 {
		fail(c, "STREAM on a send-only stream", 0x5)
		return .Protocol
	}

	b, closed, e := peer_record(c, f.id)

	if e != .None || closed {
		return e
	}

	end := f.offset + u64(len(f.data))

	if end < f.offset {
		return .Protocol
	}

	if b.recv_reset {
		if end > b.recv_final || f.fin && end != b.recv_final {
			fail(c, "final size", 0x6)
			return .Protocol
		}

		return .None
	}

	if b.recv_fin && (end > b.recv_final || f.fin && end != b.recv_final) {
		fail(c, "final size", 0x6)
		return .Protocol
	}

	if end <= b.recv_base && b.recv_fin {
		return .None
	}

	window := u64(c.streams.window[.Recv])

	if end > b.recv_base + window {
		return .Discarded
	}

	lo := max(f.offset, b.recv_base)
	data: []u8
	if lo < end {
		data = f.data[int(lo - f.offset):]
	}

	unique, same := stream_unique(c, b, lo, data)

	if !same {
		return .Protocol
	}

	frontier := b.recv_base + u64(b.recv_n)
	contiguous := frontier

	if lo <= frontier && end > frontier {
		contiguous = end
	}

	if lo <= frontier && end > frontier && b.held[.Recv] > 0 {
		contiguous += u64(win_run(c, b, .Recv, PRESENT, end, int(b.recv_base + window - end), true))
	}

	admitted := recovery_stream_receive_admit(
		&c.model,
		f.id,
		f.offset,
		len(f.data),
		unique,
		contiguous,
		f.fin,
	)

	if admitted != .None && !c.model.closed {
		c.reason = "stream receive accounting"
		if admitted == .Protocol && f.fin {
			fail(c, "final size", 0x6)
		}

		return map_recovery(admitted)
	}

	owned := credit_backed(c)
	reserved := win_reserve(c, b, .Recv, lo, end, owned || lo <= frontier && end > frontier)

	if !reserved && admitted != .None {
		return .None
	}

	when ODIN_TEST {
		assert(reserved || !owned, "a frame inside its credit found no block")
	}

	if !reserved {
		c.reason = "stream receive pool"
		return .Capacity
	}

	win_write(c, b, .Recv, lo, data)
	win_set(c, b, .Recv, PRESENT, lo, len(data), true)
	b.recv_held += unique
	b.recv_n = int(contiguous - b.recv_base)
	if b.recv_credit == 0 {
		b.recv_credit = c.model.max_stream_data_recv
	}

	if f.fin {
		b.recv_fin = true
		b.recv_final = end
	}

	reap_mark(c, b)

	return .None
}

retained_range :: proc(b: ^Buf, offset: u64, n: int) -> (u64, int) {
	lo := max(offset, b.send_base)
	hi := min(offset + u64(n), b.send_base + u64(b.n))

	if hi <= lo {
		return lo, 0
	}

	return lo, int(hi - lo)
}

mark_retry :: proc(c: ^Connection, t: Tx_Packet) {
	if t.done {
		c.done_sent = false
		return
	}

	if t.data_blocked || t.streams_blocked != {} || t.stream_blocked {
		if t.data_blocked && c.data_blocked && c.model.max_data == c.data_blocked_at {
			c.data_blocked_dirty = true
		}

		for lost, kind in t.streams_blocked {
			if lost &&
			   c.streams_blocked[kind] &&
			   streams_limit(c, kind) == c.streams_blocked_at[kind] {
				c.streams_blocked_dirty[kind] = true
			}
		}

		if b := find_buf(c, t.id);
		   t.stream_blocked && b != nil && b.blocked && stream_send_limit(c, b) == b.blocked_at {
			b.blocked_dirty = true
		}

		if !t.max_data && t.max_streams == {} {
			return
		}
	}

	if t.max_data || t.max_streams != {} || t.credit && find_buf(c, t.id) == nil {
		c.max_data_dirty ||= t.max_data || t.credit
		for lost, kind in t.max_streams {
			c.max_streams_dirty[kind] ||= lost
		}

		return
	}

	if b := find_buf(c, t.id); b != nil {
		if t.stop {
			b.stop_retry = true
			c.stop_pending = true
			return
		}

		if t.credit {
			if b.recv_fin || b.recv_reset {
				c.max_data_dirty = true
			} else {
				b.credit_dirty = true
			}

			return
		}

		win_retry(c, b, retained_range(b, t.offset, int(t.n)))
		if t.fin && !b.fin_acked {
			b.fin_retry = true
		}

		if t.reset && !b.reset_acked {
			b.reset_retry = true
		}
	}
}

journal_lost :: proc(c: ^Connection, lost: []u64) {
	for pn in lost {
		k := journal_order_search(c, c.tx_order_lo, pn)

		for ; k < c.tx_order_n && c.tx_order_pn[k] == pn; k += 1 {
			ack_step()
			if journal_order_live(c, k) {
				t := &c.tx[c.tx_order_slot[k]]
				mark_retry(c, t^)
				journal_drop(c, t)
			}
		}
	}

	journal_trim(c)
	when ODIN_TEST {
		assert(journal_unheld(c) == 0, "an entry of a lost packet was kept")
	}
}

sync_tx :: proc(c: ^Connection) {
	held: Packet_Set

	for p in c.model.packets[int(Space.Application)] {
		if p.active {
			packet_set_add(&held, p.number)
		}
	}

	for &t in journal(c) {
		if t.active && !packet_set_has(&held, t.pn) {
			mark_retry(c, t)
			journal_drop(c, &t)
		}
	}

	journal_trim(c)
}

PACKET_SET_SLOTS :: 2 * CONNECTION_PACKETS

#assert(PACKET_SET_SLOTS & (PACKET_SET_SLOTS - 1) == 0)

Packet_Set :: struct {
	numbers: [PACKET_SET_SLOTS]u64,
}

packet_set_home :: proc(pn: u64) -> int {
	return int((pn * 0x9e3779b97f4a7c15) >> 57) & (PACKET_SET_SLOTS - 1)
}

packet_set_add :: proc(set: ^Packet_Set, pn: u64) {
	i := packet_set_home(pn)

	for set.numbers[i] != 0 && set.numbers[i] != pn + 1 {
		i = (i + 1) & (PACKET_SET_SLOTS - 1)
	}

	set.numbers[i] = pn + 1
}

packet_set_has :: proc(set: ^Packet_Set, pn: u64) -> bool {
	for i := packet_set_home(pn); set.numbers[i] != 0; i = (i + 1) & (PACKET_SET_SLOTS - 1) {
		if set.numbers[i] == pn + 1 {
			return true
		}
	}

	return false
}

retry_oldest :: proc(c: ^Connection) {
	best := max(u64)

	for t in journal(c) {
		if t.active && t.pn < best {
			best = t.pn
		}
	}

	for t in journal(c) {
		if t.active && t.pn == best {
			mark_retry(c, t)
		}
	}
}

acknowledge_tx :: proc(c: ^Connection, p: Parsed) {
	if !p.ack {
		return
	}

	assert(p.ack_n >= 0 && p.ack_n <= len(p.ack_ranges))

	when ODIN_TEST {
		expected := journal_acked_by_scan(c, p)
		before := c.tx_used
	}

	at := c.tx_order_lo

	for ri := p.ack_n - 1; ri >= 0; ri -= 1 {
		r := p.ack_ranges[ri]
		assert(r[0] <= r[1])
		assert(ri == p.ack_n - 1 || r[0] > p.ack_ranges[ri + 1][1])
		at = journal_order_search(c, at, r[0])

		for ; at < c.tx_order_n && c.tx_order_pn[at] <= r[1]; at += 1 {
			ack_step()
			if journal_order_live(c, at) {
				acknowledge_entry(c, &c.tx[c.tx_order_slot[at]])
			}
		}
	}

	journal_trim(c)

	when ODIN_TEST {
		assert(before - c.tx_used == expected, "the order missed an acknowledged entry")
	}
}

acknowledge_entry :: proc(c: ^Connection, t: ^Tx_Packet) {
	assert(t.active)
	b := find_buf(c, t.id)

	if b != nil && t.stop {
		b.stop_acked = true
		b.stop_retry = false
	}

	if b != nil && !t.credit && !t.stop && !t.max_data && t.max_streams == {} {
		lo, n := retained_range(b, t.offset, int(t.n))
		fresh := send_ack(c, b, lo, n)

		if t.fin {
			b.fin_acked = true
			b.fin_retry = false
		}

		if t.reset {
			b.reset_retry = false
			b.reset_acked = true
			b.fin_acked = true
			b.fin_retry = false
			win_clear(c, b, .Send)
			b.send_base = b.reset_final
			b.n = 0
			b.sent = 0
			b.send_acked = 0
			b.retry_pending = false
		}

		_ = recovery_stream_send_ack(&c.model, b.id, fresh, t.fin, t.reset)
		reap_mark(c, b)
	}

	journal_drop(c, t)
}

send_ack :: proc(c: ^Connection, b: ^Buf, off: u64, n: int) -> (fresh: int) {
	assert(n >= 0 && n <= b.n)
	assert(n == 0 || off >= b.send_base && off + u64(n) <= b.send_base + u64(b.n))

	if n == 0 {
		return 0
	}

	if off == b.send_base && b.send_acked == 0 {
		send_advance(c, b, n)
		fresh = n
	} else {
		fresh = win_ack(c, b, off, n)
		b.send_acked += fresh
		compact_send(c, b)
	}

	assert(fresh >= 0 && fresh <= n)
	assert(send_frontier_open(c, b))

	when ODIN_TEST {
		steps := ack_steps
		defer ack_steps = steps
		assert(
			b.send_acked == win_count(c, b, .Send, .Acked, b.send_base, b.n),
			"send_acked lost count of the bytes acknowledged out of order",
		)
	}

	return fresh
}

send_frontier_open :: proc(c: ^Connection, b: ^Buf) -> bool {
	if b.n == 0 {
		return b.send_acked == 0
	}

	if b.send_acked == 0 {
		return true
	}

	return !win_bit(c, b, .Send, .Acked, b.send_base)
}

journal_order_search :: proc(c: ^Connection, at: int, pn: u64) -> int {
	assert(at >= c.tx_order_lo && at <= c.tx_order_n)
	lo, hi := at, c.tx_order_n

	for lo < hi {
		ack_step()
		mid := lo + (hi - lo) / 2

		if c.tx_order_pn[mid] < pn {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	assert(lo == c.tx_order_n || c.tx_order_pn[lo] >= pn)
	return lo
}

journal_order_live :: proc(c: ^Connection, k: int) -> bool {
	t := &c.tx[c.tx_order_slot[k]]

	return t.active && t.pn == c.tx_order_pn[k]
}

journal_order_add :: proc(c: ^Connection, slot: int) {
	assert(slot >= 0 && slot < len(c.tx))
	assert(c.tx[slot].active)
	pn := c.tx[slot].pn

	if c.tx_order_n == len(c.tx_order_pn) {
		kept := 0

		for k in c.tx_order_lo ..< c.tx_order_n {
			if journal_order_live(c, k) {
				c.tx_order_pn[kept] = c.tx_order_pn[k]
				c.tx_order_slot[kept] = c.tx_order_slot[k]
				kept += 1
			}
		}

		assert(kept == c.tx_used - 1)
		c.tx_order_lo = 0
		c.tx_order_n = kept
	}

	n := c.tx_order_n
	assert(n == c.tx_order_lo || c.tx_order_pn[n - 1] <= pn, "a packet numbered out of order")
	c.tx_order_pn[n] = pn
	c.tx_order_slot[n] = u16(slot)
	c.tx_order_n = n + 1
}

when ODIN_TEST {
	journal_unheld :: proc(c: ^Connection) -> int {
		held: Packet_Set

		for p in c.model.packets[int(Space.Application)] {
			if p.active {
				packet_set_add(&held, p.number)
			}
		}

		count := 0

		for t in journal(c) {
			count += 1 if t.active && !packet_set_has(&held, t.pn) else 0
		}

		return count
	}

	journal_acked_by_scan :: proc(c: ^Connection, p: Parsed) -> int {
		steps := ack_steps
		defer ack_steps = steps
		count := 0

		for t in journal(c) {
			if t.active && acked_number(p, t.pn) {
				count += 1
			}
		}

		return count
	}
}

record_tx :: proc(c: ^Connection, t: Tx_Packet) -> bool {
	if !journal_reserve(c, 1) {
		return false
	}

	for w in 0 ..< len(c.tx_active) {
		free := ~c.tx_active[w]

		if free == 0 {
			continue
		}

		i := w * 64 + int(intrinsics.count_trailing_zeros(free))
		assert(i < len(c.tx), "the journal has room past its capacity")
		slot := &c.tx[i]
		assert(!slot.active)
		slot^ = t
		slot.active = true
		c.tx_active[w] |= u64(1) << uint(i % 64)
		c.tx_used += 1
		c.tx_end = max(c.tx_end, i + 1)
		journal_order_add(c, i)
		return true
	}

	unreachable()
}

PACKET_STREAM_FRAMES :: 8
JOURNAL_PACKET_FRAMES :: 4
TX_FRAMES :: CONNECTION_PACKETS * JOURNAL_PACKET_FRAMES
TX_ORDER :: 2 * TX_FRAMES

#assert(TX_FRAMES <= 1 << 16)
#assert(TX_FRAMES % 64 == 0)
#assert(PACKET_STREAM_FRAMES >= JOURNAL_PACKET_FRAMES)
#assert(K_MAX_DATAGRAM < 1 << 16)
#assert(size_of(Tx_Packet) == 40)

Connection_Flight :: struct {
	app_pkts:      [CONNECTION_PACKETS]Recovery_Packet,
	tx:            [TX_FRAMES]Tx_Packet,
	tx_order_pn:   [TX_ORDER]u64,
	tx_order_slot: [TX_ORDER]u16,
}

FLOOR_PACKETS :: K_INITIAL_WINDOW_PACKETS
FLOOR_FRAMES :: FLOOR_PACKETS * JOURNAL_PACKET_FRAMES
FLOOR_ORDER :: 2 * FLOOR_FRAMES

#assert(FLOOR_PACKETS >= 1)
#assert(FLOOR_PACKETS < CONNECTION_PACKETS)
#assert(FLOOR_FRAMES < TX_FRAMES)
#assert(FLOOR_ORDER < TX_ORDER)
#assert(
	size_of(Connection_Floor) ==
	FLOOR_PACKETS * size_of(Recovery_Packet) +
		FLOOR_FRAMES * size_of(Tx_Packet) +
		FLOOR_ORDER * (size_of(u64) + size_of(u16)),
)

Connection_Floor :: struct {
	app_pkts:      [FLOOR_PACKETS]Recovery_Packet,
	tx:            [FLOOR_FRAMES]Tx_Packet,
	tx_order_pn:   [FLOOR_ORDER]u64,
	tx_order_slot: [FLOOR_ORDER]u16,
}

flight_wire :: proc(c: ^Connection) {
	assert(c.flight == nil)
	c.model.packets_take = flight_packets_take
	floor_address(c)
}

floor_address :: proc(c: ^Connection) {
	assert(c.flight == nil)
	c.model.packets[int(Space.Application)] = c.floor.app_pkts[:]
	c.tx = c.floor.tx[:]
	c.tx_order_pn = c.floor.tx_order_pn[:]
	c.tx_order_slot = c.floor.tx_order_slot[:]
}

floor_clear :: proc(c: ^Connection) {
	c.floor = {}

	for &p in c.floor.app_pkts {
		p.stream_slot = -1
	}
}

flight_packets_take :: proc(m: ^Recovery) -> bool {
	space := int(Space.Application)

	if m.order_n[space] < len(m.packets[space]) {
		return true
	}

	return flight_take(container_of(m, Connection, "model"))
}

flight_take :: proc(c: ^Connection) -> bool {
	if c.flight != nil {
		return true
	}

	if !flight_earned(c) {
		return false
	}

	return flight_claim(c)
}

flight_earned :: proc(c: ^Connection) -> bool {
	app := &c.model.spaces[int(Space.Application)]
	assert(app.acked_eliciting_end <= app.next_send)

	return app.acked_eliciting_end > c.flight_earn_from
}

flight_claim :: proc(c: ^Connection) -> bool {
	assert(c.flight == nil)
	flight := flight_block_take(c)

	if flight == nil {
		return false
	}

	when ODIN_TEST {
		assert(flight_zero(flight))
	}

	flight_adopt(c, flight)
	return true
}

flight_block_take :: proc(c: ^Connection) -> ^Connection_Flight {
	assert(c.flight == nil)
	assert(c.flight_pool == nil)

	if pool := c.streams.store.flights; pool != nil {
		block, failed := budget.block_take(pool)

		if failed != nil {
			return nil
		}

		mem.zero(block, size_of(budget.Block_Link))
		c.flight_pool = pool
		return cast(^Connection_Flight)block
	}

	allocator := c.streams.allocator

	if allocator.procedure == nil {
		allocator = context.allocator
	}

	made, failed := new(Connection_Flight, allocator)

	if failed != nil {
		return nil
	}

	c.flight_allocator = allocator
	return made
}

flight_adopt :: proc(c: ^Connection, flight: ^Connection_Flight) {
	space := int(Space.Application)
	assert(c.flight == nil)
	assert(raw_data(c.tx) == raw_data(c.floor.tx[:]))
	assert(raw_data(c.model.packets[space]) == raw_data(c.floor.app_pkts[:]))
	assert(c.model.packet_active[space] >> FLOOR_PACKETS == 0)
	assert(c.tx_end <= FLOOR_FRAMES)
	assert(c.tx_order_n <= FLOOR_ORDER)

	copy(flight.app_pkts[:], c.floor.app_pkts[:])
	for &p in flight.app_pkts[FLOOR_PACKETS:] {
		p.stream_slot = -1
	}

	copy(flight.tx[:], c.floor.tx[:c.tx_end])
	copy(flight.tx_order_pn[:], c.floor.tx_order_pn[:c.tx_order_n])
	copy(flight.tx_order_slot[:], c.floor.tx_order_slot[:c.tx_order_n])
	floor_clear(c)
	c.flight = flight
	c.model.packets[space] = flight.app_pkts[:]
	c.tx = flight.tx[:]
	c.tx_order_pn = flight.tx_order_pn[:]
	c.tx_order_slot = flight.tx_order_slot[:]
}

flight_silent :: proc(c: ^Connection) -> bool {
	m := &c.model

	if m.pto_count < K_PERSISTENT_CONGESTION_THRESHOLD {
		return false
	}

	if c.flight == nil && !flight_earned(c) {
		return false
	}

	c.flight_earn_from = m.spaces[int(Space.Application)].next_send
	assert(!flight_earned(c))

	if c.flight == nil {
		return false
	}

	if at, held := ack_eliciting_oldest(c); held && (!c.unacked_held || at < c.unacked_since) {
		c.unacked_since = at
		c.unacked_held = true
	}

	return true
}

flight_demote :: proc(c: ^Connection) {
	space := int(Space.Application)
	assert(c.flight != nil)
	assert(!flight_earned(c))
	assert(c.model.order_n[space] == 0, "a packet outlived the flight that held its record")
	assert(c.model.packet_active[space] == 0, "a packet outlived the flight that held its record")
	assert(c.tx_used == 0, "a journal entry outlived its packet")

	for p in c.flight.app_pkts {
		assert(!p.active, "a record given back in use")
	}

	flight_give(c)
	assert(c.flight == nil)
	assert(len(c.model.packets[space]) == FLOOR_PACKETS)
}

flight_settle :: proc(c: ^Connection) {
	if c.flight == nil { return }
	if c.model.packet_active[int(Space.Application)] != 0 { return }
	if c.tx_used > 0 { return }

	flight_give(c)
}

flight_give :: proc(c: ^Connection) {
	space := int(Space.Application)
	assert(c.model.packet_active[space] == 0, "a flight given back with a packet in flight")
	flight := c.flight
	c.flight = nil
	c.model.order_n[space] = 0
	c.tx_active = {}
	c.tx_end = 0
	c.tx_used = 0
	c.tx_order_lo = 0
	c.tx_order_n = 0
	floor_clear(c)
	floor_address(c)

	if flight == nil {
		return
	}

	mem.zero(flight, size_of(Connection_Flight))

	if pool := c.flight_pool; pool != nil {
		budget.block_give(pool, cast([^]u8)flight)
	} else {
		free(flight, c.flight_allocator)
	}

	c.flight_pool = nil
	c.flight_allocator = {}
}

flight_zero :: proc(flight: ^Connection_Flight) -> bool {
	bytes := (cast([^]u8)flight)[:size_of(Connection_Flight)]

	for b in bytes {
		if b != 0 {
			return false
		}
	}

	return true
}

journal :: proc(c: ^Connection) -> []Tx_Packet {
	assert(c.tx_end >= 0 && c.tx_end <= len(c.tx))

	return c.tx[:c.tx_end]
}

journal_drop :: proc(c: ^Connection, t: ^Tx_Packet) {
	assert(t.active)
	t.active = false
	i := intrinsics.ptr_sub(t, &c.tx[0])
	assert(i >= 0 && i < len(c.tx))
	c.tx_active[i / 64] &~= u64(1) << uint(i % 64)
	c.tx_used -= 1
}

journal_trim :: proc(c: ^Connection) {
	for c.tx_end > 0 && !c.tx[c.tx_end - 1].active {
		c.tx_end -= 1
	}

	for c.tx_order_lo < c.tx_order_n && !journal_order_live(c, c.tx_order_lo) {
		c.tx_order_lo += 1
	}

	if c.tx_order_lo == c.tx_order_n {
		c.tx_order_lo = 0
		c.tx_order_n = 0
	}
}

journal_clear :: proc(c: ^Connection) {
	mem.zero_slice(c.tx)

	c.tx_active = {}
	c.tx_end = 0
	c.tx_used = 0
	c.tx_order_lo = 0
	c.tx_order_n = 0
}

send_owned_stream :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	if !journal_room(c) {
		return 0, .None, false
	}

	limits := !early(c) && limits_due(c)

	if limits && !journal_reserve(c, 2) {
		return 0, .None, false
	}

	for k := used_step(c, c.send_next, 0);
	    k < CONNECTION_STREAMS;
	    k = used_step(c, c.send_next, k + 1) {
		i := (c.send_next + k) % CONNECTION_STREAMS
		b := buf_at(c, i)

		if !b.used {
			continue
		}

		if b.blocked_dirty && (b.reset || stream_send_limit(c, b) != b.blocked_at) {
			b.blocked_dirty = false
		}

		if b.blocked_dirty {
			req := Recovery_Emit {
				space     = .Application,
				ping      = true,
				more_data = true,
				probe     = c.force_probe,
			}

			attach_ack(c, &req, .Application, now)
			frame: [ACK_FRAME_MAX + 64 + LIMITS_FRAMES_MAX]u8
			at, ok := encode_ack_if(c, frame[:], 0, req)

			if ok && limits {
				at, ok = encode_limits(c, frame[:], at)
				req.urgent = true
			}

			if ok {
				at, ok = encode_limit(frame[:], at, 0x15, b.id)
			}

			if ok {
				at, ok = put_varint(frame[:], at, b.blocked_at)
			}

			if !ok {
				return 0, .Capacity, true
			}

			pn := c.model.spaces[2].next_send
			amount, e := seal_and_emit(c, now, dst, req, frame[:at], 0)

			if e != .None {
				return amount, e, true
			}

			if limits {
				limits_sent(c, pn)
			}

			recorded := record_tx(c, { pn = pn, id = b.id, stream_blocked = true })
			assert(recorded, "a packet was sealed with no journal entry reserved for it")

			b.blocked_dirty = false
			c.force_probe = false
			c.send_next = i + 1
			return amount, .None, true
		}

		if b.credit_dirty && stream_size_known(b) {
			b.credit_dirty = false
			max_data_mark(c)
		}

		if b.credit_dirty {
			req := Recovery_Emit {
				space     = .Application,
				ping      = true,
				more_data = true,
				probe     = c.force_probe,
				urgent    = true,
			}

			attach_ack(c, &req, .Application, now)
			frame := scratch_take()

			if frame == nil {
				return 0, .Capacity, true
			}

			defer scratch_give(frame)
			at, ok := encode_ack_if(c, frame[:], 0, req)

			data := credit_carries_data(c, limits)

			if ok && limits {
				at, ok = encode_limits(c, frame[:], at)
			}

			if ok {
				limit := c.model.recv_max_data
				at, ok = encode_credit(frame[:], at, b.id, b.recv_credit, limit, data)
			}

			if !ok {
				return 0, .Capacity, true
			}

			pn := c.model.spaces[2].next_send
			amount, e := seal_and_emit(c, now, dst, req, frame[:at], 0)

			if e != .None {
				return amount, e, true
			}

			if limits {
				limits_sent(c, pn)
			}

			if data {
				c.max_data_sent = c.model.recv_max_data
			}

			recorded := record_tx(c, { pn = pn, id = b.id, credit = true })
			assert(recorded, "a packet was sealed with no journal entry reserved for it")

			b.credit_dirty = false
			c.force_probe = false
			c.send_next = i + 1
			return amount, .None, true
		}

		off, n, fin, reset, due := stream_next_frame(c, b)

		if !due {
			continue
		}

		req := Recovery_Emit {
			space     = .Application,
			ping      = true,
			more_data = true,
			probe     = c.force_probe,
		}

		attach_ack(c, &req, .Application, now)
		frame := scratch_take()

		if frame == nil {
			return 0, .Capacity, true
		}

		defer scratch_give(frame)
		at, ok := encode_ack_if(c, frame[:], 0, req)

		if ok && limits {
			at, ok = encode_limits(c, frame[:], at)
			req.urgent = true
		}

		if !ok {
			return 0, .Capacity, true
		}

		frames: [PACKET_STREAM_FRAMES]Packet_Stream_Frame
		count := 1
		frames[0] = { slot = i, off = off, n = n, fin = fin, reset = reset }

		if reset {
			at, ok = encode_reset(frame[:], at, b.id, b.reset_final, b.reset_error)
		} else {
			if room := stream_frame_room(c, len(dst), at, b.id, b.send_base + u64(off)); n > room {
				if room <= 0 {
					return 0, .Capacity, true
				}

				frames[0].n = room
				frames[0].fin = false
			}

			at, ok = stream_frame_put(c, frame[:], at, &frames[0])
		}

		if !ok {
			return 0, .Capacity, true
		}

		full := frames[0].n < n
		next := i + 1

		if !reset && !full {
			free := journal_free(c) - int(limits)

			for step := used_step(c, i, 1);
			    step < CONNECTION_STREAMS;
			    step = used_step(c, i, step + 1) {
				j := (i + step) % CONNECTION_STREAMS
				other := buf_at(c, j)

				if !other.used || other.reset || other.blocked_dirty || other.credit_dirty {
					continue
				}

				o_off, o_n, o_fin, _, o_due := stream_next_frame(c, other)

				if !o_due {
					continue
				}

				if count == len(frames) || count >= free {
					full = true
					break
				}

				room := stream_frame_room(c, len(dst), at, other.id, other.send_base + u64(o_off))

				if o_n > room && room < PACKET_STREAM_PIECE || room < 0 {
					full = true
					break
				}

				piece := Packet_Stream_Frame {
					slot = j,
					off  = o_off,
					n    = min(o_n, room),
					fin  = o_fin && o_n <= room,
				}

				if at, ok = stream_frame_put(c, frame[:], at, &piece); !ok {
					return 0, .Capacity, true
				}

				frames[count] = piece
				count += 1
				next = j + 1

				if piece.n < o_n {
					full = true
					break
				}
			}
		}

		req.more_data = full

		for f in frames[:count] {
			req.more_data = req.more_data || f.off + f.n < buf_at(c, f.slot).n
		}

		pn := c.model.spaces[2].next_send
		amount, e := seal_and_emit(c, now, dst, req, frame[:at], 0)

		if e != .None {
			return amount, e, true
		}

		if limits {
			limits_sent(c, pn)
		}

		for f in frames[:count] {
			sent := buf_at(c, f.slot)
			assert(f.n >= 0 && f.n <= int(max(u16)))

			recorded := record_tx(
				c,
				{
					pn = pn,
					id = sent.id,
					offset = sent.send_base + u64(f.off),
					n = u16(f.n),
					fin = f.fin,
					reset = f.reset,
				},
			)
			assert(recorded, "a packet was sealed with no journal entry reserved for it")

			win_set(c, sent, .Send, .Retry, sent.send_base + u64(f.off), f.n, false)
			sent.sent = max(sent.sent, f.off + f.n)

			if f.fin {
				sent.fin_sent = true
				sent.fin_retry = false
			}

			if f.reset {
				sent.reset_sent = true
				sent.reset_retry = false
			}
		}

		c.force_probe = false
		c.send_next = next % CONNECTION_STREAMS
		return amount, .None, true
	}

	return 0, .None, false
}

USED_WORDS :: (CONNECTION_STREAMS + 63) / 64

used_mark :: proc(c: ^Connection, slot: int, used: bool) {
	assert(slot >= 0 && slot < buf_slots(c))
	bit := u64(1) << uint(slot % 64)

	if used {
		c.used_mask[slot / 64] |= bit
	} else {
		c.used_mask[slot / 64] &~= bit
	}
}

used_from :: proc(c: ^Connection, slot: int) -> int {
	for w := slot / 64; w < len(c.used_mask); w += 1 {
		bits := c.used_mask[w]

		if w == slot / 64 {
			bits &= ~u64(0) << uint(slot % 64)
		}

		if bits != 0 {
			return w * 64 + int(intrinsics.count_trailing_zeros(bits))
		}
	}

	return CONNECTION_STREAMS
}

used_step :: proc(c: ^Connection, start, k: int) -> int {
	n := CONNECTION_STREAMS
	k := k

	for k < n {
		slot := (start + k) % n
		next := used_from(c, slot)

		if next < n {
			return min(k + next - slot, n)
		}

		k += n - slot
	}

	return n
}

PACKET_STREAM_PIECE :: 64

Packet_Stream_Frame :: struct {
	slot, off, n: int,
	fin, reset:   bool,
}

stream_next_frame :: proc(c: ^Connection, b: ^Buf) -> (off, n: int, fin, reset, due: bool) {
	if b.reset {
		if b.reset_acked || b.reset_sent && !b.reset_retry {
			return
		}

		return 0, 0, false, true, true
	}

	retry := b.n

	if b.retry_pending {
		retry = win_run(c, b, .Send, .Retry, b.send_base, b.n, false)
		b.retry_pending = retry < b.n
	}

	if retry < b.n {
		off = retry
		n = win_run(c, b, .Send, .Retry, b.send_base + u64(off), b.n - off, true)
	} else {
		off = b.sent
		n = b.n - b.sent
	}

	fin = b.fin && !b.fin_acked && (off + n == b.n) && (!b.fin_sent || b.fin_retry || n > 0)

	return off, n, fin, false, n > 0 || fin
}

stream_frame_put :: proc(
	c: ^Connection,
	frame: []u8,
	at: int,
	f: ^Packet_Stream_Frame,
) -> (int, bool) {
	b := buf_at(c, f.slot)
	offset := b.send_base + u64(f.off)
	start, ok := encode_stream_header(frame, at, b.id, offset, f.n, f.fin)

	if !ok {
		return start, false
	}

	win_read(c, b, .Send, offset, frame[start:start + f.n])

	return start + f.n, true
}

send_path_response :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error) {
	req := Recovery_Emit {
		space  = .Application,
		ping   = true,
		probe  = c.force_probe,
		urgent = true,
	}

	attach_ack(c, &req, .Application, now)
	frame: [ACK_FRAME_MAX + 64]u8
	at, ok := encode_ack_if(c, frame[:], 0, req)

	if !ok || len(frame) - at < 9 {
		return 0, .Capacity
	}

	frame[at] = 0x1b
	at += 1
	copy(frame[at:at + 8], c.path_response_token[:])
	at += 8
	n, e := seal_and_emit(c, now, dst, req, frame[:at], 0)

	if e == .None {
		_, popped := path_response_pop(&c.path_response_queue, &c.path_response_n)
		assert(popped)
		c.path_response_pending = c.path_response_n > 0
		if c.path_response_pending {
			c.path_response_token = c.path_response_queue[0]
		} else {
			c.path_response_token = {}
		}

		c.force_probe = false
	}

	return n, e
}

journal_free :: proc(c: ^Connection) -> int {
	assert(c.tx_used >= 0 && c.tx_used <= len(c.tx))

	return len(c.tx) - c.tx_used
}

journal_reserve :: proc(c: ^Connection, entries: int) -> bool {
	assert(entries >= 1 && entries <= FLOOR_FRAMES)

	if journal_free(c) >= entries {
		return true
	}

	if c.flight != nil {
		return false
	}

	if !flight_window_room(c) {
		return false
	}

	if !flight_take(c) {
		return false
	}

	assert(journal_free(c) >= entries)
	return true
}

flight_window_room :: proc(c: ^Connection) -> bool {
	m := &c.model

	if c.force_probe {
		return true
	}

	return m.bytes_in_flight <= m.congestion_window - m.max_datagram_size
}

journal_room :: proc(c: ^Connection) -> bool {
	when ODIN_TEST {
		assert(c.model.closed || journal_unheld(c) == 0, "an entry of a lost packet was kept")
	}

	return journal_reserve(c, 1)
}

stream_frame_room :: proc(c: ^Connection, dst, used: int, id, offset: u64) -> int {
	header := 1 + c.peer_cid_len + 4

	if early(c) {
		header = 7 + c.local_cid_len + c.peer_cid_len + 2 + 4
	}

	id_n, _ := varint_size(id)
	offset_n, _ := varint_size(offset)
	room :=
		min(c.max_datagram, dst, CONNECTION_MAX_DATAGRAM) -
		header -
		used -
		(1 + id_n + offset_n + 2) -
		16

	if room > 16383 {
		return max(room - 2, 16383)
	}

	return room
}

send_connection_limits :: proc(
	c: ^Connection,
	now: i64,
	dst: []u8,
) -> (int, Connection_Error, bool) {
	if !limits_due(c) {
		return 0, .None, false
	}

	if !journal_room(c) { return 0, .None, false }

	req := Recovery_Emit {
		space     = .Application,
		ping      = true,
		more_data = true,
		probe     = c.force_probe,
		urgent    = true,
	}

	attach_ack(c, &req, .Application, now)
	frame: [ACK_FRAME_MAX + 64]u8
	at, ok := encode_ack_if(c, frame[:], 0, req)

	if ok {
		at, ok = encode_limits(c, frame[:], at)
	}

	if !ok {
		return 0, .Capacity, true
	}

	pn := c.model.spaces[2].next_send
	n, e := seal_and_emit(c, now, dst, req, frame[:at], 0)

	if e != .None {
		return n, e, true
	}

	limits_sent(c, pn)

	c.force_probe = false
	return n, .None, true
}

LIMITS_FRAMES_MAX :: 6 * 9

limits_due :: proc(c: ^Connection) -> bool {
	if c.data_blocked_dirty && c.model.max_data != c.data_blocked_at {
		c.data_blocked_dirty = false
	}

	for &due, kind in c.streams_blocked_dirty {
		if due && streams_limit(c, kind) != c.streams_blocked_at[kind] {
			due = false
		}
	}

	if c.max_data_dirty { return true }
	if c.max_streams_dirty != {} { return true }
	if c.data_blocked_dirty { return true }

	return c.streams_blocked_dirty != {}
}

encode_limits :: proc(c: ^Connection, dst: []u8, at: int) -> (int, bool) {
	at, ok := at, true

	if ok && c.max_data_dirty {
		at, ok = encode_limit(dst, at, 0x10, c.model.recv_max_data)
	}

	for due, kind in c.max_streams_dirty {
		if ok && due {
			at, ok = encode_limit(dst, at, 0x12 + u8(kind), c.recv_streams[kind])
		}
	}

	if ok && c.data_blocked_dirty {
		at, ok = encode_limit(dst, at, 0x14, c.data_blocked_at)
	}

	for due, kind in c.streams_blocked_dirty {
		if ok && due {
			at, ok = encode_limit(dst, at, 0x16 + u8(kind), c.streams_blocked_at[kind])
		}
	}

	return at, ok
}

limits_sent :: proc(c: ^Connection, pn: u64) {
	sent := Tx_Packet {
		pn              = pn,
		max_data        = c.max_data_dirty,
		max_streams     = c.max_streams_dirty,
		data_blocked    = c.data_blocked_dirty,
		streams_blocked = c.streams_blocked_dirty,
	}

	recorded := record_tx(c, sent)
	assert(recorded, "a packet was sealed with no journal entry reserved for it")

	if c.max_data_dirty {
		c.max_data_sent = c.model.recv_max_data
	}

	c.max_data_dirty = false
	c.max_streams_dirty = {}
	c.data_blocked_dirty = false
	c.streams_blocked_dirty = {}
}

streams_limit :: proc(c: ^Connection, kind: int) -> u64 {
	_, count := send_limits(c, u64(kind) << 1 | u64(c.role))

	return count
}

stream_send_limit :: proc(c: ^Connection, b: ^Buf) -> u64 {
	limit, _ := send_limits(c, b.id)

	return max(limit, b.send_limit)
}

note_blocked :: proc(c: ^Connection, b: ^Buf, end: u64, n: int, limit: u64) {
	if u64(n) > limit || end > limit - u64(n) {
		if !b.blocked || b.blocked_at != limit {
			b.blocked = true
			b.blocked_at = limit
			b.blocked_dirty = true
		}
	}

	m := &c.model

	if u64(n) > m.max_data || m.data_sent > m.max_data - u64(n) {
		if !c.data_blocked || c.data_blocked_at != m.max_data {
			c.data_blocked = true
			c.data_blocked_at = m.max_data
			c.data_blocked_dirty = true
		}
	}
}

note_streams_blocked :: proc(c: ^Connection, id, limit: u64) {
	if id % 2 != u64(c.role) {
		return
	}

	kind := int(id >> 1 & 1)

	if !c.streams_blocked[kind] || c.streams_blocked_at[kind] != limit {
		c.streams_blocked[kind] = true
		c.streams_blocked_at[kind] = limit
		c.streams_blocked_dirty[kind] = true
	}
}

encode_limit :: proc(dst: []u8, at: int, kind: u8, value: u64) -> (int, bool) {
	if at >= len(dst) {
		return at, false
	}

	dst[at] = kind
	return put_varint(dst, at + 1, value)
}

receive_reset :: proc(c: ^Connection, id: u64) -> bool {
	if c == nil || !c.initialized {
		return false
	}

	b := find_buf(c, id)

	return b != nil && b.recv_reset
}

STREAM_WINDOW_MAX :: 1 << 24
POOL_BLOCK :: 1024

SMALL_BLOCK :: 128

SMALL_SLOTS :: CONNECTION_STREAM_BYTES / SMALL_BLOCK + 1

SMALL_STRIDE :: SMALL_BLOCK + SMALL_BLOCK / 4

POOL_CHUNK_BLOCKS :: 16
POOL_CHUNK_SHIFT :: 4
POOL_RING_RECORDS :: 4
POOL_RING_GROUPS :: CONNECTION_STREAMS / POOL_RING_RECORDS

#assert(1 << POOL_CHUNK_SHIFT == POOL_CHUNK_BLOCKS)
#assert(POOL_RING_GROUPS * POOL_RING_RECORDS == CONNECTION_STREAMS)

Stream_Windows :: struct {
	send, recv:           int,
	send_pool, recv_pool: int,
	allocator:            mem.Allocator,
	store:                Stream_Store,
	resident:             Stream_Resident,
	resident_memory:      [^]u8,
	resident_bytes:       int,
}

Stream_Resident :: struct {
	blocks:      int,
	ring_groups: int,
	send_blocks: int,
}

Stream_Store :: struct {
	pool:       ^budget.Block_Pool,
	base:       [^]u8,
	blocks:     int,
	rings:      ^budget.Block_Pool,
	extensions: ^budget.Block_Pool,
	post_handshakes: ^budget.Block_Pool,
	flights:    ^budget.Block_Pool,
	early_controls: ^budget.Block_Pool,
}

STREAM_STORE_STRIDE :: POOL_BLOCK + POOL_BLOCK / 4
#assert(STREAM_STORE_STRIDE % budget.BLOCK_ALIGNMENT == 0)
STREAM_FLOOR_BLOCKS :: CONNECTION_MAX_RECEIVE / POOL_BLOCK + 1
STREAM_STORE_SHARE :: 4

stream_resident_backs :: proc(resident: Stream_Resident) -> bool {
	return resident.blocks != 0
}

stream_store_floor :: proc(resident: Stream_Resident) -> (blocks, ring_groups: int) {
	if stream_resident_backs(resident) {
		return 0, 0
	}

	return STREAM_FLOOR_BLOCKS, 1
}

stream_resident_extension :: proc(resident: Stream_Resident) -> bool {
	return resident.ring_groups * POOL_RING_RECORDS > STREAM_RESIDENT
}

stream_extension_bytes :: proc() -> int {
	bytes := size_of(Stream_Extension) + budget.BLOCK_ALIGNMENT - 1

	return bytes / budget.BLOCK_ALIGNMENT * budget.BLOCK_ALIGNMENT
}

stream_resident_bytes :: proc(resident: Stream_Resident, send, recv: int) -> int {
	bytes := (resident.blocks + resident.send_blocks) * STREAM_STORE_STRIDE
	bytes += resident.ring_groups * stream_ring_bytes(send, recv)

	if stream_resident_extension(resident) {
		bytes += stream_extension_bytes()
	}

	return bytes
}

stream_ring_bytes :: proc(send, recv: int) -> int {
	slots := (send + POOL_BLOCK - 1) / POOL_BLOCK + 1 + (recv + POOL_BLOCK - 1) / POOL_BLOCK + 1
	bytes := POOL_RING_RECORDS * slots * size_of(u32)

	return (bytes + budget.BLOCK_ALIGNMENT - 1) / budget.BLOCK_ALIGNMENT * budget.BLOCK_ALIGNMENT
}

Direction :: enum u8 {
	Send,
	Recv,
}

Bits :: enum u8 {
	Acked,
	Retry,
}

PRESENT :: Bits.Acked

Stream_Pool :: struct {
	block, stride: int,
	shift:         uint,
	window:        [Direction]int,
	slots:         [Direction]int,
	quota:         [Direction]int,
	held:          [Direction]int,
	chunks:        [][^]u8,
	fresh:         u32,
	free:          u32,
	rings:         [POOL_RING_GROUPS][]u32,
	ring_held:     [POOL_RING_GROUPS]int,
	ring_spare:    []u32,
	allocator:     mem.Allocator,
	store:         Stream_Store,
	reserve:       u32,
	own_unused:    u32,
	reserve_n:     int,
	reserve_keep:  int,
	lease:         u32,
	lease_n:       int,
	lent:          int,
	send:          u32,
	send_n:        int,
	ring_kept:     int,
	resident:      Stream_Resident,
	own:           []u8,
}

stream_windows :: proc(c: ^Connection) -> (send, recv: int) {
	if c == nil || !c.initialized {
		return 0, 0
	}

	return c.streams.window[.Send], c.streams.window[.Recv]
}

stream_send_room :: proc(c: ^Connection, id: u64) -> int {
	if usable(c) != .None || !send_direction(c, id) {
		return 0
	}

	p := &c.streams

	if p.block == 0 {
		return 0
	}

	buffered := 0
	tail := 0

	if b := find_buf(c, id); b != nil {
		if b.reset || b.fin || b.stop {
			return 0
		}

		assert(send_frontier_open(c, b))
		buffered = b.n
		if buffered > 0 {
			tail = (p.block - int((b.send_base + u64(b.n)) & u64(p.block - 1))) & (p.block - 1)
		}
	}

	room := p.window[.Send] - buffered
	spare := pool_spares(c, .Send) * p.block + tail

	return max(0, min(room, spare))
}

pool_small :: proc(c: ^Connection, allocator: mem.Allocator) {
	assert(allocator.procedure != nil)

	c.streams = {
		block = SMALL_BLOCK,
		stride = SMALL_STRIDE,
		shift = 7,
		window = { .Send = CONNECTION_STREAM_BYTES, .Recv = CONNECTION_STREAM_BYTES },
		slots = { .Send = SMALL_SLOTS, .Recv = SMALL_SLOTS },
		quota = {
			.Send = CONNECTION_STREAMS * SMALL_SLOTS,
			.Recv = CONNECTION_STREAMS * SMALL_SLOTS,
		},
		allocator = allocator,
	}
}

#assert(1 << 7 == SMALL_BLOCK)
#assert(1 << 10 == POOL_BLOCK)

pool_setup :: proc(
	c: ^Connection,
	w: Stream_Windows,
	recv_max_data: u64,
	recv_streams := [2]u64{},
) -> Connection_Error {
	send := w.send if w.send != 0 else CONNECTION_STREAM_BYTES
	recv := w.recv if w.recv != 0 else CONNECTION_STREAM_BYTES

	if send < 1 { return .Invalid }
	if recv < 1 { return .Invalid }
	if send > STREAM_WINDOW_MAX { return .Invalid }
	if recv > STREAM_WINDOW_MAX { return .Invalid }
	if w.send_pool < 0 { return .Invalid }
	if w.recv_pool < 0 { return .Invalid }

	if send <= CONNECTION_STREAM_BYTES && recv <= CONNECTION_STREAM_BYTES {
		if w.send_pool != 0 || w.recv_pool != 0 || w.resident != {} {
			return .Invalid
		}

		pool_small(c, w.allocator if w.allocator.procedure != nil else context.allocator)
		c.streams.window = {
			.Send = send,
			.Recv = recv,
		}

		return .None
	}

	if w.allocator.procedure == nil {
		return .Invalid
	}

	if w.send_pool != 0 && w.send_pool < send || w.recv_pool != 0 && w.recv_pool < recv {
		return .Invalid
	}

	if w.store.pool != nil {
		if w.store.pool.block_bytes != STREAM_STORE_STRIDE { return .Invalid }
		if w.store.base == nil { return .Invalid }
		if w.store.blocks < 1 { return .Invalid }
		if w.store.blocks >= int(max(u32)) { return .Invalid }
	}

	if w.store.rings != nil {
		if w.store.pool == nil { return .Invalid }
		if w.store.rings.block_bytes < stream_ring_bytes(send, recv) { return .Invalid }
	}

	if w.store.extensions != nil {
		if w.store.extensions.block_bytes < size_of(Stream_Extension) { return .Invalid }
	}

	if w.store.post_handshakes != nil {
		if w.store.post_handshakes.block_bytes < size_of(Post_Handshake_Buffers) { return .Invalid }
	}

	if w.store.flights != nil {
		if w.store.flights.block_bytes < size_of(Connection_Flight) { return .Invalid }
	}

	if w.store.early_controls != nil {
		if w.store.early_controls.block_bytes < size_of(Early_Controls) { return .Invalid }
	}

	own := stream_resident_bytes(w.resident, send, recv)
	owned := w.resident.blocks + w.resident.send_blocks
	send_slots := (send + POOL_BLOCK - 1) / POOL_BLOCK + 1

	if w.resident != {} {
		if w.store.pool == nil { return .Invalid }
		if w.resident.blocks < 0 { return .Invalid }
		if w.resident.ring_groups < 0 { return .Invalid }
		if w.resident.send_blocks < 0 { return .Invalid }
		if w.resident.send_blocks > CONNECTION_STREAMS * send_slots { return .Invalid }
		if w.resident.blocks >= int(max(u32)) { return .Invalid }
		if w.store.blocks + owned >= int(max(u32)) { return .Invalid }
		if w.resident_memory == nil { return .Invalid }
		if w.resident_bytes < own { return .Invalid }
		if uintptr(w.resident_memory) % budget.BLOCK_ALIGNMENT != 0 { return .Invalid }
	}

	if !stream_resident_backs(w.resident) && w.resident.ring_groups != 0 {
		return .Invalid
	}

	if stream_resident_backs(w.resident) {
		if w.store.rings == nil { return .Invalid }
		if w.resident.ring_groups < 1 { return .Invalid }
		if w.resident.ring_groups > POOL_RING_GROUPS { return .Invalid }
		if recv_streams[0] > CONNECTION_STREAMS { return .Invalid }
		if recv_streams[1] > CONNECTION_STREAMS { return .Invalid }

		receivers := int(recv_streams[0] + recv_streams[1])

		if credit_need(recv_max_data, receivers) > w.resident.blocks { return .Invalid }
		if receivers > w.resident.ring_groups * POOL_RING_RECORDS { return .Invalid }
	}

	p := &c.streams
	p^ = {
		block = POOL_BLOCK,
		stride = STREAM_STORE_STRIDE,
		shift = 10,
		window = { .Send = send, .Recv = recv },
		allocator = w.allocator,
		store = w.store,
	}

	p.slots = {
		.Send = (send + POOL_BLOCK - 1) / POOL_BLOCK + 1,
		.Recv = (recv + POOL_BLOCK - 1) / POOL_BLOCK + 1,
	}

	p.quota = {
		.Send = CONNECTION_STREAMS * p.slots[.Send],
		.Recv = CONNECTION_STREAMS * p.slots[.Recv],
	}

	if bound := recv_max_data / POOL_BLOCK + 1 + 2 * CONNECTION_STREAMS;
	   bound < u64(p.quota[.Recv]) {
		p.quota[.Recv] = int(bound)
	}

	if w.send_pool != 0 {
		p.quota[.Send] = min(p.quota[.Send], (w.send_pool + POOL_BLOCK - 1) / POOL_BLOCK + 1)
	}

	if w.recv_pool != 0 {
		p.quota[.Recv] = min(p.quota[.Recv], (w.recv_pool + POOL_BLOCK - 1) / POOL_BLOCK + 1)
	}

	if w.store.pool != nil {
		share := max(budget.block_pool_capacity(w.store.pool) / STREAM_STORE_SHARE, 1)
		p.quota[.Send] = min(p.quota[.Send], share)
		p.quota[.Recv] = min(p.quota[.Recv], share)
	}

	if w.resident != {} {
		pool_own(c, w.resident, w.resident_memory[:own])
	}

	if stream_resident_backs(w.resident) {
		p.quota[.Recv] = 0
		return .None
	}

	if w.store.pool != nil {
		p.reserve_keep = STREAM_FLOOR_BLOCKS

		for p.reserve_n < STREAM_FLOOR_BLOCKS {
			entry := pool_store_take(p)

			if entry == 0 {
				pool_store_free(p)
				p^ = {}
				return .Capacity
			}

			reserve_push(p, entry)
		}
	}

	if w.store.rings != nil {
		p.ring_spare = pool_ring_take(p)

		if p.ring_spare == nil {
			pool_store_free(p)
			p^ = {}
			return .Capacity
		}
	}

	return .None
}

pool_own :: proc(c: ^Connection, resident: Stream_Resident, memory: []u8) {
	p := &c.streams

	when ODIN_TEST {
		assert(mem.check_zero(memory), "a resident part was handed over with octets in it")
	}

	assert(p.reserve_n == 0)
	p.resident = resident
	p.ring_kept = resident.ring_groups
	p.own = memory
	p.own_unused = u32(resident.blocks)
	p.reserve_n = resident.blocks

	for index in 0 ..< resident.send_blocks {
		send_push(p, u32(p.store.blocks + 1 + resident.blocks + index))
	}

	p.quota[.Send] += resident.send_blocks
	at := (resident.blocks + resident.send_blocks) * p.stride
	entries := POOL_RING_RECORDS * (p.slots[.Send] + p.slots[.Recv])

	for group in 0 ..< resident.ring_groups {
		p.rings[group] = ([^]u32)(raw_data(memory[at:]))[:entries]
		at += stream_ring_bytes(p.window[.Send], p.window[.Recv])
	}

	if stream_resident_extension(resident) {
		c.extension = cast(^Stream_Extension)raw_data(memory[at:])
		c.model.streams_extension = c.extension.model[:]
		at += stream_extension_bytes()
	}

	assert(at == len(memory))
}

pool_owns :: #force_inline proc(p: ^Stream_Pool, entry: u32) -> bool {
	return int(entry) > p.store.blocks && p.own != nil
}

pool_owns_to_send :: #force_inline proc(p: ^Stream_Pool, entry: u32) -> bool {
	return pool_owns(p, entry) && int(entry) > p.store.blocks + p.resident.blocks
}

parked_push :: proc(p: ^Stream_Pool, top: ^u32, count: ^int, entry: u32) {
	pool_link(pool_block(p, entry), top^)
	top^ = entry
	count^ += 1
}

parked_pop :: proc(p: ^Stream_Pool, top: ^u32, count: ^int) -> u32 {
	assert(count^ > 0)
	entry := top^
	block := pool_block(p, entry)
	top^ = pool_next(block)
	pool_link(block, 0)
	count^ -= 1

	return entry
}

reserve_push :: proc(p: ^Stream_Pool, entry: u32) {
	parked_push(p, &p.reserve, &p.reserve_n, entry)
}

reserve_pop :: proc(p: ^Stream_Pool) -> u32 {
	if p.reserve != 0 || p.own_unused == 0 {
		return parked_pop(p, &p.reserve, &p.reserve_n)
	}

	assert(p.reserve_n == int(p.own_unused))
	entry := u32(p.store.blocks + 1 + p.resident.blocks) - p.own_unused
	p.own_unused -= 1
	p.reserve_n -= 1
	return entry
}

lease_push :: proc(p: ^Stream_Pool, entry: u32) {
	parked_push(p, &p.lease, &p.lease_n, entry)
}

lease_pop :: proc(p: ^Stream_Pool) -> u32 {
	return parked_pop(p, &p.lease, &p.lease_n)
}

send_push :: proc(p: ^Stream_Pool, entry: u32) {
	assert(pool_owns_to_send(p, entry), "only a connection's own send blocks wait in its send list")
	parked_push(p, &p.send, &p.send_n, entry)
}

send_pop :: proc(p: ^Stream_Pool) -> u32 {
	return parked_pop(p, &p.send, &p.send_n)
}

pool_ring_take :: proc(p: ^Stream_Pool) -> []u32 {
	block, e := budget.block_take(p.store.rings)

	if e != nil {
		return nil
	}

	rings := ([^]u32)(block)[:POOL_RING_RECORDS * (p.slots[.Send] + p.slots[.Recv])]
	mem.zero(block, size_of(budget.Block_Link))

	when ODIN_TEST {
		for entry in rings {
			assert(entry == 0)
		}
	}

	return rings
}

pool_ring_give :: proc(p: ^Stream_Pool, rings: []u32) {
	when ODIN_TEST {
		for entry in rings {
			assert(entry == 0)
		}
	}

	budget.block_give(p.store.rings, ([^]u8)(raw_data(rings)))
}

pool_release :: proc(c: ^Connection) {
	stream_extension_give(c)
	credit_release(c)
	pool_free(&c.streams)

	when ODIN_TEST {
		assert(mem.check_zero(c.streams.own), "a resident part was left with octets in it")
	}

	c.streams = {}
}

pool_reset :: proc(c: ^Connection) {
	credit_release(c)
	pool_free(&c.streams)
}

pool_free :: proc(p: ^Stream_Pool) {
	if p.store.pool != nil {
		pool_store_free(p)
		return
	}

	size := POOL_CHUNK_BLOCKS * p.stride
	wiped := int(p.fresh) * p.stride

	for chunk in p.chunks {
		if chunk == nil {
			assert(wiped <= 0)
			break
		}

		crypto.zero_explicit(chunk, clamp(wiped, 0, size))
		wiped -= size
		mem.free_with_size(chunk, size, p.allocator)
	}

	delete(p.chunks, p.allocator)

	for &group in p.rings {
		delete(group, p.allocator)
		group = nil
	}

	p.chunks = nil
	p.fresh = 0
	p.free = 0
	p.held = {}
}

pool_store_take :: proc(p: ^Stream_Pool) -> u32 {
	block, e := budget.block_take(p.store.pool)

	if e != nil {
		return 0
	}

	mem.zero(block, size_of(budget.Block_Link))
	at := intrinsics.ptr_sub(block, p.store.base)
	assert(at >= 0 && at % p.stride == 0)
	return u32(at / p.stride + 1)
}

pool_store_free :: proc(p: ^Stream_Pool) {
	for p.reserve_n > 0 {
		entry := reserve_pop(p)

		if !pool_owns(p, entry) {
			budget.block_give(p.store.pool, raw_data(pool_block(p, entry)))
		}
	}

	for p.lease_n > 0 {
		budget.block_give(p.store.pool, raw_data(pool_block(p, lease_pop(p))))
	}

	for p.send_n > 0 {
		_ = send_pop(p)
	}

	for &group, index in p.rings {
		for &entry in group {
			if entry == 0 {
				continue
			}

			block := pool_block(p, entry)
			crypto.zero_explicit(raw_data(block), len(block))

			if !pool_owns(p, entry) {
				budget.block_give(p.store.pool, raw_data(block))
			}

			entry = 0
		}

		if group == nil {
			continue
		}

		if index >= p.resident.ring_groups && p.store.rings != nil {
			pool_ring_give(p, group)
		}

		if index >= p.resident.ring_groups && p.store.rings == nil {
			delete(group, p.allocator)
		}

		group = nil
	}

	if p.ring_spare != nil {
		pool_ring_give(p, p.ring_spare)
		p.ring_spare = nil
	}

	p.ring_held = {}
	p.ring_kept = 0
	p.lent = 0
	p.held = {}
}

pool_link :: proc(block: []u8, next: u32) {
	block[0] = u8(next)
	block[1] = u8(next >> 8)
	block[2] = u8(next >> 16)
	block[3] = u8(next >> 24)
}

pool_next :: proc(block: []u8) -> u32 {
	return u32(block[0]) | u32(block[1]) << 8 | u32(block[2]) << 16 | u32(block[3]) << 24
}

pool_block :: #force_inline proc(p: ^Stream_Pool, entry: u32) -> []u8 {
	assert(entry != 0)

	if p.store.pool != nil {
		index := int(entry - 1)

		if index >= p.store.blocks {
			index -= p.store.blocks
			assert(index < p.resident.blocks + p.resident.send_blocks)
			return p.own[index * p.stride:][:p.stride]
		}

		return p.store.base[index * p.stride:][:p.stride]
	}

	assert(entry <= p.fresh)

	index := int(entry - 1)
	at := (index & (POOL_CHUNK_BLOCKS - 1)) * p.stride

	return p.chunks[index >> POOL_CHUNK_SHIFT][at:at + p.stride]
}

pool_take :: proc(p: ^Stream_Pool, d: Direction, frontier := false) -> u32 {
	assert(!frontier || d == .Recv, "the reserve is the receive side's")

	if p.store.pool != nil {
		entry: u32

		if d == .Send && p.send_n > 0 {
			entry = send_pop(p)
		} else if frontier && p.reserve_n > 0 {
			entry = reserve_pop(p)
		} else if frontier && p.lease_n > 0 {
			entry = lease_pop(p)
		} else if p.held[d] < p.quota[d] {
			entry = pool_store_take(p)
		}

		if entry == 0 {
			return 0
		}

		p.held[d] += 1
		return entry
	}

	if p.held[d] >= p.quota[d] {
		return 0
	}

	entry := p.free

	if entry == 0 {
		entry = pool_grow(p)

		if entry == 0 {
			return 0
		}

	} else {
		block := pool_block(p, entry)
		p.free = pool_next(block)
		pool_link(block, 0)
	}

	p.held[d] += 1
	return entry
}

pool_grow :: proc(p: ^Stream_Pool) -> u32 {
	assert(p.free == 0)
	assert(int(p.fresh) == p.held[.Send] + p.held[.Recv])

	if p.chunks == nil {
		blocks := p.quota[.Send] + p.quota[.Recv]
		count := (blocks + POOL_CHUNK_BLOCKS - 1) / POOL_CHUNK_BLOCKS
		chunks, failed := make([][^]u8, count, p.allocator)

		if failed != nil {
			return 0
		}

		p.chunks = chunks
	}

	chunk := int(p.fresh) >> POOL_CHUNK_SHIFT
	assert(chunk < len(p.chunks))

	if p.chunks[chunk] == nil {
		memory, failed := mem.alloc_bytes(POOL_CHUNK_BLOCKS * p.stride, allocator = p.allocator)

		if failed != nil {
			return 0
		}

		p.chunks[chunk] = raw_data(memory)
	}

	p.fresh += 1
	return p.fresh
}

pool_give :: proc(p: ^Stream_Pool, d: Direction, entry: u32, written: int) {
	assert(p.held[d] > 0)
	assert(written >= 0 && written <= p.block)

	block := pool_block(p, entry)
	bits := (written + 7) / 8
	intrinsics.mem_zero_volatile(raw_data(block), written)
	intrinsics.mem_zero_volatile(&block[p.block], bits)
	intrinsics.mem_zero_volatile(&block[p.block + p.block / 8], bits)
	intrinsics.atomic_thread_fence(.Seq_Cst)
	when ODIN_TEST {
		assert(mem.check_zero(block), "a stream block was given back with octets past its writes")
	}

	if p.store.pool != nil {
		p.held[d] -= 1

		if d == .Send && pool_owns(p, entry) {
			send_push(p, entry)
			return
		}

		assert(!pool_owns_to_send(p, entry), "a block to send from came back from the receive side")

		if pool_owns(p, entry) || p.reserve_n < p.reserve_keep {
			reserve_push(p, entry)
			return
		}

		if d == .Recv && stream_resident_backs(p.resident) {
			lease_push(p, entry)
			return
		}

		budget.block_give(p.store.pool, raw_data(block))
		return
	}

	pool_link(block, p.free)
	p.free = entry
	p.held[d] -= 1
}

pool_room :: proc(c: ^Connection, d: Direction) -> int {
	return c.streams.quota[d] - c.streams.held[d]
}

pool_has :: proc(c: ^Connection, d: Direction, need: int, frontier := 0) -> bool {
	store := c.streams.store.pool

	if store == nil {
		return need <= pool_room(c, d)
	}

	own := pool_parked(c, d, frontier)
	shared := need - own

	if shared <= 0 {
		return true
	}

	if shared > pool_store_room(c, d) {
		return false
	}

	return store.spares >= shared || budget.block_pool_ready(store, shared)
}

pool_parked :: proc(c: ^Connection, d: Direction, frontier: int) -> int {
	if d == .Send {
		return c.streams.send_n
	}

	return min(frontier, c.streams.reserve_n + c.streams.lease_n)
}

pool_store_room :: proc(c: ^Connection, d: Direction) -> int {
	if d == .Send {
		return pool_room(c, d) - c.streams.send_n
	}

	return pool_room(c, d)
}

pool_spares :: proc(c: ^Connection, d: Direction) -> int {
	store := c.streams.store.pool

	if store == nil {
		return pool_room(c, d)
	}

	own := pool_parked(c, d, 0)
	room := pool_store_room(c, d)

	if room == 0 {
		return own
	}

	if store.spares == 0 {
		_ = budget.block_pool_has(store, 1)
	}

	return own + min(room, budget.block_pool_reach(store))
}

win_ring :: #force_inline proc(c: ^Connection, b: ^Buf, d: Direction) -> []u32 {
	p := &c.streams
	index := buf_index(c, b)
	group := p.rings[index / POOL_RING_RECORDS]

	if group == nil {
		return nil
	}

	at := (index % POOL_RING_RECORDS) * (p.slots[.Send] + p.slots[.Recv])

	if d == .Recv {
		at += p.slots[.Send]
	}

	return group[at:at + p.slots[d]]
}

win_ring_claim :: proc(c: ^Connection, b: ^Buf, d: Direction) -> []u32 {
	p := &c.streams
	group := &p.rings[buf_index(c, b) / POOL_RING_RECORDS]

	if group^ == nil && p.store.rings != nil {
		when ODIN_TEST {
			assert(!credit_backed(c), "a record of a backed connection lies past its ring groups")
		}

		group^ = p.ring_spare
		p.ring_spare = nil

		if group^ == nil {
			group^ = pool_ring_take(p)
		}

		if group^ == nil {
			return nil
		}
	}

	if group^ == nil {
		rings, failed := make(
			[]u32,
			POOL_RING_RECORDS * (p.slots[.Send] + p.slots[.Recv]),
			p.allocator,
		)

		if failed != nil {
			return nil
		}

		group^ = rings
	}

	return win_ring(c, b, d)
}

Ring_Need :: struct {
	groups:  bit_set[0 ..< POOL_RING_GROUPS],
	opening: bit_set[0 ..< POOL_RING_GROUPS],
	highest: [4]u64,
	records: int,
	cursor:  int,
	frames:  int,
	count:   int,
}

ring_need_note :: proc(c: ^Connection, b: ^Buf, need: ^Ring_Need) {
	p := &c.streams

	if p.store.rings == nil {
		return
	}

	if b == nil {
		need.frames += 1
	} else if group := buf_index(c, b) / POOL_RING_RECORDS; p.rings[group] == nil {
		need.groups += { group }
		need.opening -= { group }
	}

	need.count = card(need.groups) + min(need.frames, card(need.opening))
}

ring_need_open :: proc(c: ^Connection, id: u64, need: ^Ring_Need) {
	p := &c.streams

	if p.store.rings == nil { return }
	if id >= u64(1) << 62 { return }
	if id % 2 == u64(c.role) { return }
	if id >> 2 >= c.recv_streams[id >> 1 & 1] { return }

	need.highest[id & 3] = max(need.highest[id & 3], id >> 2 + 1)
	records := 0

	for highest, type in need.highest {
		if highest > c.opened[type] {
			records += int(highest - c.opened[type])
		}
	}

	for need.records < records && need.cursor < CONNECTION_STREAMS {
		slot := need.cursor
		need.cursor += 1

		if c.used_mask[slot / 64] & (u64(1) << uint(slot % 64)) != 0 {
			continue
		}

		need.records += 1
		group := slot / POOL_RING_RECORDS

		if p.rings[group] == nil && group not_in need.groups {
			need.opening += { group }
		}
	}
}

pool_rings_has :: proc(c: ^Connection, need: int) -> bool {
	p := &c.streams

	if p.store.rings == nil {
		return true
	}

	shared := need

	if p.ring_spare != nil {
		shared -= 1
	}

	return shared <= 0 || budget.block_pool_ready(p.store.rings, shared)
}

win_ring_count :: proc(c: ^Connection, b: ^Buf, d: Direction, delta: int) -> (dropped: bool) {
	p := &c.streams
	b.held[d] += delta

	if p.store.rings == nil {
		return false
	}

	group := buf_index(c, b) / POOL_RING_RECORDS
	p.ring_held[group] += delta
	assert(p.ring_held[group] >= 0)

	if p.ring_held[group] > 0 {
		return false
	}

	win_ring_drop(c, group)
	return true
}

win_ring_unused :: proc(c: ^Connection, b: ^Buf) {
	if c.streams.store.rings == nil {
		return
	}

	group := buf_index(c, b) / POOL_RING_RECORDS

	if c.streams.ring_held[group] == 0 {
		win_ring_drop(c, group)
	}
}

win_ring_drop :: proc(c: ^Connection, group: int) {
	p := &c.streams
	assert(p.ring_held[group] == 0)
	rings := p.rings[group]

	if rings == nil || group < p.ring_kept {
		return
	}

	p.rings[group] = nil

	for at in group * POOL_RING_RECORDS ..< min((group + 1) * POOL_RING_RECORDS, buf_slots(c)) {
		buf_at(c, at).send_head = 0
		buf_at(c, at).recv_head = 0
	}

	if p.ring_spare == nil && !stream_resident_backs(p.resident) {
		p.ring_spare = rings
		return
	}

	pool_ring_give(p, rings)
}

win_base :: #force_inline proc(b: ^Buf, d: Direction) -> (u64, ^int) {
	if d == .Send {
		return b.send_base, &b.send_head
	}

	return b.recv_base, &b.recv_head
}

win_slot :: #force_inline proc(c: ^Connection, b: ^Buf, d: Direction, ring: []u32, k: u64) -> int {
	base, head := win_base(b, d)
	first := base >> c.streams.shift

	if k < first || k - first >= u64(len(ring)) {
		return -1
	}

	return (head^ + int(k - first)) % len(ring)
}

win_segment :: proc(
	c: ^Connection,
	b: ^Buf,
	d: Direction,
	off: u64,
	n: int,
) -> (block: []u8, at, count: int) {
	ack_step()
	p := &c.streams

	if p.block == 0 {
		return nil, 0, n
	}

	at = int(off & u64(p.block - 1))
	count = min(n, p.block - at)
	ring := win_ring(c, b, d)

	if slot := win_slot(c, b, d, ring, off >> p.shift); slot >= 0 && ring[slot] != 0 {
		block = pool_block(p, ring[slot])
	}

	return
}

win_missing :: proc(c: ^Connection, b: ^Buf, d: Direction, lo, hi: u64) -> int {
	p := &c.streams

	if hi <= lo || p.block == 0 {
		return 0
	}

	first := lo >> p.shift
	last := (hi - 1) >> p.shift

	if b == nil {
		return int(last - first + 1)
	}

	if d == .Send {
		held_lo, held_hi := win_send_held(c, b)
		overlap := max(i64(min(last + 1, held_hi)) - i64(max(first, held_lo)), 0)
		missing := int(i64(last - first + 1) - overlap)

		when ODIN_TEST {
			assert(missing == win_missing_walk(c, b, d, first, last), "send blocks not contiguous")
		}

		return missing
	}

	if b.held[d] == 0 {
		return int(last - first + 1)
	}

	return win_missing_walk(c, b, d, first, last)
}

win_send_held :: proc(c: ^Connection, b: ^Buf) -> (lo, hi: u64) {
	lo = b.send_base >> c.streams.shift

	return lo, lo + u64(b.held[.Send])
}

win_missing_walk :: proc(c: ^Connection, b: ^Buf, d: Direction, first, last: u64) -> int {
	ring := win_ring(c, b, d)
	missing := 0

	for k := first; k <= last; k += 1 {
		slot := win_slot(c, b, d, ring, k)

		if slot < 0 || ring[slot] == 0 {
			missing += 1
		}
	}

	return missing
}

win_reserve :: proc(c: ^Connection, b: ^Buf, d: Direction, lo, hi: u64, frontier := false) -> bool {
	p := &c.streams

	if hi <= lo {
		return true
	}

	missing := win_missing(c, b, d, lo, hi)

	if p.block == 0 || !pool_has(c, d, missing, missing if frontier else 0) {
		return false
	}

	ring := win_ring_claim(c, b, d)
	from := lo >> p.shift

	if d == .Send {
		_, held_hi := win_send_held(c, b)
		from = max(from, held_hi)
	}

	for k := from; k <= (hi - 1) >> p.shift; k += 1 {
		slot := win_slot(c, b, d, ring, k)

		if slot < 0 {
			win_ring_unused(c, b)
			return false
		}

		if ring[slot] == 0 {
			ring[slot] = pool_take(p, d, frontier)
			if ring[slot] == 0 {
				win_ring_unused(c, b)
				return false
			}

			win_ring_count(c, b, d, 1)
		}
	}

	return true
}

win_advance :: proc(c: ^Connection, b: ^Buf, d: Direction, to: u64) {
	p := &c.streams
	ring := win_ring(c, b, d)
	base, head := win_base(b, d)

	if len(ring) == 0 || to <= base {
		return
	}

	steps := (to >> p.shift) - (base >> p.shift)

	if steps >= u64(len(ring)) {
		win_clear(c, b, d)
		return
	}

	for _ in 0 ..< int(steps) {
		ack_step()
		if ring[head^] != 0 {
			pool_give(p, d, ring[head^], p.block)
			ring[head^] = 0

			if win_ring_count(c, b, d, -1) {
				return
			}
		}

		head^ = (head^ + 1) % len(ring)
	}
}

win_clear :: proc(c: ^Connection, b: ^Buf, d: Direction) {
	_, head := win_base(b, d)

	if b.held[d] == 0 {
		head^ = 0
		return
	}

	p := &c.streams
	ring := win_ring(c, b, d)
	base, _ := win_base(b, d)
	top := b.send_base + u64(b.n) if d == .Send else b.recv_written

	for &entry, at in ring {
		if b.held[d] == 0 {
			break
		}

		ack_step()
		if entry != 0 {
			k := (base >> p.shift) + u64((at - head^ + len(ring)) % len(ring))
			start := k << p.shift
			written := int(min(top - min(top, start), u64(p.block)))
			pool_give(p, d, entry, written)
			entry = 0

			if win_ring_count(c, b, d, -1) {
				break
			}
		}
	}

	assert(b.held[d] == 0)
	head^ = 0
}

win_written :: proc(b: ^Buf, d: Direction, end: u64) {
	if d == .Recv {
		b.recv_written = max(b.recv_written, end)
	}
}

win_write :: proc(c: ^Connection, b: ^Buf, d: Direction, off: u64, src: []u8) {
	done := 0
	win_written(b, d, off + u64(len(src)))

	for done < len(src) {
		block, at, count := win_segment(c, b, d, off + u64(done), len(src) - done)

		if block != nil {
			copy(block[at:at + count], src[done:done + count])
		}

		done += count
	}
}

win_read :: proc(c: ^Connection, b: ^Buf, d: Direction, off: u64, dst: []u8) {
	done := 0

	for done < len(dst) {
		block, at, count := win_segment(c, b, d, off + u64(done), len(dst) - done)

		if block != nil {
			copy(dst[done:done + count], block[at:at + count])
		} else {
			for &v in dst[done:done + count] { v = 0 }
		}

		done += count
	}
}

win_bitmap :: #force_inline proc(c: ^Connection, block: []u8, which: Bits) -> []u8 {
	size := c.streams.block
	at := size + int(which) * (size / 8)

	return block[at:at + size / 8]
}

win_run :: proc(
	c: ^Connection,
	b: ^Buf,
	d: Direction,
	which: Bits,
	off: u64,
	limit: int,
	value: bool,
) -> int {
	done := 0

	for done < limit {
		block, at, count := win_segment(c, b, d, off + u64(done), limit - done)

		if block == nil {
			if value {
				return done
			}

			done += count
			continue
		}

		bits := win_bitmap(c, block, which)
		span := bit_bytes(at, count, len(bits))

		for k, mask, width in bit_bytes_next(&span) {
			v := bits_load(bits, k, width)
			differ := (~v if value else v) & mask

			if differ != 0 {
				bit := k * 8 + int(intrinsics.count_trailing_zeros(differ))

				return done + bit - at
			}
		}

		done += count
	}

	return limit
}

win_count :: proc(c: ^Connection, b: ^Buf, d: Direction, which: Bits, off: u64, n: int) -> int {
	done, set := 0, 0

	for done < n {
		block, at, count := win_segment(c, b, d, off + u64(done), n - done)

		if block != nil {
			bits := win_bitmap(c, block, which)
			span := bit_bytes(at, count, len(bits))

			for k, mask, width in bit_bytes_next(&span) {
				set += int(intrinsics.count_ones(bits_load(bits, k, width) & mask))
			}
		}

		done += count
	}

	return set
}

win_bit :: proc(c: ^Connection, b: ^Buf, d: Direction, which: Bits, off: u64) -> bool {
	block, at, _ := win_segment(c, b, d, off, 1)

	if block == nil {
		return false
	}

	return win_bitmap(c, block, which)[at >> 3] & (1 << uint(at & 7)) != 0
}

win_set :: proc(
	c: ^Connection,
	b: ^Buf,
	d: Direction,
	which: Bits,
	off: u64,
	n: int,
	value: bool,
) -> int {
	if value {
		win_written(b, d, off + u64(n))
	}

	done, changed := 0, 0

	for done < n {
		block, at, count := win_segment(c, b, d, off + u64(done), n - done)

		if block != nil {
			bits := win_bitmap(c, block, which)

			span := bit_bytes(at, count, len(bits))

			for k, mask, width in bit_bytes_next(&span) {
				v := bits_load(bits, k, width)

				if value {
					changed += int(intrinsics.count_ones(~v & mask))
					bits_store(bits, k, width, v | mask)
				} else {
					changed += int(intrinsics.count_ones(v & mask))
					bits_store(bits, k, width, v &~ mask)
				}
			}
		}

		done += count
	}

	return changed
}

Bit_Bytes :: struct {
	at, end, size: int,
}

#assert(ODIN_ENDIAN == .Little)

bit_bytes :: proc(at, count, size: int) -> Bit_Bytes {
	assert(at >= 0 && count >= 0 && at + count <= size * 8)

	return { at = at, end = at + count, size = size }
}

bit_bytes_next :: proc(it: ^Bit_Bytes) -> (k: int, mask: u64, width: int, ok: bool) {
	if it.at >= it.end {
		return
	}

	ack_step()

	k = it.at >> 3
	low := uint(it.at & 7)

	if low == 0 && it.end - it.at >= 64 && k + 8 <= it.size {
		it.at += 64
		return k, max(u64), 8, true
	}

	if k + 8 <= it.size {
		take := uint(min(64 - int(low), it.end - it.at))
		mask = (max(u64) >> (64 - take)) << low
		it.at += int(take)
		return k, mask, 8, true
	}

	high := min(8, int(low) + it.end - it.at)
	mask = ((u64(1) << uint(high)) - 1) &~ ((u64(1) << low) - 1)
	it.at += high - int(low)

	return k, mask, 1, true
}

bits_load :: proc(bits: []u8, k, width: int) -> u64 {
	if width == 8 {
		return intrinsics.unaligned_load((^u64)(&bits[k:k + 8][0]))
	}

	return u64(bits[k])
}

bits_store :: proc(bits: []u8, k, width: int, v: u64) {
	if width == 8 {
		intrinsics.unaligned_store((^u64)(&bits[k:k + 8][0]), v)
		return
	}

	bits[k] = u8(v)
}

win_retry :: proc(c: ^Connection, b: ^Buf, off: u64, n: int) {
	done := 0

	for done < n {
		block, at, count := win_segment(c, b, .Send, off + u64(done), n - done)

		if block != nil {
			acked := win_bitmap(c, block, .Acked)
			retry := win_bitmap(c, block, .Retry)

			span := bit_bytes(at, count, len(acked))

			for k, mask, width in bit_bytes_next(&span) {
				unacked := ~bits_load(acked, k, width) & mask

				if unacked != 0 {
					bits_store(retry, k, width, bits_load(retry, k, width) | unacked)
					b.retry_pending = true
				}
			}
		}

		done += count
	}
}

win_ack :: proc(c: ^Connection, b: ^Buf, off: u64, n: int) -> int {
	done, fresh := 0, 0

	for done < n {
		block, at, count := win_segment(c, b, .Send, off + u64(done), n - done)

		if block != nil {
			acked := win_bitmap(c, block, .Acked)
			retry := win_bitmap(c, block, .Retry)

			span := bit_bytes(at, count, len(acked))

			for k, mask, width in bit_bytes_next(&span) {
				old := bits_load(acked, k, width)
				newly := ~old & mask

				if newly != 0 {
					bits_store(acked, k, width, old | newly)
					fresh += int(intrinsics.count_ones(newly))

					if r := bits_load(retry, k, width); r & newly != 0 {
						bits_store(retry, k, width, r &~ newly)
					}
				}
			}
		}

		done += count
	}

	return fresh
}

retransmit_unacknowledged :: proc(c: ^Connection) {
	if c == nil || !c.initialized {
		return
	}

	for slot in 0 ..< buf_slots(c) {
		b := buf_at(c, slot)

		if !b.used {
			continue
		}

		win_retry(c, b, b.send_base, b.n)
		b.fin_retry = b.fin && !b.fin_acked
		b.reset_retry = b.reset && !b.reset_acked
	}
}

Stream_Frame :: struct {
	id, offset: u64,
	data:       []u8,
	fin:        bool,
}

Credit_Frame :: struct {
	id, value: u64,
}

Crypto_Frame :: struct {
	off:  u64,
	data: []u8,
}

Reset_Frame :: struct {
	id, final, error: u64,
}

Stop_Frame :: struct {
	id, error: u64,
}

CID_Frame :: struct {
	sequence, retire_prior_to: u64,
	id:                        []u8,
	token:                     [16]u8,
}

Path_Frame :: struct {
	response: bool,
	token:    [8]u8,
}

Parsed_List :: enum u8 {
	New_ID,
	Retire_ID,
	Path,
	Stream,
	Credit,
	Crypto,
	Reset,
	Stop,
	Data_Blocked,
}

Parsed :: struct {
	payload:                                       []u8,
	rest:                                          [Parsed_List]int,
	new_token:                                     bool,
	new_ids:                                       [16]CID_Frame,
	new_id_n:                                      int,
	retire_ids:                                    [16]u64,
	retire_id_n:                                   int,
	paths:                                         [16]Path_Frame,
	path_n:                                        int,
	streams:                                       [32]Stream_Frame,
	stream_n:                                      int,
	credits:                                       [32]Credit_Frame,
	credit_n:                                      int,
	cryptos:                                       [32]Crypto_Frame,
	crypto_n:                                      int,
	resets:                                        [32]Reset_Frame,
	reset_n:                                       int,
	stops:                                         [32]Stop_Frame,
	stop_n:                                        int,
	data_blocked:                                  [32]u64,
	data_blocked_n:                                int,
	data_blocked_frame:                            bool,
	streams_blocked_frame:                         bool,
	control_eliciting:                             bool,
	path_challenge:                                bool,
	path_token:                                    [8]u8,
	ack:                                           bool,
	ack_ecn:                                       bool,
	ecn_counts:                                    ECN_Counts,
	ack_largest, ack_smallest:                     u64,
	ack_delay:                                     u64,
	ack_ranges:                                    [ACK_RANGES][2]u64,
	ack_n:                                         int,
	ack_held:                                      ^Recovery,
	ack_space:                                     int,
	ack_below:                                     int,
	ack_refuse:                                    [2]u64,
	ack_refused:                                   bool,
	ack_placed:                                    int,
	max_stream_data:                               bool,
	max_stream_id, max_stream_value:               u64,
	max_streams_bidi, max_streams_uni:             bool,
	max_streams_bidi_value, max_streams_uni_value: u64,
	crypto:                                        bool,
	crypto_off:                                    u64,
	crypto_data:                                   []u8,
	stream:                                        bool,
	stream_id, stream_off:                         u64,
	stream_data:                                   []u8,
	fin:                                           bool,
	reset:                                         bool,
	reset_id, reset_final, reset_error:            u64,
	stop:                                          bool,
	stop_id, stop_error:                           u64,
	max_data:                                      bool,
	max_data_v:                                    u64,
	close:                                         bool,
	close_application:                             bool,
	close_error:                                   u64,
	handshake_done:                                bool,
	datagram:                                      bool,
	ping:                                          bool,
}

ACK_RANGES :: 65

ack_range_add :: proc(parsed: ^Parsed, low, high: u64) {
	assert(low <= high)
	ack_step()
	if low < parsed.ack_refuse[1] && high >= parsed.ack_refuse[0] {
		parsed.ack_refused = true
	}

	n := parsed.ack_n
	held := parsed.ack_held != nil

	if held {
		top := parsed.ack_ranges[0] if n > 0 else {}

		if n > 0 && low > top[1] + 1 && !ack_run_holds(parsed, top) {
			parsed.ack_ranges[0] = { low, high }
			return
		}

		if !ack_run_held(parsed, low, high) && n > 0 && high <= top[1] {
			return
		}
	}

	if n == 0 || high + 1 < parsed.ack_ranges[n - 1][0] {
		if n < len(parsed.ack_ranges) {
			parsed.ack_ranges[n] = { low, high }
			parsed.ack_n = n + 1
		}

		assert(!held || parsed.ack_n > n, "more runs hold packets than the space holds")
		return
	}

	first, hi_search := 0, n

	for first < hi_search {
		ack_step()
		mid := first + (hi_search - first) / 2

		if parsed.ack_ranges[mid][0] > high + 1 {
			first = mid + 1
		} else {
			hi_search = mid
		}
	}

	lo, hi := low, high
	last := first

	for last < n && parsed.ack_ranges[last][1] + 1 >= lo {
		ack_step()
		lo = min(lo, parsed.ack_ranges[last][0])
		hi = max(hi, parsed.ack_ranges[last][1])
		last += 1
	}

	if !held && parsed.ack_placed == ACK_RANGES {
		parsed.ack_ranges[first] = { lo, hi }
		parsed.ack_n = first + 1
		return
	}

	parsed.ack_placed += 1 if !held else 0
	if last == first {
		if n == len(parsed.ack_ranges) {
			assert(!held, "more runs hold packets than the space holds")
			assert(first < n)
			n -= 1
		}

		ack_step(n - first)
		copy(parsed.ack_ranges[first + 1:n + 1], parsed.ack_ranges[first:n])
		parsed.ack_ranges[first] = { lo, hi }
		parsed.ack_n = n + 1
		return
	}

	parsed.ack_ranges[first] = { lo, hi }
	if last > first + 1 {
		ack_step(n - last)
		copy(parsed.ack_ranges[first + 1:], parsed.ack_ranges[last:n])
		parsed.ack_n = n - (last - first - 1)
	}
}

ack_run_held :: proc(parsed: ^Parsed, low, high: u64) -> bool {
	m, space := parsed.ack_held, parsed.ack_space
	upper, lower := parsed.ack_below, -1

	if upper < 0 {
		upper = m.order_n[space]
	} else {
		for step := 1; upper > 0; step *= 2 {
			ack_step()
			probe := max(upper - step, 0)

			if packet_order_number(m, space, probe) <= high {
				lower = probe
				break
			}

			upper = probe
		}
	}

	lo, hi := lower + 1, upper

	for lo < hi {
		ack_step()
		mid := lo + (hi - lo) / 2

		if packet_order_number(m, space, mid) > high {
			hi = mid
		} else {
			lo = mid + 1
		}
	}

	below := lo
	assert(below == m.order_n[space] || packet_order_number(m, space, below) > high)
	assert(below == 0 || packet_order_number(m, space, below - 1) <= high)
	parsed.ack_below = below
	return below > 0 && packet_order_number(m, space, below - 1) >= low
}

ack_run_holds :: proc(parsed: ^Parsed, run: [2]u64) -> bool {
	m, space := parsed.ack_held, parsed.ack_space
	k := packet_order_search(m, space, 0, run[0])

	return k < m.order_n[space] && packet_order_number(m, space, k) <= run[1]
}

take_varint :: proc(src: []u8, at: int) -> (u64, int, bool) {
	if at < 0 || at >= len(src) {
		return 0, at, false
	}

	decoded, n, err := varint_decode(src[at:])

	if err != .None {
		return 0, at, false
	}

	return decoded, at + n, true
}

put_varint :: proc(dst: []u8, at: int, value: u64) -> (int, bool) {
	if at < 0 || at > len(dst) {
		return at, false
	}

	n, err := varint_encode(dst[at:], value)

	if err != .None {
		return at, false
	}

	return at + n, true
}

encode_ack :: proc(
	dst: []u8,
	start: int,
	largest,
	smallest: u64,
	delay: u64 = 0,
	ranges: [][2]u64 = nil,
) -> (int, bool) {
	at := start

	if largest < smallest || at >= len(dst) {
		return at, false
	}

	dst[at] = 0x02
	at += 1
	ok: bool
	at, ok = put_varint(dst, at, largest)
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, delay)
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, u64(len(ranges)))
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, largest - smallest)
	if !ok {
		return at, false
	}

	low := smallest

	for r in ranges {
		if r[0] < r[1] || low < 2 || r[0] > low - 2 {
			return at, false
		}

		at, ok = put_varint(dst, at, low - r[0] - 2)
		if !ok {
			return at, false
		}

		at, ok = put_varint(dst, at, r[0] - r[1])
		if !ok {
			return at, false
		}

		low = r[1]
	}

	return at, true
}

encode_crypto :: proc(dst: []u8, start: int, offset: u64, data: []u8) -> (int, bool) {
	at := start

	if at >= len(dst) {
		return at, false
	}

	dst[at] = 0x06
	at += 1
	ok: bool
	at, ok = put_varint(dst, at, offset)
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, u64(len(data)))
	if !ok || at > len(dst) - len(data) {
		return at, false
	}

	copy(dst[at:], data)
	return at + len(data), true
}

encode_stream :: proc(
	dst: []u8,
	start: int,
	id,
	offset: u64,
	data: []u8,
	fin: bool,
) -> (int, bool) {
	at, ok := encode_stream_header(dst, start, id, offset, len(data), fin)

	if !ok {
		return at, false
	}

	copy(dst[at:], data)
	return at + len(data), true
}

encode_stream_header :: proc(
	dst: []u8,
	start: int,
	id,
	offset: u64,
	n: int,
	fin: bool,
) -> (int, bool) {
	at := start

	if at >= len(dst) {
		return at, false
	}

	kind: u8 = 0x0e
	if fin {
		kind |= 0x01
	}

	dst[at] = kind
	at += 1
	ok: bool
	at, ok = put_varint(dst, at, id)
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, offset)
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, u64(n))
	if !ok || at > len(dst) - n {
		return at, false
	}

	return at, true
}

encode_reset :: proc(dst: []u8, start: int, id, final_size: u64, code: u64 = 0) -> (int, bool) {
	at := start

	if at >= len(dst) {
		return at, false
	}

	dst[at] = 0x04
	at += 1
	ok: bool
	at, ok = put_varint(dst, at, id)
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, code)
	if !ok {
		return at, false
	}

	return put_varint(dst, at, final_size)
}

encode_done :: proc(dst: []u8, start: int) -> (int, bool) {
	if start >= len(dst) {
		return start, false
	}

	dst[start] = 0x1e
	return start + 1, true
}

encode_close :: proc(dst: []u8, start: int, code: u64 = 0) -> (int, bool) {
	at := start

	if at >= len(dst) {
		return at, false
	}

	dst[at] = 0x1c
	at += 1
	ok: bool
	at, ok = put_varint(dst, at, code)
	if !ok {
		return at, false
	}

	at, ok = put_varint(dst, at, 0)
	if !ok {
		return at, false
	}

	return put_varint(dst, at, 0)
}

encode_ping :: proc(dst: []u8, at: int) -> (int, bool) {
	if at >= len(dst) {
		return at, false
	}

	dst[at] = 0x01
	return at + 1, true
}

parse_frames :: proc(
	src: []u8,
	held: ^Recovery = nil,
	space := 0,
	refuse: [2]u64 = {},
) -> (
	parsed: Parsed,
	ok: bool,
) {
	parsed.ack_held = held
	parsed.ack_space = space
	parsed.ack_refuse = refuse
	if !parse_frames_into(&parsed, src) {
		return { datagram = parsed.datagram }, false
	}

	return parsed, true
}

parse_frames_into :: proc(parsed: ^Parsed, src: []u8, stop: Maybe(Parsed_List) = nil) -> bool {
	parsed.payload = src
	ok: bool
	at := 0

	for at < len(src) {
		frame_step()
		ok = true
		start := at
		kind := src[at]

		if kind == 0x00 {
			at += 1
			continue
		}

		switch kind {
		case 0x01:
			parsed.ping = true
			at += 1
		case 0x02, 0x03:
			at += 1
			largest, delay, count, first: u64
			largest, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			delay, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			count, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			first, at, ok = take_varint(src, at)
			if !ok || first > largest {
				return false
			}

			parsed.ack_below = -1

			ack_range_add(parsed, largest - first, largest)
			low := largest - first

			for _ in 0 ..< count {
				gap, span: u64
				gap, at, ok = take_varint(src, at)
				if !ok || low < 2 || gap > low - 2 {
					return false
				}

				hi := low - gap - 2
				span, at, ok = take_varint(src, at)
				if !ok || span > hi {
					return false
				}

				low = hi - span
				ack_range_add(parsed, low, hi)
			}

			counts: ECN_Counts
			if kind == 0x03 {
				counts.ect0, at, ok = take_varint(src, at)
				if !ok {
					return false
				}

				counts.ect1, at, ok = take_varint(src, at)
				if !ok {
					return false
				}

				counts.ce, at, ok = take_varint(src, at)
				if !ok {
					return false
				}
			}

			if !parsed.ack || largest > parsed.ack_largest {
				parsed.ack_delay = delay
				parsed.ack_largest = largest
				parsed.ack_smallest = largest - first
			}

			if kind == 0x03 {
				if parsed.ack_ecn {
					counts.ect0 = max(counts.ect0, parsed.ecn_counts.ect0)
					counts.ect1 = max(counts.ect1, parsed.ecn_counts.ect1)
					counts.ce = max(counts.ce, parsed.ecn_counts.ce)
				}

				parsed.ack_ecn = true
				parsed.ecn_counts = counts
			}

			assert(parsed.ack_ranges[0][1] == parsed.ack_largest)
			parsed.ack = true
		case 0x04:
			at += 1
			id, app, final: u64
			id, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			app, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			final, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			if parsed.reset_n < len(parsed.resets) {
				parsed.resets[parsed.reset_n] = { id, final, app }
				parsed.reset_n += 1
			} else if parsed.rest[.Reset] == 0 {
				parsed.rest[.Reset] = start
			}

			if !parsed.reset {
				parsed.reset = true
				parsed.reset_id = id
				parsed.reset_error = app
				parsed.reset_final = final
			}
		case 0x05:
			at += 1
			id, app: u64
			id, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			app, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			if parsed.stop_n < len(parsed.stops) {
				parsed.stops[parsed.stop_n] = { id, app }
				parsed.stop_n += 1
			} else if parsed.rest[.Stop] == 0 {
				parsed.rest[.Stop] = start
			}

			if !parsed.stop {
				parsed.stop = true
				parsed.stop_id = id
				parsed.stop_error = app
			}
		case 0x06:
			at += 1
			off, n: u64
			off, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			n, at, ok = take_varint(src, at)
			if !ok || n > u64(len(src) - at) {
				return false
			}

			data := src[at:at + int(n)]

			if parsed.crypto_n < len(parsed.cryptos) {
				parsed.cryptos[parsed.crypto_n] = { off, data }
				parsed.crypto_n += 1
			} else if parsed.rest[.Crypto] == 0 {
				parsed.rest[.Crypto] = start
			}

			if !parsed.crypto {
				parsed.crypto = true
				parsed.crypto_off = off
				parsed.crypto_data = data
			}

			at += int(n)
		case 0x08 ..= 0x0f:
			fin := kind & 0x01 != 0
			has_len := kind & 0x02 != 0
			has_off := kind & 0x04 != 0
			at += 1
			id, off, n: u64
			id, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			if has_off {
				off, at, ok = take_varint(src, at)
				if !ok {
					return false
				}
			}

			data: []u8
			if has_len {
				n, at, ok = take_varint(src, at)
				if !ok || n > u64(len(src) - at) {
					return false
				}

				data = src[at:at + int(n)]
				at += int(n)
			} else {
				data = src[at:]
				at = len(src)
			}

			if parsed.stream_n < len(parsed.streams) {
				parsed.streams[parsed.stream_n] = { id, off, data, fin }
				parsed.stream_n += 1
			} else if parsed.rest[.Stream] == 0 {
				parsed.rest[.Stream] = start
			}

			if !parsed.stream {
				parsed.stream_id = id
				parsed.stream_off = off
				parsed.stream_data = data
				parsed.fin = fin
			}

			parsed.stream = true
		case 0x10:
			at += 1
			value: u64
			value, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			parsed.max_data_v = max(parsed.max_data_v, value)
			parsed.max_data = true
		case 0x07:
			parsed.new_token = true
			at += 1
			n: u64
			n, at, ok = take_varint(src, at)
			if !ok || n == 0 || n > u64(len(src) - at) {
				return false
			}

			at += int(n)
			parsed.control_eliciting = true
		case 0x14, 0x16, 0x17:
			at += 1
			value: u64
			value, at, ok = take_varint(src, at)
			if !ok || kind != 0x14 && value > u64(1) << 60 {
				return false
			}

			if kind == 0x14 {
				parsed.data_blocked_frame = true
			} else {
				parsed.streams_blocked_frame = true
			}

			parsed.control_eliciting = true
		case 0x15:
			at += 1
			id: u64
			id, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			_, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			if parsed.data_blocked_n < len(parsed.data_blocked) {
				parsed.data_blocked[parsed.data_blocked_n] = id
				parsed.data_blocked_n += 1
			} else if parsed.rest[.Data_Blocked] == 0 {
				parsed.rest[.Data_Blocked] = start
			}

			parsed.control_eliciting = true
		case 0x18:
			at += 1
			seq, prior: u64
			seq, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			prior, at, ok = take_varint(src, at)
			if !ok || prior > seq || at >= len(src) {
				return false
			}

			n := int(src[at])
			at += 1
			if n == 0 || n > 20 || n + 16 > len(src) - at {
				return false
			}

			if parsed.new_id_n < len(parsed.new_ids) {
				f := &parsed.new_ids[parsed.new_id_n]
				parsed.new_id_n += 1
				f.sequence = seq
				f.retire_prior_to = prior
				f.id = src[at:at + n]
				copy(f.token[:], src[at + n:at + n + 16])
			} else if parsed.rest[.New_ID] == 0 {
				parsed.rest[.New_ID] = start
			}

			at += n + 16
			parsed.control_eliciting = true
		case 0x19:
			at += 1
			seq: u64
			seq, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			if parsed.retire_id_n < len(parsed.retire_ids) {
				parsed.retire_ids[parsed.retire_id_n] = seq
				parsed.retire_id_n += 1
			} else if parsed.rest[.Retire_ID] == 0 {
				parsed.rest[.Retire_ID] = start
			}

			parsed.control_eliciting = true
		case 0x1a, 0x1b:
			at += 1
			if len(src) - at < 8 {
				return false
			}

			f := Path_Frame {
				response = kind == 0x1b,
			}

			copy(f.token[:], src[at:at + 8])
			if parsed.path_n < len(parsed.paths) {
				parsed.paths[parsed.path_n] = f
				parsed.path_n += 1
			} else if parsed.rest[.Path] == 0 {
				parsed.rest[.Path] = start
			}

			if !f.response {
				parsed.path_challenge = true
				parsed.path_token = f.token
			}

			at += 8
			parsed.control_eliciting = true
		case 0x11:
			at += 1
			id, value: u64
			id, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			value, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			if parsed.credit_n < len(parsed.credits) {
				parsed.credits[parsed.credit_n] = { id, value }
				parsed.credit_n += 1
			} else if parsed.rest[.Credit] == 0 {
				parsed.rest[.Credit] = start
			}

			parsed.max_stream_data = true
			parsed.max_stream_id = id
			parsed.max_stream_value = value
		case 0x12, 0x13:
			at += 1
			value: u64
			value, at, ok = take_varint(src, at)
			if !ok || value > u64(1) << 60 {
				return false
			}

			if kind == 0x12 {
				parsed.max_streams_bidi = true
				parsed.max_streams_bidi_value = value
			} else {
				parsed.max_streams_uni = true
				parsed.max_streams_uni_value = value
			}
		case 0x1c, 0x1d:
			at += 1
			code: u64
			code, at, ok = take_varint(src, at)
			if !ok {
				return false
			}

			parsed.close = true
			parsed.close_application = kind == 0x1d
			parsed.close_error = code
			if kind == 0x1c {
				_, at, ok = take_varint(src, at)
				if !ok {
					return false
				}
			}

			n: u64
			n, at, ok = take_varint(src, at)
			if !ok || n > u64(len(src) - at) {
				return false
			}

			at += int(n)
		case 0x1e:
			parsed.handshake_done = true
			at += 1
		case 0x30, 0x31:
			parsed.datagram = true
			return false
		case:
			return false
		}

		if !ok {
			return false
		}

		if list, stopping := stop.?; stopping && parsed.rest[list] != 0 {
			return true
		}
	}

	return true
}

when ODIN_TEST {
	@(thread_local)
	frame_steps: int
}

frame_step :: #force_inline proc() {
	when ODIN_TEST {
		frame_steps += 1
	}
}

Parsed_Walk :: struct {
	chunk: ^Parsed,
	i:     int,
	spare: Parsed,
}

walk_start :: proc(walk: ^Parsed_Walk, parsed: ^Parsed) {
	walk.chunk = parsed
	walk.i = 0
}

walk_next :: proc(walk: ^Parsed_Walk, list: Parsed_List) -> bool {
	at := walk.chunk.rest[list]

	if at <= 0 || at >= len(walk.chunk.payload) {
		return false
	}

	tail := walk.chunk.payload[at:]
	spare := &walk.spare

	if walk.chunk != spare {
		spare^ = {}
	}

	parsed_lists_clear(spare)
	walk.chunk = spare
	walk.i = 0
	return parse_frames_into(spare, tail, list)
}

parsed_lists_clear :: proc(parsed: ^Parsed) {
	parsed.rest = {}
	parsed.new_id_n = 0
	parsed.retire_id_n = 0
	parsed.path_n = 0
	parsed.stream_n = 0
	parsed.credit_n = 0
	parsed.crypto_n = 0
	parsed.reset_n = 0
	parsed.stop_n = 0
	parsed.data_blocked_n = 0
}

walk_new_ids :: proc(walk: ^Parsed_Walk) -> (CID_Frame, bool) {
	for walk.i >= walk.chunk.new_id_n {
		if !walk_next(walk, .New_ID) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.new_ids[walk.i - 1], true
}

walk_retire_ids :: proc(walk: ^Parsed_Walk) -> (u64, bool) {
	for walk.i >= walk.chunk.retire_id_n {
		if !walk_next(walk, .Retire_ID) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.retire_ids[walk.i - 1], true
}

walk_paths :: proc(walk: ^Parsed_Walk) -> (Path_Frame, bool) {
	for walk.i >= walk.chunk.path_n {
		if !walk_next(walk, .Path) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.paths[walk.i - 1], true
}

walk_streams :: proc(walk: ^Parsed_Walk) -> (Stream_Frame, bool) {
	for walk.i >= walk.chunk.stream_n {
		if !walk_next(walk, .Stream) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.streams[walk.i - 1], true
}

walk_credits :: proc(walk: ^Parsed_Walk) -> (Credit_Frame, bool) {
	for walk.i >= walk.chunk.credit_n {
		if !walk_next(walk, .Credit) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.credits[walk.i - 1], true
}

walk_cryptos :: proc(walk: ^Parsed_Walk) -> (Crypto_Frame, bool) {
	for walk.i >= walk.chunk.crypto_n {
		if !walk_next(walk, .Crypto) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.cryptos[walk.i - 1], true
}

walk_resets :: proc(walk: ^Parsed_Walk) -> (Reset_Frame, bool) {
	for walk.i >= walk.chunk.reset_n {
		if !walk_next(walk, .Reset) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.resets[walk.i - 1], true
}

walk_stops :: proc(walk: ^Parsed_Walk) -> (Stop_Frame, bool) {
	for walk.i >= walk.chunk.stop_n {
		if !walk_next(walk, .Stop) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.stops[walk.i - 1], true
}

walk_data_blocked :: proc(walk: ^Parsed_Walk) -> (u64, bool) {
	for walk.i >= walk.chunk.data_blocked_n {
		if !walk_next(walk, .Data_Blocked) {
			return {}, false
		}
	}

	walk.i += 1
	return walk.chunk.data_blocked[walk.i - 1], true
}

stream_size_known :: proc(b: ^Buf) -> bool {
	return b.recv_fin || b.recv_reset
}

max_data_told :: proc(c: ^Connection) -> u64 {
	return max(c.max_data_sent, c.credit.floor.window)
}

max_data_owe :: proc(c: ^Connection) {
	if c.model.recv_max_data > max_data_told(c) {
		c.max_data_dirty = true
	}
}

max_data_mark :: proc(c: ^Connection) {
	told := max_data_told(c)
	limit := c.model.recv_max_data

	if limit > told && limit - told >= c.credit.window / 2 {
		c.max_data_dirty = true
	}
}

stream_credit_due :: proc(c: ^Connection, credit: u64, read: int) -> bool {
	half := c.model.max_stream_data_recv / 2

	if half == 0 {
		return true
	}

	return (credit - u64(read)) / half != credit / half
}

credit_carries_data :: proc(c: ^Connection, limits: bool) -> bool {
	if limits && c.max_data_dirty {
		return false
	}

	return c.model.recv_max_data > max_data_told(c)
}

encode_credit :: proc(
	dst: []u8,
	at: int,
	id, stream_limit, data_limit: u64,
	data := true,
) -> (int, bool) {
	p := at
	ok := true

	if data {
		p, ok = encode_limit(dst, p, 0x10, data_limit)
	}

	if !ok || p >= len(dst) {
		return p, false
	}

	dst[p] = 0x11
	p += 1
	p, ok = put_varint(dst, p, id)
	if !ok {
		return p, false
	}

	return put_varint(dst, p, stream_limit)
}
