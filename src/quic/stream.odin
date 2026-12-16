package quic

import "base:intrinsics"
import "core:crypto"
import "core:mem"
import "core:slice"

// Adopt only after the wire TLS driver has authenticated its peer and completed
// Finished. Success transfers key ownership; failure leaves owner unchanged.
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
	// Zero keeps the default STREAM_BYTES windows, from context.allocator.
	// limits.recv_max_stream_data must fit in the receive window.
	windows:                                                          Stream_Windows,
	// Send MAX_STREAMS as the peer's streams close, so limits.recv_max_streams
	// bounds the streams of each kind the peer has open at once and not the
	// streams it opens in the connection's life. Off, MAX_STREAMS is never
	// sent. Turn it on only if the caller copes with any number of peer
	// streams over time.
	raise_stream_limits:                                              bool,
	// The index of the listener that admitted the connection, which marks
	// the connection ids it issues (Listener.shards); nil for none.
	cid_shard:                                                        Maybe(u8),
}

// Ends the connection's hold on the storage of its handshake's CRYPTO
// reassemblies, which adoption moved in with the handshake: wiped while it
// is still the caller's, then forgotten. For a caller that frees that
// storage once the connection is established (the HTTP/3 server). Initial
// or Handshake CRYPTO the peer retransmits after is dropped (apply_parsed).
connection_release_crypto :: proc(c: ^Connection) {
	for &r in c.hs.crypto {
		crypto_reassembly_discard(&r)
		r = { discarded = true, released = true }
	}
}

adopt_established :: proc(
	c: ^Connection,
	owner: ^Handshake,
	cfg: Adopt_Config,
) -> Connection_Error {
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

	if e := recovery_init(
		&c.model,
		role,
		cfg.local_cid,
		cfg.peer_cid,
		c.initial_pkts[:],
		c.handshake_pkts[:],
		c.app_pkts[:],
		c.model_streams[:],
		size,
	); e != .None {
		return map_recovery(e)
	}

	if e := recovery_configure(&c.model, cfg.limits); e != .None {
		recovery_destroy(&c.model)
		return map_recovery(e)
	}

	if e := pool_setup(c, cfg.windows, cfg.limits.recv_max_data); e != .None {
		recovery_destroy(&c.model)
		return e
	}

	_ = recovery_discard_space(&c.model, .Initial)
	_ = recovery_confirm_handshake(&c.model)
	c.model.address_validated = true
	c.model.has_path = true
	c.raise_stream_limits = cfg.raise_stream_limits
	c.cid_shard = cfg.cid_shard
	c.recv_streams = cfg.limits.recv_max_streams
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

// Whether the stream's record holds something for the application: bytes,
// its end or its reset.
buf_readable :: proc(b: Buf) -> bool {
	return b.used && (b.recv_n > 0 || b.recv_fin || b.recv_reset)
}

// Whether the stream id names has something to read now.
stream_readable :: proc(c: ^Connection, id: u64) -> bool {
	b := find_buf(c, id)

	return b != nil && buf_readable(b^)
}

// The ids next_readable would give one after another, in ascending order,
// from one pass over the records: dst's first n. A caller that reads them in
// turn checks stream_readable first, as reading one stream may end another's
// record.
readable_ids :: proc(c: ^Connection, dst: []u64) -> []u64 {
	assert(len(dst) >= len(c.bufs))
	n := 0

	for slot in used_records(c) {
		if b := c.bufs[slot]; buf_readable(b) {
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

	for b in c.bufs {
		if buf_readable(b) {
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

// One frame of a packet sent: a STREAM frame's n bytes of stream id from
// offset, or one of the flags'. n fits 16 bits, as a frame fits a datagram.
Tx_Packet :: struct {
	pn, id, offset:                 u64,
	n:                              u16,
	// The flags last, together, so that none pads the entry to the next word.
	active:                         bool,
	fin, reset, credit, done, stop: bool,
	// Connection limits sent on their own: MAX_DATA for credit that no stream
	// record carries, and MAX_STREAMS for bidirectional and unidirectional.
	max_data:                       bool,
	max_streams:                    [2]bool,
	// DATA_BLOCKED, STREAMS_BLOCKED of each kind, or STREAM_DATA_BLOCKED for id.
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

// Whether the peer acknowledged the first octet of what this end sent on
// stream id: the acknowledged prefix moved past it (send_ack compacts it
// away at once, so the octet at the frontier is never acknowledged), or its
// FIN (or a reset) was acknowledged. A peer that acknowledged none of it
// cannot be known to have read the first octet. known is false when the
// connection holds no record of the stream: never opened, or freed once both
// of its sides ended, so the caller cannot tell.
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
		// One configured limit for every kind; MAX_STREAMS raises a kind's own.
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

// Moves the frontier past the acknowledged prefix the bitmaps hold, as
// send_ack does after it marks bits. With no byte acknowledged out of order
// (send_acked) there is none.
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

// Moves send_base n bytes on, past bytes every one of which is
// acknowledged, giving back the blocks wholly below it.
send_advance :: proc(c: ^Connection, b: ^Buf, n: int) {
	assert(n > 0 && n <= b.n)

	// An idle stream holds no block.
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

receive_stream :: proc(c: ^Connection, f: Stream_Frame) -> Connection_Error {
	// A stream this endpoint only sends on (RFC 9000 section 19.8).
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

	// Data past a known final size, or a different final size, is a
	// FINAL_SIZE_ERROR (RFC 9000 section 4.5).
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

	window := u64(c.streams.window[.Recv])

	if end > b.recv_base + window {
		return .Discarded
	}

	// Bytes below recv_base were delivered. The rest must agree with what is held.
	lo := max(f.offset, b.recv_base)
	data: []u8
	if lo < end {
		data = f.data[int(lo - f.offset):]
	}

	unique := 0

	for done := 0; done < len(data); {
		block, at, count := win_segment(c, b, .Recv, lo + u64(done), len(data) - done)

		if block == nil {
			unique += count
		} else {
			present := win_bitmap(c, block, PRESENT)

			for i in 0 ..< count {
				bit := at + i

				if present[bit >> 3] & (1 << uint(bit & 7)) == 0 {
					unique += 1
				} else if block[bit] != data[done + i] {
					return .Protocol
				}
			}
		}

		done += count
	}

	frontier := b.recv_base + u64(b.recv_n)
	contiguous := frontier

	if lo <= frontier && end > frontier {
		contiguous =
			end +
			u64(win_run(c, b, .Recv, PRESENT, end, int(b.recv_base + window - end), true))
	}

	if !win_reserve(c, b, .Recv, lo, end) {
		c.reason = "stream receive pool"
		return .Capacity
	}

	if e := recovery_stream_receive_admit(
		&c.model,
		f.id,
		f.offset,
		len(f.data),
		unique,
		contiguous,
		f.fin,
	); e != .None {
		// A CONNECTION_CLOSE in this packet already dropped the accounting.
		// The bytes are still in an authenticated packet, and read keeps them.
		if !c.model.closed {
			if b.recv_held == 0 {
				win_clear(c, b, .Recv)
			}

			c.reason = "stream receive accounting"
			if e == .Protocol && f.fin {
				// A FIN below bytes already received.
				fail(c, "final size", 0x6)
			}

			return map_recovery(e)
		}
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

// The part of [offset, offset+n) the stream still retains.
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

	// A lost BLOCKED frame is sent again only while the limit it reported
	// still holds (RFC 9000 section 13.3).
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

	// A lost credit frame also carried MAX_DATA; its stream may be gone.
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
			// Once the final size is known MAX_STREAM_DATA stops (RFC 9000
			// section 13.3); the lost packet's MAX_DATA is still sent again.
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

// Marks for retry what the packets the recovery model declared lost, lost,
// carried: each one's entries are found in the journal's order by a search,
// then a step per entry. An ACK and a timeout pass the packets they retired
// without an acknowledgment, 0-RTT rejection clears the journal, and a closed
// model is swept (sync_tx), so in test builds this checks that no other
// entry's packet is gone from the model.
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

// Marks for retry each sent packet the recovery model no longer holds. The
// sweep, for when the lost packets are not known: a closed model released
// every packet, neither acknowledged nor lost (take_ack). The model's packet
// numbers go into a set first, so the pass is linear rather than tx by
// packets.
sync_tx :: proc(c: ^Connection) {
	held: Packet_Set

	for p in c.app_pkts {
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

// Packet numbers, at most CONNECTION_PACKETS: an open-addressed set that
// stores each number plus one, so zero is an empty entry.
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

// Marks every frame of the oldest packet in the journal for retry: a packet
// may carry several streams' frames.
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

// Marks acknowledged what each ACK range acknowledges. The ranges are
// descending and disjoint (ack_range_add), so they are taken from the lowest
// up and each one's entries are found in the journal's packet-number order
// by a search from where the last range ended: the work is a search per
// range and one step per entry, at most TX_ORDER, however the peer splits
// its ranges.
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

// Takes what an acknowledged journal entry carried as delivered, and drops
// it.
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

// Acknowledges the retained bytes [off, off + n) and returns how many were
// not acknowledged before. From the frontier (send_base) with nothing
// acknowledged above it, the in-order case, the frontier moves without a
// bit touched: bits below send_base are never read. Any other range marks
// its bits (win_ack), counts them (send_acked), and compacts what became
// the acknowledged prefix, so the byte at send_base is never acknowledged
// (send_frontier_open).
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
		// The check is not the ACK's work.
		steps := ack_steps
		defer ack_steps = steps
		assert(
			b.send_acked == win_count(c, b, .Send, .Acked, b.send_base, b.n),
			"send_acked lost count of the bytes acknowledged out of order",
		)
	}

	return fresh
}

// Whether the byte at the frontier, if the stream retains any, is
// unacknowledged, as send_ack leaves it: an acknowledged one would have been
// compacted away.
send_frontier_open :: proc(c: ^Connection, b: ^Buf) -> bool {
	if b.n == 0 {
		return b.send_acked == 0
	}

	if b.send_acked == 0 {
		return true
	}

	return !win_bit(c, b, .Send, .Acked, b.send_base)
}

// The first entry of the journal's order from at on whose packet number is
// at least pn, or tx_order_n.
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

// Whether order entry k still names the journal entry it was made for. A
// slot and a packet number name one entry at most: each packet is numbered
// after the last (journal_order_add asserts it) and no entry is dropped
// while a packet's frames are recorded, so a slot reused holds a later
// number.
journal_order_live :: proc(c: ^Connection, k: int) -> bool {
	t := &c.tx[c.tx_order_slot[k]]

	return t.active && t.pn == c.tx_order_pn[k]
}

// Adds the entry in slot to the end of the order: every packet is numbered
// after the last (seal_and_emit), so the order stays sorted. A full order
// first squeezes out the entries no longer live, at most TX_FRAMES of
// TX_ORDER, so there is always room.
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

		// The entry being added is live but not yet in the order.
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
	// What acknowledge_tx found by its search, found by the scan of every
	// entry against every range that it replaced.
	// The journal entries in use whose packet the model no longer holds:
	// journal_lost leaves none.
	journal_unheld :: proc(c: ^Connection) -> int {
		held: Packet_Set

		for p in c.app_pkts {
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

// Takes the lowest free entry, so that the entries in use stay below tx_end
// and the walks over journal stay short.
record_tx :: proc(c: ^Connection, t: Tx_Packet) -> bool {
	if c.tx_used == len(c.tx) {
		return false
	}

	for &slot, i in c.tx {
		if !slot.active {
			slot = t
			slot.active = true
			c.tx_used += 1
			c.tx_end = max(c.tx_end, i + 1)
			journal_order_add(c, i)
			return true
		}
	}

	unreachable()
}

// At most this many frames share a packet: tiny responses, many to a
// packet, each take a frame.
PACKET_STREAM_FRAMES :: 8
// The journal holds this many frames for every packet in flight on average,
// not PACKET_STREAM_FRAMES for each: a packet takes no more frames than the
// journal has free (send_owned_stream), so a full journal holds back stream
// data until an ACK or a loss frees entries, while ACKs and probes still go.
JOURNAL_PACKET_FRAMES :: 4
TX_FRAMES :: CONNECTION_PACKETS * JOURNAL_PACKET_FRAMES
// The journal's order holds twice the journal, so squeezing out the entries
// no longer live always frees half of it.
TX_ORDER :: 2 * TX_FRAMES

#assert(TX_FRAMES <= 1 << 16)
#assert(PACKET_STREAM_FRAMES >= JOURNAL_PACKET_FRAMES)
#assert(K_MAX_DATAGRAM < 1 << 16)
#assert(size_of(Tx_Packet) == 40)

// The journal's entries that may be in use.
journal :: proc(c: ^Connection) -> []Tx_Packet {
	return c.tx[:c.tx_end]
}

journal_drop :: proc(c: ^Connection, t: ^Tx_Packet) {
	assert(t.active)
	t.active = false
	c.tx_used -= 1
}

// Lowers tx_end past the free entries at its top, and starts the order at
// its first live entry.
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
	for &t in c.tx {
		t = {}
	}

	c.tx_end = 0
	c.tx_used = 0
	c.tx_order_lo = 0
	c.tx_order_n = 0
}

send_owned_stream :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	if !journal_room(c) {
		return 0, .None, false
	}

	// The connection's limits ride in the packet this sends (as nginx queues
	// MAX_STREAMS with the STREAM frames), each kind of it, in a journal
	// entry of their own. Never in 0-RTT: a rejection drops its journal
	// entries without a retry (journal_clear). When the journal has no entry
	// for them beside the packet's, nothing is sent here, so that the limits
	// go alone first (send_connection_limits), as they did before they rode
	// with the streams: what unblocks the peer is never held back.
	limits := !early(c) && limits_due(c)

	if limits && journal_free(c) < 2 {
		return 0, .None, false
	}

	// Round-robin: the scan starts at the slot after the last one served, so
	// a stream with a long send queue in a low slot does not starve the
	// streams after it (RFC 9000 section 2.3 leaves the order to the sender).
	for k := used_step(c, c.send_next, 0);
	    k < len(c.bufs);
	    k = used_step(c, c.send_next, k + 1) {
		i := (c.send_next + k) % len(c.bufs)
		b := &c.bufs[i]

		if !b.used {
			continue
		}

		if b.blocked_dirty && (b.reset || stream_send_limit(c, b) != b.blocked_at) {
			// The limit rose, or the stream was reset: nothing to report.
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

			if limits && !limits_sent(c, pn) {
				return 0, .Failed, true
			}

			if !record_tx(c, { pn = pn, id = b.id, stream_blocked = true }) {
				fail(c, "retention journal full", 0x1)
				return 0, .Failed, true
			}

			b.blocked_dirty = false
			c.force_probe = false
			c.send_next = i + 1
			return amount, .None, true
		}

		if b.credit_dirty {
			// A probe after a PTO is not held back by the congestion window.
			// Credit says nothing of the data waiting to be sent, so it does
			// not mark the sender application-limited (more_data).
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

			if ok && limits {
				at, ok = encode_limits(c, frame[:], at)
			}

			if ok {
				at, ok = encode_credit(frame[:], at, b.id, b.recv_credit, c.model.recv_max_data)
			}

			if !ok {
				return 0, .Capacity, true
			}

			pn := c.model.spaces[2].next_send
			amount, e := seal_and_emit(c, now, dst, req, frame[:at], 0)

			if e != .None {
				return amount, e, true
			}

			if limits && !limits_sent(c, pn) {
				return 0, .Failed, true
			}

			if !record_tx(c, { pn = pn, id = b.id, credit = true }) {
				fail(c, "retention journal full", 0x1)
				return 0, .Failed, true
			}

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
			// The peer may be waiting on the credit (send_connection_limits).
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
			// A window larger than a datagram goes out in pieces, and FIN
			// rides only with the last one.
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

		// The packet's room left over goes to the streams after this one, so
		// that the ends of several responses share a packet rather than each
		// taking a short one. Reset, blocked and credit frames go alone.
		full := frames[0].n < n
		next := i + 1

		if !reset && !full {
			free := journal_free(c) - int(limits)

			for step := used_step(c, i, 1); step < len(c.bufs); step = used_step(c, i, step + 1) {
				j := (i + step) % len(c.bufs)
				other := &c.bufs[j]

				if !other.used || other.reset || other.blocked_dirty || other.credit_dirty {
					continue
				}

				o_off, o_n, o_fin, _, o_due := stream_next_frame(c, other)

				if !o_due {
					continue
				}

				// Another stream has something due: once the packet holds
				// all the frames it may, that stream waits for the next one.
				if count == len(frames) || count >= free {
					full = true
					break
				}

				room := stream_frame_room(c, len(dst), at, other.id, other.send_base + u64(o_off))

				// A piece too small to be worth a frame waits for a packet of
				// its own.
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

		// The sender is application-limited once no stream in the packet has
		// anything buffered past it and no other waits for room.
		req.more_data = full

		for f in frames[:count] {
			req.more_data = req.more_data || f.off + f.n < c.bufs[f.slot].n
		}

		pn := c.model.spaces[2].next_send
		amount, e := seal_and_emit(c, now, dst, req, frame[:at], 0)

		if e != .None {
			return amount, e, true
		}

		if limits && !limits_sent(c, pn) {
			return 0, .Failed, true
		}

		for f in frames[:count] {
			sent := &c.bufs[f.slot]
			assert(f.n >= 0 && f.n <= int(max(u16)))

			if !record_tx(
				c,
				{
					pn = pn,
					id = sent.id,
					offset = sent.send_base + u64(f.off),
					n = u16(f.n),
					fin = f.fin,
					reset = f.reset,
				},
			) {
				fail(c, "retention journal full", 0x1)
				return 0, .Failed, true
			}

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
		c.send_next = next % len(c.bufs)
		return amount, .None, true
	}

	return 0, .None, false
}

USED_WORDS :: (CONNECTION_STREAMS + 63) / 64

used_mark :: proc(c: ^Connection, slot: int, used: bool) {
	assert(slot >= 0 && slot < len(c.bufs))
	bit := u64(1) << uint(slot % 64)

	if used {
		c.used_mask[slot / 64] |= bit
	} else {
		c.used_mask[slot / 64] &~= bit
	}
}

// The first used slot of bufs from slot on, or len(c.bufs).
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

	return len(c.bufs)
}

// The first k from k on, below len(c.bufs), whose slot (start + k) modulo
// len(c.bufs) holds a used record, or len(c.bufs): the round-robin walk of
// the slots from start, which visits only the used ones. At most two passes
// of the mask's words.
used_step :: proc(c: ^Connection, start, k: int) -> int {
	n := len(c.bufs)
	k := k

	for k < n {
		slot := (start + k) % n
		next := used_from(c, slot)

		if next < n {
			return min(k + next - slot, n)
		}

		// Nothing used from slot to the end: on from slot 0.
		k += n - slot
	}

	return n
}

// The smallest piece of a stream's data that joins a packet another stream
// started; a smaller one waits for its own packet.
PACKET_STREAM_PIECE :: 64

// One frame of a packet send_owned_stream builds: n bytes of the stream in
// bufs[slot] from off past its send base, with FIN, or its RESET_STREAM.
Packet_Stream_Frame :: struct {
	slot, off, n: int,
	fin, reset:   bool,
}

// What a stream sends next, if anything: the first range marked for retry,
// else what it has not sent yet, with FIN when that range ends the stream; or
// its RESET_STREAM when one is due.
stream_next_frame :: proc(c: ^Connection, b: ^Buf) -> (off, n: int, fin, reset, due: bool) {
	if b.reset {
		if b.reset_acked || b.reset_sent && !b.reset_retry {
			return
		}

		return 0, 0, false, true, true
	}

	// A byte is never both acknowledged and marked for retry.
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

// Encodes f's STREAM frame at at.
stream_frame_put :: proc(
	c: ^Connection,
	frame: []u8,
	at: int,
	f: ^Packet_Stream_Frame,
) -> (int, bool) {
	b := &c.bufs[f.slot]
	offset := b.send_base + u64(f.off)
	start, ok := encode_stream_header(frame, at, b.id, offset, f.n, f.fin)

	if !ok {
		return start, false
	}

	// The data is read from the stream's window straight into the frame.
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

// The journal's free entries.
journal_free :: proc(c: ^Connection) -> int {
	return len(c.tx) - c.tx_used
}

// Whether the journal has an entry free. Every path that retires a packet
// without its acknowledgment retries its entries at once (journal_lost from
// an ACK or a timeout, journal_clear on 0-RTT rejection, sync_tx once the
// model is closed), so none is left to sweep here; test builds check it.
journal_room :: proc(c: ^Connection) -> bool {
	when ODIN_TEST {
		assert(c.model.closed || journal_unheld(c) == 0, "an entry of a lost packet was kept")
	}

	return c.tx_used < len(c.tx)
}

// STREAM payload bytes that fit one packet after the frames already encoded.
stream_frame_room :: proc(c: ^Connection, dst, used: int, id, offset: u64) -> int {
	header := 1 + c.peer_cid_len + 4

	if early(c) {
		header = 7 + c.local_cid_len + c.peer_cid_len + 2 + 4
	}

	id_n, _ := varint_size(id)
	offset_n, _ := varint_size(offset)
	// Type, stream ID, offset and a two-byte length, then the AEAD tag.
	room :=
		min(c.max_datagram, dst, CONNECTION_MAX_DATAGRAM) -
		header -
		used -
		(1 + id_n + offset_n + 2) -
		16

	// A length above 16383 takes a four-byte varint: a datagram larger than
	// that carries one frame of a stream, not one of 16383 bytes and a
	// packet of its own for the rest.
	if room > 16383 {
		return max(room - 2, 16383)
	}

	return room
}

// MAX_DATA and MAX_STREAMS that are due, in one packet. Each is retained in the
// journal and due again if the packet is lost; a resend carries the current
// limit, which is never lower.
send_connection_limits :: proc(
	c: ^Connection,
	now: i64,
	dst: []u8,
) -> (int, Connection_Error, bool) {
	if !limits_due(c) {
		return 0, .None, false
	}

	if !journal_room(c) { return 0, .None, false }

	// Like stream credit, the limits leave application-limited as it is.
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

	if !limits_sent(c, pn) {
		return 0, .Failed, true
	}

	c.force_probe = false
	return n, .None, true
}

// The most octets encode_limits writes: MAX_DATA, two MAX_STREAMS,
// DATA_BLOCKED and two STREAMS_BLOCKED, each a type and an 8-octet varint.
LIMITS_FRAMES_MAX :: 6 * 9

// Whether a connection limit (MAX_DATA, MAX_STREAMS) or a report of one
// (DATA_BLOCKED, STREAMS_BLOCKED) waits to be sent. A BLOCKED frame whose
// limit has since risen reports nothing and is dropped here.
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

// The frames of the limits that wait (limits_due), at at in dst.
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

// The limits encode_limits wrote went out in packet pn: the journal keeps
// them for a resend should it be lost, and none waits any more. False, with
// the connection failed, when the journal had no entry.
limits_sent :: proc(c: ^Connection, pn: u64) -> bool {
	sent := Tx_Packet {
		pn              = pn,
		max_data        = c.max_data_dirty,
		max_streams     = c.max_streams_dirty,
		data_blocked    = c.data_blocked_dirty,
		streams_blocked = c.streams_blocked_dirty,
	}

	if !record_tx(c, sent) {
		fail(c, "retention journal full", 0x1)
		return false
	}

	c.max_data_dirty = false
	c.max_streams_dirty = {}
	c.data_blocked_dirty = false
	c.streams_blocked_dirty = {}
	return true
}

// The peer's limit on streams of this endpoint of one kind (0 bidirectional,
// 1 unidirectional).
streams_limit :: proc(c: ^Connection, kind: int) -> u64 {
	_, count := send_limits(c, u64(kind) << 1 | u64(c.role))

	return count
}

// The peer's limit on the bytes of one stream, as write applies it.
stream_send_limit :: proc(c: ^Connection, b: ^Buf) -> u64 {
	limit, _ := send_limits(c, b.id)

	return max(limit, b.send_limit)
}

// A write of n bytes at offset end was refused for flow control. RFC 9000
// section 4.1: "A sender SHOULD send a STREAM_DATA_BLOCKED or DATA_BLOCKED
// frame to indicate to the receiver that it has data to write but is blocked
// by flow control limits". One frame goes out for each limit value.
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

// Opening stream id was refused at the peer's stream limit (RFC 9000 section
// 19.14): one STREAMS_BLOCKED goes out for each limit value.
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

// MAX_DATA (0x10) or MAX_STREAMS (0x12 bidirectional, 0x13 unidirectional).
encode_limit :: proc(dst: []u8, at: int, kind: u8, value: u64) -> (int, bool) {
	if at >= len(dst) {
		return at, false
	}

	dst[at] = kind
	return put_varint(dst, at + 1, value)
}

// Reports a peer RESET_STREAM without consuming its terminal state. This lets
// multiplexed protocol owners retire the cancelled exchange while continuing
// unrelated streams. A missing/uninitialized connection or stream returns false.
receive_reset :: proc(c: ^Connection, id: u64) -> bool {
	if c == nil || !c.initialized {
		return false
	}

	b := find_buf(c, id)

	return b != nil && b.recv_reset
}

// Stream bytes live in fixed blocks drawn from one pool for the connection, so
// a stream holds memory for the bytes it has buffered, not for its window.
// Block k of a stream covers absolute offsets [k*block, (k+1)*block). A block
// carries its data and two bitmaps: acknowledged and retry when it is sent,
// present when it is received.
//
// The pool allocates only as the streams need it, from Stream_Windows.allocator
// (context.allocator at setup for the default windows): blocks a chunk of
// POOL_CHUNK_BLOCKS at a time, and the rings of a group of POOL_RING_RECORDS
// records when one of them first takes a block. A block given back is kept for
// the next stream; the close (pool_reset) and connection_destroy
// (pool_release) free them all. The default windows use SMALL_BLOCK blocks, a
// larger window POOL_BLOCK. A pool that is smaller than its worst case, or
// whose allocator fails, refuses with Capacity on write and discards an
// unbufferable packet unacknowledged on receive.
STREAM_WINDOW_MAX :: 1 << 24
POOL_BLOCK :: 1024

SMALL_BLOCK :: 128

SMALL_SLOTS :: CONNECTION_STREAM_BYTES / SMALL_BLOCK + 1

SMALL_STRIDE :: SMALL_BLOCK + SMALL_BLOCK / 4

POOL_CHUNK_BLOCKS :: 16
POOL_CHUNK_SHIFT :: 4
POOL_RING_RECORDS :: 8
POOL_RING_GROUPS :: CONNECTION_STREAMS / POOL_RING_RECORDS

#assert(1 << POOL_CHUNK_SHIFT == POOL_CHUNK_BLOCKS)
#assert(POOL_RING_GROUPS * POOL_RING_RECORDS == CONNECTION_STREAMS)

Stream_Windows :: struct {
	// Bytes one stream may buffer: unacknowledged when sent, unread when
	// received. Zero is STREAM_BYTES. Above STREAM_BYTES needs the allocator.
	send, recv:           int,
	// Bytes all streams together may buffer. Zero bounds the pool so it cannot
	// run out: every record's full send window, and for receive the connection
	// receive window plus two blocks per record.
	send_pool, recv_pool: int,
	// Nil takes context.allocator at setup, for the default windows only.
	allocator:            mem.Allocator,
}

Direction :: enum u8 {
	Send,
	Recv,
}

Bits :: enum u8 {
	Acked,
	Retry,
}

// A received block uses the first bitmap for the bytes it holds.
PRESENT :: Bits.Acked

Stream_Pool :: struct {
	block, stride: int,
	shift:         uint,
	window:        [Direction]int,
	// Ring entries per record, blocks a direction may hold, blocks it holds.
	slots:         [Direction]int,
	quota:         [Direction]int,
	held:          [Direction]int,
	// Block n, counted from one, is block (n - 1) % POOL_CHUNK_BLOCKS of chunk
	// (n - 1) / POOL_CHUNK_BLOCKS. Blocks 1 to fresh were handed out since the
	// chunks were last freed; those given back are on the free list, linked
	// through their first four bytes, and the rest are held.
	chunks:        [][^]u8,
	fresh:         u32,
	free:          u32,
	// One ring per record and direction, POOL_RING_RECORDS records to an
	// allocation: record r of a group has its send ring at
	// r * (slots[.Send] + slots[.Recv]) and its receive ring after it. An entry
	// is a block number, zero for none.
	rings:         [POOL_RING_GROUPS][]u32,
	allocator:     mem.Allocator,
}

// Bytes a stream may buffer in each direction on this connection.
stream_windows :: proc(c: ^Connection) -> (send, recv: int) {
	if c == nil || !c.initialized {
		return 0, 0
	}

	return c.streams.window[.Send], c.streams.window[.Recv]
}

// Largest write the stream's send window and the pool accept now. Peer flow
// control can still refuse it.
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

		// Every retained byte counts: an acknowledged prefix is compacted
		// away as it is acknowledged (send_ack).
		assert(send_frontier_open(c, b))
		buffered = b.n
		// Room left in the block that already holds the last buffered byte.
		if buffered > 0 {
			tail = (p.block - int((b.send_base + u64(b.n)) & u64(p.block - 1))) & (p.block - 1)
		}
	}

	room := p.window[.Send] - buffered
	spare := (p.quota[.Send] - p.held[.Send]) * p.block + tail

	return max(0, min(room, spare))
}

// The default windows: CONNECTION_STREAM_BYTES each way for every record, in
// SMALL_BLOCK blocks. Allocates nothing until a stream takes a block.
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

// Call on a zeroed, uninitialized connection. Allocates nothing.
pool_setup :: proc(c: ^Connection, w: Stream_Windows, recv_max_data: u64) -> Connection_Error {
	send := w.send if w.send != 0 else CONNECTION_STREAM_BYTES
	recv := w.recv if w.recv != 0 else CONNECTION_STREAM_BYTES

	if send < 1 { return .Invalid }
	if recv < 1 { return .Invalid }
	if send > STREAM_WINDOW_MAX { return .Invalid }
	if recv > STREAM_WINDOW_MAX { return .Invalid }
	if w.send_pool < 0 { return .Invalid }
	if w.recv_pool < 0 { return .Invalid }

	if send <= CONNECTION_STREAM_BYTES && recv <= CONNECTION_STREAM_BYTES {
		if w.send_pool != 0 || w.recv_pool != 0 {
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

	p := &c.streams
	p^ = {
		block = POOL_BLOCK,
		stride = POOL_BLOCK + POOL_BLOCK / 4,
		shift = 10,
		window = { .Send = send, .Recv = recv },
		allocator = w.allocator,
	}

	p.slots = {
		.Send = (send + POOL_BLOCK - 1) / POOL_BLOCK + 1,
		.Recv = (recv + POOL_BLOCK - 1) / POOL_BLOCK + 1,
	}

	p.quota = {
		.Send = CONNECTION_STREAMS * p.slots[.Send],
		.Recv = CONNECTION_STREAMS * p.slots[.Recv],
	}

	// Unread bytes never exceed the connection receive window, and a stream
	// wastes at most two partial blocks around them.
	if bound := recv_max_data / POOL_BLOCK + 1 + 2 * CONNECTION_STREAMS;
	   bound < u64(p.quota[.Recv]) {
		p.quota[.Recv] = int(bound)
	}

	// One extra block lets a single stream hold a full window at any offset.
	if w.send_pool != 0 {
		p.quota[.Send] = min(p.quota[.Send], (w.send_pool + POOL_BLOCK - 1) / POOL_BLOCK + 1)
	}

	if w.recv_pool != 0 {
		p.quota[.Recv] = min(p.quota[.Recv], (w.recv_pool + POOL_BLOCK - 1) / POOL_BLOCK + 1)
	}

	return .None
}

pool_release :: proc(c: ^Connection) {
	pool_free(&c.streams)
	c.streams = {}
}

// Drops every stream byte and frees the pool's memory; the pool keeps its
// windows and grows again on demand. Records must be cleared too.
pool_reset :: proc(c: ^Connection) {
	pool_free(&c.streams)
}

// Frees the chunks, wiping the blocks ever handed out, and the rings.
pool_free :: proc(p: ^Stream_Pool) {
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

pool_link :: proc(block: []u8, next: u32) {
	block[0] = u8(next)
	block[1] = u8(next >> 8)
	block[2] = u8(next >> 16)
	block[3] = u8(next >> 24)
}

pool_next :: proc(block: []u8) -> u32 {
	return u32(block[0]) | u32(block[1]) << 8 | u32(block[2]) << 16 | u32(block[3]) << 24
}

pool_block :: proc(p: ^Stream_Pool, entry: u32) -> []u8 {
	assert(entry != 0)
	assert(entry <= p.fresh)

	index := int(entry - 1)
	at := (index & (POOL_CHUNK_BLOCKS - 1)) * p.stride

	return p.chunks[index >> POOL_CHUNK_SHIFT][at:at + p.stride]
}

pool_take :: proc(p: ^Stream_Pool, d: Direction) -> u32 {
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

// The first block never handed out, allocating the chunk that starts with it
// (and the chunk table, the first time). Zero when the allocator fails.
pool_grow :: proc(p: ^Stream_Pool) -> u32 {
	assert(p.free == 0)
	// With the free list empty every block handed out is held.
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

pool_give :: proc(p: ^Stream_Pool, d: Direction, entry: u32) {
	assert(p.held[d] > 0)

	block := pool_block(p, entry)
	crypto.zero_explicit(raw_data(block), len(block))
	pool_link(block, p.free)
	p.free = entry
	p.held[d] -= 1
}

pool_room :: proc(c: ^Connection, d: Direction) -> int {
	return c.streams.quota[d] - c.streams.held[d]
}

// The record's ring for d, nil while its group has none.
win_ring :: proc(c: ^Connection, b: ^Buf, d: Direction) -> []u32 {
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

// win_ring, allocating the rings of the record's group when it has none. Nil
// when the allocator fails.
win_ring_claim :: proc(c: ^Connection, b: ^Buf, d: Direction) -> []u32 {
	p := &c.streams
	group := &p.rings[buf_index(c, b) / POOL_RING_RECORDS]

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

win_base :: proc(b: ^Buf, d: Direction) -> (u64, ^int) {
	if d == .Send {
		return b.send_base, &b.send_head
	}

	return b.recv_base, &b.recv_head
}

// Ring position of block number k (offset >> shift), or -1 outside the ring.
win_slot :: proc(c: ^Connection, b: ^Buf, d: Direction, ring: []u32, k: u64) -> int {
	base, head := win_base(b, d)
	first := base >> c.streams.shift

	if k < first || k - first >= u64(len(ring)) {
		return -1
	}

	return (head^ + int(k - first)) % len(ring)
}

// The block covering off (nil when none is held), the position of off in it,
// and how many of the n bytes from off it covers.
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

// Blocks [lo, hi) still needs. Counts blocks outside the window as missing.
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

	return win_missing_walk(c, b, d, first, last)
}

// The send window's blocks, by number: [lo, hi). Writes only append and
// compaction only frees from the base, so the blocks a stream holds to send
// are the b.held[.Send] from the one its base is in.
win_send_held :: proc(c: ^Connection, b: ^Buf) -> (lo, hi: u64) {
	lo = b.send_base >> c.streams.shift

	return lo, lo + u64(b.held[.Send])
}

// win_missing, block by block: blocks first through last.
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

// Takes the blocks [lo, hi) needs, all or none. The range must be in the window.
win_reserve :: proc(c: ^Connection, b: ^Buf, d: Direction, lo, hi: u64) -> bool {
	p := &c.streams

	if hi <= lo {
		return true
	}

	if p.block == 0 || win_missing(c, b, d, lo, hi) > pool_room(c, d) {
		return false
	}

	ring := win_ring_claim(c, b, d)
	from := lo >> p.shift

	// The send blocks below the first one missing are all held.
	if d == .Send {
		_, held_hi := win_send_held(c, b)
		from = max(from, held_hi)
	}

	for k := from; k <= (hi - 1) >> p.shift; k += 1 {
		slot := win_slot(c, b, d, ring, k)

		if slot < 0 {
			return false
		}

		if ring[slot] == 0 {
			ring[slot] = pool_take(p, d)
			if ring[slot] == 0 {
				return false
			}

			b.held[d] += 1
		}
	}

	return true
}

// Returns the blocks wholly below to. The caller then moves the base to to.
win_advance :: proc(c: ^Connection, b: ^Buf, d: Direction, to: u64) {
	p := &c.streams
	ring := win_ring(c, b, d)
	base, head := win_base(b, d)

	if len(ring) == 0 || to <= base {
		return
	}

	steps := (to >> p.shift) - (base >> p.shift)

	// The ring holds blocks base through base + len(ring) - 1 only (win_slot
	// refuses any other), so a move of len(ring) blocks or more leaves every
	// held block below to: all of them go, none above to.
	if steps >= u64(len(ring)) {
		win_clear(c, b, d)
		return
	}

	for _ in 0 ..< int(steps) {
		ack_step()
		if ring[head^] != 0 {
			pool_give(p, d, ring[head^])
			ring[head^] = 0
			b.held[d] -= 1
		}

		head^ = (head^ + 1) % len(ring)
	}
}

win_clear :: proc(c: ^Connection, b: ^Buf, d: Direction) {
	ring := win_ring(c, b, d)

	for &entry in ring {
		if b.held[d] == 0 {
			break
		}

		ack_step()
		if entry != 0 {
			pool_give(&c.streams, d, entry)
			entry = 0
			b.held[d] -= 1
		}
	}

	assert(b.held[d] == 0)

	_, head := win_base(b, d)
	head^ = 0
}

// Every block under src must be held.
win_write :: proc(c: ^Connection, b: ^Buf, d: Direction, off: u64, src: []u8) {
	done := 0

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

win_bitmap :: proc(c: ^Connection, block: []u8, which: Bits) -> []u8 {
	size := c.streams.block
	at := size + int(which) * (size / 8)

	return block[at:at + size / 8]
}

// Length of the run of bits equal to value starting at off, at most limit.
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
			// Bytes without a block have no bit set.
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
			// The range's bits that are not value.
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

// How many of the n bits from off are set. Bytes without a block have none.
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

// Sets or clears n bits from off and returns how many changed. Bytes without
// a block are skipped.
win_set :: proc(
	c: ^Connection,
	b: ^Buf,
	d: Direction,
	which: Bits,
	off: u64,
	n: int,
	value: bool,
) -> int {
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

// The pieces of a bitmap of size bytes that bits [at, at + count) touch, for
// a loop that works a piece at a time: span := bit_bytes(at, count, size);
// for k, mask, width in bit_bytes_next(&span). A piece is width bytes from
// byte k: eight wherever a word from k fits in the bitmap, whatever the
// range's alignment, else one; mask is the range's bits in it. Pieces are read
// and written with bits_load and bits_store.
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

	// The common inner piece: a whole word of the range.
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

// Marks the unacknowledged bytes of [off, off+n) for retransmission.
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

// Marks the newly acknowledged bytes of [off, off+n) and returns their count.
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

					// Bytes marked for retry are rare: most words have none.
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

// Every retained stream byte, FIN and RESET_STREAM that is not acknowledged is
// sent again. For a caller that knows its earlier packets were not processed,
// such as after a Retry.
retransmit_unacknowledged :: proc(c: ^Connection) {
	if c == nil || !c.initialized {
		return
	}

	for &b in c.bufs {
		if !b.used {
			continue
		}

		win_retry(c, &b, b.send_base, b.n)
		b.fin_retry = b.fin && !b.fin_acked
		b.reset_retry = b.reset && !b.reset_acked
	}
}

// Real QUIC v1 frames. The recovery model never sees these bytes. All bounded ACK
// ranges are parsed; ACK emission uses the highest contiguous received range.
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

// The kinds of frame Parsed keeps in a fixed-size list.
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
	// The payload the frames came from, and for each list the offset in it of
	// the first frame of that kind the list had no room for (0 when the list
	// holds every one). walk_next reads the frames past a full list.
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
	// Streams named by STREAM_DATA_BLOCKED.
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
	// The ACK Delay field as received, before the peer's exponent scales it.
	ack_delay:                                     u64,
	ack_ranges:                                    [ACK_RANGES][2]u64,
	ack_n:                                         int,
	// The packets the ACK may acknowledge, those ack_held holds in
	// ack_space, when the parse is given them (ingest): ack_range_add keeps
	// the runs that hold one, and the highest. ack_below is where the
	// frame's runs, which descend, have reached in the space's order: its
	// first entry above the last run, or -1 before the frame's first.
	ack_held:                                      ^Recovery,
	ack_space:                                     int,
	ack_below:                                     int,
	// Packet numbers [ack_refuse[0], ack_refuse[1]) the peer must not
	// acknowledge (0-RTT packets it rejected, early_refused); ack_refused
	// is set when any run of the packet's ACK frames does, kept or not.
	ack_refuse:                                    [2]u64,
	ack_refused:                                   bool,
	// Without the packets held, the runs ack_range_add placed among the
	// kept ones rather than below them, at most ACK_RANGES a packet.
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
	// 0x1d carries an application error; 0x1c a transport error.
	close_application:                             bool,
	close_error:                                   u64,
	handshake_done:                                bool,
	// A DATAGRAM frame (0x30/0x31): this endpoint never advertises
	// max_datagram_frame_size, so parse_frames fails on it and the
	// connection closes with PROTOCOL_VIOLATION (RFC 9221 section 3).
	datagram:                                      bool,
	ping:                                          bool,
}

// The acknowledged runs a packet's ACK frames keep: the highest, which say
// the most about the packets in flight.
ACK_RANGES :: 65

// Adds the acknowledged run low..high to parsed.ack_ranges, which stay in
// descending order and disjoint: a run that overlaps or touches kept ones is
// merged with them, and the first is always the highest, which holds the
// frame's Largest Acknowledged.
//
// Given the packets held (Parsed.ack_held), only the runs that hold one are
// kept besides the highest: what else the peer acknowledges, packets
// already retired or never sent, changes nothing. The space holds at most
// K_MAX_PACKETS_PER_SPACE packets, each in one run at most, so with the
// highest the list never holds more than ACK_RANGES runs and no run that
// acknowledges a packet held is ever given up. Whether a run holds a packet
// is found in the space's order: a binary search for a frame's first run,
// then, as its runs descend, a galloping search down from the last
// (ack_run_held).
//
// A frame lists its runs descending with a gap between them, so each run
// after a packet's first is below every kept one: it is appended, or passed
// over when it holds no packet, without a search of the kept runs. Only a
// later ACK frame of the same packet places runs among the kept ones: a
// search, then the runs it merges and the ones that move down. The steps
// per datagram octet this takes are bounded in ack_work_per_octet_is_bounded.
//
// Without the packets held (a parse that does not take the ACK), the list
// keeps the highest runs it can: one that does not fit is given up, and
// past ACK_RANGES placements a placed run gives up the runs below it.
ack_range_add :: proc(parsed: ^Parsed, low, high: u64) {
	assert(low <= high)
	ack_step()
	// Checked before the run can be given up.
	if low < parsed.ack_refuse[1] && high >= parsed.ack_refuse[0] {
		parsed.ack_refused = true
	}

	n := parsed.ack_n
	held := parsed.ack_held != nil

	if held {
		// A new highest run that does not touch the old one: an old highest
		// that holds no packet is only there for the Largest Acknowledged.
		top := parsed.ack_ranges[0] if n > 0 else {}

		if n > 0 && low > top[1] + 1 && !ack_run_holds(parsed, top) {
			parsed.ack_ranges[0] = { low, high }
			return
		}

		if !ack_run_held(parsed, low, high) && n > 0 && high <= top[1] {
			return
		}
	}

	// Packet numbers are below 2^62, so high + 1 cannot overflow.
	if n == 0 || high + 1 < parsed.ack_ranges[n - 1][0] {
		if n < len(parsed.ack_ranges) {
			parsed.ack_ranges[n] = { low, high }
			parsed.ack_n = n + 1
		}

		assert(!held || parsed.ack_n > n, "more runs hold packets than the space holds")
		return
	}

	// The kept runs that overlap or touch the new one are adjacent: first is
	// the highest of them, found by search, last one past the lowest.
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
			// The run is below every kept one only if it touches none, which
			// the step above took.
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

// Whether the run low..high, at or below the frame's runs so far, holds a
// packet held. ack_below moves to the space's first order entry above high:
// for a frame's first run (ack_below -1) by a binary search of the order,
// at most log2(K_MAX_PACKETS_PER_SPACE) + 1 probes; for the runs after it,
// which descend, by a galloping search down from where the last left it,
// probes 1, 2, 4, ... entries down and then a binary search between the
// last two, so a run costs the logarithm of how far it moves, one probe if
// it does not.
ack_run_held :: proc(parsed: ^Parsed, low, high: u64) -> bool {
	m, space := parsed.ack_held, parsed.ack_space
	// Every entry from upper on is above high; lower, if any, is not.
	upper, lower := parsed.ack_below, -1

	if upper < 0 {
		// A frame's first run: the whole order is searched.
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

// Whether a kept run holds a packet held: a search.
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

// encode_ack writes one ACK frame for largest down to smallest. delay is the ACK
// Delay field as sent: microseconds scaled down by our ack_delay_exponent
// (ack_delay_field). ranges are further acknowledged runs below smallest, each
// { largest, smallest }, in descending order with at least one unacknowledged
// packet between neighbours (RFC 9000 section 19.3.1).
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

// A STREAM frame's header for n bytes of data, which the caller writes at the
// returned position: dst must have room for them.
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

// parse_frames validates every frame of a packet payload. A packet may carry
// any number of frames of one kind (RFC 9000 section 12.4): those past a full
// list are left in the payload for walk_next, so parsing stays free of
// allocation.
// Parses a packet's frames. Given held, the recovery model, and the space the
// packet came in, its ACK frames keep only the runs that acknowledge a
// packet held, and the highest (ack_range_add). An ACK of any number in
// refuse is noted (Parsed.ack_refused) whether its run is kept or not.
parse_frames :: proc(
	src: []u8,
	held: ^Recovery = nil,
	space := 0,
	refuse: [2]u64 = {},
) -> (
	parsed: Parsed,
	ok: bool,
) {
	parsed.payload = src
	parsed.ack_held = held
	parsed.ack_space = space
	parsed.ack_refuse = refuse
	at := 0

	for at < len(src) {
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
			// Every ACK frame of a packet counts (RFC 9000 section 12.4
			// allows any number): their ranges are merged into one list, and
			// the frame with the largest acknowledged packet lends its ACK
			// Delay, which belongs to that packet's RTT sample (RFC 9002
			// section 5.1), and its ECN counts.
			at += 1
			largest, delay, count, first: u64
			largest, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
			}

			delay, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
			}

			count, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
			}

			first, at, ok = take_varint(src, at)
			if !ok || first > largest {
				return {}, false
			}

			parsed.ack_below = -1

			ack_range_add(&parsed, largest - first, largest)
			low := largest - first

			for _ in 0 ..< count {
				gap, span: u64
				gap, at, ok = take_varint(src, at)
				if !ok || low < 2 || gap > low - 2 {
					return {}, false
				}

				hi := low - gap - 2
				span, at, ok = take_varint(src, at)
				if !ok || span > hi {
					return {}, false
				}

				low = hi - span
				ack_range_add(&parsed, low, hi)
			}

			counts: ECN_Counts
			if kind == 0x03 {
				counts.ect0, at, ok = take_varint(src, at)
				if !ok {
					return {}, false
				}

				counts.ect1, at, ok = take_varint(src, at)
				if !ok {
					return {}, false
				}

				counts.ce, at, ok = take_varint(src, at)
				if !ok {
					return {}, false
				}
			}

			if !parsed.ack || largest > parsed.ack_largest {
				parsed.ack_delay = delay
				parsed.ack_largest = largest
				parsed.ack_smallest = largest - first
			}

			// ECN counts are cumulative, so the highest of any ACK_ECN frame
			// of the packet are the newest, whichever frame acknowledges
			// furthest.
			if kind == 0x03 {
				if parsed.ack_ecn {
					counts.ect0 = max(counts.ect0, parsed.ecn_counts.ect0)
					counts.ect1 = max(counts.ect1, parsed.ecn_counts.ect1)
					counts.ce = max(counts.ce, parsed.ecn_counts.ce)
				}

				parsed.ack_ecn = true
				parsed.ecn_counts = counts
			}

			// The list keeps its highest run, so the frame that lends the
			// delay supplies it.
			assert(parsed.ack_ranges[0][1] == parsed.ack_largest)
			parsed.ack = true
		case 0x04:
			at += 1
			id, app, final: u64
			id, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
			}

			app, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
			}

			final, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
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
				return {}, false
			}

			app, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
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
				return {}, false
			}

			n, at, ok = take_varint(src, at)
			if !ok || n > u64(len(src) - at) {
				return {}, false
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
				return {}, false
			}

			if has_off {
				off, at, ok = take_varint(src, at)
				if !ok {
					return {}, false
				}
			}

			data: []u8
			if has_len {
				n, at, ok = take_varint(src, at)
				if !ok || n > u64(len(src) - at) {
					return {}, false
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
				return {}, false
			}

			// The largest of several MAX_DATA frames is the limit.
			parsed.max_data_v = max(parsed.max_data_v, value)
			parsed.max_data = true
		case 0x07:
			parsed.new_token = true
			// NEW_TOKEN is opaque and optional for subsequent connections.
			at += 1
			n: u64
			n, at, ok = take_varint(src, at)
			// An empty token is a FRAME_ENCODING_ERROR (RFC 9000 section 19.7).
			if !ok || n == 0 || n > u64(len(src) - at) {
				return {}, false
			}

			at += int(n)
			parsed.control_eliciting = true
		case 0x14, 0x16, 0x17:
			// DATA_BLOCKED and STREAMS_BLOCKED are advisory. A stream count
			// past 2^60 cannot name a stream (RFC 9000 section 19.14).
			at += 1
			value: u64
			value, at, ok = take_varint(src, at)
			if !ok || kind != 0x14 && value > u64(1) << 60 {
				return {}, false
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
				return {}, false
			}

			_, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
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
				return {}, false
			}

			prior, at, ok = take_varint(src, at)
			if !ok || prior > seq || at >= len(src) {
				return {}, false
			}

			n := int(src[at])
			at += 1
			if n == 0 || n > 20 || n + 16 > len(src) - at {
				return {}, false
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
				return {}, false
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
				return {}, false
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
				return {}, false
			}

			value, at, ok = take_varint(src, at)
			if !ok {
				return {}, false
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
				return {}, false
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
				return {}, false
			}

			parsed.close = true
			parsed.close_application = kind == 0x1d
			parsed.close_error = code
			if kind == 0x1c {
				_, at, ok = take_varint(src, at)
				if !ok {
					return {}, false
				}
			}

			n: u64
			n, at, ok = take_varint(src, at)
			if !ok || n > u64(len(src) - at) {
				return {}, false
			}

			at += int(n)
		case 0x1e:
			parsed.handshake_done = true
			at += 1
		case 0x30, 0x31:
			// RFC 9221 section 3: a DATAGRAM frame from a peer that was not
			// offered max_datagram_frame_size is a PROTOCOL_VIOLATION, not
			// the FRAME_ENCODING_ERROR of an unknown frame type.
			return { datagram = true }, false
		case:
			return {}, false
		}

		if !ok {
			return {}, false
		}
	}

	return parsed, true
}

// Parsed_Walk reads every frame of one kind of a parsed payload, those past
// the full list included: `walk: Parsed_Walk = ---`, `walk_start(&walk,
// &parsed)`, then `for f in walk_streams(&walk)`. It reads parsed in place;
// spare, left uninitialized, takes the frames past a full list.
Parsed_Walk :: struct {
	chunk: ^Parsed,
	i:     int,
	spare: Parsed,
}

walk_start :: proc(walk: ^Parsed_Walk, parsed: ^Parsed) {
	walk.chunk = parsed
	walk.i = 0
}

// Moves the walk to the frames of list past its chunk's full list.
walk_next :: proc(walk: ^Parsed_Walk, list: Parsed_List) -> bool {
	at := walk.chunk.rest[list]

	if at <= 0 || at >= len(walk.chunk.payload) {
		return false
	}

	// The suffix starts at a frame and the whole payload parsed, so it does too.
	next, ok := parse_frames(walk.chunk.payload[at:])

	if !ok {
		return false
	}

	walk.spare = next
	walk.chunk = &walk.spare
	walk.i = 0
	return true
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

encode_credit :: proc(dst: []u8, at: int, id, stream_limit, data_limit: u64) -> (int, bool) {
	p := at

	if p >= len(dst) {
		return p, false
	}

	dst[p] = 0x10
	p += 1
	ok: bool
	p, ok = put_varint(dst, p, data_limit)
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
