package quic

import "core:bytes"
import "core:crypto"
import "core:net"

CID_SLOTS :: 4
PATH_SLOTS :: 4
CID_CONTROL_SLOTS :: 16

CID_Entry :: struct {
	used, pending, in_flight, has_token, sent_once, bound: bool,
	destination:                                           net.Endpoint,
	sequence, pn:                                          u64,
	id:                                                    [CID_CAP]u8,
	n:                                                     int,
	token:                                                 [16]u8,
	reset_lease:                                           Reset_CID_Lease,
}

CID_Retirement :: struct {
	used, in_flight: bool,
	sequence, pn:    u64,
}

Path :: struct {
	used, validated, challenge_pending, activate: bool,
	endpoint:                                     net.Endpoint,
	challenge:                                    [8]u8,
	challenge_at, expires_at:                     i64,
	attempts:                                     int,
	small_challenge:                              bool,
	received, sent:                               int,
	response_pending:                             bool,
	responses:                                    [PATH_RESPONSE_SLOTS][8]u8,
	response_n:                                   int,
	latest_nonprobing:                            u64,
	has_peer_id, owns_peer_id:                    bool,
	peer_sequence:                                u64,
}

Migration :: struct {
	enabled, peer_disables, peer_blocked, peer_override: bool,
	retired_peer:                                        Retired_Peer_Ids,
	declined_preferred:                                  Declined_Preferred_Id,
	reset_secrets:                                       ^Reset_Secrets,
	paths:                                               [PATH_SLOTS]Path,
	active, receiving, output:                           int,
	local, peer:                                         [CID_SLOTS]CID_Entry,
	retire:                                              [CID_CONTROL_SLOTS]CID_Retirement,
	local_next, peer_prior, peer_limit:                  u64,
	peer_sequence:                                       u64,
	latest_nonprobing:                                   u64,
	have_nonprobing:                                     bool,
}

// Enable only after peer transport parameters have been authenticated. Arrays
// and reset tokens remain connection-owned. Zero-length local CIDs use the
// admitted endpoint tuple; nonzero local IDs still support peer rebinding.
migration_enable :: proc(
	c: ^Connection,
	peer: net.Endpoint,
	peer_cid_limit: u64 = 2,
	peer_disables_migration: bool = false,
	initial_reset_token: []u8 = nil,
	peer_reset_token: []u8 = nil,
	reset_secrets: ^Reset_Secrets = nil,
) -> Connection_Error {
	if e := usable(c); e != .None {
		return e
	}

	if c.migration.enabled { return .Invalid }
	if peer.address == nil { return .Invalid }
	if peer_cid_limit < 2 { return .Invalid }
	if (len(initial_reset_token) != 0 && len(initial_reset_token) != 16) { return .Invalid }
	if (len(peer_reset_token) != 0 && len(peer_reset_token) != 16) { return .Invalid }
	if c.local_cid_len == 0 && len(initial_reset_token) > 0 { return .Invalid }
	if c.peer_cid_len == 0 && len(peer_reset_token) > 0 { return .Invalid }

	m := &c.migration
	m.reset_secrets = reset_secrets
	m.enabled = true
	m.peer_disables = peer_disables_migration || c.peer_cid_len == 0 || c.local_cid_len == 0
	m.peer_limit = min(peer_cid_limit, u64(CID_SLOTS))
	m.local_next = 1
	m.local[0] = CID_Entry {
		used      = true,
		sent_once = true,
		n         = c.local_cid_len,
		id        = c.local_cid,
	}

	m.peer[0] = CID_Entry {
		used        = true,
		bound       = true,
		destination = peer,
		n           = c.peer_cid_len,
		id          = c.peer_cid,
	}

	if len(initial_reset_token) == 16 {
		copy(m.local[0].token[:], initial_reset_token)
		m.local[0].has_token = true
	}

	if len(peer_reset_token) == 16 {
		copy(m.peer[0].token[:], peer_reset_token)
		m.peer[0].has_token = true
	}

	if reset_secrets != nil && c.local_cid_len > 0 {
		lease, e := reset_cid_acquire(reset_secrets, c.local_cid[:c.local_cid_len], reset_now())

		if e != .None {
			return .Invalid
		}

		m.local[0].reset_lease = lease
		m.local[0].token = lease.token
		m.local[0].has_token = true
	}

	m.paths[0] = Path {
		has_peer_id = true,
		used        = true,
		validated   = true,
		endpoint    = peer,
	}

	c.model.has_path = true
	c.model.path = 1
	c.model.address_validated = true
	if e := replenish_ids(c); e != .None {
		return e
	}

	if e := early_flush_control(c); e != .None {
		fail(c, "early control")
		return e
	}

	return .None
}

accepts_destination_id :: proc(c: ^Connection, id: []u8) -> bool {
	if c == nil {
		return false
	}

	if !c.migration.enabled {
		return cid_equal(c.local_cid[:c.local_cid_len], id)
	}

	for &entry in c.migration.local {
		if entry.used && cid_equal(entry.id[:entry.n], id) {
			return true
		}
	}

	return false
}

// The stateless reset tokens a reset may carry: those of the peer connection
// IDs in use as a destination, on the active path or on a path being probed.
// RFC 9000 section 10.3.1 forbids checking the token of an ID not yet used or
// already retired. An ID is in use from the moment it is bound to a path until
// it is retired, which clears its entry.
peer_reset_tokens :: proc(c: ^Connection, dst: [][16]u8) -> int {
	if c == nil {
		return 0
	}

	n := 0

	for &entry in c.migration.peer {
		if entry.used && entry.bound && entry.has_token {
			if n == len(dst) {
				break
			}

			dst[n] = entry.token
			n += 1
		}
	}

	return n
}

replenish_ids :: proc(c: ^Connection) -> Connection_Error {
	if c.local_cid_len == 0 {
		return .None
	}

	m := &c.migration
	count := 0

	for &entry in m.local {
		if entry.used {
			count += 1
		}
	}

	for &entry in m.local {
		if count >= int(m.peer_limit) {
			break
		}

		if entry.used {
			continue
		}

		if m.local_next >= u64(1) << 62 {
			return .Capacity
		}

		entry = CID_Entry {
			used      = true,
			pending   = true,
			sequence  = m.local_next,
			n         = c.local_cid_len,
			has_token = true,
		}

		if m.reset_secrets != nil {
			lease, e := reset_cid_issue(
				m.reset_secrets,
				entry.id[:entry.n],
				reset_now(),
				c.cid_shard,
			)

			if e != .None {
				entry = {}
				return .Capacity
			}

			entry.reset_lease = lease
			entry.token = lease.token
		} else {
			crypto.rand_bytes(entry.id[:entry.n])
			cid_mark(entry.id[:entry.n], c.cid_shard)
			crypto.rand_bytes(entry.token[:])
		}

		m.local_next += 1
		count += 1
	}

	return .None
}

queue_retirement :: proc(c: ^Connection, sequence: u64) -> Connection_Error {
	for &entry in c.migration.retire {
		if entry.used && entry.sequence == sequence {
			return .None
		}
	}

	for &entry in c.migration.retire {
		if !entry.used {
			entry = CID_Retirement {
				used     = true,
				sequence = sequence,
			}

			return .None
		}
	}

	return .Capacity
}

select_peer_id :: proc(c: ^Connection, sequence: u64) -> bool {
	for &entry in c.migration.peer {
		if entry.used && entry.sequence == sequence {
			c.peer_cid = entry.id
			c.peer_cid_len = entry.n
			c.model.peer_cid = entry.id
			c.model.peer_cid_len = entry.n
			c.migration.peer_sequence = sequence
			c.migration.peer_blocked = false
			return true
		}
	}

	return false
}

// Rotate the destination CID without losing packet number or retained streams.
rotate_peer_id :: proc(c: ^Connection) -> Connection_Error {
	if e := usable(c); e != .None {
		return e
	}

	m := &c.migration

	if !m.enabled {
		return .Invalid
	}

	index := unused_peer_id(c)

	if index < 0 {
		return .Not_Ready
	}

	old := m.peer_sequence
	sequence := m.peer[index].sequence

	if e := retire_peer_id(c, old); e != .None {
		return e
	}

	bind_peer_id(c, index, m.paths[m.active].endpoint)
	if !select_peer_id(c, sequence) {
		return .Invalid
	}

	path := &m.paths[m.active]
	path.has_peer_id = true
	path.peer_sequence = sequence
	return .None
}

apply_ids :: proc(c: ^Connection, p: ^Parsed, destination_id: []u8) -> Connection_Error {
	m := &c.migration

	if !m.enabled {
		return .None
	}

	if p.new_id_n > 0 && c.peer_cid_len == 0 || p.retire_id_n > 0 && c.local_cid_len == 0 {
		return .Protocol
	}

	new_ids_walk: Parsed_Walk = ---
	walk_start(&new_ids_walk, p)

	for frame in walk_new_ids(&new_ids_walk) {
		f := frame
		declined := &m.declined_preferred

		if f.sequence == 1 &&
		   declined.used &&
		   (
			string(f.id) != string(declined.id[:declined.n]) ||
				!bytes.equal(f.token[:], declined.token[:])
		) {
			return .Protocol
		}

		if f.retire_prior_to > f.sequence {
			return .Protocol
		}

		// Conflicting reuse of either a sequence, a CID, or a token is a protocol error.
		found := false

		for &entry in m.peer {
			if !entry.used {
				continue
			}

			same := entry.sequence == f.sequence

			if same {
				if !cid_equal(entry.id[:entry.n], f.id) { return .Protocol }
				if !bytes.equal(entry.token[:], f.token[:]) { return .Protocol }

				found = true
			}

			if !same &&
			   (
				cid_equal(entry.id[:entry.n], f.id) ||
					entry.has_token && bytes.equal(entry.token[:], f.token[:])
			) {
				return .Protocol
			}
		}

		m.peer_prior = max(m.peer_prior, f.retire_prior_to)
		retired_peer_advance(&m.retired_peer, m.peer_prior)
		for &entry in m.peer {
			if entry.used && entry.sequence < m.peer_prior {
				if e := queue_retirement(c, entry.sequence); e != .None {
					// Retirements owed past the CID_CONTROL_SLOTS this
					// endpoint tracks, at least twice the limit it
					// advertises, are CONNECTION_ID_LIMIT_ERROR (RFC 9000
					// section 5.1.2), not a protocol violation.
					c.reason = "connection id limit"
					return .Protocol
				}

				withdraw_peer_binding(c, entry.sequence)
				entry = {}
			}
		}

		if f.sequence < m.peer_prior || peer_was_retired(c, f.sequence) {
			if e := queue_retirement(c, f.sequence); e != .None {
				c.reason = "connection id limit"
				return .Protocol
			}

			continue
		}

		if !found {
			index := -1

			for entry, j in m.peer {
				if !entry.used {
					index = j
					break
				}
			}

			if index < 0 {
				c.reason = "connection id limit"
				return .Protocol
			}

			entry := &m.peer[index]
			entry^ = CID_Entry {
				used      = true,
				sequence  = f.sequence,
				n         = len(f.id),
				token     = f.token,
				has_token = true,
			}

			copy(entry.id[:], f.id)
		}
	}

	ensure_current_peer_id(c)
	retire_ids_walk: Parsed_Walk = ---
	walk_start(&retire_ids_walk, p)

	for seq in walk_retire_ids(&retire_ids_walk) {
		if seq >= m.local_next {
			return .Protocol
		}

		for &entry in m.local {
			if entry.used && entry.sequence == seq {
				if !entry.sent_once {
					return .Protocol
				}

				if cid_equal(entry.id[:entry.n], destination_id) {
					return .Protocol
				}

				migration_release_local(c, &entry)
				entry = {}
				break
			}
		}
	}

	return replenish_ids(c)
}

packet_active :: proc(c: ^Connection, pn: u64) -> bool {
	for packet in c.model.packets[2] {
		if packet.active && packet.number == pn {
			return true
		}
	}

	return false
}

// Whether an ACK frame acknowledges packet pn: a binary search of its
// ranges, which are descending and disjoint (ack_range_add), for the first
// whose smallest is at most pn.
acked_number :: proc(p: Parsed, pn: u64) -> bool {
	lo, hi := 0, p.ack_n

	for lo < hi {
		ack_step()
		mid := lo + (hi - lo) / 2

		if p.ack_ranges[mid][0] > pn {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	acked := lo < p.ack_n && pn <= p.ack_ranges[lo][1]
	when ODIN_TEST {
		assert(acked == acked_number_by_scan(p, pn), "the search missed a range")
	}

	return acked
}

when ODIN_TEST {
	// acked_number by the scan of every range that the search replaced.
	acked_number_by_scan :: proc(p: Parsed, pn: u64) -> bool {
		for i in 0 ..< p.ack_n {
			r := p.ack_ranges[i]
			assert(r[0] <= r[1])
			assert(i == 0 || r[1] < p.ack_ranges[i - 1][0], "ranges out of order")
			if pn >= r[0] && pn <= r[1] {
				return true
			}
		}

		return false
	}
}

migration_ack :: proc(c: ^Connection, p: Parsed) {
	if !c.migration.enabled {
		return
	}

	for &entry in c.migration.local {
		if entry.used && entry.in_flight && acked_number(p, entry.pn) {
			entry.in_flight = false
			entry.pending = false
		}
	}

	for &entry in c.migration.retire {
		if entry.used && entry.in_flight && acked_number(p, entry.pn) {
			entry = {}
		}
	}
}

migration_control :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, Connection_Error, bool) {
	if !c.migration.enabled {
		return 0, .None, false
	}

	frame: [96]u8
	for &entry in c.migration.local {
		if !entry.used || !entry.pending || entry.in_flight && packet_active(c, entry.pn) {
			continue
		}

		at := 1
		frame[0] = 0x18
		ok: bool
		at, ok = put_varint(frame[:], at, entry.sequence)
		if !ok {
			return 0, .Capacity, true
		}

		at, ok = put_varint(frame[:], at, 0)
		if !ok {
			return 0, .Capacity, true
		}

		frame[at] = u8(entry.n)
		at += 1
		copy(frame[at:], entry.id[:entry.n])
		at += entry.n
		copy(frame[at:], entry.token[:])
		at += 16
		pn := c.model.spaces[2].next_send
		n, e := seal_and_emit(
			c,
			now,
			dst,
			Recovery_Emit {
				space = .Application,
				ping = true,
				probe = c.force_probe,
				urgent = true,
			},
			frame[:at],
			0,
		)
		if e == .None && n > 0 {
			entry.in_flight = true
			entry.pn = pn
			entry.sent_once = true
			c.force_probe = false
		}

		return n, e, true
	}

	for &entry in c.migration.retire {
		if !entry.used || entry.in_flight && packet_active(c, entry.pn) {
			continue
		}

		frame[0] = 0x19
		at, ok := put_varint(frame[:], 1, entry.sequence)

		if !ok {
			return 0, .Capacity, true
		}

		pn := c.model.spaces[2].next_send
		n, e := seal_and_emit(
			c,
			now,
			dst,
			Recovery_Emit {
				space = .Application,
				ping = true,
				probe = c.force_probe,
				urgent = true,
			},
			frame[:at],
			0,
		)
		if e == .None && n > 0 {
			entry.in_flight = true
			entry.pn = pn
			c.force_probe = false
		}

		return n, e, true
	}

	return 0, .None, false
}

path_index :: proc(c: ^Connection, peer: net.Endpoint) -> int {
	for path, i in c.migration.paths {
		if path.used && path.endpoint == peer {
			return i
		}
	}

	return -1
}

candidate_slot :: proc(c: ^Connection) -> int {
	m := &c.migration

	for path, i in m.paths {
		if !path.used {
			return i
		}
	}

	oldest := -1

	for path, i in m.paths {
		if i == m.active { continue }
		if !path.validated { continue }
		if path.challenge_pending { continue }
		if path.response_pending { continue }
		if path.owns_peer_id { continue }

		if oldest < 0 || path.latest_nonprobing < m.paths[oldest].latest_nonprobing {
			oldest = i
		}
	}

	return oldest
}

// Called by the real UDP owner. A free candidate slot is reserved provisionally;
// authentication must succeed before any bytes or validation state are changed.
ingest_from :: proc(
	c: ^Connection,
	now: i64,
	from: net.Endpoint,
	datagram: []u8,
) -> Connection_Error {
	if idle_tick(c, now) {
		return .Closed
	}

	if c == nil || !c.migration.enabled || from.address == nil {
		return .Invalid
	}

	if c.local_cid_len == 0 && from != c.migration.paths[c.migration.active].endpoint {
		return .Discarded
	}

	index := path_index(c, from)
	fresh := index < 0

	if fresh {
		index = candidate_slot(c)
		if index < 0 {
			return .Discarded
		}
	}

	old := c.migration.paths[index]

	if fresh {
		c.migration.paths[index] = Path {
			endpoint = from,
		}
	}

	c.migration.receiving = index
	e := ingest(c, now, u32(index + 1), datagram)

	if fresh && !c.migration.paths[index].used {
		c.migration.paths[index] = old
	}

	return e
}

migrate :: proc(c: ^Connection, now: i64, peer: net.Endpoint) -> Connection_Error {
	if e := usable(c); e != .None {
		return e
	}

	m := &c.migration

	if c.role == .Client && !c.seen_done {
		return .Not_Ready
	}

	if !m.enabled || m.peer_disables || now < 0 || peer.address == nil {
		return .Invalid
	}

	index := path_index(c, peer)

	if index < 0 {
		index = candidate_slot(c)
	}

	if index < 0 {
		return .Capacity
	}

	fresh_id := unused_peer_id(c)

	if fresh_id < 0 {
		return .Not_Ready
	}

	if index != m.active {
		prior := m.paths[index]

		if prior.owns_peer_id && prior.has_peer_id {
			if e := retire_peer_id(c, prior.peer_sequence); e != .None {
				return e
			}
		}
	}

	sequence := m.peer[fresh_id].sequence

	if index == m.active {
		if e := retire_peer_id(c, m.peer_sequence); e != .None {
			return e
		}
	}

	bind_peer_id(c, fresh_id, peer)
	if index == m.active {
		if !select_peer_id(c, sequence) {
			return .Invalid
		}
	}

	path := &m.paths[index]
	// A local socket rebind can retain the remote endpoint. Validation still runs
	// on that socket, while the peer sees a new source and validates its new path.
	if !path.used || path.endpoint != peer {
		path^ = Path {
			used     = true,
			endpoint = peer,
		}
	}

	path.has_peer_id = true
	path.owns_peer_id = true
	path.peer_sequence = sequence
	crypto.rand_bytes(path.challenge[:])
	path.challenge_pending = true
	path.challenge_at = now
	path.attempts = 0
	path.expires_at = now + max(1000 * MICROS, c.model.smoothed_rtt * 9)
	path.activate = true
	return .None
}

migration_receive :: proc(
	c: ^Connection,
	now: i64,
	path_id: u32,
	level: Encryption_Level,
	pn: u64,
	p: ^Parsed,
	destination_id: []u8,
) -> Connection_Error {
	m := &c.migration

	if !m.enabled {
		return .None
	}

	if level != .One_RTT {
		if int(path_id) != m.active + 1 {
			return .Discarded
		}

		return .None
	}

	index := int(path_id) - 1

	if index < 0 || index >= len(m.paths) {
		return .Discarded
	}

	path := &m.paths[index]

	if e := apply_ids(c, p, destination_id); e != .None {
		// More connection IDs than active_connection_id_limit allows is
		// CONNECTION_ID_LIMIT_ERROR (RFC 9000 section 5.1.1).
		if c.reason == "connection id limit" {
			fail(c, "connection id limit", 0x9)
		} else {
			fail(c, "connection id lifecycle")
		}

		return e
	}

	nonprobing :=
		p.stream ||
		p.ack ||
		p.ping ||
		p.crypto ||
		p.close ||
		p.handshake_done ||
		p.reset ||
		p.stop ||
		p.max_data ||
		p.max_stream_data ||
		p.max_streams_bidi ||
		p.max_streams_uni ||
		p.retire_id_n > 0
	if !path.used {
		path.used = true
		crypto.rand_bytes(path.challenge[:])
		path.challenge_pending = true
		path.challenge_at = now
		path.attempts = 0
		path.expires_at = now + max(1000 * MICROS, c.model.smoothed_rtt * 9)
	}

	if nonprobing && (!m.have_nonprobing || pn > m.latest_nonprobing) {
		m.latest_nonprobing = pn
		m.have_nonprobing = true
		path.latest_nonprobing = pn
		if index != m.active {
			path.activate = true
			if path.validated {
				promote_path(c, index, now)
			}
		}
	}

	paths_walk: Parsed_Walk = ---
	walk_start(&paths_walk, p)

	for frame in walk_paths(&paths_walk) {
		f := frame

		if !f.response {
			if path_response_push(&path.responses, &path.response_n, f.token) {
				path.response_pending = true
			}

			continue
		}

		// RFC9000 8.2.3: the response may arrive on any path. Only the
		// origin of an actually sent, unexpired challenge gains validation.
		for &origin, origin_index in m.paths {
			if !origin.used { continue }
			if !origin.challenge_pending { continue }
			if origin.attempts == 0 { continue }
			if origin.expires_at > 0 && now >= origin.expires_at { continue }

			if crypto.compare_constant_time(f.token[:], origin.challenge[:]) != 1 {
				continue
			}

			origin.validated = true
			origin.challenge_pending = false
			if origin.small_challenge {
				crypto.rand_bytes(origin.challenge[:])
				origin.challenge_pending = true
				origin.challenge_at = now
				origin.attempts = 0
				origin.small_challenge = false
				origin.expires_at = now + max(1000 * MICROS, c.model.smoothed_rtt * 9)
			} else if origin.activate {
				promote_path(c, origin_index, now)
			}

			break
		}
	}

	return .None
}

promote_path :: proc(c: ^Connection, index: int, now: i64) {
	m := &c.migration

	if index == m.active {
		return
	}

	old_sequence := m.peer_sequence
	old := m.paths[m.active].endpoint
	next := m.paths[index].endpoint
	m.paths[m.active].received = c.model.path_received
	m.paths[m.active].sent = c.model.path_sent
	m.active = index
	c.model.path = u32(index + 1)
	c.model.address_validated = true
	c.model.bytes_in_flight = 0
	for packet in c.model.packets[2] {
		if packet.active && packet.in_flight && packet.path == c.model.path {
			c.model.bytes_in_flight += packet.sent_bytes
		}
	}

	c.model.path_received = m.paths[index].received
	c.model.path_sent = m.paths[index].sent
	// A port-only NAT rebind can retain congestion/RTT estimates. A different
	// network starts fresh; old in-flight packets remain retained for recovery.
	if old.address != next.address {
		pmtu_reset(c)
		recovery_migrate_path(&c.model, now)
	}

	ecn_reset_path(&c.ecn.sender)
	c.ecn.started = now
	// Local initiation reserved an unused CID before its first probe. Preserve
	// that origin's CID when a cross-path response confirms it. Peer rebinding
	// may keep the current CID (RFC9000 9.5); rotate when fresh credit exists.
	path := &m.paths[index]

	if path.owns_peer_id && path.has_peer_id {
		if select_peer_id(c, path.peer_sequence) && old_sequence != path.peer_sequence {
			_ = retire_peer_id(c, old_sequence)
		}

	} else {
		_ = rotate_peer_id(c)
	}
}

pump_to :: proc(c: ^Connection, now: i64, dst: []u8) -> (int, net.Endpoint, Connection_Error) {
	if idle_tick(c, now) {
		return 0, {}, .Closed
	}

	if c == nil || !c.migration.enabled {
		return 0, {}, .Invalid
	}

	m := &c.migration

	if c.phase == .Draining {
		n, _ := closing_resend(c, now, dst)

		return n, m.paths[m.active].endpoint, .None
	}

	if c.phase == .Failed && (c.fail_close_pending || c.closing_due) {
		n, e := pump(c, now, dst)

		return n, m.paths[m.active].endpoint, e
	}

	if e := usable(c); e != .None {
		return 0, m.paths[m.active].endpoint, e
	}

	for &path, i in m.paths {
		if !path.used {
			continue
		}

		if i != m.active &&
		   path.challenge_pending &&
		   path.expires_at > 0 &&
		   now >= path.expires_at {
			if path.owns_peer_id && path.has_peer_id && path.peer_sequence != m.peer_sequence {
				if e := retire_peer_id(c, path.peer_sequence); e != .None {
					return 0, path.endpoint, e
				}
			}

			path = {}
			continue
		}

		response := path.response_pending
		challenge := path.challenge_pending && now >= path.challenge_at

		if challenge && path.attempts >= 3 {
			if i != m.active &&
			   path.owns_peer_id &&
			   path.has_peer_id &&
			   path.peer_sequence != m.peer_sequence {
				if e := retire_peer_id(c, path.peer_sequence); e != .None {
					return 0, path.endpoint, e
				}
			}

			path.challenge_pending = false
			if i != m.active {
				path = {}
			}

			continue
		}

		if !response && !challenge {
			continue
		}

		// Validation datagrams are padded to the minimum QUIC path size. Until the
		// server validates a candidate, its independent budget is at most 3x input.
		budget := 1200

		if c.role == .Server && !path.validated {
			budget = min(1200, max(0, path.received * 3 - path.sent))
			if budget < 64 {
				continue
			}
		}

		peer_index := -1

		if path.owns_peer_id {
			if path.has_peer_id {
				peer_index = peer_id_index(c, path.peer_sequence)
			}

			if peer_index < 0 {
				peer_index = unused_peer_id(c)
				if peer_index < 0 {
					return 0, path.endpoint, .Not_Ready
				}

				bind_peer_id(c, peer_index, path.endpoint)
				path.has_peer_id = true
				path.peer_sequence = m.peer[peer_index].sequence
			}
		}

		saved_override := m.peer_override

		if peer_index >= 0 {
			m.peer_override = true
		}

		saved_cid := c.peer_cid
		saved_n := c.peer_cid_len
		saved_model_cid := c.model.peer_cid
		saved_model_n := c.model.peer_cid_len

		if peer_index >= 0 {
			entry := m.peer[peer_index]
			c.peer_cid = entry.id
			c.peer_cid_len = entry.n
			c.model.peer_cid = entry.id
			c.model.peer_cid_len = entry.n
		}

		old_path := c.model.path
		old_validated := c.model.address_validated
		old_recv := c.model.path_received
		old_sent := c.model.path_sent
		old_flight := c.model.bytes_in_flight
		c.model.bytes_in_flight = 0
		for packet in c.model.packets[2] {
			if packet.active &&
			   packet.in_flight &&
			   packet.path == u32(i + 1) &&
			   packet.path_epoch == c.model.path_epoch {
				c.model.bytes_in_flight += packet.sent_bytes
			}
		}

		c.model.path = u32(i + 1)
		c.model.address_validated = path.validated
		c.model.path_received = path.received
		c.model.path_sent = path.sent
		frame: [1200]u8
		frame[0] = 0x1a
		token := path.challenge

		if response {
			frame[0] = 0x1b
			token = path.responses[0]
		}

		copy(frame[1:9], token[:])
		size := c.max_datagram
		c.max_datagram = budget
		full := c.full_size
		c.full_size = true
		sent_before := c.model.path_sent
		c.model.off_network = path.endpoint.address != m.paths[m.active].endpoint.address
		n, e := seal_and_emit(
			c,
			now,
			dst,
			Recovery_Emit {
				space = .Application,
				ping = true,
				probe = c.force_probe,
				urgent = true,
			},
			frame[:9],
			0,
		)
		if e == .None && n > 0 {
			c.force_probe = false
		}

		c.model.off_network = false
		m.peer_override = saved_override
		c.peer_cid = saved_cid
		c.peer_cid_len = saved_n
		c.model.peer_cid = saved_model_cid
		c.model.peer_cid_len = saved_model_n
		c.max_datagram = size
		c.full_size = full
		path.sent = c.model.path_sent
		c.model.path = old_path
		c.model.address_validated = old_validated
		c.model.path_received = old_recv
		c.model.path_sent = old_sent
		if i != m.active {
			c.model.bytes_in_flight = old_flight
		} else {
			c.model.path_sent = old_sent + max(0, path.sent - sent_before)
		}

		if e == .None && n > 0 {
			if response {
				_, popped := path_response_pop(&path.responses, &path.response_n)
				assert(popped)
				path.response_pending = path.response_n > 0
			} else {
				path.small_challenge = n < 1200
				path.attempts += 1
				path.challenge_at = now + max(100 * MICROS, c.model.smoothed_rtt * 3)
			}
		}

		return n, path.endpoint, e
	}

	n, e := pump(c, now, dst)
	m.output = m.active
	return n, m.paths[m.active].endpoint, e
}

// Current validated remote endpoint; timer-generated output uses this path.
active_endpoint :: proc(c: ^Connection) -> net.Endpoint {
	if c == nil || !c.migration.enabled {
		return {}
	}

	return c.migration.paths[c.migration.active].endpoint
}

Retired_Peer_Ids :: struct {
	base:   u64,
	values: [CID_CONTROL_SLOTS]u64,
	n:      int,
}

Declined_Preferred_Id :: struct {
	used:  bool,
	id:    [CID_CAP]u8,
	n:     int,
	token: [16]u8,
}

peer_was_retired :: proc(c: ^Connection, sequence: u64) -> bool {
	if sequence < c.migration.retired_peer.base {
		return true
	}

	for i in 0 ..< c.migration.retired_peer.n {
		if c.migration.retired_peer.values[i] == sequence {
			return true
		}
	}

	return false
}

retired_peer_advance :: proc(r: ^Retired_Peer_Ids, base: u64) {
	r.base = max(r.base, base)
	at := 0

	for at < r.n {
		value := r.values[at]

		if value > r.base {
			at += 1
			continue
		}

		if value == r.base {
			r.base += 1
		}

		r.n -= 1
		r.values[at] = r.values[r.n]
		r.values[r.n] = 0
		at = 0
	}
}

retired_peer_record :: proc(r: ^Retired_Peer_Ids, sequence: u64) -> Connection_Error {
	if sequence < r.base {
		return .None
	}

	for i in 0 ..< r.n {
		if r.values[i] == sequence {
			return .None
		}
	}

	if sequence == r.base {
		retired_peer_advance(r, r.base + 1)
		return .None
	}

	if r.n == len(r.values) {
		return .Capacity
	}

	r.values[r.n] = sequence
	r.n += 1
	return .None
}

peer_id_index :: proc(c: ^Connection, sequence: u64) -> int {
	for entry, i in c.migration.peer {
		if entry.used && entry.sequence == sequence {
			return i
		}
	}

	return -1
}

unused_peer_id :: proc(c: ^Connection) -> int {
	for entry, i in c.migration.peer {
		if entry.used && !entry.bound {
			return i
		}
	}

	return -1
}

bind_peer_id :: proc(c: ^Connection, index: int, endpoint: net.Endpoint) {
	entry := &c.migration.peer[index]
	entry.bound = true
	entry.destination = endpoint
}

retire_peer_id :: proc(c: ^Connection, sequence: u64) -> Connection_Error {
	next := c.migration.retired_peer

	if e := retired_peer_record(&next, sequence); e != .None {
		return e
	}

	if e := queue_retirement(c, sequence); e != .None {
		return e
	}

	c.migration.retired_peer = next
	index := peer_id_index(c, sequence)

	if index >= 0 {
		c.migration.peer[index] = {}
	}

	for &path in c.migration.paths {
		if path.has_peer_id && path.peer_sequence == sequence {
			path.has_peer_id = false
			path.owns_peer_id = false
		}
	}

	return .None
}

withdraw_peer_binding :: proc(c: ^Connection, sequence: u64) {
	if c.migration.peer_sequence == sequence {
		c.migration.peer_blocked = true
	}

	for &path in c.migration.paths {
		if path.has_peer_id && path.peer_sequence == sequence {
			path.has_peer_id = false
		}
	}
}

ensure_current_peer_id :: proc(c: ^Connection) {
	m := &c.migration

	if peer_id_index(c, m.peer_sequence) >= 0 {
		return
	}

	index := unused_peer_id(c)

	if index < 0 {
		m.peer_blocked = true
		return
	}

	bind_peer_id(c, index, m.paths[m.active].endpoint)
	_ = select_peer_id(c, m.peer[index].sequence)
	active := &m.paths[m.active]
	active.has_peer_id = true
	active.peer_sequence = m.peer_sequence
}

// Decline only the optional address migration. The authenticated sequence1 CID
// is still an issued CID and must be retired, including after duplicate offers.
decline_preferred_address :: proc(c: ^Connection, id, token: []u8) -> Connection_Error {
	if e := usable(c); e != .None {
		return e
	}

	if !c.migration.enabled { return .Invalid }
	if c.role != .Client { return .Invalid }
	if len(id) < 1 { return .Invalid }
	if len(id) > CID_CAP { return .Invalid }
	if len(token) != 16 { return .Invalid }
	if c.peer_cid_len == 0 { return .Invalid }

	m := &c.migration
	declined := &m.declined_preferred

	if declined.used {
		if string(id) != string(declined.id[:declined.n]) { return .Protocol }
		if string(token) != string(declined.token[:]) { return .Protocol }

		return queue_retirement(c, 1)
	}

	if m.peer_sequence == 1 {
		return .Protocol
	}

	for path in m.paths {
		if path.used && path.has_peer_id && path.peer_sequence == 1 {
			return .Protocol
		}
	}

	p := Parsed {
		new_id_n = 1,
	}

	p.new_ids[0] = {
		sequence = 1,
		id       = id,
	}

	copy(p.new_ids[0].token[:], token)
	if e := apply_ids(c, &p, c.local_cid[:c.local_cid_len]); e != .None {
		return e
	}

	if e := retire_peer_id(c, 1); e != .None {
		return e
	}

	declined.used = true
	declined.n = copy(declined.id[:], id)
	copy(declined.token[:], token)
	return .None
}
