// A QUIC listener is the UDP socket and the connection-id table. It admits,
// demuxes, challenges with Retry, answers an unknown version, and sends a
// stateless reset. HTTP sits above it: the hooks allocate a connection,
// prepare its handshake, and read what the listener demuxed. The listener
// does not import that layer.
//
// A connection shares the listener's socket (have_socket stays false on the
// connection). Do not free a ^Server_Conn: it is the first field of whatever
// the accept hook allocated, and the evict hook frees that allocation.

package quic

import "core:crypto"
import async "shared:async/runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:time"

// Source connection ids this listener matches are 16 bytes, the length
// HTTP/3 gives every live connection. Short headers are decoded with it.
SERVER_CID_LEN :: 16
LISTENER_CONNECTIONS :: 32
LISTENER_CID_SLOTS :: 1024

// Listeners that share a port, one per worker (Listener.shards), mark every
// connection id they issue with the issuer's index at this byte, after the
// two bytes of a reset secret's key id (reset_cid_random).
LISTENER_SHARD_BYTE :: 2
// Datagrams handed over from the other listeners of a port that a listener
// holds for its next turns (listener_deliver); more are dropped, as a full
// socket drops them.
LISTENER_INBOX :: 16

#assert(LISTENER_SHARD_BYTE < SERVER_CID_LEN)

Listener_Datagram :: struct {
	bytes:    [CONNECTION_MAX_RECEIVE]u8,
	n:        int,
	from:     net.Endpoint,
	metadata: net.UDP_Metadata,
}

// The datagrams other listeners handed over: a ring, written from their
// threads under mutex. count is read without it first.
Listener_Inbox :: struct {
	mutex: sync.Mutex,
	slots: [LISTENER_INBOX]Listener_Datagram,
	head:  int,
	count: int,
}

Listener_CID_Slot :: struct {
	occupied:   bool,
	length:     u8,
	id:         [20]u8,
	peer_index: u16,
}

// Datagrams one turn reads before it services senders and yields.
LISTENER_RECEIVE_STEPS :: 32
// How long a handshake with a proven address must have been quiet before a
// full table gives it up for a newcomer.
LISTENER_EVICT_QUIET :: time.Second
// Retry tokens of a listener without its own store live this many seconds.
LISTENER_RETRY_MAX_AGE :: i64(10)

// What a Retry exchange decided before a connection was allocated.
Retry_Admission :: struct {
	validated: bool,
	claims:    Retry_Claims,
	// The Initial carried a token of this store that authenticated but had
	// expired: it was answered with CONNECTION_CLOSE(INVALID_TOKEN) and must
	// not be admitted as tokenless.
	refused:   bool,
}

// One accepted QUIC connection, as the listener's table holds it. The owner
// embeds this as its first field and sets user to that allocation.
Server_Conn :: struct {
	user:                                           rawptr,
	transport:                                      Connection,
	adopted, dead, have_peer, complete, validated: bool,
	early_started, early_confirmed:                bool,
	have_handshake, have_socket, ecn_capable:      bool,
	handshake_held:                                bool,
	peer, incoming_peer:                           net.Endpoint,
	incoming_metadata:                             net.UDP_Metadata,
	scid:                                          [SERVER_CID_LEN]u8,
	odcid:                                         [20]u8,
	odcid_len:                                     int,
	cid_slot:                                      [2]u16,
	cid_scid:                                      [20]u8,
	cid_scid_len:                                  u8,
	cid_odcid:                                     [20]u8,
	cid_odcid_len:                                 u8,
	retry:                                         Retry_Admission,
	admitted_at:                                   time.Time,
	request_quiet_at:                              i64,
	bytes_in:                                      int,
	socket:                                        net.UDP_Socket,
	serial:                                        u64,
	// Its slot in Listener.peers, set before hooks.bound.
	index:                                         int,
}

// HTTP (or any other user of the connection) fills these before stepping.
// A nil proc is skipped. accept returns nil when it could not prepare a
// connection; it then owns the reservation may_admit took. evict frees the
// allocation user points at. The listener nils the slot after evict.
Listener_Hooks :: struct {
	user:                rawptr,
	may_admit:           proc(user: rawptr, reserved: ^bool) -> bool,
	release_reservation: proc(user: rawptr, reserved: bool),
	accept:              proc(
		user: rawptr,
		admission: Retry_Admission,
		relaxed,
		reserved: bool,
	) -> ^Server_Conn,
	evict:               proc(user: rawptr, conn: ^Server_Conn),
	bound:               proc(conn: ^Server_Conn),
	ingest:              proc(conn: ^Server_Conn, datagram: []u8),
	refuse: proc(
		user: rawptr,
		packet: []u8,
		from: net.Endpoint,
		metadata: net.UDP_Metadata,
		admission: Retry_Admission,
	),
	close_refused:       proc(conn: ^Server_Conn),
	// Services the connections after a turn. complete is false while more
	// datagrams wait on the socket: the pass may then leave established
	// connections with nothing due to the complete pass that ends the burst.
	service:             proc(s: ^Listener, complete: bool),
	in_flight:           proc(conn: ^Server_Conn) -> bool,
	authenticated:       proc(datagram: []u8) -> (Packet_View, bool),
	admit_retry: proc(
		tokens: ^Retry_Tokens,
		socket: net.UDP_Socket,
		view: Packet_View,
		peer: net.Endpoint,
		datagram_size: int,
		reset: ^Reset_Secrets,
		shard: Maybe(u8),
	) -> (Retry_Admission, bool),
	reset_terminal:      proc(conn: ^Server_Conn),
	// Fills up to len(batch) datagrams from socket and returns how many, at
	// least one unless it fails (socket_receive_many when nil).
	receive: proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error),
	received:            proc(user: rawptr, consumed: bool),
	// Hands a datagram whose connection id another listener of the port
	// issued (Listener.shards) to that listener, from this one's thread.
	// False when that listener is not running (it never started, or it
	// left): the datagram is then this listener's to answer.
	forward: proc(
		user: rawptr,
		shard: int,
		packet: []u8,
		from: net.Endpoint,
		metadata: net.UDP_Metadata,
	) -> bool,
	// The connections the port's other listeners hold at the address whose
	// mark (listener_address_mark) this is, for max_per_address to count
	// across the port (Listener.shards).
	address_count: proc(user: rawptr, mark: u32) -> int,
}

// The bound UDP socket, the connection table, and Retry. endpoint and the
// limits are copied from the caller's configuration before listener_listen.
Listener :: struct {
	endpoint:              net.Endpoint,
	max_connections:       int,
	max_per_address:       int,
	retry_above:           int,
	receive_wanted:        int,
	retry:                 ^Retry_Tokens,
	reset:                 ^Reset_Secrets,
	allocator:             mem.Allocator,
	socket:                net.UDP_Socket,
	have_socket, draining: bool,
	ecn_capable:           bool,
	// Connections admitted since listener_listen, unfinished handshakes given
	// up for a newcomer, and Initials refused by the per-address limit.
	admitted:              u64,
	evicted:               u64,
	refused_address:       u64,
	// Established connections with nothing in flight given up for a newcomer
	// that proved its address.
	evicted_idle:          u64,
	// The last Server_Conn.serial given out.
	serials:               u64,
	peers:                 []^Server_Conn,
	touched:               []time.Time,
	// The Retry token key of a listener without retry (retry_above).
	auto_retry:            Retry_Tokens,
	auto_retry_ready:      bool,
	cid_index:             [LISTENER_CID_SLOTS]Listener_CID_Slot,
	hooks:                 Listener_Hooks,
	// One of shards listeners bound to the same port with SO_REUSEPORT, shard
	// its index; zero or one shards is a listener of its own. The kernel
	// picks a listener by the datagram's addresses, so a connection stays
	// with the listener that admitted it until its client's address
	// changes. A 1-RTT datagram that then reaches another listener names
	// its own in its connection id (LISTENER_SHARD_BYTE): hooks.forward
	// hands it over, and the owner takes it from inbox, in turn with its
	// socket (inbox_next) so that neither starves the other.
	shard, shards:         int,
	inbox:                 ^Listener_Inbox,
	inbox_next:            bool,
	// Datagrams read from the socket and not yet handed out
	// (listener_socket_receive).
	received:              ^Receive_Batch,
	// With more than one listener, each peer slot's address mark
	// (listener_address_mark), zero while the slot holds no counted peer,
	// written by this listener and read by the others (hooks.address_count).
	address_marks:         []u32,
}

when ODIN_TEST {
	// Slots (and ready-set words) the walks over a whole connection table
	// visited on this thread. A turn's cost must follow its datagrams, marks
	// and due timers, never the number of connections: tests bound it.
	@(thread_local)
	listener_table_visits: int
}

// One step of a walk over a listener's whole connection table
// (listener_table_visits).
listener_table_visit :: #force_inline proc "contextless" () {
	when ODIN_TEST {
		listener_table_visits += 1
	}
}

// The index this listener marks its connection ids with; nil for a listener
// of its own.
listener_cid_shard :: proc(s: ^Listener) -> Maybe(u8) {
	if s.shards < 2 {
		return nil
	}

	return u8(s.shard)
}

// Marks a connection id this endpoint issues with its listener's index.
cid_mark :: proc(cid: []u8, shard: Maybe(u8)) {
	if index, marked := shard.?; marked {
		assert(len(cid) > LISTENER_SHARD_BYTE)
		cid[LISTENER_SHARD_BYTE] = index
	}
}

// Queues a datagram for the listener's next turn, from any thread. False
// when the inbox is full or the datagram does not fit: it is dropped.
listener_deliver :: proc(
	s: ^Listener,
	packet: []u8,
	from: net.Endpoint,
	metadata: net.UDP_Metadata,
) -> bool {
	assert(s.inbox != nil)

	if len(packet) > CONNECTION_MAX_RECEIVE {
		return false
	}

	inbox := s.inbox
	sync.mutex_lock(&inbox.mutex)
	defer sync.mutex_unlock(&inbox.mutex)

	if inbox.count == LISTENER_INBOX {
		return false
	}

	slot := &inbox.slots[(inbox.head + inbox.count) % LISTENER_INBOX]
	slot.n = copy(slot.bytes[:], packet)
	slot.from = from
	slot.metadata = metadata
	sync.atomic_store(&inbox.count, inbox.count + 1)

	return true
}

// The oldest handed-over datagram, copied into buf; false when none waits.
listener_inbox_take :: proc(
	s: ^Listener,
	buf: []u8,
) -> (n: int, from: net.Endpoint, metadata: net.UDP_Metadata, taken: bool) {
	inbox := s.inbox

	if inbox == nil || sync.atomic_load(&inbox.count) == 0 {
		return
	}

	sync.mutex_lock(&inbox.mutex)
	defer sync.mutex_unlock(&inbox.mutex)

	if inbox.count == 0 {
		return
	}

	slot := &inbox.slots[inbox.head]
	assert(slot.n <= len(buf))
	n = copy(buf, slot.bytes[:slot.n])
	from = slot.from
	metadata = slot.metadata
	inbox.head = (inbox.head + 1) % LISTENER_INBOX
	sync.atomic_store(&inbox.count, inbox.count - 1)

	return n, from, metadata, true
}

// Hands a datagram no connection here owns to the listener whose index its
// connection id carries. False when it names this listener, none, or one
// that is not running: the caller treats it as unknown. A client's first
// Initial carries an id of its own choosing, which may name another
// listener by chance: that listener admits it, and the client's next
// packets follow it there by the ids it issues.
listener_forward :: proc(
	s: ^Listener,
	view: Packet_View,
	packet: []u8,
	from: net.Endpoint,
	metadata: net.UDP_Metadata,
) -> bool {
	if s.shards < 2 || s.hooks.forward == nil {
		return false
	}

	cid := view.invariant.destination_id

	if len(cid) != SERVER_CID_LEN {
		return false
	}

	target := int(cid[LISTENER_SHARD_BYTE])

	if target == s.shard || target >= s.shards {
		return false
	}

	return s.hooks.forward(s.hooks.user, target, packet, from, metadata)
}

listener_cid_hash :: proc(cid: []u8) -> int {
	hash := 0

	for b in cid {
		hash = (hash * 33 + int(b)) % LISTENER_CID_SLOTS
	}

	return hash
}

listener_cid_insert :: proc(s: ^Listener, cid: []u8, peer_index: int) -> u16 {
	if len(cid) == 0 || len(cid) > 20 || peer_index < 0 || peer_index > 0xffff {
		return 0
	}

	start := listener_cid_hash(cid)

	for offset in 0 ..< LISTENER_CID_SLOTS {
		at := (start + offset) & (LISTENER_CID_SLOTS - 1)
		slot := &s.cid_index[at]

		if slot.occupied {
			if slot.length == u8(len(cid)) && string(slot.id[:slot.length]) == string(cid) {
				if slot.peer_index == u16(peer_index) {
					return u16(at + 1)
				}

				return 0
			}

			continue
		}

		slot^ = Listener_CID_Slot {
			occupied   = true,
			length     = u8(len(cid)),
			peer_index = u16(peer_index),
		}

		copy(slot.id[:], cid)
		return u16(at + 1)
	}

	return 0
}

// Empties the index's slot at and shifts back the entries after it that
// probed past it, so every lookup still ends at the first empty slot and the
// index needs no tombstones (linear probing's backward-shift deletion). A
// moved entry's peer is told its new slot.
listener_cid_remove :: proc(s: ^Listener, at: int) {
	hole := at
	s.cid_index[hole] = {}

	for offset in 1 ..< LISTENER_CID_SLOTS {
		next := (at + offset) & (LISTENER_CID_SLOTS - 1)
		slot := s.cid_index[next]

		if !slot.occupied {
			return
		}

		home := listener_cid_hash(slot.id[:slot.length])

		// The entry stays when its home lies cyclically after the hole and
		// at or before its slot: a lookup from home still reaches it.
		if (next - home) & (LISTENER_CID_SLOTS - 1) < (next - hole) & (LISTENER_CID_SLOTS - 1) {
			continue
		}

		s.cid_index[hole] = slot
		s.cid_index[next] = {}

		if int(slot.peer_index) < len(s.peers) {
			if p := s.peers[slot.peer_index]; p != nil {
				for &encoded in p.cid_slot {
					if encoded == u16(next + 1) {
						encoded = u16(hole + 1)
					}
				}
			}
		}

		hole = next
	}
}

// Removes the index entries of the connection at peer_index. Called before
// the connection leaves s.peers, however it leaves.
listener_cid_forget :: proc(s: ^Listener, peer_index: int) {
	if peer_index < 0 || peer_index >= len(s.peers) {
		return
	}

	p := s.peers[peer_index]

	if p == nil {
		return
	}

	for i in 0 ..< len(p.cid_slot) {
		encoded := p.cid_slot[i]

		if encoded == 0 {
			continue
		}

		at := int(encoded - 1)
		assert(at < LISTENER_CID_SLOTS)
		slot := &s.cid_index[at]
		assert(slot.occupied && slot.peer_index == u16(peer_index))
		p.cid_slot[i] = 0
		listener_cid_remove(s, at)
	}

	p.cid_scid = {}
	p.cid_scid_len = 0
	p.cid_odcid = {}
	p.cid_odcid_len = 0
}

listener_cid_note :: proc(s: ^Listener, peer_index: int) {
	if peer_index < 0 || peer_index >= len(s.peers) {
		return
	}

	p := s.peers[peer_index]

	if p == nil {
		return
	}

	listener_cid_forget(s, peer_index)
	p.cid_slot[0] = listener_cid_insert(s, p.scid[:], peer_index)
	p.cid_scid_len = u8(copy(p.cid_scid[:], p.scid[:]))
	if p.odcid_len > 0 && p.odcid_len <= len(p.odcid) {
		p.cid_slot[1] = listener_cid_insert(s, p.odcid[:p.odcid_len], peer_index)
		p.cid_odcid_len = u8(copy(p.cid_odcid[:], p.odcid[:p.odcid_len]))
	}
}

listener_cid_lookup :: proc(s: ^Listener, cid: []u8) -> int {
	if len(cid) == 0 || len(cid) > 20 {
		return -1
	}

	start := listener_cid_hash(cid)

	for offset in 0 ..< LISTENER_CID_SLOTS {
		at := (start + offset) & (LISTENER_CID_SLOTS - 1)
		slot := &s.cid_index[at]

		if !slot.occupied {
			return -1
		}

		if slot.length != u8(len(cid)) || string(slot.id[:slot.length]) != string(cid) {
			continue
		}

		peer_index := int(slot.peer_index)

		if peer_index < 0 || peer_index >= len(s.peers) {
			return -1
		}

		p := s.peers[peer_index]

		if p == nil {
			return -1
		}

		if string(p.scid[:]) == string(cid) {
			return peer_index
		}

		if p.odcid_len > 0 && string(p.odcid[:p.odcid_len]) == string(cid) {
			return peer_index
		}

		return -1
	}

	return -1
}

listener_cid_changed :: proc(p: ^Server_Conn) -> bool {
	return p.cid_scid_len != u8(len(p.scid)) ||
	       string(p.cid_scid[:p.cid_scid_len]) != string(p.scid[:]) ||
	       p.cid_odcid_len != u8(p.odcid_len) ||
	       (
		p.odcid_len > 0 && string(p.cid_odcid[:p.cid_odcid_len]) != string(p.odcid[:p.odcid_len])
	)
}

// True when p owns cid for a packet of kind. A datagram whose id some
// connection owns is never a new connection and never a stateless reset.
server_conn_owns :: proc(p: ^Server_Conn, cid: []u8, kind: Packet_Kind) -> bool {
	if p == nil {
		return false
	}

	if p.adopted && accepts_destination_id(&p.transport, cid) {
		return true
	}

	if string(cid) == string(p.scid[:]) {
		return true
	}

	if kind == .Initial && string(cid) == string(p.odcid[:p.odcid_len]) {
		return true
	}

	if kind == .Zero_RTT &&
	   (p.early_started || p.early_confirmed) &&
	   accepts_zero_rtt_destination(&p.transport, cid) {
		return true
	}

	return false
}

listener_occupied :: proc(s: ^Listener) -> int {
	count := 0

	for p in s.peers {
		listener_table_visit()
		if p != nil && !p.dead {
			count += 1
		}
	}

	return count
}

listener_address_count :: proc(s: ^Listener, from: net.Endpoint) -> int {
	count := 0

	for p in s.peers {
		listener_table_visit()
		if p != nil && !p.dead && p.have_peer && p.peer.address == from.address {
			count += 1
		}
	}

	return count
}

// The connections at from's address on every listener of the port.
listener_port_address_count :: proc(s: ^Listener, from: net.Endpoint) -> int {
	count := listener_address_count(s, from)

	if s.hooks.address_count != nil && s.address_marks != nil {
		count += s.hooks.address_count(s.hooks.user, listener_address_mark(from.address))
	}

	return count
}

// A nonzero 32-bit hash of an address. Two addresses rarely share one; when
// they do, each counts the other's connections against its limit.
listener_address_mark :: proc(address: net.Address) -> u32 {
	hash := u32(2166136261)
	address := address
	bytes: []u8

	switch &a in address {
	case net.IP4_Address:
		bytes = a[:]
	case net.IP6_Address:
		bytes = mem.slice_to_bytes(a[:])
	}

	for b in bytes {
		hash = (hash ~ u32(b)) * 16777619
	}

	return max(hash, 1)
}

// Publishes the address mark of a peer slot after its peer came, changed
// address, died or left.
listener_address_publish :: proc(s: ^Listener, index: int) {
	if s.address_marks == nil {
		return
	}

	p := s.peers[index]
	mark: u32 = 0

	if p != nil && !p.dead && p.have_peer {
		mark = listener_address_mark(p.peer.address)
	}

	if s.address_marks[index] != mark {
		sync.atomic_store(&s.address_marks[index], mark)
	}
}

// The peers of this listener whose address has mark, from any thread.
listener_address_marked :: proc(s: ^Listener, mark: u32) -> int {
	count := 0

	for i in 0 ..< len(s.address_marks) {
		if sync.atomic_load(&s.address_marks[i]) == mark {
			count += 1
		}
	}

	return count
}

// A peer slot emptied outside the listener (its connection ended): its
// address no longer counts.
listener_peer_gone :: proc(s: ^Listener, index: int) {
	assert(s.peers[index] == nil)
	listener_address_publish(s, index)
}

// The slot of the least recently touched peer at an address whose handshake
// has not completed and whose address was never validated, or -1.
listener_address_victim :: proc(s: ^Listener, from: net.Endpoint) -> int {
	victim := -1

	for p, i in s.peers {
		listener_table_visit()
		if p == nil || !p.have_peer || p.peer.address != from.address {
			continue
		}

		if p.complete || p.adopted || p.validated || p.retry.validated {
			continue
		}

		if victim < 0 || time.diff(s.touched[i], s.touched[victim]) > 0 {
			victim = i
		}
	}

	return victim
}

// Handshakes whose address was never validated, by Retry or by the client's
// Handshake packets: what spoofed Initials can fill.
listener_unvalidated :: proc(s: ^Listener) -> int {
	count := 0

	for p in s.peers {
		listener_table_visit()
		if p != nil && !p.complete && !p.adopted && !p.validated && !p.retry.validated {
			count += 1
		}
	}

	return count
}

// Whether a listener without its own Retry store challenges new connections
// now: its table is full, or unvalidated handshakes hold more than half of it.
listener_pressed :: proc(s: ^Listener) -> bool {
	return listener_occupied(s) >= len(s.peers) || 2 * listener_unvalidated(s) > len(s.peers)
}

// The slot a newcomer may take, or -1. newcomer_validated false does not
// displace a handshake that began less than LISTENER_EVICT_QUIET ago.
// Nothing is freed here.
listener_evict_candidate :: proc(s: ^Listener, newcomer_validated: bool = true) -> int {
	victim := -1
	victim_validated := false
	now := turn_clock_wall()

	for p, i in s.peers {
		listener_table_visit()
		if p == nil || p.complete || p.adopted {
			continue
		}

		validated := p.validated || p.retry.validated

		// A handshake whose address is proven and that is still moving is not
		// given up: with Retry every newcomer is proven, and each would evict
		// the one before it. Only one that has gone quiet is.
		if validated && time.diff(s.touched[i], now) < LISTENER_EVICT_QUIET {
			continue
		}

		if !newcomer_validated && time.diff(p.admitted_at, now) < LISTENER_EVICT_QUIET {
			continue
		}

		if victim < 0 ||
		   (victim_validated && !validated) ||
		   (victim_validated == validated && time.diff(s.touched[i], s.touched[victim]) > 0) {
			victim = i
			victim_validated = validated
		}
	}

	if victim >= 0 || !newcomer_validated {
		return victim
	}

	for p, i in s.peers {
		listener_table_visit()
		if p == nil || !p.adopted || p.dead {
			continue
		}

		if s.hooks.in_flight != nil && s.hooks.in_flight(p) {
			continue
		}

		if victim < 0 || p.request_quiet_at < s.peers[victim].request_quiet_at {
			victim = i
		}
	}

	return victim
}

// Frees a slot listener_evict_candidate or listener_address_victim chose.
// The counters are taken before the hook, which frees the allocation.
listener_evict :: proc(s: ^Listener, victim: int) {
	p := s.peers[victim]

	if p == nil {
		return
	}

	if p.dead {
		// A connection in its closing state: it was already told.
	} else if p.adopted {
		s.evicted_idle += 1
	} else {
		s.evicted += 1
	}

	listener_cid_forget(s, victim)

	if s.hooks.evict != nil {
		s.hooks.evict(s.hooks.user, p)
	}

	s.peers[victim] = nil
	listener_address_publish(s, victim)
}

// The Retry token key of a listener without retry: random, the listener's
// own, never shared. With stateless resets its tokens must not outlive what
// the reset secrets retain. False leaves the listener without automatic Retry.
listener_auto_retry :: proc(s: ^Listener) -> bool {
	if s.retry != nil || s.retry_above < 0 {
		return false
	}

	max_age := LISTENER_RETRY_MAX_AGE

	if s.reset != nil {
		max_age = min(max_age, reset_secrets_retention_ms(s.reset) / 1000)
	}

	if max_age <= 0 {
		return false
	}

	secret: [RETRY_TOKEN_KEY_BYTES]u8
	crypto.rand_bytes(secret[:])
	defer crypto.zero_explicit(&secret, size_of(secret))

	return retry_tokens_init(
		&s.auto_retry,
		secret[:],
		1,
		max_age,
		time.to_unix_seconds(turn_clock_wall()),
	) == .None
}

listener_socket_open :: proc(family: net.Address_Family) -> (net.UDP_Socket, bool) {
	socket, error := net.make_unbound_udp_socket(family)

	if error != nil {
		return {}, false
	}

	return socket, true
}

// Sets SO_REUSEPORT, which core:net does not offer for UDP on Linux or
// Darwin, so several sockets can bind the port. Linux spreads the datagrams
// among them by address; Darwin delivers them all to the socket bound last.
listener_reuse_port :: proc(socket: net.UDP_Socket) -> bool {
	when ODIN_OS == .Linux {
		SO_REUSEPORT :: 15
	} else when ODIN_OS == .Darwin || ODIN_OS == .FreeBSD || ODIN_OS == .NetBSD ||
	   ODIN_OS == .OpenBSD {
		SO_REUSEPORT :: 0x0200
	} else {
		return false
	}

	when ODIN_OS != .Windows {
		on: i32 = 1
		result := posix.setsockopt(
			posix.FD(socket),
			posix.SOL_SOCKET,
			posix.Sock_Option(SO_REUSEPORT),
			&on,
			size_of(on),
		)

		return result == .OK
	}
}

// Binds s.endpoint and builds the connection table. The caller sets the
// endpoint, the limits, retry, reset, receive_wanted and the hooks first.
// A second call on a listening listener fails.
listener_listen :: proc(s: ^Listener) -> (int, bool) {
	if s == nil || s.have_socket {
		return 0, false
	}

	capacity := s.max_connections

	if capacity == 0 {
		capacity = LISTENER_CONNECTIONS
	}

	s.allocator = context.allocator
	peers, pe := make([]^Server_Conn, capacity, s.allocator)

	if pe != nil {
		return 0, false
	}

	s.peers = peers
	touched, te := make([]time.Time, capacity, s.allocator)

	if te != nil {
		delete(s.peers, s.allocator)
		s.peers = nil
		return 0, false
	}

	s.touched = touched
	family := net.family_from_endpoint(s.endpoint)
	fd, opened := listener_socket_open(family)

	if !opened {
		listener_close(s)
		return 0, false
	}

	if policy := net.udp_disable_fragmentation(fd, family); policy.status != .Configured {
		net.close(fd)
		listener_close(s)
		return 0, false
	}

	s.socket = fd
	s.have_socket = true
	received, receive_failed := new(Receive_Batch, s.allocator)

	if receive_failed != nil {
		listener_close(s)
		return 0, false
	}

	receive_batch_init(received)
	s.received = received

	if s.shards > 1 {
		assert(s.shard < s.shards)
		assert(s.shards <= 256)

		if !listener_reuse_port(fd) {
			listener_close(s)
			return 0, false
		}

		inbox, failed := new(Listener_Inbox, s.allocator)

		if failed != nil {
			listener_close(s)
			return 0, false
		}

		s.inbox = inbox
		marks, mark_error := make([]u32, len(s.peers), s.allocator)

		if mark_error != nil {
			listener_close(s)
			return 0, false
		}

		s.address_marks = marks
	}

	s.ecn_capable = net.udp_enable_ecn(fd, family)
	s.auto_retry_ready = listener_auto_retry(s)

	if s.receive_wanted > 0 {
		_ = net.set_option(fd, .Receive_Buffer_Size, s.receive_wanted)
	}

	if net.bind(fd, s.endpoint) != .None {
		listener_close(s)
		return 0, false
	}

	if net.set_blocking(fd, false) != nil {
		listener_close(s)
		return 0, false
	}

	ep, be := net.bound_endpoint(fd)

	return int(ep.port), be == .None
}

// Closes the socket and frees the table. Connections still in the table are
// the caller's: HTTP closes those, then this. Idempotent.
listener_close :: proc(s: ^Listener) {
	if s == nil {
		return
	}

	if s.peers != nil {
		delete(s.peers, s.allocator)
		s.peers = nil
		s.cid_index = {}
	}

	if s.touched != nil {
		delete(s.touched, s.allocator)
		s.touched = nil
	}

	s.draining = false

	if s.inbox != nil {
		free(s.inbox, s.allocator)
		s.inbox = nil
	}

	if s.received != nil {
		free(s.received, s.allocator)
		s.received = nil
	}

	if s.address_marks != nil {
		delete(s.address_marks, s.allocator)
		s.address_marks = nil
	}

	if s.have_socket {
		net.close(s.socket)
		s.have_socket = false
	}

	if s.auto_retry_ready {
		retry_tokens_destroy(&s.auto_retry)
		s.auto_retry_ready = false
	}
}

listener_step :: proc(s: ^Listener) -> bool {
	alive, _ := listener_step_drained(s)

	return alive
}

// listener_step that also reports whether the socket was drained: the turn
// ended because a receive found nothing. A turn that stopped after
// LISTENER_RECEIVE_STEPS datagrams or a handshake setup attempt may have
// left datagrams queued.
listener_step_drained :: proc(s: ^Listener) -> (alive, drained: bool) {
	for index in 0 ..< LISTENER_RECEIVE_STEPS {
		step_alive, consumed, attempted := listener_step_once(
			s,
			index == LISTENER_RECEIVE_STEPS - 1,
		)

		if !step_alive {
			return false, false
		}

		if !consumed {
			return true, true
		}

		if attempted {
			return true, false
		}
	}

	return true, false
}

listener_receive :: proc(
	s: ^Listener,
	buf: []u8,
) -> (int, net.Endpoint, net.UDP_Metadata, net.UDP_Recv_Error) {
	inbox_first := s.inbox_next
	s.inbox_next = !s.inbox_next

	if inbox_first {
		if n, from, metadata, taken := listener_inbox_take(s, buf); taken {
			return n, from, metadata, nil
		}
	}

	n, from, metadata, e := listener_socket_receive(s, buf)

	if e != nil && !inbox_first {
		if held, sender, held_metadata, taken := listener_inbox_take(s, buf); taken {
			return held, sender, held_metadata, nil
		}
	}

	return n, from, metadata, e
}

// The next datagram from the socket. A listener that listens reads a batch
// at a time (Listener.received) and hands the batch out before it reads
// again; one without a batch reads into buf alone.
listener_socket_receive :: proc(
	s: ^Listener,
	buf: []u8,
) -> (int, net.Endpoint, net.UDP_Metadata, net.UDP_Recv_Error) {
	b := s.received

	if b == nil {
		one := [1]Received_Datagram{{ bytes = buf }}
		count, e := listener_receive_many(s, one[:])

		if count == 0 {
			return 0, {}, {}, e
		}

		return one[0].n, one[0].from, one[0].metadata, one[0].error
	}

	if b.next == b.count {
		b.count, b.next = 0, 0
		count, e := listener_receive_many(s, b.slots[:])

		if count == 0 {
			return 0, {}, {}, e
		}

		assert(count <= len(b.slots))
		b.count = count
	}

	return receive_batch_take(b, buf)
}

listener_receive_many :: proc(
	s: ^Listener,
	batch: []Received_Datagram,
) -> (int, net.UDP_Recv_Error) {
	if receive := s.hooks.receive; receive != nil {
		return receive(s.socket, batch)
	}

	return socket_receive_many(s.socket, batch)
}

// The clocks of the turn this thread runs (listener_step_once), read once
// after its receive: a turn's ingest, timers, handlers and sends are judged
// by that read, as a runtime callback's socket deadlines are by one
// (runtime.operation_now), instead of reading the clock some thirty times a
// request. Zero outside a turn.
@(thread_local)
turn_tick: time.Tick
@(thread_local)
turn_wall: time.Time

// The monotonic clock of the current turn, else read now.
turn_clock_tick :: proc() -> time.Tick {
	if turn_tick == {} {
		return async.clock_tick()
	}

	return turn_tick
}

// The wall clock of the current turn, else read now.
turn_clock_wall :: proc() -> time.Time {
	if turn_wall == {} {
		return async.clock_wall()
	}

	return turn_wall
}

// Starts a turn on this thread and returns the clocks of the one it was in,
// for turn_end.
turn_begin :: proc() -> (time.Tick, time.Time) {
	tick, wall := turn_tick, turn_wall
	turn_tick = async.clock_tick()
	turn_wall = async.clock_wall()

	return tick, wall
}

// Reads the current turn's clocks again, after a call that may have run for
// long, such as an application's handler. Nothing outside a turn.
turn_refresh :: proc() {
	if turn_tick != {} {
		turn_tick = async.clock_tick()
		turn_wall = async.clock_wall()
	}
}

turn_end :: proc(tick: time.Tick, wall: time.Time) {
	turn_tick, turn_wall = tick, wall
}

listener_step_once :: proc(s: ^Listener, finish: bool) -> (alive, consumed, attempted: bool) {
	if s == nil || !s.have_socket {
		return false, false, false
	}

	context.allocator = s.allocator
	packet: [CONNECTION_MAX_RECEIVE]u8 = ---
	n, from, metadata, e := listener_receive(s, packet[:])
	outer_tick, outer_wall := turn_begin()
	defer turn_end(outer_tick, outer_wall)
	now := turn_clock_wall()
	consumed = e == nil || n > 0

	if received := s.hooks.received; received != nil {
		received(s.hooks.user, consumed)
	}

	if e == nil && n > 0 {
		view, _, de := packet_decode_v1(packet[:n], SERVER_CID_LEN)

		if de == .Unsupported_Version {
			_ = version_negotiation_reply(s.socket, from, packet[:n])
		} else if de == .None {
			index := -1
			owned := false
			cid := view.invariant.destination_id
			indexed := listener_cid_lookup(s, cid)

			if indexed >= 0 {
				p := s.peers[indexed]

				if server_conn_owns(p, cid, view.kind) && (p.adopted || from == p.peer) {
					index = indexed
					owned = true
				}
			}

			if index < 0 {
				for p, i in s.peers {
					listener_table_visit()
					if p == nil {
						continue
					}

					if server_conn_owns(p, cid, view.kind) {
						// A peer that owns the id but refuses the source does not
						// end the search: another may accept it. A datagram for an
						// id some peer owns is never a new connection, nor a
						// stateless reset: it is dropped.
						owned = true

						if p.adopted || from == p.peer {
							index = i
							break
						}
					}
				}
			}

			// A stateless reset carries a random id that may name another
			// listener: it is matched against this listener's connections
			// before it is handed on.
			reset := index < 0 && !owned && listener_observe_reset(s, packet[:n])
			// An id no connection here owns that another listener of the port
			// issued goes to that listener, whatever the packet's kind: a
			// Handshake packet, or an Initial after its Retry, that the
			// kernel brought here (Listener.shards).
			forwarded :=
				index < 0 &&
				!owned &&
				!reset &&
				listener_forward(s, view, packet[:n], from, metadata)
			// A draining listener still answers a new connection: it is told
			// at once that it is refused, and holds nothing here.
			refused := false

			if index < 0 && !owned && !forwarded && !reset {
				candidate: Packet_View
				authenticated := false

				if s.hooks.authenticated != nil {
					candidate, authenticated = s.hooks.authenticated(packet[:n])
				}

				admission: Retry_Admission
				allowed := false

				// An address already holding its limit must prove itself before
				// it is given more, or work: it is challenged like a table under
				// pressure.
				at_limit :=
					authenticated &&
					s.max_per_address > 0 &&
					listener_port_address_count(s, from) >= s.max_per_address

				// Below the pressure threshold a first Initial is admitted without
				// the Retry round trip. One that already carries a token is always
				// checked against it. A full table challenges: only a newcomer
				// that proved its address may take a slot that is held.
				relaxed :=
					s.retry != nil &&
					s.retry_above > 0 &&
					authenticated &&
					!at_limit &&
					len(candidate.token) == 0 &&
					listener_occupied(s) < min(s.retry_above, len(s.peers))

				// Without retry the listener challenges with a key of its own
				// while it is under pressure (retry_above), and checks a token it
				// issued so. An address at its limit is refused as before.
				tokens := s.retry

				if tokens == nil &&
				   s.auto_retry_ready &&
				   !at_limit &&
				   (listener_pressed(s) || len(view.token) > 0) {
					tokens = &s.auto_retry
				}

				if authenticated && relaxed {
					allowed = true
				} else if authenticated {
					if s.hooks.admit_retry != nil {
						admission, allowed = s.hooks.admit_retry(
							tokens,
							s.socket,
							candidate,
							from,
							n,
							s.reset,
							listener_cid_shard(s),
						)
					}

					// A token this listener cannot open leaves the address
					// unvalidated (RFC 9000 section 8.1.3): the Initial is taken
					// as one without a token, admitted where that would be and
					// challenged afresh where not. One it issued that has expired
					// was refused with INVALID_TOKEN and is not.
					if !allowed && tokens != nil && len(candidate.token) > 0 && !admission.refused {
						unpressed := false

						if !at_limit && s.retry != nil {
							unpressed =
								s.retry_above > 0 &&
								listener_occupied(s) < min(s.retry_above, len(s.peers))
						} else if !at_limit {
							unpressed = !listener_pressed(s)
						}

						if unpressed {
							allowed = true
							admission = {}
							relaxed = true
						} else if s.hooks.admit_retry != nil {
							bare := candidate
							bare.token = nil
							admission, allowed = s.hooks.admit_retry(
								tokens,
								s.socket,
								bare,
								from,
								n,
								s.reset,
								listener_cid_shard(s),
							)
						}
					}

				} else if view.kind == .Initial {
					// A stateless Retry may challenge an unverified Initial;
					// failure to authenticate still never allocates a peer.
					if s.hooks.admit_retry != nil {
						_, _ = s.hooks.admit_retry(
							tokens,
							s.socket,
							view,
							from,
							n,
							s.reset,
							listener_cid_shard(s),
						)
					}
				}

				// At the limit, a newcomer that returned a Retry token owns the
				// address and replaces its stalest handshake that never proved
				// it. A newcomer without that proof is refused.
				address_victim := -1

				if allowed && at_limit {
					if admission.validated && !s.draining {
						address_victim = listener_address_victim(s, from)
					}

					if address_victim < 0 {
						allowed = false
						s.refused_address += 1

						if admission.validated && s.hooks.refuse != nil {
							s.hooks.refuse(s.hooks.user, packet[:n], from, metadata, admission)
						}
					}
				}

				if allowed {
					// A slot is given up only once the newcomer is known to have
					// its own state: a failed allocation must not cost a
					// handshake in progress as well.
					evict := address_victim >= 0
					index = address_victim

					if index < 0 {
						for p, i in s.peers {
							listener_table_visit()
							if p == nil {
								index = i
								break
							}
						}
					}

					// A connection in its closing state gives its slot up.
					if index < 0 {
						for p, i in s.peers {
							listener_table_visit()
							if p != nil && p.dead {
								index = i
								evict = true
								break
							}
						}
					}

					// A full table gives up its stalest unfinished handshake.
					// A draining listener gives nothing up to answer a refusal.
					if index < 0 && !s.draining {
						index = listener_evict_candidate(s, admission.validated)
						evict = index >= 0
					}

					// No room at all: a newcomer that proved its address is told.
					if index < 0 && admission.validated && s.hooks.refuse != nil {
						s.hooks.refuse(s.hooks.user, packet[:n], from, metadata, admission)
					}

					reserved := false

					if index >= 0 &&
					   s.hooks.may_admit != nil &&
					   !s.hooks.may_admit(s.hooks.user, &reserved) {
						if admission.validated && s.hooks.refuse != nil {
							s.hooks.refuse(s.hooks.user, packet[:n], from, metadata, admission)
						}

						index = -1
					}

					if index >= 0 {
						attempted = true
						conn: ^Server_Conn

						if s.hooks.accept != nil {
							conn = s.hooks.accept(s.hooks.user, admission, relaxed, reserved)
						} else if reserved && s.hooks.release_reservation != nil {
							s.hooks.release_reservation(s.hooks.user, reserved)
						}

						if conn == nil {
							index = -1
						} else {
							if evict {
								listener_evict(s, index)
							}

							conn.socket = s.socket
							conn.have_socket = false
							conn.ecn_capable = s.ecn_capable
							conn.peer = from
							conn.have_peer = true
							conn.retry = admission
							conn.admitted_at = now
							s.serials += 1
							conn.serial = s.serials
							conn.index = index

							if s.hooks.bound != nil {
								s.hooks.bound(conn)
							}

							s.peers[index] = conn
							listener_cid_note(s, index)

							if s.draining {
								refused = true
							} else {
								s.admitted += 1
							}
						}
					}
				}
			}

			if index < 0 && !owned && !forwarded && !reset {
				listener_reset_reply(s, packet[:n], from)
			}

			if index >= 0 {
				p := s.peers[index]
				s.touched[index] = now
				p.bytes_in += n
				p.incoming_peer = from
				p.incoming_metadata = metadata

				if s.hooks.ingest != nil {
					s.hooks.ingest(p, packet[:n])
				}

				listener_address_publish(s, index)

				if listener_cid_changed(p) {
					listener_cid_note(s, index)
				}

				// CONNECTION_CLOSE with CONNECTION_REFUSED (RFC 9000 section
				// 20.1), so the client need not wait for its deadline.
				if refused && s.hooks.close_refused != nil {
					s.hooks.close_refused(p)
				}
			}

		} else {
			listener_reset_unknown(s, packet[:n], from)
		}
	}

	if s.hooks.service != nil {
		s.hooks.service(s, finish || !consumed || attempted)
	}

	return true, consumed, attempted
}

// No admitted connection owned this datagram. A stateless reset is detected
// before one is generated.
listener_reset_unknown :: proc(s: ^Listener, packet: []u8, peer: net.Endpoint) {
	if !listener_observe_reset(s, packet) {
		listener_reset_reply(s, packet, peer)
	}
}

// Whether a datagram no connection routes is a stateless reset for one of
// this listener's connections, which it then ends.
listener_observe_reset :: proc(s: ^Listener, packet: []u8) -> bool {
	if len(packet) < 21 || packet[0] & 0xc0 != 0x40 {
		return false
	}

	detected := false

	for p in s.peers {
		listener_table_visit()
		if p != nil && p.adopted && observe_unrouted_reset(&p.transport, packet) {
			if s.hooks.reset_terminal != nil {
				s.hooks.reset_terminal(p)
			}

			detected = true
		}
	}

	return detected
}

// Answers a short-header datagram no connection here knows with a
// stateless reset.
listener_reset_reply :: proc(s: ^Listener, packet: []u8, peer: net.Endpoint) {
	if len(packet) < 21 || packet[0] & 0xc0 != 0x40 || s.reset == nil || s.draining {
		return
	}

	inv, ie := invariant_decode(packet, SERVER_CID_LEN)

	if ie == .None {
		for p in s.peers {
			listener_table_visit()
			if p == nil {
				continue
			}

			cid := inv.destination_id

			if p.adopted && accepts_destination_id(&p.transport, cid) { return }
			if string(cid) == string(p.scid[:]) { return }
		}
	}

	response: [43]u8
	n, err := reset_packet(
		s.reset,
		response[:],
		packet,
		peer,
		time.to_unix_nanoseconds(turn_clock_wall()) / i64(time.Millisecond),
	)

	if err == .None && n > 0 {
		_, _ = net.send_udp(s.socket, response[:n], peer)
	}
}

// Unknown versions use only invariant fields. No peer state is allocated,
// and a response is smaller than the admitted 1200-byte request datagram.
version_negotiation_reply :: proc(
	socket: net.UDP_Socket,
	peer: net.Endpoint,
	datagram: []u8,
) -> bool {
	inv, e := invariant_decode(datagram)

	if e != .None { return false }
	if !inv.long_header { return false }
	if inv.version == 0 { return false }
	if inv.version == 1 { return false }
	if len(datagram) < 1200 { return false }

	packet: [7 + 255 + 255 + 4]u8
	n, error := version_negotiation_encode(packet[:], inv.source_id, inv.destination_id, []u32{ 1 })

	if error != .None {
		return false
	}

	written, se := net.send_udp(socket, packet[:n], peer)

	return se == nil && written == n
}
