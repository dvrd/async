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
import "core:crypto/siphash"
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

// The keys a connection is indexed under (Listener.index): its source id,
// the client's original destination id, the ids it issued, the original id
// of its 0-RTT packets, and the stateless reset tokens of the ids its peer
// gave it.
LISTENER_KEYS :: 3 + 2 * CID_SLOTS

// A key gathered for the index (listener_keys_of), while it is compared with
// the connection's records.
Listener_Key :: struct {
	kind: Index_Kind,
	len:  u8,
	key:  [INDEX_KEY_BYTES]u8,
}

// What a slot of the table holds, for the lists and counters that keep the
// listener's choices off a walk of the table (listener_slot_update).
Slot_Class :: enum u8 {
	Empty,
	// A handshake whose address no Retry token and no Handshake packet
	// proved: what spoofed Initials can fill.
	Unvalidated,
	// A handshake whose address is proven.
	Validated,
	// A handshake that completed and was not adopted yet.
	Complete,
	// An established connection with nothing in flight (hooks.in_flight),
	// which a full table may give up for a newcomer, least recently quiet
	// first.
	Idle,
	// An established connection with a request in flight.
	Busy,
	// A connection in its closing state, whose slot a newcomer takes first.
	Dead,
}

// A doubly linked list of slots, through one chain of their links: head is
// the oldest. Its head is read through list_front.
Slot_List :: struct {
	head, tail: i32,
	count:      int,
}

// The lists a slot may be in at once: its class's (Listener.lists), its
// address's unvalidated handshakes (Listener_Address.unvalidated), the
// unvalidated handshakes in the order they were admitted
// (Listener.admission_order), and the connections lacking a connection id
// in the index (Listener.retrying).
Slot_Chain :: enum u8 {
	Class,
	Address,
	Admitted,
	Retry,
}

Slot_Links :: struct {
	prev, next: i32,
}

Listener_Slot :: struct {
	class:       Slot_Class,
	links:       [Slot_Chain]Slot_Links,
	// The address mark (listener_address_mark) it counts under; zero when
	// it counts under none.
	mark:        u32,
	// The mark of its connection's address, hashed once: a connection keeps
	// the address it was admitted from (Server_Conn.peer). Zero until then.
	peer_mark:   u32,
	// In Listener.retrying.
	retrying:    bool,
}

// What one address holds on this listener.
Listener_Address :: struct {
	count:       int,
	// Connections being admitted from this address, whose entry was taken
	// before they were filed (listener_address_reserve): the entry stays
	// while any is pending, even at a count of zero.
	reserved:    int,
	unvalidated: Slot_List,
}

// Datagrams one turn reads before it services senders and yields.
LISTENER_RECEIVE_STEPS :: 32
// How many refusals of a new connection a listener sends at once, and a
// second after (listener_refuse_stateless).
LISTENER_REFUSAL_BURST :: 64
LISTENER_REFUSAL_PER_SECOND :: 64
// The same for each address, from a budget of its own that a refusal spends
// before the listener's: one client cannot spend the refusals every other
// client is owed (listener_refusal_take).
LISTENER_ADDRESS_REFUSAL_BURST :: 4
LISTENER_ADDRESS_REFUSAL_PER_SECOND :: 1
// The addresses whose refusal budgets a listener keeps (Listener.refusal_addresses).
LISTENER_REFUSAL_ADDRESSES :: 64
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
	// The address it was admitted from, kept for its life (the listener
	// counts it under that address, Listener_Slot.peer_mark), and the
	// source of the datagram it takes in now.
	peer, incoming_peer:                           net.Endpoint,
	incoming_metadata:                             net.UDP_Metadata,
	scid:                                          [SERVER_CID_LEN]u8,
	odcid:                                         [20]u8,
	odcid_len:                                     int,
	// The first of its records in the listener's index (Index_Record, the
	// rest chained through next), and the connection ids it has no record
	// for because the allocator refused one (listener_index_sync).
	keys:                                          u32,
	keys_unrecorded:                               u8,
	retry:                                         Retry_Admission,
	// When the listener admitted it, on the monotonic clock of the turn
	// (turn_clock_tick): the age eviction weighs (listener_evict_candidate).
	admitted:                                      time.Tick,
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
	// The table grows to size slots: what the owner keeps for each slot
	// grows with it, so that nothing of it allocates between grows. False
	// refuses the grow, as a refused allocation does.
	grow:          proc(user: rawptr, size: int) -> bool,
}

// The bound UDP socket, the connection table, and Retry. endpoint and the
// limits are copied from the caller's configuration before listener_listen.
Listener :: struct {
	endpoint:              net.Endpoint,
	max_connections:       int,
	max_per_address:       int,
	retry_above:           int,
	receive_wanted:        int,
	// The receive buffer the system gave the socket at listener_listen, as
	// the request size the kernel's accounting corresponds to
	// (socket_receive_buffer); less than receive_wanted when the system
	// capped or refused the request (net.core.rmem_max on Linux,
	// kern.ipc.maxsockbuf on macOS), and the kernel then drops datagrams a
	// burst brings past it.
	// Zero before listener_listen.
	receive_granted:       int,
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
	// Address-validated Initials refused without state
	// (listener_refuse_stateless): CONNECTION_REFUSED sent, or not sent
	// because a refusal budget was spent, the listener's budget, and the
	// budgets of the addresses refused lately (listener_refusal_address).
	refusals_sent:         u64,
	refusals_limited:      u64,
	refusals:              Reset_Rate,
	refusal_addresses:     [LISTENER_REFUSAL_ADDRESSES]Reset_Rate,
	// The last Server_Conn.serial given out.
	serials:               u64,
	// The connection table: slots are made as connections come, up to
	// capacity (max_connections), and a slot a connection left is taken
	// again from free first. peers, touched and slots run parallel.
	capacity:              int,
	// The slots the arrays below have room for (len is the slots made).
	table_size:            int,
	peers:                 []^Server_Conn,
	touched:               []time.Tick,
	slots:                 []Listener_Slot,
	free:                  [dynamic]i32,
	// The slots by class (Slot_Class), oldest touch (or quiet) first, and
	// the connections that count as occupying the table (not Empty, not
	// Dead).
	lists:                 [Slot_Class]Slot_List,
	// The unvalidated handshakes in the order they were admitted: its
	// front began the longest ago (listener_evict_candidate).
	admission_order:       Slot_List,
	occupied:              int,
	// Connection ids of connections here that the index lacks because the
	// allocator refused it room (listener_index_sync).
	unindexed:             int,
	// The connections with such ids, tried again at every step
	// (listener_index_retry) so that resets come back soon.
	retrying:              Slot_List,
	// The connections at each address (by mark), and the lock other
	// listeners of the port take to read it (hooks.address_count).
	addresses:             map[u32]Listener_Address,
	addresses_lock:        sync.Mutex,
	// The keys of every connection (Listener_Key) to its slot.
	index:                 Listener_Index,
	// The Retry token key of a listener without retry (retry_above).
	auto_retry:            Retry_Tokens,
	auto_retry_ready:      bool,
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

// The keys connection p is to be indexed under now: its source id, the
// client's original destination id, the ids it issued and the original id
// of its 0-RTT packets (Connection_Id), and the stateless reset tokens of
// the ids its peer gave it that are in use (Reset_Token). Duplicates are
// left out.
listener_keys_of :: proc(p: ^Server_Conn, dst: ^[LISTENER_KEYS]Listener_Key) -> int {
	n := 0

	add :: proc(dst: ^[LISTENER_KEYS]Listener_Key, n: ^int, kind: Index_Kind, key: []u8) {
		if len(key) == 0 || len(key) > INDEX_KEY_BYTES {
			return
		}

		for &k in dst[:n^] {
			if k.kind == kind && string(k.key[:k.len]) == string(key) {
				return
			}
		}

		assert(n^ < LISTENER_KEYS)
		dst[n^] = { kind = kind, len = u8(len(key)) }
		copy(dst[n^].key[:], key)
		n^ += 1
	}

	add(dst, &n, .Connection_Id, p.scid[:])
	add(dst, &n, .Connection_Id, p.odcid[:p.odcid_len])
	c := &p.transport

	if c.initialized {
		if c.migration.enabled {
			for &entry in c.migration.local {
				if entry.used {
					add(dst, &n, .Connection_Id, entry.id[:entry.n])
				}
			}

		} else {
			add(dst, &n, .Connection_Id, c.local_cid[:c.local_cid_len])
		}

		if c.early_state.active {
			add(dst, &n, .Connection_Id, c.early_state.original[:c.early_state.original_n])
		}

		tokens: [CID_SLOTS][16]u8
		count := peer_reset_tokens(c, tokens[:])

		for &token in tokens[:count] {
			add(dst, &n, .Reset_Token, token[:])
		}

		crypto.zero_explicit(&tokens, size_of(tokens))
	}

	return n
}

// Brings the index up to the keys the connection in slot i has now: those
// it dropped (retired ids, ended paths) leave it, those it gained join it,
// and those the index would not take before are tried again. A connection
// id the index has no room for (the allocator refused) counts in
// Listener.unindexed: while any does, an unknown short header is answered
// with no stateless reset (listener_reset_reply), since it may be one of
// that connection's. A reset token it would not take (another connection
// has it, .Crowded) is only not looked for (listener_observe_reset).
listener_index_sync :: proc(s: ^Listener, i: int) {
	p := s.peers[i]
	now: [LISTENER_KEYS]Listener_Key
	defer crypto.zero_explicit(&now, size_of(now))
	n := listener_keys_of(p, &now)

	if !listener_keys_same(s, now[:n], p.keys) {
		listener_index_forget(s, i)
		listener_index_record(s, i, now[:n])
	}

	lacking := p.keys_unrecorded > 0

	for id := p.keys; id != 0; id = index_record(&s.index, id).next {
		r := index_record(&s.index, id)

		if r.indexed {
			continue
		}

		error := index_enter(&s.index, id)
		missing := r.kind == .Connection_Id && error == .Out_Of_Memory
		lacking ||= missing

		if missing != r.missing {
			s.unindexed += 1 if missing else -1
			r.missing = missing
		}
	}

	listener_retry_note(s, i, lacking)
}

// Keeps slot i in the listener's retry list while its connection lacks a
// connection id in the index, and out of it otherwise.
listener_retry_note :: proc(s: ^Listener, i: int, lacking: bool) {
	if i >= len(s.slots) || s.slots[i].retrying == lacking {
		return
	}

	if lacking {
		list_push(s, &s.retrying, i32(i), .Retry)
	} else {
		list_unlink(s, &s.retrying, i32(i), .Retry)
	}

	s.slots[i].retrying = lacking
}

// Tries again to index the connection ids the allocator kept out of the
// index: while any is missing no stateless reset is sent
// (listener_reset_reply), so they come back at the next step rather than at
// their connections' next updates. The front of the list is tried first;
// while the allocator still refuses, it goes to the back and the step
// tries no more, so a sustained refusal costs one attempt a step. Once it
// succeeds the rest follow.
listener_index_retry :: proc(s: ^Listener) {
	for i := list_front(s.retrying); i >= 0; i = list_front(s.retrying) {
		listener_index_sync(s, int(i))

		if s.slots[i].retrying {
			list_requeue(s, &s.retrying, i, .Retry)
			return
		}
	}
}

// Whether the records chained from first name keys, in that order.
listener_keys_same :: proc(s: ^Listener, keys: []Listener_Key, first: u32) -> bool {
	id := first

	for &k in keys {
		if id == 0 {
			return false
		}

		r := index_record(&s.index, id)

		if !record_matches(r, k.kind, k.key[:k.len]) {
			return false
		}

		id = r.next
	}

	return id == 0
}

// Makes the records of keys for the connection in slot i, in order, not yet
// in the table. A connection id the allocator gives no record counts in
// Listener.unindexed; the keys then differ from the records, and the next
// update makes them again.
listener_index_record :: proc(s: ^Listener, i: int, keys: []Listener_Key) {
	p := s.peers[i]
	assert(p.keys == 0 && p.keys_unrecorded == 0)
	last: u32 = 0

	for &k in keys {
		id, error := index_record_make(&s.index, k.kind, k.key[:k.len], u32(i))

		if error != nil {
			if k.kind == .Connection_Id {
				p.keys_unrecorded += 1
				s.unindexed += 1
			}

			continue
		}

		if last == 0 {
			p.keys = id
		} else {
			index_record(&s.index, last).next = id
		}

		last = id
	}
}

// Follows a record the index moved (index_compact) in its connection's
// chain: the head, or the link before it.
listener_record_moved :: proc(user: rawptr, old, new: u32) {
	s := cast(^Listener)user
	p := s.peers[index_record(&s.index, new).slot]

	if p.keys == old {
		p.keys = new
		return
	}

	for id := p.keys; id != 0; id = index_record(&s.index, id).next {
		if r := index_record(&s.index, id); r.next == old {
			r.next = new
			return
		}
	}

	panic("a moved record is in its connection's chain")
}

// Removes the connection in slot i from the index, its records with it.
listener_index_forget :: proc(s: ^Listener, i: int) {
	p := s.peers[i]

	for id := p.keys; id != 0; {
		r := index_record(&s.index, id)
		next := r.next

		if r.missing {
			s.unindexed -= 1
		}

		index_record_free(&s.index, id)
		id = next
	}

	s.unindexed -= int(p.keys_unrecorded)
	p.keys = 0
	p.keys_unrecorded = 0
}

// The slot of the connection a datagram for cid from from belongs to, or
// -1; owned is true when some connection owns cid, though not for this
// source (a datagram for it is then never a new connection, nor a stateless
// reset). The index names the candidates; each is checked as it was.
listener_route :: proc(
	s: ^Listener,
	cid: []u8,
	kind: Packet_Kind,
	from: net.Endpoint,
) -> (index: int, owned: bool) {
	candidates: [INDEX_KEY_SLOTS]u32
	n := index_lookup(&s.index, .Connection_Id, cid, candidates[:])

	for slot in candidates[:min(n, len(candidates))] {
		p := s.peers[slot]

		if !server_conn_owns(p, cid, kind) {
			continue
		}

		owned = true

		if p.adopted || from == p.peer {
			return int(slot), true
		}
	}

	return -1, owned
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

// The connections that occupy the table: neither empty nor closing.
listener_occupied :: proc(s: ^Listener) -> int {
	return s.occupied
}

// Handshakes whose address was never validated, by Retry or by the client's
// Handshake packets: what spoofed Initials can fill.
listener_unvalidated :: proc(s: ^Listener) -> int {
	return s.lists[.Unvalidated].count
}

// The connections at from's address on this listener.
listener_address_count :: proc(s: ^Listener, from: net.Endpoint) -> int {
	return listener_address_marked(s, listener_address_mark(from.address))
}

// The connections at from's address on every listener of the port.
listener_port_address_count :: proc(s: ^Listener, from: net.Endpoint) -> int {
	count := listener_address_count(s, from)

	if s.hooks.address_count != nil && s.shards > 1 {
		count += s.hooks.address_count(s.hooks.user, listener_address_mark(from.address))
	}

	return count
}

// The key of every listener's address marks: one for the process, so the
// listeners of a port agree on a mark, and random, so a client choosing its
// source addresses cannot make them share one.
listener_address_key: [16]u8

when ODIN_TEST {
	// listener_address_mark's hashes on this thread.
	@(thread_local)
	address_marks_hashed: int
}

listener_address_key_once: sync.Once

// A nonzero 32-bit keyed hash of an address. Two addresses rarely share one;
// when they do, each counts the other's connections against its limit.
listener_address_mark :: proc(address: net.Address) -> u32 {
	sync.once_do(&listener_address_key_once, proc() {
		crypto.rand_bytes(listener_address_key[:])
	})

	address := address
	bytes: []u8

	switch &a in address {
	case net.IP4_Address:
		bytes = a[:]
	case net.IP6_Address:
		bytes = mem.slice_to_bytes(a[:])
	}

	hash := siphash.sum_bytes_1_3(bytes, listener_address_key[:])

	when ODIN_TEST {
		address_marks_hashed += 1
	}

	return max(u32(hash) ~ u32(hash >> 32), 1)
}

// Takes the entry for mark in the address map for a connection about to be
// admitted from that address, so that it counts under its address
// (max_connections_per_address, listener_address_victim) from its first
// filing. False when the map has no room: the newcomer is refused, as at a
// full table, rather than admitted and counted under no address.
listener_address_reserve :: proc(s: ^Listener, mark: u32) -> bool {
	sync.mutex_lock(&s.addresses_lock)
	defer sync.mutex_unlock(&s.addresses_lock)
	_, entry, inserted, error := map_entry(&s.addresses, mark)

	if error != nil {
		return false
	}

	if inserted {
		entry^ = { unvalidated = { head = -1, tail = -1 } }
	}

	entry.reserved += 1

	return true
}

// Gives back a reservation: the connection it was taken for was filed, or
// was not admitted. The entry goes once nothing counts under it or holds it.
listener_address_unreserve :: proc(s: ^Listener, mark: u32) {
	sync.mutex_lock(&s.addresses_lock)
	defer sync.mutex_unlock(&s.addresses_lock)
	entry := &s.addresses[mark]
	assert(entry.reserved > 0)
	entry.reserved -= 1

	if entry.count == 0 && entry.reserved == 0 {
		delete_key(&s.addresses, mark)
	}
}

// The connections of this listener whose address has mark, from any
// listener of the port's thread.
listener_address_marked :: proc(s: ^Listener, mark: u32) -> int {
	sync.mutex_lock(&s.addresses_lock)
	defer sync.mutex_unlock(&s.addresses_lock)

	return s.addresses[mark].count
}

// The slot of the least recently touched handshake at from's address whose
// address was never validated, or -1.
listener_address_victim :: proc(s: ^Listener, from: net.Endpoint) -> int {
	sync.mutex_lock(&s.addresses_lock)
	defer sync.mutex_unlock(&s.addresses_lock)
	entry, found := s.addresses[listener_address_mark(from.address)]

	if !found || entry.unvalidated.head < 0 {
		return -1
	}

	// A mark two addresses share holds both; only one of from's address is
	// given up.
	for i := list_front(entry.unvalidated); i >= 0; i = s.slots[i].links[.Address].next {
		listener_table_visit()

		if p := s.peers[i]; p != nil && p.have_peer && p.peer.address == from.address {
			return int(i)
		}
	}

	return -1
}

// Whether a listener without its own Retry store challenges new connections
// now: its table is full, or unvalidated handshakes hold more than half of it.
listener_pressed :: proc(s: ^Listener) -> bool {
	return listener_occupied(s) >= s.capacity || 2 * listener_unvalidated(s) > s.capacity
}

// The class the connection in slot i belongs in now.
listener_class_of :: proc(s: ^Listener, i: int) -> Slot_Class {
	p := s.peers[i]

	switch {
	case p == nil:
		return .Empty
	case p.dead:
		return .Dead
	case p.adopted:
		if s.hooks.in_flight != nil && s.hooks.in_flight(p) {
			return .Busy
		}

		return .Idle
	case p.complete:
		return .Complete
	case p.validated || p.retry.validated:
		return .Validated
	}

	return .Unvalidated
}

// The slot at the front of l, or -1. By its count, so that the lists of a
// Listener never readied (listener_table_init), whose heads are zero, are
// empty.
list_front :: proc(l: Slot_List) -> i32 {
	return l.head if l.count > 0 else -1
}

// Adds slot i at the back of l, through its links of chain.
list_push :: proc(s: ^Listener, l: ^Slot_List, i: i32, chain: Slot_Chain) {
	s.slots[i].links[chain] = { prev = l.tail if l.count > 0 else -1, next = -1 }

	if l.count > 0 {
		s.slots[l.tail].links[chain].next = i
	} else {
		l.head = i
	}

	l.tail = i
	l.count += 1
}

// Takes slot i out of l, through its links of chain.
list_unlink :: proc(s: ^Listener, l: ^Slot_List, i: i32, chain: Slot_Chain) {
	assert(l.count > 0)
	links := s.slots[i].links[chain]

	if links.prev >= 0 {
		s.slots[links.prev].links[chain].next = links.next
	} else {
		l.head = links.next
	}

	if links.next >= 0 {
		s.slots[links.next].links[chain].prev = links.prev
	} else {
		l.tail = links.prev
	}

	s.slots[i].links[chain] = { -1, -1 }
	l.count -= 1
}

// Moves slot i to the back of l.
list_requeue :: proc(s: ^Listener, l: ^Slot_List, i: i32, chain: Slot_Chain) {
	if l.tail != i {
		list_unlink(s, l, i, chain)
		list_push(s, l, i, chain)
	}
}

// Takes slot i out of its class's list, its address's count and list.
listener_slot_unlink :: proc(s: ^Listener, i: int, keep_entry := false) {
	slot := &s.slots[i]

	if slot.class != .Empty {
		list_unlink(s, &s.lists[slot.class], i32(i), .Class)

		if slot.class != .Dead {
			s.occupied -= 1
		}
	}

	if slot.mark != 0 {
		sync.mutex_lock(&s.addresses_lock)
		entry := &s.addresses[slot.mark]

		if slot.class == .Unvalidated {
			list_unlink(s, &entry.unvalidated, i32(i), .Address)
		}

		entry.count -= 1

		// A connection filed again under the same address keeps the entry it
		// is about to rejoin: taking it again could fail for want of room.
		if entry.count == 0 && entry.reserved == 0 && !keep_entry {
			delete_key(&s.addresses, slot.mark)
		}

		sync.mutex_unlock(&s.addresses_lock)
	}

	slot.class = .Empty
	slot.mark = 0
}

// Files the connection in slot i where it belongs now: its class's list, the
// occupied count, its address's count, and the index under its keys. Called
// whenever it may have changed: admitted, a datagram taken in (touched), a
// pass of service. A handshake goes to the back of its lists when touched,
// so their fronts are the least recently touched; an established
// connection, when it goes idle, so the idle list's front has been quiet
// the longest.
listener_slot_update :: proc(s: ^Listener, i: int, touched := false) {
	// A table its owner filled itself (a server stepped without listen) has
	// no slots to file in.
	if i >= len(s.slots) {
		return
	}

	p := s.peers[i]
	class := listener_class_of(s, i)
	mark: u32 = 0

	slot := &s.slots[i]

	if p != nil && !p.dead && p.have_peer {
		if slot.peer_mark == 0 {
			slot.peer_mark = listener_address_mark(p.peer.address)
		}

		mark = slot.peer_mark
	}

	// The order of admission changes only as a handshake enters its first
	// class or leaves the unvalidated one.
	was := slot.class

	if was == .Unvalidated && class != .Unvalidated {
		list_unlink(s, &s.admission_order, i32(i), .Admitted)
	} else if was == .Empty && class == .Unvalidated {
		list_push(s, &s.admission_order, i32(i), .Admitted)
	}

	if slot.class == class && slot.mark == mark {
		// Touched, a handshake goes to the back of its lists.
		if touched && (class == .Unvalidated || class == .Validated) {
			list_requeue(s, &s.lists[class], i32(i), .Class)

			if class == .Unvalidated && mark != 0 {
				sync.mutex_lock(&s.addresses_lock)
				entry := &s.addresses[mark]
				list_requeue(s, &entry.unvalidated, i32(i), .Address)
				sync.mutex_unlock(&s.addresses_lock)
			}
		}

	} else {
		listener_slot_unlink(s, i, keep_entry = mark != 0 && mark == slot.mark)

		if class != .Empty {
			list_push(s, &s.lists[class], i32(i), .Class)

			if class != .Dead {
				s.occupied += 1
			}
		}

		if mark != 0 {
			sync.mutex_lock(&s.addresses_lock)
			_, entry, inserted, error := map_entry(&s.addresses, mark)
			// The listener admits a connection only once its address has an
			// entry (listener_address_reserve), and a connection filed again
			// keeps it: the entry is there, and taking it allocates nothing.
			assert(error == nil, "an admitted connection's address has no entry")

			if inserted {
				entry^ = { unvalidated = { head = -1, tail = -1 } }
			}

			entry.count += 1

			if class == .Unvalidated {
				list_push(s, &entry.unvalidated, i32(i), .Address)
			}

			slot.mark = mark
			sync.mutex_unlock(&s.addresses_lock)
		}

		slot.class = class
	}

	if p != nil {
		listener_index_sync(s, i)
	}
}

// A slot for a newcomer: one a connection left, or a new one while the
// table is below capacity. -1 when it is full or the allocator refused.
listener_slot_take :: proc(s: ^Listener) -> int {
	if n := len(s.free); n > 0 {
		i := s.free[n - 1]
		pop(&s.free)
		return int(i)
	}

	if len(s.peers) >= s.capacity || !listener_table_grow(s) {
		return -1
	}

	i := len(s.peers) - 1

	return i
}

// Adds one slot to the table, growing its arrays by half again (at least
// 16) as they fill. False when the allocator refused.
listener_table_grow :: proc(s: ^Listener) -> bool {
	n := len(s.peers)

	if n == s.table_size {
		size := min(s.capacity, max(16, n + n / 2))
		peers, pe := make([]^Server_Conn, size, s.allocator)
		touched, te := make([]time.Tick, size, s.allocator)
		slots, se := make([]Listener_Slot, size, s.allocator)

		// The free stack holds every slot at most: a slot given back never
		// waits on the allocator.
		fe := reserve(&s.free, size)

		refused := pe != nil || te != nil || se != nil || fe != nil

		if !refused && s.hooks.grow != nil {
			refused = !s.hooks.grow(s.hooks.user, size)
		}

		if refused {
			delete(peers, s.allocator)
			delete(touched, s.allocator)
			delete(slots, s.allocator)
			return false
		}

		copy(peers, s.peers)
		copy(touched, s.touched)
		copy(slots, s.slots)
		listener_table_free(s)
		s.peers, s.touched, s.slots = peers[:n], touched[:n], slots[:n]
		s.table_size = size
	}

	s.peers = mem.slice_ptr(raw_data(s.peers), n + 1)
	s.touched = mem.slice_ptr(raw_data(s.touched), n + 1)
	s.slots = mem.slice_ptr(raw_data(s.slots), n + 1)
	s.peers[n] = nil
	s.touched[n] = {}
	s.slots[n] = {}

	for &links in s.slots[n].links {
		links = { -1, -1 }
	}

	return true
}

// Readies an empty table of capacity max_connections (LISTENER_CONNECTIONS
// for zero) over context.allocator: its slots are made as connections come.
listener_table_init :: proc(s: ^Listener) {
	s.capacity = s.max_connections

	if s.capacity == 0 {
		s.capacity = LISTENER_CONNECTIONS
	}

	s.allocator = context.allocator
	s.free = make([dynamic]i32, s.allocator)
	s.addresses = make(map[u32]Listener_Address, 16, s.allocator)
	index_init(&s.index, s.allocator)
	s.occupied = 0
	s.unindexed = 0
	s.retrying = { head = -1, tail = -1 }
	s.admission_order = { head = -1, tail = -1 }

	for &l in s.lists {
		l = { head = -1, tail = -1 }
	}
}

// Frees the table, its lists, address map and index. The connections still
// in it are the caller's. Idempotent.
listener_table_destroy :: proc(s: ^Listener) {
	listener_table_free(s)
	delete(s.free)
	s.free = nil
	delete(s.addresses)
	s.addresses = nil
	index_destroy(&s.index)
	s.occupied = 0
	s.unindexed = 0
	s.retrying = { head = -1, tail = -1 }
	s.admission_order = { head = -1, tail = -1 }

	for &l in s.lists {
		l = { head = -1, tail = -1 }
	}
}

// The bytes the table's own structures hold: its slot arrays, free list and
// index. They grow with the most connections it held, and stay.
listener_table_bytes :: proc(s: ^Listener) -> int {
	per_slot := size_of(^Server_Conn) + size_of(time.Tick) + size_of(Listener_Slot)
	entries := len(s.index.current.entries) + len(s.index.old.entries)
	index := entries * size_of(Index_Entry) + index_record_bytes(&s.index)

	return s.table_size * per_slot + cap(s.free) * size_of(i32) + index
}

// Frees the table's arrays, all table_size of them.
listener_table_free :: proc(s: ^Listener) {
	if s.table_size == 0 {
		return
	}

	delete(mem.slice_ptr(raw_data(s.peers), s.table_size), s.allocator)
	delete(mem.slice_ptr(raw_data(s.touched), s.table_size), s.allocator)
	delete(mem.slice_ptr(raw_data(s.slots), s.table_size), s.allocator)
	s.peers, s.touched, s.slots = nil, nil, nil
	s.table_size = 0
}

// Puts conn in slot i (listener_slot_take) and files it.
// reserved_mark is the address entry admission reserved for the connection
// (listener_address_reserve), zero for none: the filing counts it under that
// address, and the reservation is given back whether or not it did (a table
// without slots, a connection already dead), so an entry never outlives
// what it holds.
listener_slot_fill :: proc(s: ^Listener, i: int, conn: ^Server_Conn, reserved_mark: u32 = 0) {
	assert(s.peers[i] == nil)
	s.peers[i] = conn
	conn.index = i
	listener_slot_update(s, i)

	if reserved_mark != 0 {
		listener_address_unreserve(s, reserved_mark)
	}
}

// The connection in slot i leaves the table, however it leaves: out of the
// index, its list and its address, and the slot is free for a newcomer.
// The caller frees the connection after.
listener_slot_leave :: proc(s: ^Listener, i: int) {
	if s.peers[i] == nil {
		return
	}

	if i >= len(s.slots) {
		s.peers[i] = nil
		return
	}

	listener_index_forget(s, i)
	listener_retry_note(s, i, false)

	if s.slots[i].class == .Unvalidated {
		list_unlink(s, &s.admission_order, i32(i), .Admitted)
	}

	listener_slot_unlink(s, i)
	s.slots[i].peer_mark = 0
	s.peers[i] = nil
	append(&s.free, i32(i))
}

// The slot a newcomer may take, or -1. Nothing is freed here. A handshake
// that never proved its address goes first, the least recently touched;
// then a proven one that went quiet; with none, an established connection
// with nothing in flight, the one quiet the longest. A newcomer that did
// not prove its address (newcomer_validated false) takes no established
// connection's slot, and displaces no handshake admitted less than
// LISTENER_EVICT_QUIET ago: spoofed Initials would otherwise take the slots
// of real handshakes still under way. Their age is their admission's, which
// a client cannot renew the way it touches a handshake by sending again.
listener_evict_candidate :: proc(s: ^Listener, newcomer_validated: bool = true) -> int {
	// Ages on the monotonic clock: a step of the wall clock makes no
	// handshake young or old.
	now := turn_clock_tick()

	young :: proc(p: ^Server_Conn, now: time.Tick) -> bool {
		return time.tick_diff(p.admitted, now) < LISTENER_EVICT_QUIET
	}

	if i := list_front(s.lists[.Unvalidated]); i >= 0 {
		listener_table_visit()

		if newcomer_validated || !young(s.peers[i], now) {
			return int(i)
		}

		// The front of the order of admission began the longest ago: when
		// it is young, so is every other.
		listener_table_visit()

		if oldest := list_front(s.admission_order); !young(s.peers[oldest], now) {
			return int(oldest)
		}
	}

	// A handshake whose address is proven and that is still moving is not
	// given up: with Retry every newcomer is proven, and each would evict
	// the one before it. Only one that has gone quiet is.
	if i := list_front(s.lists[.Validated]); i >= 0 {
		listener_table_visit()
		quiet := time.tick_diff(s.touched[i], now) >= LISTENER_EVICT_QUIET

		if quiet && (newcomer_validated || !young(s.peers[i], now)) {
			return int(i)
		}
	}

	if !newcomer_validated {
		return -1
	}

	// Request bytes taken in within this receive turn, before the next pass
	// of service, make an idle connection busy: it is filed as busy here.
	// Each move is a change of state, so the walk is paid for by the turns
	// that made them.
	for i := list_front(s.lists[.Idle]); i >= 0; i = list_front(s.lists[.Idle]) {
		listener_table_visit()

		if s.hooks.in_flight == nil || !s.hooks.in_flight(s.peers[i]) {
			return int(i)
		}

		listener_slot_update(s, int(i))
	}

	return -1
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

	listener_slot_leave(s, victim)
	// The slot goes to the newcomer, not to the free list.
	assert(s.free[len(s.free) - 1] == i32(victim))
	pop(&s.free)

	if s.hooks.evict != nil {
		s.hooks.evict(s.hooks.user, p)
	}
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

	listener_table_init(s)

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
	}

	s.ecn_capable = net.udp_enable_ecn(fd, family)
	s.auto_retry_ready = listener_auto_retry(s)

	if s.receive_wanted > 0 {
		_ = net.set_option(fd, .Receive_Buffer_Size, s.receive_wanted)
	}

	// The system caps the request, or refuses it, without failing: what it
	// granted is read back, so a host can compare it with what was asked
	// (h3_server_stats).
	granted, read := socket_receive_buffer(fd)
	assert(read, "getsockopt SO_RCVBUF on a UDP socket")
	s.receive_granted = granted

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

	listener_table_destroy(s)

	s.draining = false

	if s.inbox != nil {
		free(s.inbox, s.allocator)
		s.inbox = nil
	}

	if s.received != nil {
		free(s.received, s.allocator)
		s.received = nil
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

	if s.unindexed > 0 {
		listener_index_retry(s)
	}

	// Record pages used under a quarter give the last back, a few records a
	// step, outside any walk of a connection's chain.
	index_compact(&s.index, s, listener_record_moved)

	packet: [CONNECTION_MAX_RECEIVE]u8 = ---
	n, from, metadata, e := listener_receive(s, packet[:])
	outer_tick, outer_wall := turn_begin()
	defer turn_end(outer_tick, outer_wall)
	now := turn_clock_tick()
	consumed = e == nil || n > 0

	if received := s.hooks.received; received != nil {
		received(s.hooks.user, consumed)
	}

	if e == nil && n > 0 {
		view, _, de := packet_decode_v1(packet[:n], SERVER_CID_LEN)

		if de == .Unsupported_Version {
			_ = version_negotiation_reply(s.socket, from, packet[:n])
		} else if de == .None {
			// A peer that owns the id but refuses the source does not end the
			// search: another may accept it. A datagram for an id some peer
			// owns is never a new connection, nor a stateless reset: it is
			// dropped.
			cid := view.invariant.destination_id
			index, owned := listener_route(s, cid, view.kind, from)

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
					listener_occupied(s) < min(s.retry_above, s.capacity)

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
								listener_occupied(s) < min(s.retry_above, s.capacity)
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
						index = listener_slot_take(s)
					}

					// A connection in its closing state gives its slot up.
					if index < 0 && list_front(s.lists[.Dead]) >= 0 {
						index = int(list_front(s.lists[.Dead]))
						evict = true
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

						if !evict {
							append(&s.free, i32(index))
						}

						index = -1
					}

					// It counts under its address from admission: an address
					// map with no room for it refuses it, as a full table does.
					address_mark := listener_address_mark(from.address)

					if index >= 0 && !listener_address_reserve(s, address_mark) {
						if reserved && s.hooks.release_reservation != nil {
							s.hooks.release_reservation(s.hooks.user, reserved)
						}

						if admission.validated && s.hooks.refuse != nil {
							s.hooks.refuse(s.hooks.user, packet[:n], from, metadata, admission)
						}

						if !evict {
							append(&s.free, i32(index))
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
							listener_address_unreserve(s, address_mark)

							// A slot taken for it goes back.
							if !evict && index >= 0 {
								append(&s.free, i32(index))
							}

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
							conn.admitted = now
							s.serials += 1
							conn.serial = s.serials
							conn.index = index

							if s.hooks.bound != nil {
								s.hooks.bound(conn)
							}

							// Its address's mark, hashed once, for the entry
							// reserved under it.
							if index < len(s.slots) {
								s.slots[index].peer_mark = address_mark
							}

							listener_slot_fill(s, index, conn, address_mark)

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

				// The datagram may have changed its class, its address and
				// its keys (ids issued and retired, a reset token in use).
				if s.peers[index] == p {
					listener_slot_update(s, index, touched = true)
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

	// The index names the connections whose peer gave the token the
	// datagram ends with; each checks it as before, in constant time.
	detected := false
	candidates: [INDEX_KEY_SLOTS]u32
	n := index_lookup(&s.index, .Reset_Token, packet[len(packet) - 16:], candidates[:])

	for slot in candidates[:min(n, len(candidates))] {
		p := s.peers[slot]

		if p != nil && p.adopted && observe_unrouted_reset(&p.transport, packet) {
			if s.hooks.reset_terminal != nil {
				s.hooks.reset_terminal(p)
			}

			if s.peers[slot] == p {
				listener_slot_update(s, int(slot))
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

	// The id may be one the index lacks: a reset would end its connection.
	if s.unindexed > 0 {
		return
	}

	inv, ie := invariant_decode(packet, SERVER_CID_LEN)

	if ie == .None {
		cid := inv.destination_id
		candidates: [INDEX_KEY_SLOTS]u32
		n := index_lookup(&s.index, .Connection_Id, cid, candidates[:])

		for slot in candidates[:min(n, len(candidates))] {
			p := s.peers[slot]

			if p == nil { continue }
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

// Spends a refusal for the address-validated client at from: one from its
// address's budget, then one from the listener's. An address spends from its
// own budget whatever it is refused for (its max_per_address, a full table,
// the handshake cap, the memory stop line), so a client that keeps sending
// Initials spends at most LISTENER_ADDRESS_REFUSAL_BURST, then
// LISTENER_ADDRESS_REFUSAL_PER_SECOND, of the listener's budget and leaves
// the rest to every other client. Both budgets are this listener's: a client
// that the kernel spreads over the listeners of a port (Listener.shards) has
// one on each, as each listener has its own LISTENER_REFUSAL_BURST, so its
// share of each listener's budget is the same.
listener_refusal_take :: proc(s: ^Listener, from: net.Endpoint, now_ms: i64) -> bool {
	address := listener_refusal_address(s, from.address, now_ms)

	if !reset_rate_take(
		address,
		LISTENER_ADDRESS_REFUSAL_PER_SECOND,
		LISTENER_ADDRESS_REFUSAL_BURST,
		now_ms,
	) {
		return false
	}

	if !reset_rate_take(
		&s.refusals,
		LISTENER_REFUSAL_PER_SECOND,
		LISTENER_REFUSAL_BURST,
		now_ms,
	) {
		// Nothing is sent, so the address gets back what it spent.
		address.tokens += 1000
		assert(address.tokens <= u64(LISTENER_ADDRESS_REFUSAL_BURST) * 1000)
		return false
	}

	return true
}

// The refusal budget of address, from a table of LISTENER_REFUSAL_ADDRESSES
// that never grows. Entries are taken in order and never given back, so the
// used ones come first. An address not in a full table takes the entry spent
// from the longest ago, with a full budget; the address that held it starts
// again from a full budget when it is next refused. A full table so never
// silences a client: at worst an address gets its burst again, from the
// listener's budget, which still bounds what is sent.
listener_refusal_address :: proc(s: ^Listener, address: net.Address, now_ms: i64) -> ^Reset_Rate {
	assert(address != nil)
	oldest := 0

	for &entry, i in s.refusal_addresses {
		if !entry.used {
			oldest = i
			break
		}

		if entry.peer.address == address {
			return &entry
		}

		if entry.at < s.refusal_addresses[oldest].at {
			oldest = i
		}
	}

	entry := &s.refusal_addresses[oldest]
	entry^ = {
		used   = true,
		peer   = { address = address },
		tokens = u64(LISTENER_ADDRESS_REFUSAL_BURST) * 1000,
		at     = now_ms,
	}

	return entry
}

// Refuses the connection an address-validated client Initial asks for,
// keeping nothing: CONNECTION_REFUSED (RFC 9000 section 20.1) in an Initial
// sealed with the keys of the client's Destination Connection ID, from a
// buffer on the stack. The client stops at once instead of waiting out its
// handshake timeout. Refusals are limited to LISTENER_REFUSAL_BURST, then
// LISTENER_REFUSAL_PER_SECOND, and each address to a budget of its own
// (listener_refusal_take); past that nothing is sent and the client's own
// timeout ends it. True when the refusal went out.
listener_refuse_stateless :: proc(s: ^Listener, packet: []u8, from: net.Endpoint) -> bool {
	view, _, de := packet_decode_v1(packet, SERVER_CID_LEN)

	if de != .None || view.kind != .Initial {
		return false
	}

	now_ms := i64(turn_clock_tick()._nsec / i64(time.Millisecond))

	if !listener_refusal_take(s, from, now_ms) {
		s.refusals_limited += 1
		return false
	}

	reply: [128]u8
	destination := view.invariant.destination_id
	source := view.invariant.source_id
	n, e := initial_close_seal(reply[:], destination, source, 0x02)
	// The decoder takes IDs of at most 20 octets, and 128 octets hold the
	// largest reply (initial_close_size, at most 70).
	assert(e == .None)
	_, se := net.send_udp(s.socket, reply[:n], from)

	if se != nil {
		return false
	}

	s.refusals_sent += 1

	return true
}
