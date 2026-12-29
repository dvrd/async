package quic

import "base:runtime"
import "core:crypto"
import "core:crypto/siphash"
import "shared:async/budget"
import async "shared:async/runtime"
import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:time"

SERVER_CID_LEN :: 16
LISTENER_CONNECTIONS :: 32

LISTENER_SHARD_BYTE :: 2
LISTENER_INBOX :: 16

#assert(LISTENER_SHARD_BYTE < SERVER_CID_LEN)

Listener_Datagram :: struct {
	bytes:    [CONNECTION_MAX_RECEIVE]u8,
	n:        int,
	from:     net.Endpoint,
	local:    net.Address,
	metadata: net.UDP_Metadata,
}

Listener_Inbox :: struct {
	mutex: sync.Mutex,
	slots: [LISTENER_INBOX]Listener_Datagram,
	head:  int,
	count: int,
}

LISTENER_KEYS :: 3 + 2 * CID_SLOTS

Listener_Key :: struct {
	kind: Index_Kind,
	len:  u8,
	key:  [INDEX_KEY_BYTES]u8,
}

Slot_Class :: enum u8 {
	Empty,
	Unvalidated,
	Validated,
	Complete,
	Idle,
	Busy,
	Dead,
}

Slot_List :: struct {
	head, tail: i32,
	count:      int,
}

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
	mark:        u32,
	peer_mark:   u32,
	retrying:    bool,
}

Listener_Address :: struct {
	count:       int,
	reserved:    int,
	unvalidated: Slot_List,
}

LISTENER_RECEIVE_STEPS :: 32
LISTENER_REFUSAL_BURST :: 64
LISTENER_REFUSAL_PER_SECOND :: 64
LISTENER_ADDRESS_REFUSAL_BURST :: 4
LISTENER_ADDRESS_REFUSAL_PER_SECOND :: 1
LISTENER_REFUSAL_ADDRESSES :: 64
LISTENER_EVICT_QUIET :: time.Second
LISTENER_RETRY_MAX_AGE :: i64(30)

Handshake_Admission :: enum u8 {
	Admitted,
	Deferred,
	Refused,
}

Retry_Admission :: struct {
	validated: bool,
	claims:    Retry_Claims,
	refused:   bool,
}

Server_Conn :: struct {
	user:                                           rawptr,
	transport:                                      Connection,
	adopted, dead, have_peer, complete, validated: bool,
	early_started, early_confirmed:                bool,
	have_handshake, have_socket, ecn_capable:      bool,
	handshake_held:                                bool,
	peer, incoming_peer:                           net.Endpoint,
	local:                                         net.Address,
	incoming_metadata:                             net.UDP_Metadata,
	scid:                                          [SERVER_CID_LEN]u8,
	odcid:                                         [20]u8,
	odcid_len:                                     int,
	keys:                                          u32,
	keys_unrecorded:                               u8,
	retry:                                         Retry_Admission,
	admitted:                                      time.Tick,
	request_quiet_at:                              i64,
	bytes_in:                                      int,
	socket:                                        net.UDP_Socket,
	serial:                                        u64,
	index:                                         int,
}

Listener_Hooks :: struct {
	user:                rawptr,
	may_admit:           proc(user: rawptr, reserved: ^bool) -> Handshake_Admission,
	pressed:             proc(user: rawptr) -> bool,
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
		local: net.Address,
		metadata: net.UDP_Metadata,
		admission: Retry_Admission,
	),
	close_refused:       proc(conn: ^Server_Conn),
	service:             proc(s: ^Listener, complete: bool),
	in_flight:           proc(conn: ^Server_Conn) -> bool,
	authenticated:       proc(datagram: []u8) -> (Packet_View, bool),
	admit_retry: proc(
		tokens: ^Retry_Tokens,
		socket: net.UDP_Socket,
		view: Packet_View,
		peer: net.Endpoint,
		local: net.Address,
		datagram_size: int,
		reset: ^Reset_Secrets,
		shard: Maybe(u8),
	) -> (Retry_Admission, bool),
	reset_terminal:      proc(conn: ^Server_Conn),
	receive: proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error),
	received:            proc(user: rawptr, consumed: bool),
	forward: proc(
		user: rawptr,
		shard: int,
		packet: []u8,
		from: net.Endpoint,
		local: net.Address,
		metadata: net.UDP_Metadata,
	) -> bool,
	address_count: proc(user: rawptr, mark: u32) -> int,
	grow:          proc(user: rawptr, size: int) -> bool,
}

Listener :: struct {
	endpoint:              net.Endpoint,
	max_connections:       int,
	max_per_address:       int,
	retry_above:           int,
	receive_wanted:        int,
	receive_granted:       int,
	retry:                 ^Retry_Tokens,
	reset:                 ^Reset_Secrets,
	allocator:             mem.Allocator,
	socket:                net.UDP_Socket,
	have_socket, draining: bool,
	ecn_capable:           bool,
	admitted:              u64,
	evicted:               u64,
	refused_address:       u64,
	refused_capacity:      u64,
	planned:               bool,
	evicted_idle:          u64,
	refusals_sent:         u64,
	refusals_limited:      u64,
	refusals:              Reset_Rate,
	refusal_addresses:     [LISTENER_REFUSAL_ADDRESSES]Reset_Rate,
	serials:               u64,
	capacity:              int,
	table_size:            int,
	peers:                 []^Server_Conn,
	touched:               []time.Tick,
	slots:                 []Listener_Slot,
	free:                  [dynamic]i32,
	lists:                 [Slot_Class]Slot_List,
	admission_order:       Slot_List,
	occupied:              int,
	unindexed:             int,
	retrying:              Slot_List,
	addresses:             map[u32]Listener_Address,
	addresses_lock:        sync.Mutex,
	index:                 Listener_Index,
	auto_retry:            Retry_Tokens,
	auto_retry_ready:      bool,
	hooks:                 Listener_Hooks,
	shard, shards:         int,
	inbox:                 ^Listener_Inbox,
	inbox_next:            bool,
	line:                  Listener_Line,
	received:              ^Receive_Batch,
	keys:                  Key_Cache,
	key_pool:              ^budget.Block_Pool,
}

when ODIN_TEST {
	@(thread_local)
	listener_table_visits: int
}

listener_table_visit :: #force_inline proc "contextless" () {
	when ODIN_TEST {
		listener_table_visits += 1
	}
}

listener_cid_shard :: proc(s: ^Listener) -> Maybe(u8) {
	if s.shards < 2 {
		return nil
	}

	return u8(s.shard)
}

cid_mark :: proc(cid: []u8, shard: Maybe(u8)) {
	if index, marked := shard.?; marked {
		assert(len(cid) > LISTENER_SHARD_BYTE)
		cid[LISTENER_SHARD_BYTE] = index
	}
}

listener_deliver :: proc(
	s: ^Listener,
	packet: []u8,
	from: net.Endpoint,
	local: net.Address,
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
	slot.local = local
	slot.metadata = metadata
	sync.atomic_store(&inbox.count, inbox.count + 1)

	return true
}

listener_inbox_take :: proc(
	s: ^Listener,
	buf: []u8,
) -> (
	n: int,
	from: net.Endpoint,
	local: net.Address,
	metadata: net.UDP_Metadata,
	taken: bool,
) {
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
	local = slot.local
	metadata = slot.metadata
	inbox.head = (inbox.head + 1) % LISTENER_INBOX
	sync.atomic_store(&inbox.count, inbox.count - 1)

	return n, from, local, metadata, true
}

listener_forward :: proc(
	s: ^Listener,
	view: Packet_View,
	packet: []u8,
	from: net.Endpoint,
	local: net.Address,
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

	return s.hooks.forward(s.hooks.user, target, packet, from, local, metadata)
}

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

listener_index_retry :: proc(s: ^Listener) {
	for i := list_front(s.retrying); i >= 0; i = list_front(s.retrying) {
		listener_index_sync(s, int(i))

		if s.slots[i].retrying {
			list_requeue(s, &s.retrying, i, .Retry)
			return
		}
	}
}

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
	return s.occupied
}

listener_unvalidated :: proc(s: ^Listener) -> int {
	return s.lists[.Unvalidated].count
}

listener_address_count :: proc(s: ^Listener, from: net.Endpoint) -> int {
	return listener_address_marked(s, listener_address_mark(from.address))
}

listener_port_address_count :: proc(s: ^Listener, from: net.Endpoint) -> int {
	count := listener_address_count(s, from)

	if s.hooks.address_count != nil && s.shards > 1 {
		count += s.hooks.address_count(s.hooks.user, listener_address_mark(from.address))
	}

	return count
}

listener_address_key: [16]u8

when ODIN_TEST {
	@(thread_local)
	address_marks_hashed: int
}

listener_address_key_once: sync.Once

listener_address_mark :: proc(address: net.Address) -> u32 {
	sync.once_do(&listener_address_key_once, proc() {
		crypto.rand_bytes(listener_address_key[:])
	})

	key := async.address_limit_key(address)
	bytes: []u8

	switch &a in key {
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

listener_address_marked :: proc(s: ^Listener, mark: u32) -> int {
	sync.mutex_lock(&s.addresses_lock)
	defer sync.mutex_unlock(&s.addresses_lock)

	return s.addresses[mark].count
}

listener_address_victim :: proc(s: ^Listener, from: net.Endpoint) -> int {
	sync.mutex_lock(&s.addresses_lock)
	defer sync.mutex_unlock(&s.addresses_lock)
	entry, found := s.addresses[listener_address_mark(from.address)]

	if !found || entry.unvalidated.head < 0 {
		return -1
	}

	key := async.address_limit_key(from.address)

	for i := list_front(entry.unvalidated); i >= 0; i = s.slots[i].links[.Address].next {
		listener_table_visit()
		p := s.peers[i]

		if p != nil && p.have_peer && async.address_limit_key(p.peer.address) == key {
			return int(i)
		}
	}

	return -1
}

listener_handshakes_pressed :: proc(s: ^Listener) -> bool {
	return s.hooks.pressed != nil && s.hooks.pressed(s.hooks.user)
}

listener_pressed :: proc(s: ^Listener) -> bool {
	if listener_occupied(s) >= s.capacity {
		return true
	}

	return 2 * listener_unvalidated(s) > s.capacity || listener_handshakes_pressed(s)
}

listener_below_retry :: proc(s: ^Listener) -> bool {
	if s.retry_above <= 0 || listener_occupied(s) >= min(s.retry_above, s.capacity) {
		return false
	}

	return !listener_handshakes_pressed(s)
}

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

list_front :: proc(l: Slot_List) -> i32 {
	return l.head if l.count > 0 else -1
}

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

list_requeue :: proc(s: ^Listener, l: ^Slot_List, i: i32, chain: Slot_Chain) {
	if l.tail != i {
		list_unlink(s, l, i, chain)
		list_push(s, l, i, chain)
	}
}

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

		if entry.count == 0 && entry.reserved == 0 && !keep_entry {
			delete_key(&s.addresses, slot.mark)
		}

		sync.mutex_unlock(&s.addresses_lock)
	}

	slot.class = .Empty
	slot.mark = 0
}

listener_slot_update :: proc(s: ^Listener, i: int, touched := false) {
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

	was := slot.class

	if was == .Unvalidated && class != .Unvalidated {
		list_unlink(s, &s.admission_order, i32(i), .Admitted)
	} else if was == .Empty && class == .Unvalidated {
		list_push(s, &s.admission_order, i32(i), .Admitted)
	}

	if slot.class == class && slot.mark == mark {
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

LISTENER_INDEX_RECORDS :: 1 + CID_SLOTS

listener_table_reserve :: proc(s: ^Listener, connections: int) -> bool {
	n := min(connections, s.capacity)
	s.capacity = n
	s.planned = true

	if n > s.table_size && !listener_table_resize(s, n) {
		return false
	}

	sync.mutex_lock(&s.addresses_lock)
	reserved := reserve(&s.addresses, listener_address_capacity(n))
	sync.mutex_unlock(&s.addresses_lock)

	if reserved != nil {
		return false
	}

	return index_reserve(&s.index, n * LISTENER_INDEX_RECORDS)
}

listener_address_capacity :: proc(connections: int) -> int {
	return connections * 4 / 3 + 2
}

listener_reserve_bytes :: proc(connections: int) -> int {
	per_slot := size_of(^Server_Conn) + size_of(time.Tick) + size_of(Listener_Slot) + size_of(i32)
	addresses := uintptr(1)

	for addresses < uintptr(listener_address_capacity(connections)) {
		addresses *= 2
	}

	info := runtime.map_info(map[u32]Listener_Address)
	map_bytes := int(runtime.map_total_allocation_size(addresses, info))
	index := index_reserve_bytes(connections * LISTENER_INDEX_RECORDS)

	return connections * per_slot + map_bytes + index
}

listener_table_grow :: proc(s: ^Listener) -> bool {
	n := len(s.peers)

	if n == s.table_size && !listener_table_resize(s, min(s.capacity, max(16, n + n / 2))) {
		return false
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

listener_table_resize :: proc(s: ^Listener, size: int) -> bool {
	n := len(s.peers)
	assert(size > s.table_size)

	peers, pe := make([]^Server_Conn, size, s.allocator)
	touched, te := make([]time.Tick, size, s.allocator)
	slots, se := make([]Listener_Slot, size, s.allocator)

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

	return true
}

listener_table_init :: proc(s: ^Listener) {
	s.capacity = s.max_connections

	if s.capacity == 0 {
		s.capacity = LISTENER_CONNECTIONS
	}

	s.allocator = context.allocator
	s.free = make([dynamic]i32, s.allocator)
	s.addresses = make(map[u32]Listener_Address, 16, s.allocator)
	index_init(&s.index, s.allocator)
	key_cache_init(&s.keys, s.key_pool, s.allocator, s.capacity)
	s.occupied = 0
	s.unindexed = 0
	s.retrying = { head = -1, tail = -1 }
	s.admission_order = { head = -1, tail = -1 }

	for &l in s.lists {
		l = { head = -1, tail = -1 }
	}
}

listener_table_destroy :: proc(s: ^Listener) {
	listener_table_free(s)
	delete(s.free)
	s.free = nil
	delete(s.addresses)
	s.addresses = nil
	index_destroy(&s.index)
	key_cache_destroy(&s.keys)
	s.occupied = 0
	s.unindexed = 0
	s.retrying = { head = -1, tail = -1 }
	s.admission_order = { head = -1, tail = -1 }

	for &l in s.lists {
		l = { head = -1, tail = -1 }
	}
}

listener_table_bytes :: proc(s: ^Listener) -> int {
	per_slot := size_of(^Server_Conn) + size_of(time.Tick) + size_of(Listener_Slot)
	entries := len(s.index.current.entries) + len(s.index.old.entries) + len(s.index.spare)
	index := entries * size_of(Index_Entry) + index_record_bytes(&s.index)
	keys := s.keys.count * size_of(Key_Slot) if s.keys.pool == nil else 0

	return s.table_size * per_slot + cap(s.free) * size_of(i32) + index + keys
}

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

listener_slot_fill :: proc(s: ^Listener, i: int, conn: ^Server_Conn, reserved_mark: u32 = 0) {
	assert(s.peers[i] == nil)
	s.peers[i] = conn
	conn.index = i
	listener_slot_update(s, i)

	if reserved_mark != 0 {
		listener_address_unreserve(s, reserved_mark)
	}
}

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

listener_evict_candidate :: proc(s: ^Listener, newcomer_validated: bool = true) -> int {
	now := turn_clock_tick()

	young :: proc(p: ^Server_Conn, now: time.Tick) -> bool {
		return time.tick_diff(p.admitted, now) < LISTENER_EVICT_QUIET
	}

	if i := list_front(s.lists[.Unvalidated]); i >= 0 {
		listener_table_visit()

		if newcomer_validated || !young(s.peers[i], now) {
			return int(i)
		}

		listener_table_visit()

		if oldest := list_front(s.admission_order); !young(s.peers[oldest], now) {
			return int(oldest)
		}
	}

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

	for i := list_front(s.lists[.Idle]); i >= 0; i = list_front(s.lists[.Idle]) {
		listener_table_visit()

		if s.hooks.in_flight == nil || !s.hooks.in_flight(s.peers[i]) {
			return int(i)
		}

		listener_slot_update(s, int(i))
	}

	return -1
}

listener_evict :: proc(s: ^Listener, victim: int) {
	p := s.peers[victim]

	if p == nil {
		return
	}

	if p.dead {
	} else if p.adopted {
		s.evicted_idle += 1
	} else {
		s.evicted += 1
	}

	listener_slot_leave(s, victim)
	assert(s.free[len(s.free) - 1] == i32(victim))
	pop(&s.free)

	if s.hooks.evict != nil {
		s.hooks.evict(s.hooks.user, p)
	}
}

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

	when ODIN_OS == .Linux || ODIN_OS == .Darwin {
		if address_unspecified(s.endpoint.address) && !socket_local_address_enable(fd, family) {
			listener_close(s)
			return 0, false
		}
	}

	s.auto_retry_ready = listener_auto_retry(s)

	if s.receive_wanted > 0 {
		_ = net.set_option(fd, .Receive_Buffer_Size, s.receive_wanted)
	}

	udp_ask_send_buffer(fd)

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

listener_close :: proc(s: ^Listener) {
	if s == nil {
		return
	}

	listener_line_end(s)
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

listener_step_drained :: proc(s: ^Listener) -> (alive, drained: bool) {
	if s != nil {
		s.line.turn = !s.line.turn
	}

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
) -> (int, net.Endpoint, net.Address, net.UDP_Metadata, net.UDP_Recv_Error) {
	data, from, local, metadata, e := listener_receive_datagram(s, buf)

	if raw_data(data) != raw_data(buf) {
		copy(buf, data)
	}

	return len(data), from, local, metadata, e
}

listener_receive_datagram :: proc(
	s: ^Listener,
	buf: []u8,
) -> ([]u8, net.Endpoint, net.Address, net.UDP_Metadata, net.UDP_Recv_Error) {
	if s.line.turn {
		if n, from, local, metadata, taken := listener_line_take(s, buf); taken {
			return buf[:n], from, local, metadata, nil
		}
	}

	inbox_first := s.inbox_next
	s.inbox_next = !s.inbox_next

	if inbox_first {
		if n, from, local, metadata, taken := listener_inbox_take(s, buf); taken {
			return buf[:n], from, local, metadata, nil
		}
	}

	data, from, local, metadata, e := listener_socket_datagram(s, buf)

	if e != nil && !inbox_first {
		if held, sender, held_local, held_metadata, taken := listener_inbox_take(s, buf); taken {
			return buf[:held], sender, held_local, held_metadata, nil
		}
	}

	if e != nil {
		if held, sender, held_local, held_metadata, taken := listener_line_take(s, buf); taken {
			return buf[:held], sender, held_local, held_metadata, nil
		}
	}

	return data, from, local, metadata, e
}

listener_socket_receive :: proc(
	s: ^Listener,
	buf: []u8,
) -> (int, net.Endpoint, net.Address, net.UDP_Metadata, net.UDP_Recv_Error) {
	data, from, local, metadata, e := listener_socket_datagram(s, buf)

	if raw_data(data) != raw_data(buf) {
		copy(buf, data)
	}

	return len(data), from, local, metadata, e
}

listener_socket_datagram :: proc(
	s: ^Listener,
	buf: []u8,
) -> ([]u8, net.Endpoint, net.Address, net.UDP_Metadata, net.UDP_Recv_Error) {
	b := s.received

	if b == nil {
		one := [1]Received_Datagram{{ bytes = buf }}
		count, e := listener_receive_many(s, one[:])

		if count == 0 {
			return nil, {}, nil, {}, e
		}

		first := one[0]

		return buf[:first.n], first.from, first.local, first.metadata, first.error
	}

	if b.next == b.count {
		b.count, b.next = 0, 0
		count, e := listener_receive_many(s, b.slots[:])

		if count == 0 {
			return nil, {}, nil, {}, e
		}

		assert(count <= len(b.slots))
		b.count = count
	}

	return receive_batch_view(b)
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

@(thread_local)
turn_tick: time.Tick
@(thread_local)
turn_wall: time.Time
@(thread_local)
turn_stale: bool
@(thread_local)
turn_anchor_tick: time.Tick
@(thread_local)
turn_anchor_wall: time.Time

TURN_WALL_ANCHOR :: time.Second

turn_clock_tick :: proc() -> time.Tick {
	if turn_tick == {} {
		return async.clock_tick()
	}

	if turn_stale {
		turn_stale = false
		turn_tick = async.clock_tick()
	}

	return turn_tick
}

turn_clock_wall :: proc() -> time.Time {
	if turn_wall == {} {
		return async.clock_wall()
	}

	return turn_wall
}

turn_wall_at :: proc(tick: time.Tick) -> time.Time {
	since := time.tick_diff(turn_anchor_tick, tick)

	if turn_anchor_tick == {} || since < 0 || since >= TURN_WALL_ANCHOR {
		turn_anchor_tick = tick
		turn_anchor_wall = async.clock_wall()
		return turn_anchor_wall
	}

	return time.time_add(turn_anchor_wall, since)
}

turn_begin :: proc() -> (time.Tick, time.Time) {
	tick, wall := turn_tick, turn_wall
	turn_tick = async.clock_tick()
	turn_stale = false
	turn_wall = turn_wall_at(turn_tick)

	return tick, wall
}

turn_refresh :: proc() {
	if turn_tick != {} {
		turn_stale = true
	}
}

turn_end :: proc(tick: time.Tick, wall: time.Time) {
	turn_tick, turn_wall = tick, wall
	turn_stale = false
}

listener_step_once :: proc(s: ^Listener, finish: bool) -> (alive, consumed, attempted: bool) {
	if s == nil || !s.have_socket {
		return false, false, false
	}

	context.allocator = s.allocator

	if s.unindexed > 0 {
		listener_index_retry(s)
	}

	index_compact(&s.index, s, listener_record_moved)

	buffer: [CONNECTION_MAX_RECEIVE]u8 = ---
	packet, from, local, metadata, e := listener_receive_datagram(s, buffer[:])
	n := len(packet)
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
			_ = version_negotiation_reply(s.socket, from, local, packet[:n])
		} else if de == .None {
			cid := view.invariant.destination_id
			index, owned := listener_route(s, cid, view.kind, from)

			reset := index < 0 && !owned && listener_observe_reset(s, packet[:n])
			forwarded :=
				index < 0 &&
				!owned &&
				!reset &&
				listener_forward(s, view, packet[:n], from, local, metadata)
			refused := false

			if index < 0 && !owned && !forwarded && !reset {
				candidate: Packet_View
				authenticated := false

				if s.hooks.authenticated != nil {
					candidate, authenticated = s.hooks.authenticated(packet[:n])
				}

				admission: Retry_Admission
				allowed := false

				at_limit :=
					authenticated &&
					s.max_per_address > 0 &&
					listener_port_address_count(s, from) >= s.max_per_address

				relaxed :=
					s.retry != nil &&
					authenticated &&
					!at_limit &&
					len(candidate.token) == 0 &&
					listener_below_retry(s)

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
							local,
							n,
							s.reset,
							listener_cid_shard(s),
						)
					}

					if !allowed && tokens != nil && len(candidate.token) > 0 && !admission.refused {
						unpressed := false

						if !at_limit && s.retry != nil {
							unpressed = listener_below_retry(s)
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
								local,
								n,
								s.reset,
								listener_cid_shard(s),
							)
						}
					}

				} else if view.kind == .Initial {
					if s.hooks.admit_retry != nil {
						_, _ = s.hooks.admit_retry(
							tokens,
							s.socket,
							view,
							from,
							local,
							n,
							s.reset,
							listener_cid_shard(s),
						)
					}
				}

				address_victim := -1

				if allowed && at_limit {
					if admission.validated && !s.draining {
						address_victim = listener_address_victim(s, from)
					}

					if address_victim < 0 {
						allowed = false
						s.refused_address += 1

						if admission.validated && s.hooks.refuse != nil {
							s.hooks.refuse(
								s.hooks.user,
								packet[:n],
								from,
								local,
								metadata,
								admission,
							)
						}
					}
				}

				if allowed {
					evict := address_victim >= 0
					index = address_victim

					if index < 0 {
						index = listener_slot_take(s)
					}

					if index < 0 && list_front(s.lists[.Dead]) >= 0 {
						index = int(list_front(s.lists[.Dead]))
						evict = true
					}

					if index < 0 && !s.draining && !s.planned {
						index = listener_evict_candidate(s, admission.validated)
						evict = index >= 0
					}

					if index < 0 && s.planned {
						s.refused_capacity += 1
					}

					if index < 0 && (admission.validated || s.planned) && s.hooks.refuse != nil {
						s.hooks.refuse(
							s.hooks.user,
							packet[:n],
							from,
							local,
							metadata,
							admission,
						)
					}

					reserved := false
					verdict := Handshake_Admission.Admitted

					if index >= 0 && s.hooks.may_admit != nil {
						verdict = listener_line_admits(s, admission.validated, &reserved)
					}

					if verdict != .Admitted {
						assert(!reserved)

						if verdict == .Deferred && admission.validated && !s.draining {
							_ = listener_line_join(s, packet[:n], from, local, metadata)
						}

						if verdict == .Refused && s.hooks.refuse != nil {
							s.hooks.refuse(
								s.hooks.user,
								packet[:n],
								from,
								local,
								metadata,
								admission,
							)
						}

						if !evict {
							append(&s.free, i32(index))
						}

						index = -1
					}

					address_mark := listener_address_mark(from.address)

					if index >= 0 && !listener_address_reserve(s, address_mark) {
						if reserved && s.hooks.release_reservation != nil {
							s.hooks.release_reservation(s.hooks.user, reserved)
						}

						if admission.validated && s.hooks.refuse != nil {
							s.hooks.refuse(
								s.hooks.user,
								packet[:n],
								from,
								local,
								metadata,
								admission,
							)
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

							if s.hooks.refuse != nil {
								s.hooks.refuse(
									s.hooks.user,
									packet[:n],
									from,
									local,
									metadata,
									admission,
								)
							}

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
							conn.local = local
							conn.have_peer = true
							conn.retry = admission
							conn.admitted = now
							s.serials += 1
							conn.serial = s.serials
							conn.index = index

							if s.hooks.bound != nil {
								s.hooks.bound(conn)
							}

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
				listener_reset_reply(s, packet[:n], from, local)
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

				if s.peers[index] == p {
					listener_slot_update(s, index, touched = true)
				}

				if refused && s.hooks.close_refused != nil {
					s.hooks.close_refused(p)
				}
			}

		} else {
			listener_reset_unknown(s, packet[:n], from, local)
		}
	}

	listener_line_settle(s)

	if s.hooks.service != nil {
		s.hooks.service(s, finish || !consumed || attempted)
	}

	return true, consumed, attempted
}

listener_reset_unknown :: proc(s: ^Listener, packet: []u8, peer: net.Endpoint, local: net.Address) {
	if !listener_observe_reset(s, packet) {
		listener_reset_reply(s, packet, peer, local)
	}
}

listener_observe_reset :: proc(s: ^Listener, packet: []u8) -> bool {
	if len(packet) < 21 || packet[0] & 0xc0 != 0x40 {
		return false
	}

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

listener_reset_reply :: proc(s: ^Listener, packet: []u8, peer: net.Endpoint, local: net.Address) {
	if len(packet) < 21 || packet[0] & 0xc0 != 0x40 || s.reset == nil || s.draining {
		return
	}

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
		_, _ = socket_send_from(s.socket, response[:n], peer, local, .Not_ECT)
	}
}

version_negotiation_reply :: proc(
	socket: net.UDP_Socket,
	peer: net.Endpoint,
	local: net.Address,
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

	written, se := socket_send_from(socket, packet[:n], peer, local, .Not_ECT)

	return se == nil && written == n
}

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
		address.tokens += 1000
		assert(address.tokens <= u64(LISTENER_ADDRESS_REFUSAL_BURST) * 1000)
		return false
	}

	return true
}

listener_refusal_address :: proc(s: ^Listener, address: net.Address, now_ms: i64) -> ^Reset_Rate {
	assert(address != nil)
	key := async.address_limit_key(address)
	oldest := 0

	for &entry, i in s.refusal_addresses {
		if !entry.used {
			oldest = i
			break
		}

		if entry.peer.address == key {
			return &entry
		}

		if entry.at < s.refusal_addresses[oldest].at {
			oldest = i
		}
	}

	entry := &s.refusal_addresses[oldest]
	entry^ = {
		used   = true,
		peer   = { address = key },
		tokens = u64(LISTENER_ADDRESS_REFUSAL_BURST) * 1000,
		at     = now_ms,
	}

	return entry
}

listener_refuse_stateless :: proc(
	s: ^Listener,
	packet: []u8,
	from: net.Endpoint,
	local: net.Address,
) -> bool {
	view, _, de := packet_decode_v1(packet, SERVER_CID_LEN)

	if de != .None || view.kind != .Initial {
		return false
	}

	if len(packet) < K_MIN_INITIAL_DATAGRAM {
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
	assert(e == .None)
	assert(n < len(packet))
	_, se := socket_send_from(s.socket, reply[:n], from, local, .Not_ECT)

	if se != nil {
		return false
	}

	s.refusals_sent += 1

	return true
}
