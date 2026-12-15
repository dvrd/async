package quic

import "core:crypto"
import "core:crypto/siphash"
import "core:mem"

// The listener's index from the identifiers a datagram carries to the slots
// of the connections they name: the connection ids a connection accepts (the
// ones this endpoint issued, and the client's original destination id for
// its Initial and 0-RTT packets) and the stateless reset tokens of the ids
// its peer gave (listener_observe_reset). A connection id may name a few
// connections (clients may reuse another's original id), at most
// INDEX_KEY_SLOTS; a reset token one, since a peer that gives one token on
// many connections would make them all one run of equal keys.
//
// Open addressing with linear probing over a keyed hash (SipHash-1-3, a
// random key per table): a client chooses its original destination id, and
// with a hash it could compute it could make every lookup walk one long
// chain. The table doubles at half load. Growing moves the entries a few at
// a time, on each later operation (INDEX_MIGRATE_STEP), so no operation pays
// for a whole table: while it moves, lookups and removals look in both
// tables and insertions go to the new one. An insertion that probes past
// INDEX_PROBE_LIMIT starts the same move into a table of the same size under
// a new key: a run that long is chance, which a new key undoes, never a
// client's choice. Below an eighth of its positions in use the table moves,
// the same way, to one half as large.
//
// The keys live in records that keep their place (Index_Record): an entry
// of the table is a hash and a record's number, and a connection keeps the
// numbers of its records, chained through Index_Record.next, to remove them
// by.
Index_Kind :: enum u8 {
	Connection_Id,
	Reset_Token,
}

// A key is at most a connection id: 20 octets.
INDEX_KEY_BYTES :: 20
INDEX_MIN_ENTRIES :: 64
// Old positions a move takes per operation. An old table of L positions is
// drained in L / 32 operations, which add at most L / 32 entries. Every move
// starts with at most a quarter of the new table's room in use: a grow at
// L / 2 entries into 2L, a rehash at L / 4 into L (past it, into 2L), a
// shrink at L / 8 into L / 2. With the L / 32 added the new table stays
// under half load until the old one is gone, so no move starts while
// another runs, and no operation visits more than 32 old positions.
INDEX_MIGRATE_STEP :: 32
// The connections one connection id may name, and one reset token.
INDEX_KEY_SLOTS :: 8
INDEX_TOKEN_SLOTS :: 1
// The probe distance past which an insertion rehashes under a new key. At
// half load a distance past 64 is rare (well under one in a million
// insertions); 128 is past it.
INDEX_PROBE_LIMIT :: 128

// Why index_enter or index_insert added nothing.
Index_Error :: enum u8 {
	None,
	// The key already names its most connections (INDEX_KEY_SLOTS,
	// INDEX_TOKEN_SLOTS).
	Crowded,
	// The allocator refused a grow, or a record.
	Out_Of_Memory,
}

// A key the index holds for a slot. Records are numbered from 1 and keep
// their number while they live; zero names none.
Index_Record :: struct {
	key:     [INDEX_KEY_BYTES]u8,
	len:     u8,
	kind:    Index_Kind,
	// In the table (index_enter).
	indexed: bool,
	// Left out of the table because the allocator refused (the listener's
	// count of connection ids it lacks, Listener.unindexed).
	missing: bool,
	slot:    u32,
	// The next record of the same connection, or of the free list.
	next:    u32,
}

Index_Entry :: struct {
	// The key's hash, never zero; zero marks an empty entry.
	hash:   u32,
	// The record; zero, with a hash, marks an entry removed from the old
	// table of a move under way (a tombstone, until the move passes it).
	record: u32,
}

Index_Table :: struct {
	entries: []Index_Entry,
	count:   int,
	// The hash key of its entries.
	key:     [16]u8,
}

Listener_Index :: struct {
	allocator: mem.Allocator,
	// current takes insertions; old, while not nil, holds the entries a move
	// has not moved yet, from cursor on.
	current:   Index_Table,
	old:       Index_Table,
	cursor:    int,
	// Record 0 is never used; free chains the records given back.
	records:   [dynamic]Index_Record,
	free:      u32,
}

index_init :: proc(ix: ^Listener_Index, allocator: mem.Allocator) {
	ix^ = { allocator = allocator }
	ix.records = make([dynamic]Index_Record, ix.allocator)
	crypto.rand_bytes(ix.current.key[:])
}

// Frees the tables and the records, zeroed first: records hold the reset
// tokens peers gave.
index_destroy :: proc(ix: ^Listener_Index) {
	table_free(ix, &ix.current)
	table_free(ix, &ix.old)
	ix.cursor = 0

	if cap(ix.records) > 0 {
		crypto.zero_explicit(raw_data(ix.records), cap(ix.records) * size_of(Index_Record))
	}

	delete(ix.records)
	ix.records = nil
	ix.free = 0
}

table_free :: proc(ix: ^Listener_Index, t: ^Index_Table) {
	if t.entries != nil {
		crypto.zero_explicit(raw_data(t.entries), len(t.entries) * size_of(Index_Entry))
		delete(t.entries, ix.allocator)
	}

	crypto.zero_explicit(t, size_of(t^))
}

// The entries the tables hold.
index_count :: proc(ix: ^Listener_Index) -> int {
	return ix.current.count + ix.old.count
}

// The hash of kind and key in table t (under its key), never zero.
index_hash :: proc(t: ^Index_Table, kind: Index_Kind, key: []u8) -> u32 {
	assert(len(key) <= INDEX_KEY_BYTES)
	message: [INDEX_KEY_BYTES + 1]u8
	message[0] = u8(kind)
	copy(message[1:], key)
	hash := u32(siphash.sum_bytes_1_3(message[:len(key) + 1], t.key[:]))

	return max(hash, 1)
}

index_record :: proc(ix: ^Listener_Index, id: u32) -> ^Index_Record {
	assert(id > 0 && int(id) < len(ix.records))
	return &ix.records[id]
}

// A record of key for slot, not yet in the table. Zero and .Out_Of_Memory
// when the allocator refused.
index_record_make :: proc(
	ix: ^Listener_Index,
	kind: Index_Kind,
	key: []u8,
	slot: u32,
) -> (
	u32,
	Index_Error,
) {
	assert(len(key) > 0 && len(key) <= INDEX_KEY_BYTES)
	id := ix.free

	if id != 0 {
		ix.free = ix.records[id].next
	} else {
		// Record 0 is never used.
		n := max(len(ix.records), 1)

		if n + 1 > cap(ix.records) && !records_grow(ix) {
			return 0, .Out_Of_Memory
		}

		resize(&ix.records, n + 1)
		id = u32(n)
	}

	r := &ix.records[id]
	r^ = { len = u8(len(key)), kind = kind, slot = slot }
	copy(r.key[:], key)

	return id, .None
}

// Doubles the room for records (at least 16). The old block is zeroed
// before it goes back: records hold reset tokens. False when the allocator
// refused.
records_grow :: proc(ix: ^Listener_Index) -> bool {
	size := max(16, 2 * cap(ix.records))
	grown, error := make([dynamic]Index_Record, len(ix.records), size, ix.allocator)

	if error != nil {
		return false
	}

	copy(grown[:], ix.records[:])

	if cap(ix.records) > 0 {
		crypto.zero_explicit(raw_data(ix.records), cap(ix.records) * size_of(Index_Record))
	}

	delete(ix.records)
	ix.records = grown

	return true
}

// Gives a record back, out of the table first, zeroed.
index_record_free :: proc(ix: ^Listener_Index, id: u32) {
	index_leave(ix, id)
	r := index_record(ix, id)
	crypto.zero_explicit(r, size_of(r^))
	r.next = ix.free
	ix.free = id
}

record_matches :: proc(r: ^Index_Record, kind: Index_Kind, key: []u8) -> bool {
	return r.kind == kind && string(r.key[:r.len]) == string(key)
}

// Puts record id in the table, unless its key names its most connections
// already (.Crowded) or the allocator refused a grow (.Out_Of_Memory); the
// table is then unchanged.
index_enter :: proc(ix: ^Listener_Index, id: u32) -> Index_Error {
	r := index_record(ix, id)
	assert(!r.indexed)
	index_migrate(ix)
	most := INDEX_TOKEN_SLOTS if r.kind == .Reset_Token else INDEX_KEY_SLOTS

	if index_lookup(ix, r.kind, r.key[:r.len], nil) >= most {
		return .Crowded
	}

	if 2 * (ix.current.count + 1) > len(ix.current.entries) {
		if !index_grow(ix, 2 * len(ix.current.entries)) {
			return .Out_Of_Memory
		}
	}

	r.indexed = true
	e := Index_Entry { hash = index_hash(&ix.current, r.kind, r.key[:r.len]), record = id }

	// A refused rehash leaves the run as it is: still correct, only longer.
	// Past a quarter load it moves to a table twice as large, so the new one
	// stays under half load until the move ends (INDEX_MIGRATE_STEP).
	if table_put(&ix.current, e) > INDEX_PROBE_LIMIT && ix.old.entries == nil {
		size := len(ix.current.entries)
		_ = index_grow(ix, size if 4 * ix.current.count <= size else 2 * size)
	}

	return .None
}

// Takes record id out of the table, if it is there. A table an eighth used
// starts moving to one half as large.
index_leave :: proc(ix: ^Listener_Index, id: u32) {
	r := index_record(ix, id)

	if !r.indexed {
		return
	}

	index_migrate(ix)
	r.indexed = false
	key := r.key[:r.len]
	taken := table_take(ix, &ix.current, index_hash(&ix.current, r.kind, key), id)

	if !taken {
		taken = ix.old.entries != nil && old_take(ix, index_hash(&ix.old, r.kind, key), id)
	}

	assert(taken, "an indexed record is in a table")
	size := len(ix.current.entries)

	if ix.old.entries == nil && size > INDEX_MIN_ENTRIES && 8 * ix.current.count < size {
		// Refused, the table stays as large: correct, only less used.
		_ = index_grow(ix, size / 2)
	}
}

// Adds key → slot: a record, in the table. On .Crowded or .Out_Of_Memory
// nothing is added.
index_insert :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, slot: u32) -> Index_Error {
	id, made := index_record_make(ix, kind, key, slot)

	if made != nil {
		return made
	}

	if error := index_enter(ix, id); error != nil {
		index_record_free(ix, id)
		return error
	}

	return .None
}

// Removes key → slot and its record. False when the index does not hold it.
index_remove :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, slot: u32) -> bool {
	if len(key) == 0 || len(key) > INDEX_KEY_BYTES {
		return false
	}

	ids: [INDEX_KEY_SLOTS]u32
	n := index_find(ix, kind, key, ids[:])

	for id in ids[:min(n, len(ids))] {
		if ix.records[id].slot == slot {
			index_record_free(ix, id)
			return true
		}
	}

	return false
}

// The slots under key, at most len(dst) of them. Their number, which may be
// larger than len(dst).
index_lookup :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, dst: []u32) -> int {
	ids: [INDEX_KEY_SLOTS]u32
	n := index_find(ix, kind, key, ids[:])

	for id, i in ids[:min(n, len(ids), len(dst))] {
		dst[i] = ix.records[id].slot
	}

	return n
}

// The records under key, at most len(dst) of them, and their number.
index_find :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, dst: []u32) -> int {
	if len(key) == 0 || len(key) > INDEX_KEY_BYTES {
		return 0
	}

	found := table_find(ix, &ix.current, index_hash(&ix.current, kind, key), kind, key, dst, 0, 0)

	if ix.old.entries != nil {
		hash := index_hash(&ix.old, kind, key)
		found = table_find(ix, &ix.old, hash, kind, key, dst, found, ix.cursor)
	}

	return found
}

// Starts moving the entries to a table of size positions (at least
// INDEX_MIN_ENTRIES) under a new key. False when the allocator refused.
// No move is under way: each starts with the new table at most a quarter
// full (a grow at half load into twice the size, a rehash at a quarter
// into the same, a shrink at an eighth into half), and the operations
// that drain the old one add at most an eighth more (INDEX_MIGRATE_STEP).
index_grow :: proc(ix: ^Listener_Index, size: int) -> bool {
	assert(ix.old.entries == nil, "a move ends before the next starts")

	entries, failed := make([]Index_Entry, max(INDEX_MIN_ENTRIES, size), ix.allocator)

	if failed != nil {
		return false
	}

	next := Index_Table { entries = entries }
	crypto.rand_bytes(next.key[:])

	if ix.current.count == 0 {
		table_free(ix, &ix.current)
		ix.current = next
		return true
	}

	ix.old = ix.current
	ix.current = next
	ix.cursor = 0

	return true
}

// Moves the entries of up to INDEX_MIGRATE_STEP positions of a move under
// way. The old table's positions below cursor are empty because their
// entries moved, not because a probe may end there: lookups in it go on at
// cursor (old_next), and removals there leave tombstones instead of
// shifting entries back (old_take).
index_migrate :: proc(ix: ^Listener_Index) {
	if ix.old.entries == nil {
		return
	}

	end := min(ix.cursor + INDEX_MIGRATE_STEP, len(ix.old.entries))

	for ; ix.cursor < end; ix.cursor += 1 {
		e := &ix.old.entries[ix.cursor]

		if e.hash != 0 {
			if e.record != 0 {
				r := &ix.records[e.record]
				hash := index_hash(&ix.current, r.kind, r.key[:r.len])
				table_put(&ix.current, { hash = hash, record = e.record })
				ix.old.count -= 1
			}

			e^ = {}
		}
	}

	if ix.cursor == len(ix.old.entries) {
		assert(ix.old.count == 0)
		table_free(ix, &ix.old)
		ix.cursor = 0
	}
}

// Puts e at the first empty position from its home. The positions it
// passed: its distance from home.
table_put :: proc(t: ^Index_Table, e: Index_Entry) -> int {
	mask := len(t.entries) - 1
	at := int(e.hash) & mask
	distance := 0

	for t.entries[at].hash != 0 {
		at = (at + 1) & mask
		distance += 1
	}

	t.entries[at] = e
	t.count += 1

	return distance
}

// The next position of a probe in the old table of a move under way, whose
// positions below cursor moved: empty because their entries left, not
// because a run ended there. A probe that reaches them goes on at cursor,
// where the rest of its run still is; it never walks the moved positions.
// The positions from cursor on may all be held (entries and tombstones
// late in a move), so a probe stops after one cycle over them
// (probe_limit).
old_next :: proc(at, mask, cursor: int) -> int {
	next := (at + 1) & mask

	return cursor if next < cursor else next
}

// The positions a probe of t may visit: those not moved.
probe_limit :: proc(t: ^Index_Table, moved: int) -> int {
	return len(t.entries) - moved
}

// Adds the records under key to dst from found on. Positions below moved
// are empty only because a move took their entries (index_migrate): a probe
// goes on at moved.
table_find :: proc(
	ix: ^Listener_Index,
	t: ^Index_Table,
	hash: u32,
	kind: Index_Kind,
	key: []u8,
	dst: []u32,
	found, moved: int,
) -> int {
	if t.count == 0 {
		return found
	}

	found := found
	mask := len(t.entries) - 1
	at := int(hash) & mask

	if at < moved {
		at = moved
	}

	for probes := 0;
	    t.entries[at].hash != 0 && probes < probe_limit(t, moved);
	    at, probes = old_next(at, mask, moved), probes + 1 {
		when ODIN_TEST {
			index_probes += 1
		}

		e := t.entries[at]

		if e.hash == hash && e.record != 0 && record_matches(&ix.records[e.record], kind, key) {
			if found < len(dst) {
				dst[found] = e.record
			}

			found += 1
		}
	}

	return found
}

// Empties the entry of record id and shifts back the entries after it that
// probed past it, so every lookup still ends at the first empty entry and
// the table needs no tombstones (backward-shift deletion).
table_take :: proc(ix: ^Listener_Index, t: ^Index_Table, hash: u32, id: u32) -> bool {
	if t.count == 0 {
		return false
	}

	mask := len(t.entries) - 1
	at := int(hash) & mask

	for t.entries[at].hash != 0 {
		when ODIN_TEST {
			index_probes += 1
		}

		if t.entries[at].record == id {
			break
		}

		at = (at + 1) & mask
	}

	if t.entries[at].hash == 0 {
		return false
	}

	hole := at
	t.entries[hole] = {}
	t.count -= 1
	next := (hole + 1) & mask

	for t.entries[next].hash != 0 {
		home := int(t.entries[next].hash) & mask

		// It moves when the hole lies on its probe path: cyclically at or
		// after its home and before where it sits.
		if (next - home) & mask >= (next - hole) & mask {
			t.entries[hole] = t.entries[next]
			t.entries[next] = {}
			hole = next
		}

		next = (next + 1) & mask
	}

	return true
}

// Removes record id from the old table of a move under way: a tombstone,
// since shifting entries back across the moved positions would cut the
// probes that pass them.
old_take :: proc(ix: ^Listener_Index, hash: u32, id: u32) -> bool {
	t := &ix.old
	mask := len(t.entries) - 1
	at := int(hash) & mask

	if at < ix.cursor {
		at = ix.cursor
	}

	for probes := 0;
	    t.entries[at].hash != 0 && probes < probe_limit(t, ix.cursor);
	    at, probes = old_next(at, mask, ix.cursor), probes + 1 {
		when ODIN_TEST {
			index_probes += 1
		}

		if t.entries[at].record == id {
			t.entries[at].record = 0
			t.count -= 1
			return true
		}
	}

	return false
}

when ODIN_TEST {
	// Entries lookups and removals compared on this thread: tests bound
	// their cost.
	@(thread_local)
	index_probes: int
}
