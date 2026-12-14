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
// client's choice.
Index_Kind :: enum u8 {
	Connection_Id,
	Reset_Token,
}

// A key is at most a connection id: 20 octets.
INDEX_KEY_BYTES :: 20
INDEX_MIN_ENTRIES :: 64
// Old positions a grow moves per operation: a table of L positions holds at
// most L / 2 entries when it grows, and is drained in L / 32 operations, which
// add at most L / 32 entries to the new table of 2L: it stays under half load
// until the old one is gone. No operation visits more than 32 positions.
INDEX_MIGRATE_STEP :: 32
// The connections one connection id may name, and one reset token.
INDEX_KEY_SLOTS :: 8
INDEX_TOKEN_SLOTS :: 1
// The probe distance past which an insertion rehashes under a new key. At
// half load a distance past 64 is rare (well under one in a million
// insertions); 128 is past it.
INDEX_PROBE_LIMIT :: 128

// Why index_insert added nothing.
Index_Error :: enum u8 {
	None,
	// The key already names its most connections (INDEX_KEY_SLOTS,
	// INDEX_TOKEN_SLOTS).
	Crowded,
	// The allocator refused a grow.
	Out_Of_Memory,
}

Index_Entry :: struct {
	// The key's hash, never zero; zero marks an empty entry.
	hash: u32,
	slot: u32,
	len:  u8,
	kind: Index_Kind,
	// Removed from the old table of a grow under way (index_remove): kept
	// as a tombstone until the grow moves past it.
	dead: bool,
	key:  [INDEX_KEY_BYTES]u8,
}

Index_Table :: struct {
	entries: []Index_Entry,
	count:   int,
	// The hash key of its entries.
	key:     [16]u8,
}

Listener_Index :: struct {
	allocator: mem.Allocator,
	// current takes insertions; old, while not nil, holds the entries a grow
	// has not moved yet, from cursor on.
	current:   Index_Table,
	old:       Index_Table,
	cursor:    int,
}

index_init :: proc(ix: ^Listener_Index, allocator: mem.Allocator) {
	ix^ = { allocator = allocator }
	crypto.rand_bytes(ix.current.key[:])
}

// Frees the tables, zeroed first: they hold the reset tokens peers gave.
index_destroy :: proc(ix: ^Listener_Index) {
	table_free(ix, &ix.current)
	table_free(ix, &ix.old)
	ix.cursor = 0
}

table_free :: proc(ix: ^Listener_Index, t: ^Index_Table) {
	if t.entries != nil {
		crypto.zero_explicit(raw_data(t.entries), len(t.entries) * size_of(Index_Entry))
		delete(t.entries, ix.allocator)
	}

	crypto.zero_explicit(t, size_of(t^))
}

// The entries the index holds.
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

index_matches :: proc(e: ^Index_Entry, hash: u32, kind: Index_Kind, key: []u8) -> bool {
	if e.hash != hash || e.kind != kind || int(e.len) != len(key) {
		return false
	}

	return string(e.key[:e.len]) == string(key)
}

// Adds key → slot, unless the key names its most connections already
// (.Crowded) or the allocator refused a grow (.Out_Of_Memory); the index is
// then unchanged.
index_insert :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, slot: u32) -> Index_Error {
	assert(len(key) > 0 && len(key) <= INDEX_KEY_BYTES)
	index_migrate(ix)
	most := INDEX_TOKEN_SLOTS if kind == .Reset_Token else INDEX_KEY_SLOTS

	if index_lookup(ix, kind, key, nil) >= most {
		return .Crowded
	}

	if 2 * (ix.current.count + 1) > len(ix.current.entries) {
		if !index_grow(ix, 2 * len(ix.current.entries)) {
			return .Out_Of_Memory
		}
	}

	e := Index_Entry {
		hash = index_hash(&ix.current, kind, key),
		slot = slot,
		len  = u8(len(key)),
		kind = kind,
	}

	copy(e.key[:], key)

	// A refused rehash leaves the run as it is: still correct, only longer.
	if table_put(&ix.current, e) > INDEX_PROBE_LIMIT && ix.old.entries == nil {
		_ = index_grow(ix, len(ix.current.entries))
	}

	return .None
}

// Removes key → slot. False when the index does not hold it.
index_remove :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, slot: u32) -> bool {
	if len(key) == 0 || len(key) > INDEX_KEY_BYTES {
		return false
	}

	index_migrate(ix)

	if table_take(&ix.current, index_hash(&ix.current, kind, key), kind, key, slot) {
		return true
	}

	return ix.old.entries != nil && old_take(ix, index_hash(&ix.old, kind, key), kind, key, slot)
}

// The slots under key, at most len(dst) of them. Their number, which may be
// larger than len(dst).
index_lookup :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, dst: []u32) -> int {
	if len(key) == 0 || len(key) > INDEX_KEY_BYTES {
		return 0
	}

	hash := index_hash(&ix.current, kind, key)
	found := table_find(&ix.current, hash, kind, key, dst, 0, 0)

	if ix.old.entries != nil {
		hash = index_hash(&ix.old, kind, key)
		found = table_find(&ix.old, hash, kind, key, dst, found, ix.cursor)
	}

	return found
}

// Starts moving the entries to a table of size positions (at least
// INDEX_MIN_ENTRIES) under a new key. A move already under way is finished
// first. False when the allocator refused.
index_grow :: proc(ix: ^Listener_Index, size: int) -> bool {
	for ix.old.entries != nil {
		index_migrate(ix)
	}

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

// Moves the entries of up to INDEX_MIGRATE_STEP positions of a grow under
// way. The old table's positions below cursor are empty because their
// entries moved, not because a probe may end there: lookups in it go on past
// them (table_find's moved), and removals there leave tombstones instead of
// shifting entries back (old_take).
index_migrate :: proc(ix: ^Listener_Index) {
	if ix.old.entries == nil {
		return
	}

	end := min(ix.cursor + INDEX_MIGRATE_STEP, len(ix.old.entries))

	for ; ix.cursor < end; ix.cursor += 1 {
		e := &ix.old.entries[ix.cursor]

		if e.hash != 0 {
			if !e.dead {
				moved := e^
				moved.hash = index_hash(&ix.current, e.kind, e.key[:e.len])
				table_put(&ix.current, moved)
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
old_next :: proc(at, mask, cursor: int) -> int {
	next := (at + 1) & mask

	return cursor if next < cursor else next
}

// Adds the slots under key to dst from found on. Positions below moved are
// empty only because a grow moved their entries (index_migrate): a probe goes
// on past them.
table_find :: proc(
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

	for ; t.entries[at].hash != 0; at = old_next(at, mask, moved) {
		when ODIN_TEST {
			index_probes += 1
		}

		if !t.entries[at].dead && index_matches(&t.entries[at], hash, kind, key) {
			if found < len(dst) {
				dst[found] = t.entries[at].slot
			}

			found += 1
		}
	}

	return found
}

// Empties the entry key → slot and shifts back the entries after it that
// probed past it, so every lookup still ends at the first empty entry and
// the table needs no tombstones (backward-shift deletion).
table_take :: proc(t: ^Index_Table, hash: u32, kind: Index_Kind, key: []u8, slot: u32) -> bool {
	if t.count == 0 {
		return false
	}

	mask := len(t.entries) - 1
	at := int(hash) & mask

	for t.entries[at].hash != 0 {
		when ODIN_TEST {
			index_probes += 1
		}

		e := &t.entries[at]

		if e.slot == slot && index_matches(e, hash, kind, key) {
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

// Removes key → slot from the old table of a grow under way: a tombstone,
// since shifting entries back across the moved positions would cut the
// probes that pass them.
old_take :: proc(ix: ^Listener_Index, hash: u32, kind: Index_Kind, key: []u8, slot: u32) -> bool {
	t := &ix.old
	mask := len(t.entries) - 1
	at := int(hash) & mask

	if at < ix.cursor {
		at = ix.cursor
	}

	for ; t.entries[at].hash != 0; at = old_next(at, mask, ix.cursor) {
		when ODIN_TEST {
			index_probes += 1
		}

		e := &t.entries[at]

		if !e.dead && e.slot == slot && index_matches(e, hash, kind, key) {
			e.dead = true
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
