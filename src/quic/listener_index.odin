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
// The keys live in records that keep their number (Index_Record): an entry
// of the table is a hash and a record's number, and a connection keeps the
// numbers of its records, chained through Index_Record.next, to remove them
// by. Records are kept in pages that never move (Index_Page), so a new one
// costs no copy; below a quarter in use the last page is emptied a few
// records at a time (index_compact), each moved to a free record of a lower
// page, and freed.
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

// Records a page holds: 8 KiB of them.
INDEX_PAGE_RECORDS :: 256
// Records index_compact moves at most per call.
INDEX_COMPACT_STEP :: 8

// A page of records, numbered page * INDEX_PAGE_RECORDS + place. Its free
// records are chained through Index_Record.next by place, plus one (zero
// ends the chain); the pages with a free record are chained through
// free_prev and free_next by page, plus one.
Index_Page :: struct {
	records:              [INDEX_PAGE_RECORDS]Index_Record,
	free:                 u32,
	free_count:           int,
	free_prev, free_next: int,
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
	// The record pages. Record 0 is never given out. with_free chains the
	// pages that have a free record, plus one; evacuating is the page,
	// plus one, index_compact is emptying, which takes no new record.
	pages:      [dynamic]^Index_Page,
	with_free:  int,
	evacuating: int,
	evacuated:  int,
	// Records given out.
	live:       int,
}

index_init :: proc(ix: ^Listener_Index, allocator: mem.Allocator) {
	ix^ = { allocator = allocator }
	ix.pages = make([dynamic]^Index_Page, ix.allocator)
	crypto.rand_bytes(ix.current.key[:])
}

// Frees the tables and the records, zeroed first: records hold the reset
// tokens peers gave.
index_destroy :: proc(ix: ^Listener_Index) {
	table_free(ix, &ix.current)
	table_free(ix, &ix.old)
	ix.cursor = 0

	for page in ix.pages {
		page_free(ix, page)
	}

	if cap(ix.pages) > 0 {
		crypto.zero_explicit(raw_data(ix.pages), cap(ix.pages) * size_of(^Index_Page))
	}

	delete(ix.pages)
	ix.pages = nil
	ix.with_free, ix.evacuating, ix.evacuated, ix.live = 0, 0, 0, 0
}

page_free :: proc(ix: ^Listener_Index, page: ^Index_Page) {
	crypto.zero_explicit(page, size_of(Index_Page))
	free(page, ix.allocator)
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
	page := int(id) / INDEX_PAGE_RECORDS
	assert(id > 0 && page < len(ix.pages))
	return &ix.pages[page].records[int(id) % INDEX_PAGE_RECORDS]
}

// The bytes the record pages hold.
index_record_bytes :: proc(ix: ^Listener_Index) -> int {
	return len(ix.pages) * size_of(Index_Page) + cap(ix.pages) * size_of(^Index_Page)
}

// Puts page p (by number) in the chain of pages with a free record.
pages_free_link :: proc(ix: ^Listener_Index, p: int) {
	page := ix.pages[p]
	page.free_prev = 0
	page.free_next = ix.with_free

	if ix.with_free != 0 {
		ix.pages[ix.with_free - 1].free_prev = p + 1
	}

	ix.with_free = p + 1
}

// Takes page p out of the chain of pages with a free record.
pages_free_unlink :: proc(ix: ^Listener_Index, p: int) {
	page := ix.pages[p]

	if page.free_prev != 0 {
		ix.pages[page.free_prev - 1].free_next = page.free_next
	} else {
		ix.with_free = page.free_next
	}

	if page.free_next != 0 {
		ix.pages[page.free_next - 1].free_prev = page.free_prev
	}

	page.free_prev, page.free_next = 0, 0
}

// Adds a page of free records. False when the allocator refused.
pages_grow :: proc(ix: ^Listener_Index) -> bool {
	page_size, page_align := size_of(Index_Page), align_of(Index_Page)
	memory, failed := mem.alloc_bytes_non_zeroed(page_size, page_align, ix.allocator)

	if failed != nil {
		return false
	}

	// The array of pages grows by hand, its old block zeroed as every block
	// the index gives back is.
	if len(ix.pages) == cap(ix.pages) {
		size := max(8, 2 * cap(ix.pages))
		grown, error := make([dynamic]^Index_Page, len(ix.pages), size, ix.allocator)

		if error != nil {
			free(raw_data(memory), ix.allocator)
			return false
		}

		copy(grown[:], ix.pages[:])

		if cap(ix.pages) > 0 {
			crypto.zero_explicit(raw_data(ix.pages), cap(ix.pages) * size_of(^Index_Page))
		}

		delete(ix.pages)
		ix.pages = grown
	}

	append(&ix.pages, cast(^Index_Page)raw_data(memory))

	p := len(ix.pages) - 1
	page := ix.pages[p]
	page.free, page.free_count = 0, 0

	// Record 0 of the first page is never given out.
	for place := INDEX_PAGE_RECORDS - 1; place >= (1 if p == 0 else 0); place -= 1 {
		page.records[place] = { next = page.free }
		page.free = u32(place + 1)
		page.free_count += 1
	}

	pages_free_link(ix, p)
	return true
}

// A free record's number, taken out of its page's chain, or zero when no
// page has one.
record_take :: proc(ix: ^Listener_Index) -> u32 {
	if ix.with_free == 0 {
		return 0
	}

	p := ix.with_free - 1
	page := ix.pages[p]
	place := int(page.free) - 1
	page.free = page.records[place].next
	page.free_count -= 1

	if page.free_count == 0 {
		pages_free_unlink(ix, p)
	}

	ix.live += 1
	return u32(p * INDEX_PAGE_RECORDS + place)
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

	// The page being emptied takes records again rather than grow the pages.
	if ix.with_free == 0 && ix.evacuating != 0 {
		index_compact_cancel(ix)
	}

	if ix.with_free == 0 && !pages_grow(ix) {
		return 0, .Out_Of_Memory
	}

	id := record_take(ix)
	r := index_record(ix, id)
	r^ = { len = u8(len(key)), kind = kind, slot = slot }
	copy(r.key[:], key)

	return id, .None
}

// Gives a record back, out of the table first, zeroed.
index_record_free :: proc(ix: ^Listener_Index, id: u32) {
	index_leave(ix, id)
	r := index_record(ix, id)
	crypto.zero_explicit(r, size_of(r^))
	p := int(id) / INDEX_PAGE_RECORDS
	page := ix.pages[p]
	r.next = page.free
	page.free = u32(int(id) % INDEX_PAGE_RECORDS + 1)
	page.free_count += 1
	ix.live -= 1

	// The page being emptied takes no record back into use.
	if page.free_count == 1 && p + 1 != ix.evacuating {
		pages_free_link(ix, p)
	}
}

// Whether the record pages are used so little that the last should go:
// under a quarter of them in use.
index_compact_due :: proc(ix: ^Listener_Index) -> bool {
	return len(ix.pages) > 1 && 4 * ix.live < len(ix.pages) * INDEX_PAGE_RECORDS
}

// Empties the last record page a few records at a time (INDEX_COMPACT_STEP)
// while the pages are used under a quarter, and frees it once empty: each
// live record on it moves to a free record of a lower page, its table entry
// follows it, and moved tells the record's owner its new number (old, new)
// so its chain follows too. Moves happen only here, at a point the caller
// chooses, never under an operation that walks a chain.
index_compact :: proc(
	ix: ^Listener_Index,
	user: rawptr,
	moved: proc(user: rawptr, old, new: u32),
) {
	assert(moved != nil, "a moved record's owner is told")
	compact(ix, user, moved)
}

// index_compact for an index whose records no one keeps the numbers of (an
// index used through index_insert and index_remove alone): nobody is told.
index_compact_unchained :: proc(ix: ^Listener_Index) {
	compact(ix, nil, nil)
}

compact :: proc(ix: ^Listener_Index, user: rawptr, moved: proc(user: rawptr, old, new: u32)) {
	if ix.evacuating == 0 {
		if !index_compact_due(ix) {
			return
		}

		ix.evacuating = len(ix.pages)
		ix.evacuated = 0

		if ix.pages[ix.evacuating - 1].free_count > 0 {
			pages_free_unlink(ix, ix.evacuating - 1)
		}
	}

	p := ix.evacuating - 1
	page := ix.pages[p]

	for moves := 0;
	    ix.evacuated < INDEX_PAGE_RECORDS && moves < INDEX_COMPACT_STEP;
	    ix.evacuated += 1 {
		place := ix.evacuated

		if p == 0 && place == 0 {
			continue
		}

		if !record_live(page, place) {
			continue
		}

		// Records made since the emptying began may have filled the lower
		// pages: the last page takes records again, and emptying waits until
		// they are used under a quarter once more.
		if ix.with_free == 0 {
			index_compact_cancel(ix)
			return
		}

		new := record_take(ix)
		assert(new != 0 && int(new) / INDEX_PAGE_RECORDS < p)
		ix.live -= 1
		old := u32(p * INDEX_PAGE_RECORDS + place)
		record_move(ix, old, new)

		if moved != nil {
			moved(user, old, new)
		}

		// The place is free on its page: freed with it, or taken again if the
		// emptying is given up.
		crypto.zero_explicit(&page.records[place], size_of(Index_Record))
		page.records[place].next = page.free
		page.free = u32(place + 1)
		page.free_count += 1
		moves += 1
	}

	if ix.evacuated < INDEX_PAGE_RECORDS {
		return
	}

	assert(p == len(ix.pages) - 1)
	page_free(ix, page)
	pop(&ix.pages)
	ix.evacuating, ix.evacuated = 0, 0
}

// Gives up emptying the last page: it takes records again.
index_compact_cancel :: proc(ix: ^Listener_Index) {
	p := ix.evacuating - 1
	ix.evacuating, ix.evacuated = 0, 0

	if ix.pages[p].free_count > 0 {
		pages_free_link(ix, p)
	}
}

// Whether the record at place of page is given out: a free one is in the
// page's chain. A page's chain is walked once, when it is emptied; the
// marks of the records are the cheaper test, so a free record is marked by
// a zero length (a record in use has a key).
record_live :: proc(page: ^Index_Page, place: int) -> bool {
	return page.records[place].len != 0
}

// Copies record old to new and points its table entry at new.
record_move :: proc(ix: ^Listener_Index, old, new: u32) {
	r := index_record(ix, old)
	index_record(ix, new)^ = r^

	if !r.indexed {
		return
	}

	key := r.key[:r.len]
	moved := table_relink(ix, &ix.current, index_hash(&ix.current, r.kind, key), old, new, 0)

	if !moved && ix.old.entries != nil {
		moved = table_relink(ix, &ix.old, index_hash(&ix.old, r.kind, key), old, new, ix.cursor)
	}

	assert(moved, "an indexed record is in a table")
}

// Points the entry of record old at new. False when t has none.
table_relink :: proc(
	ix: ^Listener_Index,
	t: ^Index_Table,
	hash: u32,
	old, new: u32,
	moved: int,
) -> bool {
	if t.count == 0 {
		return false
	}

	mask := len(t.entries) - 1
	at := int(hash) & mask

	if at < moved {
		at = moved
	}

	for probes := 0;
	    t.entries[at].hash != 0 && probes < probe_limit(t, moved);
	    at, probes = old_next(at, mask, moved), probes + 1 {
		if t.entries[at].record == old {
			t.entries[at].record = new
			return true
		}
	}

	return false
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
		if index_record(ix, id).slot == slot {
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
		dst[i] = index_record(ix, id).slot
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
				r := index_record(ix, e.record)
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

		if e.hash != hash || e.record == 0 {
			continue
		}

		if record_matches(index_record(ix, e.record), kind, key) {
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
