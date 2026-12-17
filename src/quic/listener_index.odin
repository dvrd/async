package quic

import "core:crypto"
import "core:crypto/siphash"
import "core:mem"

Index_Kind :: enum u8 {
	Connection_Id,
	Reset_Token,
}

INDEX_KEY_BYTES :: 20
INDEX_MIN_ENTRIES :: 64
INDEX_MIGRATE_STEP :: 32
INDEX_KEY_SLOTS :: 8
INDEX_TOKEN_SLOTS :: 1
INDEX_PROBE_LIMIT :: 128

Index_Error :: enum u8 {
	None,
	Crowded,
	Out_Of_Memory,
}

Index_Record :: struct {
	key:     [INDEX_KEY_BYTES]u8,
	len:     u8,
	kind:    Index_Kind,
	indexed: bool,
	missing: bool,
	slot:    u32,
	next:    u32,
}

Index_Entry :: struct {
	hash:   u32,
	record: u32,
}

INDEX_PAGE_RECORDS :: 256
INDEX_COMPACT_STEP :: 8

Index_Page :: struct {
	records:              [INDEX_PAGE_RECORDS]Index_Record,
	free:                 u32,
	free_count:           int,
	free_prev, free_next: int,
}

Index_Table :: struct {
	entries: []Index_Entry,
	count:   int,
	key:     [16]u8,
}

Listener_Index :: struct {
	allocator: mem.Allocator,
	current:   Index_Table,
	old:       Index_Table,
	cursor:    int,
	pages:      [dynamic]^Index_Page,
	with_free:  int,
	evacuating: int,
	evacuated:  int,
	live:       int,
	reserved_pages:   int,
	reserved_entries: int,
	spare:            []Index_Entry,
}

index_reserve :: proc(ix: ^Listener_Index, records: int) -> bool {
	pages := (records + 1 + INDEX_PAGE_RECORDS - 1) / INDEX_PAGE_RECORDS
	entries := index_reserve_entries(records)
	ix.reserved_pages = max(ix.reserved_pages, pages)
	ix.reserved_entries = max(ix.reserved_entries, entries)

	if reserve(&ix.pages, pages) != nil {
		return false
	}

	for len(ix.pages) < pages {
		if !pages_grow(ix) {
			return false
		}
	}

	if len(ix.current.entries) < entries && ix.old.entries == nil {
		if !index_grow(ix, entries) {
			return false
		}
	}

	if ix.spare == nil {
		spare, failed := make([]Index_Entry, entries, ix.allocator)

		if failed != nil {
			return false
		}

		ix.spare = spare
	}

	return true
}

index_reserve_entries :: proc(records: int) -> int {
	entries := INDEX_MIN_ENTRIES

	for entries < 2 * records {
		entries *= 2
	}

	return entries
}

index_reserve_bytes :: proc(records: int) -> int {
	pages := (records + 1 + INDEX_PAGE_RECORDS - 1) / INDEX_PAGE_RECORDS
	entries := index_reserve_entries(records)

	return pages * (size_of(Index_Page) + size_of(^Index_Page)) + 2 * entries * size_of(Index_Entry)
}

index_init :: proc(ix: ^Listener_Index, allocator: mem.Allocator) {
	ix^ = { allocator = allocator }
	ix.pages = make([dynamic]^Index_Page, ix.allocator)
	crypto.rand_bytes(ix.current.key[:])
}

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
	delete(ix.spare, ix.allocator)
	ix.spare = nil
	ix.reserved_pages, ix.reserved_entries = 0, 0
}

page_free :: proc(ix: ^Listener_Index, page: ^Index_Page) {
	crypto.zero_explicit(page, size_of(Index_Page))
	free(page, ix.allocator)
}

table_free :: proc(ix: ^Listener_Index, t: ^Index_Table) {
	if t.entries != nil {
		crypto.zero_explicit(raw_data(t.entries), len(t.entries) * size_of(Index_Entry))

		if ix.spare == nil && len(t.entries) == ix.reserved_entries && ix.reserved_entries > 0 {
			ix.spare = t.entries
		} else {
			delete(t.entries, ix.allocator)
		}
	}

	crypto.zero_explicit(t, size_of(t^))
}

index_count :: proc(ix: ^Listener_Index) -> int {
	return ix.current.count + ix.old.count
}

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

index_record_bytes :: proc(ix: ^Listener_Index) -> int {
	return len(ix.pages) * size_of(Index_Page) + cap(ix.pages) * size_of(^Index_Page)
}

pages_free_link :: proc(ix: ^Listener_Index, p: int) {
	page := ix.pages[p]
	page.free_prev = 0
	page.free_next = ix.with_free

	if ix.with_free != 0 {
		ix.pages[ix.with_free - 1].free_prev = p + 1
	}

	ix.with_free = p + 1
}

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

pages_grow :: proc(ix: ^Listener_Index) -> bool {
	if ix.reserved_pages > 0 && len(ix.pages) >= ix.reserved_pages {
		return false
	}

	page_size, page_align := size_of(Index_Page), align_of(Index_Page)
	memory, failed := mem.alloc_bytes_non_zeroed(page_size, page_align, ix.allocator)

	if failed != nil {
		return false
	}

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

	for place := INDEX_PAGE_RECORDS - 1; place >= (1 if p == 0 else 0); place -= 1 {
		page.records[place] = { next = page.free }
		page.free = u32(place + 1)
		page.free_count += 1
	}

	pages_free_link(ix, p)
	return true
}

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

	if page.free_count == 1 && p + 1 != ix.evacuating {
		pages_free_link(ix, p)
	}
}

index_compact_due :: proc(ix: ^Listener_Index) -> bool {
	return(
		len(ix.pages) > max(1, ix.reserved_pages) &&
		4 * ix.live < len(ix.pages) * INDEX_PAGE_RECORDS \
	)
}

index_compact :: proc(
	ix: ^Listener_Index,
	user: rawptr,
	moved: proc(user: rawptr, old, new: u32),
) {
	assert(moved != nil, "a moved record's owner is told")
	compact(ix, user, moved)
}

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

index_compact_cancel :: proc(ix: ^Listener_Index) {
	p := ix.evacuating - 1
	ix.evacuating, ix.evacuated = 0, 0

	if ix.pages[p].free_count > 0 {
		pages_free_link(ix, p)
	}
}

record_live :: proc(page: ^Index_Page, place: int) -> bool {
	return page.records[place].len != 0
}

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

	if table_put(&ix.current, e) > INDEX_PROBE_LIMIT && ix.old.entries == nil {
		size := len(ix.current.entries)
		_ = index_grow(ix, size if 4 * ix.current.count <= size else 2 * size)
	}

	return .None
}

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

	shrinks := size > max(INDEX_MIN_ENTRIES, ix.reserved_entries)

	if ix.old.entries == nil && shrinks && 8 * ix.current.count < size {
		_ = index_grow(ix, size / 2)
	}
}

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

index_lookup :: proc(ix: ^Listener_Index, kind: Index_Kind, key: []u8, dst: []u32) -> int {
	ids: [INDEX_KEY_SLOTS]u32
	n := index_find(ix, kind, key, ids[:])

	for id, i in ids[:min(n, len(ids), len(dst))] {
		dst[i] = index_record(ix, id).slot
	}

	return n
}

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

index_grow :: proc(ix: ^Listener_Index, size: int) -> bool {
	assert(ix.old.entries == nil, "a move ends before the next starts")

	entries: []Index_Entry

	if ix.reserved_entries > 0 && max(INDEX_MIN_ENTRIES, size) > ix.reserved_entries {
		return false
	}

	if ix.spare != nil && len(ix.spare) == max(INDEX_MIN_ENTRIES, size) {
		entries, ix.spare = ix.spare, nil
	} else {
		made, failed := make([]Index_Entry, max(INDEX_MIN_ENTRIES, size), ix.allocator)

		if failed != nil {
			return false
		}

		entries = made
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

old_next :: proc(at, mask, cursor: int) -> int {
	next := (at + 1) & mask

	return cursor if next < cursor else next
}

probe_limit :: proc(t: ^Index_Table, moved: int) -> int {
	return len(t.entries) - moved
}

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

		if (next - home) & mask >= (next - hole) & mask {
			t.entries[hole] = t.entries[next]
			t.entries[next] = {}
			hole = next
		}

		next = (next + 1) & mask
	}

	return true
}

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
	@(thread_local)
	index_probes: int
}
