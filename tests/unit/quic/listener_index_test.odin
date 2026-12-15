package quic

import "base:runtime"
import "core:math/rand"
import "core:mem"
import "core:testing"

Index_Model_Key :: struct {
	kind: Index_Kind,
	len:  int,
	key:  [INDEX_KEY_BYTES]u8,
}

// Random insertions, removals and lookups, through many grows, agree with a
// model of a multiset of slots per key: every slot under a key is found, and
// only those, while entries move between tables.
@(test)
index_agrees_with_a_model_through_its_grows :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	model := make(map[Index_Model_Key][dynamic]u32)
	defer {
		for _, slots in model {
			delete(slots)
		}

		delete(model)
	}

	keys := make([dynamic]Index_Model_Key)
	defer delete(keys)
	state := rand.create(20261214)
	context.random_generator = rand.default_random_generator(&state)
	entries := 0
	found: [64]u32

	for step in 0 ..< 60000 {
		switch rand.int_max(10) {
		case 0 ..= 4:
			// A new key, or another slot under one already held.
			k: Index_Model_Key

			if len(keys) > 0 && rand.int_max(8) == 0 {
				k = keys[rand.int_max(len(keys))]
			} else {
				k.kind = Index_Kind(rand.int_max(2))
				k.len = 16 if k.kind == .Reset_Token else 1 + rand.int_max(INDEX_KEY_BYTES)

				for i in 0 ..< k.len {
					k.key[i] = u8(rand.int_max(256))
				}

				append(&keys, k)
			}

			slot := u32(rand.int_max(1 << 20))
			held := len(model[k]) if k in model else 0
			most := INDEX_TOKEN_SLOTS if k.kind == .Reset_Token else INDEX_KEY_SLOTS
			error := index_insert(&ix, k.kind, k.key[:k.len], slot)

			// A key names at most its most slots.
			if held >= most {
				testing.expect_value(t, error, Index_Error.Crowded)
				continue
			}

			testing.expect_value(t, error, Index_Error.None)

			if k not_in model {
				model[k] = make([dynamic]u32)
			}

			append(&model[k], slot)
			entries += 1
		case 5 ..= 7:
			// Remove a slot under a held key, or one never held.
			if len(keys) == 0 {
				continue
			}

			k := keys[rand.int_max(len(keys))]
			slots := &model[k]

			if len(slots) == 0 {
				testing.expect(t, !index_remove(&ix, k.kind, k.key[:k.len], 7))
				continue
			}

			at := rand.int_max(len(slots))
			testing.expect(t, index_remove(&ix, k.kind, k.key[:k.len], slots[at]))
			unordered_remove(slots, at)
			entries -= 1
		case 8, 9:
			if len(keys) == 0 {
				continue
			}

			k := keys[rand.int_max(len(keys))]
			n := index_lookup(&ix, k.kind, k.key[:k.len], found[:])
			want := model[k][:]

			if n != len(want) {
				testing.expectf(t, false, "step %d: %d slots under a key, model %d", step, n, len(want))
				return
			}

			for slot in want {
				hit := false

				for s in found[:min(n, len(found))] {
					hit ||= s == slot
				}

				testing.expectf(t, hit || n > len(found), "step %d: slot %d not found", step, slot)
			}
		}

		testing.expect_value(t, index_count(&ix), entries)
	}

	// Every key still finds exactly its slots.
	for k, slots in model {
		k := k
		testing.expect_value(t, index_lookup(&ix, k.kind, k.key[:k.len], found[:]), len(slots))
	}
}

// A client chooses its Initial's destination id. Ids crafted to collide
// under any fixed hash (here 50,000 that the old index's hash, h * 33 + b
// modulo 1024, all sent to one slot) cost a lookup no more than random ones:
// the hash is keyed with a secret the client does not know.
@(test)
index_resists_client_chosen_collisions :: proc(t: ^testing.T) {
	COUNT :: 50000

	old_hash :: proc(cid: []u8) -> int {
		hash := 0

		for b in cid {
			hash = (hash * 33 + int(b)) % 1024
		}

		return hash
	}

	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	crafted := make([][8]u8, COUNT)
	defer delete(crafted)

	// Eight-octet ids whose last two octets are chosen so the old hash lands
	// on 0.
	for &cid, i in crafted {
		for j in 0 ..< 6 {
			cid[j] = u8(i >> uint(8 * (j % 3)) + j)
		}

		prefix := old_hash(cid[:6])

		for a in 0 ..< 256 {
			b := (1024 - (prefix * 33 + a) * 33 % 1024) % 1024

			if b < 256 {
				cid[6], cid[7] = u8(a), u8(b)
				break
			}
		}

		testing.expect_value(t, index_insert(&ix, .Connection_Id, cid[:], u32(i)), Index_Error.None)
	}

	colliding := 0

	for &cid in crafted {
		if old_hash(cid[:]) == 0 {
			colliding += 1
		}
	}

	testing.expect_value(t, colliding, COUNT)

	worst := 0
	total := 0
	found: [4]u32

	for &cid, i in crafted {
		index_probes = 0
		n := index_lookup(&ix, .Connection_Id, cid[:], found[:])
		testing.expect(t, n >= 1)
		worst = max(worst, index_probes)
		total += index_probes
		_ = i
	}

	// At half load, linear probing's expected probe count is 1.5 for a hit;
	// the longest of 50,000 stays within a few dozen.
	testing.expectf(t, worst <= 64, "a lookup compared %d entries", worst)
	testing.expectf(t, total <= 3 * COUNT, "lookups compared %d entries in all", total)

	// Another index (another key) places the same ids elsewhere.
	other: Listener_Index
	index_init(&other, context.allocator)
	defer index_destroy(&other)
	testing.expect(t, index_hash(&ix.current, .Connection_Id, crafted[0][:]) != index_hash(&other.current, .Connection_Id, crafted[0][:]))
}

// A grow moves at most INDEX_MIGRATE_STEP positions per operation, and the
// old table is empty before the new one needs to grow: no insertion pays
// for a whole table.
@(test)
index_grows_a_few_entries_at_a_time :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	key: [8]u8

	for i in 0 ..< 100000 {
		(^u64)(&key[0])^ = u64(i)
		old_cursor := ix.cursor
		was_growing := ix.old.entries != nil
		testing.expect_value(t, index_insert(&ix, .Connection_Id, key[:], u32(i)), Index_Error.None)

		if was_growing && ix.old.entries != nil {
			testing.expect(t, ix.cursor - old_cursor <= INDEX_MIGRATE_STEP)
		}

		testing.expect(t, 2 * ix.current.count <= len(ix.current.entries))
	}

	testing.expect_value(t, index_count(&ix), 100000)
}

// A peer may give one reset token on many connections, and clients may
// share an original id: equal keys would form one run that every lookup
// and removal of the key walks. The index holds one slot under a reset
// token and a few under a connection id, so neither grows with the
// connections that share it. Before, 1,000 connections sharing a token made
// a lookup compare 1,000 entries.
@(test)
index_bounds_the_slots_under_one_key :: proc(t: ^testing.T) {
	COUNT :: 1000
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	token := [16]u8{0 = 7, 15 = 9}
	cid := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}

	for i in 0 ..< COUNT {
		_ = index_insert(&ix, .Reset_Token, token[:], u32(i))
		_ = index_insert(&ix, .Connection_Id, cid[:], u32(i))
	}

	found: [16]u32
	index_probes = 0
	testing.expect_value(t, index_lookup(&ix, .Reset_Token, token[:], found[:]), 1)
	testing.expectf(t, index_probes <= 32, "a token's lookup compared %d entries", index_probes)
	index_probes = 0
	testing.expect_value(t, index_lookup(&ix, .Connection_Id, cid[:], found[:]), 8)
	testing.expectf(t, index_probes <= 40, "an id's lookup compared %d entries", index_probes)
	index_probes = 0

	for i in 0 ..< COUNT {
		_ = index_remove(&ix, .Reset_Token, token[:], u32(i))
		_ = index_remove(&ix, .Connection_Id, cid[:], u32(i))
	}

	testing.expect_value(t, index_count(&ix), 0)
	testing.expectf(t, index_probes <= 64 * COUNT, "removals compared %d entries", index_probes)
}

// While a grow moves entries, a lookup or removal whose key's home in the
// old table is below the cursor (moved, empty) goes on at the cursor: it
// never walks the moved positions. Before, a probe walked from the home up
// to the cursor, as many positions as the grow had moved. Keys are chosen
// so that runs wrap from the end of the old table to its start.
@(test)
index_skips_moved_positions_during_a_grow :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	keys: [dynamic][8]u8
	defer delete(keys)
	key: [8]u8

	// Fill until a grow starts.
	for i := 0; ix.old.entries == nil || len(keys) < 1000; i += 1 {
		(^u64)(&key[0])^ = u64(i) * 0x9e3779b97f4a7c15
		_ = index_insert(&ix, .Connection_Id, key[:], u32(i))
		append(&keys, key)

		if ix.old.entries != nil && len(keys) >= 1000 {
			break
		}
	}

	if !testing.expect(t, ix.old.entries != nil, "a grow is under way") {
		return
	}

	// The grow moves up to three quarters of the old table; nothing else
	// moves it while lookups run.
	for ix.old.entries != nil && ix.cursor < 3 * len(ix.old.entries) / 4 {
		index_migrate(&ix)
	}

	worst := 0
	found: [8]u32

	for &k in keys {
		index_probes = 0
		testing.expect(t, index_lookup(&ix, .Connection_Id, k[:], found[:]) == 1)
		worst = max(worst, index_probes)
	}

	testing.expectf(t, worst <= 64, "a lookup during a grow compared %d entries", worst)

	// Removals during the grow, which they also move on, find every key.
	worst = 0

	for &k, i in keys {
		index_probes = 0
		testing.expect(t, index_remove(&ix, .Connection_Id, k[:], u32(i)))
		worst = max(worst, index_probes)
	}

	testing.expect_value(t, index_count(&ix), 0)
	testing.expectf(t, worst <= 128, "a removal during a grow compared %d entries", worst)
}

@(thread_local)
index_freed_secrets: int

// Counts the nonzero octets of each block freed: the index's tables hold
// peers' reset tokens, and are zeroed before they go back.
index_zero_check :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	location := #caller_location,
) -> ([]byte, mem.Allocator_Error) {
	count :: proc(old: rawptr, size: int) {
		for b in ([^]u8)(old)[:size] {
			index_freed_secrets += int(b != 0)
		}
	}

	if mode == .Free && old != nil {
		count(old, old_size)
	}

	// A resize moves the block: the old one is freed as it is.
	if (mode == .Resize || mode == .Resize_Non_Zeroed) && old != nil {
		block, error := runtime.heap_allocator_proc(data, .Alloc, size, alignment, nil, 0, location)

		if error != nil {
			return nil, error
		}

		copy(block, ([^]u8)(old)[:min(old_size, size)])
		count(old, old_size)
		_, _ = runtime.heap_allocator_proc(data, .Free, 0, 0, old, old_size, location)
		return block, nil
	}

	return runtime.heap_allocator_proc(data, mode, size, alignment, old, old_size, location)
}

// Reset tokens leave the index's memory zeroed: the tables a grow drains,
// the records as they grow, and all of it freed at the end. Before, the
// tables went back as they were.
@(test)
index_frees_its_tables_zeroed :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, mem.Allocator{ index_zero_check, nil })
	index_freed_secrets = 0
	token: [16]u8

	for i in 0 ..< 500 {
		token[0], token[1], token[15] = u8(i), u8(i >> 8), 0xff
		_ = index_insert(&ix, .Reset_Token, token[:], u32(i))
	}

	index_destroy(&ix)
	testing.expect_value(t, index_freed_secrets, 0)
}

// A run longer than INDEX_PROBE_LIMIT, which only someone who knew the key
// could build, makes the index move its entries to a table under a new key:
// once moved, the same keys take a few probes each.
@(test)
index_rehashes_a_long_run_under_a_new_key :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	assert(index_grow(&ix, 1024))
	known := [16]u8{0 = 1, 15 = 2}
	ix.current.key = known
	crafted: [dynamic][8]u8
	defer delete(crafted)
	key: [8]u8

	for i := u64(0); len(crafted) < INDEX_PROBE_LIMIT + 8; i += 1 {
		(^u64)(&key[0])^ = i

		if index_hash(&ix.current, .Connection_Id, key[:]) & 1023 == 0 {
			append(&crafted, key)
		}
	}

	for &k, i in crafted {
		_ = index_insert(&ix, .Connection_Id, k[:], u32(i))
	}

	testing.expect(t, ix.current.key != known, "a new key")
	testing.expect_value(t, len(ix.current.entries), 1024)

	for ix.old.entries != nil {
		index_migrate(&ix)
	}

	worst := 0
	found: [8]u32

	for &k in crafted {
		index_probes = 0
		testing.expect_value(t, index_lookup(&ix, .Connection_Id, k[:], found[:]), 1)
		worst = max(worst, index_probes)
	}

	testing.expectf(t, worst <= 16, "a lookup compared %d entries", worst)
}

// After a burst, the index gives its room back: below an eighth in use it
// moves, a few positions per operation as a grow does, to a table half as
// large, until it is no larger than eight times what it holds; and below a
// quarter of its record pages in use it empties and frees the last, a few
// records a call (index_compact). Before, the table and the records kept
// the size of their largest load.
@(test)
index_shrinks_after_a_burst :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	key: [8]u8
	BURST :: 8192
	KEPT :: 100

	for i in 0 ..< BURST {
		(^u64)(&key[0])^ = u64(i)
		_ = index_insert(&ix, .Connection_Id, key[:], u32(i))
	}

	peak := len(ix.current.entries)
	testing.expect(t, peak >= 2 * BURST)

	for i in KEPT ..< BURST {
		(^u64)(&key[0])^ = u64(i)
		old_cursor := ix.cursor
		was_moving := ix.old.entries != nil
		testing.expect(t, index_remove(&ix, .Connection_Id, key[:], u32(i)))

		if was_moving && ix.old.entries != nil {
			testing.expect(t, ix.cursor - old_cursor <= INDEX_MIGRATE_STEP)
		}
	}

	size := len(ix.current.entries) + len(ix.old.entries)
	testing.expectf(t, size <= 2 * 8 * KEPT, "%d positions for %d keys, %d at the peak", size, KEPT, peak)

	// The record pages go too, the last emptied a few records at a time.
	record_peak := index_record_bytes(&ix)

	for _ in 0 ..< 10_000 {
		index_compact_unchained(&ix)
	}

	records := index_record_bytes(&ix)
	most := (4 * KEPT / INDEX_PAGE_RECORDS + 2) * size_of(Index_Page) + 64 * size_of(^Index_Page)
	testing.expectf(t, records <= most, "%d bytes of records for %d keys, %d at the peak", records, KEPT, record_peak)
	found: [1]u32

	for i in 0 ..< KEPT {
		(^u64)(&key[0])^ = u64(i)
		testing.expect_value(t, index_lookup(&ix, .Connection_Id, key[:], found[:]), 1)
	}
}

// Late in a move every old position from the cursor on may be held, by
// entries and tombstones: a lookup or removal there stops after one cycle
// over them. Before, a probe past the table's end went on at the cursor
// and found no empty position, ever.
@(test)
index_stops_in_a_full_tail_of_a_move :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	key: [8]u8

	for i := 0; ix.old.entries == nil; i += 1 {
		(^u64)(&key[0])^ = u64(i)
		_ = index_insert(&ix, .Connection_Id, key[:], u32(i))
	}

	for ix.cursor < len(ix.old.entries) - INDEX_MIGRATE_STEP {
		index_migrate(&ix)
	}

	// The tail held whole: tombstones where there is no entry.
	for &e in ix.old.entries[ix.cursor:] {
		if e.hash == 0 {
			e = { hash = 1 }
		}
	}

	absent := [8]u8{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	found: [8]u32
	index_probes = 0
	testing.expect_value(t, index_lookup(&ix, .Connection_Id, absent[:], found[:]), 0)
	testing.expect(t, index_probes <= 2 * INDEX_MIGRATE_STEP + len(ix.current.entries), "one cycle")
	testing.expect(t, !index_remove(&ix, .Connection_Id, absent[:], 1))

	// The tombstones made up for the test go before the move ends.
	for &e in ix.old.entries[ix.cursor:] {
		if e.hash == 1 && e.record == 0 {
			e = {}
		}
	}
}

// A rehash of a table past a quarter load moves to one twice as large, so
// the new table stays under half load while the move runs: every operation
// takes at most INDEX_MIGRATE_STEP old positions. Before, a same-size
// rehash of a table near half load reached half load before the move
// ended, and the next insertion finished the move at once.
@(test)
index_rehash_stays_incremental_near_half_load :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	assert(index_grow(&ix, 1024))
	known := [16]u8{0 = 3, 15 = 4}
	ix.current.key = known
	key: [8]u8

	// Near half load, under the key the test knows.
	for i := u64(1 << 40); ix.current.count < 400; i += 1 {
		(^u64)(&key[0])^ = i
		_ = index_insert(&ix, .Connection_Id, key[:], u32(i))
	}

	// A run the known key makes long.
	for i := u64(0); ix.old.entries == nil; i += 1 {
		(^u64)(&key[0])^ = i

		if index_hash(&ix.current, .Connection_Id, key[:]) & 1023 == 0 {
			_ = index_insert(&ix, .Connection_Id, key[:], u32(i))
		}
	}

	testing.expect_value(t, len(ix.current.entries), 2048)

	for i := u64(1 << 41); ix.old.entries != nil; i += 1 {
		left := len(ix.old.entries) - ix.cursor
		(^u64)(&key[0])^ = i
		testing.expect_value(t, index_insert(&ix, .Connection_Id, key[:], u32(i)), Index_Error.None)

		if ix.old.entries == nil {
			testing.expectf(t, left <= INDEX_MIGRATE_STEP, "one insertion ended a move with %d positions left", left)
		}
	}
}

// Records never move as the index takes more: a new record costs no copy of
// the others, whatever their number. Before, the records were one block
// that doubled, each doubling copying every record (some 128 MB at a
// million connections) inside the operation that needed one more.
@(test)
index_records_stay_where_they_are_as_it_grows :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	key: [8]u8
	key[0] = 1
	first, made := index_record_make(&ix, .Connection_Id, key[:], 1)
	assert(made == .None)
	at := index_record(&ix, first)

	for i in 0 ..< 100_000 {
		(^u64)(&key[0])^ = u64(i) + 2
		_, made = index_record_make(&ix, .Connection_Id, key[:], u32(i))
		assert(made == .None)
	}

	testing.expect(t, index_record(&ix, first) == at, "the first record moved")
	testing.expect_value(t, index_record(&ix, first).slot, u32(1))
}

// Waves of connections coming and going, with forced rehashes under new
// keys and record pages emptied as they go, agree with a model at every
// step: each connection has one to three keys whose records are chained
// from its head, as a listener's are, and the compaction's hook re-links
// the records it moves; each key finds exactly its connection, the records
// in use are the model's keys, and freed record numbers are taken again
// before a page is added, so the pages never pass what the peak needs.
@(test)
index_churn_agrees_with_a_model :: proc(t: ^testing.T) {
	Churn_Conn :: struct {
		keys: [3][8]u8,
		n:    int,
		head: u32,
	}
	Churn :: struct {
		ix:    Listener_Index,
		conns: map[u32]Churn_Conn,
	}
	c: Churn
	index_init(&c.ix, context.allocator)
	defer index_destroy(&c.ix)
	c.conns = make(map[u32]Churn_Conn)
	defer delete(c.conns)
	order := make([dynamic]u32)
	defer delete(order)
	state := rand.create(20261215)
	context.random_generator = rand.default_random_generator(&state)
	peak := 0
	keys := 0

	moved :: proc(user: rawptr, old, new: u32) {
		c := cast(^Churn)user
		conn := &c.conns[index_record(&c.ix, new).slot]

		if conn.head == old {
			conn.head = new
			return
		}

		for id := conn.head; id != 0; id = index_record(&c.ix, id).next {
			if r := index_record(&c.ix, id); r.next == old {
				r.next = new
				return
			}
		}

		panic("a moved record is in its chain")
	}

	check :: proc(t: ^testing.T, c: ^Churn, keys, step: int) -> bool {
		if !testing.expectf(t, c.ix.live == keys, "step %d: %d records, %d keys", step, c.ix.live, keys) {
			return false
		}

		for slot, &conn in c.conns {
			chained := 0

			for id := conn.head; id != 0; id = index_record(&c.ix, id).next {
				chained += 1
			}

			if !testing.expectf(t, chained == conn.n, "step %d: a chain of %d for %d keys", step, chained, conn.n) {
				return false
			}

			for &k in conn.keys[:conn.n] {
				found: [INDEX_KEY_SLOTS]u32
				n := index_lookup(&c.ix, .Connection_Id, k[:], found[:])

				if !testing.expectf(t, n == 1 && found[0] == slot, "step %d: a key lost its connection", step) {
					return false
				}
			}
		}

		return true
	}

	step := 0
	next_slot := u32(1)

	for wave in 0 ..< 3 {
		// Up to some thousands of keys, then down to a few dozen.
		for keys < 6000 {
			conn := Churn_Conn { n = 1 + rand.int_max(3) }
			slot := next_slot
			next_slot += 1
			last: u32 = 0

			for &k in conn.keys[:conn.n] {
				(^u64)(&k[0])^ = rand.uint64()
				id, made := index_record_make(&c.ix, .Connection_Id, k[:], slot)
				assert(made == .None)
				assert(index_enter(&c.ix, id) == .None)

				if last == 0 {
					conn.head = id
				} else {
					index_record(&c.ix, last).next = id
				}

				last = id
			}

			c.conns[slot] = conn
			append(&order, slot)
			keys += conn.n
			peak = max(peak, keys)
			step += 1

			if rand.int_max(4) == 0 {
				index_compact(&c.ix, &c, moved)
			}

			if rand.int_max(2000) == 0 && c.ix.old.entries == nil {
				assert(index_grow(&c.ix, len(c.ix.current.entries)))
			}

			if step % 997 == 0 && !check(t, &c, keys, step) {
				return
			}
		}

		for keys > 40 {
			at := rand.int_max(len(order))
			slot := order[at]
			unordered_remove(&order, at)
			conn := c.conns[slot]

			for id := conn.head; id != 0; {
				next := index_record(&c.ix, id).next
				index_record_free(&c.ix, id)
				id = next
			}

			keys -= conn.n
			delete_key(&c.conns, slot)
			step += 1
			index_compact(&c.ix, &c, moved)

			if step % 991 == 0 && !check(t, &c, keys, step) {
				return
			}
		}

		for _ in 0 ..< 2000 {
			index_compact(&c.ix, &c, moved)
		}

		if !check(t, &c, keys, step) {
			return
		}

		most := peak / INDEX_PAGE_RECORDS + 2
		testing.expectf(t, len(c.ix.pages) <= most, "wave %d: %d pages at most %d", wave, len(c.ix.pages), most)
	}

	testing.expectf(t, len(c.ix.pages) <= 2, "%d pages left for %d records", len(c.ix.pages), keys)
}

// Records made while the last page is being emptied may fill the pages
// below: the emptying then gives up, and the last page takes records again,
// the places already moved out of it among them. Before, the next move took
// a record no page had and failed an assertion (record 0, with assertions
// off), and the moved-out places were never taken again.
@(test)
index_compact_gives_up_when_the_lower_pages_fill :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	key: [8]u8
	ids := make([dynamic]u32)
	defer delete(ids)

	make_one :: proc(ix: ^Listener_Index, key: ^[8]u8, ids: ^[dynamic]u32) {
		(^u64)(&key[0])^ += 1
		id, made := index_record_make(ix, .Connection_Id, key[:], 1)
		assert(made == .None)
		append(ids, id)
	}

	// The first page full, a hundred on the second.
	for len(ids) < INDEX_PAGE_RECORDS - 1 + 100 {
		make_one(&ix, &key, &ids)
	}

	testing.expect_value(t, len(ix.pages), 2)

	// Twenty kept on the first page: 120 in use, under a quarter of 512.
	for id in ids[20:INDEX_PAGE_RECORDS - 1] {
		index_record_free(&ix, id)
	}

	index_compact_unchained(&ix)
	testing.expect(t, ix.evacuating != 0, "the last page is being emptied")

	// A wave of records fills the first page.
	for ix.with_free != 0 {
		make_one(&ix, &key, &ids)
	}

	// The page's own free places and the ones moved out of it.
	moved := INDEX_PAGE_RECORDS - 100 + INDEX_COMPACT_STEP
	index_compact_unchained(&ix)
	testing.expect_value(t, ix.evacuating, 0)
	testing.expect_value(t, ix.pages[1].free_count, moved)

	// Every free place of the last page is taken before a page is added.
	for _ in 0 ..< moved {
		make_one(&ix, &key, &ids)
	}

	testing.expect_value(t, len(ix.pages), 2)
}

// A freed record's number is taken again before a page is added: records
// freed on the first page are what the next records get, and the pages stay
// as many.
@(test)
index_reuses_freed_records_before_adding_a_page :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	key: [8]u8
	ids := make([dynamic]u32)
	defer delete(ids)

	for len(ids) < INDEX_PAGE_RECORDS + 40 {
		(^u64)(&key[0])^ += 1
		id, made := index_record_make(&ix, .Connection_Id, key[:], 1)
		assert(made == .None)
		append(&ids, id)
	}

	pages := len(ix.pages)
	freed := make(map[u32]bool)
	defer delete(freed)

	for id in ids[10:60] {
		index_record_free(&ix, id)
		freed[id] = true
	}

	// The second page's free places and the fifty freed ones, before any
	// page more.
	room := pages * INDEX_PAGE_RECORDS - 1 - ix.live
	reused := 0

	for _ in 0 ..< room {
		(^u64)(&key[0])^ += 1
		id, made := index_record_make(&ix, .Connection_Id, key[:], 2)
		assert(made == .None)
		reused += int(id in freed)
	}

	testing.expect_value(t, len(ix.pages), pages)
	testing.expect_value(t, reused, 50)
	(^u64)(&key[0])^ += 1
	_, _ = index_record_make(&ix, .Connection_Id, key[:], 3)
	testing.expect_value(t, len(ix.pages), pages + 1)
}
