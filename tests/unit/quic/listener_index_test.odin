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

	for k, slots in model {
		k := k
		testing.expect_value(t, index_lookup(&ix, k.kind, k.key[:k.len], found[:]), len(slots))
	}
}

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

	testing.expectf(t, worst <= 64, "a lookup compared %d entries", worst)
	testing.expectf(t, total <= 3 * COUNT, "lookups compared %d entries in all", total)

	other: Listener_Index
	index_init(&other, context.allocator)
	defer index_destroy(&other)
	testing.expect(t, index_hash(&ix.current, .Connection_Id, crafted[0][:]) != index_hash(&other.current, .Connection_Id, crafted[0][:]))
}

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

@(test)
index_skips_moved_positions_during_a_grow :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	keys: [dynamic][8]u8
	defer delete(keys)
	key: [8]u8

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

	for &e in ix.old.entries[ix.cursor:] {
		if e.hash == 1 && e.record == 0 {
			e = {}
		}
	}
}

@(test)
index_rehash_stays_incremental_near_half_load :: proc(t: ^testing.T) {
	ix: Listener_Index
	index_init(&ix, context.allocator)
	defer index_destroy(&ix)
	assert(index_grow(&ix, 1024))
	known := [16]u8{0 = 3, 15 = 4}
	ix.current.key = known
	key: [8]u8

	for i := u64(1 << 40); ix.current.count < 400; i += 1 {
		(^u64)(&key[0])^ = i
		_ = index_insert(&ix, .Connection_Id, key[:], u32(i))
	}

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

	for len(ids) < INDEX_PAGE_RECORDS - 1 + 100 {
		make_one(&ix, &key, &ids)
	}

	testing.expect_value(t, len(ix.pages), 2)

	for id in ids[20:INDEX_PAGE_RECORDS - 1] {
		index_record_free(&ix, id)
	}

	index_compact_unchained(&ix)
	testing.expect(t, ix.evacuating != 0, "the last page is being emptied")

	for ix.with_free != 0 {
		make_one(&ix, &key, &ids)
	}

	moved := INDEX_PAGE_RECORDS - 100 + INDEX_COMPACT_STEP
	index_compact_unchained(&ix)
	testing.expect_value(t, ix.evacuating, 0)
	testing.expect_value(t, ix.pages[1].free_count, moved)

	for _ in 0 ..< moved {
		make_one(&ix, &key, &ids)
	}

	testing.expect_value(t, len(ix.pages), 2)
}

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

@(test)
index_reserve_holds_its_records_and_tables_through_churn :: proc(t: ^testing.T) {
	RECORDS :: 1000
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	ix: Listener_Index
	index_init(&ix, mem.tracking_allocator(&tracker))
	defer index_destroy(&ix)
	testing.expect(t, index_reserve(&ix, RECORDS))
	pages, entries := len(ix.pages), len(ix.current.entries)
	testing.expect_value(t, entries, index_reserve_entries(RECORDS))
	testing.expect_value(t, len(ix.spare), entries)
	allocations := tracker.total_allocation_count

	for round in 0 ..< 3 {
		for i in 0 ..< RECORDS {
			key := [8]u8{u8(round), u8(i), u8(i >> 8), 1, 2, 3, 4, 5}
			testing.expect_value(t, index_insert(&ix, .Connection_Id, key[:], u32(i)), Index_Error.None)
		}

		for i in 0 ..< RECORDS {
			key := [8]u8{u8(round), u8(i), u8(i >> 8), 1, 2, 3, 4, 5}
			testing.expect(t, index_remove(&ix, .Connection_Id, key[:], u32(i)))
			index_compact_unchained(&ix)
		}

		testing.expect_value(t, len(ix.pages), pages)
		testing.expect(t, len(ix.current.entries) >= entries, "the table keeps its reserved size")
	}

	testing.expect_value(t, tracker.total_allocation_count, allocations)
	grown := index_grow(&ix, entries)
	testing.expect(t, grown)
	testing.expect_value(t, tracker.total_allocation_count, allocations)
}
