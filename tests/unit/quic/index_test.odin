package quic

import "core:math/rand"
import "core:testing"

Index_Test_Records :: struct {
	ids: [CONNECTION_STREAMS]u64,
}

index_test_id :: proc(r: ^Index_Test_Records, slot: int) -> u64 {
	return r.ids[slot]
}

@(test)
id_index_agrees_with_a_map :: proc(t: ^testing.T) {
	x := new(Id_Index)
	defer free(x)
	model := make(map[u64]int)
	defer delete(model)
	records := new(Index_Test_Records)
	defer free(records)
	used: [CONNECTION_STREAMS]bool
	state := rand.create(137)
	context.random_generator = rand.default_random_generator(&state)

	for round in 0 ..< 20_000 {
		slot := rand.int_max(CONNECTION_STREAMS)

		if used[slot] {
			id_index_remove(x, records, records.ids[slot], index_test_id)
			delete_key(&model, records.ids[slot])
			used[slot] = false
		} else {
			id := u64(rand.int_max(4096)) << 2 | u64(rand.int_max(4))

			if id in model {
				continue
			}

			records.ids[slot] = id
			id_index_insert(x, records, id, slot, index_test_id)
			model[id] = slot
			used[slot] = true
		}

		if round % 97 != 0 {
			continue
		}

		testing.expect_value(t, x.count, len(model))

		for id, want in model {
			if found := id_index_find(x, records, id, index_test_id); found != want {
				testing.expectf(t, false, "id %d: slot %d, want %d", id, found, want)
				return
			}
		}

		testing.expect_value(t, id_index_find(x, records, 1 << 40, index_test_id), -1)
	}

	id_index_remove(x, records, 1 << 40, index_test_id)
	testing.expect_value(t, x.count, len(model))
	id_index_clear(x)
	testing.expect_value(t, x.count, 0)
}

@(test)
id_index_keeps_a_wrapping_run_reachable :: proc(t: ^testing.T) {
	x: Id_Index
	records: Index_Test_Records
	WRAPPING :: 6
	n := 0

	for id: u64 = 0; n < WRAPPING; id += 1 {
		if id_index_home(id) == ID_INDEX_SLOTS - 2 {
			records.ids[n] = id
			n += 1
		}
	}

	for id, i in records.ids[:WRAPPING] {
		id_index_insert(&x, &records, id, i, index_test_id)
	}

	id_index_remove(&x, &records, records.ids[1], index_test_id)

	for id, i in records.ids[:WRAPPING] {
		found := id_index_find(&x, &records, id, index_test_id)
		testing.expect_value(t, found, -1 if i == 1 else i)
	}
}
