package quic

import "core:math/rand"
import "core:testing"

// Random inserts and removals, stream ids of every kind, agree with a map at
// every step, the table full to CONNECTION_STREAMS included: removal's
// backward shift keeps every remaining id reachable.
@(test)
id_index_agrees_with_a_map :: proc(t: ^testing.T) {
	x := new(Id_Index)
	defer free(x)
	model := make(map[u64]int)
	defer delete(model)
	slots: [CONNECTION_STREAMS]u64
	used: [CONNECTION_STREAMS]bool
	state := rand.create(137)
	context.random_generator = rand.default_random_generator(&state)

	for round in 0 ..< 20_000 {
		slot := rand.int_max(CONNECTION_STREAMS)

		if used[slot] {
			id_index_remove(x, slots[slot])
			delete_key(&model, slots[slot])
			used[slot] = false
		} else {
			id := u64(rand.int_max(4096)) << 2 | u64(rand.int_max(4))

			if id in model {
				continue
			}

			id_index_insert(x, id, slot)
			model[id] = slot
			slots[slot] = id
			used[slot] = true
		}

		if round % 97 != 0 {
			continue
		}

		testing.expect_value(t, x.count, len(model))

		for id, want in model {
			if id_index_find(x, id) != want {
				testing.expectf(t, false, "id %d: slot %d, want %d", id, id_index_find(x, id), want)
				return
			}
		}

		testing.expect_value(t, id_index_find(x, 1 << 40), -1)
	}

	id_index_remove(x, 1 << 40)
	testing.expect_value(t, x.count, len(model))
	id_index_clear(x)
	testing.expect_value(t, x.count, 0)
}

// Ids that share a home and wrap past the table's end are found, and each
// stays found when one before it in the run is removed.
@(test)
id_index_keeps_a_wrapping_run_reachable :: proc(t: ^testing.T) {
	x: Id_Index
	ids: [6]u64
	n := 0

	for id: u64 = 0; n < len(ids); id += 1 {
		if id_index_home(id) == ID_INDEX_SLOTS - 2 {
			ids[n] = id
			n += 1
		}
	}

	for id, i in ids {
		id_index_insert(&x, id, i)
	}

	id_index_remove(&x, ids[1])

	for id, i in ids {
		testing.expect_value(t, id_index_find(&x, id), -1 if i == 1 else i)
	}
}
