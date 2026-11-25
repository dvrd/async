package hpack

import rt "base:runtime"
import "core:mem"
import "core:testing"

// Reference dynamic table straight from RFC7541 section4: fields newest first,
// each a borrowed view of an immutable source, shifted on every insertion.
Ring_Model :: struct {
	fields:  [dynamic]Field,
	logical: u32,
	maximum: u32,
}

ring_model_cost :: proc(field: Field) -> u32 {
	return u32(len(field.name) + len(field.value) + 32)
}

ring_model_evict :: proc(model: ^Ring_Model, limit: u32) {
	for len(model.fields) > 0 && model.logical > limit {
		model.logical -= ring_model_cost(pop(&model.fields))
	}
}

ring_model_insert :: proc(model: ^Ring_Model, field: Field) {
	cost := u64(len(field.name)) + u64(len(field.value)) + 32

	if cost > u64(model.maximum) {
		ring_model_evict(model, 0)
		return
	}

	ring_model_evict(model, model.maximum - u32(cost))
	inject_at(&model.fields, 0, field)
	model.logical += u32(cost)
}

ring_model_find :: proc(model: ^Ring_Model, field: Field) -> (full, name: u64) {
	for candidate, position in model.fields {
		if candidate.name == field.name {
			index := STATIC_TABLE_SIZE + 1 + u64(position)

			if name == 0 {
				name = index
			}

			if candidate.value == field.value {
				return index, name
			}
		}
	}

	return 0, name
}

Ring_Random :: struct {
	state: u64,
}

ring_random :: proc(random: ^Ring_Random, bound: int) -> int {
	random.state ~= random.state << 13
	random.state ~= random.state >> 7
	random.state ~= random.state << 17

	return int(random.state % u64(bound))
}

// Whole-table comparison through every read path, plus the ring invariants.
ring_test_same :: proc(t: ^testing.T, table: ^Table, model: ^Ring_Model, scratch: []u8, step: int) -> bool {
	stats, _ := table_stats(table)
	same := stats.entries == len(model.fields) && stats.logical_bytes == model.logical && stats.max_bytes == model.maximum
	used := 0

	for expected, position in model.fields {
		index := STATIC_TABLE_SIZE + 1 + u64(position)
		name_size, value_size, sized := table_sizes(table, index)
		field, found := table_get(table, index, scratch)
		name, named := table_name(table, index, scratch[len(scratch) / 2:])
		same &&= sized && name_size == len(expected.name) && value_size == len(expected.value)
		same &&= found && field == expected
		same &&= named && name == expected.name
		used += len(expected.name) + len(expected.value)
	}

	_, past := table_get(table, STATIC_TABLE_SIZE + 1 + u64(len(model.fields)), scratch)
	same &&= !past
	same &&= table._used == used && used <= len(table._storage)
	same &&= table._count == 0 || table._tail == table_advance(table, int(table._entries[table._oldest].offset), used)
	same &&= table._count > 0 || table._tail == 0 && table._oldest == 0
	testing.expectf(t, same, "step %d: table differs from the reference", step)

	return same
}

ring_test_wraps :: proc(table: ^Table) -> (name, value: bool) {
	for position in 0 ..< table._count {
		entry := table._entries[table_slot(table, position)]
		middle := int(entry.offset + entry.name_size)
		name ||= middle > len(table._storage)
		value ||= middle < len(table._storage) && middle + int(entry.value_size) > len(table._storage)
	}

	return
}

@(test)
hpack_table_ring_matches_reference_on_random_sequences :: proc(t: ^testing.T) {
	pool := make([]u8, 8192)
	defer delete(pool)
	random := Ring_Random{0x2545f4914f6cdd1d}

	for &octet in pool {
		octet = 'a' + u8(ring_random(&random, 3))
	}

	scratch := make([]u8, 2 * len(pool))
	defer delete(scratch)

	for capacity in ([?]u32{0, 31, 32, 33, 64, 95, 96, 100, 257, 1024, 4096}) {
		table: Table
		model: Ring_Model
		testing.expect_value(t, table_init(&table, capacity, rt.heap_allocator()).kind, .None)
		model.maximum = capacity
		reserved, _ := table_stats(&table)
		testing.expect_value(t, reserved.storage_bytes, u64(capacity))
		testing.expect_value(t, reserved.metadata_bytes, u64(capacity / 32) * 12)
		name_wraps, value_wraps, slot_wraps, emptied := 0, 0, 0, 0

		for step in 0 ..< 6000 {
			switch choice := ring_random(&random, 100); {
			case choice < 4:
				maximum := u32(ring_random(&random, int(capacity) + 1))

				if choice == 0 {
					maximum = 0
				}

				testing.expect_value(t, table_set_max(&table, maximum).kind, .None)
				model.maximum = maximum
				ring_model_evict(&model, maximum)
			case choice < 10:
				testing.expect_value(t, table_set_max(&table, capacity).kind, .None)
				model.maximum = capacity
			case:
				// Few distinct names so they collide, values up to and past the table.
				name_size := ring_random(&random, 13)
				value_size := ring_random(&random, 40)

				if choice < 15 {
					value_size = ring_random(&random, int(capacity) + 40)
				}

				name_at := 16 * ring_random(&random, 4)
				value_at := ring_random(&random, len(pool) - value_size)
				field := Field {
					name  = string(pool[name_at:name_at + name_size]),
					value = string(pool[value_at:value_at + value_size]),
				}

				testing.expect_value(t, table_insert(&table, field).kind, .None)
				ring_model_insert(&model, field)
				probe := Field {
					name  = field.name,
					value = string(pool[:ring_random(&random, 3)]),
				}

				for candidate in ([2]Field{field, probe}) {
					full, name := table_find(&table, candidate)
					want_full, want_name := ring_model_find(&model, candidate)
					testing.expectf(t, full == want_full && name == want_name, "step %d: find differs", step)
				}
			}

			if !ring_test_same(t, &table, &model, scratch, step) {
				break
			}

			name_wrap, value_wrap := ring_test_wraps(&table)
			name_wraps += int(name_wrap)
			value_wraps += int(value_wrap)
			slot_wraps += int(table._count > 0 && table._oldest + table._count > len(table._entries))
			emptied += int(table._count == 0)
		}

		// The sequences really exercise the wrapped paths, not only the model.
		if capacity >= 257 {
			testing.expect(t, name_wraps > 0 && value_wraps > 0 && slot_wraps > 0 && emptied > 0)
		}

		final, _ := table_stats(&table)
		testing.expect_value(t, final.reserved_bytes, reserved.reserved_bytes)
		table_destroy(&table)
		delete(model.fields)
	}
}

ring_test_field :: proc(t: ^testing.T, table: ^Table, index: u64, name, value: string) {
	scratch: [128]u8
	field, found := table_get(table, index, scratch[:])
	testing.expect(t, found)
	testing.expect_value(t, field.name, name)
	testing.expect_value(t, field.value, value)
}

@(test)
hpack_table_ring_wraps_names_and_values :: proc(t: ^testing.T) {
	table: Table
	testing.expect_value(t, table_init(&table, 128, rt.heap_allocator()).kind, .None)
	defer table_destroy(&table)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	// 3 entries of 10 octets (42 each) fit; the fourth evicts the first.
	testing.expect_value(t, table_insert(&table, {name = "aaaa", value = "AAAAAA"}).kind, .None)
	testing.expect_value(t, table_insert(&table, {name = "bbbb", value = "BBBBBB"}).kind, .None)
	testing.expect_value(t, table_insert(&table, {name = "cccc", value = "CCCCCC"}).kind, .None)
	testing.expect_value(t, table._tail, 30)
	// 120 octets written before this one: the value crosses the end.
	for _ in 0 ..< 9 {
		testing.expect_value(t, table_insert(&table, {name = "dddd", value = "DDDDDD"}).kind, .None)
	}

	testing.expect_value(t, table._tail, 120)
	testing.expect_value(t, table_insert(&table, {name = "eeee", value = "EEEEEE"}).kind, .None)
	testing.expect_value(t, table._entries[table_slot(&table, 0)], Table_Entry{120, 4, 6})
	testing.expect_value(t, table._tail, 2)
	testing.expect_value(t, string(table._storage[120:]), "eeeeEEEE")
	testing.expect_value(t, string(table._storage[:2]), "EE")
	ring_test_field(t, &table, 62, "eeee", "EEEEEE")
	ring_test_field(t, &table, 63, "dddd", "DDDDDD")
	ring_test_field(t, &table, 64, "dddd", "DDDDDD")
	full, name := table_find(&table, {name = "eeee", value = "EEEEEE"})
	testing.expect(t, full == 62 && name == 62)
	full, name = table_find(&table, {name = "eeee", value = "EEEEEF"})
	testing.expect(t, full == 0 && name == 62)
	full, name = table_find(&table, {name = "eeee", value = "EEEEFE"})
	testing.expect(t, full == 0 && name == 62)
	// A value that ends exactly at the end leaves the next entry at offset 0.
	testing.expect_value(t, table_set_max(&table, 0).kind, .None)
	testing.expect_value(t, table._tail, 0)
	testing.expect_value(t, table_set_max(&table, 128).kind, .None)

	for _ in 0 ..< 63 {
		testing.expect_value(t, table_insert(&table, {name = "f", value = "F"}).kind, .None)
	}

	testing.expect_value(t, table._tail, 126)
	testing.expect_value(t, table_insert(&table, {name = "h", value = "H"}).kind, .None)
	testing.expect_value(t, table._tail, 0)
	testing.expect_value(t, table._entries[table_slot(&table, 0)], Table_Entry{126, 1, 1})
	ring_test_field(t, &table, 62, "h", "H")
	testing.expect_value(t, table_insert(&table, {}).kind, .None)
	testing.expect_value(t, table._entries[table_slot(&table, 0)], Table_Entry{0, 0, 0})
	ring_test_field(t, &table, 62, "", "")
	ring_test_field(t, &table, 63, "h", "H")
	full, name = table_find(&table, {})
	testing.expect(t, full == 62 && name == 62)
	full, name = table_find(&table, {name = "h", value = "H"})
	testing.expect(t, full == 63 && name == 63)
	// Once more round to 126: now the name itself is split 2+2.
	for _ in 0 ..< 63 {
		testing.expect_value(t, table_insert(&table, {name = "f", value = "F"}).kind, .None)
	}

	testing.expect_value(t, table._tail, 126)
	testing.expect_value(t, table_insert(&table, {name = "gggg", value = "GGGGGG"}).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 3)
	testing.expect_value(t, string(table._storage[126:]), "gg")
	testing.expect_value(t, string(table._storage[:8]), "ggGGGGGG")
	ring_test_field(t, &table, 62, "gggg", "GGGGGG")
	ring_test_field(t, &table, 63, "f", "F")
	short: [4]u8
	wrapped, named := table_name(&table, 62, short[:])
	testing.expect(t, named)
	testing.expect_value(t, wrapped, "gggg")
	full, name = table_find(&table, {name = "gggg", value = "GGGGGG"})
	testing.expect(t, full == 62 && name == 62)
	full, name = table_find(&table, {name = "ggxg", value = "GGGGGG"})
	testing.expect(t, full == 0 && name == 0)
	full, name = table_find(&table, {name = "gggx", value = "GGGGGG"})
	testing.expect(t, full == 0 && name == 0)
}

@(test)
hpack_table_ring_eviction_and_size_updates :: proc(t: ^testing.T) {
	table: Table
	testing.expect_value(t, table_init(&table, 200, rt.heap_allocator()).kind, .None)
	defer table_destroy(&table)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	reserved := table_test_view(&table).reserved_bytes
	testing.expect_value(t, reserved, u64(200 + 6 * size_of(Table_Entry)))

	for name in ([4]string{"one", "two", "three", "four"}) {
		testing.expect_value(t, table_insert(&table, {name = name, value = "value"}).kind, .None)
	}

	// 40+40+42+41: all four live.
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(163))
	// Smaller: only the oldest entries leave, newest keep their indices.
	testing.expect_value(t, table_set_max(&table, 83).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 2)
	ring_test_field(t, &table, 62, "four", "value")
	ring_test_field(t, &table, 63, "three", "value")
	// An insertion under the smaller size evicts down to what still fits.
	testing.expect_value(t, table_insert(&table, {name = "five", value = "value"}).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 2)
	ring_test_field(t, &table, 62, "five", "value")
	ring_test_field(t, &table, 63, "four", "value")
	// To zero: empty, both rings rewind, nothing is found, nothing can enter.
	testing.expect_value(t, table_set_max(&table, 0).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(0))
	testing.expect(t, table._tail == 0 && table._oldest == 0 && table._used == 0)
	scratch: [16]u8
	_, found := table_get(&table, 62, scratch[:])
	testing.expect(t, !found)
	full, name := table_find(&table, {name = "five", value = "value"})
	testing.expect(t, full == 0 && name == 0)
	testing.expect_value(t, table_insert(&table, {}).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	// Eviction to empty by insertion: one entry that needs the whole table.
	testing.expect_value(t, table_set_max(&table, 200).kind, .None)
	testing.expect_value(t, table_insert(&table, {name = "a", value = "1"}).kind, .None)
	testing.expect_value(t, table_insert(&table, {name = "b", value = "2"}).kind, .None)
	whole: [168]u8
	testing.expect_value(t, table_insert(&table, {value = string(whole[:])}).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 1)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(200))
	testing.expect_value(t, table._entries[table._oldest].offset, u32(0))
	// One octet more than the table: empties it and succeeds (RFC7541 4.4).
	larger: [169]u8
	testing.expect_value(t, table_insert(&table, {value = string(larger[:])}).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_insert(&table, {name = "after", value = "empty"}).kind, .None)
	ring_test_field(t, &table, 62, "after", "empty")
	// Larger than the current size but not than the reserve: same outcome.
	testing.expect_value(t, table_set_max(&table, 64).kind, .None)
	testing.expect_value(t, table_insert(&table, {name = "name", value = string(whole[:29])}).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_insert(&table, {name = "name", value = string(whole[:28])}).kind, .None)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(64))
	testing.expect_value(t, table_test_view(&table).reserved_bytes, reserved)
}

// Encoder and decoder tables stay identical through wrapping inserts, size
// updates and failed encodes, and every block decodes to its source fields.
@(test)
hpack_block_ring_roundtrip_random :: proc(t: ^testing.T) {
	pool: [1024]u8
	random := Ring_Random{0x9e3779b97f4a7c15}

	for &octet in pool {
		octet = 'a' + u8(ring_random(&random, 4))
	}

	for capacity in ([3]u32{64, 160, 1024}) {
		limits := DEFAULT_LIMITS
		limits.table_bytes = capacity
		limits.encoded_block_bytes = 4096
		limits.decoded_field_bytes = 4096
		limits.fields = 16
		limits.string_bytes = 256
		e: Encoder
		d: Decoder
		s: Field_Section
		testing.expect_value(t, encoder_init(&e, limits, capacity, rt.heap_allocator()).kind, .None)
		testing.expect_value(t, decoder_init(&d, limits, capacity, rt.heap_allocator()).kind, .None)
		testing.expect_value(t, section_init(&s, limits, rt.heap_allocator()).kind, .None)
		wire: [4096]u8
		scratch: [2][512]u8
		fields, previous: [8]Field
		indexed := 0

		rounds: for round in 0 ..< 3000 {
			count := ring_random(&random, len(fields) + 1)

			for &field in fields[:count] {
				name_size := 1 + ring_random(&random, 2)
				value_size := ring_random(&random, 24)

				if ring_random(&random, 20) == 0 {
					value_size = ring_random(&random, 200)
				}

				name_at := ring_random(&random, len(pool) - name_size)
				value_at := ring_random(&random, len(pool) - value_size)
				field = {
					name          = string(pool[name_at:name_at + name_size]),
					value         = string(pool[value_at:value_at + value_size]),
					never_indexed = ring_random(&random, 16) == 0,
				}

				// Repeats of the previous block become indexed representations.
				if ring_random(&random, 3) == 0 {
					field = previous[ring_random(&random, len(previous))]
				}
			}

			if ring_random(&random, 12) == 0 {
				size := u32(ring_random(&random, int(capacity) + 1))

				if ring_random(&random, 4) == 0 {
					size = 0
				}

				testing.expect_value(t, encoder_set_allowed(&e, size).kind, .None)
				testing.expect_value(t, decoder_set_allowed(&d, size).kind, .None)
			}

			huffman := ring_random(&random, 2) == 0
			indexing := Indexing.Incremental

			if ring_random(&random, 8) == 0 {
				indexing = .Without
			}

			// A rejected call leaves the live table untouched and the shadow stale.
			if ring_random(&random, 6) == 0 {
				_, error := encoder_encode(&e, nil, fields[:count], huffman, indexing)
				testing.expect(t, error.kind == .Destination_Undersized || count == 0 && !e._pending)
			}

			if indexing == .Incremental && count > 0 && !fields[0].never_indexed {
				full, _ := table_find(&e._table, fields[0])
				indexed += int(full != 0)
			}

			written, error := encoder_encode(&e, wire[:], fields[:count], huffman, indexing)
			testing.expect_value(t, error.kind, .None)
			result := block_test_decode(&d, &s, wire[:written], 7)
			testing.expect_value(t, result.status, .Ready)
			decoded, _ := section_fields(&s)
			block_test_fields(t, decoded, fields[:count])
			testing.expect_value(t, section_reset(&s).kind, .None)
			previous = fields
			same := e._table._count == d._table._count && e._table._logical == d._table._logical
			same &&= e._table._maximum == d._table._maximum && e._shadow._count == e._table._count
			same &&= e._shadow._tail == e._table._tail && e._shadow._oldest == e._table._oldest

			for position in 0 ..< min(e._table._count, d._table._count, e._shadow._count) {
				index := STATIC_TABLE_SIZE + 1 + u64(position)
				sent, _ := table_get(&e._table, index, scratch[0][:])
				received, _ := table_get(&d._table, index, scratch[1][:])
				same &&= sent == received
				staged, _ := table_get(&e._shadow, index, scratch[1][:])
				same &&= sent == staged
			}

			testing.expectf(t, same, "capacity %d round %d: tables differ", capacity, round)

			if !same || result.status != .Ready {
				break rounds
			}
		}

		testing.expect(t, indexed > 0)
		section_destroy(&s)
		decoder_destroy(&d)
		encoder_destroy(&e)
	}
}
