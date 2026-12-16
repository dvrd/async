package hpack

import rt "base:runtime"
import "core:testing"
import "core:crypto/sha2"
import "core:mem"

// The name at a live index, read into dst through table_ref as the decoder
// reads it.
table_test_name :: proc(table: ^Table, index: u64, dst: []u8) -> (string, bool) {
	ref, found := table_ref(table, index)

	if !found || len(dst) < ref.name_size {
		return "", false
	}

	if ref.static {
		return ref.name, true
	}

	table_read(table, ref.offset, dst[:ref.name_size])

	return string(dst[:ref.name_size]), true
}

// Original linear scan of indices 1..static+dynamic, the oracle for encoder_find.
find_reference :: proc(table: ^Table, field: Field) -> (full, name: u64) {
	scratch: [256]u8

	for index := u64(1); index <= STATIC_TABLE_SIZE + u64(table._count); index += 1 {
		candidate, _ := table_get(table, index, scratch[:])

		if candidate.name == field.name {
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

@(test)
hpack_static_find_matches_linear_scan :: proc(t: ^testing.T) {
	empty: Table
	testing.expect_value(t, table_init(&empty, 0, {}), nil)
	defer table_destroy(&empty)
	values := [?]string{"", "GET", "POST", "/", "/index.html", "http", "https", "200", "204", "206", "304", "400", "404", "500", "gzip, deflate", "gzip", "x"}

	for row in HPACK_STATIC_TABLE {
		probes := [?]string{row.name, "", "x", "ages", "Age", "acceptt"}

		for name in probes {
			for value in values {
				field := Field {
					name  = name,
					value = value,
				}
				want_full, want_name := find_reference(&empty, field)
				got_full, got_name := encoder_find(&empty, field)
				testing.expectf(
					t,
					want_full == got_full && want_name == got_name,
					"%q=%q want (%d,%d) got (%d,%d)",
					name,
					value,
					want_full,
					want_name,
					got_full,
					got_name,
				)
			}
		}
	}
}

table_test_field :: proc(t: ^testing.T, table: ^Table, index: u64, name, value: string) {
	scratch: [64]u8
	field, found := table_get(table, index, scratch[:])
	testing.expect(t, found)
	testing.expect_value(t, field.name, name)
	testing.expect_value(t, field.value, value)
	testing.expect(t, !field.never_indexed)
}

table_test_view :: proc(table: ^Table) -> Table_Stats {
	view, ok := table_stats(table)
	assert(ok)

	return view
}

table_test_static_and_rfc :: proc(t: ^testing.T) {
	static: Table
	testing.expect_value(t, table_init(&static, 0, {}), nil)
	defer table_destroy(&static)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	// Independent Go1.27.3 static-table oracle, canonical name+NUL+value+LF
	// over all61 AppendixA rows. Source/digest evidence in hpack-table/.
	hash: sha2.Context_256
	sha2.init_256(&hash)

	scratch: [64]u8

	for index in 1 ..= STATIC_TABLE_SIZE {
		field, found := table_get(&static, index, scratch[:])
		testing.expect(t, found)
		sha2.update(&hash, transmute([]u8)field.name)
		sha2.update(&hash, ([]u8{0}))
		sha2.update(&hash, transmute([]u8)field.value)
		sha2.update(&hash, ([]u8{10}))
	}

	digest: [32]u8
	sha2.final(&hash, digest[:])
	expected := [32]u8 {
		0xf8,
		0x23,
		0x91,
		0x1f,
		0xaa,
		0x3e,
		0xdd,
		0x39,
		0x95,
		0x02,
		0x37,
		0x29,
		0x4c,
		0x33,
		0x6f,
		0x2a,
		0xbd,
		0xfb,
		0xe3,
		0x5f,
		0xda,
		0x85,
		0x32,
		0x00,
		0xd3,
		0x3a,
		0x0b,
		0x5e,
		0x1f,
		0x47,
		0xd4,
		0x73,
	}

	testing.expect_value(t, digest, expected)

	for index in ([3]u64{0, 62, max(u64)}) {
		_, found := table_get(&static, index, scratch[:])
		testing.expect(t, !found)
	}

	table: Table
	testing.expect_value(t, table_init(&table, 4096, rt.heap_allocator()), nil)
	defer table_destroy(&table)
	// RFC7541 C.3.1–C.3.3 decoded dynamic table states, not self-roundtrips.
	for sample in ([]struct {
			field: Field,
			size:  u32,
		} {
			{{name = ":authority", value = "www.example.com"}, 57},
			{{name = "cache-control", value = "no-cache"}, 110},
			{{name = "custom-key", value = "custom-value"}, 164},
		}) {
		testing.expect_value(t, table_insert(&table, sample.field), nil)
		testing.expect_value(t, table_test_view(&table).logical_bytes, sample.size)
	}

	table_test_field(t, &table, 62, "custom-key", "custom-value")
	table_test_field(t, &table, 63, "cache-control", "no-cache")
	table_test_field(t, &table, 64, ":authority", "www.example.com")
	table_test_field(t, &table, 2, ":method", "GET")
	_, past := table_get(&table, 65, scratch[:])
	testing.expect(t, !past)
}

table_test_alias_and_limits :: proc(t: ^testing.T) {
	table: Table
	testing.expect_value(t, table_init(&table, 100, rt.heap_allocator()), nil)
	defer table_destroy(&table)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	scratch: [64]u8
	testing.expect_value(t, table_insert(&table, {name = "x", value = "old"}), nil)
	testing.expect_value(t, table_insert(&table, {name = "longername", value = "keep"}), nil)
	old, found := table_get(&table, 63, scratch[:])
	testing.expect(t, found)
	// A read field is a copy: it stays valid while its own entry is evicted by
	// the insertion that uses it as source.
	testing.expect_value(t, table_insert(&table, {name = old.name, value = "new-value"}), nil)
	testing.expect_value(t, old.name, "x")
	testing.expect_value(t, old.value, "old")
	table_test_field(t, &table, 62, "x", "new-value")
	table_test_field(t, &table, 63, "longername", "keep")
	_, evicted := table_get(&table, 64, scratch[:])
	testing.expect(t, !evicted)
	// No procedure hands out table storage; a source that overlaps it anyway is
	// rejected before any eviction, even when only one octet overlaps.
	before := table_test_view(&table)

	for field in ([3]Field {
			{name = string(table._storage[:1]), value = "v"},
			{name = "n", value = string(table._storage[len(table._storage) - 1:])},
			{name = "large", value = string(table._storage)},
		}) {
		testing.expect_value(t, table_insert(&table, field), .Overlapping_Buffers)
		testing.expect_value(t, table_test_view(&table), before)
	}

	table_test_field(t, &table, 62, "x", "new-value")
	table_test_field(t, &table, 63, "longername", "keep")
	// Destination shorter than name+value: nothing is written past it.
	sizes_name, sizes_value, sized := table_sizes(&table, 62)
	testing.expect(t, sized && sizes_name == 1 && sizes_value == 9)
	short := [10]u8{0 ..< 10 = 0xaa}
	_, fits := table_get(&table, 62, short[:9])
	testing.expect(t, !fits)
	testing.expect_value(t, short, [10]u8{0 ..< 10 = 0xaa})
	// One lookup gives what the decoder reads of an index: a dynamic
	// entry's place in the ring, a static entry's own strings.
	ref, referenced := table_ref(&table, 62)
	testing.expect(t, referenced && !ref.static && ref.name_size == 1 && ref.value_size == 9)
	// Inserted without facts, as an encoder inserts: none are worked out.
	testing.expect_value(t, ref.facts, Field_Facts{})
	table_read(&table, ref.offset, short[:1])
	testing.expect_value(t, short[0], u8('x'))
	_, referenced = table_ref(&table, 64)
	testing.expect(t, !referenced)
	_, referenced = table_ref(&table, 0)
	testing.expect(t, !referenced)
	ref, referenced = table_ref(&table, 2)
	testing.expect(t, referenced && ref.static)
	testing.expect_value(t, ref.name, ":method")
	testing.expect_value(t, ref.value, "GET")
	_, _, sized = table_sizes(&table, 64)
	testing.expect(t, !sized)
	_, _, sized = table_sizes(&table, 0)
	testing.expect(t, !sized)
	testing.expect_value(t, table_set_allowed(&table, 0), nil)
	pending := table_test_view(&table)
	testing.expect_value(t, pending.max_bytes, before.max_bytes)
	testing.expect_value(t, pending.logical_bytes, before.logical_bytes)
	testing.expect_value(t, pending.allowed_bytes, u32(0))
	table_test_field(t, &table, 62, "x", "new-value")
	testing.expect_value(t, table_set_max(&table, 1), .Invalid_Table_Update)
	testing.expect_value(t, table_test_view(&table), pending)
	testing.expect_value(t, table_set_max(&table, 0), nil)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(0))
	testing.expect_value(t, table_test_view(&table).reserved_bytes, before.reserved_bytes)
	testing.expect_value(t, table_set_allowed(&table, 101), .Invalid_Table_Update)
	testing.expect_value(t, table_set_allowed(&table, 100), nil)
	testing.expect_value(t, table_set_max(&table, 100), nil)
	// A copied field can replace the very entry it was read from.
	testing.expect_value(t, table_insert(&table, {name = "self", value = "bytes"}), nil)
	testing.expect_value(t, table_set_max(&table, 41), nil)
	self, exists := table_get(&table, 62, scratch[:])
	testing.expect(t, exists)
	testing.expect_value(t, table_insert(&table, self), nil)
	table_test_field(t, &table, 62, "self", "bytes")
	testing.expect_value(t, table_test_view(&table).entries, 1)
}

table_test_zero_oversize_and_policy :: proc(t: ^testing.T) {
	for capacity in ([4]u32{0, 1, 31, 32}) {
		table: Table
		testing.expect_value(t, table_init(&table, capacity, rt.heap_allocator()), nil)
		testing.expect_value(t, table_insert(&table, {}), nil)
		testing.expect_value(t, table_test_view(&table).entries, 1 if capacity == 32 else 0)
		table_destroy(&table)
		table_destroy(&table)
	}

	table: Table
	testing.expect_value(t, table_init(&table, 128, rt.heap_allocator()), nil)
	defer table_destroy(&table)
	name := [3]u8{'a', 0, 0xff}
	value := [3]u8{'x', 0, 'y'}
	testing.expect_value(t, table_insert(&table, {name = string(name[:]), value = string(value[:])}), nil)
	name, value = {}, {}
	table_test_field(t, &table, 62, "a\x00\xff", "x\x00y")
	before := table_test_view(&table)
	testing.expect_value(
		t,
		table_insert(&table, {name = "authorization", value = "never-cache", never_indexed = true}),
		.Invalid_Input,
	)
	testing.expect_value(t, table_test_view(&table), before)
	large: [200]u8
	testing.expect_value(t, table_insert(&table, {name = "large", value = string(large[:])}), nil)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_test_view(&table).reserved_bytes, before.reserved_bytes)
	testing.expect_value(t, table_insert(&table, {name = "recovered", value = "yes"}), nil)
	table_test_field(t, &table, 62, "recovered", "yes")
}

Table_Test_Fail :: struct {
	backing:                     mem.Allocator,
	allocations, frees, fail_at: int,
}

table_test_fail_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Table_Test_Fail)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed {
		state.allocations += 1

		if state.allocations == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	if mode == .Free {
		state.frees += 1
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

table_test_failure_and_owner :: proc(t: ^testing.T) {
	for fail_at in 1 ..= 2 {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
		backing := mem.tracking_allocator(&track)
		fail := Table_Test_Fail {
			backing = backing,
			fail_at = fail_at,
		}

		allocator := mem.Allocator {
			procedure = table_test_fail_allocator,
			data      = &fail,
		}

		// Init reserves nothing; the first insertion grows both rings, and a
		// growth that fails at either allocation leaves the table as it was.
		table: Table
		testing.expect_value(t, table_init(&table, 128, allocator), nil)
		testing.expect_value(t, fail.allocations, 0)
		error := table_insert(&table, {name = "owned", value = "heap"})
		testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect(t, table._storage == nil && table._entries == nil)
		testing.expect_value(t, table_test_view(&table).entries, 0)
		testing.expect_value(t, fail.frees, fail_at - 1)
		fail.fail_at = 0
		testing.expect_value(t, table_insert(&table, {name = "owned", value = "heap"}), nil)
		testing.expect_value(t, table_test_view(&table).reserved_bytes, u64(track.current_memory_allocated))
		before := table_test_view(&table)
		testing.expect_value(t, table_init(&table, 64, allocator), .Invalid_Input)
		testing.expect_value(t, table_test_view(&table), before)
		copied := table
		testing.expect_value(t, table_insert(&copied, {name = "alias"}), .Invalid_Input)
		table_destroy(&copied)
		testing.expect_value(t, table_test_view(&table), before)
		table_test_field(t, &table, 62, "owned", "heap")
		table_destroy(&table)
		table_destroy(&table)
		scratch: [16]u8
		_, stale := table_get(&copied, 62, scratch[:])
		testing.expect(t, !stale)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect_value(t, len(track.bad_free_array), 0)
		mem.tracking_allocator_destroy(&track)
	}

	table: Table
	testing.expect_value(t, table_init(&table, MAX_TABLE_BYTES + 1, {}), .Invalid_Config)
	testing.expect_value(t, table_init(&table, 1, {}), .Invalid_Config)
	testing.expect_value(t, table_init(nil, 0, {}), .Invalid_Input)
	testing.expect_value(t, table_set_allowed(nil, 0), .Invalid_Input)
	testing.expect_value(t, table_set_max(nil, 0), .Invalid_Input)
	testing.expect_value(t, table_insert(nil, {}), .Invalid_Input)
	scratch: [16]u8
	_, nil_get := table_get(nil, 1, scratch[:])
	testing.expect(t, !nil_get)
	table_destroy(nil)
}

Table_Test_Grant_Mode :: enum {
	Grant_Error,
	Nil_Success,
	Short_Success,
	Oversized_Success,
	Misaligned_Success,
}

Table_Test_Grant :: struct {
	backing:          mem.Allocator,
	mode:             Table_Test_Grant_Mode,
	calls, fail_at:   int,
	grant, raw_grant: []u8,
}

table_test_grant_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Table_Test_Grant)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1

		if state.calls == state.fail_at {
			if state.mode == .Nil_Success {
				return nil, nil
			}

			requested := size

			if state.mode == .Short_Success {
				requested = size / 2
			}

			if state.mode == .Oversized_Success {
				requested = size + 1
			}

			if state.mode == .Misaligned_Success {
				requested = size + alignment
			}

			grant, error := state.backing.procedure(
				state.backing.data,
				mode,
				requested,
				alignment,
				old_memory,
				old_size,
				location,
			)
			assert(error == nil)
			state.raw_grant = grant

			if state.mode == .Misaligned_Success {
				grant = grant[1:1 + size]
			}

			state.grant = grant

			if state.mode == .Grant_Error {
				return grant, .Out_Of_Memory
			}

			return grant, nil
		}
	}
	if mode == .Free && raw_data(state.grant) != nil && old_memory == raw_data(state.grant) {
		assert(old_size == len(state.grant))
		raw := state.raw_grant
		state.grant, state.raw_grant = nil, nil
		return state.backing.procedure(state.backing.data, mode, size, alignment, raw_data(raw), len(raw), location)
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

table_test_unpublished_grants :: proc(t: ^testing.T) {
	for mode in ([5]Table_Test_Grant_Mode {
			.Grant_Error,
			.Nil_Success,
			.Short_Success,
			.Oversized_Success,
			.Misaligned_Success,
		}) {
		for point in 1 ..= 2 {
			if mode == .Misaligned_Success && point == 1 {
				continue
			} // Byte alignment1 cannot be violated.
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
			backing := mem.tracking_allocator(&track)
			grant := Table_Test_Grant {
				backing = backing,
				mode    = mode,
				fail_at = point,
			}

			// A malformed grant to a growth publishes no ring.
			table: Table
			allocator := mem.Allocator{procedure = table_test_grant_allocator, data = &grant}
			testing.expect_value(t, table_init(&table, 128, allocator), nil)
			error := table_insert(&table, {name = "owned", value = "heap"})
			testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
			view := table_test_view(&table)
			testing.expect(t, view.reserved_bytes == 0 && view.entries == 0)
			// Inspect BEFORE fixture cleanup; freeing afterward cannot hide leak.
			testing.expect_value(t, track.current_memory_allocated, i64(0))
			table_destroy(&table)

			if track.current_memory_allocated > 0 && raw_data(grant.raw_grant) != nil {
				delete(grant.raw_grant, backing)
			}

			testing.expect_value(t, track.current_memory_allocated, i64(0))
			testing.expect_value(t, len(track.bad_free_array), 0)
			mem.tracking_allocator_destroy(&track)
		}
	}
}

table_test_arena_and_maximum :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	backing := mem.tracking_allocator(&track)
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(
		&arena,
		block_allocator = backing,
		array_allocator = backing,
		block_size = 4096,
		out_band_size = 2048,
	)
	table: Table
	testing.expect_value(t, table_init(&table, 512, mem.dynamic_arena_allocator(&arena)), nil)
	// Grown to its whole size first: 480 octets and 16 slots, then a round of
	// the loop below to the octets its entries reach; no growth is left.
	whole: [480]u8
	testing.expect_value(t, table_insert(&table, {value = string(whole[:])}), nil)
	for _ in 0 ..< 16 {
		testing.expect_value(t, table_insert(&table, {}), nil)
	}
	for index in 0 ..< 481 {
		testing.expect_value(t, table_set_max(&table, u32(32 + index % 481)), nil)
		testing.expect_value(t, table_insert(&table, {name = "entry", value = "bounded-physical-storage"}), nil)
	}
	testing.expect(t, table_test_view(&table).reserved_bytes <= u64(512 + 16 * size_of(Table_Entry)))
	physical, allocations := track.current_memory_allocated, track.total_allocation_count
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for index in 0 ..< 20000 {
		testing.expect_value(t, table_set_max(&table, u32(32 + index % 481)), nil)
		testing.expect_value(t, table_insert(&table, {name = "entry", value = "bounded-physical-storage"}), nil)
	}

	context = previous
	testing.expect_value(t, track.current_memory_allocated, physical)
	testing.expect_value(t, track.total_allocation_count, allocations)
	table_destroy(&table)
	testing.expect_value(t, track.current_memory_allocated, physical) // Arena free is a no-op.
	mem.dynamic_arena_destroy(&arena)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	// True maximum logical entry fits reserved bytes and can evict itself safely.
	value := make([]u8, int(MAX_TABLE_BYTES) - 32, backing)

	for &b, i in value {
		b = u8(i % 251)
	}

	testing.expect_value(t, table_init(&table, MAX_TABLE_BYTES, backing), nil)
	testing.expect_value(t, table_insert(&table, {value = string(value)}), nil)
	before := table_test_view(&table)
	testing.expect_value(t, before.logical_bytes, MAX_TABLE_BYTES)
	copied := make([]u8, len(value), backing)
	full, found := table_get(&table, 62, copied)
	testing.expect(t, found)
	testing.expect_value(t, full.value, string(value))
	testing.expect_value(t, table_insert(&table, full), nil)
	delete(copied, backing)
	testing.expect_value(t, table_test_view(&table).entries, 1)
	testing.expect_value(t, table_test_view(&table).reserved_bytes, before.reserved_bytes)
	testing.expect_value(t, table_insert(&table, {}), nil)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(32))
	table_destroy(&table)
	delete(value, backing)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

Table_Test_Reentry :: struct {
	backing:  mem.Allocator,
	owner:    ^Table,
	released: bool,
}

table_test_reentrant_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^Table_Test_Reentry)data
	if mode == .Free && !state.released {
		state.released = true
		// The real table header disappears in the first allocator callback.
		// No access to it is permitted while releasing the remaining backing.
		table_destroy(state.owner)
		free(state.owner, rt.heap_allocator())
		state.owner = nil
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, location)
}

table_test_reentrant_physical_destroy :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	state := Table_Test_Reentry {
		backing = mem.tracking_allocator(&track),
	}

	state.owner = new(Table, rt.heap_allocator())
	testing.expect_value(
		t,
		table_init(state.owner, 128, {procedure = table_test_reentrant_allocator, data = &state}),
		nil,
	)
	testing.expect_value(t, table_insert(state.owner, {name = "owned", value = "storage"}), nil)
	table_destroy(state.owner)
	testing.expect(t, state.released && state.owner == nil)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&track)
}

@(test)
hpack_table_state :: proc(t: ^testing.T) {
	table_test_static_and_rfc(t)
	table_test_alias_and_limits(t)
	table_test_zero_oversize_and_policy(t)
	table_test_failure_and_owner(t)
	table_test_arena_and_maximum(t)
	table_test_reentrant_physical_destroy(t)
	table_test_unpublished_grants(t)
}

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
		name, named := table_test_name(table, index, scratch[len(scratch) / 2:])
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
		testing.expect_value(t, table_init(&table, capacity, rt.heap_allocator()), nil)
		model.maximum = capacity
		reserved, _ := table_stats(&table)
		testing.expect_value(t, reserved.reserved_bytes, u64(0))
		name_wraps, value_wraps, slot_wraps, emptied := 0, 0, 0, 0

		for step in 0 ..< 6000 {
			switch choice := ring_random(&random, 100); {
			case choice < 4:
				maximum := u32(ring_random(&random, int(capacity) + 1))

				if choice == 0 {
					maximum = 0
				}

				testing.expect_value(t, table_set_max(&table, maximum), nil)
				model.maximum = maximum
				ring_model_evict(&model, maximum)
			case choice < 10:
				testing.expect_value(t, table_set_max(&table, capacity), nil)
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

				testing.expect_value(t, table_insert(&table, field), nil)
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

			grown := table_test_view(&table)
			testing.expectf(
				t,
				grown.storage_bytes <= u64(capacity) && grown.entry_capacity <= int(capacity / 32),
				"step %d: rings past the table size",
				step,
			)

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
		testing.expect(t, final.reserved_bytes <= u64(capacity) + u64(capacity / 32) * size_of(Table_Entry))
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
	testing.expect_value(t, table_init(&table, 128, rt.heap_allocator()), nil)
	defer table_destroy(&table)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	// 3 entries of 10 octets (42 each) fit; the fourth evicts the first.
	testing.expect_value(t, table_insert(&table, {name = "aaaa", value = "AAAAAA"}), nil)
	testing.expect_value(t, table_insert(&table, {name = "bbbb", value = "BBBBBB"}), nil)
	testing.expect_value(t, table_insert(&table, {name = "cccc", value = "CCCCCC"}), nil)
	testing.expect_value(t, table._tail, 30)
	// 120 octets written before this one: the value crosses the end.
	for _ in 0 ..< 9 {
		testing.expect_value(t, table_insert(&table, {name = "dddd", value = "DDDDDD"}), nil)
	}

	testing.expect_value(t, table._tail, 120)
	testing.expect_value(t, table_insert(&table, {name = "eeee", value = "EEEEEE"}), nil)
	testing.expect_value(t, table._entries[table_slot(&table, 0)], Table_Entry{120, 4, 6, {}})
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
	testing.expect_value(t, table_set_max(&table, 0), nil)
	testing.expect_value(t, table._tail, 0)
	testing.expect_value(t, table_set_max(&table, 128), nil)

	for _ in 0 ..< 63 {
		testing.expect_value(t, table_insert(&table, {name = "f", value = "F"}), nil)
	}

	testing.expect_value(t, table._tail, 126)
	testing.expect_value(t, table_insert(&table, {name = "h", value = "H"}), nil)
	testing.expect_value(t, table._tail, 0)
	testing.expect_value(t, table._entries[table_slot(&table, 0)], Table_Entry{126, 1, 1, {}})
	ring_test_field(t, &table, 62, "h", "H")
	testing.expect_value(t, table_insert(&table, {}), nil)
	testing.expect_value(t, table._entries[table_slot(&table, 0)], Table_Entry{0, 0, 0, {}})
	ring_test_field(t, &table, 62, "", "")
	ring_test_field(t, &table, 63, "h", "H")
	full, name = table_find(&table, {})
	testing.expect(t, full == 62 && name == 62)
	full, name = table_find(&table, {name = "h", value = "H"})
	testing.expect(t, full == 63 && name == 63)
	// Once more round to 126: now the name itself is split 2+2.
	for _ in 0 ..< 63 {
		testing.expect_value(t, table_insert(&table, {name = "f", value = "F"}), nil)
	}

	testing.expect_value(t, table._tail, 126)
	testing.expect_value(t, table_insert(&table, {name = "gggg", value = "GGGGGG"}), nil)
	testing.expect_value(t, table_test_view(&table).entries, 3)
	testing.expect_value(t, string(table._storage[126:]), "gg")
	testing.expect_value(t, string(table._storage[:8]), "ggGGGGGG")
	ring_test_field(t, &table, 62, "gggg", "GGGGGG")
	ring_test_field(t, &table, 63, "f", "F")
	short: [4]u8
	wrapped, named := table_test_name(&table, 62, short[:])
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
	testing.expect_value(t, table_init(&table, 200, rt.heap_allocator()), nil)
	defer table_destroy(&table)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for name in ([4]string{"one", "two", "three", "four"}) {
		testing.expect_value(t, table_insert(&table, {name = name, value = "value"}), nil)
	}

	// Grown to the octets the four need, and the first slots.
	reserved := table_test_view(&table).reserved_bytes
	testing.expect_value(t, reserved, u64(200 + 6 * size_of(Table_Entry)))

	// 40+40+42+41: all four live.
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(163))
	// Smaller: only the oldest entries leave, newest keep their indices.
	testing.expect_value(t, table_set_max(&table, 83), nil)
	testing.expect_value(t, table_test_view(&table).entries, 2)
	ring_test_field(t, &table, 62, "four", "value")
	ring_test_field(t, &table, 63, "three", "value")
	// An insertion under the smaller size evicts down to what still fits.
	testing.expect_value(t, table_insert(&table, {name = "five", value = "value"}), nil)
	testing.expect_value(t, table_test_view(&table).entries, 2)
	ring_test_field(t, &table, 62, "five", "value")
	ring_test_field(t, &table, 63, "four", "value")
	// To zero: empty, both rings rewind, nothing is found, nothing can enter.
	testing.expect_value(t, table_set_max(&table, 0), nil)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(0))
	testing.expect(t, table._tail == 0 && table._oldest == 0 && table._used == 0)
	scratch: [16]u8
	_, found := table_get(&table, 62, scratch[:])
	testing.expect(t, !found)
	full, name := table_find(&table, {name = "five", value = "value"})
	testing.expect(t, full == 0 && name == 0)
	testing.expect_value(t, table_insert(&table, {}), nil)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	// Eviction to empty by insertion: one entry that needs the whole table.
	testing.expect_value(t, table_set_max(&table, 200), nil)
	testing.expect_value(t, table_insert(&table, {name = "a", value = "1"}), nil)
	testing.expect_value(t, table_insert(&table, {name = "b", value = "2"}), nil)
	whole: [168]u8
	testing.expect_value(t, table_insert(&table, {value = string(whole[:])}), nil)
	testing.expect_value(t, table_test_view(&table).entries, 1)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(200))
	testing.expect_value(t, table._entries[table._oldest].offset, u32(0))
	// One octet more than the table: empties it and succeeds (RFC7541 4.4).
	larger: [169]u8
	testing.expect_value(t, table_insert(&table, {value = string(larger[:])}), nil)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_insert(&table, {name = "after", value = "empty"}), nil)
	ring_test_field(t, &table, 62, "after", "empty")
	// Larger than the current size but not than the reserve: same outcome.
	testing.expect_value(t, table_set_max(&table, 64), nil)
	testing.expect_value(t, table_insert(&table, {name = "name", value = string(whole[:29])}), nil)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_insert(&table, {name = "name", value = string(whole[:28])}), nil)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(64))
	testing.expect_value(t, table_test_view(&table).reserved_bytes, reserved)
}

// A table starts with no rings and grows them, doubling, as insertions need,
// never past its size: capacity octets and capacity/32 entry slots, however
// many entries come and go. A growth lays the entries out again, so every
// live entry reads back as it was, wrapped or not.
@(test)
table_starts_empty_and_grows_within_its_size :: proc(t: ^testing.T) {
	CAPACITY :: 4096
	table: Table
	testing.expect_value(t, table_init(&table, CAPACITY, rt.heap_allocator()), nil)
	defer table_destroy(&table)
	start := table_test_view(&table)
	testing.expect_value(t, start.storage_bytes, u64(0))
	testing.expect_value(t, start.metadata_bytes, u64(0))

	// Small entries need slots before octets: 40 of 34 logical octets.
	values: [40]string
	buffers: [40][8]u8
	for i in 0 ..< len(values) {
		buffers[i] = {'v', '0' + u8(i / 10), '0' + u8(i % 10), 0, 0, 0, 0, 0}
		values[i] = string(buffers[i][:3])
		testing.expect_value(t, table_insert(&table, {"n", values[i], false}), nil)
		view := table_test_view(&table)
		testing.expect(t, view.storage_bytes <= CAPACITY, "storage within the size")
		testing.expect(t, view.entry_capacity <= CAPACITY / 32, "slots within the size")
	}
	for i in 0 ..< len(values) {
		// Newest first.
		table_test_field(t, &table, STATIC_TABLE_SIZE + 1 + u64(len(values) - 1 - i), "n", values[i])
	}

	// Large entries evict and wrap; the rings stop at the size.
	big: [200]u8
	for i in 0 ..< 500 {
		for &b, j in big {
			b = 'a' + u8((i + j) % 26)
		}
		testing.expect_value(t, table_insert(&table, {"x-big", string(big[:]), false}), nil)
		view := table_test_view(&table)
		testing.expect(t, view.storage_bytes <= CAPACITY, "storage within the size")
		testing.expect(t, view.entry_capacity <= CAPACITY / 32, "slots within the size")
		testing.expect(t, view.logical_bytes <= CAPACITY)
		scratch: [256]u8
		field, found := table_get(&table, STATIC_TABLE_SIZE + 1, scratch[:])
		testing.expect(t, found && field.value == string(big[:]), "the newest entry reads back")
	}
	peak := table_test_view(&table)
	testing.expect(t, peak.reserved_bytes <= CAPACITY + (CAPACITY / 32) * size_of(Table_Entry), "peak bounded by the size")
}

// An encoder and a decoder stay in step while their tables grow: every field
// indexed on one side reads back from the other, block after block, the
// encoder's live table and its shadow growing apart and together again.
@(test)
encoder_and_decoder_agree_while_their_tables_grow :: proc(t: ^testing.T) {
	e: Encoder
	d: Decoder
	s: Field_Section
	limits := DEFAULT_LIMITS
	testing.expect_value(t, encoder_init(&e, limits, 4096, rt.heap_allocator()), nil)
	defer encoder_destroy(&e)
	testing.expect_value(t, decoder_init(&d, limits, 4096, rt.heap_allocator()), nil)
	defer decoder_destroy(&d)
	testing.expect_value(t, section_init(&s, limits, rt.heap_allocator()), nil)
	defer section_destroy(&s)
	output := make([]u8, 16384)
	defer delete(output)
	for block in 0 ..< 64 {
		// Every value is new, so every field is indexed on both sides.
		values: [4][32]u8
		fields: [4]Field
		for i in 0 ..< len(fields) {
			for &b, j in values[i] {
				b = 'a' + u8((block + i + j) % 26)
			}
			values[i][0], values[i][1], values[i][2] = 'A' + u8(block % 26), 'A' + u8(block / 26), '0' + u8(i)
			fields[i] = {"x-grow", string(values[i][:]), false}
		}
		n, error := encoder_encode(&e, output, fields[:], true)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, block_test_decode(&d, &s, output[:n], 7).status, .Ready)
		actual, ok := section_fields(&s)
		testing.expect(t, ok)
		block_test_fields(t, actual, fields[:])
		testing.expect_value(t, section_reset(&s), nil)
		// Fields of the block read back by index from both tables.
		scratch: [64]u8
		encoded, found := table_get(&e._table, STATIC_TABLE_SIZE + 1, scratch[:])
		testing.expect(t, found && encoded.value == fields[3].value, "the encoder indexed its newest field")
		decoded, seen := table_get(&d._table, STATIC_TABLE_SIZE + 1, scratch[:])
		testing.expect(t, seen && decoded.value == fields[3].value, "the decoder indexed the same field")
	}
}

// Every static entry is a field HTTP/2 allows, so a field that indexes one,
// or takes its name, needs no look at its octets; and the facts of a field
// are its token and those two checks.
@(test)
hpack_static_entries_are_well_formed :: proc(t: ^testing.T) {
	for entry, i in HPACK_STATIC_TABLE {
		testing.expectf(t, field_name_valid(entry.name), "static %d name", i + 1)
		testing.expectf(t, field_value_valid(entry.value), "static %d value", i + 1)
		facts := field_facts(entry)
		testing.expect_value(t, facts, Field_Facts{HPACK_STATIC_TOKENS[i], true, true})
		ref, found := table_ref(nil, u64(i + 1))
		testing.expect(t, found && ref.static)
		testing.expect_value(t, ref.facts, facts)
	}
	testing.expect_value(t, field_facts({name = "X-y", value = " z"}), Field_Facts{FIELD_TOKEN_NONE, false, false})
	testing.expect(t, !field_name_valid(""))
	testing.expect(t, !field_name_valid(":"))
	testing.expect(t, field_name_valid(":x"))
	testing.expect(t, !field_name_valid("::x"))
	testing.expect(t, field_value_valid(""))
	testing.expect(t, field_value_valid("a\tb"))
	testing.expect(t, !field_value_valid("\ta"))
	testing.expect(t, !field_value_valid("a\x7f"))
}
