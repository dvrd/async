package hpack

import rt "base:runtime"
import "core:crypto/sha2"
import "core:mem"
import "core:testing"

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
	testing.expect_value(t, table_init(&static, 0, {}).kind, .None)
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
	testing.expect_value(t, table_init(&table, 4096, rt.heap_allocator()).kind, .None)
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
		testing.expect_value(t, table_insert(&table, sample.field).kind, .None)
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
	testing.expect_value(t, table_init(&table, 100, rt.heap_allocator()).kind, .None)
	defer table_destroy(&table)
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	scratch: [64]u8
	testing.expect_value(t, table_insert(&table, {name = "x", value = "old"}).kind, .None)
	testing.expect_value(t, table_insert(&table, {name = "longername", value = "keep"}).kind, .None)
	old, found := table_get(&table, 63, scratch[:])
	testing.expect(t, found)
	// A read field is a copy: it stays valid while its own entry is evicted by
	// the insertion that uses it as source.
	testing.expect_value(t, table_insert(&table, {name = old.name, value = "new-value"}).kind, .None)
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
		testing.expect_value(t, table_insert(&table, field).kind, .Overlapping_Buffers)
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
	name, named := table_name(&table, 62, short[:1])
	testing.expect(t, named)
	testing.expect_value(t, name, "x")
	testing.expect_value(t, short[1], u8(0xaa))
	_, named = table_name(&table, 62, nil)
	testing.expect(t, !named)
	_, named = table_name(&table, 64, short[:])
	testing.expect(t, !named)
	name, named = table_name(&table, 2, short[:])
	testing.expect(t, named)
	testing.expect_value(t, name, ":method")
	_, _, sized = table_sizes(&table, 64)
	testing.expect(t, !sized)
	_, _, sized = table_sizes(&table, 0)
	testing.expect(t, !sized)
	testing.expect_value(t, table_set_allowed(&table, 0).kind, .None)
	pending := table_test_view(&table)
	testing.expect_value(t, pending.max_bytes, before.max_bytes)
	testing.expect_value(t, pending.logical_bytes, before.logical_bytes)
	testing.expect_value(t, pending.allowed_bytes, u32(0))
	table_test_field(t, &table, 62, "x", "new-value")
	testing.expect_value(t, table_set_max(&table, 1).kind, .Invalid_Table_Update)
	testing.expect_value(t, table_test_view(&table), pending)
	testing.expect_value(t, table_set_max(&table, 0).kind, .None)
	testing.expect_value(t, table_test_view(&table).logical_bytes, u32(0))
	testing.expect_value(t, table_test_view(&table).reserved_bytes, before.reserved_bytes)
	testing.expect_value(t, table_set_allowed(&table, 101).kind, .Invalid_Table_Update)
	testing.expect_value(t, table_set_allowed(&table, 100).kind, .None)
	testing.expect_value(t, table_set_max(&table, 100).kind, .None)
	// A copied field can replace the very entry it was read from.
	testing.expect_value(t, table_insert(&table, {name = "self", value = "bytes"}).kind, .None)
	testing.expect_value(t, table_set_max(&table, 41).kind, .None)
	self, exists := table_get(&table, 62, scratch[:])
	testing.expect(t, exists)
	testing.expect_value(t, table_insert(&table, self).kind, .None)
	table_test_field(t, &table, 62, "self", "bytes")
	testing.expect_value(t, table_test_view(&table).entries, 1)
}

table_test_zero_oversize_and_policy :: proc(t: ^testing.T) {
	for capacity in ([4]u32{0, 1, 31, 32}) {
		table: Table
		testing.expect_value(t, table_init(&table, capacity, rt.heap_allocator()).kind, .None)
		testing.expect_value(t, table_insert(&table, {}).kind, .None)
		testing.expect_value(t, table_test_view(&table).entries, 1 if capacity == 32 else 0)
		table_destroy(&table)
		table_destroy(&table)
	}

	table: Table
	testing.expect_value(t, table_init(&table, 128, rt.heap_allocator()).kind, .None)
	defer table_destroy(&table)
	name := [3]u8{'a', 0, 0xff}
	value := [3]u8{'x', 0, 'y'}
	testing.expect_value(t, table_insert(&table, {name = string(name[:]), value = string(value[:])}).kind, .None)
	name, value = {}, {}
	table_test_field(t, &table, 62, "a\x00\xff", "x\x00y")
	before := table_test_view(&table)
	testing.expect_value(
		t,
		table_insert(&table, {name = "authorization", value = "never-cache", never_indexed = true}).kind,
		.Invalid_Input,
	)
	testing.expect_value(t, table_test_view(&table), before)
	large: [200]u8
	testing.expect_value(t, table_insert(&table, {name = "large", value = string(large[:])}).kind, .None)
	testing.expect_value(t, table_test_view(&table).entries, 0)
	testing.expect_value(t, table_test_view(&table).reserved_bytes, before.reserved_bytes)
	testing.expect_value(t, table_insert(&table, {name = "recovered", value = "yes"}).kind, .None)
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

		table: Table
		error := table_init(&table, 128, allocator)
		testing.expect_value(t, error.kind, .Allocation_Failed)
		testing.expect_value(t, error.allocation, mem.Allocator_Error.Out_Of_Memory)
		testing.expect_value(t, track.current_memory_allocated, i64(0))
		testing.expect(t, table._self == nil && table._storage == nil && table._entries == nil)
		testing.expect_value(t, fail.frees, fail_at - 1)
		fail.fail_at = 0
		testing.expect_value(t, table_init(&table, 128, allocator).kind, .None)
		testing.expect_value(t, table_test_view(&table).reserved_bytes, u64(track.current_memory_allocated))
		testing.expect_value(t, table_insert(&table, {name = "owned", value = "heap"}).kind, .None)
		before := table_test_view(&table)
		testing.expect_value(t, table_init(&table, 64, allocator).kind, .Invalid_Input)
		testing.expect_value(t, table_test_view(&table), before)
		copied := table
		testing.expect_value(t, table_insert(&copied, {name = "alias"}).kind, .Invalid_Input)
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
	testing.expect_value(t, table_init(&table, MAX_TABLE_BYTES + 1, {}).kind, .Invalid_Config)
	testing.expect_value(t, table_init(&table, 1, {}).kind, .Invalid_Config)
	testing.expect_value(t, table_init(nil, 0, {}).kind, .Invalid_Input)
	testing.expect_value(t, table_set_allowed(nil, 0).kind, .Invalid_Input)
	testing.expect_value(t, table_set_max(nil, 0).kind, .Invalid_Input)
	testing.expect_value(t, table_insert(nil, {}).kind, .Invalid_Input)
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

			table: Table
			error := table_init(&table, 128, {procedure = table_test_grant_allocator, data = &grant})
			testing.expect_value(t, error.kind, .Allocation_Failed)
			testing.expect_value(t, error.allocation, mem.Allocator_Error.Out_Of_Memory)
			_, published := table_stats(&table)
			testing.expect(t, !published)
			// Inspect BEFORE fixture cleanup; freeing afterward cannot hide leak.
			testing.expect_value(t, track.current_memory_allocated, i64(0))

			if published {
				table_destroy(&table)
			}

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
	testing.expect_value(t, table_init(&table, 512, mem.dynamic_arena_allocator(&arena)).kind, .None)
	physical, allocations := track.current_memory_allocated, track.total_allocation_count
	previous := context
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()

	for index in 0 ..< 20000 {
		testing.expect_value(t, table_set_max(&table, u32(32 + index % 481)).kind, .None)
		testing.expect_value(t, table_insert(&table, {name = "entry", value = "bounded-physical-storage"}).kind, .None)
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

	testing.expect_value(t, table_init(&table, MAX_TABLE_BYTES, backing).kind, .None)
	before := table_test_view(&table)
	testing.expect_value(t, table_insert(&table, {value = string(value)}).kind, .None)
	testing.expect_value(t, table_test_view(&table).logical_bytes, MAX_TABLE_BYTES)
	copied := make([]u8, len(value), backing)
	full, found := table_get(&table, 62, copied)
	testing.expect(t, found)
	testing.expect_value(t, full.value, string(value))
	testing.expect_value(t, table_insert(&table, full).kind, .None)
	delete(copied, backing)
	testing.expect_value(t, table_test_view(&table).entries, 1)
	testing.expect_value(t, table_test_view(&table).reserved_bytes, before.reserved_bytes)
	testing.expect_value(t, table_insert(&table, {}).kind, .None)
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
		table_init(state.owner, 128, {procedure = table_test_reentrant_allocator, data = &state}).kind,
		.None,
	)
	testing.expect_value(t, table_insert(state.owner, {name = "owned", value = "storage"}).kind, .None)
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
