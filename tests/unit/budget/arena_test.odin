package budget

import rt "base:runtime"
import "base:sanitizer"
import "core:mem"
import "core:testing"

Arena_Fixture :: struct {
	track: mem.Tracking_Allocator,
	gauge: i64,
	pool:  Block_Pool,
}

arena_fixture_init :: proc(f: ^Arena_Fixture, block_bytes := 4096) {
	mem.tracking_allocator_init(&f.track, rt.heap_allocator(), rt.heap_allocator())
	config := Block_Pool_Config {
		block_bytes = block_bytes,
		keep        = 16,
		backing     = mem.tracking_allocator(&f.track),
		gauge       = &f.gauge,
	}
	assert(block_pool_init(&f.pool, config) == .None)
}

arena_fixture_destroy :: proc(t: ^testing.T, f: ^Arena_Fixture) {
	block_pool_destroy(&f.pool)
	testing.expect_value(t, f.gauge, i64(0))
	testing.expect_value(t, f.track.current_memory_allocated, i64(0))
	mem.tracking_allocator_destroy(&f.track)
}

@(test)
a_reset_arena_serves_the_next_request_without_the_allocator :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	alloc := arena_allocator(&arena)
	headers, error := make([]u64, 20, alloc)
	assert(error == nil)
	headers[0] = 7
	testing.expect_value(t, arena.stats.blocks, 1)
	testing.expect_value(t, f.gauge, i64(4096))
	arena_reset(&arena)
	allocations := f.track.total_allocation_count
	for _ in 0 ..< 100 {
		record, re := new(Arena_Stats, alloc)
		assert(re == nil)
		testing.expect_value(t, record^, Arena_Stats{})
		path, pe := make([]u8, 300, alloc)
		assert(pe == nil)
		testing.expect_value(t, len(path), 300)
		arena_reset(&arena)
	}
	testing.expect_value(t, f.track.total_allocation_count, allocations)
	testing.expect_value(t, arena.stats.blocks, 1)
	arena_destroy(&arena)
	testing.expect_value(t, block_pool_out(&f.pool), 0)
}

@(test)
an_arena_spills_into_more_blocks_and_gives_them_back_at_reset :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f, 1024)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	for _ in 0 ..< 10 {
		bytes, error := arena_alloc(&arena, 500)
		assert(error == nil)
		testing.expect_value(t, len(bytes), 500)
	}
	testing.expect_value(t, arena.stats.blocks, 10 / 1)
	// One allocation larger than a block takes a large block of its own.
	large, le := arena_alloc(&arena, 5000)
	assert(le == nil)
	testing.expect_value(t, len(large), 5000)
	testing.expect_value(t, arena.stats.large_blocks, 1)
	testing.expect_value(t, f.gauge, i64(arena.stats.held_bytes))
	arena_reset(&arena)
	testing.expect_value(t, arena.stats.blocks, 1)
	testing.expect_value(t, arena.stats.large_blocks, 0)
	testing.expect_value(t, block_pool_out(&f.pool), 1)
	// Spilled blocks are spares now, still counted: the process holds them.
	testing.expect_value(t, f.gauge, i64(10 * 1024))
	arena_destroy(&arena)
}

@(test)
a_managed_arena_charges_its_scope_per_block_and_refuses_at_the_limit :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f, 1024)
	defer arena_fixture_destroy(t, &f)
	root, re := create_root({bytes = 3 * 1024})
	assert(re == .None)
	defer release_scope(&root)
	arena: Arena
	assert(arena_init(&arena, &f.pool, root) == .None)
	held := 0
	for {
		_, error := arena_alloc(&arena, 100)
		if error != nil {
			testing.expect_value(t, error, Error(Scope_Error.Limit_Exceeded))
			break
		}
		held += 100
		view := usage(root)
		// Charged per whole block, when the block is taken.
		testing.expect_value(t, view.used.bytes, arena.stats.held_bytes)
		testing.expect_value(t, view.used.bytes, u64(arena.stats.blocks * 1024))
	}
	testing.expect_value(t, arena.stats.blocks, 3)
	testing.expect_value(t, usage(root).rejected, u64(1))
	testing.expect_value(t, arena.stats.last_rejection, Scope_Error.Limit_Exceeded)
	// The arena's blocks are charged, so the gauge does not count them.
	testing.expect_value(t, f.gauge, i64(0))
	arena_reset(&arena)
	testing.expect_value(t, usage(root).used.bytes, u64(1024))
	testing.expect_value(t, f.gauge, i64(2 * 1024))
	arena_destroy(&arena)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
}

@(test)
an_arena_rewinds_to_a_mark :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f, 1024)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	kept, _ := arena_alloc(&arena, 100)
	kept[0] = 42
	mark := arena_mark(&arena)
	for _ in 0 ..< 5 do _, _ = arena_alloc(&arena, 800)
	// The first 800 still fits the first block.
	testing.expect_value(t, arena.stats.blocks, 5)
	arena_rewind(&arena, mark)
	testing.expect_value(t, arena.stats.blocks, 1)
	again, _ := arena_alloc(&arena, 100)
	testing.expect_value(t, uintptr(raw_data(again)), uintptr(raw_data(kept)) + 112)
	testing.expect_value(t, kept[0], u8(42))
	arena_destroy(&arena)
}

@(test)
the_arena_allocator_grows_the_last_allocation_in_place :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	alloc := arena_allocator(&arena)
	list := make([dynamic]int, 0, 4, alloc)
	first := raw_data(list)
	for i in 0 ..< 64 do append(&list, i)
	testing.expect(t, raw_data(list) == first)
	for i in 0 ..< 64 do testing.expect_value(t, list[i], i)
	delete(list)
	// Freeing the last allocation gives its bytes back.
	again, _ := make([]int, 4, alloc)
	testing.expect(t, raw_data(again) == first)
	features := mem.query_features(alloc)
	testing.expect(t, .Free_All in features)
	testing.expect(t, is_cached_allocator(alloc))
	free_all(alloc)
	testing.expect_value(t, arena.offset, ARENA_BLOCK_HEADER)
	arena_destroy(&arena)
}

@(test)
arena_alloc_checks_its_arguments :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	_, e1 := arena_alloc(&arena, -1)
	testing.expect_value(t, e1, Error(Allocator_Error.Invalid_Argument))
	_, e2 := arena_alloc(&arena, 8, 3)
	testing.expect_value(t, e2, Error(Allocator_Error.Invalid_Argument))
	_, e3 := arena_alloc(&arena, 8, 128)
	testing.expect_value(t, e3, Error(Allocator_Error.Invalid_Argument))
	_, e4 := arena_alloc(&arena, max(int))
	testing.expect_value(t, e4, Error(Allocator_Error.Overflow))
	empty, e5 := arena_alloc(&arena, 0)
	testing.expect(t, e5 == nil && empty == nil)
	testing.expect_value(t, arena.stats.blocks, 0)
	arena_destroy(&arena)
}

@(test)
arena_storage_is_never_admitted_where_it_could_outlive_the_arena :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	request, ce := create_child(root, {bytes = 1 << 20})
	assert(ce == .None)
	defer release_scope(&request)
	arena: Arena
	assert(arena_init(&arena, &f.pool, request) == .None)
	alloc := arena_allocator(&arena)
	charged, is_arena := arena_allocator_scope(alloc)
	testing.expect(t, is_arena && same_scope(charged, request))
	// allocate_pinned reports the scope's own refusal reason for an arena.
	bytes, error := allocate_pinned(alloc, 100)
	assert(error == nil)
	testing.expect_value(t, len(bytes), 100)
	// The proxy case: request's arena storage handed to an exchange charged
	// to an ancestor (another request's response, say). The scope covers it,
	// but the arena clears when its request ends, under that exchange.
	_, _, covered, _ := admit_chunk(root, bytes, alloc, false, {})
	testing.expect_value(t, covered, Admission_Error.Invalid)
	_, _, own, _ := admit_chunk(request, bytes, alloc, false, {})
	testing.expect_value(t, own, Admission_Error.Invalid)
	_, _, unmanaged, _ := admit_chunk({}, bytes, alloc, false, {})
	testing.expect_value(t, unmanaged, Admission_Error.Invalid)
	_, _, released, _ := admit_chunk(root, bytes, {}, true, {allocator = alloc})
	testing.expect_value(t, released, Admission_Error.Invalid)
	// Nor is an arena an operation's allocator.
	tree: Scope_Tree
	_, refused := scope_tree_adopt_operation(&tree, root, alloc)
	testing.expect_value(t, refused, Error(Allocator_Error.Invalid_Config))
	arena_destroy(&arena)
	testing.expect_value(t, usage(root).used.bytes, u64(0))
}

@(test)
the_sanitizer_sees_reset_arena_memory_as_freed :: proc(t: ^testing.T) {
	when .Address not_in ODIN_SANITIZER_FLAGS {
		return
	}

	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	kept, _ := arena_alloc(&arena, 64)
	mark := arena_mark(&arena)
	later, _ := arena_alloc(&arena, 64)
	testing.expect(t, !sanitizer.address_is_poisoned(raw_data(later)))
	arena_rewind(&arena, mark)
	testing.expect(t, sanitizer.address_is_poisoned(raw_data(later)))
	testing.expect(t, !sanitizer.address_is_poisoned(raw_data(kept)))
	arena_reset(&arena)
	testing.expect(t, sanitizer.address_is_poisoned(raw_data(kept)))
	again, _ := arena_alloc(&arena, 64)
	testing.expect(t, raw_data(again) == raw_data(kept))
	testing.expect(t, !sanitizer.address_is_poisoned(raw_data(again)))
	// A block a clear gives back to the pool stays poisoned while it waits
	// there, so a request string kept past its request fails.
	arena_clear(&arena)
	testing.expect(t, sanitizer.address_is_poisoned(raw_data(again)))
	testing.expect_value(t, f.pool.spares, 1)
	arena_destroy(&arena)
}

@(test)
a_cleared_arena_holds_no_block_and_keeps_its_scope :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f, 1024)
	defer arena_fixture_destroy(t, &f)
	root, re := create_root({bytes = 1 << 20})
	assert(re == .None)
	defer release_scope(&root)
	arena: Arena
	assert(arena_init(&arena, &f.pool, root) == .None)
	for _ in 0 ..< 3 {
		_, error := arena_alloc(&arena, 500)
		assert(error == nil)
		testing.expect_value(t, usage(root).used.bytes, u64(1024))
		arena_clear(&arena)
		testing.expect_value(t, arena.stats.blocks, 0)
		testing.expect_value(t, usage(root).used.bytes, u64(0))
		// The blocks wait in the pool, counted on its gauge.
		testing.expect_value(t, block_pool_out(&f.pool), 0)
		testing.expect_value(t, f.pool.spares, 1)
	}
	arena_destroy(&arena)
}
