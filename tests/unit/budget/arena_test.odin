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
	large, le := arena_alloc(&arena, 5000)
	assert(le == nil)
	testing.expect_value(t, len(large), 5000)
	testing.expect_value(t, arena.stats.large_blocks, 1)
	testing.expect_value(t, f.gauge, i64(arena.stats.held_bytes))
	arena_reset(&arena)
	testing.expect_value(t, arena.stats.blocks, 1)
	testing.expect_value(t, arena.stats.large_blocks, 0)
	testing.expect_value(t, block_pool_out(&f.pool), 1)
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
		testing.expect_value(t, view.used.bytes, arena.stats.held_bytes)
		testing.expect_value(t, view.used.bytes, u64(arena.stats.blocks * 1024))
	}
	testing.expect_value(t, arena.stats.blocks, 3)
	testing.expect_value(t, usage(root).rejected, u64(1))
	testing.expect_value(t, arena.stats.last_rejection, Scope_Error.Limit_Exceeded)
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
	bytes, error := allocate_pinned(alloc, 100)
	assert(error == nil)
	testing.expect_value(t, len(bytes), 100)
	_, _, covered, _ := admit_chunk(root, bytes, alloc, false, {})
	testing.expect_value(t, covered, Admission_Error.Invalid)
	_, _, own, _ := admit_chunk(request, bytes, alloc, false, {})
	testing.expect_value(t, own, Admission_Error.Invalid)
	_, _, unmanaged, _ := admit_chunk({}, bytes, alloc, false, {})
	testing.expect_value(t, unmanaged, Admission_Error.Invalid)
	_, _, released, _ := admit_chunk(root, bytes, {}, true, {allocator = alloc})
	testing.expect_value(t, released, Admission_Error.Invalid)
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
		testing.expect_value(t, block_pool_out(&f.pool), 0)
		testing.expect_value(t, f.pool.spares, 1)
	}
	arena_destroy(&arena)
}

@(test)
an_arena_refuses_a_block_past_its_cap :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	arena: Arena
	testing.expect_value(t, arena_init(&arena, &f.pool, {}, -1), Scope_Error.Invalid_Config)
	assert(arena_init(&arena, &f.pool, {}, 2 * 4096) == .None)
	_, first := arena_alloc(&arena, 3000)
	_, second := arena_alloc(&arena, 3000)
	testing.expect_value(t, first, nil)
	testing.expect_value(t, second, nil)
	before := thread_rejections().count
	_, third := arena_alloc(&arena, 3000)
	testing.expect_value(t, third, Error(Scope_Error.Limit_Exceeded))
	testing.expect_value(t, arena.stats.rejected, u64(1))
	testing.expect_value(t, thread_rejections().count, before + 1)
	testing.expect_value(t, arena.stats.held_bytes, u64(2 * 4096))
	arena_clear(&arena)
	_, large := arena_alloc(&arena, 8000)
	testing.expect_value(t, large, nil)
	_, more := arena_alloc(&arena, 200)
	testing.expect_value(t, more, Error(Scope_Error.Limit_Exceeded))
	arena_destroy(&arena)
	arena_fixture_destroy(t, &f)
}

@(test)
an_arena_over_a_fixed_pool_takes_large_blocks_from_its_large_pool :: proc(t: ^testing.T) {
	small_region := fixed_region(1, 4096)
	defer mem.free_bytes(small_region, rt.heap_allocator())
	large_region := fixed_region(1, 4 * 4096)
	defer mem.free_bytes(large_region, rt.heap_allocator())
	small, large: Block_Pool
	assert(block_pool_init_fixed(&small, small_region, 4096, 1, nil) == .None)
	assert(block_pool_init_fixed(&large, large_region, 4 * 4096, 1, nil) == .None)
	small.large = &large
	arena: Arena
	assert(arena_init(&arena, &small) == .None)
	_, first := arena_alloc(&arena, 100)
	testing.expect_value(t, first, nil)
	bytes, big := arena_alloc(&arena, 10_000)
	testing.expect_value(t, big, nil)
	testing.expect(t, raw_data(bytes) >= raw_data(large_region), "in the large slot")
	testing.expect_value(t, arena.stats.large_blocks, 1)
	testing.expect_value(t, arena.stats.held_bytes, u64(4096 + 3 * 4096))
	before := thread_rejections().count
	_, second_large := arena_alloc(&arena, 10_000)
	testing.expect_value(t, second_large, Error(Allocator_Error.Exhausted))
	_, another := arena_alloc(&arena, 3000)
	testing.expect_value(t, another, Error(Allocator_Error.Exhausted))
	testing.expect_value(t, thread_rejections().count, before + 2)
	testing.expect_value(t, thread_rejections().last, Scope_Error.Limit_Exceeded)
	arena_clear(&arena)
	testing.expect_value(t, block_pool_out(&small), 0)
	testing.expect_value(t, block_pool_out(&large), 0)
	_, too_large := arena_alloc(&arena, 5 * 4096)
	testing.expect_value(t, too_large, Error(Allocator_Error.Exhausted))
	small.large = nil
	_, no_large := arena_alloc(&arena, 5000)
	testing.expect_value(t, no_large, Error(Allocator_Error.Exhausted))
	arena_destroy(&arena)
	block_pool_destroy(&small)
	block_pool_destroy(&large)
}

@(test)
an_arena_is_seeded_with_a_block_taken_beforehand :: proc(t: ^testing.T) {
	region := fixed_region(2, 4096)
	defer fixed_region_free(region)
	pool: Block_Pool
	assert(block_pool_init_fixed(&pool, region, 4096, 2, nil) == .None)
	seed, _ := block_take(&pool)
	arena: Arena
	assert(arena_init(&arena, &pool) == .None)
	testing.expect_value(t, arena_seed(&arena, seed), Scope_Error.None)
	testing.expect(t, rawptr(arena.first) == rawptr(seed), "the first block")
	bytes, error := arena_alloc(&arena, 100)
	testing.expect_value(t, error, nil)
	testing.expect(t, raw_data(bytes) > seed && raw_data(bytes) < seed[4096:], "in the seed")
	testing.expect_value(t, block_pool_out(&pool), 1)
	arena_clear(&arena)
	testing.expect_value(t, block_pool_out(&pool), 0)
	arena_destroy(&arena)

	capped: Arena
	assert(arena_init(&capped, &pool, {}, 64) == .None)
	other, _ := block_take(&pool)
	testing.expect_value(t, arena_seed(&capped, other), Scope_Error.Limit_Exceeded)
	testing.expect(t, capped.first == nil, "not adopted")
	block_give(&pool, other)
	arena_destroy(&capped)
	block_pool_destroy(&pool)
}

@(test)
arena_guarded_allocator_is_an_arena_allocator_behind_its_guard :: proc(t: ^testing.T) {
	region, error := mem.alloc_bytes(4 * 4096, BLOCK_ALIGNMENT)
	testing.expect_value(t, error, nil)
	defer {
		sanitizer.address_unpoison(region)
		mem.free_bytes(region)
	}
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 4, nil), Allocator_Error.None)
	defer block_pool_destroy(&pool)
	arena: Arena
	testing.expect_value(t, arena_init(&arena, &pool, {}, 4 * 4096), Scope_Error.None)
	@(static) allowed: bool
	allowed = true
	guard := Arena_Guard {
		arena = &arena,
		check = proc(guard: ^Arena_Guard) -> bool { return allowed },
	}
	allocator := arena_guarded_allocator(&guard)
	testing.expect(t, is_arena_allocator(allocator), "an arena allocator")
	root, rooted := create_root({bytes = 1 << 20})
	assert(rooted == .None)
	defer release_scope(&root)
	arena.scope = root
	charged, scoped := arena_allocator_scope(allocator)
	testing.expect(t, scoped && same_scope(charged, root), "the scope of the arena behind the guard")
	arena.scope = {}
	bytes, made := mem.alloc_bytes(100, allocator = allocator)
	testing.expect_value(t, made, nil)
	testing.expect_value(t, len(bytes), 100)
	_, _, admitted, _ := admit_chunk({}, bytes, allocator, false, {})
	testing.expect_value(t, admitted, Admission_Error.Invalid)
	testing.expect_value(t, mem.free_all(allocator), mem.Allocator_Error.Mode_Not_Implemented)
	testing.expect(t, arena.first != nil, "free_all left the arena as it was")
	features := mem.query_features(allocator)
	testing.expect(t, .Free_All not_in features, "free_all advertised")
	testing.expect(t, .Alloc in features && .Free in features, "the arena's own modes advertised")
	allowed = false
	_, refused := mem.alloc_bytes(100, allocator = allocator)
	testing.expect_value(t, refused, mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, mem.free_bytes(bytes, allocator), nil)
	allowed = true
	arena_destroy(&arena)
	_, gone := mem.alloc_bytes(100, allocator = allocator)
	testing.expect_value(t, gone, mem.Allocator_Error.Out_Of_Memory)
}

Arena_End :: enum {
	Destroy,
	Clear,
	Reset,
	Rewind,
	Pop,
	Shrink,
	Unseed,
}

@(test)
an_arena_gives_back_nothing_of_what_it_held :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)

	for way in Arena_End {
		arena: Arena
		assert(arena_init(&arena, &f.pool) == .None)
		first, _ := arena_alloc(&arena, 100)
		mark := arena_mark(&arena)
		second, _ := arena_alloc(&arena, 3000)
		third, _ := arena_alloc(&arena, 5000)
		fourth, _ := arena_alloc(&arena, 3500)
		testing.expect(t, arena.stats.blocks == 3 && arena.stats.large_blocks == 1)

		for piece in ([][]u8{ first, second, third, fourth }) {
			for &octet in piece do octet = 0xa5
		}

		#partial switch way {
		case .Clear:
			arena_clear(&arena)
		case .Reset:
			arena_reset(&arena)
		case .Rewind:
			arena_rewind(&arena, mark)
		case .Pop:
			_ = mem.free_bytes(fourth, arena_allocator(&arena))
			testing.expect_value(t, arena.offset, ARENA_BLOCK_HEADER)
		case .Shrink:
			_, _ = arena_resize(&arena, raw_data(fourth), len(fourth), 10, 1, false)
			testing.expect_value(t, arena.offset, ARENA_BLOCK_HEADER + 10)
		case .Unseed:
			storage := arena_unseed(&arena)
			testing.expect(t, mem.check_zero(storage[ARENA_BLOCK_HEADER:4096]), "a kept block holds something")
			block_give(&f.pool, storage)
		}

		arena_destroy(&arena)
		sanitizer.address_unpoison(f.region)
		sanitizer.address_unpoison(f.large_region)

		for i in 0 ..< TALLY_BLOCKS {
			block := f.region[i * 4096:][ARENA_BLOCK_HEADER:4096]
			testing.expectf(t, mem.check_zero(block), "%v: a block went back with something in it", way)
		}

		for i in 0 ..< TALLY_LARGE {
			block := f.large_region[i * 2 * 4096:][ARENA_BLOCK_HEADER:2 * 4096]
			testing.expectf(t, mem.check_zero(block), "%v: a large block went back with something in it", way)
		}
	}
}

@(test)
an_arena_hands_out_the_rest_of_its_block_or_a_new_one :: proc(t: ^testing.T) {
	BLOCK :: 1024
	ROOM :: BLOCK - ARENA_BLOCK_HEADER
	f: Arena_Fixture
	arena_fixture_init(&f, BLOCK)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	defer arena_destroy(&arena)
	testing.expect_value(t, arena_room(&arena), 0)

	whole, error := arena_alloc_rest(&arena, 10)
	testing.expect(t, error == nil && len(whole) == ROOM, "not the whole first block")
	testing.expect_value(t, arena_room(&arena), 0)
	kept := arena_trim(&arena, whole, 101)
	testing.expect(t, raw_data(kept) == raw_data(whole) && len(kept) == 101)
	testing.expect_value(t, arena_room(&arena), ROOM - 112)
	testing.expect_value(t, arena_room(&arena, 1), ROOM - 101)

	rest: []u8
	rest, error = arena_alloc_rest(&arena, ROOM - 112)
	testing.expect(t, error == nil && len(rest) == ROOM - 112, "the rest of the block was enough")
	testing.expect_value(t, uintptr(raw_data(rest)), uintptr(raw_data(kept)) + 112)
	testing.expect_value(t, arena.stats.blocks, 1)
	rest = arena_trim(&arena, rest, 0)
	testing.expect(t, rest == nil)
	testing.expect_value(t, arena_room(&arena), ROOM - 112)

	rest, error = arena_alloc_rest(&arena, ROOM - 111)
	testing.expect(t, error == nil && len(rest) == ROOM, "a new block, whole")
	testing.expect_value(t, arena.stats.blocks, 2)
	large: []u8
	large, error = arena_alloc_rest(&arena, 3 * BLOCK)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, len(large), 4 * BLOCK - ARENA_BLOCK_HEADER)
	testing.expect_value(t, arena.stats.large_blocks, 1)

	for least in ([]int{-1, 0}) {
		_, error = arena_alloc_rest(&arena, least)
		testing.expect_value(t, error, Error(Allocator_Error.Invalid_Argument))
	}

	_, error = arena_alloc_rest(&arena, 1, 2 * BLOCK_ALIGNMENT)
	testing.expect_value(t, error, Error(Allocator_Error.Invalid_Argument))
}

@(test)
an_arena_takes_a_small_block_for_what_fits_it_exactly :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	defer arena_destroy(&arena)

	for size, i in ([2]int{4096 - ARENA_BLOCK_HEADER, 4096 - ARENA_BLOCK_HEADER + 1}) {
		storage, error := arena_alloc(&arena, size, BLOCK_ALIGNMENT)
		testing.expect(t, error == nil && len(storage) == size)
		testing.expect_value(t, uintptr(raw_data(storage)) % BLOCK_ALIGNMENT, uintptr(0))
		testing.expect_value(t, arena.stats.blocks, i + 1)
		testing.expect_value(t, arena.stats.large_blocks, i)
	}
}

arena_stored_equals :: proc(pieces: Arena_Pieces, want: []u8, step: int) -> bool {
	pieces := pieces
	buffer: [5000]u8
	at := 0

	for {
		n := arena_pieces_read(&pieces, buffer[:step])

		if n == 0 {
			return pieces == {} && at == len(want)
		}

		if n < step && at + n != len(want) || string(buffer[:n]) != string(want[at:][:n]) {
			return false
		}

		at += n
	}
}

@(test)
an_arena_stores_octets_as_pieces_that_fill_its_blocks :: proc(t: ^testing.T) {
	ROOM :: 4096 - ARENA_BLOCK_HEADER - size_of(Arena_Piece)
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	data := make([]u8, 40 * 4096, rt.heap_allocator())
	defer delete(data, rt.heap_allocator())
	for &octet, i in data do octet = u8(i * 7 + i / 251)
	Case :: struct {
		before, size:   int,
		pieces, blocks: int,
	}
	cases := []Case {
		{0, 0, 0, 0},
		{0, 1, 1, 1},
		{0, ROOM, 1, 1},
		{0, ROOM + 1, 2, 2},
		{100, 2000, 1, 1},
		{100, ROOM - 104, 1, 1},
		{100, ROOM - 103, 1, 2},
		{100, ROOM, 1, 2},
		{100, ROOM + 1, 2, 2},
		{ROOM - ARENA_PIECE_LEAST, ROOM + ARENA_PIECE_LEAST, 2, 2},
		{ROOM - ARENA_PIECE_LEAST + 1, ROOM + ARENA_PIECE_LEAST, 2, 3},
		{100, 30_000, 8, 8},
		{0, len(data), 41, 41},
	}

	for c in cases {
		arena: Arena
		assert(arena_init(&arena, &f.pool, limit_bytes = 2 * 4096) == .None)
		first, _ := arena_alloc(&arena, c.before, 16)
		for &octet in first do octet = 0xee
		pieces, error := arena_store(&arena, data[:c.size])
		testing.expect_value(t, error, nil)
		testing.expectf(t, arena.stats.blocks == c.blocks, "%v: %d blocks", c, arena.stats.blocks)
		testing.expect_value(t, arena.stats.large_blocks, 0)
		count := 0

		for piece := pieces.piece; piece != nil; piece = piece.next {
			count += 1
			testing.expectf(t, len(piece.data) >= min(ARENA_PIECE_LEAST, c.size) || piece.next == nil, "%v: a piece of %d", c, len(piece.data))
		}

		testing.expectf(t, count == c.pieces, "%v: %d pieces", c, count)
		testing.expectf(t, arena_stored_equals(pieces, data[:c.size], 777), "%v: other octets came back", c)
		for octet in first do testing.expect_value(t, octet, 0xee)
		arena_destroy(&arena)
	}
}

Arena_Test_Piece :: struct {
	using piece: Arena_Piece,
	count:       int,
	mark:        rawptr,
}

@(test)
an_arena_leaves_room_for_a_longer_header_before_each_piece :: proc(t: ^testing.T) {
	ROOM :: 4096 - ARENA_BLOCK_HEADER - size_of(Arena_Test_Piece)
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	data: [3 * ROOM + 5]u8
	for &octet, i in data do octet = u8(i * 7 + i / 251)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	defer arena_destroy(&arena)

	for _ in 0 ..< 2 {
		dirt, _ := arena_alloc(&arena, 4 * 4096, 1, false)
		for &octet in dirt do octet = 0xee
		arena_clear(&arena)
		pieces, error := arena_store(&arena, data[:], size_of(Arena_Test_Piece))
		testing.expect_value(t, error, nil)
		testing.expect_value(t, arena.stats.blocks, 4)
		count := 0

		for at := pieces.piece; at != nil; at = at.next {
			piece := cast(^Arena_Test_Piece)at
			testing.expect(t, piece.count == 0 && piece.mark == nil, "a header holds what was there before")
			testing.expect(t, rawptr(raw_data(piece.data)) == rawptr(uintptr(at) + size_of(Arena_Test_Piece)))
			piece.count, piece.mark = max(int), piece
			count += 1
		}

		testing.expect_value(t, count, 4)
		testing.expect(t, arena_stored_equals(pieces, data[:], 777), "a header lies over octets")
	}
}

@(test)
an_arena_gives_back_the_blocks_before_a_piece :: proc(t: ^testing.T) {
	SLOTS :: 8
	region := fixed_region(SLOTS, 4096)
	defer fixed_region_free(region)
	pool: Block_Pool
	assert(block_pool_init_fixed(&pool, region, 4096, SLOTS, nil) == .None)
	defer block_pool_destroy(&pool)
	root, refused := create_root({bytes = 64 * 4096})
	assert(refused == .None)
	defer release_scope(&root)
	tally: Block_Tally
	arena: Arena
	assert(arena_init(&arena, &pool, root, tally = &tally) == .None)
	defer arena_destroy(&arena)
	data: [SLOTS * 4000]u8
	for &octet, i in data do octet = u8(i * 7 + i / 251)
	pieces, error := arena_store(&arena, data[:])
	testing.expect_value(t, error, nil)
	held := SLOTS

	for gone in ([4]int{0, 1, 3, 3}) {
		for _ in 0 ..< gone {
			arena_pieces_skip(&pieces, len(arena_pieces_part(pieces)))
			held -= 1
		}

		arena_release_before(&arena, pieces.piece)
		testing.expect_value(t, arena.stats.blocks, held)
		testing.expect_value(t, tally, Block_Tally{ blocks = held })
		testing.expect_value(t, block_pool_out(&pool), held)
		testing.expect_value(t, usage(root).used.bytes, u64(held * 4096))
		at := len(data) - arena_pieces_left(pieces, max(int))
		testing.expect(t, arena_stored_equals(pieces, data[at:], 777), "octets that stay were touched")
	}

	testing.expect_value(t, held, 1)
	more, stored := arena_store(&arena, data[:3 * 4000])
	testing.expect(t, stored == nil && arena_stored_equals(more, data[:3 * 4000], 777), "it stores no more")
	testing.expect(t, arena_stored_equals(pieces, data[len(data) - arena_pieces_left(pieces, max(int)):], 777))
}

@(test)
an_arena_wipes_only_the_blocks_before_a_piece :: proc(t: ^testing.T) {
	SLOTS :: 5
	region := fixed_region(SLOTS, 4096)
	defer fixed_region_free(region)
	pool: Block_Pool
	assert(block_pool_init_fixed(&pool, region, 4096, SLOTS, nil) == .None)
	defer block_pool_destroy(&pool)
	arena: Arena
	assert(arena_init(&arena, &pool) == .None)
	defer arena_destroy(&arena)
	data: [SLOTS * 4000]u8
	for &octet in data do octet = 0xa5
	stored, error := arena_store(&arena, data[:])
	testing.expect_value(t, error, nil)
	parts: [SLOTS][]u8
	testing.expect_value(t, arena_pieces_parts(stored, parts[:]), SLOTS)
	keep := stored

	for gone in 1 ..= 3 {
		arena_pieces_skip(&keep, len(arena_pieces_part(keep)))
		arena_release_before(&arena, keep.piece)
		sanitizer.address_unpoison(region)

		for part, i in parts {
			for octet in part do assert(octet == (0 if i < gone else 0xa5))
		}
	}
}

@(test)
an_arena_that_cannot_store_all_keeps_nothing_of_it :: proc(t: ^testing.T) {
	SLOTS :: 6
	region := fixed_region(SLOTS, 4096)
	defer fixed_region_free(region)
	pool: Block_Pool
	assert(block_pool_init_fixed(&pool, region, 4096, SLOTS, nil) == .None)
	defer block_pool_destroy(&pool)
	arena: Arena
	assert(arena_init(&arena, &pool, limit_bytes = 2 * 4096) == .None)
	defer arena_destroy(&arena)
	first, _ := arena_alloc(&arena, 1000)
	for &octet in first do octet = 0xee
	data: [SLOTS * 4096]u8

	for _ in 0 ..< 3 {
		pieces, error := arena_store(&arena, data[:])
		testing.expect(t, pieces == {} && error == Error(Allocator_Error.Exhausted), "it did not say so")
		testing.expect_value(t, arena.stats.blocks, 1)
		testing.expect_value(t, block_pool_out(&pool), 1)
		testing.expect_value(t, arena.limit_bytes, 2 * 4096)
		for octet in first do testing.expect_value(t, octet, 0xee)
	}

	pieces, error := arena_store(&arena, data[:4 * 4096])
	testing.expect(t, error == nil && arena_stored_equals(pieces, data[:4 * 4096], 4096), "what fits is kept")
}

@(test)
stored_octets_can_be_skipped_and_counted_without_changing_them :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	data: [20_000]u8
	for &octet, i in data do octet = u8(i * 7 + i / 251)
	arena: Arena
	assert(arena_init(&arena, &f.pool) == .None)
	defer arena_destroy(&arena)
	stored, error := arena_store(&arena, data[:])
	testing.expect_value(t, error, nil)

	for step in ([5]int{1, 777, 4008, 4009, 16_384}) {
		pieces, at := stored, 0

		for at < len(data) {
			rest := len(data) - at
			testing.expect_value(t, arena_pieces_left(pieces, max(int)), rest)
			testing.expect_value(t, arena_pieces_left(pieces, 5000), min(rest, 5000))
			testing.expect_value(t, arena_pieces_left(pieces, 0), 0)
			part := arena_pieces_part(pieces)
			testing.expect(t, len(part) > 0 && string(part) == string(data[at:][:len(part)]))
			testing.expect(t, arena_parts_equal(pieces, data[at:]), "the parts are not the rest")
			n := min(step, rest)
			arena_pieces_skip(&pieces, n)
			at += n
		}

		testing.expect_value(t, pieces, Arena_Pieces{})
		testing.expect(t, arena_pieces_part(pieces) == nil && arena_pieces_left(pieces, 1) == 0)
	}

	testing.expect(t, arena_stored_equals(stored, data[:], 4096), "reading changed the pieces")
	few: [2][]u8
	testing.expect_value(t, arena_pieces_parts(stored, few[:]), 2)
	testing.expect_value(t, len(few[0]) + len(few[1]), 2 * (4096 - ARENA_BLOCK_HEADER - size_of(Arena_Piece)))
	testing.expect_value(t, arena_pieces_parts(stored, nil), 0)

	for most in ([6]int{0, 1, 4007, 4008, 4009, 19_999}) {
		parts: [16][]u8
		left := data[:most]

		for part in parts[:arena_pieces_parts(stored, parts[:], most)] {
			testing.expectf(t, len(part) > 0 && string(part) == string(left[:len(part)]), "%d: other octets", most)
			left = left[len(part):]
		}

		testing.expectf(t, len(left) == 0, "%d octets are missing of %d", len(left), most)
	}
}

arena_parts_equal :: proc(pieces: Arena_Pieces, data: []u8) -> bool {
	parts: [16][]u8
	left := data
	for part in parts[:arena_pieces_parts(pieces, parts[:])] {
		if len(part) == 0 || len(part) > len(left) || string(part) != string(left[:len(part)]) {
			return false
		}
		left = left[len(part):]
	}

	return len(left) == 0
}

@(test)
an_arena_shrinks_only_its_last_piece :: proc(t: ^testing.T) {
	when !testing.INLINE {
		buffer: [4096]u8
		backing: mem.Arena
		mem.arena_init(&backing, buffer[:])
		pool: Block_Pool
		assert(block_pool_init(&pool, {block_bytes = 1024, backing = mem.arena_allocator(&backing)}) == .None)
		arena: Arena
		assert(arena_init(&arena, &pool) == .None)
		first, _ := arena_alloc(&arena, 100)
		_, _ = arena_alloc(&arena, 100)
		testing.expect_assert(t, "only the last piece can shrink")
		_ = arena_trim(&arena, first, 10)
	}
}
