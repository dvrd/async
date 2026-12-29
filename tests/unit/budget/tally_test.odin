package budget

import "core:sync"
import "core:testing"
import "core:thread"

TALLY_BLOCKS :: 128
TALLY_LARGE :: 32

Tally_Fixture :: struct {
	region, large_region: []u8,
	pool, large:          Block_Pool,
}

tally_fixture_init :: proc(f: ^Tally_Fixture) {
	f.region = fixed_region(TALLY_BLOCKS, 4096)
	f.large_region = fixed_region(TALLY_LARGE, 2 * 4096)
	assert(block_pool_init_fixed(&f.pool, f.region, 4096, TALLY_BLOCKS, nil) == .None)
	assert(block_pool_init_fixed(&f.large, f.large_region, 2 * 4096, TALLY_LARGE, nil) == .None)
	f.pool.large = &f.large
}

tally_fixture_destroy :: proc(t: ^testing.T, f: ^Tally_Fixture) {
	testing.expect_value(t, block_pool_out(&f.pool), 0)
	testing.expect_value(t, block_pool_out(&f.large), 0)
	f.pool.large = nil
	block_pool_destroy(&f.pool)
	block_pool_destroy(&f.large)
	fixed_region_free(f.region)
	fixed_region_free(f.large_region)
}

tally_fill :: proc(arena: ^Arena, size, most: int) -> int {
	for taken in 0 ..< most {
		if _, failed := arena_alloc(arena, size, 1, false); failed != nil {
			assert(failed == Allocator_Error.Exhausted)
			return taken
		}
	}

	return most
}

TALLY_SMALL_OCTETS :: 4096 - ARENA_BLOCK_HEADER
TALLY_LARGE_OCTETS :: 2 * 4096 - ARENA_BLOCK_HEADER

@(test)
a_tally_counts_the_blocks_of_all_its_arenas :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	tally: Block_Tally
	first, second: Arena
	assert(arena_init(&first, &f.pool, tally = &tally) == .None)
	assert(arena_init(&second, &f.pool, tally = &tally) == .None)
	testing.expect_value(t, tally_fill(&first, TALLY_SMALL_OCTETS, 3), 3)
	testing.expect_value(t, tally_fill(&second, TALLY_LARGE_OCTETS, 1), 1)
	testing.expect_value(t, tally, Block_Tally{ blocks = 3, large = 1 })
	arena_reset(&first)
	testing.expect_value(t, tally, Block_Tally{ blocks = 1, large = 1 })
	seed := arena_unseed(&first)
	testing.expect_value(t, tally, Block_Tally{ blocks = 0, large = 1 })
	testing.expect_value(t, arena_seed(&first, seed), Scope_Error.None)
	testing.expect_value(t, tally, Block_Tally{ blocks = 1, large = 1 })
	arena_destroy(&second)
	arena_destroy(&first)
	testing.expect_value(t, tally, Block_Tally{})
}

@(test)
an_arena_that_leaves_its_tally_keeps_its_blocks :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	tally: Block_Tally
	leaves, stays: Arena
	assert(arena_init(&leaves, &f.pool, tally = &tally) == .None)
	assert(arena_init(&stays, &f.pool, tally = &tally) == .None)
	testing.expect_value(t, tally_fill(&leaves, TALLY_SMALL_OCTETS, 2), 2)
	testing.expect_value(t, tally_fill(&leaves, TALLY_LARGE_OCTETS, 1), 1)
	testing.expect_value(t, tally_fill(&stays, TALLY_SMALL_OCTETS, 1), 1)
	arena_leave_tally(&leaves)
	testing.expect_value(t, tally, Block_Tally{ blocks = 1 })
	testing.expect_value(t, tally_fill(&leaves, TALLY_SMALL_OCTETS, 1), 1)
	testing.expect_value(t, tally, Block_Tally{ blocks = 1 })
	arena_leave_tally(&leaves)
	testing.expect_value(t, block_pool_out(&f.pool), 4)
	arena_destroy(&leaves)
	testing.expect_value(t, tally, Block_Tally{ blocks = 1 })
	arena_destroy(&stays)
	testing.expect_value(t, tally, Block_Tally{})
}

@(test)
a_tally_takes_no_more_once_it_holds_half_of_what_is_left :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	tallies: [4]Block_Tally
	arenas: [4]Arena
	left := TALLY_BLOCKS - TALLY_BLOCKS / BLOCK_TALLY_HEADROOM

	for &arena, i in arenas {
		assert(arena_init(&arena, &f.pool, tally = &tallies[i]) == .None)
	}

	testing.expect_value(t, block_tally_most(&f.pool), 40)

	for want, i in ([4]int{ 40, 27, 20, 20 }) {
		testing.expect_value(t, tally_fill(&arenas[i], TALLY_SMALL_OCTETS, TALLY_BLOCKS), want)
		testing.expect_value(t, tallies[i].blocks, want)
		left -= want
		testing.expect_value(t, block_tally_left(&f.pool), left)
		testing.expect(t, want == BLOCK_TALLY_KEPT.blocks || want >= left / 2 && want - 1 < (left + 1) / 2)
	}

	testing.expect_value(t, arenas[3].stats.last_rejection, Scope_Error.Limit_Exceeded)

	for &arena in arenas {
		arena_destroy(&arena)
	}
}

@(test)
one_tally_alone_never_gets_more_than_its_most :: proc(t: ^testing.T) {
	for blocks in ([]int{ 1, 4, 19, 20, 21, 63, 64, 65, 200, 1000 }) {
		region := fixed_region(blocks, 4096)
		defer fixed_region_free(region)
		pool: Block_Pool
		assert(block_pool_init_fixed(&pool, region, 4096, blocks, nil) == .None)
		defer block_pool_destroy(&pool)
		tally: Block_Tally
		arena: Arena
		assert(arena_init(&arena, &pool, tally = &tally) == .None)
		testing.expect_value(t, tally_fill(&arena, TALLY_SMALL_OCTETS, blocks), block_tally_most(&pool))
		arena_destroy(&arena)
	}

	growing: Block_Pool
	config := Block_Pool_Config{ block_bytes = 4096, keep = 1, backing = context.allocator }
	assert(block_pool_init(&growing, config) == .None)
	defer block_pool_destroy(&growing)
	testing.expect_value(t, block_tally_most(&growing), max(int))
	testing.expect(t, block_tally_may_take({ blocks = 1 << 20 }, &growing))
}

@(test)
a_tally_may_take_what_its_rule_and_the_pool_allow :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	others: Arena
	assert(arena_init(&others, &f.pool) == .None)
	testing.expect(t, block_tally_may_take({ blocks = 59 }, &f.pool))
	testing.expect(t, !block_tally_may_take({ blocks = 60 }, &f.pool), "half of what is left")
	testing.expect(t, block_tally_may_take({ blocks = 56 }, &f.pool, 4))
	testing.expect(t, !block_tally_may_take({ blocks = 57 }, &f.pool, 4), "the last of four is over it")
	testing.expect_value(t, tally_fill(&others, TALLY_SMALL_OCTETS, TALLY_BLOCKS - 1), TALLY_BLOCKS - 1)
	testing.expect(t, block_tally_may_take({ blocks = 19 }, &f.pool), "the last block is for the small")
	testing.expect(t, !block_tally_may_take({ blocks = 20 }, &f.pool))
	testing.expect_value(t, tally_fill(&others, TALLY_SMALL_OCTETS, 1), 1)
	testing.expect(t, !block_tally_may_take({}, &f.pool), "nothing is left")
	arena_destroy(&others)
}

@(test)
pledges_share_half_of_what_is_left :: proc(t: ^testing.T) {
	MOST :: 100
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	half := (TALLY_BLOCKS - TALLY_BLOCKS / BLOCK_TALLY_HEADROOM) / 2
	held: [4]int

	for want, i in ([4]int{ 30, 15, 7, 4 }) {
		held[i] = block_pledge(&f.pool, 0, 0, MOST)
		testing.expect_value(t, held[i], want)
	}

	for _ in 0 ..< 16 {
		for &blocks in held do blocks = block_pledge(&f.pool, blocks, 0, MOST)
	}

	for blocks in held {
		testing.expectf(t, abs(blocks - half / 5) <= 1, "a pledge of %d, not a fifth of %d", blocks, half)
	}

	held[1] = block_pledge(&f.pool, held[1], 0, 3)
	testing.expect_value(t, held[1], 3)
	held[0] = block_pledge(&f.pool, held[0], 40, MOST)
	testing.expect_value(t, held[0], 40)
	testing.expect_value(t, f.pool.pledged, held[0] + held[1] + held[2] + held[3])

	others: Arena
	assert(arena_init(&others, &f.pool) == .None)
	testing.expect_value(t, tally_fill(&others, TALLY_SMALL_OCTETS, TALLY_BLOCKS), TALLY_BLOCKS)
	held[2] = block_pledge(&f.pool, held[2], 0, MOST)
	testing.expect_value(t, held[2], 0)
	arena_destroy(&others)

	for blocks in held {
		elsewhere := thread.create_and_start_with_poly_data2(&f.pool, blocks, block_unpledge)
		thread.join(elsewhere)
		thread.destroy(elsewhere)
	}
	testing.expect_value(t, f.pool.pledged, 0)
	growing: Block_Pool
	assert(block_pool_init(&growing, { block_bytes = 4096, keep = 1, backing = context.allocator }) == .None)
	defer block_pool_destroy(&growing)
	testing.expect_value(t, block_pledge(&growing, 0, 0, MOST), MOST)
	block_unpledge(&growing, MOST)
	testing.expect_value(t, growing.pledged, 0)
}

@(test)
a_tally_that_holds_little_may_take_the_last_block :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	others: Arena
	assert(arena_init(&others, &f.pool) == .None)
	testing.expect_value(t, tally_fill(&others, TALLY_SMALL_OCTETS, TALLY_BLOCKS - 22), TALLY_BLOCKS - 22)
	tallies: [2]Block_Tally
	arenas: [2]Arena
	assert(arena_init(&arenas[0], &f.pool, tally = &tallies[0]) == .None)
	assert(arena_init(&arenas[1], &f.pool, tally = &tallies[1]) == .None)
	testing.expect_value(t, tally_fill(&arenas[0], TALLY_SMALL_OCTETS, 100), BLOCK_TALLY_KEPT.blocks)
	testing.expect_value(t, tally_fill(&arenas[1], TALLY_SMALL_OCTETS, 100), 2)
	testing.expect_value(t, block_pool_reach(&f.pool), 0)
	arena_destroy(&arenas[0])
	arena_destroy(&arenas[1])
	arena_destroy(&others)
}

@(test)
a_tally_owes_half_of_what_it_holds_above_all_that_is_left :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	tally: Block_Tally
	mine, others: Arena
	assert(arena_init(&mine, &f.pool, tally = &tally) == .None)
	assert(arena_init(&others, &f.pool) == .None)
	testing.expect_value(t, tally_fill(&mine, TALLY_SMALL_OCTETS, TALLY_BLOCKS), 40)
	testing.expect_value(t, block_tally_excess(tally, &f.pool), Block_Tally{})

	for want, i in ([4]int{ 0, 1, 1, 2 }) {
		testing.expect_value(t, tally_fill(&others, TALLY_SMALL_OCTETS, 40 if i == 0 else 1), 40 if i == 0 else 1)
		testing.expect_value(t, block_tally_left(&f.pool), 40 - i)
		testing.expect_value(t, block_tally_excess(tally, &f.pool), Block_Tally{ blocks = want })
	}

	testing.expect_value(t, tally_fill(&others, TALLY_SMALL_OCTETS, 100), 45)
	testing.expect_value(t, block_pool_reach(&f.pool), 0)
	testing.expect_value(t, block_tally_excess(tally, &f.pool), Block_Tally{ blocks = 20 })
	kept := BLOCK_TALLY_KEPT
	testing.expect(t, !block_tally_above_kept(kept) && block_tally_excess(kept, &f.pool) == {}, "what it may keep")

	for above in ([2]Block_Tally{ { blocks = kept.blocks + 1 }, { large = kept.large + 1 } }) {
		testing.expect(t, block_tally_above_kept(above))
	}

	testing.expect_value(t, block_tally_excess({ blocks = kept.blocks + 1 }, &f.pool), Block_Tally{ blocks = 1 })
	arena_destroy(&others)
	arena_destroy(&mine)
}

@(test)
a_tally_shares_large_blocks_by_the_same_rule :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	tallies: [3]Block_Tally
	arenas: [3]Arena

	for &arena, i in arenas {
		assert(arena_init(&arena, &f.pool, tally = &tallies[i]) == .None)
	}

	testing.expect_value(t, tally_fill(&arenas[0], TALLY_LARGE_OCTETS, TALLY_LARGE), 10)
	testing.expect_value(t, block_tally_excess(tallies[0], &f.pool), Block_Tally{})
	testing.expect_value(t, tally_fill(&arenas[1], TALLY_LARGE_OCTETS, 11), 7)
	testing.expect_value(t, block_tally_left(&f.large), 13)
	testing.expect_value(t, tally_fill(&arenas[2], TALLY_LARGE_OCTETS, 4), 4)
	testing.expect_value(t, block_tally_left(&f.large), 9)
	testing.expect_value(t, block_tally_excess(tallies[0], &f.pool), Block_Tally{ large = 1 })
	testing.expect_value(t, block_tally_excess(tallies[1], &f.pool), Block_Tally{})
	testing.expect_value(t, tallies[0], Block_Tally{ large = 10 })
	testing.expect_value(t, tally_fill(&arenas[0], TALLY_SMALL_OCTETS, 1), 1)

	for &arena in arenas {
		arena_destroy(&arena)
	}
}

Tally_Race :: struct {
	tally:          Block_Tally,
	giving, enough: bool,
}

tally_race_round :: proc(tally: ^Block_Tally) {
	block_tally_add(tally, false, 1)
	block_tally_add(tally, true, 1)
	block_tally_add(tally, false, -1)
	block_tally_add(tally, true, -1)
}

@(test)
a_tally_keeps_its_count_when_another_thread_gives_back :: proc(t: ^testing.T) {
	ROUNDS :: 200_000
	HELD :: Block_Tally{ blocks = 1 << 32, large = 1 << 32 }
	race := Tally_Race{ tally = HELD }
	giver := thread.create_and_start_with_poly_data(&race, proc(race: ^Tally_Race) {
		for !sync.atomic_load(&race.enough) {
			tally_race_round(&race.tally)
			sync.atomic_store(&race.giving, true)
		}
	})

	for !sync.atomic_load(&race.giving) {
		thread.yield()
	}

	for _ in 0 ..< ROUNDS {
		tally_race_round(&race.tally)
	}

	sync.atomic_store(&race.enough, true)
	thread.join(giver)
	thread.destroy(giver)
	testing.expect_value(t, block_tally_read(&race.tally), HELD)
}

@(test)
a_tally_over_the_heap_has_no_limit :: proc(t: ^testing.T) {
	f: Arena_Fixture
	arena_fixture_init(&f)
	defer arena_fixture_destroy(t, &f)
	tally: Block_Tally
	arena: Arena
	assert(arena_init(&arena, &f.pool, tally = &tally) == .None)
	testing.expect_value(t, tally_fill(&arena, TALLY_SMALL_OCTETS, 100), 100)
	testing.expect_value(t, tally_fill(&arena, TALLY_LARGE_OCTETS, 10), 10)
	testing.expect_value(t, tally, Block_Tally{ blocks = 100, large = 10 })
	testing.expect_value(t, block_tally_excess(tally, &f.pool), Block_Tally{})
	arena_destroy(&arena)
	testing.expect_value(t, tally, Block_Tally{})
}

@(test)
a_tally_over_a_sharded_pool_counts_what_its_worker_can_reach :: proc(t: ^testing.T) {
	SHARDS :: 3
	SLOTS :: 160
	region := fixed_region(SLOTS, 4096)
	defer fixed_region_free(region)
	storage: [SHARDS]Block_Pool
	sharded: Sharded_Pool
	assert(sharded_pool_init(&sharded, region, 4096, storage[:], SLOTS) == .None)
	defer sharded_pool_destroy(&sharded)
	pool := &sharded.pools[0]
	reached := block_pool_capacity(pool)
	testing.expect_value(t, reached, pool.own + sharded.overflow.count)
	testing.expect(t, reached < SLOTS, "the blocks of the other workers are out of reach")
	testing.expect_value(t, block_tally_left(pool), reached - reached / BLOCK_TALLY_HEADROOM)
	tally: Block_Tally
	arena: Arena
	assert(arena_init(&arena, pool, tally = &tally) == .None)
	taken := tally_fill(&arena, TALLY_SMALL_OCTETS, SLOTS)
	left := reached - reached / BLOCK_TALLY_HEADROOM - taken
	testing.expect_value(t, block_tally_left(pool), left)
	testing.expectf(t, taken >= left / 2 && taken - 1 < (left + 1) / 2, "took %d with %d left", taken, left)
	arena_destroy(&arena)
	testing.expect_value(t, tally, Block_Tally{})
}
