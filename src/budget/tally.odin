package budget

import "core:sync"

Block_Tally :: struct {
	blocks, large: int,
}

BLOCK_TALLY_KEPT :: Block_Tally { blocks = 20, large = 2 }
BLOCK_TALLY_HEADROOM :: 16

block_tally_add :: proc(tally: ^Block_Tally, large: bool, blocks: int) {
	if tally == nil {
		return
	}

	held := &tally.large if large else &tally.blocks
	before := sync.atomic_add_explicit(held, blocks, .Relaxed)
	assert(before + blocks >= 0, "a tally gave back blocks it never took")
}

block_tally_read :: proc(tally: ^Block_Tally) -> Block_Tally {
	return {
		blocks = sync.atomic_load_explicit(&tally.blocks, .Relaxed),
		large  = sync.atomic_load_explicit(&tally.large, .Relaxed),
	}
}

block_tally_refuses :: proc(tally: ^Block_Tally, pool: ^Block_Pool, large: bool) -> bool {
	if tally == nil {
		return false
	}

	held, kept := block_tally_read(tally), BLOCK_TALLY_KEPT

	if large {
		return !block_tally_admits(held.large, kept.large, pool)
	}

	return !block_tally_admits(held.blocks, kept.blocks, pool)
}

block_tally_left :: proc(pool: ^Block_Pool) -> int {
	if !pool.fixed {
		return max(int)
	}

	if pool.spares == 0 {
		_ = block_pool_has(pool, 1)
	}

	return block_pool_reach(pool) - block_pool_capacity(pool) / BLOCK_TALLY_HEADROOM
}

block_tally_admits :: proc(held, kept: int, pool: ^Block_Pool) -> bool {
	return held < kept || held < block_tally_left(pool) / 2
}

block_tally_most :: proc(pool: ^Block_Pool) -> int {
	if !pool.fixed {
		return max(int)
	}

	capacity := block_pool_capacity(pool)
	alone := (capacity - capacity / BLOCK_TALLY_HEADROOM + 1) / 3

	return min(capacity, max(BLOCK_TALLY_KEPT.blocks, alone))
}

block_tally_may_take :: proc(tally: Block_Tally, pool: ^Block_Pool, count := 1) -> bool {
	assert(count > 0)

	if !pool.fixed {
		return true
	}

	last := tally.blocks + count - 1

	return block_tally_admits(last, BLOCK_TALLY_KEPT.blocks, pool) && block_pool_has(pool, count)
}

block_tally_above_kept :: proc(tally: Block_Tally) -> bool {
	return tally.blocks > BLOCK_TALLY_KEPT.blocks || tally.large > BLOCK_TALLY_KEPT.large
}

block_tally_excess :: proc(tally: Block_Tally, pool: ^Block_Pool) -> (excess: Block_Tally) {
	excess.blocks = block_excess(tally.blocks, BLOCK_TALLY_KEPT.blocks, pool)

	if pool.large != nil {
		excess.large = block_excess(tally.large, BLOCK_TALLY_KEPT.large, pool.large)
	}

	return excess
}

block_excess :: proc(held, kept: int, pool: ^Block_Pool) -> int {
	if held <= kept {
		return 0
	}

	left := block_tally_left(pool)

	return 0 if held <= left else min((held - left + 1) / 2, held - kept)
}

block_pledge :: proc(pool: ^Block_Pool, held, least, most: int) -> int {
	assert(held >= 0 && least >= 0 && least <= most)
	others := sync.atomic_load_explicit(&pool.pledged, .Relaxed) - held
	unpledged := block_tally_left(pool) / 2 - others
	pledged := clamp(unpledged / 2, least, most)
	sync.atomic_add_explicit(&pool.pledged, pledged - held, .Relaxed)

	return pledged
}

block_unpledge :: proc(pool: ^Block_Pool, held: int) {
	before := sync.atomic_add_explicit(&pool.pledged, -held, .Relaxed)
	assert(held >= 0 && before >= held, "a pledge was given back twice")
}

arena_held :: proc(arena: ^Arena) -> Block_Tally {
	large := arena.stats.large_blocks

	return { blocks = arena.stats.blocks - large, large = large }
}

arena_leave_tally :: proc(arena: ^Arena) {
	held := arena_held(arena)
	block_tally_add(arena.tally, false, -held.blocks)
	block_tally_add(arena.tally, true, -held.large)
	arena.tally = nil
}
