package budget

import rt "base:runtime"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"

@(test)
a_pool_reuses_its_blocks_and_calls_the_allocator_once_per_new_block :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	gauge: i64
	pool: Block_Pool
	config := Block_Pool_Config {
		block_bytes = 4096,
		keep        = 2,
		backing     = mem.tracking_allocator(&track),
		gauge       = &gauge,
	}
	assert(block_pool_init(&pool, config) == .None)
	a, ae := block_take(&pool)
	assert(ae == nil)
	testing.expect_value(t, uintptr(a) % BLOCK_ALIGNMENT, uintptr(0))
	testing.expect_value(t, gauge, i64(4096))
	block_give(&pool, a)
	// Kept as a spare: still on the gauge, and the next take reuses it.
	testing.expect_value(t, gauge, i64(4096))
	allocations := track.total_allocation_count
	for _ in 0 ..< 1000 {
		b, be := block_take(&pool)
		assert(be == nil)
		testing.expect(t, b == a)
		block_give(&pool, b)
	}
	testing.expect_value(t, track.total_allocation_count, allocations)
	testing.expect_value(t, block_pool_out(&pool), 0)
	// Past keep, a given block goes back to the backing and off the gauge.
	blocks: [4][^]u8
	for &block in blocks {
		taken, error := block_take(&pool)
		assert(error == nil)
		block = taken
	}
	testing.expect_value(t, gauge, i64(4 * 4096))
	for block in blocks do block_give(&pool, block)
	testing.expect_value(t, pool.spares, 2)
	testing.expect_value(t, gauge, i64(2 * 4096))
	block_pool_destroy(&pool)
	testing.expect_value(t, gauge, i64(0))
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
a_pool_rejects_blocks_it_cannot_align :: proc(t: ^testing.T) {
	pool: Block_Pool
	testing.expect_value(t, block_pool_init(&pool, {block_bytes = 100}), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_pool_init(&pool, {block_bytes = 0}), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_pool_init(&pool, {block_bytes = 128, keep = -1}), Allocator_Error.Invalid_Argument)
}

Giver :: struct {
	pool:   ^Block_Pool,
	blocks: [][^]u8,
	start:  ^sync.Sema,
}

@(test)
blocks_given_back_on_other_threads_return_to_the_owner :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	gauge: i64
	pool: Block_Pool
	config := Block_Pool_Config {
		block_bytes = 256,
		keep        = 64,
		backing     = mem.tracking_allocator(&track),
		gauge       = &gauge,
	}
	assert(block_pool_init(&pool, config) == .None)
	blocks: [32][^]u8
	for &block in blocks {
		taken, error := block_take(&pool)
		assert(error == nil)
		block = taken
	}
	start: sync.Sema
	givers: [4]Giver
	threads: [4]^thread.Thread
	for &giver, i in givers {
		giver = {&pool, blocks[i * 8:][:8], &start}
		threads[i] = thread.create_and_start_with_poly_data(&giver, proc(giver: ^Giver) {
			sync.wait(giver.start)
			for block in giver.blocks do block_give(giver.pool, block)
		})
	}
	for _ in threads do sync.post(&start)
	for handle in threads {
		thread.join(handle)
		thread.destroy(handle)
	}
	testing.expect_value(t, block_pool_out(&pool), 0)
	testing.expect_value(t, pool.spares, 0)
	allocations := track.total_allocation_count
	// The owner takes all 32 back from the returned stack, allocating none.
	for &block in blocks {
		taken, error := block_take(&pool)
		assert(error == nil)
		block = taken
	}
	testing.expect_value(t, track.total_allocation_count, allocations)
	testing.expect_value(t, pool.stats.given_away, 32)
	testing.expect_value(t, pool.stats.drained, 32)
	testing.expect_value(t, pool.stats.fresh, 32)
	testing.expect_value(t, pool.stats.reused, 32)
	for block in blocks do block_give(&pool, block)
	testing.expect_value(t, gauge, i64(32 * 256))
	block_pool_destroy(&pool)
	testing.expect_value(t, gauge, i64(0))
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

@(test)
a_pool_counts_where_its_blocks_came_from_and_went :: proc(t: ^testing.T) {
	pool: Block_Pool
	assert(block_pool_init(&pool, {block_bytes = 128, keep = 1}) == .None)
	a, _ := block_take(&pool)
	b, _ := block_take(&pool)
	block_give(&pool, a)
	block_give(&pool, b)
	again, _ := block_take(&pool)
	block_give(&pool, again)
	testing.expect_value(t, pool.stats, Block_Pool_Stats{fresh = 2, reused = 1, given_home = 3, freed = 1})
	block_pool_destroy(&pool)
}

@(test)
each_thread_has_its_own_block_identity :: proc(t: ^testing.T) {
	@(static) other: uintptr
	mine := block_thread_identity()
	testing.expect(t, mine != 0)
	testing.expect_value(t, block_thread_identity(), mine)
	worker := thread.create_and_start(proc() { other = block_thread_identity() })
	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, other != 0 && other != mine)
}

// The owner counts its takes and its own gives plainly, and gives from
// another thread apart, atomically: what is out is their difference,
// whichever thread gave a block back.
@(test)
block_pool_out_counts_gives_from_any_thread :: proc(t: ^testing.T) {
	pool: Block_Pool
	testing.expect_value(t, block_pool_init(&pool, {block_bytes = 64, keep = 4, backing = context.allocator}), Allocator_Error.None)
	defer block_pool_destroy(&pool)
	blocks: [3][^]u8
	for &block in blocks {
		taken, error := block_take(&pool)
		testing.expect_value(t, error, nil)
		block = taken
	}
	testing.expect_value(t, block_pool_out(&pool), 3)
	block_give(&pool, blocks[0])
	testing.expect_value(t, block_pool_out(&pool), 2)
	Away :: struct {
		pool:  ^Block_Pool,
		block: [^]u8,
	}
	away := Away{&pool, blocks[1]}
	worker := thread.create_and_start_with_poly_data(&away, proc(away: ^Away) {
		block_give(away.pool, away.block)
	})
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, block_pool_out(&pool), 1)
	testing.expect_value(t, sync.atomic_load(&pool.stats.given_away), 1)
	block_give(&pool, blocks[2])
	testing.expect_value(t, block_pool_out(&pool), 0)
	// A take drains what came back from away.
	again, _ := block_take(&pool)
	testing.expect_value(t, block_pool_out(&pool), 1)
	block_give(&pool, again)
}
