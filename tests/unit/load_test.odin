package async

import "base:sanitizer"
import "core:mem"
import "core:sync"
import "core:testing"
import "budget"
import http2 "http/v2"
import rt "runtime"

// The gauge counts the requested size, and free returns the backing block,
// header included. A resize moves the count by the difference.
@(test)
load_gauge_follows_alloc_free_and_resize :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = mem.tracking_allocator(&track),
	}
	allocator := load_allocator(&source)
	features := mem.query_features(allocator)
	testing.expect(t, .Free in features && .Resize in features && .Query_Info in features, "free, resize and query")

	block := make([]u8, 64, allocator)
	testing.expect(t, len(block) == 64, "64 bytes")
	// Aligned past the header's own alignment, so the padding is real and the
	// gauge still counts 100, not the padding.
	aligned, err := mem.alloc(100, 64, allocator)
	testing.expect(t, err == nil && uintptr(aligned) % 64 == 0, "an aligned allocation")
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(164))

	grown, resize_err := mem.resize(aligned, 100, 40, 64, allocator)
	testing.expect(t, resize_err == nil, "resize")
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(104))
	mem.free(grown, allocator)
	delete(block, allocator)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
	testing.expect_value(t, track.current_memory_allocated, i64(0))

	nothing, nothing_err := mem.alloc(0, 8, allocator)
	testing.expect(t, nothing_err == nil && nothing == nil, "a zero allocation")
	testing.expect(t, load_free(nil) == nil, "freeing nothing")
}

// The HTTP/2 engine accepts the wrapper: it advertises Free and it is not an arena.
@(test)
load_allocator_is_accepted_by_http2_resources :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = context.allocator,
	}
	owner: http2.Resources
	testing.expect_value(t, http2.resources_init(&owner, {}, load_allocator(&source)), nil)
	http2.resources_destroy(&owner)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
}

// Each worker counts on a shard of its own, and the gauge is their sum: a
// block freed on another worker than its allocation's leaves one shard high
// and the other low, the sum exact.
@(test)
load_gauge_counts_each_worker_on_its_shard :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	saved := rt._worker_number
	defer rt._worker_number = saved

	rt._worker_number = 3
	load_gauge_add(&gauge, 100)
	rt._worker_number = 5
	load_gauge_add(&gauge, -60)
	testing.expect_value(t, gauge.shards[3].bytes, i64(100))
	testing.expect_value(t, gauge.shards[5].bytes, i64(-60))
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(40))
	// Past the shards, the workers share them.
	rt._worker_number = LOAD_GAUGE_SHARDS + 3
	load_gauge_add(&gauge, -40)
	testing.expect_value(t, gauge.shards[3].bytes, i64(60))
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
}

// A read that meets a block freed on another worker before its allocation's
// shard was read sums below zero for that moment: the gauge reads zero.
@(test)
load_gauge_never_reads_below_zero :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	gauge.shards[0].bytes = -64
	gauge.shards[1].bytes = 16
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
	gauge.shards[2].bytes = 100
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(52))
}

// A zeroed allocation is zero even where an earlier block of the backing,
// freed dirty, is handed out again: the backing's .Alloc zeroes it. So is
// the part a zeroed resize adds.
@(test)
load_allocator_zeroes_a_reused_block :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = context.allocator,
	}
	allocator := load_allocator(&source)

	for _ in 0 ..< 8 {
		dirty, error := mem.alloc_bytes_non_zeroed(300, 16, allocator)
		assert(error == nil)
		mem.set(raw_data(dirty), 0xab, len(dirty))
		mem.free_bytes(dirty, allocator)
		clean, again := mem.alloc_bytes(300, 16, allocator)
		assert(again == nil)

		for v in clean {
			if v != 0 {
				testing.expect(t, false, "a zeroed block holds a stale byte")
				break
			}
		}

		mem.free_bytes(clean, allocator)
	}

	// A zeroed resize that grows keeps the old bytes and zeroes the new ones.
	dirty, error := mem.alloc_bytes_non_zeroed(64, 16, allocator)
	assert(error == nil)
	mem.set(raw_data(dirty), 0xab, len(dirty))
	grown, again := mem.resize_bytes(dirty, 600, 16, allocator)
	assert(again == nil)

	for v, i in grown {
		if v != (0xab if i < 64 else 0) {
			testing.expectf(t, false, "a grown block holds %x at %d", v, i)
			break
		}
	}

	mem.free_bytes(grown, allocator)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
}

// The request pools are fixed pools over the region: the gauge counts the
// region's bytes from init to destroy, once, whatever is taken, and an arena
// that charges no scope takes nothing off it. Each worker's pool has its own
// blocks and its large pool beside it, and takes from the overflow once its
// own run out, then is .Exhausted.
@(test)
block_pools_count_their_region_on_the_gauge :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pools: Block_Pools
	// 3 workers: 4 shares of 2 blocks, 4 large slots of 2 blocks each, and
	// 4 buffer slots.
	blocks_bytes, large_bytes := 8 * REQUEST_BLOCK_BYTES, 4 * 2 * REQUEST_BLOCK_BYTES
	buffer := h1_buffer_bytes(H1_DEFAULT_HEAD_BYTES)
	buffers_bytes := 4 * buffer
	region, allocated := mem.alloc_bytes(blocks_bytes + large_bytes + buffers_bytes, budget.BLOCK_ALIGNMENT)
	assert(allocated == nil)
	defer {
		// The pools poison their free slots: the allocator gets it back whole.
		sanitizer.address_unpoison(region)
		mem.free_bytes(region)
	}
	regions := Block_Pools_Regions {
		blocks        = region[:blocks_bytes],
		large         = region[blocks_bytes:][:large_bytes],
		buffers       = region[blocks_bytes + large_bytes:],
		request_bytes = 2 * REQUEST_BLOCK_BYTES,
		buffer_bytes  = buffer,
	}
	initialized := block_pools_init(&pools, &gauge, 3, regions, context.allocator)
	assert(initialized == nil)
	testing.expect_value(t, pools.buffers.count, 4)
	testing.expect_value(t, pools.buffers.pools[2].block_bytes, buffer)
	testing.expect(t, block_pools_buffers(&pools) == nil, "no worker, no buffer pool")
	testing.expect_value(t, len(pools.blocks.pools), 3)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(len(region)))
	// The test thread is no worker.
	testing.expect(t, block_pools_current(&pools) == nil)
	pool := &pools.blocks.pools[1]
	testing.expect(t, pool.fixed, "a fixed pool")
	testing.expect(t, pool.large == &pools.large.pools[1], "the worker's large pool beside it")
	testing.expect_value(t, pool.spares, 2)
	testing.expect_value(t, pool.keep, 2)
	testing.expect_value(t, pools.large.pools[1].block_bytes, 2 * REQUEST_BLOCK_BYTES)
	// Its own 2, then the overflow's 2, then none.
	taken: [4][^]u8
	for &block in taken {
		got, error := budget.block_take(pool)
		assert(error == nil)
		block = got
	}
	_, exhausted := budget.block_take(pool)
	testing.expect_value(t, exhausted, budget.Error(budget.Allocator_Error.Exhausted))
	testing.expect_value(t, pool.stats.stolen, 2)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(len(region)))
	for block in taken do budget.block_give(pool, block)
	// Past its share (2) the surplus went back to the overflow, a batch kept.
	testing.expect_value(t, pool.spares + pools.blocks.overflow.spares, 4)
	testing.expect(t, pool.spares <= 2, "at most its share cached")
	arena: budget.Arena
	assert(budget.arena_init(&arena, pool, {}, 2 * REQUEST_BLOCK_BYTES) == .None)
	_, small := budget.arena_alloc(&arena, 100)
	assert(small == nil)
	// A block too large for one request block takes a large slot.
	_, big := budget.arena_alloc(&arena, REQUEST_BLOCK_BYTES)
	testing.expect_value(t, big, budget.Error(budget.Scope_Error.Limit_Exceeded))
	budget.arena_clear(&arena)
	_, big = budget.arena_alloc(&arena, REQUEST_BLOCK_BYTES)
	assert(big == nil)
	testing.expect_value(t, budget.block_pool_out(&pools.large.pools[1]), 1)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(len(region)))
	budget.arena_destroy(&arena)
	block_pools_destroy(&pools)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
}
