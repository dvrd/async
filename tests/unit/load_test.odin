package async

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

// Each worker's request pool counts its blocks on the gauge, once per block,
// and the gauge returns to zero when the pools go.
@(test)
block_pools_count_their_blocks_on_the_gauge :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	pools: Block_Pools
	assert(block_pools_init(&pools, &gauge, 3, context.allocator, context.allocator) == nil)
	testing.expect_value(t, len(pools.pools), 3)
	// The test thread is no worker.
	testing.expect(t, block_pools_current(&pools) == nil)
	pool := &pools.pools[1]
	testing.expect_value(t, pool.block_bytes, REQUEST_BLOCK_BYTES)
	block, error := budget.block_take(pool)
	assert(error == nil)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(REQUEST_BLOCK_BYTES))
	// Worker 2's pool counts on worker 2's shard.
	testing.expect_value(t, gauge.shards[2].bytes, i64(REQUEST_BLOCK_BYTES))
	budget.block_give(pool, block)
	arena: budget.Arena
	assert(budget.arena_init(&arena, pool) == .None)
	_, allocated := budget.arena_alloc(&arena, 100)
	assert(allocated == nil)
	// The spare block went to the arena: counted once.
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(REQUEST_BLOCK_BYTES))
	budget.arena_destroy(&arena)
	block_pools_destroy(&pools)
	testing.expect_value(t, load_gauge_bytes(&gauge), i64(0))
}
