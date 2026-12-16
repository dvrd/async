package budget

import rt "base:runtime"
import "base:sanitizer"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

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

// A block given back is poisoned past the pool's link word, and a block
// taken, a spare included, is addressable whole: a taker that writes its own
// regions (HTTP/1.1's start buffers) into a spare an arena gave back writes
// into memory it owns. Checked under the address sanitizer; a plain build
// has no poison to see.
@(test)
block_pool_hands_out_addressable_blocks_and_poisons_given_ones :: proc(t: ^testing.T) {
	pool: Block_Pool
	testing.expect_value(t, block_pool_init(&pool, {block_bytes = 256, keep = 2, backing = context.allocator}), Allocator_Error.None)
	defer block_pool_destroy(&pool)
	first, error := block_take(&pool)
	testing.expect_value(t, error, nil)
	// What an arena does with its blocks: poisons what no allocation holds.
	sanitizer.address_poison(first[64:256])
	block_give(&pool, first)
	when .Address in ODIN_SANITIZER_FLAGS {
		testing.expect(t, sanitizer.address_region_is_poisoned(first[size_of(Block_Link):256]) != nil, "poisoned while spare")
	}
	again, _ := block_take(&pool)
	testing.expect(t, again == first, "the spare")
	testing.expect(t, sanitizer.address_region_is_poisoned(again[:256]) == nil, "addressable whole")
	for i in 0 ..< 256 {
		again[i] = u8(i)
	}
	block_give(&pool, again)
}

// Test builds check that a block is given back once: a second give of the
// same block fails at once, before two takers can own it.
@(test)
block_pool_refuses_a_block_given_back_twice :: proc(t: ^testing.T) {
	when !testing.INLINE {
		// The assertion ends the test with the pool undestroyed: its block
		// and its test-build map come from a buffer that leaks nothing.
		buffer: [4096]u8
		arena: mem.Arena
		mem.arena_init(&arena, buffer[:])
		pool: Block_Pool
		testing.expect_value(t, block_pool_init(&pool, {block_bytes = 64, keep = 2, backing = mem.arena_allocator(&arena)}), Allocator_Error.None)
		block, _ := block_take(&pool)
		block_give(&pool, block)
		testing.expect_assert(t, "budget: a block given back twice, or never taken from this pool")
		block_give(&pool, block)
	}
}

// Nor can a block the pool never handed out be given to it.
@(test)
block_pool_refuses_a_block_it_never_handed_out :: proc(t: ^testing.T) {
	when !testing.INLINE {
		pool: Block_Pool
		testing.expect_value(t, block_pool_init(&pool, {block_bytes = 64, keep = 2, backing = context.allocator}), Allocator_Error.None)
		stranger: [128]u8
		testing.expect_assert(t, "budget: a block given back twice, or never taken from this pool")
		block_give(&pool, raw_data(stranger[:]))
	}
}

// Region storage for the fixed-pool tests: count slots of block_bytes, on
// BLOCK_ALIGNMENT.
fixed_region :: proc(count, block_bytes: int) -> []u8 {
	region, error := mem.alloc_bytes(count * block_bytes, BLOCK_ALIGNMENT, rt.heap_allocator())
	assert(error == nil)
	return region
}

fixed_region_free :: proc(region: []u8) {
	// Free slots stay poisoned: the heap takes the storage back whole.
	sanitizer.address_unpoison(region)
	mem.free_bytes(region, rt.heap_allocator())
}

// A fixed pool hands out its region's slots, LIFO, and never calls an
// allocator: an empty one is .Exhausted, counted, and a slot given back is
// taken again first. Its gauge is untouched; destroy frees nothing.
@(test)
a_fixed_pool_hands_out_its_slots_and_is_exhausted_when_empty :: proc(t: ^testing.T) {
	region := fixed_region(3, 4096)
	defer fixed_region_free(region)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 3, nil), Allocator_Error.None)
	testing.expect(t, pool.fixed, "fixed")
	testing.expect_value(t, pool.keep, 3)
	testing.expect_value(t, pool.spares, 3)
	taken: [3][^]u8
	for &block, index in taken {
		got, error := block_take(&pool)
		assert(error == nil)
		testing.expect(t, got == raw_data(region[index * 4096:]), "the slots in order")
		block = got
	}
	none, exhausted := block_take(&pool)
	testing.expect(t, none == nil, "no block")
	testing.expect_value(t, exhausted, Error(Allocator_Error.Exhausted))
	testing.expect_value(t, pool.stats.exhausted, 1)
	testing.expect_value(t, pool.peak, 3)
	testing.expect_value(t, allocator_error(exhausted), mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, !block_pool_ready(&pool, 1), "none ready")
	block_give(&pool, taken[1])
	testing.expect(t, block_pool_ready(&pool, 1), "one ready")
	testing.expect(t, !block_pool_ready(&pool, 2), "not two")
	again, error := block_take(&pool)
	testing.expect_value(t, error, nil)
	testing.expect(t, again == taken[1], "the slot given back first")
	for block in taken do block_give(&pool, block)
	testing.expect_value(t, block_pool_out(&pool), 0)
	testing.expect_value(t, pool.stats.fresh, 0)
	testing.expect_value(t, pool.stats.freed, 0)
	block_pool_destroy(&pool)
	testing.expect(t, pool.spare == nil && !pool.fixed, "zeroed")
}

// Every slot of a region is a whole, aligned block, and keep holds them all:
// a region, block size or keep that does not fit is refused.
@(test)
a_fixed_pool_refuses_a_region_it_cannot_slot :: proc(t: ^testing.T) {
	region := fixed_region(2, 4096)
	defer fixed_region_free(region)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(nil, region, 4096, 2, nil), Allocator_Error.Invalid_Handle)
	testing.expect_value(t, block_pool_init_fixed(&pool, region[:4000], 4096, 1, nil), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_pool_init_fixed(&pool, region[1:4097], 4096, 1, nil), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 100, 2, nil), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 0, 2, nil), Allocator_Error.Invalid_Argument)
	// keep below the slots, or past them with nowhere for the surplus.
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 1, nil), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 3, nil), Allocator_Error.Invalid_Argument)
	overflow: Block_Overflow
	testing.expect_value(t, block_overflow_init(&overflow, region, 2048), Allocator_Error.None)
	// An overflow of another block size.
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 4, &overflow), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_overflow_init(nil, region, 4096), Allocator_Error.Invalid_Handle)
	testing.expect_value(t, block_overflow_init(&overflow, region[:100], 64), Allocator_Error.Invalid_Argument)
}

// A shard whose own slots ran out takes a batch, half its keep, from its
// overflow, and gives its spares past keep back to it in one batch, keeping
// a batch: the overflow serves whichever shard needs it.
@(test)
a_fixed_pool_takes_and_gives_its_overflow_in_batches :: proc(t: ^testing.T) {
	own := fixed_region(4, 64)
	defer fixed_region_free(own)
	shared := fixed_region(10, 64)
	defer fixed_region_free(shared)
	overflow: Block_Overflow
	testing.expect_value(t, block_overflow_init(&overflow, shared, 64), Allocator_Error.None)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, own, 64, 4, &overflow), Allocator_Error.None)
	testing.expect_value(t, pool.batch, 2)
	taken: [5][^]u8
	for &block in taken {
		got, error := block_take(&pool)
		assert(error == nil)
		block = got
	}
	testing.expect_value(t, pool.stats.stolen, 2)
	testing.expect_value(t, overflow.spares, 8)
	testing.expect_value(t, pool.spares, 1)
	// The fourth give passes keep (4): three go back at once, two stay.
	for block in taken[:4] do block_give(&pool, block)
	testing.expect_value(t, pool.spares, 2)
	testing.expect_value(t, overflow.spares, 11)
	testing.expect_value(t, pool.stats.spilled, 3)
	block_give(&pool, taken[4])
	testing.expect_value(t, pool.spares + overflow.spares, 14)
	block_pool_destroy(&pool)
	testing.expect_value(t, block_pool_batch(0), 1)
	testing.expect_value(t, block_pool_batch(1000), BLOCK_STEAL_BATCH)
}

// A fixed pool's free slots are poisoned but for their link, from the start
// and after a give; a taken one is addressable whole.
@(test)
a_fixed_pool_poisons_its_free_slots :: proc(t: ^testing.T) {
	when .Address in ODIN_SANITIZER_FLAGS {
		region := fixed_region(2, 128)
		defer fixed_region_free(region)
		pool: Block_Pool
		testing.expect_value(t, block_pool_init_fixed(&pool, region, 128, 2, nil), Allocator_Error.None)
		testing.expect(t, sanitizer.address_is_poisoned(&region[128 + size_of(Block_Link)]), "a free slot is poisoned")
		testing.expect(t, !sanitizer.address_is_poisoned(&region[128]), "its link is not")
		block, _ := block_take(&pool)
		testing.expect(t, !sanitizer.address_is_poisoned(&block[127]), "a taken slot is addressable")
		block_give(&pool, block)
		testing.expect(t, sanitizer.address_is_poisoned(&block[127]), "given back, poisoned")
		block_pool_destroy(&pool)
	}
}

// What a waiter's wake does in these tests: record its order, and say
// whether its taker could run.
Wake_Log :: struct {
	order: [16]int,
	count: int,
}

Logged_Waiter :: struct {
	waiter: Block_Waiter,
	log:    ^Wake_Log,
	id:     int,
	gone:   bool,
}

logged_waiter :: proc(w: ^Logged_Waiter, log: ^Wake_Log, id: int) {
	w^ = {log = log, id = id}
	w.waiter.user = w
	w.waiter.wake = proc(user: rawptr) -> bool {
		w := cast(^Logged_Waiter)user
		index := sync.atomic_add(&w.log.count, 1)
		w.log.order[index] = w.id
		return !w.gone
	}
}

// Shards over one empty overflow, each caching nothing: their waiters see
// every block come back.
Empty_Shards :: struct {
	overflow: Block_Overflow,
	pools:    [3]Block_Pool,
}

empty_shards :: proc(e: ^Empty_Shards) {
	assert(block_overflow_init(&e.overflow, nil, 64) == .None)
	e.overflow.pools = e.pools[:]
	for &pool in e.pools do assert(block_pool_init_fixed(&pool, nil, 64, 0, &e.overflow) == .None)
}

// Waiters queue by ticket. Each block that comes back wakes the least
// ticket: put into the overflow, given home or given from another thread.
// One woken that finds too few keeps its ticket, so its place, however
// often; one that ended its wait queues behind the others. A wake whose
// taker is gone passes the block to the next. A wait that finds the blocks
// there already does not queue.
@(test)
a_fixed_pools_waiters_are_woken_in_ticket_order :: proc(t: ^testing.T) {
	shared := fixed_region(2, 64)
	defer fixed_region_free(shared)
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	pool := &e.pools[0]
	log: Wake_Log
	waiters: [4]Logged_Waiter
	for &w, index in waiters do logged_waiter(&w, &log, index + 1)
	testing.expect(t, !block_pool_ready(pool, 1), "empty")
	for index in 0 ..< 3 {
		testing.expect(t, block_pool_wait(pool, &waiters[index].waiter, 1), "queued")
	}
	testing.expect(t, block_pool_wait(pool, &waiters[0].waiter, 1), "queued once")
	testing.expect_value(t, pool.waiting, 3)
	testing.expect_value(t, e.overflow.waiting, 3)
	testing.expect_value(t, pool.first_ticket, waiters[0].waiter.ticket)
	link, _ := block_slots_thread(shared, 64)
	second := link.next
	block_overflow_give(&e.overflow, link)
	testing.expect_value(t, log.count, 1)
	testing.expect_value(t, log.order[0], 1)
	// Waiter 1 takes it and waits for another: still ahead of 2 and 3.
	block, error := block_take(pool)
	testing.expect_value(t, error, nil)
	testing.expect(t, block_pool_wait(pool, &waiters[0].waiter, 1), "back in its place")
	testing.expect(t, pool.waiter == &waiters[0].waiter, "first")
	// Waiter 2 ends its wait, then waits anew: behind 3.
	block_pool_wait_end(pool, &waiters[1].waiter)
	testing.expect_value(t, waiters[1].waiter.ticket, u64(0))
	testing.expect(t, block_pool_wait(pool, &waiters[1].waiter, 1), "queued anew")
	testing.expect(t, waiters[1].waiter.ticket > waiters[2].waiter.ticket, "a later ticket")
	// Given home: the pool's own first, waiter 1.
	block_give(pool, block)
	testing.expect_value(t, log.count, 2)
	testing.expect_value(t, log.order[1], 1)
	// The block is in the overflow again (keep 0): a wait finds it, queues not.
	testing.expect(t, !block_pool_wait(pool, &waiters[3].waiter, 1), "blocks there")
	testing.expect(t, !waiters[3].waiter.queued, "not queued")
	// Given from another thread: waiter 3, then 2 by ticket.
	taken, _ := block_take(pool)
	Elsewhere :: struct {
		pool:  ^Block_Pool,
		block: [^]u8,
	}
	elsewhere := Elsewhere{pool, taken}
	giver := thread.create_and_start_with_poly_data(&elsewhere, proc(f: ^Elsewhere) {
		block_give(f.pool, f.block)
	})
	thread.join(giver)
	thread.destroy(giver)
	testing.expect_value(t, log.count, 3)
	testing.expect_value(t, log.order[2], 3)
	// Waiter 2's taker is gone: the block passes to waiter 4. Waiter 1,
	// whose wait ended and began again, queues behind.
	waiters[1].gone = true
	held, _ := block_take(pool)
	block_pool_wait_end(pool, &waiters[0].waiter)
	testing.expect(t, block_pool_wait(pool, &waiters[3].waiter, 1), "queued")
	testing.expect(t, block_pool_wait(pool, &waiters[0].waiter, 1), "queued")
	block_overflow_give(&e.overflow, second)
	testing.expect_value(t, log.count, 5)
	testing.expect_value(t, log.order[3], 2)
	testing.expect_value(t, log.order[4], 4)
	testing.expect_value(t, pool.waiting, 1)
	// Waiter 4 ends its wait without taking: its wake passes on to waiter 1.
	block_pool_wait_end(pool, &waiters[3].waiter)
	testing.expect_value(t, log.count, 6)
	testing.expect_value(t, log.order[5], 1)
	testing.expect_value(t, pool.waiting, 0)
	testing.expect_value(t, e.overflow.waiting, 0)
	testing.expect_value(t, pool.first_ticket, max(u64))
	block_give(pool, held)
	for &w in waiters do block_pool_wait_end(pool, &w.waiter)
	for &p in e.pools do block_pool_destroy(&p)
}

// Blocks that come back go to the longest waiter: while a waiter holds a
// ticket (queued, or woken and not yet ended), a taker without one, such as
// the giver of those blocks taking again, does not have the turn; the woken
// waiter does, and once it ended its wait, anyone does again.
@(test)
a_fixed_pools_taker_without_a_ticket_comes_after_the_waiters :: proc(t: ^testing.T) {
	region := fixed_region(6, 64)
	defer fixed_region_free(region)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 64, 6, nil), Allocator_Error.None)
	log: Wake_Log
	waiter, giver: Logged_Waiter
	logged_waiter(&waiter, &log, 1)
	logged_waiter(&giver, &log, 2)
	testing.expect(t, block_pool_turn(&pool, &giver.waiter), "no waiter: anyone's turn")
	blocks: [6][^]u8
	for &block in blocks {
		taken, error := block_take(&pool)
		testing.expect_value(t, error, nil)
		block = taken
	}
	testing.expect(t, block_pool_wait(&pool, &waiter.waiter, 6), "queued for six")
	testing.expect(t, !block_pool_turn(&pool, &giver.waiter), "a taker without a ticket barged")
	for block in blocks do block_give(&pool, block)
	testing.expect(t, log.count >= 1 && log.order[0] == 1, "the waiter woken")
	testing.expect(t, block_pool_has(&pool, 6), "six at hand")
	testing.expect(t, !block_pool_turn(&pool, &giver.waiter), "the giver took the waiter's blocks")
	testing.expect(t, block_pool_turn(&pool, &waiter.waiter), "the woken waiter's turn")
	block_pool_wait_end(&pool, &waiter.waiter)
	testing.expect(t, block_pool_turn(&pool, &giver.waiter), "no waiter left: anyone's turn")
	block_pool_destroy(&pool)
}

// An ordered wait (block_pool_wait's ordered) takes blocks it finds in
// reach only in its turn: behind an earlier waiter it stays queued, leaves
// them, and wakes that waiter for them; the waiter, once it took them and
// ended its wait, passes the next wake on.
@(test)
an_ordered_wait_leaves_blocks_in_reach_to_the_waiter_ahead :: proc(t: ^testing.T) {
	shared := fixed_region(1, 64)
	defer fixed_region_free(shared)
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	log: Wake_Log
	first, second: Logged_Waiter
	logged_waiter(&first, &log, 1)
	logged_waiter(&second, &log, 2)
	testing.expect(t, block_pool_wait(&e.pools[0], &first.waiter, 1, ordered = true), "queued")
	link, _ := block_slots_thread(shared, 64)
	// Put in without a wake, as a give racing the second's queueing is.
	e.overflow.spare, e.overflow.spares = link, 1
	testing.expect(t, block_pool_wait(&e.pools[1], &second.waiter, 1, ordered = true), "left them")
	testing.expect(t, second.waiter.queued, "still queued")
	testing.expect_value(t, log.count, 1)
	testing.expect_value(t, log.order[0], 1)
	block, error := block_take(&e.pools[0])
	testing.expect_value(t, error, nil)
	block_pool_wait_end(&e.pools[0], &first.waiter)
	block_give(&e.pools[0], block)
	testing.expect_value(t, log.count, 2)
	testing.expect_value(t, log.order[1], 2)
	block_pool_wait_end(&e.pools[1], &second.waiter)
	for &p in e.pools do block_pool_destroy(&p)
}

// A waiter woken for blocks is never in neither list as seen without the
// lock: it is on the woken list, and published, before its taker can run,
// so while its wake runs a later waiter of another shard does not have the
// turn. A gather for several blocks moves none unless the overflow holds
// them all, so none is stranded in a shard the turn then leaves; and when
// the turn is another shard's, what this one gathered is spilled back.
@(test)
a_woken_waiter_keeps_the_turn_from_its_wake_on :: proc(t: ^testing.T) {
	shared := fixed_region(4, 64)
	defer fixed_region_free(shared)
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	Probe :: struct {
		waiter: Block_Waiter,
		shard:  ^Block_Pool,
		later:  ^Block_Waiter,
		barged: bool,
		woken:  bool,
	}
	older, later: Probe
	older.shard, older.later = &e.pools[0], &later.waiter
	older.waiter.user = &older
	older.waiter.wake = proc(user: rawptr) -> bool {
		p := cast(^Probe)user
		// The window: dequeued, its taker about to run.
		p.barged = block_pool_turn(p.shard, p.later)
		p.woken = true
		return true
	}
	later.waiter.user = &later
	later.waiter.wake = proc(user: rawptr) -> bool {
		(cast(^Probe)user).woken = true
		return true
	}
	testing.expect(t, block_pool_wait(&e.pools[1], &older.waiter, 4, ordered = true), "older queued")
	testing.expect(t, block_pool_wait(&e.pools[0], &later.waiter, 4, ordered = true), "later queued")

	// Three of four in the overflow: a gather for four moves none.
	link, count := block_slots_thread(shared, 64)
	testing.expect_value(t, count, 4)
	first := link
	for _ in 0 ..< 2 do link = link.next
	rest := link.next
	link.next = nil
	block_overflow_put(&e.overflow, first, link, 3)
	testing.expect(t, older.woken && !older.barged, "the later waiter had the turn while the older was woken")
	testing.expect(t, !block_pool_has(&e.pools[0], 4), "four at hand")
	testing.expect_value(t, e.pools[0].spares, 0)
	testing.expect_value(t, e.overflow.spares, 3)

	// Gathered into the later waiter's shard anyway (a steal before the
	// turn moved): its ordered look leaves them, spills them back, and
	// wakes the overflow for the older.
	testing.expect_value(t, block_pool_steal(&e.pools[0], 3), 3)
	testing.expect(t, block_pool_wait(&e.pools[0], &later.waiter, 4, ordered = true), "not its turn")
	testing.expect_value(t, e.pools[0].spares, 0)
	testing.expect_value(t, e.overflow.spares, 3)
	block_overflow_put(&e.overflow, rest, rest, 1)
	testing.expect(t, block_pool_turn(&e.pools[1], &older.waiter), "the older's turn")
	testing.expect(t, block_pool_has(&e.pools[1], 4), "the older gathers all four")
	for _ in 0 ..< 4 {
		block, error := block_take(&e.pools[1])
		testing.expect_value(t, error, nil)
		block_give(&e.pools[1], block)
	}
	block_pool_wait_end(&e.pools[1], &older.waiter)
	block_pool_wait_end(&e.pools[0], &later.waiter)
	for &p in e.pools do block_pool_destroy(&p)
}

// Across shards the least ticket goes first, whatever its shard: blocks
// put into the overflow wake waiters in the order they began to wait.
@(test)
a_sharded_pools_waiters_are_woken_across_shards_in_ticket_order :: proc(t: ^testing.T) {
	shared := fixed_region(3, 64)
	defer fixed_region_free(shared)
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	log: Wake_Log
	waiters: [3]Logged_Waiter
	// Shard 2 waits first, then 0, then 1.
	order := [3]int{2, 0, 1}
	for shard, index in order {
		logged_waiter(&waiters[index], &log, shard)
		testing.expect(t, block_pool_wait(&e.pools[shard], &waiters[index].waiter, 1), "queued")
	}
	link, count := block_slots_thread(shared, 64)
	testing.expect_value(t, count, 3)
	for link != nil {
		next := link.next
		block_overflow_give(&e.overflow, link)
		link = next
	}
	testing.expect_value(t, log.count, 3)
	testing.expect_value(t, log.order[0], 2)
	testing.expect_value(t, log.order[1], 0)
	testing.expect_value(t, log.order[2], 1)
	// Each woken waiter takes what it needs and leaves the rest.
	for &pool in e.pools {
		testing.expect(t, block_pool_ready(&pool, 1), "a block each")
		testing.expect_value(t, pool.spares, 1)
	}
	for &pool in e.pools {
		block, _ := block_take(&pool)
		block_give(&pool, block)
	}
	for shard, index in order do block_pool_wait_end(&e.pools[shard], &waiters[index].waiter)
	for &pool in e.pools do block_pool_destroy(&pool)
}

// While a waiter of another shard queues, a shard short of blocks steals
// only what it lacks, leaving the rest for that waiter; with none waiting
// elsewhere it steals a batch.
@(test)
a_fixed_pool_steals_only_its_shortfall_while_others_wait :: proc(t: ^testing.T) {
	shared := fixed_region(3, 64)
	defer fixed_region_free(shared)
	overflow: Block_Overflow
	assert(block_overflow_init(&overflow, nil, 64) == .None)
	pools: [2]Block_Pool
	overflow.pools = pools[:]
	assert(block_pool_init_fixed(&pools[0], nil, 64, 8, &overflow) == .None)
	assert(block_pool_init_fixed(&pools[1], nil, 64, 8, &overflow) == .None)
	testing.expect_value(t, pools[0].batch, 4)
	log: Wake_Log
	waiters: [5]Logged_Waiter
	for &w, index in waiters {
		logged_waiter(&w, &log, index)
		testing.expect(t, block_pool_wait(&pools[1], &w.waiter, 1), "queued")
	}
	// Three blocks wake three of shard 1's five waiters; two still queue.
	link, _ := block_slots_thread(shared, 64)
	last := link.next.next
	block_overflow_put(&overflow, link, last, 3)
	testing.expect_value(t, overflow.waiting, 2)
	testing.expect(t, block_pool_ready(&pools[0], 1), "one block")
	testing.expect_value(t, pools[0].stats.stolen, 1)
	testing.expect_value(t, overflow.spares, 2)
	for &w in waiters do block_pool_wait_end(&pools[1], &w.waiter)
	testing.expect(t, block_pool_ready(&pools[0], 2), "a second")
	testing.expect_value(t, pools[0].stats.stolen, 3)
	for _ in 0 ..< 3 {
		block, _ := block_take(&pools[0])
		block_give(&pools[0], block)
	}
	for &pool in pools do block_pool_destroy(&pool)
}

// Two workers' shards of one sharded pool. One that takes past its cache
// steals the overflow empty; once it gives its blocks back, it caches at
// most its keep and the rest goes back in batches, where the other worker
// steals it: every block past the first worker's cache is within the
// second's reach.
@(test)
a_sharded_pools_workers_lend_through_the_overflow :: proc(t: ^testing.T) {
	COUNT :: 100
	region := fixed_region(COUNT, 64)
	defer fixed_region_free(region)
	pools: [2]Block_Pool
	sharded: Sharded_Pool
	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:]), Allocator_Error.None)
	share := sharded_pool_keep(COUNT, 2)
	testing.expect_value(t, pools[0].spares, share)
	testing.expect_value(t, pools[0].keep, share)
	testing.expect_value(t, sharded.overflow.spares, COUNT - 2 * share)
	Worker :: struct {
		pool:  ^Block_Pool,
		taken: [COUNT][^]u8,
		count: int,
		// Give every block back once taken, on the same thread (home), or
		// only give what was taken before (from a thread not the owner).
		give_after, give_only: bool,
	}
	run :: proc(worker: ^Worker) {
		runner := thread.create_and_start_with_poly_data(worker, proc(w: ^Worker) {
			if !w.give_only {
				for {
					block, error := block_take(w.pool)
					if error != nil do break
					w.taken[w.count] = block
					w.count += 1
				}
			}
			if w.give_after || w.give_only {
				for block in w.taken[:w.count] do block_give(w.pool, block)
			}
		})
		thread.join(runner)
		thread.destroy(runner)
	}
	a := new(Worker, rt.heap_allocator())
	defer free(a, rt.heap_allocator())
	b := new(Worker, rt.heap_allocator())
	defer free(b, rt.heap_allocator())
	a.pool, b.pool = &pools[0], &pools[1]
	a.give_after = true
	run(a)
	testing.expect_value(t, a.count, COUNT - share)
	kept := pools[0].spares
	testing.expectf(t, kept <= share, "A caches at most its share: %d", kept)
	testing.expect_value(t, sharded.overflow.spares, COUNT - share - kept)
	testing.expect(t, pools[0].stats.spilled > 0, "spilled")
	run(b)
	testing.expect_value(t, b.count, COUNT - kept)
	testing.expect(t, b.count >= COUNT - share, "B reaches every block past A's share")
	view := sharded_pool_view(&sharded, "lent")
	testing.expect_value(t, view.count, COUNT)
	testing.expect_value(t, view.used, COUNT - kept)
	b.give_only = true
	run(b)
	testing.expect_value(t, sharded_pool_view(&sharded, "lent").used, 0)
	sharded_pool_destroy(&sharded)
}

// The race test. Owners take, from their own shard of one sharded pool, a
// few blocks at a time; when short they wait (a semaphore their wake
// posts), and some give up their wait early. They give half of what they
// hold back home and hand the rest to giver threads, which give it from
// another thread. Many rounds. A waiter that times out while its shard can
// reach the blocks it needs (its returned stack, the overflow) would be a
// lost wake. Each round starts with both ways to lose one, whatever the
// timing (givers that keep up with the owners leave every shard stocked,
// and no later step need wait): every block out and every owner queued
// before its blocks are given back, then every block out and given back
// between the owners' looks and their queueing. At the end every block is
// accounted for: none out, none waiting, spares + overflow = the slots.
@(test)
a_sharded_pool_survives_owners_givers_and_waiters_racing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	for round in 0 ..< BLOCK_STRESS_ROUNDS {
		if !block_stress_round(t, round) do return
	}
}

BLOCK_STRESS_ROUNDS :: 16
BLOCK_STRESS_OWNERS :: 4
BLOCK_STRESS_GIVERS :: 2
BLOCK_STRESS_SLOTS :: 64
BLOCK_STRESS_STEPS :: 20000
BLOCK_STRESS_HELD :: 4

Stress :: struct {
	sharded:  Sharded_Pool,
	pools:    [BLOCK_STRESS_OWNERS]Block_Pool,
	handoff:  [dynamic]Stress_Block,
	mu:       sync.Mutex,
	start:    sync.Barrier,
	owners:   int,
	pending:  int,
	lost:     int,
	leaves:   int,
	waits:    int,
}

Stress_Block :: struct {
	pool:  ^Block_Pool,
	block: [^]u8,
}

Stress_Owner :: struct {
	stress: ^Stress,
	pool:   ^Block_Pool,
	waiter: Block_Waiter,
	woken:  sync.Sema,
	seed:   u64,
}

block_stress_round :: proc(t: ^testing.T, round: int) -> bool {
	region := fixed_region(BLOCK_STRESS_SLOTS, 64)
	defer fixed_region_free(region)
	stress := new(Stress, rt.heap_allocator())
	defer free(stress, rt.heap_allocator())
	stress.handoff = make([dynamic]Stress_Block, rt.heap_allocator())
	defer delete(stress.handoff)
	assert(sharded_pool_init(&stress.sharded, region, 64, stress.pools[:]) == .None)
	stress.owners = BLOCK_STRESS_OWNERS
	sync.barrier_init(&stress.start, BLOCK_STRESS_OWNERS)
	owners: [BLOCK_STRESS_OWNERS]Stress_Owner
	threads: [BLOCK_STRESS_OWNERS + BLOCK_STRESS_GIVERS]^thread.Thread
	for &owner, index in owners {
		owner = {stress = stress, pool = &stress.pools[index], seed = u64(round * 31 + index + 1)}
		owner.waiter.user = &owner
		owner.waiter.wake = proc(user: rawptr) -> bool {
			sync.sema_post(&(cast(^Stress_Owner)user).woken)
			return true
		}
		threads[index] = thread.create_and_start_with_poly_data(&owner, block_stress_owner)
	}
	for index in 0 ..< BLOCK_STRESS_GIVERS {
		threads[BLOCK_STRESS_OWNERS + index] = thread.create_and_start_with_poly_data(stress, block_stress_giver)
	}
	for runner in threads {
		thread.join(runner)
		thread.destroy(runner)
	}
	testing.expectf(t, stress.lost == 0, "round %d: %d waiters were not woken for blocks in reach", round, stress.lost)
	// Draining spills a shard's surplus into the overflow: drain all, then
	// count.
	for &pool in stress.pools {
		testing.expectf(t, pool.waiting == 0, "round %d: a waiter left queued", round)
		testing.expectf(t, block_pool_out(&pool) == 0, "round %d: blocks out", round)
		block_pool_drain(&pool)
	}
	free_blocks := stress.sharded.overflow.spares
	for &pool in stress.pools do free_blocks += pool.spares
	testing.expectf(t, stress.sharded.overflow.waiting == 0, "round %d: waiting across shards", round)
	testing.expectf(t, free_blocks == BLOCK_STRESS_SLOTS, "round %d: %d of %d blocks", round, free_blocks, BLOCK_STRESS_SLOTS)
	testing.expectf(t, stress.waits >= BLOCK_STRESS_OWNERS, "round %d: %d waits", round, stress.waits)
	sharded_pool_destroy(&stress.sharded)
	return free_blocks == BLOCK_STRESS_SLOTS && stress.lost == 0
}

// A small deterministic generator per owner.
block_stress_next :: proc(seed: ^u64) -> u64 {
	seed^ = seed^ * 6364136223846793005 + 1442695040888963407
	return seed^ >> 33
}

block_stress_owner :: proc(owner: ^Stress_Owner) {
	stress := owner.stress
	block_stress_start(owner, queue_first = true)
	block_stress_start(owner, queue_first = false)
	held: [BLOCK_STRESS_HELD][^]u8
	for step in 0 ..< BLOCK_STRESS_STEPS {
		need := int(block_stress_next(&owner.seed) % BLOCK_STRESS_HELD) + 1
		if !block_stress_take(owner, need) do continue
		for index in 0 ..< need {
			block, error := block_take(owner.pool)
			assert(error == nil)
			held[index] = block
		}
		if step % 7 == 0 do thread.yield()
		for index in 0 ..< need {
			if index % 2 == 0 {
				block_give(owner.pool, held[index])
				continue
			}
			block_stress_hand_off(stress, owner.pool, held[index:][:1])
		}
	}
	sync.atomic_sub(&stress.owners, 1)
}

// Every owner takes every block its shard reaches, so that once all have,
// every block is out and nothing is there to find. queue_first: each owner
// queues, then hands all it took to the givers, whose gives must wake it.
// Otherwise each hands them off and, once every block is given back,
// queues: its look once queued must find its own, or it would sleep
// through them. No owner goes on until every owner is done, so none gives
// a block that hides another's lost wake.
block_stress_start :: proc(owner: ^Stress_Owner, queue_first: bool) {
	stress := owner.stress
	taken: [BLOCK_STRESS_SLOTS][^]u8
	count := 0
	for {
		block, error := block_take(owner.pool)
		if error != nil do break
		taken[count] = block
		count += 1
	}
	sync.barrier_wait(&stress.start)
	if queue_first {
		queued := block_pool_wait(owner.pool, &owner.waiter, 1)
		assert(queued, "a block was there while every block was out")
		sync.atomic_add(&stress.waits, 1)
		sync.barrier_wait(&stress.start)
		block_stress_hand_off(stress, owner.pool, taken[:count])
		block_stress_sleep(owner, 1)
	} else {
		block_stress_hand_off(stress, owner.pool, taken[:count])
		sync.barrier_wait(&stress.start)
		for sync.atomic_load(&stress.pending) > 0 do thread.yield()
		if block_pool_wait(owner.pool, &owner.waiter, 1) {
			sync.atomic_add(&stress.lost, 1)
		}
	}
	block_pool_wait_end(owner.pool, &owner.waiter)
	sync.barrier_wait(&stress.start)
}

// Blocks to the givers, which give them back from their own thread.
block_stress_hand_off :: proc(stress: ^Stress, pool: ^Block_Pool, blocks: [][^]u8) {
	sync.atomic_add(&stress.pending, len(blocks))
	sync.mutex_lock(&stress.mu)
	for block in blocks do append(&stress.handoff, Stress_Block{pool, block})
	sync.mutex_unlock(&stress.mu)
}

// need blocks ready, waiting for them as a taker does; false when the owner
// gave up its wait (on purpose, now and then, to leave a queue midway).
block_stress_take :: proc(owner: ^Stress_Owner, need: int) -> bool {
	stress := owner.stress
	defer {
		block_pool_wait_end(owner.pool, &owner.waiter)
		// A wake that came after the blocks were found is spent: take it
		// back so the next wait starts clean.
		for sync.sema_wait_with_timeout(&owner.woken, 0) {}
	}
	for attempt := 0; ; attempt += 1 {
		if block_pool_ready(owner.pool, need) do return true
		if !block_pool_wait(owner.pool, &owner.waiter, need) do continue
		sync.atomic_add(&stress.waits, 1)
		if block_stress_next(&owner.seed) % 8 == 0 {
			sync.atomic_add(&stress.leaves, 1)
			return false
		}
		block_stress_sleep(owner, need)
	}
}

// Sleeps on a queued wait for need blocks. Not woken: a lost wake if the
// blocks are within reach now and no wake comes for them within a while;
// the waiter then leaves the queue, its ticket kept.
block_stress_sleep :: proc(owner: ^Stress_Owner, need: int) {
	stress := owner.stress
	if sync.sema_wait_with_timeout(&owner.woken, 2 * time.Second) do return
	reachable := sync.atomic_load(&owner.pool.returned) != nil
	reachable ||= sync.atomic_load(&stress.sharded.overflow.spares) >= need
	if reachable && !sync.sema_wait_with_timeout(&owner.woken, time.Second) {
		sync.atomic_add(&stress.lost, 1)
	}
	_ = block_pool_unwait(owner.pool, &owner.waiter)
	// A wake may have landed meanwhile; take it back so the next wait
	// starts clean.
	for sync.sema_wait_with_timeout(&owner.woken, 0) {}
}

block_stress_giver :: proc(stress: ^Stress) {
	for {
		item: Stress_Block
		found := false
		sync.mutex_lock(&stress.mu)
		if len(stress.handoff) > 0 {
			item = pop(&stress.handoff)
			found = true
		}
		sync.mutex_unlock(&stress.mu)
		if found {
			block_give(item.pool, item.block)
			sync.atomic_sub(&stress.pending, 1)
			continue
		}
		if sync.atomic_load(&stress.owners) == 0 {
			sync.mutex_lock(&stress.mu)
			empty := len(stress.handoff) == 0
			sync.mutex_unlock(&stress.mu)
			if empty do return
		}
		thread.yield()
	}
}

// The lost-wakeup race itself: a pool of one block, which a thread not the
// owner gives back while the owner, just short of it, looks for it and
// queues to wait. Each iteration places the give at one of the three points
// of that path, in turn: before the owner's look, which finds the block;
// between the look and the queueing, where the owner's look once queued
// must find it, since the give saw no waiter to wake; and after the
// queueing, where the give must wake the waiter. Every wait is bounded: a
// block that is not found or a waiter not woken fails at once.
@(test)
a_fixed_pools_waiter_never_misses_a_block_given_meanwhile :: proc(t: ^testing.T) {
	Race :: struct {
		pool:   Block_Pool,
		waiter: Block_Waiter,
		woken:  sync.Sema,
		go_:    sync.Sema,
		given:  sync.Sema,
		block:  [^]u8,
		done:   bool,
	}
	Give_At :: enum {
		Before_Look,
		Before_Queueing,
		After_Queueing,
	}
	region := fixed_region(1, 64)
	defer fixed_region_free(region)
	race := new(Race, rt.heap_allocator())
	defer free(race, rt.heap_allocator())
	assert(block_pool_init_fixed(&race.pool, region, 64, 1, nil) == .None)
	race.waiter.user = race
	race.waiter.wake = proc(user: rawptr) -> bool {
		sync.sema_post(&(cast(^Race)user).woken)
		return true
	}
	giver := thread.create_and_start_with_poly_data(race, proc(r: ^Race) {
		for sync.sema_wait_with_timeout(&r.go_, BLOCK_RACE_TIMEOUT) {
			if sync.atomic_load(&r.done) do return
			block_give(&r.pool, r.block)
			sync.sema_post(&r.given)
		}
	})
	// The giver gives the block from its thread; true once it has.
	give :: proc(r: ^Race) -> bool {
		sync.sema_post(&r.go_)
		return sync.sema_wait_with_timeout(&r.given, BLOCK_RACE_TIMEOUT)
	}
	for iteration in 0 ..< BLOCK_RACE_ITERATIONS {
		at := Give_At(iteration % len(Give_At))
		block, error := block_take(&race.pool)
		assert(error == nil)
		race.block = block
		if at == .Before_Look {
			if !testing.expectf(t, give(race), "%v: the giver did not give", at) do break
		}
		found := block_pool_ready(&race.pool, 1)
		if !testing.expectf(t, found == (at == .Before_Look), "%v: found %v", at, found) do break
		if at == .Before_Queueing {
			if !testing.expectf(t, give(race), "%v: the giver did not give", at) do break
		}
		if at == .Before_Queueing {
			queued := block_pool_wait(&race.pool, &race.waiter, 1)
			message := "%v: queued, though the block given meanwhile is back: its wake is lost"
			if !testing.expectf(t, !queued, message, at) do break
		}
		if at == .After_Queueing {
			queued := block_pool_wait(&race.pool, &race.waiter, 1)
			if !testing.expectf(t, queued, "%v: not queued while the block is out", at) do break
		}
		if at == .After_Queueing {
			if !testing.expectf(t, give(race), "%v: the giver did not give", at) do break
			woken := sync.sema_wait_with_timeout(&race.woken, BLOCK_RACE_TIMEOUT)
			if !testing.expectf(t, woken, "%v: the give did not wake the waiter", at) do break
		}
		block_pool_wait_end(&race.pool, &race.waiter)
		if !testing.expectf(t, block_pool_ready(&race.pool, 1), "%v: block lost", at) do break
	}
	_ = block_pool_unwait(&race.pool, &race.waiter)
	block_pool_wait_end(&race.pool, &race.waiter)
	sync.atomic_store(&race.done, true)
	sync.sema_post(&race.go_)
	thread.join(giver)
	thread.destroy(giver)
	block_pool_destroy(&race.pool)
}

BLOCK_RACE_ITERATIONS :: 3000
BLOCK_RACE_TIMEOUT :: time.Second

// A waiter that ends its wait while a block put into the overflow wakes it:
// the put dequeues it and wakes it, and its wait_end must see that, under
// the same lock, and pass the wake to the next waiter. Two waiters share a
// shard; a barrier releases the main thread's wait_end of the first and a
// second thread's put of one block at once. Afterwards the second waiter is
// either woken or the first's end came first and the put woke the second:
// never left queued, unwoken, with the block in the overflow.
@(test)
a_waiter_ending_its_wait_as_it_is_woken_passes_the_wake_on :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	End_Race :: struct {
		e:       Empty_Shards,
		waiters: [2]Block_Waiter,
		wakes:   [2]int,
		link:    ^Block_Link,
		start:   sync.Barrier,
		finish:  sync.Barrier,
		done:    bool,
	}
	slot := fixed_region(1, 64)
	defer fixed_region_free(slot)
	r := new(End_Race, rt.heap_allocator())
	defer free(r, rt.heap_allocator())
	empty_shards(&r.e)
	pool := &r.e.pools[0]
	sync.barrier_init(&r.start, 2)
	sync.barrier_init(&r.finish, 2)
	for &w, index in r.waiters {
		w.user = &r.wakes[index]
		w.wake = proc(user: rawptr) -> bool {
			sync.atomic_add(cast(^int)user, 1)
			return true
		}
	}
	r.link, _ = block_slots_thread(slot, 64)
	giver := thread.create_and_start_with_poly_data(r, proc(r: ^End_Race) {
		for {
			sync.barrier_wait(&r.start)
			if sync.atomic_load(&r.done) do return
			block_overflow_give(&r.e.overflow, r.link)
			sync.barrier_wait(&r.finish)
		}
	})
	lost := 0
	for _ in 0 ..< BLOCK_END_RACE_ITERATIONS {
		r.wakes = {}
		assert(block_pool_wait(pool, &r.waiters[0], 1))
		assert(block_pool_wait(pool, &r.waiters[1], 1))
		sync.barrier_wait(&r.start)
		block_pool_wait_end(pool, &r.waiters[0])
		sync.barrier_wait(&r.finish)
		stranded := r.waiters[1].queued && sync.atomic_load(&r.wakes[1]) == 0
		if stranded && r.e.overflow.spares > 0 do lost += 1
		// Back to empty: the second waiter's wait ends, the block leaves the
		// overflow for the next round.
		block_pool_wait_end(pool, &r.waiters[1])
		sync.mutex_lock(&r.e.overflow.mu)
		r.e.overflow.spare = nil
		sync.atomic_store(&r.e.overflow.spares, 0)
		sync.mutex_unlock(&r.e.overflow.mu)
	}
	sync.atomic_store(&r.done, true)
	sync.barrier_wait(&r.start)
	thread.join(giver)
	thread.destroy(giver)
	testing.expectf(t, lost == 0, "%d wakes were lost to a waiter ending its wait", lost)
	for &p in r.e.pools do block_pool_destroy(&p)
}

BLOCK_END_RACE_ITERATIONS :: 300_000

// Skewed load: one hot worker of eight takes all it can while the others sit
// idle. It reaches the whole pool but the idle workers' caches
// (sharded_pool_keep each): no more of the pool is stranded on them.
@(test)
a_hot_worker_reaches_all_but_the_idle_workers_caches :: proc(t: ^testing.T) {
	WORKERS :: 8
	for count in ([]int{1000, 100, 30}) {
		region := fixed_region(count, 64)
		defer fixed_region_free(region)
		pools: [WORKERS]Block_Pool
		sharded: Sharded_Pool
		testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:]), Allocator_Error.None)
		keep := sharded_pool_keep(count, WORKERS)
		testing.expect_value(t, pools[0].keep, keep)
		testing.expect(t, keep <= 2 * BLOCK_STEAL_BATCH, "a bounded cache")
		taken := make([dynamic][^]u8, rt.heap_allocator())
		defer delete(taken)
		for {
			block, error := block_take(&pools[0])
			if error != nil do break
			append(&taken, block)
		}
		testing.expectf(t, len(taken) == count - (WORKERS - 1) * keep, "%d slots: the hot worker took %d", count, len(taken))
		testing.expect(t, len(taken) >= count - WORKERS * keep, "all but the caches")
		for block in taken do block_give(&pools[0], block)
		sharded_pool_destroy(&sharded)
	}
	testing.expect_value(t, sharded_pool_keep(1000, 8), 2 * BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded_pool_keep(30, 8), 2)
}
