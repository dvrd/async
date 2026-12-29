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
a_pool_made_for_one_owner_is_released_with_its_blocks :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	config := Block_Pool_Config {
		block_bytes = 4096,
		keep        = 1,
		backing     = mem.tracking_allocator(&track),
	}
	pool, error := block_pool_create(config, config.backing)
	assert(error == .None)
	block, taken := block_take(pool)
	assert(taken == nil)
	block_give(pool, block)
	testing.expect_value(t, pool.spares, 1)
	testing.expect(t, track.current_memory_allocated > 4096, "the pool and the block it keeps")
	block_pool_release(&pool, config.backing)
	testing.expect(t, pool == nil, "the owner holds no pool")
	testing.expect_value(t, track.current_memory_allocated, i64(0))
	block_pool_release(&pool, config.backing)
	testing.expect_value(t, len(track.bad_free_array), 0)
	config.block_bytes = 100
	pool, error = block_pool_create(config, config.backing)
	testing.expect_value(t, error, Allocator_Error.Invalid_Argument)
	testing.expect(t, pool == nil, "no pool of blocks it cannot align")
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
a_serialized_pool_serves_whichever_thread_has_its_turn :: proc(t: ^testing.T) {
	Turn :: struct {
		pool: ^Block_Pool,
		held: [^]u8,
	}
	gauge: i64
	pool: Block_Pool
	config := Block_Pool_Config {
		block_bytes = 256,
		gauge       = &gauge,
		serialized  = true,
	}
	assert(block_pool_init(&pool, config) == .None)
	first, error := block_take(&pool)
	testing.expect_value(t, error, nil)
	turn := Turn{&pool, first}
	worker := thread.create_and_start_with_poly_data(&turn, proc(turn: ^Turn) {
		block_give(turn.pool, turn.held)
		taken, failed := block_take(turn.pool)
		assert(failed == nil)
		turn.held = taken
	})
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, block_pool_out(&pool), 1)
	testing.expect_value(t, gauge, i64(256))
	block_give(&pool, turn.held)
	testing.expect_value(t, pool.stats, Block_Pool_Stats{fresh = 2, given_home = 2, freed = 2})
	testing.expect_value(t, block_pool_out(&pool), 0)
	testing.expect_value(t, gauge, i64(0))
	block_pool_destroy(&pool)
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
	again, _ := block_take(&pool)
	testing.expect_value(t, block_pool_out(&pool), 1)
	block_give(&pool, again)
}

@(test)
block_pool_hands_out_addressable_blocks_and_poisons_given_ones :: proc(t: ^testing.T) {
	pool: Block_Pool
	testing.expect_value(t, block_pool_init(&pool, {block_bytes = 256, keep = 2, backing = context.allocator}), Allocator_Error.None)
	defer block_pool_destroy(&pool)
	first, error := block_take(&pool)
	testing.expect_value(t, error, nil)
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

@(test)
block_pool_refuses_a_block_given_back_twice :: proc(t: ^testing.T) {
	when !testing.INLINE {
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

fixed_region :: proc(count, block_bytes: int) -> []u8 {
	region, error := mem.alloc_bytes(count * block_bytes, BLOCK_ALIGNMENT, rt.heap_allocator())
	assert(error == nil)
	return region
}

fixed_region_free :: proc(region: []u8) {
	sanitizer.address_unpoison(region)
	mem.free_bytes(region, rt.heap_allocator())
}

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
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 1, nil), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 3, nil), Allocator_Error.Invalid_Argument)
	overflow: Block_Overflow
	testing.expect_value(t, block_overflow_init(&overflow, region, 2048), Allocator_Error.None)
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 4096, 4, &overflow), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, block_overflow_init(nil, region, 4096), Allocator_Error.Invalid_Handle)
	testing.expect_value(t, block_overflow_init(&overflow, region[:100], 64), Allocator_Error.Invalid_Argument)
}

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

Empty_Shards :: struct {
	overflow: Block_Overflow,
	pools:    [3]Block_Pool,
}

empty_shards :: proc(e: ^Empty_Shards) {
	assert(block_overflow_init(&e.overflow, nil, 64) == .None)
	e.overflow.pools = e.pools[:]
	for &pool in e.pools do assert(block_pool_init_fixed(&pool, nil, 64, 0, &e.overflow) == .None)
}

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
	block, error := block_take(pool)
	testing.expect_value(t, error, nil)
	testing.expect(t, block_pool_wait(pool, &waiters[0].waiter, 1), "back in its place")
	testing.expect(t, pool.waiter == &waiters[0].waiter, "first")
	block_pool_wait_end(pool, &waiters[1].waiter)
	testing.expect_value(t, waiters[1].waiter.ticket, u64(0))
	testing.expect(t, block_pool_wait(pool, &waiters[1].waiter, 1), "queued anew")
	testing.expect(t, waiters[1].waiter.ticket > waiters[2].waiter.ticket, "a later ticket")
	block_give(pool, block)
	testing.expect_value(t, log.count, 2)
	testing.expect_value(t, log.order[1], 1)
	testing.expect(t, !block_pool_wait(pool, &waiters[3].waiter, 1), "blocks there")
	testing.expect(t, !waiters[3].waiter.queued, "not queued")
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

@(test)
a_sharded_pools_waiters_are_woken_across_shards_in_ticket_order :: proc(t: ^testing.T) {
	shared := fixed_region(3, 64)
	defer fixed_region_free(shared)
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	log: Wake_Log
	waiters: [3]Logged_Waiter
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

block_stress_hand_off :: proc(stress: ^Stress, pool: ^Block_Pool, blocks: [][^]u8) {
	sync.atomic_add(&stress.pending, len(blocks))
	sync.mutex_lock(&stress.mu)
	for block in blocks do append(&stress.handoff, Stress_Block{pool, block})
	sync.mutex_unlock(&stress.mu)
}

block_stress_take :: proc(owner: ^Stress_Owner, need: int) -> bool {
	stress := owner.stress
	defer {
		block_pool_wait_end(owner.pool, &owner.waiter)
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

block_stress_sleep :: proc(owner: ^Stress_Owner, need: int) {
	stress := owner.stress
	if sync.sema_wait_with_timeout(&owner.woken, 2 * time.Second) do return
	reachable := sync.atomic_load(&owner.pool.returned) != nil
	reachable ||= sync.atomic_load(&stress.sharded.overflow.spares) >= need
	if reachable && !sync.sema_wait_with_timeout(&owner.woken, time.Second) {
		sync.atomic_add(&stress.lost, 1)
	}
	_ = block_pool_unwait(owner.pool, &owner.waiter)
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

@(test)
a_fixed_pools_waiter_never_misses_a_block_given_meanwhile :: proc(t: ^testing.T) {
	Race :: struct {
		pool:   Block_Pool,
		waiter: Block_Waiter,
		wakes:  int,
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
		sync.atomic_add(&(cast(^Race)user).wakes, 1)
		return true
	}
	giver := thread.create_and_start_with_poly_data(race, proc(r: ^Race) {
		for {
			sync.sema_wait(&r.go_)
			if sync.atomic_load(&r.done) do return
			block_give(&r.pool, r.block)
			sync.sema_post(&r.given)
		}
	})
	give :: proc(r: ^Race) {
		sync.sema_post(&r.go_)
		sync.sema_wait(&r.given)
	}
	for iteration in 0 ..< BLOCK_RACE_ITERATIONS {
		at := Give_At(iteration % len(Give_At))
		block, error := block_take(&race.pool)
		assert(error == nil)
		race.block = block
		if at == .Before_Look do give(race)
		found := block_pool_ready(&race.pool, 1)
		if !testing.expectf(t, found == (at == .Before_Look), "%v: found %v", at, found) do break
		if at == .Before_Queueing do give(race)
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
			wakes := sync.atomic_load(&race.wakes)
			give(race)
			woken := sync.atomic_load(&race.wakes) == wakes + 1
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

block_test_lock_awaited :: proc(lock: ^sync.Mutex) -> bool {
	return sync.atomic_load(&lock.impl.mutex.state) == .Waiting
}

@(test)
a_waiter_ending_its_wait_as_it_is_woken_passes_the_wake_on :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 5 * time.Minute)
	Handoff :: struct {
		e:       Empty_Shards,
		gone:    Block_Waiter,
		leaving: Block_Waiter,
		behind:  Block_Waiter,
		wakes:   [2]int,
		link:    ^Block_Link,
		waking:  sync.Sema,
	}
	slot := fixed_region(1, 64)
	defer fixed_region_free(slot)
	h := new(Handoff, rt.heap_allocator())
	defer free(h, rt.heap_allocator())
	empty_shards(&h.e)
	pool := &h.e.pools[0]
	h.gone.user = h
	h.gone.wake = proc(user: rawptr) -> bool {
		h := cast(^Handoff)user
		sync.sema_post(&h.waking)
		for !block_test_lock_awaited(&h.e.pools[0].wait_mu) {
			thread.yield()
		}
		return false
	}
	counted :: proc(user: rawptr) -> bool {
		sync.atomic_add(cast(^int)user, 1)
		return true
	}
	h.leaving.user, h.leaving.wake = &h.wakes[0], counted
	h.behind.user, h.behind.wake = &h.wakes[1], counted
	h.link, _ = block_slots_thread(slot, 64)
	assert(block_pool_wait(pool, &h.gone, 1))
	assert(block_pool_wait(pool, &h.leaving, 1))
	assert(block_pool_wait(pool, &h.behind, 1))
	giver := thread.create_and_start_with_poly_data(h, proc(h: ^Handoff) {
		block_overflow_give(&h.e.overflow, h.link)
	})
	sync.sema_wait(&h.waking)
	block_pool_wait_end(pool, &h.leaving)
	thread.join(giver)
	thread.destroy(giver)
	testing.expect_value(t, sync.atomic_load(&h.wakes[0]), 1)
	testing.expect_value(t, sync.atomic_load(&h.wakes[1]), 1)
	testing.expect_value(t, h.behind.queued, false)
	testing.expect_value(t, sync.atomic_load(&h.e.overflow.spares), 1)
	block_pool_wait_end(pool, &h.behind)
	block_pool_wait_end(pool, &h.gone)
	sync.mutex_lock(&h.e.overflow.mu)
	h.e.overflow.spare = nil
	sync.atomic_store(&h.e.overflow.spares, 0)
	sync.mutex_unlock(&h.e.overflow.mu)
	for &p in h.e.pools do block_pool_destroy(&p)
}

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

@(test)
a_promise_keeps_the_blocks_it_gathered_until_they_are_taken :: proc(t: ^testing.T) {
	COUNT :: 1000
	PROMISED :: 200
	region := fixed_region(COUNT, 64)
	defer fixed_region_free(region)
	pools: [2]Block_Pool
	sharded: Sharded_Pool
	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:]), Allocator_Error.None)
	defer sharded_pool_destroy(&sharded)
	pool := &pools[0]
	testing.expect(t, pool.keep < PROMISED)
	given, _ := block_take(pool)

	testing.expect(t, block_pool_promise(pool, PROMISED))
	block_give(pool, given)
	testing.expect_value(t, pool.spares, PROMISED)
	shared := sharded.overflow.spares
	taken: [PROMISED][^]u8

	for &block, index in taken {
		error: Error
		block, error = block_take(pool)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, pool.promised, PROMISED - index - 1)
	}

	testing.expect_value(t, sharded.overflow.spares, shared)
	for block in taken do block_give(pool, block)
	testing.expect(t, pool.spares <= pool.keep, "blocks nobody was promised go back")

	testing.expect(t, block_pool_promise(pool, PROMISED))
	testing.expect(t, !block_pool_promise(pool, COUNT + 1))
	testing.expect_value(t, pool.promised, 0)

	testing.expect(t, block_pool_promise(pool, PROMISED))
	_ = block_pool_spill_idle(pool, 0, true)
	testing.expect_value(t, pool.promised, 0)
	testing.expect(t, pool.spares <= pool.keep)
}

@(test)
a_pool_reaches_its_spares_and_what_the_overflow_holds :: proc(t: ^testing.T) {
	COUNT :: 100
	region := fixed_region(COUNT, 64)
	defer fixed_region_free(region)
	pools: [2]Block_Pool
	sharded: Sharded_Pool
	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:]), Allocator_Error.None)
	keep := sharded_pool_keep(COUNT, 2)
	testing.expect_value(t, block_pool_reach(&pools[0]), COUNT - keep)
	testing.expect_value(t, block_pool_reach(&pools[1]), COUNT - keep)
	taken: [COUNT][^]u8
	count := 0
	for block_pool_reach(&pools[0]) > 0 {
		block, error := block_take(&pools[0])
		testing.expect_value(t, error, nil)
		taken[count] = block
		count += 1
	}
	testing.expect_value(t, count, COUNT - keep)
	_, exhausted := block_take(&pools[0])
	testing.expect_value(t, exhausted, Allocator_Error.Exhausted)
	testing.expect_value(t, block_pool_reach(&pools[1]), keep)
	for block in taken[:count] do block_give(&pools[0], block)
	testing.expect_value(t, block_pool_reach(&pools[0]), COUNT - keep)
	sharded_pool_destroy(&sharded)

	alone: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&alone, region, 64, COUNT, nil), Allocator_Error.None)
	testing.expect_value(t, block_pool_reach(&alone), COUNT)
	block, _ := block_take(&alone)
	testing.expect_value(t, block_pool_reach(&alone), COUNT - 1)
	block_give(&alone, block)
	block_pool_destroy(&alone)
}

@(test)
a_spill_above_a_large_part_hands_back_the_excess_and_keeps_the_part :: proc(t: ^testing.T) {
	COUNT :: 2000
	PART :: 400
	SPILL :: BLOCK_STEAL_BATCH + 1
	region := fixed_region(COUNT, 64)
	defer fixed_region_free(region)
	pools: [4]Block_Pool
	sharded: Sharded_Pool
	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:], PART), Allocator_Error.None)
	pool := &pools[0]
	testing.expect_value(t, pool.keep, PART)
	testing.expect_value(t, pool.batch, BLOCK_STEAL_BATCH)
	taken: [PART + 100][^]u8
	for &block in taken {
		got, error := block_take(pool)
		testing.expect_value(t, error, nil)
		block = got
	}
	testing.expect_value(t, pool.spares, 12)
	testing.expect_value(t, sharded.overflow.spares, PART - 112)
	for block in taken[:PART - 12] do block_give(pool, block)
	testing.expect_value(t, pool.spares, PART)
	testing.expect_value(t, pool.stats.spilled, 0)
	block_give(pool, taken[PART - 12])
	testing.expect_value(t, pool.spares, PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.stats.spilled, SPILL)
	for block in taken[PART - 11:] do block_give(pool, block)
	testing.expect_value(t, pool.spares, 393)
	testing.expect_value(t, pool.stats.spilled, 7 * SPILL)
	testing.expect_value(t, sharded.overflow.spares, 2 * PART - 393)

	unit: [PART + 40][^]u8
	testing.expect_value(t, block_take_all(pool, unit[:]), nil)
	testing.expect_value(t, pool.spares, 0)
	block_give_all(pool, unit[:])
	testing.expect_value(t, pool.spares, PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.stats.spilled, 7 * SPILL + 40 + BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded.overflow.spares, PART + BLOCK_STEAL_BATCH)

	testing.expect_value(t, block_take_all(pool, unit[:PART + 30]), nil)
	block_give_all(pool, unit[:PART])
	testing.expect_value(t, pool.spares, PART)
	Away :: struct {
		pool:   ^Block_Pool,
		blocks: [][^]u8,
	}
	away := Away{pool, unit[PART:][:30]}
	giver := thread.create_and_start_with_poly_data(&away, proc(away: ^Away) {
		for block in away.blocks do block_give(away.pool, block)
	})
	thread.join(giver)
	thread.destroy(giver)
	testing.expect_value(t, pool.spares, PART)
	spilled := pool.stats.spilled
	block_pool_drain(pool)
	testing.expect_value(t, pool.spares, PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.stats.spilled - spilled, 30 + BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded.overflow.spares, PART + BLOCK_STEAL_BATCH)
	sharded_pool_destroy(&sharded)
}

@(test)
a_part_of_two_batches_or_fewer_spills_down_to_one_batch :: proc(t: ^testing.T) {
	Part :: struct {
		keep, kept: int,
	}
	parts := []Part{{2, 1}, {31, 15}, {32, 16}, {33, 17}, {64, 48}}
	for part in parts {
		own := fixed_region(part.keep, 64)
		defer fixed_region_free(own)
		shared := fixed_region(BLOCK_STEAL_BATCH, 64)
		defer fixed_region_free(shared)
		overflow: Block_Overflow
		assert(block_overflow_init(&overflow, shared, 64) == .None)
		pool: Block_Pool
		assert(block_pool_init_fixed(&pool, own, 64, part.keep, &overflow) == .None)
		taken := make([][^]u8, part.keep + 1, rt.heap_allocator())
		defer delete(taken, rt.heap_allocator())
		for &block in taken {
			got, error := block_take(&pool)
			assert(error == nil)
			block = got
		}
		kept := -1
		for block in taken {
			block_give(&pool, block)
			if kept < 0 && pool.stats.spilled > 0 do kept = pool.spares
		}
		testing.expectf(t, kept == part.kept, "a part of %d blocks kept %d at its spill, not %d", part.keep, kept, part.kept)
		testing.expect_value(t, pool.spares + overflow.spares, part.keep + BLOCK_STEAL_BATCH)
		block_pool_destroy(&pool)
	}
}

Counted_Waiter :: struct {
	waiter: Block_Waiter,
	wakes:  int,
}

counted_waiter :: proc(w: ^Counted_Waiter) {
	w^ = {}
	w.waiter.user = w
	w.waiter.wake = proc(user: rawptr) -> bool {
		(cast(^Counted_Waiter)user).wakes += 1
		return true
	}
}

@(test)
a_give_to_a_full_large_part_goes_to_a_waiter_on_another_shard :: proc(t: ^testing.T) {
	PART :: 64
	region := fixed_region(3 * PART, 64)
	defer fixed_region_free(region)
	pools: [2]Block_Pool
	sharded: Sharded_Pool
	assert(sharded_pool_init(&sharded, region, 64, pools[:], PART) == .None)
	giver, other := &pools[0], &pools[1]
	testing.expect_value(t, giver.keep, PART)
	held: [2 * PART][^]u8
	for &block in held {
		got, error := block_take(giver)
		assert(error == nil)
		block = got
	}
	theirs: [PART + 2][^]u8
	for &block in theirs[:PART] {
		got, error := block_take(other)
		assert(error == nil)
		block = got
	}
	for block in held[:PART] do block_give(giver, block)
	testing.expect_value(t, giver.spares, PART)
	testing.expect_value(t, sharded.overflow.spares, 0)

	waiter: Counted_Waiter
	counted_waiter(&waiter)
	testing.expect(t, block_pool_wait(other, &waiter.waiter, 2), "queued for two blocks")
	block_give(giver, held[PART])
	testing.expect_value(t, giver.spares, PART)
	testing.expect_value(t, sharded.overflow.spares, 1)
	testing.expect_value(t, waiter.wakes, 1)
	testing.expect(t, block_pool_wait(other, &waiter.waiter, 2), "one block is not two")
	block_give(giver, held[PART + 1])
	testing.expect_value(t, giver.spares, PART)
	testing.expect_value(t, giver.stats.spilled, 2)
	testing.expect_value(t, waiter.wakes, 2)
	testing.expect(t, !block_pool_wait(other, &waiter.waiter, 2), "its two blocks are in reach")
	for &block in theirs[PART:] {
		got, error := block_take(other)
		testing.expect_value(t, error, nil)
		block = got
	}
	block_pool_wait_end(other, &waiter.waiter)

	block_give(giver, held[PART + 2])
	testing.expect_value(t, giver.spares, PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded.overflow.spares, BLOCK_STEAL_BATCH + 1)
	for block in held[PART + 3:] do block_give(giver, block)
	for block in theirs do block_give(other, block)
	sharded_pool_destroy(&sharded)
}

@(test)
a_spill_above_a_large_part_wakes_a_waiter_a_block_and_the_rest_follow :: proc(t: ^testing.T) {
	PART :: 64
	SPILL :: BLOCK_STEAL_BATCH + 1
	LEFT :: 4
	OWN :: PART + SPILL - 1 + LEFT
	region := fixed_region(3 * PART, 64)
	defer fixed_region_free(region)
	pools: [2]Block_Pool
	sharded: Sharded_Pool
	assert(sharded_pool_init(&sharded, region, 64, pools[:], PART) == .None)
	giver, other := &pools[0], &pools[1]
	held: [2 * PART][^]u8
	for &block in held {
		got, error := block_take(giver)
		assert(error == nil)
		block = got
	}
	theirs: [PART + 1][^]u8
	for &block in theirs[:PART] {
		got, error := block_take(other)
		assert(error == nil)
		block = got
	}
	elsewhere: Counted_Waiter
	counted_waiter(&elsewhere)
	testing.expect(t, block_pool_wait(other, &elsewhere.waiter, 1), "the other shard's waiter is the oldest")
	own := make([]Counted_Waiter, OWN, rt.heap_allocator())
	defer delete(own, rt.heap_allocator())
	for &w in own {
		counted_waiter(&w)
		assert(block_pool_wait(giver, &w.waiter, 1))
	}

	for block in held[:PART] do block_give(giver, block)
	testing.expect_value(t, giver.spares, PART)
	testing.expect_value(t, giver.waiting, OWN - PART)
	testing.expect_value(t, elsewhere.wakes, 0)
	block_give(giver, held[PART])
	testing.expect_value(t, giver.spares, PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded.overflow.spares, SPILL)
	testing.expect_value(t, elsewhere.wakes, 1)
	testing.expect_value(t, giver.waiting, LEFT)
	testing.expect_value(t, own[OWN - LEFT - 1].wakes, 1)
	testing.expect_value(t, own[OWN - LEFT].wakes, 0)

	testing.expect(t, block_pool_has(other, 1), "the other shard's waiter finds its block")
	got, error := block_take(other)
	testing.expect_value(t, error, nil)
	theirs[PART] = got
	block_pool_wait_end(other, &elsewhere.waiter)
	served: [LEFT][^]u8
	ends := 0
	for giver.waiting > 0 && ends < LEFT {
		queued := giver.waiting
		block, taken := block_take(giver)
		testing.expect_value(t, taken, nil)
		served[ends] = block
		block_pool_wait_end(giver, &own[ends].waiter)
		testing.expect(t, giver.waiting < queued, "a woken waiter that ends its wait wakes the next")
		ends += 1
	}
	testing.expect_value(t, giver.waiting, 0)
	testing.expect_value(t, sharded.overflow.waiting, 0)
	woken := 0
	for &w in own do woken += w.wakes
	testing.expect_value(t, woken, OWN)

	for &w in own do block_pool_wait_end(giver, &w.waiter)
	for block in served[:ends] do block_give(giver, block)
	for block in held[PART + 1:] do block_give(giver, block)
	for block in theirs do block_give(other, block)
	sharded_pool_destroy(&sharded)
}

IDLE_COUNT :: 2000
IDLE_PART :: 400
IDLE_START :: i64(5_000_000)

Idle_Store :: struct {
	region:  []u8,
	pools:   [4]Block_Pool,
	sharded: Sharded_Pool,
}

idle_store :: proc(s: ^Idle_Store) {
	s.region = fixed_region(IDLE_COUNT, 64)
	assert(sharded_pool_init(&s.sharded, s.region, 64, s.pools[:], IDLE_PART) == .None)
	assert(s.pools[0].keep == IDLE_PART && s.pools[0].batch == BLOCK_STEAL_BATCH)
}

idle_store_end :: proc(s: ^Idle_Store) {
	sharded_pool_destroy(&s.sharded)
	fixed_region_free(s.region)
}

@(test)
an_untouched_pool_hands_back_half_of_its_idle_blocks_a_period :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	testing.expect_value(t, pool.idle, IDLE_PART)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, false), 200)
	testing.expect_value(t, pool.spares, 200)
	testing.expect_value(t, s.sharded.overflow.spares, IDLE_PART + 200)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START + BLOCK_IDLE_PERIOD / 2, false), 0)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START + BLOCK_IDLE_PERIOD - 1, false), 0)
	testing.expect_value(t, pool.spares, 200)
	later := []int{100, 50, 25, 9, 0, 0}
	for count, period in later {
		now := IDLE_START + i64(period + 1) * BLOCK_IDLE_PERIOD
		testing.expect_value(t, block_pool_spill_idle(pool, now, false), count)
	}
	testing.expect_value(t, pool.spares, BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.stats.spilled_idle, IDLE_PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.stats.spilled, 0)
	testing.expect_value(t, s.sharded.overflow.spares, 2 * IDLE_PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, BLOCK_IDLE_PERIOD, 1_000_000)
}

@(test)
a_pool_keeps_the_blocks_it_used_within_the_period :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	used: [300][^]u8
	for &block in used {
		got, error := block_take(pool)
		assert(error == nil)
		block = got
	}
	testing.expect_value(t, pool.idle, 100)
	for block in used do block_give(pool, block)
	testing.expect_value(t, pool.spares, IDLE_PART)
	testing.expect_value(t, pool.idle, 100)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, false), 50)
	testing.expect_value(t, pool.spares, 350)
	testing.expect_value(t, pool.idle, 350)
	testing.expect(t, s.sharded.overflow.spare == cast(^Block_Link)used[299], "the block given last goes first")
	late := IDLE_START + BLOCK_IDLE_PERIOD + BLOCK_IDLE_PERIOD / 2
	testing.expect_value(t, block_pool_spill_idle(pool, late, false), 175)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START + 2 * BLOCK_IDLE_PERIOD, false), 0)
	testing.expect_value(t, block_pool_spill_idle(pool, late + BLOCK_IDLE_PERIOD, false), 88)
	testing.expect_value(t, pool.spares, 87)
}

@(test)
a_pool_that_ran_empty_within_the_period_hands_back_nothing :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	all: [IDLE_PART][^]u8
	testing.expect_value(t, block_take_all(pool, all[:]), nil)
	testing.expect_value(t, pool.idle, 0)
	block_give_all(pool, all[:])
	testing.expect_value(t, pool.spares, IDLE_PART)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, false), 0)
	testing.expect_value(t, pool.spares, IDLE_PART)
	testing.expect_value(t, pool.idle, IDLE_PART)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START + BLOCK_IDLE_PERIOD, false), 200)
}

@(test)
a_vacant_pool_hands_back_all_but_a_batch_at_once :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, true), IDLE_PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.spares, BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.idle_due, IDLE_START + BLOCK_IDLE_PERIOD)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, true), 0)
	used: [30][^]u8
	for &block in used {
		got, error := block_take(pool)
		assert(error == nil)
		block = got
	}
	for block in used do block_give(pool, block)
	testing.expect_value(t, pool.spares, 2 * BLOCK_STEAL_BATCH)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START + 1, true), BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.spares, BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.stats.spilled_idle, IDLE_PART)
}

@(test)
blocks_another_thread_gave_back_are_handed_back_with_the_rest :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	lent: [100][^]u8
	testing.expect_value(t, block_take_all(pool, lent[:]), nil)
	Away :: struct {
		pool:   ^Block_Pool,
		blocks: [][^]u8,
	}
	away := Away{pool, lent[:]}
	giver := thread.create_and_start_with_poly_data(&away, proc(away: ^Away) {
		for block in away.blocks do block_give(away.pool, block)
	})
	thread.join(giver)
	thread.destroy(giver)
	testing.expect_value(t, pool.spares, IDLE_PART - 100)
	testing.expect_value(t, block_pool_out(pool), 0)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, true), IDLE_PART - BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.spares, BLOCK_STEAL_BATCH)
	testing.expect_value(t, pool.stats.drained, 100)
	testing.expect_value(t, s.sharded.overflow.spares, 2 * IDLE_PART - BLOCK_STEAL_BATCH)
}

@(test)
a_pool_with_nothing_out_that_is_not_vacant_hands_back_half_not_all :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	testing.expect_value(t, block_pool_out(pool), 0)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, false), IDLE_PART / 2)
	testing.expect_value(t, pool.spares, IDLE_PART / 2)
	testing.expect_value(t, block_pool_out(pool), 0)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START + BLOCK_IDLE_PERIOD, false), IDLE_PART / 4)
	testing.expect_value(t, pool.spares, IDLE_PART / 4)
}

@(test)
idle_blocks_handed_back_wake_a_waiter_on_another_pool :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	idle, busy := &s.pools[0], &s.pools[1]
	held: [2 * IDLE_PART][^]u8
	testing.expect_value(t, block_take_all(busy, held[:]), nil)
	testing.expect_value(t, s.sharded.overflow.spares, 0)
	waiter: Counted_Waiter
	counted_waiter(&waiter)
	testing.expect(t, block_pool_wait(busy, &waiter.waiter, 1), "queued with every block in reach out")
	testing.expect_value(t, block_pool_spill_idle(idle, IDLE_START, false), IDLE_PART / 2)
	testing.expect_value(t, waiter.wakes, 1)
	testing.expect(t, block_pool_has(busy, 1), "a block the idle pool handed back")
	block, error := block_take(busy)
	testing.expect_value(t, error, nil)
	block_pool_wait_end(busy, &waiter.waiter)
	block_give(busy, block)
	block_give_all(busy, held[:])
}

@(test)
idle_blocks_handed_back_to_an_ordered_store_wake_one_waiter_in_turn :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	idle, first, second := &s.pools[0], &s.pools[1], &s.pools[2]
	held: [3 * IDLE_PART][^]u8
	testing.expect_value(t, block_take_all(first, held[:2 * IDLE_PART]), nil)
	testing.expect_value(t, block_take_all(second, held[2 * IDLE_PART:]), nil)
	log: Wake_Log
	older, newer: Logged_Waiter
	logged_waiter(&older, &log, 1)
	logged_waiter(&newer, &log, 2)
	testing.expect(t, block_pool_wait(first, &older.waiter, 1, ordered = true), "the older queued")
	testing.expect(t, block_pool_wait(second, &newer.waiter, 1, ordered = true), "the newer queued")
	testing.expect_value(t, block_pool_spill_idle(idle, IDLE_START, false), IDLE_PART / 2)
	testing.expect_value(t, log.count, 1)
	testing.expect_value(t, log.order[0], 1)
	testing.expect(t, block_pool_has(first, 1), "the older's block")
	one, taken := block_take(first)
	testing.expect_value(t, taken, nil)
	block_pool_wait_end(first, &older.waiter)
	testing.expect_value(t, log.count, 2)
	testing.expect_value(t, log.order[1], 2)
	testing.expect(t, block_pool_has(second, 1), "the newer's block")
	block_pool_wait_end(second, &newer.waiter)
	block_give(first, one)
	block_give_all(first, held[:2 * IDLE_PART])
	block_give_all(second, held[2 * IDLE_PART:])
}

@(test)
a_pool_with_a_waiter_of_its_own_hands_back_nothing :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	waiter: Counted_Waiter
	counted_waiter(&waiter)
	testing.expect(t, block_pool_wait(pool, &waiter.waiter, 3 * IDLE_PART), "more than is in reach")
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, false), 0)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START, true), 0)
	testing.expect_value(t, pool.spares, IDLE_PART)
	testing.expect_value(t, waiter.wakes, 0)
	block_pool_wait_end(pool, &waiter.waiter)
	testing.expect_value(t, block_pool_spill_idle(pool, IDLE_START + BLOCK_IDLE_PERIOD, false), IDLE_PART / 2)
}

@(test)
an_idle_block_handed_back_stays_poisoned_until_it_is_taken :: proc(t: ^testing.T) {
	when .Address in ODIN_SANITIZER_FLAGS {
		s: Idle_Store
		idle_store(&s)
		defer idle_store_end(&s)
		idle, busy := &s.pools[0], &s.pools[1]
		top := cast([^]u8)idle.spare
		testing.expect_value(t, block_pool_spill_idle(idle, IDLE_START, false), IDLE_PART / 2)
		testing.expect(t, s.sharded.overflow.spare == cast(^Block_Link)top, "the top block went to the shared part")
		testing.expect(t, sanitizer.address_is_poisoned(&top[size_of(Block_Link)]), "poisoned in the shared part")
		testing.expect(t, !sanitizer.address_is_poisoned(&top[0]), "its link is not")
		own: [IDLE_PART][^]u8
		testing.expect_value(t, block_take_all(busy, own[:]), nil)
		testing.expect(t, block_pool_ready(busy, 1), "a batch fetched")
		testing.expect(t, sanitizer.address_is_poisoned(&top[size_of(Block_Link)]), "poisoned in the pool that fetched it")
		fetched: [BLOCK_STEAL_BATCH][^]u8
		for &block in fetched {
			got, error := block_take(busy)
			assert(error == nil)
			block = got
		}
		testing.expect(t, fetched[BLOCK_STEAL_BATCH - 1] == top, "the block handed back")
		testing.expect(t, sanitizer.address_region_is_poisoned(top[:64]) == nil, "addressable once taken")
		for index in 0 ..< 64 do top[index] = u8(index)
		for block in fetched do block_give(busy, block)
		block_give_all(busy, own[:])
	}
}

@(test)
a_pools_mark_is_the_fewest_spares_it_had_since_its_last_return :: proc(t: ^testing.T) {
	s: Idle_Store
	idle_store(&s)
	defer idle_store_end(&s)
	pool := &s.pools[0]
	held := make([dynamic][^]u8, rt.heap_allocator())
	defer delete(held)
	unit: [64][^]u8
	seed := u64(154)
	low := pool.spares
	now := IDLE_START
	returned := 0
	for step in 0 ..< 40_000 {
		roll := int(block_stress_next(&seed) % 104)
		count := int(block_stress_next(&seed) % 64) + 1
		rising := (step / 400) % 2 == 0
		take_one := 40 if rising else 15
		take_many := take_one + (30 if rising else 5)
		give_many := take_many + (8 if rising else 40)
		switch {
		case roll >= 103:
			returned += block_pool_spill_idle(pool, now, true)
			low = pool.spares
		case roll >= 100:
			now += BLOCK_IDLE_PERIOD / 3
			due := now >= pool.idle_due
			returned += block_pool_spill_idle(pool, now, false)
			if due do low = pool.spares
		case roll < take_one:
			block, error := block_take(pool)
			if error == nil do append(&held, block)
		case roll < take_many:
			if block_take_all(pool, unit[:count]) == nil do append(&held, ..unit[:count])
		case roll < give_many:
			count = min(count, len(held))
			block_give_all(pool, held[len(held) - count:])
			rt.resize(&held, len(held) - count)
		case len(held) > 0:
			block_give(pool, pop(&held))
		}
		low = min(low, pool.spares)
		if !testing.expectf(t, pool.idle == low, "step %d: the mark is %d, the fewest spares since the last return %d", step, pool.idle, low) do break
		if !testing.expectf(t, pool.idle >= 0 && pool.idle <= pool.spares, "step %d: a mark of %d with %d spares", step, pool.idle, pool.spares) do break
	}
	testing.expect(t, returned > 0, "idle blocks were handed back on the way")
	testing.expect_value(t, pool.stats.spilled_idle, returned)
	testing.expect(t, pool.stats.spilled > 0, "the pool spilled above its part on the way")
	testing.expect(t, pool.stats.stolen > 0, "and fetched from the shared part")
	block_give_all(pool, held[:])
}

@(test)
a_pool_hands_back_its_idle_blocks_on_its_own_thread_only :: proc(t: ^testing.T) {
	when !testing.INLINE {
		e: Empty_Shards
		empty_shards(&e)
		owner := thread.create_and_start_with_poly_data(&e.pools[0], proc(pool: ^Block_Pool) {
			block_claim(pool)
		})
		thread.join(owner)
		thread.destroy(owner)
		testing.expect_assert(t, "budget: a block pool taken from by a second thread")
		_ = block_pool_spill_idle(&e.pools[0], IDLE_START, false)
	}
}

@(test)
a_pool_without_a_shared_part_has_nowhere_to_hand_blocks_back :: proc(t: ^testing.T) {
	region := fixed_region(64, 64)
	defer fixed_region_free(region)
	alone: Block_Pool
	assert(block_pool_init_fixed(&alone, region, 64, 64, nil) == .None)
	testing.expect_value(t, block_pool_spill_idle(&alone, IDLE_START, true), 0)
	testing.expect_value(t, alone.spares, 64)
	block_pool_destroy(&alone)
	growing: Block_Pool
	assert(block_pool_init(&growing, {block_bytes = 64, keep = 8}) == .None)
	block, error := block_take(&growing)
	assert(error == nil)
	block_give(&growing, block)
	testing.expect_value(t, block_pool_spill_idle(&growing, IDLE_START, true), 0)
	testing.expect_value(t, growing.spares, 1)
	block_pool_destroy(&growing)
}

Plain_Model :: struct {
	spare:   [dynamic]uintptr,
	shared:  [dynamic]uintptr,
	keep:    int,
	batch:   int,
	sharded: bool,
	stats:   Block_Pool_Stats,
}

plain_model_fill :: proc(stack: ^[dynamic]uintptr, region: []u8) {
	for index := len(region) / 64 - 1; index >= 0; index -= 1 {
		append(stack, uintptr(raw_data(region[index * 64:])))
	}
}

plain_model_take :: proc(m: ^Plain_Model) -> uintptr {
	if len(m.spare) == 0 {
		fetched := min(m.batch, len(m.shared)) if m.sharded else 0
		for _ in 0 ..< fetched do append(&m.spare, pop(&m.shared))
		m.stats.stolen += fetched
		if fetched == 0 {
			m.stats.exhausted += 1
			return 0
		}
	}
	m.stats.reused += 1
	return pop(&m.spare)
}

plain_model_give :: proc(m: ^Plain_Model, block: uintptr) {
	m.stats.given_home += 1
	append(&m.spare, block)
	if !m.sharded || len(m.spare) <= m.keep do return
	kept := m.keep - m.batch if m.keep > 2 * BLOCK_STEAL_BATCH else min(m.keep, m.batch)
	m.stats.spilled += len(m.spare) - kept
	append(&m.shared, ..m.spare[kept:])
	rt.resize(&m.spare, kept)
}

@(test)
a_pool_that_never_hands_back_idle_blocks_takes_and_gives_as_before :: proc(t: ^testing.T) {
	Shape :: struct {
		count, pools, keep_each: int,
	}
	shapes := []Shape{{count = 48}, {count = 100, pools = 2}, {count = 300, pools = 2, keep_each = 100}}
	for shape, which in shapes {
		region := fixed_region(shape.count, 64)
		defer fixed_region_free(region)
		pools: [2]Block_Pool
		sharded: Sharded_Pool
		model: Plain_Model
		model.spare = make([dynamic]uintptr, rt.heap_allocator())
		model.shared = make([dynamic]uintptr, rt.heap_allocator())
		defer delete(model.spare)
		defer delete(model.shared)
		pool := &pools[0]
		if shape.pools == 0 {
			assert(block_pool_init_fixed(pool, region, 64, shape.count, nil) == .None)
			plain_model_fill(&model.spare, region)
		} else {
			assert(sharded_pool_init(&sharded, region, 64, pools[:shape.pools], shape.keep_each) == .None)
			model.sharded = true
			plain_model_fill(&model.spare, region[:pool.keep * 64])
			plain_model_fill(&model.shared, region[shape.pools * pool.keep * 64:])
		}
		model.keep, model.batch = pool.keep, pool.batch
		held := make([dynamic]uintptr, rt.heap_allocator())
		defer delete(held)
		seed := u64(which + 1)
		same := true
		for step := 0; same && step < 30_000; step += 1 {
			roll := int(block_stress_next(&seed) % 100)
			if roll < (70 if (step / 2000) % 2 == 0 else 30) {
				block, _ := block_take(pool)
				expected := plain_model_take(&model)
				same = testing.expectf(t, uintptr(block) == expected, "shape %d step %d: took %x, not %x", which, step, uintptr(block), expected)
				if block != nil do append(&held, uintptr(block))
			} else if len(held) > 0 {
				index := int(block_stress_next(&seed) % u64(len(held)))
				block := held[index]
				unordered_remove(&held, index)
				block_give(pool, cast([^]u8)block)
				plain_model_give(&model, block)
			}
			same &&= testing.expectf(t, pool.spares == len(model.spare), "shape %d step %d: %d spares, not %d", which, step, pool.spares, len(model.spare))
			same &&= testing.expectf(t, pool.stats == model.stats, "shape %d step %d: counted %v, not %v", which, step, pool.stats, model.stats)
			if model.sharded {
				same &&= testing.expectf(t, sharded.overflow.spares == len(model.shared), "shape %d step %d: %d shared, not %d", which, step, sharded.overflow.spares, len(model.shared))
			}
		}
		testing.expectf(t, pool.stats.exhausted > 0, "shape %d: the pool ran empty on the way", which)
		testing.expectf(t, shape.pools == 0 || pool.stats.spilled > 0, "shape %d: the pool spilled on the way", which)
		for block in held do block_give(pool, cast([^]u8)block)
		if shape.pools == 0 {
			block_pool_destroy(pool)
		} else {
			sharded_pool_destroy(&sharded)
		}
	}
}

@(test)
a_shared_pool_takes_back_given_blocks_in_one_put :: proc(t: ^testing.T) {
	COUNT :: 12
	region := fixed_region(COUNT, 64)
	defer fixed_region_free(region)
	pools: [2]Block_Pool
	sharded: Sharded_Pool
	initialized := sharded_pool_init_shared(&sharded, region, 64, pools[:])
	testing.expect_value(t, initialized, Allocator_Error.None)
	testing.expect(t, block_pool_ready(&pools[0], 6), "the first pool gathers six blocks")
	blocks: [6][^]u8
	for &block in blocks {
		taken, error := block_take(&pools[0])
		testing.expect_value(t, error, nil)
		block = taken
	}
	testing.expect_value(t, sharded.overflow.spares, COUNT - 6)
	block_give_all(&pools[0], blocks[:])
	testing.expect_value(t, sharded.overflow.spares, COUNT)
	testing.expect_value(t, pools[0].spares, 0)
	testing.expect_value(t, pools[0].stats.spilled, 6)
	testing.expect_value(t, pools[0].stats.given_home, 6)
	testing.expect_value(t, block_pool_out(&pools[0]), 0)
	block_give_all(&pools[0], nil)
	testing.expect_value(t, sharded.overflow.spares, COUNT)

	seen: map[uintptr]bool
	defer delete(seen)
	every: [COUNT][^]u8
	testing.expect(t, block_pool_ready(&pools[1], COUNT), "the second pool gathers every block")
	for &block in every {
		taken, error := block_take(&pools[1])
		testing.expect_value(t, error, nil)
		testing.expect(t, !(uintptr(taken) in seen), "each block is handed out once")
		seen[uintptr(taken)] = true
		block = taken
	}
	block_give_all(&pools[1], every[:])
	testing.expect_value(t, sharded.overflow.spares, COUNT)
	sharded_pool_destroy(&sharded)
}

@(test)
a_shared_pool_hands_out_a_unit_of_blocks_in_one_take :: proc(t: ^testing.T) {
	COUNT :: 12
	region := fixed_region(COUNT, 64)
	defer fixed_region_free(region)
	pools: [2]Block_Pool
	sharded: Sharded_Pool
	initialized := sharded_pool_init_shared(&sharded, region, 64, pools[:])
	testing.expect_value(t, initialized, Allocator_Error.None)

	unit: [6][^]u8
	testing.expect_value(t, block_take_all(&pools[0], unit[:]), nil)
	testing.expect_value(t, sharded.overflow.spares, COUNT - 6)
	testing.expect_value(t, pools[0].spares, 0)
	testing.expect_value(t, pools[0].stats.reused, 6)
	testing.expect_value(t, block_pool_out(&pools[0]), 6)
	seen: map[uintptr]bool
	defer delete(seen)
	for block in unit {
		testing.expect(t, block != nil, "every slot filled")
		testing.expect(t, !(uintptr(block) in seen), "each block is handed out once")
		seen[uintptr(block)] = true
	}

	rest: [7][^]u8
	testing.expect_value(t, block_take_all(&pools[1], rest[:]), Allocator_Error.Exhausted)
	testing.expect_value(t, sharded.overflow.spares + pools[1].spares, COUNT - 6)
	testing.expect_value(t, block_pool_out(&pools[1]), 0)
	testing.expect_value(t, block_take_all(&pools[1], rest[:6]), nil)
	testing.expect_value(t, block_take_all(&pools[1], nil), nil)

	block_give_all(&pools[0], unit[:])
	block_give_all(&pools[1], rest[:6])
	testing.expect_value(t, sharded.overflow.spares, COUNT)
	sharded_pool_destroy(&sharded)
}

@(test)
a_growing_pool_takes_a_unit_block_by_block :: proc(t: ^testing.T) {
	pool: Block_Pool
	testing.expect_value(t, block_pool_init(&pool, {block_bytes = 64, keep = 2}), Allocator_Error.None)
	defer block_pool_destroy(&pool)
	unit: [3][^]u8
	testing.expect_value(t, block_take_all(&pool, unit[:]), nil)
	testing.expect_value(t, pool.stats.fresh, 3)
	testing.expect_value(t, block_pool_out(&pool), 3)
	block_give_all(&pool, unit[:])
	testing.expect_value(t, block_pool_out(&pool), 0)
}

@(test)
an_ordered_wait_wakes_no_one_while_the_waiter_whose_turn_it_is_is_woken :: proc(t: ^testing.T) {
	shared := fixed_region(2, 64)
	defer fixed_region_free(shared)
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	log: Wake_Log
	first, second, third: Logged_Waiter
	logged_waiter(&first, &log, 1)
	logged_waiter(&second, &log, 2)
	logged_waiter(&third, &log, 3)
	testing.expect(t, block_pool_wait(&e.pools[0], &first.waiter, 2, ordered = true), "first queued")
	testing.expect(t, block_pool_wait(&e.pools[1], &second.waiter, 2, ordered = true), "second queued")
	testing.expect(t, block_pool_wait(&e.pools[2], &third.waiter, 2, ordered = true), "third queued")

	link, count := block_slots_thread(shared, 64)
	testing.expect_value(t, count, 2)
	block_overflow_put(&e.overflow, link, link.next, 2)
	testing.expect_value(t, log.count, 1)
	testing.expect_value(t, log.order[0], 1)

	for _ in 0 ..< 8 {
		testing.expect(t, block_pool_wait(&e.pools[1], &second.waiter, 2, ordered = true), "not its turn")
		testing.expect(t, block_pool_wait(&e.pools[2], &third.waiter, 2, ordered = true), "nor this")
	}
	testing.expect_value(t, log.count, 1)
	testing.expect_value(t, e.overflow.spares, 2)

	testing.expect(t, block_pool_turn(&e.pools[0], &first.waiter), "the woken waiter's turn")
	testing.expect(t, block_pool_has(&e.pools[0], 2), "both blocks within reach")
	blocks: [2][^]u8
	testing.expect_value(t, block_take_all(&e.pools[0], blocks[:]), nil)
	block_pool_wait_end(&e.pools[0], &first.waiter)
	testing.expect_value(t, log.count, 1)
	block_give_all(&e.pools[0], blocks[:])
	testing.expect_value(t, log.count, 2)
	testing.expect_value(t, log.order[1], 2)
	block_pool_wait_end(&e.pools[1], &second.waiter)
	testing.expect_value(t, log.count, 3)
	testing.expect_value(t, log.order[2], 3)
	block_pool_wait_end(&e.pools[2], &third.waiter)
	for &p in e.pools do block_pool_destroy(&p)
}

@(test)
an_overflow_counts_its_queued_waiters_by_class :: proc(t: ^testing.T) {
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	log: Wake_Log
	waiters: [3]Logged_Waiter
	for &w, i in waiters {
		logged_waiter(&w, &log, i)
		w.waiter.class = 0 if i < 2 else 1
	}
	testing.expect(t, block_pool_wait(&e.pools[0], &waiters[0].waiter, 1, ordered = true), "queued")
	testing.expect(t, block_pool_wait(&e.pools[1], &waiters[1].waiter, 1, ordered = true), "queued")
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{2, 0})
	testing.expect(t, block_pool_wait(&e.pools[2], &waiters[2].waiter, 1, ordered = true), "queued")
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{2, 1})
	testing.expect_value(t, block_pool_wake(&e.pools[0], 1), 1)
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{1, 1})
	block_pool_wait_end(&e.pools[2], &waiters[2].waiter)
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{1, 0})
	block_pool_wait_end(&e.pools[0], &waiters[0].waiter)
	block_pool_wait_end(&e.pools[1], &waiters[1].waiter)
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{0, 0})
	for &p in e.pools do block_pool_destroy(&p)
}

logged_shed :: proc(waiter: ^Block_Waiter) {
	w := cast(^Logged_Waiter)waiter.user
	index := sync.atomic_add(&w.log.count, 1)
	w.log.order[index] = w.id
}

@(test)
a_shed_takes_the_newest_waiter_of_a_class_out_of_the_queue :: proc(t: ^testing.T) {
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	log: Wake_Log
	waiters: [4]Logged_Waiter
	homes := [4]int{0, 1, 2, 1}
	for &w, i in waiters {
		logged_waiter(&w, &log, i)
		w.waiter.class = 0 if i == 0 else 1
		testing.expect(t, block_pool_wait(&e.pools[homes[i]], &w.waiter, 1, ordered = true), "queued")
	}
	testing.expect_value(t, e.overflow.waiting, 4)
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{1, 3})

	testing.expect(t, block_pool_shed(&e.pools[0], 1, logged_shed), "the newest newcomer shed")
	testing.expect_value(t, log.count, 1)
	testing.expect_value(t, log.order[0], 3)
	testing.expect(t, !waiters[3].waiter.queued && !waiters[3].waiter.woken, "the shed waiter left the queue")
	testing.expect(t, waiters[1].waiter.queued, "an older waiter of the shard shed with it")
	testing.expect_value(t, e.overflow.waiting, 3)
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{1, 2})
	testing.expect_value(t, e.pools[1].waiting, 1)
	testing.expect_value(t, block_pool_least(&e.pools[1]), waiters[1].waiter.ticket)

	testing.expect(t, block_pool_shed(&e.pools[0], 1, logged_shed), "the next newest shed")
	testing.expect_value(t, log.order[1], 2)
	testing.expect_value(t, block_pool_least(&e.pools[2]), max(u64))
	testing.expect(t, block_pool_shed(&e.pools[0], 1, logged_shed), "the last newcomer shed")
	testing.expect_value(t, log.order[2], 1)
	testing.expect_value(t, e.overflow.classes, [BLOCK_WAIT_CLASSES]int{1, 0})
	testing.expect(t, !block_pool_shed(&e.pools[0], 1, logged_shed), "no newcomer to shed")
	testing.expect_value(t, log.count, 3)
	testing.expect(t, waiters[0].waiter.queued, "a waiter of another class shed")
	testing.expect(t, block_pool_turn(&e.pools[0], &waiters[0].waiter), "the waiter left has the turn")

	block_pool_wait_end(&e.pools[1], &waiters[3].waiter)
	testing.expect_value(t, waiters[3].waiter.ticket, u64(0))
	testing.expect_value(t, e.overflow.waiting, 1)
	block_pool_wait_end(&e.pools[2], &waiters[2].waiter)
	block_pool_wait_end(&e.pools[1], &waiters[1].waiter)
	block_pool_wait_end(&e.pools[0], &waiters[0].waiter)
	testing.expect_value(t, e.overflow.waiting, 0)
	testing.expect_value(t, log.count, 3)
	for &p in e.pools do block_pool_destroy(&p)
}

@(test)
a_shed_waiter_that_waits_again_takes_its_old_place :: proc(t: ^testing.T) {
	e := new(Empty_Shards, rt.heap_allocator())
	defer free(e, rt.heap_allocator())
	empty_shards(e)
	log: Wake_Log
	waiters: [2]Logged_Waiter
	for &w, i in waiters {
		logged_waiter(&w, &log, i)
		w.waiter.class = 1
	}
	testing.expect(t, block_pool_wait(&e.pools[0], &waiters[0].waiter, 1, ordered = true), "queued")
	testing.expect(t, block_pool_shed(&e.pools[1], 1, logged_shed), "shed")
	ticket := waiters[0].waiter.ticket
	testing.expect(t, block_pool_wait(&e.pools[1], &waiters[1].waiter, 1, ordered = true), "queued")
	testing.expect(t, block_pool_wait(&e.pools[0], &waiters[0].waiter, 1, ordered = true), "queued again")
	testing.expect_value(t, waiters[0].waiter.ticket, ticket)
	testing.expect_value(t, e.overflow.waiting, 2)
	testing.expect(t, block_pool_turn(&e.pools[0], &waiters[0].waiter), "the older ticket lost its turn")
	testing.expect(t, block_pool_shed(&e.pools[0], 1, logged_shed), "shed")
	testing.expect_value(t, log.order[1], 1)
	block_pool_wait_end(&e.pools[0], &waiters[0].waiter)
	block_pool_wait_end(&e.pools[1], &waiters[1].waiter)
	testing.expect_value(t, e.overflow.waiting, 0)
	for &p in e.pools do block_pool_destroy(&p)
}

@(test)
a_shed_in_a_pool_of_its_own_takes_its_newest_waiter :: proc(t: ^testing.T) {
	region := fixed_region(1, 64)
	defer fixed_region_free(region)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, region, 64, 1, nil), Allocator_Error.None)
	block, error := block_take(&pool)
	testing.expect_value(t, error, nil)
	log: Wake_Log
	waiters: [2]Logged_Waiter
	for &w, i in waiters {
		logged_waiter(&w, &log, i)
		testing.expect(t, block_pool_wait(&pool, &w.waiter, 1), "queued")
	}
	testing.expect(t, !block_pool_shed(&pool, 1, logged_shed), "a waiter of another class shed")
	testing.expect(t, block_pool_shed(&pool, 0, logged_shed), "shed")
	testing.expect_value(t, log.order[0], 1)
	testing.expect_value(t, pool.waiting, 1)
	block_give(&pool, block)
	testing.expect_value(t, log.count, 2)
	testing.expect_value(t, log.order[1], 0)
	block_pool_wait_end(&pool, &waiters[0].waiter)
	block_pool_wait_end(&pool, &waiters[1].waiter)
	block_pool_destroy(&pool)
}

@(test)
a_fixed_pool_is_ample_while_a_quarter_of_it_is_free :: proc(t: ^testing.T) {
	region := fixed_region(8, 64)
	defer fixed_region_free(region)
	pool: Block_Pool
	assert(block_pool_init_fixed(&pool, region, 64, 8, nil) == .None)
	taken: [8][^]u8

	for &block, count in taken {
		testing.expectf(t, block_pool_ample(&pool) == (count <= 6), "%d of 8 taken", count)
		got, error := block_take(&pool)
		assert(error == nil)
		block = got
	}

	testing.expect(t, !block_pool_ample(&pool), "all taken")

	for block in taken {
		block_give(&pool, block)
	}

	block_pool_destroy(&pool)
	heap: Block_Pool
	testing.expect(t, block_pool_ample(&heap), "a pool that grows is always ample")
}

@(test)
a_fixed_pool_s_capacity_is_its_own_blocks_and_the_overflow_s :: proc(t: ^testing.T) {
	whole := fixed_region(4, 64)
	defer fixed_region_free(whole)
	own := fixed_region(4, 64)
	defer fixed_region_free(own)
	shared := fixed_region(10, 64)
	defer fixed_region_free(shared)
	alone: Block_Pool
	assert(block_pool_init_fixed(&alone, whole, 64, 4, nil) == .None)
	testing.expect_value(t, block_pool_capacity(&alone), 4)
	overflow: Block_Overflow
	assert(block_overflow_init(&overflow, shared, 64) == .None)
	pools: [2]Block_Pool
	overflow.pools = pools[:]
	assert(block_pool_init_fixed(&pools[0], own, 64, 4, &overflow) == .None)
	assert(block_pool_init_fixed(&pools[1], nil, 64, 8, &overflow) == .None)
	testing.expect_value(t, block_pool_capacity(&pools[0]), 14)
	testing.expect_value(t, block_pool_capacity(&pools[1]), 10)
	taken: [6][^]u8

	for &block in taken {
		got, error := block_take(&pools[1])
		assert(error == nil)
		block = got
	}

	testing.expect_value(t, block_pool_capacity(&pools[0]), 14)
	testing.expect_value(t, block_pool_capacity(&pools[1]), 10)

	for block in taken {
		block_give(&pools[1], block)
	}

	block_pool_destroy(&alone)

	for &pool in pools {
		block_pool_destroy(&pool)
	}
}
