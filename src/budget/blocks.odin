package budget

import "base:intrinsics"
import "base:sanitizer"
import "core:mem"
import "core:sync"

Block_Pool :: struct {
	block_bytes: int,
	keep:        int,
	own:         int,
	backing:     mem.Allocator,
	gauge:       ^i64,
	fixed:       bool,
	serialized:  bool,
	overflow:    ^Block_Overflow,
	batch:       int,
	large:       ^Block_Pool,
	owner:       uintptr,
	spare:       ^Block_Link,
	spares:      int,
	promised:    int,
	pledged:     int,
	idle:        int,
	idle_due:    i64,
	returned:    ^Block_Link,
	out:         int,
	away:        int,
	peak:        int,
	stats:       Block_Pool_Stats,
	wait_mu:      sync.Mutex,
	waiter:       ^Block_Waiter,
	waiting:      int,
	first_ticket: u64,
	woken:        ^Block_Waiter,
	first_woken:  u64,
	least:        u64,
	tickets:      u64,
	held:        map[uintptr]bool,
	held_mu:     sync.Mutex,
}

Block_Pool_Stats :: struct {
	fresh, reused: int,
	given_home, given_away: int,
	drained, freed: int,
	stolen, spilled, spilled_idle, exhausted: int,
}

Block_Link :: struct {
	next: ^Block_Link,
}

Block_Waiter :: struct {
	next:   ^Block_Waiter,
	wake:   proc(user: rawptr) -> bool,
	user:   rawptr,
	ticket: u64,
	queued: bool,
	class:  u8,
	woken:  bool,
}

BLOCK_ALIGNMENT :: 64

BLOCK_STEAL_BATCH :: 16

Block_Overflow :: struct {
	mu:          sync.Mutex,
	block_bytes: int,
	spare:       ^Block_Link,
	spares:      int,
	count:       int,
	pools:       []Block_Pool,
	tickets:     u64,
	waiting:     int,
	ordered:     bool,
	classes:     [BLOCK_WAIT_CLASSES]int,
	demand:      Block_Demand,
}

Block_Pool_Config :: struct {
	block_bytes: int,
	keep:        int,
	backing:     mem.Allocator,
	gauge:       ^i64,
	serialized:  bool,
}

block_pool_init :: proc(pool: ^Block_Pool, config: Block_Pool_Config) -> Allocator_Error {
	if pool == nil do return .Invalid_Handle
	if config.block_bytes < BLOCK_ALIGNMENT || config.block_bytes % BLOCK_ALIGNMENT != 0 {
		return .Invalid_Argument
	}

	if config.keep < 0 do return .Invalid_Argument
	pool^ = {
		block_bytes = config.block_bytes,
		keep        = config.keep,
		backing     = tree_backing(config.backing),
		gauge       = config.gauge,
		serialized  = config.serialized,
	}

	return .None
}

block_pool_create :: proc(
	config: Block_Pool_Config,
	allocator: mem.Allocator,
) -> (
	^Block_Pool,
	Allocator_Error,
) {
	pool, refused := new(Block_Pool, tree_backing(allocator))

	if refused != nil do return nil, .Exhausted
	if error := block_pool_init(pool, config); error != .None {
		free(pool, tree_backing(allocator))
		return nil, error
	}

	return pool, .None
}

block_pool_release :: proc(owner: ^^Block_Pool, allocator: mem.Allocator) {
	pool := owner^

	if pool == nil do return
	owner^ = nil
	block_pool_destroy(pool)
	free(pool, tree_backing(allocator))
}

block_pool_init_fixed :: proc(
	pool: ^Block_Pool,
	region: []u8,
	block_bytes: int,
	keep: int,
	overflow: ^Block_Overflow,
) -> Allocator_Error {
	if pool == nil do return .Invalid_Handle
	if !block_region_valid(region, block_bytes) do return .Invalid_Argument
	if overflow != nil && overflow.block_bytes != block_bytes do return .Invalid_Argument
	count := len(region) / block_bytes

	if keep < count do return .Invalid_Argument
	if overflow == nil && keep != count do return .Invalid_Argument
	spare, threaded := block_slots_thread(region, block_bytes)
	pool^ = {
		block_bytes  = block_bytes,
		keep         = keep,
		own          = count,
		backing      = tree_backing({}),
		fixed        = true,
		overflow     = overflow,
		batch        = block_pool_batch(keep),
		spare        = spare,
		spares       = threaded,
		idle         = threaded,
		first_ticket = max(u64),
		first_woken  = max(u64),
		least        = max(u64),
	}

	assert(pool.spares == count)
	return .None
}

block_pool_batch :: proc(keep: int) -> int {
	return clamp(keep / 2, 1, BLOCK_STEAL_BATCH)
}

block_overflow_init :: proc(
	overflow: ^Block_Overflow,
	region: []u8,
	block_bytes: int,
) -> Allocator_Error {
	if overflow == nil do return .Invalid_Handle
	if !block_region_valid(region, block_bytes) do return .Invalid_Argument
	spare, count := block_slots_thread(region, block_bytes)
	overflow^ = {
		block_bytes = block_bytes,
		spare       = spare,
		spares      = count,
		count       = count,
	}

	return .None
}

block_overflow_init_on_demand :: proc(
	overflow: ^Block_Overflow,
	region: []u8,
	block_bytes: int,
	next: []u32,
	keep: int,
	gauge: ^i64,
) -> Allocator_Error {
	if overflow == nil do return .Invalid_Handle
	if !block_region_valid(region, block_bytes) || len(region) == 0 do return .Invalid_Argument
	count := len(region) / block_bytes

	if len(next) != count || keep < 0 do return .Invalid_Argument
	overflow^ = { block_bytes = block_bytes, spares = count, count = count }
	block_demand_init(&overflow.demand, region, block_bytes, next, keep, gauge)
	return .None
}

block_region_valid :: proc(region: []u8, block_bytes: int) -> bool {
	if block_bytes < BLOCK_ALIGNMENT || block_bytes % BLOCK_ALIGNMENT != 0 do return false
	if uintptr(raw_data(region)) % BLOCK_ALIGNMENT != 0 do return false
	return len(region) % block_bytes == 0
}

block_slots_thread :: proc(region: []u8, block_bytes: int) -> (^Block_Link, int) {
	count := len(region) / block_bytes
	head: ^Block_Link

	for index := count - 1; index >= 0; index -= 1 {
		slot := region[index * block_bytes:][:block_bytes]
		link := cast(^Block_Link)raw_data(slot)
		sanitizer.address_unpoison(slot[:size_of(Block_Link)])
		link.next = head
		head = link
		sanitizer.address_poison(slot[size_of(Block_Link):])
	}

	return head, count
}

block_pool_steal :: proc(pool: ^Block_Pool, want: int, least := 1) -> int {
	overflow := pool.overflow

	if overflow == nil || want <= 0 do return 0
	if sync.atomic_load(&overflow.spares) < least do return 0
	sync.mutex_lock(&overflow.mu)

	if overflow.spares < least {
		sync.mutex_unlock(&overflow.mu)
		return 0
	}

	stolen := 0

	for stolen < want {
		link := block_overflow_next(overflow)

		if link == nil do break
		link.next = pool.spare
		pool.spare = link
		stolen += 1
	}

	sync.atomic_store(&overflow.spares, overflow.spares - stolen)
	assert(overflow.spares >= 0)
	sync.mutex_unlock(&overflow.mu)
	pool.spares += stolen
	pool.stats.stolen += stolen
	return stolen
}

block_overflow_next :: proc(overflow: ^Block_Overflow) -> ^Block_Link {
	link := overflow.spare

	if link == nil do return block_demand_take(&overflow.demand)
	overflow.spare = link.next
	return link
}

block_overflow_put :: proc(
	overflow: ^Block_Overflow,
	first, last: ^Block_Link,
	count: int,
) {
	assert(count > 0)
	sync.mutex_lock(&overflow.mu)
	last.next = overflow.spare
	overflow.spare = first
	sync.atomic_store(&overflow.spares, overflow.spares + count)
	if block_demand_on(&overflow.demand) do block_overflow_trim(overflow)
	sync.mutex_unlock(&overflow.mu)
	block_overflow_wake(overflow, count)
}

block_overflow_trim :: proc(overflow: ^Block_Overflow) {
	demand := &overflow.demand

	for overflow.spares - demand.absents > demand.keep {
		link := overflow.spare
		overflow.spare = link.next
		block_demand_give(demand, link)
	}
}

block_overflow_wake :: proc(overflow: ^Block_Overflow, count: int) {
	if sync.atomic_load(&overflow.ordered) {
		block_overflow_wake_turn(overflow)
		return
	}

	woken := 0

	for _ in 0 ..< count * (len(overflow.pools) + 1) {
		if woken == count do return
		if sync.atomic_load(&overflow.waiting) == 0 do return
		least: ^Block_Pool

		for &pool in overflow.pools {
			ticket := sync.atomic_load(&pool.first_ticket)

			if ticket == max(u64) do continue
			if least == nil || ticket < sync.atomic_load(&least.first_ticket) do least = &pool
		}

		if least == nil do return
		woken += block_pool_wake(least, 1)
	}
}

block_overflow_wake_turn :: proc(overflow: ^Block_Overflow) {
	if sync.atomic_load(&overflow.waiting) == 0 do return
	least: ^Block_Pool
	queued, woken := max(u64), max(u64)

	for &pool in overflow.pools {
		ticket := sync.atomic_load(&pool.first_ticket)

		if ticket < queued {
			queued, least = ticket, &pool
		}

		woken = min(woken, sync.atomic_load(&pool.first_woken))
	}

	if least == nil || woken < queued do return
	block_pool_wake(least, 1)
}

block_pool_wake_more :: proc(pool: ^Block_Pool, count: int) {
	if pool.overflow != nil && sync.atomic_load(&pool.overflow.ordered) {
		block_overflow_wake_turn(pool.overflow)
		return
	}

	block_pool_wake(pool, count)
}

block_overflow_give :: proc(overflow: ^Block_Overflow, link: ^Block_Link) {
	block_overflow_put(overflow, link, link, 1)
}

block_pool_spill :: proc(pool: ^Block_Pool) -> int {
	if pool.spares <= max(pool.keep, pool.promised) do return 0
	assert(pool.overflow != nil)
	count := pool.spares - max(block_pool_spill_kept(pool), pool.promised)
	first, last := block_pool_cut(pool, count)
	pool.idle = min(pool.idle, pool.spares)
	pool.stats.spilled += count
	block_overflow_put(pool.overflow, first, last, count)
	return count
}

block_pool_cut :: proc(pool: ^Block_Pool, count: int) -> (first, last: ^Block_Link) {
	first = pool.spare
	last = first

	for _ in 1 ..< count {
		last = last.next
	}

	pool.spare = last.next
	pool.spares -= count
	return first, last
}

block_pool_spill_kept :: proc(pool: ^Block_Pool) -> int {
	if pool.keep > 2 * BLOCK_STEAL_BATCH do return pool.keep - pool.batch
	return min(pool.keep, pool.batch)
}

BLOCK_IDLE_PERIOD :: 1_000_000

block_pool_spill_idle :: proc(pool: ^Block_Pool, now_us: i64, vacant: bool) -> int {
	if !pool.fixed || pool.overflow == nil do return 0
	block_claim(pool)
	pool.promised = 0
	assert(pool.idle >= 0 && pool.idle <= pool.spares)
	if !vacant && now_us < pool.idle_due do return 0
	if sync.atomic_load(&pool.returned) != nil do block_pool_drain(pool)
	unused := pool.spares if vacant else (pool.idle + 1) / 2
	count := min(unused, pool.spares - pool.batch)
	pool.idle_due = now_us + BLOCK_IDLE_PERIOD

	if count <= 0 || sync.atomic_load(&pool.waiting) > 0 {
		pool.idle = pool.spares
		return 0
	}

	first, last := block_pool_cut(pool, count)
	pool.idle = pool.spares
	pool.stats.spilled_idle += count
	block_overflow_put(pool.overflow, first, last, count)
	return count
}

block_pool_spill_gathered :: proc(pool: ^Block_Pool) {
	if pool.keep != 0 || pool.overflow == nil || pool.spares == 0 do return
	_ = block_pool_spill(pool)
}

block_pool_ready :: proc(pool: ^Block_Pool, need: int) -> bool {
	if block_pool_gather(pool, need) do return true
	if pool.fixed do pool.stats.exhausted += 1
	return false
}

block_pool_promise :: proc(pool: ^Block_Pool, need: int) -> bool {
	assert(need >= 0)
	pool.promised = 0

	if !block_pool_ready(pool, need) {
		return false
	}

	pool.promised = need
	return true
}

block_pool_capacity :: proc(pool: ^Block_Pool) -> int {
	assert(pool.fixed, "only a pool over a region has a capacity")

	if pool.overflow == nil {
		return pool.own
	}

	return pool.own + pool.overflow.count
}

block_pool_ample :: proc(pool: ^Block_Pool) -> bool {
	return !pool.fixed || 4 * block_pool_reach(pool) >= block_pool_capacity(pool)
}

block_pool_has :: proc(pool: ^Block_Pool, need: int) -> bool {
	return block_pool_gather(pool, need)
}

block_pool_reach :: proc(pool: ^Block_Pool) -> int {
	if pool.overflow == nil do return pool.spares
	return pool.spares + sync.atomic_load(&pool.overflow.spares)
}

block_pool_gather :: proc(pool: ^Block_Pool, need: int) -> bool {
	block_claim(pool)
	if pool.spares < need do block_pool_drain(pool)
	if pool.spares < need && pool.fixed && pool.overflow != nil {
		shortfall := need - pool.spares
		elsewhere := sync.atomic_load(&pool.overflow.waiting) - sync.atomic_load(&pool.waiting)
		want := shortfall if elsewhere > 0 else max(pool.batch, shortfall)
		stolen := block_pool_steal(pool, want, shortfall)

		surplus := pool.spares - need

		if stolen > 0 && surplus > 0 && sync.atomic_load(&pool.waiting) > 0 {
			block_pool_wake_more(pool, min(stolen, surplus))
		}
	}

	return pool.spares >= need
}

block_pool_wait :: proc(
	pool: ^Block_Pool,
	waiter: ^Block_Waiter,
	need: int,
	ordered := false,
) -> bool {
	assert(pool.fixed)
	assert(waiter.wake != nil)
	if ordered && pool.overflow != nil do sync.atomic_store(&pool.overflow.ordered, true)
	sync.mutex_lock(&pool.wait_mu)
	if !waiter.queued {
		if waiter.ticket == 0 do waiter.ticket = block_pool_ticket(pool, waiter.class)
		if waiter.woken do block_pool_unwoken(pool, waiter)

		at := &pool.waiter

		for at^ != nil && at^.ticket < waiter.ticket {
			at = &at^.next
		}

		waiter.next = at^
		at^ = waiter
		waiter.queued = true
		block_pool_waiting(pool, 1, waiter.ticket)
		block_pool_publish(pool)
	}

	sync.mutex_unlock(&pool.wait_mu)

	returned := sync.atomic_load(&pool.returned) != nil
	overflowed := pool.overflow != nil && sync.atomic_load(&pool.overflow.spares) > 0

	if ordered && !block_pool_turn(pool, waiter) {
		block_pool_wake_ahead(pool, waiter, returned, overflowed)
		return true
	}

	if pool.spares < need && (returned || overflowed) do _ = block_pool_gather(pool, need)
	if pool.spares < need do return true
	return block_pool_unwait_ready(pool, waiter)
}

block_pool_wake_ahead :: proc(
	pool: ^Block_Pool,
	waiter: ^Block_Waiter,
	returned, overflowed: bool,
) {
	if pool.overflow == nil {
		sync.mutex_lock(&pool.wait_mu)
		behind := pool.waiter != nil && pool.waiter != waiter
		sync.mutex_unlock(&pool.wait_mu)

		if behind && (pool.spares > 0 || returned) do block_pool_wake(pool, 1)
		return
	}

	for &other in pool.overflow.pools {
		if &other != pool && sync.atomic_load(&other.least) < waiter.ticket {
			block_pool_spill_gathered(pool)
			break
		}
	}

	spares := pool.spares > 0 || sync.atomic_load(&pool.overflow.spares) > 0

	if spares || returned || overflowed do block_overflow_wake_turn(pool.overflow)
}

block_pool_turn :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) -> bool {
	least := block_pool_least(pool)

	for &other in (pool.overflow.pools if pool.overflow != nil else nil) {
		least = min(least, block_pool_least(&other))
	}

	if waiter.ticket == 0 do return least == max(u64)
	return waiter.ticket <= least
}

block_pool_least :: proc(pool: ^Block_Pool) -> u64 {
	return sync.atomic_load(&pool.least)
}

block_pool_publish :: proc(pool: ^Block_Pool) {
	sync.atomic_store(&pool.least, min(pool.first_ticket, pool.first_woken))
}

block_pool_ticket :: proc(pool: ^Block_Pool, class: u8 = 0) -> u64 {
	counter := &pool.tickets if pool.overflow == nil else &pool.overflow.tickets
	assert(u64(class) < BLOCK_WAIT_CLASSES)

	return u64(class) * BLOCK_CLASS_TICKETS + sync.atomic_add(counter, 1) + 1
}

block_pool_shed :: proc(
	pool: ^Block_Pool,
	class: u8,
	act: proc(waiter: ^Block_Waiter),
) -> bool {
	pools := pool.overflow.pools if pool.overflow != nil else ([^]Block_Pool)(pool)[:1]

	if pool.overflow != nil && sync.atomic_load(&pool.overflow.classes[class]) == 0 {
		return false
	}

	for &other in pools do sync.mutex_lock(&other.wait_mu)
	defer for &other in pools do sync.mutex_unlock(&other.wait_mu)

	home: ^Block_Pool
	newest: ^Block_Waiter

	for &other in pools {
		for w := other.waiter; w != nil; w = w.next {
			if block_ticket_class(w.ticket) != class do continue
			if newest != nil && w.ticket < newest.ticket do continue
			home, newest = &other, w
		}
	}

	if newest == nil do return false
	block_pool_unqueue(home, newest)
	block_pool_publish(home)
	act(newest)
	return true
}

BLOCK_WAIT_CLASSES :: 2
BLOCK_CLASS_TICKETS :: u64(1) << 62

block_ticket_class :: proc(ticket: u64) -> u8 {
	return u8(ticket / BLOCK_CLASS_TICKETS)
}

block_pool_waiting :: proc(pool: ^Block_Pool, delta: int, ticket: u64) {
	sync.atomic_add(&pool.waiting, delta)
	if pool.overflow != nil {
		sync.atomic_add(&pool.overflow.waiting, delta)
		sync.atomic_add(&pool.overflow.classes[block_ticket_class(ticket)], delta)
	}

	first := pool.waiter.ticket if pool.waiter != nil else max(u64)
	sync.atomic_store(&pool.first_ticket, first)
}

block_pool_woke :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) {
	at := &pool.woken

	for at^ != nil && at^.ticket < waiter.ticket {
		at = &at^.next
	}

	waiter.next = at^
	at^ = waiter
	waiter.woken = true
	sync.atomic_store(&pool.first_woken, pool.woken.ticket)
}

block_pool_unwoken :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) {
	at := &pool.woken

	for at^ != waiter {
		assert(at^ != nil)
		at = &at^.next
	}

	at^ = waiter.next
	waiter.next, waiter.woken = nil, false
	first := pool.woken.ticket if pool.woken != nil else max(u64)
	sync.atomic_store(&pool.first_woken, first)
}

block_pool_unwait_ready :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) -> bool {
	_ = block_pool_unwait(pool, waiter)
	return false
}

block_pool_unwait :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) -> (dequeued: bool) {
	sync.mutex_lock(&pool.wait_mu)
	defer sync.mutex_unlock(&pool.wait_mu)

	defer block_pool_publish(pool)
	if waiter.woken do block_pool_unwoken(pool, waiter)
	if !waiter.queued do return false
	block_pool_unqueue(pool, waiter)
	return true
}

block_pool_unqueue :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) {
	assert(waiter.queued)
	at := &pool.waiter

	for at^ != waiter {
		assert(at^ != nil)
		at = &at^.next
	}

	at^ = waiter.next
	waiter.next, waiter.queued = nil, false
	block_pool_waiting(pool, -1, waiter.ticket)
}

block_pool_wait_end :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) {
	dequeued := block_pool_unwait(pool, waiter)
	woken := !dequeued && waiter.ticket != 0

	waiter.ticket = 0
	block_pool_spill_gathered(pool)
	if !woken do return
	if pool.overflow != nil && sync.atomic_load(&pool.overflow.ordered) {
		if sync.atomic_load(&pool.overflow.spares) > 0 do block_overflow_wake_turn(pool.overflow)
		return
	}

	if sync.atomic_load(&pool.waiting) > 0 {
		home := pool.spares > 0 || sync.atomic_load(&pool.returned) != nil

		if home do block_pool_wake(pool, 1)
	}

	overflow := pool.overflow

	if overflow != nil && sync.atomic_load(&overflow.spares) > 0 {
		block_overflow_wake(overflow, 1)
	}
}

block_pool_wake :: proc(pool: ^Block_Pool, count: int) -> int {
	sync.mutex_lock(&pool.wait_mu)
	defer sync.mutex_unlock(&pool.wait_mu)
	woken := 0

	defer block_pool_publish(pool)
	for woken < count && pool.waiter != nil {
		waiter := pool.waiter
		pool.waiter = waiter.next
		waiter.next, waiter.queued = nil, false
		block_pool_waiting(pool, -1, waiter.ticket)
		block_pool_woke(pool, waiter)
		block_pool_publish(pool)
		if waiter.wake(waiter.user) {
			woken += 1
		} else {
			block_pool_unwoken(pool, waiter)
		}
	}

	return woken
}

block_pool_destroy :: proc(pool: ^Block_Pool) {
	ensure(block_pool_out(pool) == 0, "budget: a block pool destroyed with blocks out")
	ensure(sync.atomic_load(&pool.waiting) == 0, "budget: a block pool destroyed with waiters")
	ensure(pool.woken == nil, "budget: a block pool destroyed with woken waiters")
	ensure(sync.atomic_load(&pool.pledged) == 0, "budget: a block pool destroyed with pledges")
	block_pool_drain(pool)
	for !pool.fixed && pool.spare != nil {
		link := pool.spare
		pool.spare = link.next
		block_free(pool, link)
	}

	when ODIN_TEST {
		delete(pool.held)
	}

	pool^ = {}
}

block_take :: proc(pool: ^Block_Pool) -> ([^]u8, Error) {
	if pool.fixed {
		if pool.spares > pool.idle {
			block_claim(pool)
		} else if pool.spares > 0 {
			block_claim(pool)
			pool.idle = pool.spares - 1
		} else if !block_pool_ready(pool, 1) {
			return nil, Allocator_Error.Exhausted
		}

	} else {
		block_claim(pool)
		if pool.spare == nil do block_pool_drain(pool)
	}

	if pool.spare != nil {
		link := pool.spare
		pool.spare = link.next
		pool.spares -= 1
		pool.promised = max(pool.promised - 1, 0)
		pool.stats.reused += 1
		block_out_add(pool, 1)
		block := cast([^]u8)link
		sanitizer.address_unpoison(block[:pool.block_bytes])
		block_held_check(pool, block, true)
		return block, nil
	}

	assert(!pool.fixed)
	storage, error := mem.alloc_bytes_non_zeroed(pool.block_bytes, BLOCK_ALIGNMENT, pool.backing)

	if error != nil || len(storage) != pool.block_bytes || raw_data(storage) == nil {
		if raw_data(storage) != nil do _ = mem.free_bytes(storage, pool.backing)
		if error == nil do error = .Out_Of_Memory
		return nil, error
	}

	gauge_add(pool.gauge, i64(pool.block_bytes))
	pool.stats.fresh += 1
	block_out_add(pool, 1)
	block_held_check(pool, raw_data(storage), true)
	return raw_data(storage), nil
}

block_take_all :: proc(pool: ^Block_Pool, blocks: [][^]u8) -> Error {
	if len(blocks) == 0 do return nil
	if !pool.fixed {
		for &block, index in blocks {
			taken, error := block_take(pool)

			if error != nil {
				block_give_all(pool, blocks[:index])
				return error
			}

			block = taken
		}

		return nil
	}

	if !block_pool_ready(pool, len(blocks)) do return Allocator_Error.Exhausted

	for &block in blocks {
		link := pool.spare
		pool.spare = link.next
		block = cast([^]u8)link
		sanitizer.address_unpoison(block[:pool.block_bytes])
		block_held_check(pool, block, true)
	}

	pool.spares -= len(blocks)
	pool.idle = min(pool.idle, pool.spares)
	pool.stats.reused += len(blocks)
	block_out_add(pool, len(blocks))
	return nil
}

block_out_add :: proc(pool: ^Block_Pool, n: int) {
	out := pool.out + n
	intrinsics.atomic_store_explicit(&pool.out, out, .Relaxed)
	now := out - sync.atomic_load(&pool.away)

	if now > pool.peak do intrinsics.atomic_store_explicit(&pool.peak, now, .Relaxed)
}

block_give :: proc(pool: ^Block_Pool, block: [^]u8) {
	assert(block != nil)
	block_held_check(pool, block, false)
	link := cast(^Block_Link)block
	sanitizer.address_unpoison(block[:size_of(Block_Link)])
	sanitizer.address_poison(block[size_of(Block_Link):pool.block_bytes])

	if block_pool_home(pool) {
		pool.stats.given_home += 1
		block_out_add(pool, -1)
		block_give_home(pool, link)
		return
	}

	sync.atomic_add(&pool.stats.given_away, 1)
	if block_pool_lend(pool) {
		block_overflow_put(pool.overflow, link, link, 1)
		sync.atomic_add(&pool.away, 1)
		return
	}

	head := sync.atomic_load(&pool.returned)

	for {
		link.next = head
		previous, swapped := sync.atomic_compare_exchange_weak(&pool.returned, head, link)

		if swapped do break
		head = previous
	}

	sync.atomic_add(&pool.away, 1)
	if pool.fixed && sync.atomic_load(&pool.waiting) > 0 do block_pool_wake(pool, 1)
}

block_give_all :: proc(pool: ^Block_Pool, blocks: [][^]u8) {
	if len(blocks) == 0 do return
	if !pool.fixed || sync.atomic_load(&pool.owner) != block_thread_identity() {
		for block in blocks do block_give(pool, block)
		return
	}

	first, last: ^Block_Link

	for block in blocks {
		assert(block != nil)
		block_held_check(pool, block, false)
		sanitizer.address_unpoison(block[:size_of(Block_Link)])
		sanitizer.address_poison(block[size_of(Block_Link):pool.block_bytes])
		link := cast(^Block_Link)block
		link.next = first
		if first == nil do last = link
		first = link
	}

	count := len(blocks)
	pool.stats.given_home += count
	block_out_add(pool, -count)
	waiting := sync.atomic_load(&pool.waiting)

	if block_pool_lend(pool) {
		pool.stats.spilled += count
		block_overflow_put(pool.overflow, first, last, count)
		return
	}

	last.next = pool.spare
	pool.spare = first
	pool.spares += count
	if block_pool_spill(pool) > 0 do return
	if waiting > 0 do block_pool_wake(pool, count)
}

block_pool_lend :: proc(pool: ^Block_Pool) -> bool {
	if !pool.fixed || pool.overflow == nil do return false
	if block_demand_on(&pool.overflow.demand) do return true
	if sync.atomic_load(&pool.waiting) > 0 do return false
	return sync.atomic_load(&pool.overflow.waiting) > 0
}

block_give_home :: proc(pool: ^Block_Pool, link: ^Block_Link) {
	if !pool.fixed {
		if pool.spares < pool.keep {
			link.next = pool.spare
			pool.spare = link
			pool.spares += 1
			return
		}

		block_free(pool, link)
		return
	}

	waiting := sync.atomic_load(&pool.waiting)

	if block_pool_lend(pool) {
		pool.stats.spilled += 1
		block_overflow_put(pool.overflow, link, link, 1)
		return
	}

	link.next = pool.spare
	pool.spare = link
	pool.spares += 1
	if block_pool_spill(pool) > 0 do return
	if waiting > 0 do block_pool_wake(pool, 1)
}

block_held_check :: proc(pool: ^Block_Pool, block: [^]u8, taken: bool) {
	when ODIN_TEST {
		key := uintptr(block)
		sync.mutex_lock(&pool.held_mu)
		defer sync.mutex_unlock(&pool.held_mu)

		if taken {
			ensure(!(key in pool.held), "budget: a block handed out while it is still out")
			if pool.held == nil {
				pool.held = make(map[uintptr]bool, tree_backing({}))
			}

			pool.held[key] = true
		} else {
			ensure(
				key in pool.held,
				"budget: a block given back twice, or never taken from this pool",
			)
			delete_key(&pool.held, key)
		}
	}
}

block_pool_out :: proc(pool: ^Block_Pool) -> int {
	out := intrinsics.atomic_load_explicit(&pool.out, .Relaxed)

	return out - sync.atomic_load(&pool.away)
}

block_pool_home :: proc(pool: ^Block_Pool) -> bool {
	return sync.atomic_load(&pool.owner) == block_thread_identity() || pool.serialized
}

block_claim :: proc(pool: ^Block_Pool) {
	if block_pool_home(pool) do return
	thread := block_thread_identity()
	_, claimed := sync.atomic_compare_exchange_strong(&pool.owner, 0, thread)

	ensure(claimed, "budget: a block pool taken from by a second thread")
}

block_pool_drain :: proc(pool: ^Block_Pool) {
	link := sync.atomic_exchange(&pool.returned, nil)

	for link != nil {
		next := link.next
		pool.stats.drained += 1

		if pool.fixed || pool.spares < pool.keep {
			link.next = pool.spare
			pool.spare = link
			pool.spares += 1
		} else {
			block_free(pool, link)
		}

		link = next
	}

	if pool.fixed do _ = block_pool_spill(pool)
}

block_free :: proc(pool: ^Block_Pool, link: ^Block_Link) {
	assert(!pool.fixed)
	pool.stats.freed += 1
	sanitizer.address_unpoison((cast([^]u8)link)[:pool.block_bytes])
	_ = mem.free_bytes((cast([^]u8)link)[:pool.block_bytes], pool.backing)
	gauge_add(pool.gauge, -i64(pool.block_bytes))
}

@(thread_local)
block_thread_mark: u8

block_thread_identity :: proc "contextless" () -> uintptr {
	return uintptr(&block_thread_mark)
}

gauge_add :: proc(gauge: ^i64, n: i64) {
	if gauge != nil && n != 0 do sync.atomic_add(gauge, n)
}
