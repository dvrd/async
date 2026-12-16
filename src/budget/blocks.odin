package budget

import "base:intrinsics"
import "base:sanitizer"
import "core:mem"
import "core:sync"

// A thread's spare blocks of one size, taken from backing and kept for reuse,
// so the arenas that draw on the pool call no allocator in the steady state.
//
// A pool is bound to one thread: the first to take from it owns it for good,
// and only the owner takes (a worker's pool, used by that worker's tasks). A
// take from another thread would race the owner's spare list without a
// lock, so block_claim stops it with ensure, deliberately kept under
// -disable-assert. A block given back on the owner joins its spares; one
// given back on another thread goes onto returned, a lock-free stack the
// owner drains when its spares run out. Spares past keep go back to
// backing, so a pool does not stay at its peak.
//
// gauge, when set, counts every block the pool took from backing that no
// scope charges: its spares, the returned ones and those an unmanaged arena
// holds. An arena that charges a scope for a block takes it off the gauge
// for as long as it holds it. The pool adds to it atomically, from any
// thread.
//
// A fixed pool (block_pool_init_fixed) is the static form (plan 148): its
// blocks are slots of a region reserved at startup, and it never calls an
// allocator for one. When its spares and the returned blocks run out it
// takes a batch from its overflow, the blocks a sharded pool shares among
// its workers; with none there, block_take is .Exhausted. Spares past keep,
// a worker's share, go to the overflow in one batch, so a worker caches at
// most its share and every block past the shares is in the overflow, where
// any worker reaches it. Its gauge counts nothing on its own: the region's
// owner counts the region once, and an arena that charges a scope still
// takes what it holds off the gauge.
//
// A fixed pool's taker that found it empty may wait for a block
// (block_pool_wait). Each waiter holds a ticket, from its overflow's counter
// when it has one, taken when its wait begins and kept until it ends
// (block_pool_wait_end), so it keeps its place however often it is woken
// and finds too few. Each block that comes back wakes the waiter with the
// least ticket that can take it: given on the owner or on another thread,
// the pool's own first; put into the overflow by any shard, the least across
// the shards. One block, one waiter; a waiter whose wake finds its taker
// gone passes the block to the next. No waiter polls.
Block_Pool :: struct {
	block_bytes: int,
	keep:        int,
	backing:     mem.Allocator,
	gauge:       ^i64,
	fixed:       bool,
	overflow:    ^Block_Overflow,
	// Fixed mode, with an overflow: the blocks taken from it, or given back
	// to it, at once; at least one and at most keep / 2 (block_pool_batch).
	batch:       int,
	// Fixed mode: where an arena takes a block larger than block_bytes, one
	// slot per block (arena_take_block). nil refuses such a block.
	large:       ^Block_Pool,
	// The owner thread's block_thread_identity; zero until the first take.
	// Atomic.
	owner:       uintptr,
	spare:       ^Block_Link,
	spares:      int,
	// Pushed by other threads, drained by the owner. Atomic.
	returned:    ^Block_Link,
	// Blocks taken, less those given back on the owner: written by the owner
	// alone, so its takes and gives lock nothing, with relaxed atomic stores
	// so another thread may read them (block_pool_out, sharded_pool_view).
	// away counts the blocks given back on other threads, atomically; out -
	// away is what is out.
	out:         int,
	away:        int,
	// The most blocks out at once, as the owner saw it at its takes. Written
	// as out is.
	peak:        int,
	stats:       Block_Pool_Stats,
	// The waiters for a block, least ticket first, under wait_mu; waiting is
	// their count and first_ticket the first's ticket (max(u64) for none),
	// both atomic, so a give, and an overflow choosing a pool, read them
	// without the lock.
	wait_mu:      sync.Mutex,
	waiter:       ^Block_Waiter,
	waiting:      int,
	first_ticket: u64,
	// The waiters woken for blocks that have yet to take them or end their
	// wait, least ticket first, under wait_mu; first_woken is the first's
	// ticket (max(u64) for none), atomic. They keep their place in the
	// order an ordered taker follows (block_pool_turn).
	woken:        ^Block_Waiter,
	first_woken:  u64,
	// The least ticket of the queued and woken waiters together, max(u64)
	// for none: published once per change under wait_mu, after both lists
	// are as they will stay, so a reader never sees a waiter in neither
	// (block_pool_turn). Atomic.
	least:        u64,
	// Fixed mode without an overflow: the waiters' tickets.
	tickets:      u64,
	// Test builds only: the blocks out, so a block given back twice, or
	// handed out while it is still out, fails at once (block_held_check).
	held:        map[uintptr]bool,
	held_mu:     sync.Mutex,
}

// Where a pool's blocks came from and went, since it began. The owner's
// counts are plain; given_away is atomic.
Block_Pool_Stats :: struct {
	// Taken from the backing, or from the spares.
	fresh, reused: int,
	// Given back on the owner thread, or on another (onto returned).
	given_home, given_away: int,
	// Drained from returned into the spares, and freed to the backing.
	drained, freed: int,
	// Fixed mode: taken from the overflow and given to it, and the takes
	// that found no block (.Exhausted).
	stolen, spilled, exhausted: int,
}

Block_Link :: struct {
	next: ^Block_Link,
}

// One taker waiting for a fixed pool's blocks (block_pool_wait). wake runs
// once a block came back, from any thread and under the pool's wait_mu, so
// it must only schedule the taker (a task wake), never take or give; false
// says the taker cannot run (it is gone), and the block passes on. The
// waiter belongs to its taker, which ends its wait (block_pool_wait_end) as
// soon as it stops waiting, and before it goes. ticket is zero between
// waits.
Block_Waiter :: struct {
	next:   ^Block_Waiter,
	wake:   proc(user: rawptr) -> bool,
	user:   rawptr,
	ticket: u64,
	queued: bool,
	// A later class waits behind every waiter of an earlier one, in ticket
	// order within its own (block_pool_ticket): 0 first. Set by the taker
	// before its wait begins; a wait in progress keeps the class it began
	// with.
	class:  u8,
	// On its pool's woken list (Block_Pool.woken).
	woken:  bool,
}

// Every block's alignment: a cache line.
BLOCK_ALIGNMENT :: 64

// The most blocks a fixed pool takes from its overflow at once, or gives
// back past its keep: one lock per batch, not per block. A smaller pool's
// batch is half its keep (block_pool_batch).
BLOCK_STEAL_BATCH :: 16

// The shared part of a sharded fixed pool: the blocks no worker caches. A
// worker whose own ran out takes a batch at a time under mu (only what it
// lacks while a waiter of another worker queues), and a worker past its
// keep gives its surplus back here in one batch, which wakes the waiters
// with the least tickets across the pools.
Block_Overflow :: struct {
	mu:          sync.Mutex,
	block_bytes: int,
	spare:       ^Block_Link,
	// Its blocks now; written under mu, read without it (atomic) so an
	// empty overflow costs a taker no lock.
	spares:      int,
	// The slots the overflow began with.
	count:       int,
	// The shards whose waiters a put wakes (sharded_pool_init).
	pools:       []Block_Pool,
	// The waiters' tickets, and how many wait across the shards. Atomic.
	tickets:     u64,
	waiting:     int,
}

Block_Pool_Config :: struct {
	block_bytes: int,
	// The most spare blocks kept; zero keeps none, so every block given back
	// returns to the backing at once.
	keep:        int,
	// Zero selects the process heap. Must free from any thread.
	backing:     mem.Allocator,
	gauge:       ^i64,
}

// .Invalid_Argument for a block smaller than a Block_Link or not a multiple
// of BLOCK_ALIGNMENT, or a negative keep.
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
	}

	return .None
}

// A fixed pool over region, a run of block_bytes slots (a Memory_Plan's
// slice of a Region): every slot is a spare from the start. keep, at least
// their count, is the most spares it caches: past it, the surplus goes to
// overflow, which is then required. overflow, when set, is shared with the
// other shards of one pool (block_overflow_init); region may then be empty.
// Takes no allocator for a block: backing serves the test builds'
// double-give check alone. .Invalid_Argument for a block size
// block_pool_init refuses, a region that is not aligned to BLOCK_ALIGNMENT
// or not a whole number of slots, or a keep below the slots or, without an
// overflow, other than them.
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
		backing      = tree_backing({}),
		fixed        = true,
		overflow     = overflow,
		batch        = block_pool_batch(keep),
		spare        = spare,
		spares       = threaded,
		first_ticket = max(u64),
		first_woken  = max(u64),
		least        = max(u64),
	}

	assert(pool.spares == count)
	return .None
}

// A shard's batch: half its keep, at least one block, at most
// BLOCK_STEAL_BATCH. A small pool's shard so never takes more than half its
// share from the overflow at once.
block_pool_batch :: proc(keep: int) -> int {
	return clamp(keep / 2, 1, BLOCK_STEAL_BATCH)
}

// The overflow of a sharded fixed pool over region (see
// block_pool_init_fixed). pools, the shards whose waiters its puts wake, may
// be set after.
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

block_region_valid :: proc(region: []u8, block_bytes: int) -> bool {
	if block_bytes < BLOCK_ALIGNMENT || block_bytes % BLOCK_ALIGNMENT != 0 do return false
	if uintptr(raw_data(region)) % BLOCK_ALIGNMENT != 0 do return false
	return len(region) % block_bytes == 0
}

// Threads a free list through region's slots, first slot first, and poisons
// each slot but its link for the address sanitizer, as block_give does.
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

// Moves up to want blocks from the overflow to the pool's spares, and
// returns how many; none unless the overflow holds at least least of them,
// so a taker that needs several at once never strands a part of them in
// its own spares, where only its shard reaches them. An overflow that reads
// empty is not locked. On the owner thread.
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
		link := overflow.spare

		if link == nil do break
		overflow.spare = link.next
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

// Puts count blocks, the chain first..last, into the overflow at once, then
// wakes as many waiters, the least tickets across its pools first.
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
	sync.mutex_unlock(&overflow.mu)
	block_overflow_wake(overflow, count)
}

// Wakes up to count waiters across the overflow's pools, each time the one
// whose first waiter holds the least ticket. A pool whose waiters all left
// meanwhile wakes none and is passed over; the scan is bounded by the pools
// times the wakes.
block_overflow_wake :: proc(overflow: ^Block_Overflow, count: int) {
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

// One block's way back into the overflow (a test, or a host that keeps
// blocks of its own).
block_overflow_give :: proc(overflow: ^Block_Overflow, link: ^Block_Link) {
	block_overflow_put(overflow, link, link, 1)
}

// Gives a fixed pool's spares past keep to its overflow in one batch,
// keeping min(keep, batch): a burst's blocks go back where any worker takes
// them, and the next take finds a batch here still. Returns how many went;
// the overflow woke as many waiters for them.
block_pool_spill :: proc(pool: ^Block_Pool) -> int {
	if pool.spares <= pool.keep do return 0
	assert(pool.overflow != nil)
	kept := min(pool.keep, pool.batch)
	count := pool.spares - kept
	first := pool.spare
	last := first

	for _ in 1 ..< count {
		last = last.next
	}

	pool.spare = last.next
	pool.spares = kept
	pool.stats.spilled += count
	block_overflow_put(pool.overflow, first, last, count)
	return count
}

// Gives all of a shared pool's spares (keep 0, sharded_pool_init_shared) to
// its overflow: blocks gathered for a take that did not happen go back
// where every shard's waiter reaches them. On the owner thread.
block_pool_spill_gathered :: proc(pool: ^Block_Pool) {
	if pool.keep != 0 || pool.overflow == nil || pool.spares == 0 do return
	_ = block_pool_spill(pool)
}

// Whether need blocks are at hand: drains the returned ones and steals from
// the overflow when the spares fall short, a batch, or only the shortfall
// while a waiter of another shard queues for the rest. Takes nothing. On the
// owner thread; a fixed pool that falls short counts it as exhausted.
block_pool_ready :: proc(pool: ^Block_Pool, need: int) -> bool {
	if block_pool_gather(pool, need) do return true
	if pool.fixed do pool.stats.exhausted += 1
	return false
}

// block_pool_ready for a taker that does not need the blocks (an
// opportunistic look): a shortfall is not counted as exhausted.
block_pool_has :: proc(pool: ^Block_Pool, need: int) -> bool {
	return block_pool_gather(pool, need)
}

block_pool_gather :: proc(pool: ^Block_Pool, need: int) -> bool {
	block_claim(pool)
	if pool.spares < need do block_pool_drain(pool)
	if pool.spares < need && pool.fixed && pool.overflow != nil {
		shortfall := need - pool.spares
		elsewhere := sync.atomic_load(&pool.overflow.waiting) - sync.atomic_load(&pool.waiting)
		want := shortfall if elsewhere > 0 else max(pool.batch, shortfall)
		// All or nothing: the shortfall, or none.
		stolen := block_pool_steal(pool, want, shortfall)

		// More than the taker needs: one of its own waiters for each block beyond.
		surplus := pool.spares - need

		if stolen > 0 && surplus > 0 && sync.atomic_load(&pool.waiting) > 0 {
			block_pool_wake(pool, min(stolen, surplus))
		}
	}

	return pool.spares >= need
}

// Queues waiter for the pool's next blocks, in ticket order: a waiter whose
// wait begins takes the next ticket, one woken that found too few keeps
// its own, and so its place. Then looks again for need blocks: a block
// given back between the taker's look and the queueing would wake no one.
// false: they are there and the waiter is not queued (its ticket stays
// until block_pool_wait_end); take them now. On the owner thread.
block_pool_wait :: proc(
	pool: ^Block_Pool,
	waiter: ^Block_Waiter,
	need: int,
	ordered := false,
) -> bool {
	assert(pool.fixed)
	assert(waiter.wake != nil)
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
		block_pool_waiting(pool, 1)
		block_pool_publish(pool)
	}

	sync.mutex_unlock(&pool.wait_mu)

	// waiting is visible before this look: a give that follows it wakes us.
	// Blocks given back or put into the overflow between the taker's look
	// and the queueing are gathered now: if need of them are here, the
	// taker takes them; if fewer, it stays queued, so a wait for several
	// blocks is never answered by fewer (the next give wakes it again).
	// ordered: only in the taker's turn (block_pool_turn); blocks there in
	// another waiter's turn are left where they are, and that waiter is
	// woken for them.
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

// Blocks are there, but not in waiter's turn: wakes the waiter whose turn
// it is when that one is queued, not woken already (the first of its own
// queue for the pool's own blocks, the least ticket across the shards for
// the overflow's).
block_pool_wake_ahead :: proc(
	pool: ^Block_Pool,
	waiter: ^Block_Waiter,
	returned, overflowed: bool,
) {
	sync.mutex_lock(&pool.wait_mu)
	behind := pool.waiter != nil && pool.waiter != waiter
	sync.mutex_unlock(&pool.wait_mu)

	if behind && (pool.spares > 0 || returned) do block_pool_wake(pool, 1)
	if pool.overflow == nil do return

	for &other in pool.overflow.pools {
		if &other != pool && sync.atomic_load(&other.least) < waiter.ticket {
			// The turn is another shard's: what this one gathered goes where
			// that shard reaches it.
			block_pool_spill_gathered(pool)
			if overflowed || sync.atomic_load(&pool.overflow.spares) > 0 {
				block_overflow_wake(pool.overflow, 1)
			}

			return
		}
	}
}

// Whether the taker that waiter belongs to may take the pool's blocks now,
// in ticket order across the pool and its overflow's shards: one without a
// ticket only while no waiter is queued or woken; one with a ticket only
// while it holds the least of the queued and woken waiters'. So blocks that
// come back go to the longest waiter, and a taker that never waited, the
// giver of those blocks included, queues behind the waiters. A woken waiter
// keeps its place until it took its blocks or ended its wait. On the owner
// thread.
block_pool_turn :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) -> bool {
	least := block_pool_least(pool)

	for &other in (pool.overflow.pools if pool.overflow != nil else nil) {
		least = min(least, block_pool_least(&other))
	}

	if waiter.ticket == 0 do return least == max(u64)
	return waiter.ticket <= least
}

// The least ticket of the pool's queued and woken waiters; max(u64) for none.
block_pool_least :: proc(pool: ^Block_Pool) -> u64 {
	return sync.atomic_load(&pool.least)
}

// Under wait_mu, once the queue and the woken list are as they stay: the
// least ticket of both, for readers without the lock.
block_pool_publish :: proc(pool: ^Block_Pool) {
	sync.atomic_store(&pool.least, min(pool.first_ticket, pool.first_woken))
}

// The next ticket: the overflow's, shared by its shards, or the pool's own.
block_pool_ticket :: proc(pool: ^Block_Pool, class: u8 = 0) -> u64 {
	counter := &pool.tickets if pool.overflow == nil else &pool.overflow.tickets
	assert(u64(class) < BLOCK_WAIT_CLASSES)

	return u64(class) * BLOCK_CLASS_TICKETS + sync.atomic_add(counter, 1) + 1
}

// Finds the newest queued waiter of class across the pool and its
// overflow's shards (the greatest ticket), passing over those skip says
// to, and calls act with it under its pool's wait_mu, as a wake runs: act
// must only schedule its taker (cancel it, say), never take or give. False
// when there is none.
block_pool_newest :: proc(
	pool: ^Block_Pool,
	class: u8,
	skip: proc(waiter: ^Block_Waiter) -> bool,
	act: proc(waiter: ^Block_Waiter),
) -> bool {
	pools := pool.overflow.pools if pool.overflow != nil else ([^]Block_Pool)(pool)[:1]

	for _ in 0 ..< 2 {
		newest: ^Block_Pool
		ticket: u64

		for &other in pools {
			sync.mutex_lock(&other.wait_mu)
			for w := other.waiter; w != nil; w = w.next {
				if block_ticket_class(w.ticket) != class do continue
				if w.ticket <= ticket || skip(w) do continue
				newest, ticket = &other, w.ticket
			}

			sync.mutex_unlock(&other.wait_mu)
		}

		if newest == nil do return false
		sync.mutex_lock(&newest.wait_mu)
		defer sync.mutex_unlock(&newest.wait_mu)

		// Still queued, and still the one: else look again, once.
		for w := newest.waiter; w != nil; w = w.next {
			if w.ticket == ticket && !skip(w) {
				act(w)
				return true
			}
		}
	}

	return false
}

// The classes of waiters (Block_Waiter.class), and the tickets each spans:
// a class's tickets all sort after an earlier class's, so the one order of
// tickets puts every waiter of class 0 ahead of class 1, FIFO within each.
BLOCK_WAIT_CLASSES :: 2
BLOCK_CLASS_TICKETS :: u64(1) << 62

// The class of a waiter's ticket.
block_ticket_class :: proc(ticket: u64) -> u8 {
	return u8(ticket / BLOCK_CLASS_TICKETS)
}

// Under wait_mu: the counts after delta waiters came or went, and the first
// ticket.
block_pool_waiting :: proc(pool: ^Block_Pool, delta: int) {
	sync.atomic_add(&pool.waiting, delta)
	if pool.overflow != nil do sync.atomic_add(&pool.overflow.waiting, delta)
	first := pool.waiter.ticket if pool.waiter != nil else max(u64)
	sync.atomic_store(&pool.first_ticket, first)
}

// Under wait_mu: puts waiter, just taken out of the queue for a wake, on
// the woken list in ticket order.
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

// Under wait_mu: takes waiter off the woken list.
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

// Takes waiter out of the queue, if it is there, and says whether it was:
// decided under wait_mu, the lock block_pool_wake dequeues under, so a wake
// racing it is seen. Its ticket stays, for a wait that goes on. From the
// waiter's thread.
block_pool_unwait :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) -> (dequeued: bool) {
	sync.mutex_lock(&pool.wait_mu)
	defer sync.mutex_unlock(&pool.wait_mu)

	defer block_pool_publish(pool)
	if waiter.woken do block_pool_unwoken(pool, waiter)
	if !waiter.queued do return false
	at := &pool.waiter

	for at^ != waiter {
		assert(at^ != nil)
		at = &at^.next
	}

	at^ = waiter.next
	waiter.next, waiter.queued = nil, false
	block_pool_waiting(pool, -1)
	return true
}

// Ends a wait: out of the queue, and its ticket given up, so the next wait
// queues behind those already waiting. The taker calls it as soon as it
// stops waiting, whether it got its blocks or goes: a waiter left queued
// would take a later block's wake from one that waits. From the waiter's
// thread.
block_pool_wait_end :: proc(pool: ^Block_Pool, waiter: ^Block_Waiter) {
	// Woken for a block: out of the queue already when the unwait looked,
	// under the lock the wake dequeued it under, its ticket still held. One
	// that goes without taking would leave that block's wake with no one,
	// so the wake passes on to the next waiter that blocks are left for.
	dequeued := block_pool_unwait(pool, waiter)
	woken := !dequeued && waiter.ticket != 0

	waiter.ticket = 0
	// A shared pool keeps nothing: what the wait gathered, and did not take,
	// goes back where every shard's waiter reaches it.
	block_pool_spill_gathered(pool)
	if !woken do return
	if sync.atomic_load(&pool.waiting) > 0 {
		home := pool.spares > 0 || sync.atomic_load(&pool.returned) != nil

		if home do block_pool_wake(pool, 1)
	}

	overflow := pool.overflow

	if overflow != nil && sync.atomic_load(&overflow.spares) > 0 {
		block_overflow_wake(overflow, 1)
	}
}

// Wakes up to count waiters, least ticket first, and returns how many. A
// waiter whose wake fails (its taker is gone) leaves the queue and the block
// goes to the next. From any thread.
block_pool_wake :: proc(pool: ^Block_Pool, count: int) -> int {
	sync.mutex_lock(&pool.wait_mu)
	defer sync.mutex_unlock(&pool.wait_mu)
	woken := 0

	defer block_pool_publish(pool)
	for woken < count && pool.waiter != nil {
		waiter := pool.waiter
		pool.waiter = waiter.next
		waiter.next, waiter.queued = nil, false
		block_pool_waiting(pool, -1)
		// On the woken list before its taker can run, and published, so no
		// reader sees it in neither list; off it again when the taker is gone.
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

// Frees every spare and returned block. No block may be out, and no taker
// wait. A fixed pool frees nothing: its blocks are the region's, which its
// owner releases whole.
block_pool_destroy :: proc(pool: ^Block_Pool) {
	ensure(block_pool_out(pool) == 0, "budget: a block pool destroyed with blocks out")
	ensure(sync.atomic_load(&pool.waiting) == 0, "budget: a block pool destroyed with waiters")
	ensure(pool.woken == nil, "budget: a block pool destroyed with woken waiters")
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

// A block of block_bytes, not zeroed: a spare, or a new one from backing.
// On the owner thread only. Under the address sanitizer the whole block is
// addressable: a spare an arena or another taker gave back poisoned
// (block_give) is unpoisoned for whoever takes it next. A fixed pool takes
// from its overflow next, and is .Exhausted when that is empty too.
block_take :: proc(pool: ^Block_Pool) -> ([^]u8, Error) {
	if pool.fixed {
		if !block_pool_ready(pool, 1) do return nil, Allocator_Error.Exhausted
	} else {
		block_claim(pool)
		if pool.spare == nil do block_pool_drain(pool)
	}

	if pool.spare != nil {
		link := pool.spare
		pool.spare = link.next
		pool.spares -= 1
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

// out and peak, written by the owner so other threads may read them.
block_out_add :: proc(pool: ^Block_Pool, n: int) {
	out := pool.out + n
	intrinsics.atomic_store_explicit(&pool.out, out, .Relaxed)
	now := out - sync.atomic_load(&pool.away)

	if now > pool.peak do intrinsics.atomic_store_explicit(&pool.peak, now, .Relaxed)
}

// Gives back a block block_take returned, from any thread. Under the address
// sanitizer all of it but the pool's link is poisoned until it is taken
// again, so a pointer kept into it past the give fails. A fixed pool's
// waiter, if any, is woken for it.
block_give :: proc(pool: ^Block_Pool, block: [^]u8) {
	assert(block != nil)
	block_held_check(pool, block, false)
	link := cast(^Block_Link)block
	sanitizer.address_unpoison(block[:size_of(Block_Link)])
	sanitizer.address_poison(block[size_of(Block_Link):pool.block_bytes])

	if sync.atomic_load(&pool.owner) == block_thread_identity() {
		pool.stats.given_home += 1
		block_out_add(pool, -1)
		block_give_home(pool, link)
		return
	}

	// away grows only once the block is back, so a pool that reads zero out
	// holds every block it took.
	sync.atomic_add(&pool.stats.given_away, 1)
	if block_pool_lend(pool) {
		// No waiter here while another shard's waits: to the overflow, as a
		// give home does.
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

// Whether a fixed shard gives a block back to its overflow rather than keep
// it: it has no waiter of its own, and another shard's waits. Any thread.
block_pool_lend :: proc(pool: ^Block_Pool) -> bool {
	if !pool.fixed || pool.overflow == nil do return false
	if sync.atomic_load(&pool.waiting) > 0 do return false
	return sync.atomic_load(&pool.overflow.waiting) > 0
}

// A block back on the owner: a spare, or past keep the backing's, or a fixed
// pool's surplus the overflow's; a fixed pool wakes a waiter for it.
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

	// No waiter here while another shard's waits: the block goes where it
	// can reach it, the overflow, whose put wakes the least ticket.
	waiting := sync.atomic_load(&pool.waiting)

	if block_pool_lend(pool) {
		pool.stats.spilled += 1
		block_overflow_put(pool.overflow, link, link, 1)
		return
	}

	link.next = pool.spare
	pool.spare = link
	pool.spares += 1
	// A spill wakes waiters itself, through the overflow.
	if block_pool_spill(pool) > 0 do return
	if waiting > 0 do block_pool_wake(pool, 1)
}

// Test builds only: records a block handed out (taken) or given back, and
// fails when one is handed out while still out, or given back twice or
// never taken from this pool: two owners of one block would write into each
// other's data.
block_held_check :: proc(pool: ^Block_Pool, block: [^]u8, taken: bool) {
	when ODIN_TEST {
		key := uintptr(block)
		sync.mutex_lock(&pool.held_mu)
		defer sync.mutex_unlock(&pool.held_mu)

		if taken {
			ensure(!(key in pool.held), "budget: a block handed out while it is still out")
			if pool.held == nil {
				pool.held = make(map[uintptr]bool, pool.backing)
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

// Blocks taken and not given back. Exact on the owner thread, or on any
// thread once the owner no longer takes or gives; from another thread
// meanwhile, as the owner last wrote it.
block_pool_out :: proc(pool: ^Block_Pool) -> int {
	out := intrinsics.atomic_load_explicit(&pool.out, .Relaxed)

	return out - sync.atomic_load(&pool.away)
}

block_claim :: proc(pool: ^Block_Pool) {
	thread := block_thread_identity()

	if sync.atomic_load(&pool.owner) == thread do return
	_, claimed := sync.atomic_compare_exchange_strong(&pool.owner, 0, thread)

	// One thread owns a pool; a second thread taking from it would race the
	// owner's spare list.
	ensure(claimed, "budget: a block pool taken from by a second thread")
}

// Moves the returned blocks to the spares, freeing what passes keep; a
// fixed pool gives its surplus to the overflow.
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

// A spare past keep goes back to the backing (never a fixed pool's:
// block_pool_spill).
block_free :: proc(pool: ^Block_Pool, link: ^Block_Link) {
	assert(!pool.fixed)
	pool.stats.freed += 1
	// An arena poisons what it gives back; the backing takes it whole.
	sanitizer.address_unpoison((cast([^]u8)link)[:pool.block_bytes])
	_ = mem.free_bytes((cast([^]u8)link)[:pool.block_bytes], pool.backing)
	gauge_add(pool.gauge, -i64(pool.block_bytes))
}

@(thread_local)
block_thread_mark: u8

// A number unique to the calling thread while it lives: the address of a
// thread-local. sync.current_thread_id is a system call on Linux, and a
// pool asks on every take and give.
block_thread_identity :: proc "contextless" () -> uintptr {
	return uintptr(&block_thread_mark)
}

gauge_add :: proc(gauge: ^i64, n: i64) {
	if gauge != nil && n != 0 do sync.atomic_add(gauge, n)
}
