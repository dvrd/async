package budget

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
Block_Pool :: struct {
	block_bytes: int,
	keep:        int,
	backing:     mem.Allocator,
	gauge:       ^i64,
	// The owner thread's block_thread_identity; zero until the first take.
	// Atomic.
	owner:       uintptr,
	spare:       ^Block_Link,
	spares:      int,
	// Pushed by other threads, drained by the owner. Atomic.
	returned:    ^Block_Link,
	// Blocks taken, less those given back on the owner: the owner's alone,
	// so its takes and gives lock nothing. away counts the blocks given back
	// on other threads, atomically; out - away is what is out
	// (block_pool_out).
	out:         int,
	away:        int,
	stats:       Block_Pool_Stats,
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
}

Block_Link :: struct {
	next: ^Block_Link,
}

// Every block's alignment: a cache line.
BLOCK_ALIGNMENT :: 64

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

// Frees every spare and returned block. No block may be out.
block_pool_destroy :: proc(pool: ^Block_Pool) {
	ensure(block_pool_out(pool) == 0, "budget: a block pool destroyed with blocks out")
	block_pool_drain(pool)
	for pool.spare != nil {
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
// (block_give) is unpoisoned for whoever takes it next.
block_take :: proc(pool: ^Block_Pool) -> ([^]u8, mem.Allocator_Error) {
	block_claim(pool)
	if pool.spare == nil do block_pool_drain(pool)
	if pool.spare != nil {
		link := pool.spare
		pool.spare = link.next
		pool.spares -= 1
		pool.stats.reused += 1
		pool.out += 1
		block := cast([^]u8)link
		sanitizer.address_unpoison(block[:pool.block_bytes])
		block_held_check(pool, block, true)
		return block, nil
	}

	storage, error := mem.alloc_bytes_non_zeroed(pool.block_bytes, BLOCK_ALIGNMENT, pool.backing)

	if error != nil || len(storage) != pool.block_bytes || raw_data(storage) == nil {
		if raw_data(storage) != nil do _ = mem.free_bytes(storage, pool.backing)
		if error == nil do error = .Out_Of_Memory
		return nil, error
	}

	gauge_add(pool.gauge, i64(pool.block_bytes))
	pool.stats.fresh += 1
	pool.out += 1
	block_held_check(pool, raw_data(storage), true)
	return raw_data(storage), nil
}

// Gives back a block block_take returned, from any thread. Under the address
// sanitizer all of it but the pool's link is poisoned until it is taken
// again, so a pointer kept into it past the give fails.
block_give :: proc(pool: ^Block_Pool, block: [^]u8) {
	assert(block != nil)
	block_held_check(pool, block, false)
	link := cast(^Block_Link)block
	sanitizer.address_unpoison(block[:size_of(Block_Link)])
	sanitizer.address_poison(block[size_of(Block_Link):pool.block_bytes])

	if sync.atomic_load(&pool.owner) == block_thread_identity() {
		pool.stats.given_home += 1
		pool.out -= 1
		if pool.spares < pool.keep {
			link.next = pool.spare
			pool.spare = link
			pool.spares += 1
			return
		}

		block_free(pool, link)
		return
	}

	// away grows only once the block is back, so a pool that reads zero out
	// holds every block it took.
	defer sync.atomic_add(&pool.away, 1)
	sync.atomic_add(&pool.stats.given_away, 1)
	head := sync.atomic_load(&pool.returned)

	for {
		link.next = head
		previous, swapped := sync.atomic_compare_exchange_weak(&pool.returned, head, link)

		if swapped do return
		head = previous
	}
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
// thread once the owner no longer takes or gives.
block_pool_out :: proc(pool: ^Block_Pool) -> int {
	return pool.out - sync.atomic_load(&pool.away)
}

block_claim :: proc(pool: ^Block_Pool) {
	thread := block_thread_identity()

	if sync.atomic_load(&pool.owner) == thread do return
	_, claimed := sync.atomic_compare_exchange_strong(&pool.owner, 0, thread)

	// One thread owns a pool; a second thread taking from it would race the
	// owner's spare list.
	ensure(claimed, "budget: a block pool taken from by a second thread")
}

// Moves the returned blocks to the spares, freeing what passes keep.
block_pool_drain :: proc(pool: ^Block_Pool) {
	link := sync.atomic_exchange(&pool.returned, nil)

	for link != nil {
		next := link.next
		pool.stats.drained += 1

		if pool.spares < pool.keep {
			link.next = pool.spare
			pool.spare = link
			pool.spares += 1
		} else {
			block_free(pool, link)
		}

		link = next
	}
}

block_free :: proc(pool: ^Block_Pool, link: ^Block_Link) {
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
