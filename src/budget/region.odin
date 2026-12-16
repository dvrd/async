package budget

import "base:intrinsics"
import "base:sanitizer"
import "core:mem"
import "core:sys/posix"
import "core:time"

// A server's memory, reserved once at startup (plan 148; TIGER_STYLE.md:
// "All memory must be statically allocated at startup"). A Memory_Plan lists
// the fixed-stride pools a configuration needs, each a Pool_Spec whose count
// derives from the configured limits, all of them within region_bytes
// (memory_limit) less kernel_bytes. region_reserve maps the pools' bytes,
// and only those, with MAP_NORESERVE and prefaults every page at once, so a
// machine without that memory fails at startup, not later with the OOM
// killer. region_slice hands each pool its slots. Nothing is allocated from
// the region after.
//
// The rest of region_bytes is not reserved: it is the share of memory_limit
// the structures not yet on a pool still allocate from the heap (plan 148's
// stage 1), which the gauge counts against the same limit. Reserving it as
// address space beside them would count twice against RLIMIT_AS and
// RLIMIT_DATA, and fail under vm.overcommit_memory=2; each later stage that
// carves a structure grows the pools' part instead.

// One pool: count slots of stride bytes, each aligned to align (zero is
// BLOCK_ALIGNMENT; at most REGION_PAGE_BYTES, which the mapping's base
// honours). A sharded pool gives each worker a cache of its own and keeps
// the rest for any worker to take (sharded_pool_init).
Pool_Spec :: struct {
	name:    string,
	stride:  int,
	count:   int,
	align:   int,
	sharded: bool,
}

// The pools, and the region they are carved from. kernel_bytes is what the
// kernel holds for the process beside it (socket buffers, which a cgroup
// charges); the plan counts it out of memory_limit before the pools.
Memory_Plan :: struct {
	specs:        []Pool_Spec,
	region_bytes: i64,
	kernel_bytes: i64,
}

// The address space of a Memory_Plan's pools: reserved_bytes, the pools'
// bytes rounded up to a page, all of them prefaulted; prefault_duration is
// how long touching them took at region_reserve. A plan with no slots
// reserves nothing (base nil).
Region :: struct {
	base:              [^]u8,
	reserved_bytes:    i64,
	prefaulted_bytes:  i64,
	prefault_duration: time.Duration,
}

// What a pool holds, for an operator (plan 148: where the limit went). used
// and peak sum the shards of a sharded pool as each saw them, so read from
// another thread they are approximate, and peak is at most the sum of the
// shards' peaks, which may not have been at once.
Pool_View :: struct {
	name:   string,
	stride: int,
	count:  int,
	used:   int,
	peak:   int,
}

// The smallest page size of the platforms served: the step between the
// bytes region_reserve writes to prefault, so every page is touched, and the
// largest alignment a pool may ask, which a mapping's base always has.
REGION_PAGE_BYTES :: 4096

// Linux's MAP_NORESERVE: the reservation takes address space and no swap
// commitment; the prefault then makes it resident. Darwin reserves no swap
// for anonymous memory, so it needs no flag.
REGION_MAP_NORESERVE :: 0x4000 when ODIN_OS == .Linux else 0

// The bytes a spec's slots take.
pool_spec_bytes :: proc(spec: Pool_Spec) -> (i64, bool) {
	if spec.stride <= 0 || spec.count < 0 do return 0, false
	if i64(spec.count) > max(i64) / i64(spec.stride) do return 0, false
	return i64(spec.count) * i64(spec.stride), true
}

pool_spec_align :: proc(spec: Pool_Spec) -> int {
	return BLOCK_ALIGNMENT if spec.align == 0 else spec.align
}

// The offset of each spec's slots from the region's base and the bytes they
// take together: specs in order, each at its alignment. false for a spec
// with no positive stride, a negative count, an alignment that is not a
// power of two or is below BLOCK_ALIGNMENT, or a sum past i64.
memory_plan_layout :: proc(plan: Memory_Plan, offsets: []i64) -> (i64, bool) {
	assert(len(offsets) == 0 || len(offsets) == len(plan.specs))
	total: i64

	for spec, index in plan.specs {
		align := i64(pool_spec_align(spec))

		if align < BLOCK_ALIGNMENT || align > REGION_PAGE_BYTES do return 0, false
		if !mem.is_power_of_two(uintptr(align)) do return 0, false
		bytes, valid := pool_spec_bytes(spec)

		if !valid do return 0, false
		if total > max(i64) - (align - 1) - bytes do return 0, false
		total = (total + align - 1) &~ (align - 1)
		if len(offsets) > 0 do offsets[index] = total
		total += bytes
	}

	return total, true
}

// The bytes the pools take; false as memory_plan_layout.
memory_plan_carved_bytes :: proc(plan: Memory_Plan) -> (i64, bool) {
	return memory_plan_layout(plan, nil)
}

// Reserves the pools' bytes and prefaults them. .Invalid_Config when they do
// not fit region_bytes less kernel_bytes, mem's .Out_Of_Memory when the
// address space cannot be reserved.
region_reserve :: proc(region: ^Region, plan: Memory_Plan) -> Error {
	if region == nil do return Allocator_Error.Invalid_Handle
	carved, valid := memory_plan_carved_bytes(plan)

	if !valid || plan.kernel_bytes < 0 || plan.region_bytes <= 0 {
		return Allocator_Error.Invalid_Config
	}

	if carved > plan.region_bytes - plan.kernel_bytes do return Allocator_Error.Invalid_Config
	region^ = {}
	if carved == 0 do return nil
	reserved := (carved + REGION_PAGE_BYTES - 1) &~ (REGION_PAGE_BYTES - 1)
	flags := transmute(posix.Map_Flags)i32(REGION_MAP_NORESERVE)
	flags += { .ANONYMOUS, .PRIVATE }
	base := posix.mmap(nil, uint(reserved), { .READ, .WRITE }, flags)

	if base == posix.MAP_FAILED || base == nil do return mem.Allocator_Error.Out_Of_Memory
	assert(uintptr(base) % REGION_PAGE_BYTES == 0)
	start := time.tick_now()
	region_prefault(cast([^]u8)base, reserved)
	region^ = {
		base              = cast([^]u8)base,
		reserved_bytes    = reserved,
		prefaulted_bytes  = reserved,
		prefault_duration = time.tick_since(start),
	}

	return nil
}

// Writes one byte of every page of base[:bytes], so each is resident before
// the first request: the page faults are paid here, once, and a machine
// short of the memory fails now.
region_prefault :: proc(base: [^]u8, bytes: i64) {
	for offset: i64 = 0; offset < bytes; offset += REGION_PAGE_BYTES {
		intrinsics.volatile_store(&base[offset], 0)
	}
}

// Gives the address space back. Every pool carved from it must be destroyed
// first.
region_release :: proc(region: ^Region) {
	if region == nil || region.base == nil do return
	// The pools poisoned their free slots; the shadow outlives the mapping,
	// and a later mapping at these addresses must start addressable.
	sanitizer.address_unpoison(region.base[:region.reserved_bytes])
	result := posix.munmap(region.base, uint(region.reserved_bytes))

	// The whole mapping region_reserve made: only a wrong address fails.
	assert(result == .OK)
	region^ = {}
}

// The slots of plan.specs[index] in a reserved region.
region_slice :: proc(region: ^Region, plan: Memory_Plan, index: int) -> []u8 {
	assert(region.base != nil)
	assert(index >= 0 && index < len(plan.specs))
	offsets: [REGION_MAX_POOLS]i64
	assert(len(plan.specs) <= REGION_MAX_POOLS)
	carved, valid := memory_plan_layout(plan, offsets[:len(plan.specs)])

	assert(valid)
	assert(carved <= region.prefaulted_bytes)
	bytes, _ := pool_spec_bytes(plan.specs[index])

	return region.base[offsets[index]:][:bytes]
}

// The most pools one Memory_Plan holds: a bound on region_slice's layout.
REGION_MAX_POOLS :: 64

// A pool whose slots are shared among workers: each worker's own Block_Pool,
// which only that worker takes from and which caches at most a few batches
// (sharded_pool_keep), and an overflow holding the rest, which any worker
// takes from in batches once its own run out and gives its surplus back to.
// Every block past the workers' caches is so within reach of any worker, and
// one a worker gives back while another's waiter queues goes to the
// overflow at once. Never move it after sharded_pool_init: the pools
// point at the overflow and the overflow at the pools.
Sharded_Pool :: struct {
	pools:    []Block_Pool,
	overflow: Block_Overflow,
	count:    int,
}

// Splits region (a spec's slice) into stride slots: each worker's pool
// starts with, and caches at most, sharded_pool_keep of them, and the
// overflow holds the rest. pools is the workers' storage, one per worker.
sharded_pool_init :: proc(
	sharded: ^Sharded_Pool,
	region: []u8,
	stride: int,
	pools: []Block_Pool,
) -> Allocator_Error {
	if sharded == nil || len(pools) == 0 do return .Invalid_Argument
	if !block_region_valid(region, stride) do return .Invalid_Argument
	count := len(region) / stride
	keep := sharded_pool_keep(count, len(pools))
	cached := len(pools) * keep * stride
	sharded.pools, sharded.count = pools, count
	block_overflow_init(&sharded.overflow, region[cached:], stride) or_return
	sharded.overflow.pools = pools

	for &pool, index in pools {
		slots := region[index * keep * stride:][:keep * stride]
		block_pool_init_fixed(&pool, slots, stride, keep, &sharded.overflow) or_return
	}

	assert(sharded.overflow.count >= keep)
	return .None
}

// sharded_pool_init with no worker cache: every free slot stays in the
// overflow, so a taker that needs several at once (a unit of them) finds
// all that are free in one place, and none sit in another worker's cache
// while it waits. Each take and give goes through the overflow's lock.
sharded_pool_init_shared :: proc(
	sharded: ^Sharded_Pool,
	region: []u8,
	stride: int,
	pools: []Block_Pool,
) -> Allocator_Error {
	if sharded == nil || len(pools) == 0 do return .Invalid_Argument
	if !block_region_valid(region, stride) do return .Invalid_Argument
	sharded.pools, sharded.count = pools, len(region) / stride
	block_overflow_init(&sharded.overflow, region, stride) or_return
	sharded.overflow.pools = pools

	for &pool in pools {
		block_pool_init_fixed(&pool, nil, stride, 0, &sharded.overflow) or_return
	}

	return .None
}

// A worker's cache of a sharded pool of count slots over workers workers:
// min(share, 2 x batch), where share is count / (workers + 1) and batch
// half of it, at most BLOCK_STEAL_BATCH. A small pool's worker so caches
// about its share, a large pool's at most 2 x BLOCK_STEAL_BATCH, and a hot
// worker reaches all of the pool but the other workers' caches.
sharded_pool_keep :: proc(count, workers: int) -> int {
	share := count / (workers + 1)

	return min(share, 2 * block_pool_batch(share))
}

// Destroys each worker's pool. No block may be out.
sharded_pool_destroy :: proc(sharded: ^Sharded_Pool) {
	for &pool in sharded.pools {
		block_pool_destroy(&pool)
	}

	sharded^ = {}
}

// The pool's slots and what its workers hold, read with atomic loads.
sharded_pool_view :: proc(sharded: ^Sharded_Pool, name: string) -> Pool_View {
	view := Pool_View {
		name   = name,
		stride = sharded.overflow.block_bytes,
		count  = sharded.count,
	}

	for &pool in sharded.pools {
		view.used += block_pool_out(&pool)
		view.peak += intrinsics.atomic_load_explicit(&pool.peak, .Relaxed)
	}

	return view
}
