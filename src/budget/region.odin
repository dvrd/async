package budget

import "base:intrinsics"
import "base:sanitizer"
import "core:mem"
import "core:sys/posix"
import "core:time"

Pool_Spec :: struct {
	name:      string,
	stride:    int,
	count:     int,
	align:     int,
	sharded:   bool,
	on_demand: bool,
}

Memory_Plan :: struct {
	specs:        []Pool_Spec,
	region_bytes: i64,
	kernel_bytes: i64,
}

Region :: struct {
	base:              [^]u8,
	reserved_bytes:    i64,
	prefaulted_bytes:  i64,
	prefault_duration: time.Duration,
}

Pool_View :: struct {
	name:   string,
	stride: int,
	count:  int,
	used:   int,
	peak:   int,
}

REGION_PAGE_BYTES :: 4096

REGION_MAP_NORESERVE :: 0x4000 when ODIN_OS == .Linux else 0

pool_spec_bytes :: proc(spec: Pool_Spec) -> (i64, bool) {
	if spec.stride <= 0 || spec.count < 0 do return 0, false
	if i64(spec.count) > max(i64) / i64(spec.stride) do return 0, false
	return i64(spec.count) * i64(spec.stride), true
}

pool_spec_align :: proc(spec: Pool_Spec) -> int {
	if spec.on_demand do return REGION_PAGE_BYTES
	return BLOCK_ALIGNMENT if spec.align == 0 else spec.align
}

memory_plan_layout :: proc(plan: Memory_Plan, offsets: []i64) -> (i64, bool) {
	assert(len(offsets) == 0 || len(offsets) == len(plan.specs))
	total: i64

	for spec, index in plan.specs {
		align := i64(pool_spec_align(spec))

		if align < BLOCK_ALIGNMENT || align > REGION_PAGE_BYTES do return 0, false
		if !mem.is_power_of_two(uintptr(align)) do return 0, false
		bytes, valid := pool_spec_bytes(spec)

		if !valid do return 0, false
		if total > max(i64) - 2 * REGION_PAGE_BYTES - bytes do return 0, false
		total = (total + align - 1) &~ (align - 1)
		if len(offsets) > 0 do offsets[index] = total
		total += bytes
		if spec.on_demand do total = region_page_round(total)
	}

	return total, true
}

memory_plan_carved_bytes :: proc(plan: Memory_Plan) -> (i64, bool) {
	return memory_plan_layout(plan, nil)
}

region_reserve :: proc(region: ^Region, plan: Memory_Plan) -> Error {
	if region == nil do return Allocator_Error.Invalid_Handle
	carved, valid := memory_plan_carved_bytes(plan)

	if !valid || plan.kernel_bytes < 0 || plan.region_bytes <= 0 {
		return Allocator_Error.Invalid_Config
	}

	if carved > plan.region_bytes - plan.kernel_bytes do return Allocator_Error.Invalid_Config
	if len(plan.specs) > REGION_MAX_POOLS do return Allocator_Error.Invalid_Config
	region^ = {}
	if carved == 0 do return nil
	reserved := region_page_round(carved)
	flags := transmute(posix.Map_Flags)i32(REGION_MAP_NORESERVE)
	flags += { .ANONYMOUS, .PRIVATE }
	base := posix.mmap(nil, uint(reserved), { .READ, .WRITE }, flags)

	if base == posix.MAP_FAILED || base == nil do return mem.Allocator_Error.Out_Of_Memory
	assert(uintptr(base) % REGION_PAGE_BYTES == 0)
	start := time.tick_now()
	prefaulted := region_prefault_plan(cast([^]u8)base, reserved, plan)
	region^ = {
		base              = cast([^]u8)base,
		reserved_bytes    = reserved,
		prefaulted_bytes  = prefaulted,
		prefault_duration = time.tick_since(start),
	}

	return nil
}

region_page_round :: proc(bytes: i64) -> i64 {
	return (bytes + REGION_PAGE_BYTES - 1) &~ (REGION_PAGE_BYTES - 1)
}

region_prefault_plan :: proc(base: [^]u8, reserved: i64, plan: Memory_Plan) -> i64 {
	offsets: [REGION_MAX_POOLS]i64
	_, valid := memory_plan_layout(plan, offsets[:len(plan.specs)])

	assert(valid)
	prefaulted, at: i64

	for spec, index in plan.specs {
		if !spec.on_demand do continue
		bytes, _ := pool_spec_bytes(spec)

		region_prefault(base[at:], offsets[index] - at)
		prefaulted += offsets[index] - at
		at = offsets[index] + region_page_round(bytes)
		memory_small_pages(base[offsets[index]:at])
	}

	region_prefault(base[at:], reserved - at)
	return prefaulted + reserved - at
}

region_prefault :: proc(base: [^]u8, bytes: i64) {
	for offset: i64 = 0; offset < bytes; offset += REGION_PAGE_BYTES {
		intrinsics.volatile_store(&base[offset], 0)
	}
}

region_release :: proc(region: ^Region) {
	if region == nil || region.base == nil do return
	sanitizer.address_unpoison(region.base[:region.reserved_bytes])
	result := posix.munmap(region.base, uint(region.reserved_bytes))

	assert(result == .OK)
	region^ = {}
}

region_slice :: proc(region: ^Region, plan: Memory_Plan, index: int) -> []u8 {
	assert(region.base != nil)
	assert(index >= 0 && index < len(plan.specs))
	offsets: [REGION_MAX_POOLS]i64
	assert(len(plan.specs) <= REGION_MAX_POOLS)
	carved, valid := memory_plan_layout(plan, offsets[:len(plan.specs)])

	assert(valid)
	assert(carved <= region.reserved_bytes)
	bytes, _ := pool_spec_bytes(plan.specs[index])

	return region.base[offsets[index]:][:bytes]
}

REGION_MAX_POOLS :: 64

Sharded_Pool :: struct {
	pools:    []Block_Pool,
	overflow: Block_Overflow,
	count:    int,
}

sharded_pool_init :: proc(
	sharded: ^Sharded_Pool,
	region: []u8,
	stride: int,
	pools: []Block_Pool,
	keep_each := 0,
) -> Allocator_Error {
	if sharded == nil || len(pools) == 0 do return .Invalid_Argument
	if !block_region_valid(region, stride) do return .Invalid_Argument
	if keep_each < 0 do return .Invalid_Argument
	count := len(region) / stride
	keep := sharded_pool_keep(count, len(pools))

	if keep_each > 0 {
		keep = min(keep_each, count / (len(pools) + 1))
	}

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

sharded_pool_init_on_demand :: proc(
	sharded: ^Sharded_Pool,
	region: []u8,
	stride: int,
	pools: []Block_Pool,
	next: []u32,
	keep: int,
	gauge: ^i64,
) -> Allocator_Error {
	if sharded == nil || len(pools) == 0 do return .Invalid_Argument
	overflow := &sharded.overflow
	block_overflow_init_on_demand(overflow, region, stride, next, keep, gauge) or_return
	sharded.pools, sharded.count = pools, overflow.count
	overflow.pools = pools

	for &pool in pools {
		block_pool_init_fixed(&pool, nil, stride, 0, overflow) or_return
	}

	return .None
}

sharded_pool_keep :: proc(count, workers: int) -> int {
	share := count / (workers + 1)

	return min(share, 2 * block_pool_batch(share))
}

sharded_pool_destroy :: proc(sharded: ^Sharded_Pool) {
	for &pool in sharded.pools {
		block_pool_destroy(&pool)
	}

	block_demand_end(&sharded.overflow.demand)
	sharded^ = {}
}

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
