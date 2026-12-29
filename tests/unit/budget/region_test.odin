package budget

import rt "base:runtime"
import "core:mem"
import "core:testing"

@(test)
a_memory_plan_lays_its_pools_out_in_order :: proc(t: ^testing.T) {
	specs := []Pool_Spec {
		{name = "a", stride = 100, count = 3, align = 64},
		{name = "b", stride = 4096, count = 2},
		{name = "c", stride = 64, count = 0, align = 4096},
	}
	offsets: [3]i64
	total, valid := memory_plan_layout({specs = specs}, offsets[:])
	testing.expect(t, valid, "laid out")
	testing.expect_value(t, offsets[0], i64(0))
	testing.expect_value(t, offsets[1], i64(320))
	testing.expect_value(t, offsets[2], i64(12288))
	testing.expect_value(t, total, i64(12288))
	carved, _ := memory_plan_carved_bytes({specs = specs})
	testing.expect_value(t, carved, total)

	invalid := [?]Pool_Spec {
		{stride = 0, count = 1},
		{stride = 64, count = -1},
		{stride = 64, count = 1, align = 32},
		{stride = 64, count = 1, align = 96},
		{stride = 64, count = 1, align = 8192},
		{stride = max(int), count = 2},
	}
	for spec in invalid {
		_, laid := memory_plan_carved_bytes({specs = []Pool_Spec{spec}})
		testing.expectf(t, !laid, "%v refused", spec)
	}
}

@(test)
a_region_reserves_its_plan_and_prefaults_the_pools :: proc(t: ^testing.T) {
	specs := []Pool_Spec{{name = "a", stride = 4096, count = 3}, {name = "b", stride = 128, count = 5}}
	plan := Memory_Plan{specs = specs, region_bytes = 1 << 20}
	region: Region
	testing.expect_value(t, region_reserve(&region, plan), nil)
	defer region_release(&region)
	testing.expect(t, region.base != nil, "mapped")
	testing.expect_value(t, uintptr(region.base) % 4096, uintptr(0))
	testing.expect_value(t, region.reserved_bytes, i64(4 * 4096))
	testing.expect_value(t, region.prefaulted_bytes, region.reserved_bytes)
	testing.expect(t, region.prefault_duration >= 0, "timed")
	a := region_slice(&region, plan, 0)
	b := region_slice(&region, plan, 1)
	testing.expect_value(t, len(a), 3 * 4096)
	testing.expect_value(t, len(b), 5 * 128)
	testing.expect(t, raw_data(b) == &region.base[3 * 4096], "b after a")
	testing.expect_value(t, a[0], 0)
	b[len(b) - 1] = 7
	testing.expect_value(t, b[len(b) - 1], 7)

	other: Region
	small := Memory_Plan{specs = specs, region_bytes = 3 * 4096}
	testing.expect_value(t, region_reserve(&other, small), Error(Allocator_Error.Invalid_Config))
	kernel := Memory_Plan{specs = specs, region_bytes = 1 << 20, kernel_bytes = (1 << 20) - 4096}
	testing.expect_value(t, region_reserve(&other, kernel), Error(Allocator_Error.Invalid_Config))
	testing.expect_value(t, region_reserve(&other, {region_bytes = 0}), Error(Allocator_Error.Invalid_Config))
	testing.expect_value(t, region_reserve(nil, plan), Error(Allocator_Error.Invalid_Handle))
	testing.expect(t, other.base == nil, "nothing reserved")
	empty := Memory_Plan{specs = []Pool_Spec{{stride = 64, count = 0}}, region_bytes = 1 << 20}
	testing.expect_value(t, region_reserve(&other, empty), nil)
	testing.expect(t, other.base == nil && other.reserved_bytes == 0, "no slots, no mapping")
	region_release(&other)
}

when ODIN_OS == .Darwin {
	foreign import libc "system:System"
} else {
	foreign import libc "system:c"
}

foreign libc {
	mincore :: proc(address: rawptr, length: uint, pages: [^]u8) -> i32 ---
}

region_resident_pages :: proc(memory: []u8) -> (resident: int) {
	pages: [256]u8
	count := len(memory) / system_page_bytes()
	assert(count <= len(pages) && len(memory) % system_page_bytes() == 0)
	assert(mincore(raw_data(memory), uint(len(memory)), raw_data(pages[:])) == 0)
	for page in pages[:count] do resident += int(page & 1)
	return resident
}

@(test)
a_region_leaves_the_memory_of_pools_on_demand_to_their_blocks :: proc(t: ^testing.T) {
	PAGES :: 4 * 16_384
	specs := []Pool_Spec {
		{name = "first", stride = PAGES, count = 1},
		{name = "asked", stride = PAGES, count = 3, on_demand = true},
		{name = "small", stride = 64, count = 3},
		{name = "asked for in part", stride = 4288, count = 3, on_demand = true},
		{name = "last", stride = 64, count = 1},
	}
	plan := Memory_Plan{specs = specs, region_bytes = 1 << 20}
	offsets: [5]i64
	total, valid := memory_plan_layout(plan, offsets[:])
	testing.expect(t, valid, "laid out")
	testing.expect_value(t, offsets, [5]i64{0, PAGES, 4 * PAGES, 4 * PAGES + 4096, 4 * PAGES + 5 * 4096})
	testing.expect_value(t, total, i64(4 * PAGES + 5 * 4096 + 64))
	region: Region
	testing.expect_value(t, region_reserve(&region, plan), nil)
	defer region_release(&region)
	testing.expect_value(t, region.reserved_bytes, i64(4 * PAGES + 6 * 4096))
	testing.expect_value(t, region.prefaulted_bytes, i64(PAGES + 2 * 4096))
	first, asked := region_slice(&region, plan, 0), region_slice(&region, plan, 1)
	testing.expect_value(t, region_resident_pages(first), PAGES / system_page_bytes())
	testing.expect_value(t, region_resident_pages(asked), 0)
	asked[PAGES] = 1
	testing.expect_value(t, region_resident_pages(asked), 1)
	memory_give_back(asked)
	testing.expect_value(t, region_resident_pages(asked), 0)
	testing.expect_value(t, asked[PAGES], 0)

	many: [REGION_MAX_POOLS + 1]Pool_Spec
	for &spec in many do spec = {stride = 64, count = 1}
	other: Region
	crowded := Memory_Plan{specs = many[:], region_bytes = 1 << 20}
	testing.expect_value(t, region_reserve(&other, crowded), Error(Allocator_Error.Invalid_Config))
}

@(test)
a_sharded_pool_splits_its_slots_among_workers_and_the_overflow :: proc(t: ^testing.T) {
	region := fixed_region(11, 64)
	defer fixed_region_free(region)
	pools: [3]Block_Pool
	sharded: Sharded_Pool
	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:]), Allocator_Error.None)
	for &pool in sharded.pools {
		testing.expect_value(t, pool.spares, 2)
		testing.expect_value(t, pool.keep, 2)
		testing.expect_value(t, pool.batch, 1)
		testing.expect(t, pool.overflow == &sharded.overflow, "the shared overflow")
	}
	testing.expect_value(t, sharded.overflow.count, 5)
	block, _ := block_take(&sharded.pools[2])
	view := sharded_pool_view(&sharded, "test")
	testing.expect_value(t, view, Pool_View{name = "test", stride = 64, count = 11, used = 1, peak = 1})
	block_give(&sharded.pools[2], block)
	sharded_pool_destroy(&sharded)
	testing.expect(t, sharded.pools == nil, "destroyed")

	many := fixed_region(1000, 64)
	defer fixed_region_free(many)
	testing.expect_value(t, sharded_pool_init(&sharded, many, 64, pools[:]), Allocator_Error.None)
	testing.expect_value(t, sharded.pools[0].spares, 2 * BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded.pools[0].keep, 2 * BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded.pools[0].batch, BLOCK_STEAL_BATCH)
	testing.expect_value(t, sharded.overflow.count, 1000 - 3 * 2 * BLOCK_STEAL_BATCH)
	sharded_pool_destroy(&sharded)

	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, nil), Allocator_Error.Invalid_Argument)
	testing.expect_value(t, sharded_pool_init(&sharded, region[:100], 64, pools[:]), Allocator_Error.Invalid_Argument)
}

@(test)
a_sharded_pool_keeps_what_it_is_asked_to_keep_up_to_an_equal_part :: proc(t: ^testing.T) {
	region := fixed_region(1000, 64)
	defer fixed_region_free(region)
	pools: [3]Block_Pool
	sharded: Sharded_Pool
	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:], 100), Allocator_Error.None)
	for &pool in sharded.pools {
		testing.expect_value(t, pool.spares, 100)
		testing.expect_value(t, pool.keep, 100)
	}
	testing.expect_value(t, sharded.overflow.count, 700)
	sharded_pool_destroy(&sharded)

	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:], 1000), Allocator_Error.None)
	testing.expect_value(t, sharded.pools[0].keep, 250)
	testing.expect_value(t, sharded.overflow.count, 250)
	sharded_pool_destroy(&sharded)

	testing.expect_value(t, sharded_pool_init(&sharded, region, 64, pools[:], -1), Allocator_Error.Invalid_Argument)
}
