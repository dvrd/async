package budget

import rt "base:runtime"
import "base:sanitizer"
import "core:mem"
import "core:testing"

slot_heap_test_region :: proc(bytes: int) -> []u8 {
	region, error := mem.alloc_bytes(bytes, BLOCK_ALIGNMENT, rt.heap_allocator())
	assert(error == nil)
	return region
}

slot_heap_test_free :: proc(region: []u8) {
	sanitizer.address_unpoison(region)
	mem.free_bytes(region, rt.heap_allocator())
}

@(test)
a_slot_heap_serves_from_its_region_and_coalesces_what_comes_back :: proc(t: ^testing.T) {
	region := slot_heap_test_region(4096)
	defer slot_heap_test_free(region)
	heap: Slot_Heap
	slot_heap_init(&heap, region)
	allocator := slot_heap_allocator(&heap)
	a, ae := mem.alloc_bytes(1000, 8, allocator)
	b, be := mem.alloc_bytes(1000, 16, allocator)
	c, ce := mem.alloc_bytes(1000, 1, allocator)
	testing.expect(t, ae == nil && be == nil && ce == nil, "three fit")
	testing.expect(t, slot_heap_owns(&heap, raw_data(a)) && slot_heap_owns(&heap, raw_data(c)), "all in the region")
	testing.expect_value(t, uintptr(raw_data(b)) % SLOT_HEAP_ALIGNMENT, uintptr(0))
	testing.expect_value(t, heap.live, 3)
	testing.expect_value(t, heap.used, 3 * (SLOT_HEAP_HEADER + 1008))
	testing.expect_value(t, a[999], u8(0))
	mem.free_bytes(b, allocator)
	mem.free_bytes(a, allocator)
	big, bige := mem.alloc_bytes(2000, 16, allocator)
	testing.expect_value(t, bige, nil)
	testing.expect_value(t, raw_data(big), raw_data(a))
	mem.free_bytes(big, allocator)
	mem.free_bytes(c, allocator)
	testing.expect_value(t, heap.live, 0)
	testing.expect_value(t, heap.used, 0)
	whole, wholee := mem.alloc_bytes(4096 - SLOT_HEAP_HEADER, 16, allocator)
	testing.expect_value(t, wholee, nil)
	testing.expect(t, slot_heap_owns(&heap, raw_data(whole)), "the coalesced region serves one block")
	mem.free_bytes(whole, allocator)
	testing.expect_value(t, heap.peak, 4096)
}

@(test)
a_slot_heap_refuses_what_does_not_fit :: proc(t: ^testing.T) {
	region := slot_heap_test_region(1024)
	defer slot_heap_test_free(region)
	heap: Slot_Heap
	slot_heap_init(&heap, region)
	allocator := slot_heap_allocator(&heap)
	small, small_error := mem.alloc_bytes(512, 16, allocator)
	testing.expect_value(t, small_error, nil)
	large, large_error := mem.alloc_bytes(2048, 16, allocator)
	testing.expect_value(t, large_error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, large == nil, "nothing granted past the region")
	wide, wide_error := mem.alloc_bytes(64, 64, allocator)
	testing.expect_value(t, wide_error, mem.Allocator_Error.Invalid_Argument)
	testing.expect(t, wide == nil, "nothing granted at a wider alignment")
	testing.expect_value(t, heap.refused, 1)
	grown, grown_error := mem.resize_bytes(small, 2048, 16, allocator)
	testing.expect_value(t, grown_error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, grown == nil, "a resize past the region refused")
	testing.expect_value(t, heap.live, 1)
	mem.free_bytes(small, allocator)
	testing.expect_value(t, heap.live, 0)
	testing.expect_value(t, heap.used, 0)
}

@(test)
a_slot_heap_resizes_in_place_while_its_block_holds_the_size :: proc(t: ^testing.T) {
	region := slot_heap_test_region(2048)
	defer slot_heap_test_free(region)
	heap: Slot_Heap
	slot_heap_init(&heap, region)
	allocator := slot_heap_allocator(&heap)
	a, _ := mem.alloc_bytes(100, 16, allocator)
	a[99] = 7
	same, _ := mem.resize_bytes(a, 110, 16, allocator)
	testing.expect_value(t, raw_data(same), raw_data(a))
	testing.expect_value(t, same[99], u8(7))
	testing.expect_value(t, same[109], u8(0))
	moved, _ := mem.resize_bytes(same, 600, 16, allocator)
	testing.expect(t, raw_data(moved) != raw_data(a), "a larger size moves")
	testing.expect_value(t, moved[99], u8(7))
	testing.expect_value(t, heap.live, 1)
	mem.free_bytes(moved, allocator)
	testing.expect_value(t, heap.live, 0)
}

@(test)
a_slot_heap_calls_its_orphan_when_the_last_block_comes_back :: proc(t: ^testing.T) {
	region := slot_heap_test_region(1024)
	defer slot_heap_test_free(region)
	heap: Slot_Heap
	slot_heap_init(&heap, region)
	allocator := slot_heap_allocator(&heap)
	released := 0
	testing.expect(t, !slot_heap_orphan(&heap, proc(user: rawptr) { (cast(^int)user)^ += 1 }, &released), "an empty heap is not orphaned")
	a, _ := mem.alloc_bytes(64, 16, allocator)
	b, _ := mem.alloc_bytes(64, 16, allocator)
	testing.expect(t, slot_heap_orphan(&heap, proc(user: rawptr) { (cast(^int)user)^ += 1 }, &released), "a held heap is orphaned")
	mem.free_bytes(a, allocator)
	testing.expect_value(t, released, 0)
	mem.free_bytes(b, allocator)
	testing.expect_value(t, released, 1)
	testing.expect_value(t, slot_heap_live(&heap), 0)
}

@(test)
a_slot_heap_without_a_region_refuses_everything :: proc(t: ^testing.T) {
	heap: Slot_Heap
	slot_heap_init(&heap, nil)
	allocator := slot_heap_allocator(&heap)
	a, error := mem.alloc_bytes(64, 16, allocator)
	testing.expect_value(t, error, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, a == nil, "nothing granted")
	testing.expect_value(t, heap.refused, 1)
}

@(test)
a_slot_heap_borrows_extensions_and_gives_each_back_when_it_empties :: proc(t: ^testing.T) {
	region := slot_heap_test_region(1024)
	defer slot_heap_test_free(region)
	blocks := slot_heap_test_region(2 * 4096)
	defer slot_heap_test_free(blocks)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, blocks, 4096, 2, nil), Allocator_Error.None)
	heap: Slot_Heap
	slot_heap_init(&heap, region, &pool)
	allocator := slot_heap_allocator(&heap)
	inline, _ := mem.alloc_bytes(800, 16, allocator)
	testing.expect(t, slot_heap_owns(&heap, raw_data(inline)), "the first fits the region")
	a, ae := mem.alloc_bytes(3000, 16, allocator)
	b, be := mem.alloc_bytes(3000, 16, allocator)
	testing.expect_value(t, ae, nil)
	testing.expect_value(t, be, nil)
	testing.expect_value(t, heap.held, 2)
	testing.expect_value(t, block_pool_out(&pool), 2)
	c, ce := mem.alloc_bytes(3000, 16, allocator)
	testing.expect_value(t, ce, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, c == nil, "nothing past an empty pool")
	wide, we := mem.alloc_bytes(8192, 16, allocator)
	testing.expect_value(t, we, mem.Allocator_Error.Out_Of_Memory)
	testing.expect(t, wide == nil, "nothing larger than an extension")
	testing.expect_value(t, heap.refused, 2)
	mem.free_bytes(a, allocator)
	testing.expect_value(t, heap.held, 1)
	testing.expect_value(t, block_pool_out(&pool), 1)
	mem.free_bytes(b, allocator)
	mem.free_bytes(inline, allocator)
	testing.expect_value(t, heap.held, 0)
	testing.expect_value(t, heap.live, 0)
	testing.expect_value(t, heap.used, 0)
	testing.expect_value(t, block_pool_out(&pool), 0)
	block_pool_destroy(&pool)
}

@(test)
a_slot_heap_refuses_a_size_whose_rounding_would_wrap :: proc(t: ^testing.T) {
	region := slot_heap_test_region(1024)
	defer slot_heap_test_free(region)
	blocks := slot_heap_test_region(2 * 4096)
	defer slot_heap_test_free(blocks)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, blocks, 4096, 2, nil), Allocator_Error.None)
	heap: Slot_Heap
	slot_heap_init(&heap, region, &pool)

	for size in ([]int{ max(int), max(int) - 1, max(int) - 15 }) {
		testing.expect(t, slot_heap_take(&heap, size, false) == nil, "nothing granted")
	}

	testing.expect_value(t, heap.held, 0)
	testing.expect_value(t, heap.live, 0)
}
