package budget

import rt "base:runtime"
import "base:sanitizer"
import "core:bytes"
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
a_slot_heap_gives_a_large_piece_a_large_block_of_its_own :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	heap: Slot_Heap
	slot_heap_init(&heap, nil, &f.pool)
	allocator := slot_heap_allocator(&heap)
	most := slot_heap_most(&f.pool)
	testing.expect_value(t, most, 4096 - SLOT_HEAP_EXTENSION_HEADER - SLOT_HEAP_HEADER)
	whole, _ := mem.alloc_bytes(most, 16, allocator)
	testing.expect(t, block_pool_out(&f.pool) == 1 && block_pool_out(&f.large) == 0)
	wide, _ := mem.alloc_bytes(most + 1, 16, allocator)
	testing.expect(t, block_pool_out(&f.pool) == 1 && block_pool_out(&f.large) == 1)
	small, _ := mem.alloc_bytes(100, 16, allocator)
	testing.expect(t, block_pool_out(&f.pool) == 2, "what is left of a large block is lent to nobody")
	beyond, refused := mem.alloc_bytes(slot_heap_most(&f.large) + 1, 16, allocator)
	testing.expect(t, beyond == nil && refused == .Out_Of_Memory, "nothing larger than a large block")
	grown, failed := mem.resize_bytes(small, most + 1, 16, allocator)
	testing.expect(t, failed == nil && block_pool_out(&f.pool) == 1 && block_pool_out(&f.large) == 2)
	testing.expect_value(t, heap.held, 3)

	for piece in ([][]u8{ whole, wide, grown }) {
		mem.free_bytes(piece, allocator)
	}

	testing.expect(t, heap.held == 0 && heap.live == 0 && heap.used == 0)
}

@(test)
a_slot_heap_counts_its_extensions_in_the_tally_it_joined :: proc(t: ^testing.T) {
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	tally: Block_Tally
	heap: Slot_Heap
	slot_heap_init(&heap, nil, &f.pool)
	allocator := slot_heap_allocator(&heap)
	before, _ := mem.alloc_bytes(3000, 16, allocator)
	slot_heap_join_tally(&heap, &tally)
	testing.expect_value(t, block_tally_read(&tally), Block_Tally{ blocks = 1 })
	wide, _ := mem.alloc_bytes(5000, 16, allocator)
	after, _ := mem.alloc_bytes(3000, 16, allocator)
	testing.expect_value(t, block_tally_read(&tally), Block_Tally{ blocks = 2, large = 1 })

	arena: Arena
	assert(arena_init(&arena, &f.pool, tally = &tally) == .None)
	taken := tally_fill(&arena, TALLY_SMALL_OCTETS, TALLY_BLOCKS)
	testing.expect(t, block_pool_has(&f.pool, 1), "the pool has more")
	none, refused := mem.alloc_bytes(3000, 16, allocator)
	testing.expect(t, none == nil && refused == .Out_Of_Memory, "the share is one for requests and heap")
	arena_destroy(&arena)
	again, granted := mem.alloc_bytes(3000, 16, allocator)
	testing.expect(t, taken > 2 && granted == nil)

	mem.free_bytes(before, allocator)
	mem.free_bytes(again, allocator)
	testing.expect_value(t, block_tally_read(&tally), Block_Tally{ blocks = 1, large = 1 })
	slot_heap_leave_tally(&heap)
	testing.expect_value(t, tally, Block_Tally{})
	mem.free_bytes(wide, allocator)
	mem.free_bytes(after, allocator)
	testing.expect_value(t, tally, Block_Tally{})
	testing.expect_value(t, heap.held, 0)
}

@(test)
a_slot_heap_wipes_what_another_will_have :: proc(t: ^testing.T) {
	SECRET :: "a cookie nobody else may see"
	f: Tally_Fixture
	tally_fixture_init(&f)
	defer tally_fixture_destroy(t, &f)
	region := slot_heap_test_region(1024)
	defer slot_heap_test_free(region)
	heap: Slot_Heap
	slot_heap_init(&heap, region, &f.pool)
	allocator := slot_heap_allocator(&heap)
	pieces: [4][]u8

	for size, i in ([4]int{ 700, 1800, 1900, 5000 }) {
		pieces[i], _ = mem.alloc_bytes(size, 16, allocator)

		for at := 0; at < size; at += len(SECRET) {
			copy(pieces[i][at:], SECRET)
		}
	}

	testing.expect(t, block_pool_out(&f.pool) == 1 && block_pool_out(&f.large) == 1)

	for piece in pieces {
		mem.free_bytes(piece, allocator)
	}

	slot_heap_wipe(&heap)

	for storage, i in ([3][]u8{ region, f.region, f.large_region }) {
		sanitizer.address_unpoison(storage)
		at := bytes.index(storage, transmute([]u8)string(SECRET))
		testing.expectf(t, at < 0, "storage %v still holds it at %v", i, at)
	}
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

slot_heap_test_walk :: proc(t: ^testing.T, region: ^Slot_Region, step: int) -> (used, largest: int) {
	listed := region.first
	offset := u32(0)
	free_before := false

	for int(offset) < len(region.octets) {
		block := slot_region_header(region, offset)
		testing.expectf(t, block.size >= SLOT_HEAP_LEAST && block.size % SLOT_HEAP_ALIGNMENT == 0, "step %d: a piece of %d", step, block.size)
		testing.expectf(t, !(free_before && block.free), "step %d: two free pieces side by side at %d", step, offset)
		testing.expectf(t, block.free == (offset == listed), "step %d: the list and the piece at %d disagree", step, offset)

		if block.free {
			listed = block.next
			largest = max(largest, int(block.size))
		} else {
			used += int(block.size)
		}

		free_before = block.free
		offset += block.size
	}

	testing.expectf(t, int(offset) == len(region.octets) && listed == SLOT_REGION_END, "step %d: the pieces fill the region", step)
	return
}

@(test)
a_slot_heap_links_its_free_pieces_and_refuses_only_without_a_gap :: proc(t: ^testing.T) {
	PIECES :: 48
	EXTENSIONS :: 3
	region := slot_heap_test_region(6144)
	defer slot_heap_test_free(region)
	blocks := slot_heap_test_region(EXTENSIONS * 4096)
	defer slot_heap_test_free(blocks)
	pool: Block_Pool
	testing.expect_value(t, block_pool_init_fixed(&pool, blocks, 4096, EXTENSIONS, nil), Allocator_Error.None)
	heap: Slot_Heap
	slot_heap_init(&heap, region, &pool)
	allocator := slot_heap_allocator(&heap)
	pieces: [PIECES][]u8
	marks: [PIECES]u8
	random := u64(0x9e3779b97f4a7c15)
	refused, resized, extended := 0, 0, 0

	for step in 0 ..< 30_000 {
		random ~= random << 13
		random ~= random >> 7
		random ~= random << 17
		at := int(random >> 8 % PIECES)
		size := 1 + int(random >> 24 % (4016 if random >> 60 == 0 else 700))
		mark := u8(step)

		if pieces[at] == nil {
			fits := false
			need := SLOT_HEAP_HEADER + slot_heap_round(size)
			_, largest := slot_heap_test_walk(t, &heap.region, step)
			fits ||= largest >= need

			for extension := heap.extended; extension != nil; extension = extension.next {
				_, largest = slot_heap_test_walk(t, &extension.region, step)
				fits ||= largest >= need
			}

			piece, error := mem.alloc_bytes(size, 16, allocator)
			testing.expectf(t, (error == nil) == (fits || heap.held > extended || pool.spares > 0), "step %d: %v with %d", step, error, size)

			if error != nil {
				testing.expectf(t, !fits, "step %d: refused beside a gap", step)
				refused += 1
				continue
			}

			for octet in piece {
				testing.expectf(t, octet == 0, "step %d: a new piece is zeroed", step)
			}

			pieces[at], marks[at] = piece, mark
			mem.set(raw_data(piece), mark, len(piece))
		} else if random >> 56 % 4 == 0 {
			piece, error := mem.resize_bytes(pieces[at], size, 16, allocator)

			if error == nil {
				for octet, i in piece {
					testing.expectf(t, octet == (marks[at] if i < len(pieces[at]) else 0), "step %d: octet %d of a resized piece", step, i)
				}

				pieces[at], marks[at] = piece, mark
				mem.set(raw_data(piece), mark, len(piece))
				resized += 1
			}
		} else {
			for octet in pieces[at] {
				testing.expectf(t, octet == marks[at], "step %d: a piece kept its octets", step)
			}

			mem.free_bytes(pieces[at], allocator)
			pieces[at] = nil
		}

		used, live := 0, 0

		for piece in pieces {
			live += int(piece != nil)
		}

		used, _ = slot_heap_test_walk(t, &heap.region, step)
		extended = 0

		for extension := heap.extended; extension != nil; extension = extension.next {
			inside, _ := slot_heap_test_walk(t, &extension.region, step)
			testing.expectf(t, extension.live > 0 && inside > 0, "step %d: an empty extension stayed", step)
			used += inside
			extended += 1
		}

		testing.expectf(t, heap.live == live && heap.used == used && heap.held == extended, "step %d: the counts", step)

		if testing.failed(t) {
			return
		}
	}

	testing.expect(t, refused > 100 && resized > 100, "both came up often")

	for piece in pieces {
		mem.free_bytes(piece, allocator)
	}

	testing.expect(t, heap.live == 0 && heap.used == 0 && heap.held == 0 && pool.spares == EXTENSIONS, "all came back")
	block_pool_destroy(&pool)
}

@(test)
a_slot_heap_stops_at_a_piece_given_back_twice :: proc(t: ^testing.T) {
	when !testing.INLINE {
		@(static) region: [BLOCK_ALIGNMENT * 8]u8
		heap: Slot_Heap
		base := (BLOCK_ALIGNMENT - int(uintptr(&region[0]) % BLOCK_ALIGNMENT)) % BLOCK_ALIGNMENT
		slot_heap_init(&heap, region[base:][:BLOCK_ALIGNMENT * 4])
		allocator := slot_heap_allocator(&heap)
		_, _ = mem.alloc_bytes(16, 16, allocator)
		piece, error := mem.alloc_bytes(16, 16, allocator)
		testing.expect_value(t, error, nil)
		mem.free_bytes(piece, allocator)
		testing.expect_assert(t, "budget: a slot heap block given back twice")
		mem.free_bytes(piece, allocator)
	}
}
