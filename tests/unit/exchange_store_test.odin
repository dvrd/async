package async

import rt "base:runtime"
import "base:sanitizer"
import "budget"
import "core:mem"
import "core:slice"
import "core:testing"
import "owned"

STORE_PIECE :: REQUEST_BLOCK_BYTES - budget.ARENA_BLOCK_HEADER - size_of(Exchange_Piece)

Exchange_Store_Fixture :: struct {
	track:    mem.Tracking_Allocator,
	region:   []u8,
	pool:     budget.Block_Pool,
	tally:    budget.Block_Tally,
	request:  budget.Arena,
	x:        Exchange_Body,
	store:    ^Exchange_Store,
	produced: int,
	received: int,
}

store_fixture_init :: proc(
	f: ^Exchange_Store_Fixture,
	config: Exchange_Config = {},
	blocks := 0,
	limit := 0,
) {
	heap := rt.heap_allocator()
	mem.tracking_allocator_init(&f.track, heap, heap)
	if blocks == 0 {
		pool := budget.Block_Pool_Config {
			block_bytes = REQUEST_BLOCK_BYTES,
			keep        = 4,
			backing     = heap,
		}
		assert(budget.block_pool_init(&f.pool, pool) == .None)
	} else {
		region, error := mem.alloc_bytes(blocks * REQUEST_BLOCK_BYTES, budget.BLOCK_ALIGNMENT, heap)
		assert(error == nil)
		f.region = region
		assert(budget.block_pool_init_fixed(&f.pool, region, REQUEST_BLOCK_BYTES, blocks, nil) == .None)
	}
	assert(budget.arena_init(&f.request, &f.pool, {}, limit, &f.tally) == .None)
	_, taken := budget.arena_alloc(&f.request, 64)
	assert(taken == nil)
	assert(exchange_init(&f.x, .GET, config, mem.tracking_allocator(&f.track)) == nil)
	assert(exchange_respond(&f.x, {status = .OK, content_length = -1}) == nil)
}

store_fixture_bind :: proc(f: ^Exchange_Store_Fixture) {
	store, refused := exchange_store_make(&f.x, &f.request)
	assert(refused == nil)
	f.store = store
	exchange_bind(&f.x, store)
}

store_fixture_destroy :: proc(t: ^testing.T, f: ^Exchange_Store_Fixture) {
	exchange_destroy(&f.x)
	exchange_store_end(f.store)
	budget.arena_destroy(&f.request)
	testing.expect_value(t, f.tally, budget.Block_Tally{})
	testing.expect_value(t, budget.block_pool_out(&f.pool), 0)
	budget.block_pool_destroy(&f.pool)
	sanitizer.address_unpoison(f.region)
	mem.free_bytes(f.region, rt.heap_allocator())
	testing.expect_value(t, f.track.current_memory_allocated, i64(0))
	testing.expect_value(t, len(f.track.bad_free_array), 0)
	mem.tracking_allocator_destroy(&f.track)
}

store_octet :: proc(at: int) -> u8 {
	return u8(at % 251) + 1
}

store_submit :: proc(f: ^Exchange_Store_Fixture, size: int) -> Exchange_Submit_Result {
	allocator := mem.tracking_allocator(&f.track)
	storage, error := mem.make([]u8, size, allocator)
	assert(error == nil)
	for &octet, i in storage {
		octet = store_octet(f.produced + i)
	}
	chunk := owned.Chunk{ data = storage, storage = storage, allocator = allocator }
	result := exchange_submit(&f.x, &chunk)
	if result == .Accepted {
		f.produced += size
	} else {
		owned.destroy(&chunk)
	}
	return result
}

store_receive :: proc(t: ^testing.T, f: ^Exchange_Store_Fixture, size: int) -> int {
	octets := make([]u8, size)
	defer delete(octets)
	n := exchange_store_read(f.store, octets)
	for octet, i in octets[:n] {
		if octet != store_octet(f.received + i) {
			testing.expectf(t, false, "octet %d is %d", f.received + i, octet)
			break
		}
	}
	f.received += n
	return n
}

store_frame :: proc(f: ^Exchange_Store_Fixture, octets: int) -> ^Exchange_Piece {
	begins := cast(^Exchange_Piece)f.store.unsent.piece
	begins.frames += 1
	exchange_store_skip(f.store, octets)
	return begins
}

@(test)
a_bound_exchange_copies_a_chunk_and_gives_it_back_at_once :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f)
	defer store_fixture_destroy(t, &f)
	a, b: Slot
	first, second := chunk_from(&a, "abc"), chunk_from(&b, "de")
	testing.expect_value(t, exchange_submit(&f.x, &first), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, a.releases, 0)
	store_fixture_bind(&f)
	testing.expect_value(t, a.releases, 1)
	testing.expect_value(t, exchange_submit(&f.x, &second), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, b.releases, 1)
	testing.expect(t, !owned.valid(&second), "the chunk is no longer the caller's")
	testing.expect_value(t, f.x.produced_bytes, i64(5))
	testing.expect_value(t, exchange_retained_bytes(&f.x), 5)
	testing.expect_value(t, exchange_finish(&f.x), nil)
	testing.expect_value(t, exchange_complete(&f.x), Error(.Wrong_Phase))
	octets: [8]u8
	testing.expect_value(t, exchange_store_read(f.store, octets[:]), 5)
	testing.expect_value(t, string(octets[:5]), "abcde")
	testing.expect_value(t, exchange_complete(&f.x), nil)
	testing.expect(t, f.x._store == nil, "a complete exchange has no store")
	testing.expect(t, a.releases == 1 && b.releases == 1)
}

store_release_destroys :: proc(storage: []u8, user: rawptr) {
	x := cast(^Exchange_Body)user
	exchange_destroy(x)
}

@(test)
the_release_of_a_copied_chunk_may_destroy_its_exchange :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	octets := [3]u8{ 1, 2, 3 }
	storage := octets[:]
	chunk, taken := owned.take_custom(&storage, 3, store_release_destroys, &f.x)
	assert(taken == nil)
	testing.expect_value(t, exchange_submit(&f.x, &chunk), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, f.x.state, Exchange_State.Uninitialized)
	testing.expect(t, f.x.produced_bytes == 0 && f.x._store == nil, "nothing was written after")
	testing.expect_value(t, f.store.waits, 3)
}

@(test)
a_store_gives_blocks_back_as_its_octets_are_read :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	testing.expect_value(t, store_submit(&f, 3 * STORE_PIECE), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, f.tally.blocks, 4)
	testing.expect_value(t, store_receive(t, &f, STORE_PIECE - 1), STORE_PIECE - 1)
	testing.expect_value(t, f.tally.blocks, 4)
	testing.expect_value(t, store_receive(t, &f, 1), 1)
	testing.expect_value(t, f.tally.blocks, 3)
	testing.expect(t, f.store.held == 2 * STORE_PIECE && !f.store.room, "the chunk has not ended")
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, f.tally.blocks, 4)
	testing.expect_value(t, store_receive(t, &f, 2 * STORE_PIECE), 2 * STORE_PIECE)
	testing.expect(t, f.store.room && f.store.chunks == 1, "the first chunk ended")
	testing.expect_value(t, f.tally.blocks, 2)
	testing.expect_value(t, store_receive(t, &f, 100), 10)
	testing.expect_value(t, f.tally.blocks, 1)
	testing.expect(t, f.store.held == 0 && f.store.oldest == nil && f.store.newest == nil)
	testing.expect_value(t, store_submit(&f, 2 * STORE_PIECE), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, store_receive(t, &f, 1 << 16), 2 * STORE_PIECE)
}

@(test)
octets_on_their_way_count_until_they_leave :: proc(t: ^testing.T) {
	FRAME :: 16384
	f: Exchange_Store_Fixture
	store_fixture_init(&f, { max_retained_bytes = 4 * FRAME })
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	for _ in 0 ..< 2 {
		testing.expect_value(t, store_submit(&f, 2 * FRAME), Exchange_Submit_Result.Accepted)
	}
	frames: [4]^Exchange_Piece
	for &frame in frames {
		frame = store_frame(&f, FRAME)
	}
	testing.expect(t, f.store.waits == 0 && f.store.held == 4 * FRAME)
	testing.expect_value(t, store_submit(&f, 1), Exchange_Submit_Result.Backpressure)
	exchange_store_frame_left(frames[0])
	testing.expect(t, f.store.held > 3 * FRAME && f.store.held < 4 * FRAME)
	testing.expect(t, !f.store.room, "the first chunk has not left whole")
	exchange_store_frame_left(frames[1])
	testing.expect(t, f.store.room && f.store.chunks == 1, "the first chunk has left")
	testing.expect_value(t, f.store.held, 2 * FRAME)
	testing.expect_value(t, store_submit(&f, 2 * FRAME), Exchange_Submit_Result.Accepted)
	exchange_store_frame_left(frames[2])
	exchange_store_frame_left(frames[3])
	testing.expect(t, f.store.held == 2 * FRAME && f.store.waits == 2 * FRAME)
}

@(test)
frames_may_leave_in_any_order :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	testing.expect_value(t, store_submit(&f, 4 * STORE_PIECE), Exchange_Submit_Result.Accepted)
	first := store_frame(&f, STORE_PIECE + 10)
	second := store_frame(&f, 20)
	third := store_frame(&f, STORE_PIECE)
	testing.expect(t, second == third && first != second, "two frames begin in one piece")
	exchange_store_frame_left(third)
	testing.expect_value(t, f.store.held, 4 * STORE_PIECE)
	exchange_store_frame_left(first)
	testing.expect_value(t, f.store.held, 3 * STORE_PIECE)
	exchange_store_frame_left(second)
	testing.expect_value(t, f.store.held, 2 * STORE_PIECE)
	testing.expect_value(t, f.tally.blocks, 3)
}

@(test)
an_ended_store_keeps_only_what_is_on_its_way :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	testing.expect_value(t, store_submit(&f, 3 * STORE_PIECE), Exchange_Submit_Result.Accepted)
	done, frame := store_frame(&f, STORE_PIECE), store_frame(&f, 10)
	exchange_unbind(&f.x)
	exchange_store_end(f.store)
	exchange_store_end(f.store)
	testing.expect_value(t, f.store.waits, 0)
	testing.expect_value(t, f.tally.blocks, 4)
	exchange_store_frame_left(done)
	testing.expect_value(t, f.tally.blocks, 3)
	exchange_store_frame_left(frame)
	testing.expect_value(t, f.tally.blocks, 1)
	testing.expect(t, f.store.arena.pool == nil, "the last frame took the store's memory along")
	testing.expect_value(t, store_submit(&f, 5), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, f.x._body.count, 1)
}

@(test)
a_refused_store_leaves_the_exchange_and_the_request_as_they_were :: proc(t: ^testing.T) {
	for limit in ([]int{ 0, REQUEST_BLOCK_BYTES }) {
		f: Exchange_Store_Fixture
		store_fixture_init(&f, blocks = 3, limit = limit)
		defer store_fixture_destroy(t, &f)
		testing.expect_value(t, store_submit(&f, STORE_PIECE), Exchange_Submit_Result.Accepted)
		testing.expect_value(t, store_submit(&f, 2 * STORE_PIECE), Exchange_Submit_Result.Accepted)
		before := budget.arena_mark(&f.request)
		store, refused := exchange_store_make(&f.x, &f.request)
		testing.expect(t, store == nil && refused == budget.Allocator_Error.Exhausted)
		testing.expect_value(t, budget.arena_mark(&f.request), before)
		testing.expect_value(t, f.request.limit_bytes, limit)
		testing.expect_value(t, f.tally.blocks, 1)
		testing.expect(t, f.x._store == nil && f.x._body.count == 2, "the exchange holds its chunks")
		testing.expect(t, exchange_release_body(&f.x))
		f.received = STORE_PIECE
		store_fixture_bind(&f)
		testing.expect_value(t, store_receive(t, &f, 1 << 16), 2 * STORE_PIECE)
	}
}

@(test)
a_full_request_still_has_room_for_the_record_of_its_store :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f, limit = REQUEST_BLOCK_BYTES)
	defer store_fixture_destroy(t, &f)
	_, filled := budget.arena_alloc(&f.request, budget.arena_room(&f.request))
	testing.expect_value(t, filled, nil)
	store_fixture_bind(&f)
	testing.expect_value(t, f.request.limit_bytes, 2 * REQUEST_BLOCK_BYTES)
	testing.expect_value(t, store_submit(&f, 5 * STORE_PIECE), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, store_receive(t, &f, 1 << 16), 5 * STORE_PIECE)
}

@(test)
an_empty_chunk_only_asks_for_more :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	slot: Slot
	empty := chunk_from(&slot, "")
	testing.expect_value(t, exchange_submit(&f.x, &empty), Exchange_Submit_Result.Accepted)
	testing.expect(t, f.store.room && f.store.waits == 0 && f.store.chunks == 0)
	testing.expect_value(t, slot.releases, 1)
	testing.expect_value(t, f.tally.blocks, 1)
	exchange_store_heard(f.store)
	testing.expect(t, !f.store.room)
}

@(test)
an_answer_refused_with_nothing_held_is_starved_until_it_is_heard :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f, blocks = 2)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	calls := 0
	exchange_notify_set(&f.x, exchange_test_note, &calls)
	other, taken := budget.block_take(&f.pool)
	assert(taken == nil)
	slot: Slot
	chunk := chunk_from(&slot, "abc")
	testing.expect_value(t, exchange_submit(&f.x, &chunk), Exchange_Submit_Result.Backpressure)
	testing.expect(t, owned.valid(&chunk) && slot.releases == 0, "the chunk stays with the caller")
	testing.expect(t, exchange_store_starved(f.store) && calls == 1)
	testing.expect_value(t, f.tally.blocks, 1)
	exchange_store_heard(f.store)
	testing.expect(t, !exchange_store_starved(f.store))
	testing.expect_value(t, exchange_submit(&f.x, &chunk), Exchange_Submit_Result.Backpressure)
	budget.block_give(&f.pool, other)
	testing.expect_value(t, exchange_submit(&f.x, &chunk), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, store_submit(&f, STORE_PIECE), Exchange_Submit_Result.Backpressure)
	octets: [4]u8
	testing.expect_value(t, exchange_store_read(f.store, octets[:]), 3)
	testing.expect(t, !exchange_store_starved(f.store), "an accepted chunk ends the hunger")
}

@(test)
a_refused_chunk_gives_back_the_blocks_it_got :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f, blocks = 6)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	taken: [4][^]u8
	for &block in taken {
		error: budget.Error
		block, error = budget.block_take(&f.pool)
		assert(error == nil)
	}
	testing.expect_value(t, budget.block_pool_out(&f.pool), 5)
	testing.expect_value(t, store_submit(&f, 2 * STORE_PIECE), Exchange_Submit_Result.Backpressure)
	testing.expect_value(t, f.tally, budget.Block_Tally{ blocks = 1 })
	testing.expect_value(t, budget.block_pool_out(&f.pool), 5)
	for block in taken {
		budget.block_give(&f.pool, block)
	}
	testing.expect_value(t, store_submit(&f, 2 * STORE_PIECE), Exchange_Submit_Result.Accepted)
}

@(test)
an_exchange_holds_no_more_chunks_than_its_capacity :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	for _ in 0 ..< EXCHANGE_DEFAULT_CHUNK_CAPACITY {
		testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Accepted)
	}
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Backpressure)
	testing.expect_value(t, store_receive(t, &f, 9), 9)
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Backpressure)
	testing.expect_value(t, store_receive(t, &f, 1), 1)
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Accepted)
}

@(test)
an_answer_that_holds_something_leaves_the_last_blocks_to_others :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f, blocks = 32)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	taken: [29][^]u8
	for &block in taken {
		error: budget.Error
		block, error = budget.block_take(&f.pool)
		assert(error == nil)
	}
	testing.expect_value(t, budget.block_tally_left(&f.pool), 0)
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Backpressure)
	testing.expect(t, !f.store.refused, "its own octets will wake it")
	testing.expect_value(t, store_receive(t, &f, 10), 10)
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Accepted)
	for block in taken {
		budget.block_give(&f.pool, block)
	}
	testing.expect_value(t, store_submit(&f, 10), Exchange_Submit_Result.Accepted)
}

@(test)
a_chunk_that_could_never_fit_is_refused_for_good :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f, { max_retained_bytes = 1 << 20 }, blocks = 96)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	most := (budget.block_tally_most(&f.pool) - EXCHANGE_STORE_NEIGHBOR_BLOCKS) * STORE_PIECE
	testing.expect_value(t, f.store.most, most)
	testing.expect_value(t, store_submit(&f, most + 1), Exchange_Submit_Result.Limit_Exceeded)
	testing.expect(t, !exchange_store_starved(f.store), "waiting would not help")
	testing.expect_value(t, store_submit(&f, most), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, store_submit(&f, STORE_PIECE * EXCHANGE_STORE_NEIGHBOR_BLOCKS), Exchange_Submit_Result.Backpressure)
	testing.expect_value(t, store_receive(t, &f, most), most)
}

@(test)
octets_are_wiped_before_their_block_goes_back :: proc(t: ^testing.T) {
	f: Exchange_Store_Fixture
	store_fixture_init(&f, blocks = 8)
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	for ends in ([]bool{ false, true }) {
		testing.expect_value(t, store_submit(&f, 3 * STORE_PIECE), Exchange_Submit_Result.Accepted)
		first := uintptr(raw_data((cast(^Exchange_Piece)f.store.oldest).data))
		at := int(first - uintptr(raw_data(f.region)))
		testing.expect_value(t, store_receive(t, &f, STORE_PIECE), STORE_PIECE)
		if ends {
			exchange_store_end(f.store)
		}
		piece := f.region[at:][:STORE_PIECE]
		sanitizer.address_unpoison(piece)
		clean := 0
		for octet in piece {
			clean += int(octet == 0)
		}
		testing.expect_value(t, clean, STORE_PIECE)
		if !ends {
			testing.expect_value(t, store_receive(t, &f, 1 << 16), 2 * STORE_PIECE)
		}
	}
	for block := 1; block < 8; block += 1 {
		octets := f.region[block * REQUEST_BLOCK_BYTES + budget.ARENA_BLOCK_HEADER:]
		octets = octets[:REQUEST_BLOCK_BYTES - budget.ARENA_BLOCK_HEADER]
		sanitizer.address_unpoison(octets)
		_, dirty := slice.linear_search_proc(octets, proc(octet: u8) -> bool { return octet != 0 })
		testing.expectf(t, !dirty, "block %d still has octets of the answer", block)
	}
}

@(test)
a_store_charges_the_scope_of_its_exchange :: proc(t: ^testing.T) {
	root, created := budget.create_root({ bytes = 1 << 20, streams = 8, jobs = 8 })
	assert(created == .None)
	defer budget.release_scope(&root)
	f: Exchange_Store_Fixture
	store_fixture_init(&f, { scope = root })
	defer store_fixture_destroy(t, &f)
	store_fixture_bind(&f)
	before := budget_view(root).used.bytes
	testing.expect_value(t, store_submit(&f, 2 * STORE_PIECE), Exchange_Submit_Result.Accepted)
	testing.expect_value(t, budget_view(root).used.bytes, before + 2 * REQUEST_BLOCK_BYTES)
	left := budget_view(root).limits.bytes - budget_view(root).used.bytes
	rest, reserved := budget.reserve(root, { bytes = left })
	assert(reserved == .None)
	testing.expect_value(t, store_submit(&f, STORE_PIECE), Exchange_Submit_Result.Budget_Rejected)
	testing.expect_value(t, f.x._admission_error, budget.Scope_Error.Limit_Exceeded)
	testing.expect(t, !f.store.refused, "a full scope is not a full pool")
	budget.release(&rest)
	testing.expect_value(t, store_receive(t, &f, 1 << 16), 2 * STORE_PIECE)
	testing.expect_value(t, budget_view(root).used.bytes, before)
}
