package quic

import "core:mem"
import "core:testing"
import "shared:async/budget"

Credit_Fixture :: struct {
	store:   Resident_Store,
	windows: Stream_Windows,
	memory:  []u8,
	c:       ^Connection,
}

CREDIT_WINDOW :: 4096
CREDIT_STREAMS :: [2]u64{1, 4}
CREDIT_RESIDENT :: Stream_Resident{blocks = 14, ring_groups = 2}

credit_fixture :: proc(f: ^Credit_Fixture, resident: Stream_Resident, blocks, rings: int) {
	f.windows = {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
		resident  = resident,
	}
	resident_store_init(&f.store, &f.windows, blocks, rings, 0)
	f.memory = resident_memory(&f.windows)
	f.c = new(Connection)
}

credit_fixture_destroy :: proc(f: ^Credit_Fixture) {
	free(f.c)
	_ = mem.free_bytes(f.memory)
	resident_store_destroy(&f.store)
}

credit_setup :: proc(f: ^Credit_Fixture, window: u64, streams: [2]u64) -> Connection_Error {
	e := pool_setup(f.c, f.windows, window, streams)

	if e == .None {
		f.c.recv_streams = streams
		f.c.credit = { window = window }
	}

	return e
}

@(test)
credit_need_is_a_block_a_kilobyte_and_two_a_stream :: proc(t: ^testing.T) {
	testing.expect_value(t, credit_need(0, 0), 0)
	testing.expect_value(t, credit_need(1, 0), 1)
	testing.expect_value(t, credit_need(1024, 0), 1)
	testing.expect_value(t, credit_need(1025, 1), 4)
	testing.expect_value(t, credit_need(4 * 1024, 1 + 4), 14)
	testing.expect_value(t, credit_need(15 * 1024, 9 + 4), 41)
	testing.expect_value(t, credit_need(256 * 1024, 100 + 16), 488)
	testing.expect_value(t, credit_need(4 << 20, 100 + 16), 4328)
}

@(test)
credit_stream_limits_are_one_number_or_one_a_kind :: proc(t: ^testing.T) {
	limits, valid := credit_stream_limits({}, 32)
	testing.expect(t, valid && limits == [2]u64{32, 32})
	limits, valid = credit_stream_limits({1, 4}, 32)
	testing.expect(t, valid && limits == [2]u64{1, 4})
	limits, valid = credit_stream_limits({0, 4}, 32)
	testing.expect(t, valid && limits == [2]u64{0, 4})
	_, valid = credit_stream_limits({33, 4}, 32)
	testing.expect(t, !valid, "more request streams than the limit")
	_, valid = credit_stream_limits({1, 33}, 32)
	testing.expect(t, !valid, "more unidirectional streams than the limit")
}

@(test)
credit_setup_refuses_credit_it_holds_no_blocks_for :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, {blocks = 22, ring_groups = 2}, 16, 3)
	defer credit_fixture_destroy(&f)

	testing.expect_value(t, credit_setup(&f, 12 * 1024 + 1, CREDIT_STREAMS), Connection_Error.Invalid)
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {5, 4}), Connection_Error.Invalid)
	testing.expect_value(t, credit_setup(&f, 0, {8, 4}), Connection_Error.Invalid)
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {1, 8}), Connection_Error.Invalid)
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {200, 4}), Connection_Error.Invalid)
	testing.expect(t, mem.check_zero(f.memory), "a refused setup wrote to the memory")
	testing.expect_value(t, credit_setup(&f, 12 * 1024, CREDIT_STREAMS), Connection_Error.None)
	testing.expect_value(t, f.c.streams.quota[.Recv], 0)
	testing.expect(t, credit_backed(f.c) && credit_covered(f.c))
	pool_release(f.c)
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {4, 4}), Connection_Error.None)
	testing.expect(t, credit_covered(f.c))
	pool_release(f.c)
}

@(test)
credit_counts_the_streams_that_may_hold_octets :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, {blocks = 30, ring_groups = 4}, 16, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {4, 4}), Connection_Error.None)
	defer pool_release(c)

	testing.expect_value(t, credit_receivers(c), 8)
	testing.expect_value(t, credit_records(c), 8)
	c.opened = {3, 1, 4, 3}
	testing.expect_value(t, credit_receivers(c), 9)
	testing.expect_value(t, credit_records(c), 12)
	c.credit.reaped = {2, 1, 1, 2}
	testing.expect_value(t, credit_receivers(c), 2 + 3 + 0)
	testing.expect_value(t, credit_records(c), 2 + 3 + 0 + 1)
	c.recv_streams = {6, 5}
	testing.expect_value(t, credit_receivers(c), 4 + 4 + 0)

	c.role = .Client
	c.credit.reaped = {}
	c.opened = {2, 0, 3, 0}
	c.recv_streams = {4, 4}
	testing.expect_value(t, credit_receivers(c), 8 + 2)
	testing.expect_value(t, credit_records(c), 8 + 2 + 3)
	c.role = .Server
	c.opened = {}
}

@(test)
credit_refuses_a_local_stream_it_cannot_cover :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, {blocks = 16, ring_groups = 2}, 16, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, CREDIT_STREAMS), Connection_Error.None)
	defer pool_release(c)

	for stream in 0 ..< 3 {
		buf, e := open_local(c, u64(stream) << 2 | 3)
		testing.expect(t, e == .None && buf != nil, "a unidirectional stream of its own")
	}

	testing.expect_value(t, credit_records(c), 8)
	_, e := open_local(c, 3 << 2 | 3)
	testing.expect_value(t, e, Connection_Error.Capacity)
	testing.expect_value(t, c.opened[3], u64(3))
	testing.expect(t, credit_covered(c))

	c.credit.reaped[3] = 1
	bidi, opened := open_local(c, 1)
	testing.expect(t, opened == .None && bidi != nil, "a stream of its own the two spare blocks cover")
	testing.expect_value(t, credit_receivers(c), 6)
	_, e = open_local(c, 1 << 2 | 1)
	testing.expect_value(t, e, Connection_Error.Capacity)
	testing.expect(t, credit_covered(c))
	c.credit.reaped[3] = 0

	plain := new(Connection)
	defer free(plain)
	pool_small(plain, context.allocator)
	defer pool_release(plain)
	plain.role = .Server
	testing.expect(t, !credit_backed(plain) && credit_covered(plain))

	for stream in 0 ..< STREAM_RESIDENT {
		_, plain_error := open_local(plain, u64(stream) << 2 | 3)
		testing.expect_value(t, plain_error, Connection_Error.None)
	}
}

@(test)
credit_blocks_of_the_store_never_reach_the_receive_side :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_RESIDENT, 48, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, CREDIT_STREAMS), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams
	a := &c.bufs[0]
	a.used = true

	for _ in 0 ..< CREDIT_RESIDENT.blocks {
		testing.expect(t, pool_take(p, .Recv, true) != 0)
	}

	testing.expect_value(t, pool_take(p, .Recv, true), u32(0))
	testing.expect_value(t, pool_take(p, .Recv), u32(0))
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 0)
	sent := pool_take(p, .Send)
	testing.expect(t, sent != 0 && !pool_owns(p, sent), "the send side took a block of the connection's own")
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 1)
	pool_give(p, .Send, sent, 0)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 0)
	testing.expect_value(t, p.reserve_n, 0)

	for index in 0 ..< CREDIT_RESIDENT.blocks {
		pool_give(p, .Recv, u32(p.store.blocks + 1 + index), 0)
	}

	testing.expect_value(t, p.reserve_n, CREDIT_RESIDENT.blocks)
	sent = pool_take(p, .Send)
	testing.expect(t, sent != 0 && !pool_owns(p, sent), "the send side took from the reserve")
	testing.expect_value(t, p.reserve_n, CREDIT_RESIDENT.blocks)
	pool_give(p, .Send, sent, 0)
}
