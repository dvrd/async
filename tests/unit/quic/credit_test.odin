package quic

import "core:mem"
import "core:testing"
import "shared:async/budget"

Credit_Fixture :: struct {
	store:   Resident_Store,
	windows: Stream_Windows,
	memory:  []u8,
	stats:   Credit_Stats,
	c:       ^Connection,
}

CREDIT_WINDOW :: 4096
CREDIT_STREAMS :: [2]u64{1, 4}
CREDIT_RESIDENT :: Stream_Resident{blocks = 14, ring_groups = 2}

credit_fixture :: proc(
	f: ^Credit_Fixture,
	resident: Stream_Resident,
	blocks, rings: int,
	extensions := 0,
) {
	f.windows = {
		send      = 4096,
		recv      = 4096,
		allocator = mem.panic_allocator(),
		resident  = resident,
	}
	resident_store_init(&f.store, &f.windows, blocks, rings, extensions)
	f.memory = resident_memory(&f.windows)
	f.c = new(Connection)
}

credit_fixture_destroy :: proc(f: ^Credit_Fixture) {
	free(f.c)
	_ = mem.free_bytes(f.memory)
	resident_store_destroy(&f.store)
}

credit_setup :: proc(
	f: ^Credit_Fixture,
	window: u64,
	streams: [2]u64,
	lease := Credit_Limits{},
	local_uni: u64 = 0,
) -> Connection_Error {
	credit, valid := credit_begin(window, streams, lease, f.windows.resident, local_uni)

	if !valid {
		return .Invalid
	}

	e := pool_setup(f.c, f.windows, window, streams)

	if e == .None {
		f.c.recv_streams = streams
		f.c.credit = credit
		f.c.credit.stats = &f.stats
		f.c.raise_stream_limits = true
		f.c.model.recv_max_data = window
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

CREDIT_SRTT :: 100_000 * MICROS
CREDIT_LEASE :: Credit_Limits{window = 4 * CREDIT_WINDOW}

credit_test_read :: proc(c: ^Connection, n: int, after: i64) {
	c.model.clock += after
	_ = recovery_receive_grant(&c.model, u64(n))
	credit_read(c, n)
	credit_settle(c)
}

credit_test_paced :: proc(f: ^Credit_Fixture, lease: Credit_Limits) -> Connection_Error {
	e := credit_setup(f, CREDIT_WINDOW, CREDIT_STREAMS, lease)
	f.c.model.has_first_rtt = true
	f.c.model.smoothed_rtt = CREDIT_SRTT

	return e
}

@(test)
credit_begin_takes_a_lease_only_past_a_resident_part :: proc(t: ^testing.T) {
	credit, valid := credit_begin(CREDIT_WINDOW, {1000, 4}, {}, {})
	testing.expect(t, valid, "a connection without a resident part and without a lease")
	testing.expect_value(t, credit.limit, Credit_Limits{CREDIT_WINDOW, {1000, 4}})
	testing.expect_value(t, credit.floor, credit.limit)
	_, valid = credit_begin(CREDIT_WINDOW, CREDIT_STREAMS, CREDIT_LEASE, {})
	testing.expect(t, !valid, "a lease without a resident part")
	credit, valid = credit_begin(CREDIT_WINDOW, CREDIT_STREAMS, CREDIT_LEASE, CREDIT_RESIDENT)
	testing.expect(t, valid)
	testing.expect_value(t, credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, credit.floor, Credit_Limits{CREDIT_WINDOW, CREDIT_STREAMS})
	testing.expect_value(t, credit.limit, Credit_Limits{4 * CREDIT_WINDOW, CREDIT_STREAMS})
	credit, valid = credit_begin(CREDIT_WINDOW, CREDIT_STREAMS, {streams = {9, 0}}, CREDIT_RESIDENT)
	testing.expect(t, valid)
	testing.expect_value(t, credit.limit, Credit_Limits{CREDIT_WINDOW, {9, 4}})
	_, valid = credit_begin(CREDIT_WINDOW, CREDIT_STREAMS, {window = CREDIT_WINDOW - 1}, CREDIT_RESIDENT)
	testing.expect(t, !valid, "a lease below the resident window")
	_, valid = credit_begin(CREDIT_WINDOW, {4, 4}, {streams = {3, 0}}, CREDIT_RESIDENT)
	testing.expect(t, !valid, "a lease below the resident streams")
	_, valid = credit_begin(
		CREDIT_WINDOW,
		CREDIT_STREAMS,
		{streams = {CONNECTION_STREAMS + 1, 0}},
		CREDIT_RESIDENT,
	)
	testing.expect(t, !valid, "more streams than a connection has records")
	_, valid = credit_begin(CREDIT_WINDOW, CREDIT_STREAMS, {window = 1 << 62}, CREDIT_RESIDENT)
	testing.expect(t, !valid, "a window no limit can carry")
}

@(test)
credit_window_doubles_after_a_fast_round_and_halves_after_a_slow_one :: proc(t: ^testing.T) {
	K :: 1024
	half := u64(8 * K + 1)
	testing.expect_value(t, credit_window_next(16 * K, half, 2 * CREDIT_SRTT, CREDIT_SRTT, 16 * K, 64 * K), 32 * K)
	slower := 2 * CREDIT_SRTT + CREDIT_SRTT / 100
	testing.expect_value(t, credit_window_next(16 * K, half, slower, CREDIT_SRTT, 16 * K, 64 * K), 16 * K)
	testing.expect_value(t, credit_window_next(16 * K, 16 * K, 4 * CREDIT_SRTT - 1, CREDIT_SRTT, 16 * K, 64 * K), 32 * K)
	testing.expect_value(t, credit_window_next(16 * K, 16 * K, 4 * CREDIT_SRTT, CREDIT_SRTT, 16 * K, 64 * K), 16 * K)
	testing.expect_value(t, credit_window_next(48 * K, 48 * K, 0, CREDIT_SRTT, 16 * K, 64 * K), 64 * K)
	testing.expect_value(t, credit_window_next(64 * K, 64 * K, 0, CREDIT_SRTT, 16 * K, 64 * K), 64 * K)
	testing.expect_value(t, credit_window_next(64 * K, 64 * K, 16 * CREDIT_SRTT, CREDIT_SRTT, 16 * K, 64 * K), 64 * K)
	testing.expect_value(t, credit_window_next(64 * K, 64 * K, 16 * CREDIT_SRTT + 1, CREDIT_SRTT, 16 * K, 64 * K), 32 * K)
	testing.expect_value(t, credit_window_next(24 * K, 24 * K, 17 * CREDIT_SRTT, CREDIT_SRTT, 16 * K, 64 * K), 16 * K)
	testing.expect_value(t, credit_window_next(16 * K, 16 * K, 17 * CREDIT_SRTT, CREDIT_SRTT, 16 * K, 64 * K), 16 * K)
	testing.expect_value(t, credit_window_next(1 << 30, 1 << 30, max(i64), 1, 1 << 20, 1 << 30), 1 << 29)
	testing.expect_value(t, credit_window_next(1 << 29, 1 << 30, 1, max(i64), 1 << 20, 1 << 30), 1 << 30)
	testing.expect_value(t, credit_window_next(16 * K, 16 * K, -5, CREDIT_SRTT, 16 * K, 64 * K), 32 * K)
}

@(test)
credit_a_fast_round_doubles_the_window_on_blocks_it_is_lent :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_RESIDENT, 48, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_test_paced(&f, CREDIT_LEASE), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams

	credit_test_read(c, CREDIT_WINDOW / 2, CREDIT_SRTT / 100)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.credit.round_read, u64(CREDIT_WINDOW / 2))
	testing.expect_value(t, p.lent, 0)
	credit_test_read(c, 1, 0)
	testing.expect_value(t, c.credit.window, u64(2 * CREDIT_WINDOW))
	testing.expect_value(t, c.credit.round_read, u64(0))
	testing.expect_value(t, c.credit.round_at, c.model.clock)
	testing.expect_value(t, p.lent, 4)
	testing.expect_value(t, p.lease_n, 4)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 4)
	testing.expect_value(t, c.model.recv_max_data, u64(CREDIT_WINDOW + CREDIT_WINDOW / 2 + 1 + CREDIT_WINDOW))
	testing.expect(t, c.max_data_dirty, "a larger window was not announced")
	testing.expect(t, credit_covered(c))
	testing.expect_value(t, f.stats, Credit_Stats{refused = 0, lent = 4})

	credit_test_read(c, CREDIT_WINDOW + 1, CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(4 * CREDIT_WINDOW))
	testing.expect_value(t, p.lent, 12)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 12)
	testing.expect(t, credit_covered(c))

	limit := c.model.recv_max_data
	credit_test_read(c, 2 * CREDIT_WINDOW + 1, CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(4 * CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, limit + 2 * CREDIT_WINDOW + 1)
	testing.expect_value(t, p.lent, 12)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 0, lent = 12})

	taken: [CREDIT_RESIDENT.blocks + 12]u32

	for &entry in taken {
		entry = pool_take(p, .Recv, true)
		testing.expect(t, entry != 0, "a block the window counts on")
	}

	testing.expect_value(t, pool_take(p, .Recv, true), u32(0))
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 12)

	for entry in taken {
		pool_give(p, .Recv, entry, 0)
	}

	testing.expect_value(t, p.reserve_n, CREDIT_RESIDENT.blocks)
	testing.expect_value(t, p.lease_n, 12)
}

@(test)
credit_an_empty_store_leaves_the_window_and_the_connection_as_they_are :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_RESIDENT, 8, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_test_paced(&f, CREDIT_LEASE), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams
	others: [5][^]u8

	for &block in others {
		taken, failed := budget.block_take(&f.store.blocks)
		testing.expect(t, failed == nil)
		block = taken
	}

	credit_test_read(c, CREDIT_WINDOW, CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, u64(2 * CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_withheld, u64(0))
	testing.expect_value(t, p.lent, 0)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 5)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 1, lent = 0})
	testing.expect(t, !c.max_data_dirty, "a refused lease announced a limit")
	testing.expect(t, c.reason == "" && !c.model.closed, "a refused lease closed the connection")
	testing.expect_value(t, c.credit.round_read, u64(0))
	testing.expect(t, credit_covered(c))

	credit_test_read(c, CREDIT_WINDOW, CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, f.stats, Credit_Stats{refused = 2, lent = 0})

	budget.block_give(&f.store.blocks, others[0])
	credit_test_read(c, CREDIT_WINDOW, CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(2 * CREDIT_WINDOW))
	testing.expect_value(t, p.lent, 4)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 2, lent = 4})
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 8)

	for block in others[1:] {
		budget.block_give(&f.store.blocks, block)
	}
}

@(test)
credit_a_slow_round_halves_the_window_and_the_blocks_return :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_RESIDENT, 48, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_test_paced(&f, CREDIT_LEASE), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams
	credit_test_read(c, CREDIT_WINDOW, CREDIT_SRTT)
	credit_test_read(c, 2 * CREDIT_WINDOW, CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(4 * CREDIT_WINDOW))
	testing.expect_value(t, p.lent, 12)

	held: [6]u32

	for &entry in held {
		entry = pool_take(p, .Recv, true)
	}

	for &entry in held[:2] {
		pool_give(p, .Recv, entry, 0)
		entry = 0
	}

	limit := c.model.recv_max_data
	credit_test_read(c, 4 * CREDIT_WINDOW, 8 * CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(4 * CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, limit + 4 * CREDIT_WINDOW)
	testing.expect_value(t, c.model.recv_withheld, u64(0))

	limit = c.model.recv_max_data
	credit_test_read(c, 4 * CREDIT_WINDOW, 16 * CREDIT_SRTT + 1)
	testing.expect_value(t, c.credit.window, u64(2 * CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_withheld, u64(2 * CREDIT_WINDOW))
	testing.expect_value(t, credit_outstanding(c), u64(4 * CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, limit + 4 * CREDIT_WINDOW)
	testing.expect_value(t, p.lent, 12)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 12)

	limit = c.model.recv_max_data
	credit_test_read(c, CREDIT_WINDOW, CREDIT_SRTT)
	testing.expect_value(t, c.model.recv_max_data, limit)
	testing.expect_value(t, c.model.recv_withheld, u64(CREDIT_WINDOW))
	testing.expect_value(t, p.lent, 8)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 8)
	testing.expect(t, credit_covered(c))
	credit_test_read(c, CREDIT_WINDOW, 7 * CREDIT_SRTT)
	testing.expect_value(t, c.model.recv_max_data, limit)
	testing.expect_value(t, c.model.recv_withheld, u64(0))
	testing.expect_value(t, c.credit.window, u64(2 * CREDIT_WINDOW))
	testing.expect_value(t, p.lent, 4)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 0, lent = 4})

	credit_test_read(c, 2 * CREDIT_WINDOW, 17 * CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_withheld, u64(CREDIT_WINDOW))
	testing.expect_value(t, p.lent, 4)
	credit_test_read(c, CREDIT_WINDOW, 8 * CREDIT_SRTT)
	testing.expect_value(t, c.model.recv_withheld, u64(0))
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, p.lease_n, 0)
	testing.expect(t, credit_covered(c))

	lent := 0

	for entry in held[2:] {
		if !pool_owns(p, entry) {
			lent += 1
		}
	}

	testing.expect_value(t, p.lent, lent)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), lent)

	for entry in held[2:] {
		pool_give(p, .Recv, entry, 0)
	}

	credit_settle(c)
	testing.expect_value(t, p.lent, 0)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 0)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 0, lent = 0})
	testing.expect_value(t, p.reserve_n, CREDIT_RESIDENT.blocks)

	limit = c.model.recv_max_data
	credit_test_read(c, CREDIT_WINDOW, 40 * CREDIT_SRTT)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, limit + CREDIT_WINDOW)
}

credit_test_receive :: proc(c: ^Connection, n: int) {
	c.model.recv_data += u64(n)
	assert(c.model.recv_data <= c.model.recv_max_data)
}

@(test)
credit_octets_a_handler_leaves_unread_do_not_use_up_the_window :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_RESIDENT, 48, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_test_paced(&f, CREDIT_LEASE), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams

	testing.expect_value(t, credit_room(c), u64(CREDIT_WINDOW))
	credit_test_receive(c, CREDIT_WINDOW / 2)
	testing.expect_value(t, credit_room(c), u64(CREDIT_WINDOW / 2))
	testing.expect(t, !credit_window_short(c), "half a window left is not short")
	credit_test_receive(c, 1)
	testing.expect(t, credit_window_short(c))

	parked := u64(CREDIT_WINDOW / 2 + 1)
	credit_window_spare(c, parked)
	testing.expect_value(t, c.credit.window, CREDIT_WINDOW + parked)
	testing.expect_value(t, c.model.recv_max_data - c.model.recv_data, u64(CREDIT_WINDOW))
	testing.expect(t, c.max_data_dirty, "the larger window was not announced")
	testing.expect(t, !credit_window_short(c), "a whole floor is left beside the parked octets")
	testing.expect(t, credit_covered(c))
	testing.expect_value(t, credit_room(c), u64(CREDIT_WINDOW / 2 - 1))
	lent := p.lent
	testing.expect_value(t, f.stats, Credit_Stats{refused = 0, lent = lent})

	credit_window_spare(c, parked / 2)
	testing.expect_value(t, c.credit.window, CREDIT_WINDOW + parked)
	testing.expect_value(t, p.lent, lent)

	credit_window_spare(c, 100 * CREDIT_WINDOW)
	testing.expect_value(t, c.credit.window, u64(4 * CREDIT_WINDOW))
	testing.expect_value(t, p.lent, 12)
	testing.expect(t, credit_covered(c))
	credit_test_receive(c, int(c.model.recv_max_data - c.model.recv_data))
	testing.expect(t, !credit_window_short(c), "a window at its limit cannot be raised")
}

@(test)
credit_an_empty_store_leaves_no_window_for_octets_nobody_reads :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_RESIDENT, 8, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_test_paced(&f, CREDIT_LEASE), Connection_Error.None)
	defer pool_release(c)
	credit_test_receive(c, CREDIT_WINDOW)
	testing.expect(t, credit_window_short(c))
	credit_window_spare(c, 3 * CREDIT_WINDOW)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, u64(CREDIT_WINDOW))
	testing.expect_value(t, f.stats, Credit_Stats{refused = 1, lent = 0})
	testing.expect(t, !c.max_data_dirty && !c.model.closed && credit_covered(c))

	unleased: Credit_Fixture
	credit_fixture(&unleased, CREDIT_RESIDENT, 48, 3)
	defer credit_fixture_destroy(&unleased)
	c = unleased.c
	c.role = .Server
	testing.expect_value(t, credit_test_paced(&unleased, {}), Connection_Error.None)
	defer pool_release(c)
	credit_test_receive(c, CREDIT_WINDOW)
	testing.expect(t, !credit_window_short(c), "a window that cannot grow is not short")
}

credit_test_open :: proc(t: ^testing.T, c: ^Connection, index: u64) -> ^Buf {
	buf, closed, e := peer_record(c, index << 2)
	testing.expect(t, buf != nil && !closed && e == .None, "a request stream inside the limit")

	return buf
}

credit_test_finish :: proc(c: ^Connection, buf: ^Buf) {
	buf.fin = true
	buf.fin_acked = true
	buf.recv_fin = true
	buf.fin_read = true
	reap_mark(c, buf)
	reap(c)
}

CREDIT_STREAM_RESIDENT :: Stream_Resident{blocks = 20, ring_groups = 3}
CREDIT_STREAM_LEASE :: Credit_Limits{streams = {12, 0}}

@(test)
credit_a_peer_using_half_its_request_streams_is_lent_four_more :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_STREAM_RESIDENT, 48, 3, 1)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {4, 4}, CREDIT_STREAM_LEASE), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams
	streams: [12]^Buf

	for stream in 0 ..< 3 {
		_, e := open_local(c, u64(stream) << 2 | 3)
		testing.expect_value(t, e, Connection_Error.None)
	}

	streams[0] = credit_test_open(t, c, 0)
	streams[1] = credit_test_open(t, c, 1)
	testing.expect_value(t, c.recv_streams, [2]u64{4, 4})
	testing.expect_value(t, p.lent, 0)
	testing.expect(t, !c.max_streams_dirty[0])

	streams[2] = credit_test_open(t, c, 2)
	testing.expect_value(t, c.recv_streams, [2]u64{8, 4})
	testing.expect_value(t, c.model.max_streams_recv, u64(8))
	testing.expect(t, c.max_streams_dirty[0] && !c.max_streams_dirty[1])
	testing.expect_value(t, p.lent, 8)
	testing.expect_value(t, p.ring_kept, 4)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 8)
	testing.expect_value(t, budget.block_pool_out(&f.store.rings), 1)
	testing.expect(t, c.extension == nil, "sixteen records need no extension")
	testing.expect(t, credit_covered(c))

	streams[3] = credit_test_open(t, c, 3)
	testing.expect_value(t, c.recv_streams, [2]u64{8, 4})
	streams[4] = credit_test_open(t, c, 4)
	testing.expect_value(t, c.recv_streams, [2]u64{12, 4})
	testing.expect_value(t, p.lent, 16)
	testing.expect_value(t, p.ring_kept, 5)
	testing.expect_value(t, budget.block_pool_out(&f.store.rings), 2)
	testing.expect(t, c.extension != nil, "nineteen records need the extension")
	testing.expect_value(t, budget.block_pool_out(&f.store.extensions), 1)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 0, lent = 16})

	for index in 5 ..< 12 {
		streams[index] = credit_test_open(t, c, u64(index))
	}

	testing.expect_value(t, c.recv_streams, [2]u64{12, 4})
	testing.expect_value(t, c.used_count, 15)
	testing.expect(t, credit_covered(c))

	Finished :: struct {
		limit:  u64,
		lent:   int,
		groups: int,
	}

	for expected, index in ([]Finished {
		{13, 16, 5},
		{14, 16, 5},
		{15, 16, 5},
		{16, 16, 5},
		{17, 16, 5},
		{18, 16, 5},
		{18, 14, 5},
		{18, 12, 5},
		{18, 10, 4},
		{18, 8, 4},
		{18, 6, 4},
		{18, 4, 4},
	}) {
		credit_test_finish(c, streams[index])
		testing.expect_value(t, c.recv_streams, [2]u64{expected.limit, 4})
		testing.expect_value(t, p.lent, expected.lent)
		testing.expect_value(t, p.ring_kept, expected.groups)
		testing.expect_value(t, budget.block_pool_out(&f.store.blocks), expected.lent)
		testing.expect_value(t, budget.block_pool_out(&f.store.rings), expected.groups - 3)
		testing.expect(t, credit_covered(c))
		stream_extension_settle(c)
		testing.expect_value(t, c.extension != nil, credit_records(c) > STREAM_RESIDENT)
	}

	testing.expect_value(t, credit_receivers(c), 6 + 4)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 0, lent = 4})
	testing.expect_value(t, budget.block_pool_out(&f.store.extensions), 0)
	next := credit_test_open(t, c, 12)
	credit_test_finish(c, next)
	testing.expect_value(t, c.recv_streams, [2]u64{18, 4})
	testing.expect_value(t, p.lent, 2)
	next = credit_test_open(t, c, 13)
	credit_test_finish(c, next)
	testing.expect_value(t, p.lent, 0)
	testing.expect_value(t, p.ring_kept, 3)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 0)
	testing.expect_value(t, budget.block_pool_out(&f.store.rings), 0)
	next = credit_test_open(t, c, 14)
	credit_test_finish(c, next)
	testing.expect_value(t, c.recv_streams, [2]u64{19, 4})
	testing.expect_value(t, credit_receivers(c), 4 + 4)
}

@(test)
credit_streams_stay_where_they_are_when_nothing_is_lent :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, CREDIT_STREAM_RESIDENT, 48, 3, 1)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {4, 4}, CREDIT_STREAM_LEASE), Connection_Error.None)
	defer pool_release(c)
	p := &c.streams

	for stream in 0 ..< 3 {
		_, e := open_local(c, u64(stream) << 2 | 3)
		testing.expect_value(t, e, Connection_Error.None)
	}

	rings: [3][^]u8

	for &ring in rings {
		taken, failed := budget.block_take(&f.store.rings)
		testing.expect(t, failed == nil)
		ring = taken
	}

	for index in 0 ..< 4 {
		_ = credit_test_open(t, c, u64(index))
	}

	testing.expect_value(t, c.recv_streams, [2]u64{4, 4})
	testing.expect_value(t, p.lent, 0)
	testing.expect_value(t, budget.block_pool_out(&f.store.blocks), 0)
	testing.expect_value(t, f.stats, Credit_Stats{refused = 2, lent = 0})
	testing.expect(t, !c.max_streams_dirty[0], "a refused lease announced a limit")
	testing.expect(t, c.reason == "", "a refused lease closed the connection")
	testing.expect(t, credit_covered(c))

	for ring in rings {
		budget.block_give(&f.store.rings, ring)
	}

	for index in 0 ..< 3 {
		buf, closed, e := peer_record(c, u64(index) << 2 | 2)
		testing.expect(t, buf != nil && !closed && e == .None, "a unidirectional stream of the peer")
	}

	testing.expect_value(t, c.recv_streams, [2]u64{4, 4})
	testing.expect_value(t, f.stats, Credit_Stats{refused = 2, lent = 0})
}

@(test)
credit_a_connection_without_a_resident_part_is_granted_each_stream_again :: proc(t: ^testing.T) {
	plain := new(Connection)
	defer free(plain)
	pool_small(plain, context.allocator)
	defer pool_release(plain)
	plain.role = .Server
	plain.raise_stream_limits = true
	plain.recv_streams = {2, 2}
	credit, valid := credit_begin(CREDIT_WINDOW, plain.recv_streams, {}, {})
	testing.expect(t, valid)
	plain.credit = credit
	first := credit_test_open(t, plain, 0)
	second := credit_test_open(t, plain, 1)
	testing.expect_value(t, plain.recv_streams, [2]u64{2, 2})
	credit_test_finish(plain, first)
	testing.expect_value(t, plain.recv_streams, [2]u64{3, 2})
	credit_test_finish(plain, second)
	testing.expect_value(t, plain.recv_streams, [2]u64{4, 2})
	credit_test_read(plain, CREDIT_WINDOW, 0)
	testing.expect_value(t, plain.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, plain.credit.round_read, u64(0))
}

@(test)
credit_a_lease_taken_before_the_local_streams_open_leaves_them_their_records :: proc(
	t: ^testing.T,
) {
	f: Credit_Fixture
	resident := Stream_Resident{blocks = credit_need(CREDIT_WINDOW, 12), ring_groups = 4}
	credit_fixture(&f, resident, 400, 30, 1)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	lease := Credit_Limits{streams = {100, 0}}
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {8, 4}, lease, 3), Connection_Error.None)
	defer pool_release(c)

	for index in 0 ..< 5 {
		_ = credit_test_open(t, c, u64(index))
	}

	testing.expect_value(t, c.recv_streams, [2]u64{12, 4})

	for stream in 0 ..< 3 {
		_, e := open_local(c, u64(stream) << 2 | 3)
		testing.expect_value(t, e, Connection_Error.None)
	}

	testing.expect(t, credit_covered(c))
}

@(test)
credit_a_connection_without_a_resident_part_takes_no_lease_for_limits_set_after_setup :: proc(
	t: ^testing.T,
) {
	c := new(Connection)
	defer free(c)
	pool_small(c, context.allocator)
	defer pool_release(c)
	c.initialized = true
	c.role = .Server
	credit, valid := credit_begin(CREDIT_WINDOW, {4, 4}, {}, {})
	testing.expect(t, valid)
	c.credit = credit
	c.raise_stream_limits = true
	c.recv_streams = {4, 2}

	buf, closed, e := peer_record(c, 2)
	testing.expect(t, buf != nil && !closed && e == .None, "a stream inside the limit set after setup")
	testing.expect_value(t, c.recv_streams, [2]u64{4, 2})
	credit_test_finish(c, buf)
	testing.expect_value(t, c.recv_streams, [2]u64{4, 3})
}

@(test)
credit_a_frame_on_a_send_only_stream_reaches_the_check_that_refuses_it :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, {blocks = 30, ring_groups = 4}, 16, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {4, 4}), Connection_Error.None)
	defer pool_release(c)
	need: Stream_Need
	octet := [1]u8{1}
	f3 := Stream_Frame{id = 3, offset = 1 << 20, data = octet[:]}
	passes := !stream_beyond_credit(c, f3) && stream_fits(c, f3, &need)
	testing.expect(t, passes, "the packet is applied, and the frame ends the connection")
}

@(test)
credit_a_frame_after_the_peer_s_close_that_finds_no_block_is_dropped :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, {blocks = 30, ring_groups = 4}, 16, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {4, 4}), Connection_Error.None)
	defer pool_release(c)
	c.model.closed = true
	octet := [1]u8{1}

	for id in ([8]u64{0, 4, 8, 12, 2, 6, 10, 14}) {
		for block in 0 ..< 4 {
			frame := Stream_Frame{id = id, offset = u64(block) * 1024, data = octet[:]}
			testing.expect_value(t, receive_stream(c, frame), Connection_Error.None)
		}
	}

	testing.expect_value(t, c.streams.reserve_n, 0)
}

@(test)
credit_a_connection_opens_its_own_streams_in_ring_groups_its_limits_fill :: proc(t: ^testing.T) {
	f: Credit_Fixture
	credit_fixture(&f, {blocks = credit_need(CREDIT_WINDOW, 9), ring_groups = 3}, 16, 3)
	defer credit_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, CREDIT_WINDOW, {5, 4}, {}, 3), Connection_Error.None)
	defer pool_release(c)
	testing.expect_value(t, credit_records(c), 12)

	for stream in 0 ..< 3 {
		_, e := open_local(c, u64(stream) << 2 | 3)
		testing.expect_value(t, e, Connection_Error.None)
	}

	testing.expect_value(t, credit_records(c), 12)
	_, e := open_local(c, 3 << 2 | 3)
	testing.expect_value(t, e, Connection_Error.Capacity)
}
