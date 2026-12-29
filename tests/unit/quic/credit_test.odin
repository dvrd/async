package quic

import "core:testing"
import "shared:async/budget"

CREDIT_WINDOW :: 16 * POOL_BLOCK
CREDIT_STREAM :: CREDIT_WINDOW / 2
CREDIT_SPARE :: CREDIT_WINDOW / CREDIT_SPARE_PART
CREDIT_MOST :: 4 * CREDIT_WINDOW

credit_setup :: proc(
	f: ^Store_Fixture,
	start: Credit_Limits,
	most := Credit_Limits{},
	local_uni: u64 = 0,
) -> Connection_Error {
	credit, valid := credit_begin(start, most, local_uni)

	if !valid {
		return .Invalid
	}

	e := pool_setup(f.c, f.windows, start.window)

	if e == .None {
		f.c.initialized = true
		f.c.phase = .Established
		f.c.recv_streams = start.streams
		f.c.credit = credit
		f.c.credit.refused_packets = &f.refused
		f.c.raise_stream_limits = true
		f.c.model.recv_max_data = start.window
		f.c.model.max_stream_data_recv = start.stream_window
		f.c.model.max_uni_stream_data_recv = start.uni_stream_window
	}

	return e
}

credit_test_read :: proc(c: ^Connection, n: int) {
	c.credit.delivered += u64(n)
	_ = recovery_receive_grant(&c.model, u64(n))
	credit_read(c)
}

credit_test_earn :: proc(c: ^Connection) {
	c.credit.delivered = CREDIT_MOST
}

credit_test_take :: proc(t: ^testing.T, f: ^Store_Fixture, blocks: [][^]u8) {
	for &block in blocks {
		failed: budget.Error
		block, failed = budget.block_take(&f.blocks)
		testing.expect(t, failed == nil)
	}
}

credit_test_give :: proc(f: ^Store_Fixture, blocks: [][^]u8) {
	for block in blocks {
		budget.block_give(&f.blocks, block)
	}
}

@(test)
credit_stream_limits_are_one_number_or_one_a_kind :: proc(t: ^testing.T) {
	limits, valid := credit_stream_limits({}, 16)
	testing.expect(t, valid && limits == {16, 16}, "one number is for both kinds")
	limits, valid = credit_stream_limits({9, 4}, 9)
	testing.expect(t, valid && limits == {9, 4})
	limits, valid = credit_stream_limits({9, 0}, 9)
	testing.expect(t, valid && limits == {9, 0}, "no stream of one kind")
	_, valid = credit_stream_limits({9, 4}, 8)
	testing.expect(t, !valid, "more request streams than the connection allows")
	_, valid = credit_stream_limits({4, 9}, 8)
	testing.expect(t, !valid, "more unidirectional streams than the connection allows")
}

@(test)
credit_begins_with_limits_that_grow :: proc(t: ^testing.T) {
	Case :: struct {
		start, most: Credit_Limits,
		local_uni:   u64,
		valid:       bool,
		why:         string,
	}

	for item in ([]Case {
		{{4096, 512, 256, {4, 4}}, {}, 0, true, "limits that stay"},
		{{4096, 512, 256, {100, 16}}, {}, 3, true, "more streams than records, as a promise"},
		{{4096, 512, 256, {9, 4}}, {8192, 1024, 1024, {100, 4}}, 3, true, "windows and requests that grow"},
		{{4096, 512, 256, {100, 16}}, {window = 8192}, 3, true, "a window that grows alone"},
		{{4096, 512, 256, {100, 16}}, {stream_window = 1024}, 3, true, "a stream's window that grows alone"},
		{{4096, 512, 256, {9, 4}}, {window = 4095}, 0, false, "a largest window under the first"},
		{{4096, 512, 256, {9, 4}}, {window = 1 << 62}, 0, false, "a window past the largest offset"},
		{{4096, 512, 256, {9, 4}}, {stream_window = 511}, 0, false, "a stream's largest window under the first"},
		{{4096, 512, 256, {9, 4}}, {stream_window = 1 << 62}, 0, false, "a stream's window past the largest offset"},
		{{4096, 512, 256, {9, 4}}, {streams = {8, 0}}, 0, false, "fewer requests than at the start"},
		{{4096, 512, 256, {9, 4}}, {streams = {CONNECTION_STREAMS + 1, 0}}, 0, false, "more than the records"},
		{{4096, 512, 256, {10, 4}}, {streams = {100, 0}}, 3, false, "a start past the resident records"},
		{{4096, 512, 256, {4, 4}}, {}, CONNECTION_STREAMS + 1, false, "more local streams than records"},
	}) {
		credit, valid := credit_begin(item.start, item.most, item.local_uni)
		testing.expectf(t, valid == item.valid, "%s", item.why)

		if valid {
			stream_window := max(item.most.stream_window, item.start.stream_window)
			testing.expect_value(t, credit.window, item.start.window)
			testing.expect_value(t, credit.start, item.start)
			testing.expect_value(t, credit.most.window, max(item.most.window, item.start.window))
			testing.expect_value(t, credit.most.stream_window, stream_window)
			testing.expect_value(t, credit.most.uni_stream_window, item.start.uni_stream_window)
			testing.expect_value(t, credit.most.streams[1], item.start.streams[1])
		}
	}
}

@(test)
credit_counts_the_records_its_streams_may_need :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.role = .Server
	c.recv_streams = {4, 4}
	testing.expect_value(t, credit_records(c), 8)
	c.opened = {3, 1, 4, 3}
	testing.expect_value(t, credit_records(c), 12)
	c.credit.reaped = {2, 1, 1, 2}
	testing.expect_value(t, credit_records(c), 2 + 3 + 0 + 1)
	c.credit.reaped = {}
	c.opened = {}
	c.credit.local_uni = 3
	testing.expect_value(t, credit_records(c), 8 + 3)

	c.role = .Client
	c.credit.local_uni = 0
	c.opened = {2, 0, 3, 0}
	testing.expect_value(t, credit_records(c), 8 + 2 + 3)
}

@(test)
credit_window_follows_what_its_share_of_the_free_store_holds :: proc(t: ^testing.T) {
	SHARE :: 80
	BLOCKS :: SHARE * STREAM_STORE_SHARE
	WINDOW :: SHARE * POOL_BLOCK / 4 * 3
	f: Store_Fixture
	store_fixture(&f, BLOCKS)
	defer store_fixture_destroy(&f)
	c := f.c
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{window = CREDIT_MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	credit_test_earn(c)
	read: u64

	follows :: proc(t: ^testing.T, c: ^Connection, read: ^u64, n: int, window, withheld: u64) {
		limit := c.model.recv_max_data
		read^ += u64(n)
		credit_test_read(c, n)
		testing.expect_value(t, c.credit.window, window)
		testing.expect_value(t, c.model.recv_withheld, withheld)
		testing.expect_value(t, c.model.recv_max_data, read^ + window + withheld)
		testing.expect(t, c.model.recv_max_data >= limit, "a limit the peer holds went down")
	}

	follows(t, c, &read, 10, WINDOW, 0)
	testing.expect(t, c.max_data_dirty, "more than half a window to announce")
	c.max_data_dirty = false
	c.max_data_sent = c.model.recv_max_data

	blocks: [BLOCKS][^]u8
	half := blocks[:BLOCKS / 2]
	credit_test_take(t, &f, half)
	follows(t, c, &read, 10, WINDOW / 2, WINDOW / 2)
	follows(t, c, &read, WINDOW / 2, WINDOW / 2, 0)
	testing.expect(t, !c.max_data_dirty, "credit is taken back by not granting it again")

	rest := blocks[BLOCKS / 2:]
	credit_test_take(t, &f, rest)
	follows(t, c, &read, 1, CREDIT_WINDOW, WINDOW / 2 - CREDIT_WINDOW)

	credit_test_give(&f, rest)
	credit_test_give(&f, half)
	follows(t, c, &read, 1, WINDOW, 0)
	testing.expect(t, c.max_data_dirty, "the window is back, and the peer is told")
}

@(test)
credit_window_grows_by_twice_what_was_delivered_in_order :: proc(t: ^testing.T) {
	STEP :: CREDIT_WINDOW / 16
	f: Store_Fixture
	store_fixture(&f, 100 * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{window = CREDIT_MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)
	read := 0

	for c.credit.window < CREDIT_MOST {
		c.model.recv_data += STEP
		read += STEP
		credit_test_read(c, STEP)
		testing.expect_value(t, c.credit.window, min(u64(CREDIT_WINDOW + 2 * read), CREDIT_MOST))
		testing.expect_value(t, credit_unread(c), u64(0))
	}

	testing.expect_value(t, read, (CREDIT_MOST - CREDIT_WINDOW) / 2)
	credit_test_read(c, STEP)
	testing.expect_value(t, c.credit.window, u64(CREDIT_MOST))
}

@(test)
credit_octets_beyond_a_gap_earn_nothing :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 100 * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{window = CREDIT_MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)

	c.model.recv_data = CREDIT_WINDOW
	credit_stored(c)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, u64(CREDIT_WINDOW))
	testing.expect(t, !c.max_data_dirty, "a peer that filled its first window was lent more")

	_ = recovery_receive_grant(&c.model, CREDIT_WINDOW)
	testing.expect_value(t, credit_unread(c), u64(0))
	c.model.recv_data += CREDIT_WINDOW
	credit_stored(c)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_withheld, u64(0))

	c.credit.delivered = CREDIT_SPARE / 2
	credit_spare(c)
	testing.expect_value(t, c.model.recv_withheld, u64(CREDIT_SPARE))
	testing.expect_value(t, credit_room(c), u64(0))
	testing.expect(t, c.max_data_dirty, "what was delivered did not earn the peer its room")
}

@(test)
credit_window_stays_between_the_start_and_the_most :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 100 * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{window = CREDIT_MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	credit_test_earn(c)
	credit_test_read(c, 1)
	testing.expect_value(t, c.credit.window, u64(CREDIT_MOST))
	pool_release(c)
	c^ = {}

	testing.expect_value(t, credit_setup(&f, start), Connection_Error.None)
	credit_test_earn(c)
	credit_test_read(c, 1)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect_value(t, c.model.recv_max_data, u64(CREDIT_WINDOW + 1))
	pool_release(c)
	c^ = {}

	f.windows.store, f.windows.own = {}, nil
	f.windows.allocator = context.allocator
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	credit_test_read(c, 1)
	testing.expect_value(t, c.credit.window, u64(CREDIT_MOST))
	pool_release(c)
}

@(test)
credit_octets_nobody_reads_raise_the_window_once_half_is_used :: proc(t: ^testing.T) {
	SHARE :: 40
	WINDOW :: SHARE * POOL_BLOCK / 4 * 3
	f: Store_Fixture
	store_fixture(&f, SHARE * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{window = CREDIT_MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)
	credit_test_earn(c)

	c.model.recv_data = CREDIT_WINDOW / 2
	credit_stored(c)
	testing.expect_value(t, c.credit.window, u64(CREDIT_WINDOW))
	testing.expect(t, !c.max_data_dirty, "half a window is left")

	c.model.recv_data += 1
	credit_stored(c)
	testing.expect_value(t, c.credit.window, u64(WINDOW))
	testing.expect(t, c.max_data_dirty, "the peer learns of it at once")
	testing.expect_value(t, credit_room(c), u64(CREDIT_WINDOW / 2 - 1))
	c.max_data_dirty = false
	c.max_data_sent = c.model.recv_max_data
	testing.expect_value(t, credit_room(c), u64(WINDOW - CREDIT_WINDOW / 2 - 1))
}

@(test)
credit_a_peer_keeps_room_beside_octets_nobody_reads_while_they_can_be_stored :: proc(t: ^testing.T) {
	SHARE :: 40
	WINDOW :: SHARE * POOL_BLOCK / 4 * 3
	f: Store_Fixture
	store_fixture(&f, SHARE * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{window = CREDIT_MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)
	defer c.streams.held = {}
	credit_test_earn(c)
	read, parked: u64

	for octets := u64(1); credit_room(c) > 0; octets += 1 {
		size := min(octets * 37 % 1200 + 1, credit_room(c))
		c.model.recv_data += size
		parked += size
		c.streams.held[.Recv] = int((parked + POOL_BLOCK - 1) / POOL_BLOCK)
		testing.expectf(t, c.streams.held[.Recv] <= SHARE, "%d octets do not fit the share", parked)
		credit_stored(c)

		if c.max_data_dirty {
			c.max_data_dirty = false
			c.max_data_sent = c.model.recv_max_data
		}

		if parked < (SHARE - 1) * POOL_BLOCK - CREDIT_SPARE {
			room := credit_room(c)
			testing.expectf(t, room >= CREDIT_SPARE / 2, "%d octets of room beside %d", room, parked)
		}
	}

	testing.expect_value(t, c.credit.window, u64(WINDOW))
	testing.expect(t, parked > WINDOW, "nothing was lent beside the window")
	testing.expect_value(t, c.model.recv_max_data, read + c.credit.window + c.model.recv_withheld)
	lent := c.model.recv_max_data

	for parked > 0 {
		size := min(parked, 1000)
		parked -= size
		read += size
		c.streams.held[.Recv] = int((parked + POOL_BLOCK - 1) / POOL_BLOCK)
		credit_test_read(c, int(size))
		testing.expect(t, c.model.recv_max_data >= lent, "a limit the peer holds went down")

		if c.max_data_dirty {
			c.max_data_dirty = false
			c.max_data_sent = c.model.recv_max_data
		}
	}

	testing.expect_value(t, c.model.recv_withheld, u64(0))
	testing.expect_value(t, c.model.recv_max_data, read + c.credit.window)
	testing.expect(t, credit_room(c) >= c.credit.window / 2, "the peer did not get its window back")
}

@(test)
credit_a_peer_that_waits_is_lent_what_the_store_has_again :: proc(t: ^testing.T) {
	SHARE :: 40
	f: Store_Fixture
	store_fixture(&f, SHARE * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{window = CREDIT_MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)
	held: [SHARE * STREAM_STORE_SHARE][^]u8
	credit_test_take(t, &f, held[:])
	credit_test_earn(c)
	c.model.recv_data = CREDIT_WINDOW
	credit_stored(c)
	credit_peer_waits(c)
	testing.expect_value(t, credit_room(c), u64(0))
	testing.expect(t, !c.max_data_dirty, "a full store lent room")

	budget.block_give_all(&f.blocks, held[:])
	credit_peer_waits(c)
	testing.expect(t, c.max_data_dirty, "the peer goes on waiting beside a store with room")
	testing.expect_value(t, c.model.recv_max_data, u64(CREDIT_WINDOW + CREDIT_SPARE))
}

@(test)
credit_without_a_store_is_never_lent_but_told_before_it_runs_out :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.credit.start.window = CREDIT_WINDOW
	c.credit.window = CREDIT_WINDOW
	c.model.recv_max_data = CREDIT_WINDOW + CREDIT_SPARE / 2 - 1
	c.model.recv_data = CREDIT_WINDOW - CREDIT_SPARE / 2 + 1
	credit_spare(c)
	testing.expect(t, !c.max_data_dirty, "a few octets are not worth a frame")
	c.model.recv_max_data += 1
	credit_spare(c)
	testing.expect(t, c.max_data_dirty, "the peer runs out of a limit it was not told")
	c.max_data_dirty = false
	c.max_data_sent = c.model.recv_max_data
	c.model.recv_data = c.model.recv_max_data
	credit_spare(c)
	testing.expect_value(t, c.model.recv_max_data, u64(CREDIT_WINDOW + CREDIT_SPARE / 2))
	testing.expect(t, !c.max_data_dirty && c.model.recv_withheld == 0, "credit was lent without a store")
}

@(test)
credit_a_stream_s_window_grows_with_what_is_read_of_it :: proc(t: ^testing.T) {
	c := new(Connection)
	defer free(c)
	c.credit.start.stream_window = 32 << 10
	c.credit.most.stream_window = 256 << 10

	Case :: struct {
		window, read, stream: u64,
	}

	for item in ([]Case {
		{1 << 20, 0, 32 << 10},
		{1 << 20, 10, 32 << 10 + 10},
		{1 << 20, 224 << 10 - 1, 256 << 10 - 1},
		{1 << 20, 224 << 10, 256 << 10},
		{1 << 20, 1 << 40, 256 << 10},
		{256 << 10, 1 << 20, 128 << 10},
		{64 << 10, 1 << 20, 32 << 10},
		{16 << 10, 1 << 20, 32 << 10},
	}) {
		c.credit.window = item.window
		testing.expect_value(t, credit_stream_window(c, 0, item.read), item.stream)
	}

	c.credit.most.stream_window = 32 << 10
	testing.expect_value(t, credit_stream_window(c, 0, 1 << 20), u64(32 << 10))
}

@(test)
credit_a_peer_that_sends_all_it_may_is_told_a_whole_window_each_round :: proc(t: ^testing.T) {
	START :: 96 << 10
	MOST :: 3 * START
	SIZE :: 8 << 20
	f: Store_Fixture
	store_fixture(&f, 4)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{4 << 20, START, START, {4, 4}}, Credit_Limits{stream_window = MOST}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)

	for known in ([]bool{false, true}) {
		for step in ([]u64{100, 1200, 16 << 10}) {
			b := Buf{recv_credit = START + 77}
			frames, rounds := 0, 0

			for b.recv_base < SIZE {
				limit := min(b.recv_credit, SIZE)
				whole := rounds < 2 || limit == SIZE || limit - b.recv_base > MOST - step
				testing.expectf(t, whole, "round %d: %d octets, %d at a time", rounds, limit - b.recv_base, step)
				rounds += 1

				for b.recv_base < limit {
					b.recv_base = min(b.recv_base + step, limit)
					told := b.recv_credit
					rest := SIZE - b.recv_base if known else STREAM_REST_UNKNOWN
					credit_stream_follow(c, &b, b.recv_base, rest)
					window := credit_stream_window(c, b.id, b.recv_base)
					testing.expect(t, b.recv_credit >= told, "a limit the peer holds went down")
					testing.expect(t, b.recv_credit - b.recv_base <= max(window, told - b.recv_base), "the peer may send past the window")
					frames += int(b.credit_dirty)
					b.credit_dirty = false
				}
			}

			marks := SIZE / START * (CREDIT_NEEDED_PART if known else 1)
			testing.expectf(t, frames > 0 && frames <= marks + 3, "%d frames for %d marks", frames, marks)
		}
	}
}

@(test)
credit_a_unidirectional_stream_keeps_a_small_window_of_its_own :: proc(t: ^testing.T) {
	START :: 96 << 10
	UNI :: 8 << 10
	SIZE :: 1 << 20
	f: Store_Fixture
	store_fixture(&f, 4)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start := Credit_Limits{4 << 20, START, UNI, {4, 4}}
	most := Credit_Limits{stream_window = 3 * START, uni_stream_window = 3 * START}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)

	for step in ([]u64{1, 100, 1200, UNI}) {
		b := Buf{id = 2, recv_credit = UNI}
		frames := u64(0)

		for b.recv_base < SIZE {
			b.recv_base += min(step, b.recv_credit - b.recv_base)
			credit_stream_follow(c, &b, b.recv_base, STREAM_REST_UNKNOWN)
			allowed := b.recv_credit - b.recv_base

			if !testing.expectf(t, allowed <= UNI && allowed >= UNI / 2, "%d octets at %d", allowed, b.recv_base) {
				break
			}

			frames += u64(b.credit_dirty)
			b.credit_dirty = false
		}

		testing.expectf(t, frames <= 2 * SIZE / UNI, "%d octets at a time: %d frames", step, frames)
	}
}

@(test)
credit_a_peer_that_may_send_its_rest_is_told_no_more :: proc(t: ^testing.T) {
	START :: 96 << 10
	READ :: START / 2
	f: Store_Fixture
	store_fixture(&f, 4)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{4 << 20, START, START, {4, 4}}, Credit_Limits{stream_window = 3 * START}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)

	Case :: struct {
		rest: u64,
		told: bool,
		why:  string,
	}

	for item in ([]Case {
		{STREAM_REST_UNKNOWN, true, "a rest nobody knows"},
		{0, false, "nothing is left"},
		{START - READ, false, "the peer may send all that is left"},
		{START - READ + 1, true, "one octet is left that the peer may not send"},
		{1 << 20, true, "more is left than the peer may send"},
	}) {
		b := Buf {
			recv_credit = START,
			recv_base   = READ,
		}
		credit_stream_follow(c, &b, READ, item.rest)
		testing.expectf(t, b.credit_dirty == item.told, "%s: told %v", item.why, b.credit_dirty)
		testing.expectf(t, b.recv_credit == (START + 2 * READ if item.told else START), "%s: %d", item.why, b.recv_credit)
	}
}

@(test)
credit_a_peer_is_told_before_half_of_its_first_window_is_left :: proc(t: ^testing.T) {
	START :: 96 << 10
	SIZE :: 1 << 20
	f: Store_Fixture
	store_fixture(&f, 4)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{4 << 20, START, START, {4, 4}}, Credit_Limits{stream_window = 3 * START}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)

	for window in ([]u64{64 << 10, 200 << 10, 300 << 10, 400 << 10, 1 << 20}) {
		c.credit.window = window

		for rest in ([]u64{STREAM_REST_UNKNOWN, 2 * SIZE}) {
			for step in ([]u64{101, 1200, 5000, 40_000}) {
				b := Buf{recv_credit = START}
				least := b.recv_credit

				for b.recv_base < SIZE {
					b.recv_base += min(step, b.recv_credit - b.recv_base)
					credit_stream_follow(c, &b, b.recv_base, rest)
					least = min(least, b.recv_credit - b.recv_base)
				}

				testing.expectf(t, least > START / 2, "a window of %d read by %d: %d octets left", window, step, least)
			}
		}
	}
}

@(test)
credit_a_reader_that_holds_octets_says_what_was_read_of_them :: proc(t: ^testing.T) {
	START :: 8 << 10
	NEEDED :: 1 << 20
	f: Store_Fixture
	store_fixture(&f, 4)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	c.reader.holds = true
	start, most := Credit_Limits{4 << 20, START, START, {4, 4}}, Credit_Limits{stream_window = 256 << 10}
	testing.expect_value(t, credit_setup(&f, start, most), Connection_Error.None)
	defer pool_release(c)
	b := credit_test_open(t, c, 0)
	b.recv_credit = START
	b.recv_base = START

	Case :: struct {
		read:  int,
		rest:  u64,
		limit: u64,
		why:   string,
	}

	for item in ([]Case {
		{0, STREAM_REST_UNKNOWN, START, "nothing was read"},
		{0, NEEDED, START, "a frame that fills the reader"},
		{4 << 10 - 1, STREAM_REST_UNKNOWN, START, "the limit is short of its mark"},
		{4 << 10, STREAM_REST_UNKNOWN, 16 << 10, "the limit is at its mark"},
		{4 << 10, STREAM_REST_UNKNOWN, 16 << 10, "a limit told once is not told again"},
		{5 << 10 - 1, NEEDED, 16 << 10, "the limit is short of a quarter mark"},
		{5 << 10, STREAM_REST_UNKNOWN, 16 << 10, "a quarter mark is for a peer that needs it"},
		{5 << 10, NEEDED, 18 << 10, "the limit is at a quarter mark"},
		{START, STREAM_REST_UNKNOWN, 24 << 10, "everything was read"},
	}) {
		told := b.recv_credit
		stream_allow(c, b.id, START - item.read, item.rest)
		testing.expectf(t, b.recv_credit == item.limit, "%s: %d", item.why, b.recv_credit)
		testing.expectf(t, b.credit_dirty == (item.limit > told), "%s: announced", item.why)
		b.credit_dirty = false
	}

	b.recv_fin = true
	b.recv_base += 8 << 10
	stream_allow(c, b.id, 0, NEEDED)
	testing.expect_value(t, b.recv_credit, u64(24 << 10))
	testing.expect(t, !b.credit_dirty, "a stream that ended was given more credit")
	stream_allow(c, 1 << 40, 0, NEEDED)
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

credit_test_open_local :: proc(t: ^testing.T, c: ^Connection, count: int) {
	for stream in 0 ..< count {
		_, e := open_local(c, u64(stream) << 2 | 3)
		testing.expect_value(t, e, Connection_Error.None)
	}
}

@(test)
credit_a_peer_using_half_its_request_streams_may_open_four_more :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 16, 1)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}, Credit_Limits{streams = {12, 0}}
	testing.expect_value(t, credit_setup(&f, start, most, 3), Connection_Error.None)
	defer pool_release(c)
	streams: [12]^Buf
	streams[0] = credit_test_open(t, c, 0)
	streams[1] = credit_test_open(t, c, 1)
	testing.expect_value(t, c.recv_streams, [2]u64{4, 4})
	testing.expect(t, !c.max_streams_dirty[0])

	streams[2] = credit_test_open(t, c, 2)
	testing.expect_value(t, c.recv_streams, [2]u64{8, 4})
	testing.expect_value(t, c.model.max_streams_recv, u64(8))
	testing.expect(t, c.max_streams_dirty[0] && !c.max_streams_dirty[1])
	testing.expect_value(t, credit_records(c), 15)
	testing.expect(t, c.page_count == 0, "fifteen records need no page")

	streams[3] = credit_test_open(t, c, 3)
	testing.expect_value(t, c.recv_streams, [2]u64{8, 4})
	streams[4] = credit_test_open(t, c, 4)
	testing.expect_value(t, c.recv_streams, [2]u64{12, 4})
	testing.expect(t, c.page_count == 1, "nineteen records need a page")
	testing.expect_value(t, budget.block_pool_out(&f.pages), 1)
	credit_test_open_local(t, c, 3)

	for index in 5 ..< 12 {
		streams[index] = credit_test_open(t, c, u64(index))
	}

	testing.expect_value(t, c.recv_streams, [2]u64{12, 4})
	testing.expect_value(t, c.used_count, 15)

	for limit, index in ([12]u64{13, 14, 15, 16, 17, 18, 18, 18, 18, 18, 18, 18}) {
		credit_test_finish(c, streams[index])
		testing.expect_value(t, c.recv_streams, [2]u64{limit, 4})
		testing.expect(t, credit_covered(c))
		stream_pages_settle(c)
		testing.expect_value(t, c.page_count > 0, credit_records(c) > STREAM_RESIDENT)
	}

	testing.expect_value(t, budget.block_pool_out(&f.pages), 0)

	for index in 12 ..< 15 {
		credit_test_finish(c, credit_test_open(t, c, u64(index)))
	}

	testing.expect_value(t, c.recv_streams, [2]u64{19, 4})
	testing.expect_value(t, credit_records(c), 4 + 4 + 3)
}

@(test)
credit_streams_stay_where_they_are_without_a_page :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 16, 2)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {9, 4}}, Credit_Limits{streams = {100, 0}}
	testing.expect_value(t, credit_setup(&f, start, most, 3), Connection_Error.None)
	defer pool_release(c)
	first, first_failed := budget.block_take(&f.pages)
	second, second_failed := budget.block_take(&f.pages)
	testing.expect(t, first_failed == nil && second_failed == nil)

	for index in 0 ..< 9 {
		_ = credit_test_open(t, c, u64(index))
	}

	testing.expect_value(t, c.recv_streams, [2]u64{9, 4})
	testing.expect(t, !c.max_streams_dirty[0], "a limit that did not move is not announced")
	testing.expect(t, c.reason == "", "the connection goes on")
	credit_test_open_local(t, c, 3)
	testing.expect(t, credit_covered(c), "its own streams had their records")
	_, e := open_local(c, 3 << 2 | 3)
	testing.expect_value(t, e, Connection_Error.Capacity)
	testing.expect_value(t, c.opened[3], u64(3))

	budget.block_give(&f.pages, first)
	credit_test_finish(c, find_buf(c, 0))
	testing.expect_value(t, c.recv_streams, [2]u64{10, 4})
	_ = credit_test_open(t, c, 9)
	testing.expect_value(t, credit_records(c), STREAM_RESIDENT + CREDIT_STREAM_STEP + CREDIT_STREAM_STEP)
	testing.expect_value(t, c.recv_streams, [2]u64{10 + 2 * CREDIT_STREAM_STEP, 4})
	testing.expect_value(t, c.page_count, 1)

	budget.block_give(&f.pages, second)
	_ = credit_test_open(t, c, 10)
	testing.expect_value(t, c.recv_streams, [2]u64{10 + 3 * CREDIT_STREAM_STEP, 4})
	testing.expect_value(t, c.page_count, 2)
	stream_pages_settle(c)
	testing.expect(t, c.page_count == 2, "the streams a peer may open keep their pages")
}

@(test)
credit_a_stream_of_our_own_takes_a_page_when_its_record_needs_one :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 16, 1)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	start, most := Credit_Limits{CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {9, 4}}, Credit_Limits{streams = {100, 0}}
	testing.expect_value(t, credit_setup(&f, start, most, 3), Connection_Error.None)
	defer pool_release(c)
	credit_test_open_local(t, c, 3)
	testing.expect_value(t, credit_records(c), STREAM_RESIDENT)
	testing.expect_value(t, c.page_count, 0)

	for stream in 3 ..< 3 + u64(STREAM_PAGE) {
		_, e := open_local(c, stream << 2 | 3)
		testing.expect_value(t, e, Connection_Error.None)
		testing.expect(t, credit_covered(c), "a stream of ours took the record of a stream the peer may open")
	}

	testing.expect_value(t, c.page_count, 1)
	_, e := open_local(c, (3 + u64(STREAM_PAGE)) << 2 | 3)
	testing.expect_value(t, e, Connection_Error.Capacity)
}

@(test)
credit_a_connection_that_does_not_grow_is_granted_each_stream_again :: proc(t: ^testing.T) {
	plain := new(Connection)
	defer free(plain)
	pool_small(plain, context.allocator)
	defer pool_release(plain)
	plain.role = .Server
	plain.raise_stream_limits = true
	plain.recv_streams = {2, 2}
	credit, valid := credit_begin({CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, plain.recv_streams}, {})
	testing.expect(t, valid)
	plain.credit = credit
	first := credit_test_open(t, plain, 0)
	second := credit_test_open(t, plain, 1)
	testing.expect_value(t, plain.recv_streams, [2]u64{2, 2})
	credit_test_finish(plain, first)
	testing.expect_value(t, plain.recv_streams, [2]u64{3, 2})
	credit_test_finish(plain, second)
	testing.expect_value(t, plain.recv_streams, [2]u64{4, 2})

	for stream in 0 ..< STREAM_RESIDENT {
		_, e := open_local(plain, u64(stream) << 2 | 3)
		testing.expect_value(t, e, Connection_Error.None)
	}

	plain.recv_streams = {4, 2}
	buf, closed, e := peer_record(plain, 2)
	testing.expect(t, buf != nil && !closed && e == .None, "a stream inside a limit set after setup")
	testing.expect_value(t, plain.recv_streams, [2]u64{4, 2})
}

@(test)
credit_a_frame_on_a_send_only_stream_reaches_the_check_that_refuses_it :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 16)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, {CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}), Connection_Error.None)
	defer pool_release(c)
	octet := [1]u8{1}
	frame := Stream_Frame{id = 3, offset = 1 << 20, data = octet[:]}
	blocks, fits := stream_need(c, frame)
	testing.expect(t, !stream_beyond_credit(c, frame) && blocks == 0 && fits)
	testing.expect_value(t, receive_stream(c, frame), Connection_Error.Protocol)
}

@(test)
credit_a_frame_after_the_peer_s_close_that_finds_no_block_is_dropped :: proc(t: ^testing.T) {
	f: Store_Fixture
	store_fixture(&f, 2 * STREAM_STORE_SHARE)
	defer store_fixture_destroy(&f)
	c := f.c
	c.role = .Server
	testing.expect_value(t, credit_setup(&f, {CREDIT_WINDOW, CREDIT_STREAM, CREDIT_STREAM, {4, 4}}), Connection_Error.None)
	defer pool_release(c)
	held: [2 * STREAM_STORE_SHARE][^]u8
	testing.expect(t, budget.block_take_all(&f.blocks, held[:]) == nil)
	c.model.closed = true
	octet := [1]u8{1}

	for id in ([8]u64{0, 4, 8, 12, 2, 6, 10, 14}) {
		testing.expect_value(t, receive_stream(c, {id = id, data = octet[:]}), Connection_Error.None)
	}

	testing.expect_value(t, c.streams.held[.Recv], 0)
	budget.block_give_all(&f.blocks, held[:])
}
