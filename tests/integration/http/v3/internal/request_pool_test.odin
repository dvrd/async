package http3

import "base:sanitizer"
import "base:runtime"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "shared:async/budget"
import "shared:async/quic"
import "shared:async/tls"
import raw "../../../tests/support/quic_raw"

Pool_Test_Blocks :: struct {
	pool:    budget.Block_Pool,
	large:   budget.Block_Pool,
	large_region: []u8,
	records: budget.Block_Pool,
	streams: budget.Block_Pool,
	pages:   budget.Block_Pool,
	page_region: []u8,
	connections: budget.Block_Pool,
	connection_region: []u8,
	flights: budget.Block_Pool,
	flight_region: []u8,
	region:  []u8,
	record_region: []u8,
	stream_region: []u8,
	stream_blocks: int,
}

POOL_TEST_STREAM_BLOCKS :: 2048
POOL_TEST_PAGES :: 4 * quic.STREAM_PAGES
POOL_TEST_CONNECTIONS :: 4
POOL_TEST_FLIGHTS :: 4
POOL_TEST_RECORDS_PER_BLOCK :: 8
POOL_TEST_LARGE :: 4

pool_test_blocks :: proc(
	count: int,
	live_connections := POOL_TEST_CONNECTIONS,
	stream_blocks := POOL_TEST_STREAM_BLOCKS,
) -> ^Pool_Test_Blocks {
	blocks := new(Pool_Test_Blocks, runtime.heap_allocator())
	region, failed := mem.alloc_bytes(count * REQUEST_BLOCK, budget.BLOCK_ALIGNMENT, runtime.heap_allocator())
	assert(failed == nil)
	large_bytes := request_large_bytes(listener_config_default())
	large, large_failed := mem.alloc_bytes(
		POOL_TEST_LARGE * large_bytes,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(large_failed == nil)
	record_count := POOL_TEST_RECORDS_PER_BLOCK * count
	records, records_failed := mem.alloc_bytes(
		record_count * STREAM_RECORD_BYTES,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(records_failed == nil)
	streams, streams_failed := mem.alloc_bytes(
		stream_blocks * quic.STREAM_STORE_STRIDE,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(streams_failed == nil)
	blocks.region, blocks.record_region, blocks.stream_region = region, records, streams
	blocks.stream_blocks = stream_blocks
	blocks.large_region = large
	assert(budget.block_pool_init_fixed(&blocks.pool, region, REQUEST_BLOCK, count, nil) == .None)
	assert(budget.block_pool_init_fixed(&blocks.large, large, large_bytes, POOL_TEST_LARGE, nil) == .None)
	blocks.pool.large = &blocks.large
	record_stride := STREAM_RECORD_BYTES
	assert(budget.block_pool_init_fixed(&blocks.records, records, record_stride, record_count, nil) == .None)
	stream_stride := quic.STREAM_STORE_STRIDE
	assert(budget.block_pool_init_fixed(&blocks.streams, streams, stream_stride, stream_blocks, nil) == .None)
	page_bytes := quic.stream_page_bytes()
	pages, pages_failed := mem.alloc_bytes(
		POOL_TEST_PAGES * page_bytes,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(pages_failed == nil)
	blocks.page_region = pages
	assert(budget.block_pool_init_fixed(&blocks.pages, pages, page_bytes, POOL_TEST_PAGES, nil) == .None)
	connection_bytes := live_slot_bytes()
	connections, connections_failed := mem.alloc_bytes(
		live_connections * connection_bytes,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(connections_failed == nil)
	blocks.connection_region = connections
	connections_made := budget.block_pool_init_fixed(
		&blocks.connections,
		connections,
		connection_bytes,
		live_connections,
		nil,
	)
	assert(connections_made == .None)
	flight_bytes := (size_of(quic.Connection_Flight) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)
	flights, flights_failed := mem.alloc_bytes(
		POOL_TEST_FLIGHTS * flight_bytes,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(flights_failed == nil)
	blocks.flight_region = flights
	flights_made := budget.block_pool_init_fixed(&blocks.flights, flights, flight_bytes, POOL_TEST_FLIGHTS, nil)
	assert(flights_made == .None)
	return blocks
}

pool_test_blocks_free :: proc(blocks: ^Pool_Test_Blocks) {
	budget.block_pool_destroy(&blocks.pool)
	budget.block_pool_destroy(&blocks.large)
	budget.block_pool_destroy(&blocks.records)
	budget.block_pool_destroy(&blocks.streams)
	budget.block_pool_destroy(&blocks.pages)
	budget.block_pool_destroy(&blocks.connections)
	budget.block_pool_destroy(&blocks.flights)
	sanitizer.address_unpoison(blocks.flight_region)
	_ = mem.free_bytes(blocks.flight_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.connection_region)
	_ = mem.free_bytes(blocks.connection_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.page_region)
	_ = mem.free_bytes(blocks.page_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.large_region)
	_ = mem.free_bytes(blocks.large_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.region)
	sanitizer.address_unpoison(blocks.record_region)
	sanitizer.address_unpoison(blocks.stream_region)
	_ = mem.free_bytes(blocks.region, runtime.heap_allocator())
	_ = mem.free_bytes(blocks.record_region, runtime.heap_allocator())
	_ = mem.free_bytes(blocks.stream_region, runtime.heap_allocator())
	free(blocks, runtime.heap_allocator())
}

pool_test_handover :: proc(blocks: ^Pool_Test_Blocks) {
	for pool in ([]^budget.Block_Pool {
		&blocks.pool,
		&blocks.large,
		&blocks.records,
		&blocks.streams,
		&blocks.pages,
		&blocks.connections,
		&blocks.flights,
	}) {
		sync.atomic_store(&pool.owner, 0)
	}
}

pool_test_listen :: proc(
	t: ^testing.T,
	server: ^Abuse_Server,
	store: ^tls.Certificate,
	blocks: ^Pool_Test_Blocks,
	slotted := true,
) -> int {
	server.listener.config = listener_config_default()
	server.listener.config.endpoint = {net.IP4_Loopback, 0}
	server.listener.config.get_certificate = h3_test_get_certificate
	server.listener.config.get_certificate_user = store
	server.listener.config.on_request = abuse_handler
	server.listener.config.on_request_user = server
	server.listener.config.on_request_release = abuse_release
	server.listener.config.request_pool = &blocks.pool
	server.listener.config.record_pool = &blocks.records
	server.listener.config.stream_store = {
		pool   = &blocks.streams,
		base   = raw_data(blocks.stream_region),
		blocks = POOL_TEST_STREAM_BLOCKS,
		pages  = &blocks.pages,
		flights = &blocks.flights,
	}

	if slotted {
		server.listener.config.connection_pool = &blocks.connections
	}

	port, ok := listener_listen(&server.listener)
	assert(ok)
	return port
}

pool_test_window :: proc(
	c: ^Client,
	next: ^u64,
	window, count: int,
	wait: time.Duration,
	warm := 0,
	counter: ^Pool_Test_Counter = nil,
) -> int {
	open := make([dynamic]u64, runtime.heap_allocator())
	defer delete(open)
	answered := 0
	until := time.tick_add(time.tick_now(), wait)

	for answered < count && time.tick_diff(time.tick_now(), until) > 0 {
		abuse_drive(c, false)

		for i := 0; i < len(open); {
			buffer: [512]u8
			fin := false

			for _ in 0 ..< 16 {
				n, end, e := quic.read(&c.transport, open[i], buffer[:])
				fin = end
				if e != .None || end || n == 0 do break
			}

			if fin {
				unordered_remove(&open, i)
				answered += 1
				if answered == warm && counter != nil {
					sync.lock(&counter.mutex)
					counter.active = true
					sync.unlock(&counter.mutex)
				}
				continue
			}

			i += 1
		}

		for len(open) < window && answered + len(open) < count {
			if quic.stream_admission(&c.transport, next^) != .None do break
			if !abuse_get(c, next^, "/") do break
			append(&open, next^)
			next^ += 4
		}

		thread.yield()
	}

	return answered
}

Pool_Test_Counter :: struct {
	backing: mem.Allocator,
	mutex:   sync.Mutex,
	active:  bool,
	count:   int,
	sites:   [8]runtime.Source_Code_Location,
}

pool_test_counter_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	location := #caller_location,
) -> ([]byte, mem.Allocator_Error) {
	counter := cast(^Pool_Test_Counter)data
	allocates := mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize || mode == .Resize_Non_Zeroed

	if allocates {
		sync.guard(&counter.mutex)
		if counter.active {
			if counter.count < len(counter.sites) do counter.sites[counter.count] = location
			counter.count += 1
		}
	}

	return counter.backing.procedure(counter.backing.data, mode, size, alignment, old_memory, old_size, location)
}

@(test)
h3_requests_allocate_nothing_once_warm :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(2 * REQUEST_STREAMS)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	counter := new(Pool_Test_Counter, runtime.heap_allocator())
	defer free(counter, runtime.heap_allocator())
	counter.backing = context.allocator
	port: int
	worker: ^thread.Thread
	{
		context.allocator = { pool_test_counter_proc, counter }
		port = pool_test_listen(t, server, store, blocks)
		worker = thread.create_and_start_with_poly_data(server, abuse_worker, context)
	}
	defer listener_close(&server.listener)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
	}
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	setup := abuse_request(pool, port, roots)
	testing.expectf(t, setup.error == .None && setup.status == .OK, "setup request: %v %d", setup.error, setup.status)
	c := abuse_client(pool)
	assert(c != nil)
	assert(net.set_blocking(c.socket, false) == nil)

	next := u64(4)
	served := pool_test_window(c, &next, REQUEST_STREAMS, 1000, 5 * time.Minute, 300, counter)
	sync.lock(&counter.mutex)
	counter.active = false
	count := counter.count
	sync.unlock(&counter.mutex)
	testing.expect_value(t, served, 1000)
	testing.expectf(
		t,
		count == 0,
		"%d allocations for %d requests once warm, the first at %v",
		count,
		served,
		counter.sites[:min(count, len(counter.sites))],
	)
	testing.expect(t, budget.block_pool_out(&blocks.pool) <= REQUEST_STREAMS, "a block for each request in flight at most")
	testing.expect(t, blocks.streams.stats.reused > 0, "the stream blocks did not come from the store")
	testing.expect(t, blocks.pages.stats.reused > 0, "the pages of records did not come from the store")
	testing.expect_value(t, budget.block_pool_out(&blocks.connections), 1)
}

@(test)
h3_requests_wait_for_memory_and_are_refused_when_none_comes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	ASKED :: 4
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(64)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	pool_test_handover(blocks)
	pool_test_ask(t, c, 0, 1, "/hold")

	for began := time.tick_now(); server.calls < 2 && time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, { c })
		thread.yield()
	}

	calls := server.calls
	held := pool_test_empty(&blocks.pool)
	asked := time.tick_now()
	pool_test_ask(t, c, 1, ASKED)

	for time.tick_since(asked) < REQUEST_WAIT / 2 {
		credit_test_step(server, { c })
		thread.yield()
	}

	peer := credit_test_peer(server)
	assert(peer != nil)
	testing.expect_value(t, server.calls, calls)
	testing.expect_value(t, pool_test_answers(c, 1, ASKED), Pool_Test_Answers{})
	testing.expect(t, peer.wait_until != 0 && peer.open_requests == 1, "nobody waits for memory")
	pool_test_refill(&blocks.pool, &held)
	served := pool_test_answers_wait(server, c, 1, ASKED)
	testing.expect_value(t, served, Pool_Test_Answers{ answered = ASKED })
	testing.expect_value(t, server.calls - calls, ASKED)

	held = pool_test_empty(&blocks.pool)
	asked = time.tick_now()
	pool_test_ask(t, c, 1 + ASKED, ASKED)
	refused := pool_test_answers_wait(server, c, 1 + ASKED, ASKED)
	testing.expect_value(t, refused, Pool_Test_Answers{ refused = ASKED })
	waited := time.tick_since(asked)
	testing.expectf(t, waited >= REQUEST_WAIT - time.Millisecond, "refused after %v", waited)
	testing.expect_value(t, server.calls - calls, ASKED)

	pool_test_refill(&blocks.pool, &held)
	pool_test_ask(t, c, 1 + 2 * ASKED, 1)
	testing.expect_value(t, pool_test_answers_wait(server, c, 1 + 2 * ASKED, 1), Pool_Test_Answers{ answered = 1 })
	testing.expect_value(t, pool_test_answers(c, 0, 1), Pool_Test_Answers{})
	testing.expect_value(t, budget.block_pool_out(&blocks.pool), 1)

	stopped := quic.stop_sending_with_error(&c.transport, 4, u64(Error_Code.H3_Request_Cancelled))
	testing.expect_value(t, stopped, quic.Connection_Error.None)

	for began := time.tick_now(); budget.block_pool_out(&blocks.pool) > 0 && time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, { c })
		thread.yield()
	}

	testing.expect_value(t, budget.block_pool_out(&blocks.pool), 0)
	testing.expect_value(t, c.transport.phase, quic.Connection_Phase.Established)
	testing.expect_value(t, server.listener.waiting, 0)

	held = pool_test_empty(&blocks.pool)
	pool_test_ask(t, c, 2 + 2 * ASKED, 1)

	for began := time.tick_now(); server.listener.waiting == 0 && time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, { c })
		thread.yield()
	}

	testing.expect_value(t, server.listener.waiting, 1)
	left := quic.close_with_application_error(&c.transport, u64(Error_Code.H3_No_Error))
	testing.expect_value(t, left, quic.Connection_Error.None)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, { c })
		thread.yield()
	}

	testing.expect_value(t, server.listener.waiting, 0)
	pool_test_refill(&blocks.pool, &held)
}

Pool_Test_Answers :: struct {
	answered, refused: int,
}

pool_test_ask :: proc(t: ^testing.T, c: ^Client, first, count: int, target := "/") {
	for request in first ..< first + count {
		testing.expect(t, abuse_get(c, 4 + 4 * u64(request), target))
	}
}

pool_test_answers :: proc(c: ^Client, first, count: int) -> (answers: Pool_Test_Answers) {
	for request in first ..< first + count {
		id := 4 + 4 * u64(request)
		stream := quic.find_buf(&c.transport, id)
		code, reset := quic.receive_reset_error(&c.transport, id)
		answers.refused += int(reset && code == u64(Error_Code.H3_Request_Rejected))
		answers.answered += int(!reset && stream != nil && quic.stream_whole(stream))
	}

	return answers
}

pool_test_answers_wait :: proc(
	server: ^Abuse_Server,
	c: ^Client,
	first, count: int,
) -> (answers: Pool_Test_Answers) {
	for began := time.tick_now(); time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, { c })
		answers = pool_test_answers(c, first, count)

		if answers.answered + answers.refused == count {
			break
		}

		thread.yield()
	}

	return answers
}

@(test)
h3_a_connection_is_served_from_its_floor_when_no_flight_is_to_be_had :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(16)
	defer pool_test_blocks_free(blocks)
	held: [POOL_TEST_FLIGHTS][^]u8
	for &block in held {
		taken, failed := budget.block_take(&blocks.flights)
		assert(failed == nil)
		block = taken
	}
	sync.atomic_store(&blocks.flights.owner, 0)
	defer {
		sync.atomic_store(&blocks.flights.owner, 0)
		budget.block_claim(&blocks.flights)
		for block in held {
			budget.block_give(&blocks.flights, block)
		}
	}
	for &v, i in abuse_kilobyte {
		v = u8(i * 13 + i / 255)
	}
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker, context)
	defer {
		sync.atomic_store(&server.stop, true)
		thread.join(worker)
		thread.destroy(worker)
	}
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	result^ = abuse_request(pool, port, roots, "/1k")
	testing.expectf(t, result.error == .None && result.status == .OK, "request: %v %d", result.error, result.status)
	testing.expect_value(t, result.body_len, len(abuse_kilobyte))
	testing.expect(t, string(result.body[:result.body_len]) == string(abuse_kilobyte[:]), "the response changed")
	c := abuse_client(pool)
	assert(c != nil)
	testing.expect(t, c.transport.model.handshake_confirmed, "the client saw no HANDSHAKE_DONE")
	testing.expect(t, client_connect_settings(c), "the client saw no SETTINGS")
	testing.expect_value(t, blocks.flights.spares, 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.flights), POOL_TEST_FLIGHTS)
}

pool_test_empty :: proc(pool: ^budget.Block_Pool) -> [dynamic][^]u8 {
	held := make([dynamic][^]u8, runtime.heap_allocator())

	for {
		block, failed := budget.block_take(pool)

		if failed != nil {
			return held
		}

		append(&held, block)
	}
}

pool_test_refill :: proc(pool: ^budget.Block_Pool, held: ^[dynamic][^]u8) {
	for block in held {
		budget.block_give(pool, block)
	}

	delete(held^)
	held^ = {}
}

Credit_Test_Hold :: enum {
	New_Uploads,
	Uploads,
	Responses,
}

CREDIT_TEST_HOLDERS :: 4
CREDIT_TEST_STEPS :: 256
CREDIT_TEST_RESPONSES :: 3
CREDIT_TEST_REQUESTS :: CREDIT_TEST_HOLDERS * START_REQUEST_STREAMS + 1
CREDIT_TEST_SHARE :: POOL_TEST_STREAM_BLOCKS / quic.STREAM_STORE_SHARE

Credit_Test_Result :: struct {
	advertised: u64,
	streams:    u64,
	idle, out:  int,
	most:       int,
	answered:   bool,
	handled:    bool,
	alive:      int,
}

credit_test_step :: proc(server: ^Abuse_Server, clients: []^Client) {
	for c in clients {
		abuse_drive(c, false)
	}

	listener_step(&server.listener)
}

credit_test_send :: proc(c: ^Client, packet: []u8) {
	to := application_destination(&c.transport, c.migration_ready, c.peer)
	_, _ = net.send_udp(c.socket, packet, to)
}

credit_test_hold_uploads :: proc(server: ^Abuse_Server, clients: []^Client, c: ^Client) {
	streams := START_REQUEST_STREAMS
	window := u64(STREAM_WINDOW_START)
	hold := raw.hold_blocks(streams, window, c.transport.model.max_data)
	packet: [quic.K_MIN_INITIAL_DATAGRAM]u8

	for {
		for !raw.hold_done(hold) {
			n, _ := raw.hold_packet(&c.transport, &hold, packet[:], 1)
			credit_test_send(c, packet[:n])

			if hold.sent % 16 == 0 {
				credit_test_step(server, clients)
			}
		}

		credit_test_heard(server, clients, c)
		more := raw.hold_blocks(streams, window, c.transport.model.max_data)

		if more.each <= hold.each {
			return
		}

		more.sent = hold.sent
		hold = more
	}
}

credit_test_heard :: proc(server: ^Abuse_Server, clients: []^Client, c: ^Client) {
	sent := &c.transport.model.spaces[int(quic.Space.Application)]
	last := sent.next_send - 1
	assert(quic.queue_ping(&c.transport) == .None)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		if sent.has_largest_acked && sent.largest_acked > last {
			return
		}

		credit_test_step(server, clients)
		thread.yield()
	}
}

credit_test_hold_responses :: proc(t: ^testing.T, server: ^Abuse_Server, c: ^Client) {
	for stream in 1 ..= CREDIT_TEST_RESPONSES {
		asked := abuse_get(c, u64(stream) << 2, "/big")
		testing.expect(t, asked, "a holder could not queue its request")
	}

	abuse_flush(c)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		listener_step(&server.listener)
		thread.yield()
	}
}

credit_test_run :: proc(t: ^testing.T, kind: Credit_Test_Hold) -> Credit_Test_Result {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(CREDIT_TEST_REQUESTS, CREDIT_TEST_HOLDERS + 1)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pools: [CREDIT_TEST_HOLDERS + 1]^Pool
	clients: [CREDIT_TEST_HOLDERS + 1]^Client
	result: Credit_Test_Result

	defer for pool in pools {
		if pool != nil {
			pool_close(pool)
			free(pool)
		}
	}

	worker := thread.create_and_start_with_poly_data(server, abuse_worker, context)

	for &pool, index in pools {
		pool = new(Pool)
		r := abuse_request(pool, port, roots)
		testing.expectf(t, r.error == .None && r.status == .OK, "setup %d: %v %d", index, r.error, r.status)
		clients[index] = abuse_client(pool)
		assert(clients[index] != nil)
		assert(net.set_blocking(clients[index].socket, false) == nil)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	pool_test_handover(blocks)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, clients[:])
	}

	victim := clients[0]
	result.advertised = u64(victim.peer_data)
	result.streams = u64(victim.peer_bidi_n)
	result.idle = budget.block_pool_out(&blocks.streams)

	driven := clients[:]

	if kind == .Responses {
		driven = clients[:1]
	}

	for c in server.listener.peers {
		if p := live_of(c); p != nil && p.adopted && kind == .Uploads {
			p.transport.credit.delivered = CREDIT_TEST_SHARE * quic.POOL_BLOCK
		}
	}

	for c in clients[1:] {
		if kind == .Responses {
			credit_test_hold_responses(t, server, c)
		} else {
			credit_test_hold_uploads(server, clients[:], c)
		}
	}

	for c in server.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}

		result.alive += 1
		held := p.transport.streams.held
		result.most = max(result.most, held[.Send] if kind == .Responses else held[.Recv])
	}

	result.out = budget.block_pool_out(&blocks.streams)
	calls := sync.atomic_load(&server.calls)
	id := u64(4)
	posted := abuse_post_head(victim, id)
	body := [?]u8{0x00, 5, 'h', 'e', 'l', 'l', 'o'}
	n, e := quic.write(&victim.transport, id, body[:], true)
	testing.expect(t, posted && e == .None && n == len(body), "the victim could not queue its upload")
	scratch: [512]u8
	after := 0

	for after < CREDIT_TEST_STEPS && !result.answered {
		credit_test_step(server, driven)
		result.handled = sync.atomic_load(&server.calls) > calls

		if result.handled {
			after += 1
		}

		for {
			got, fin, read_error := quic.read(&victim.transport, id, scratch[:])
			result.answered = result.answered || fin && read_error == .None

			if read_error != .None || fin || got == 0 {
				break
			}
		}

		thread.yield()
	}

	return result
}

credit_test_left :: proc(t: ^testing.T, result: Credit_Test_Result, most := CREDIT_TEST_SHARE) {
	testing.expect_value(t, result.advertised, u64(WINDOW_START))
	testing.expect_value(t, result.streams, u64(START_REQUEST_STREAMS))
	testing.expect_value(t, result.alive, CREDIT_TEST_HOLDERS + 1)
	testing.expect_value(t, result.idle, 0)
	testing.expectf(
		t,
		result.most > most / 2 && result.most <= most,
		"a holder has %d blocks, it may hold %d",
		result.most,
		most,
	)
	testing.expectf(
		t,
		result.out <= CREDIT_TEST_HOLDERS * most,
		"%d holders have %d blocks",
		CREDIT_TEST_HOLDERS,
		result.out,
	)
	testing.expect(t, result.handled, "the victim's request was not dispatched")
	testing.expect(t, result.answered, "the victim got no response")
}

@(test)
h3_uploads_that_leave_gaps_from_the_start_hold_their_first_window_each :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	first := WINDOW_START / quic.POOL_BLOCK + START_REQUEST_STREAMS * (1 + quic.STREAM_NEAR_BLOCKS)
	testing.expect(t, first < CREDIT_TEST_SHARE, "the share hides what the first window allows")
	credit_test_left(t, credit_test_run(t, .New_Uploads), first)
}

@(test)
h3_uploads_that_leave_gaps_hold_a_share_of_the_store_each :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credit_test_left(t, credit_test_run(t, .Uploads))
}

@(test)
h3_responses_nobody_reads_hold_a_share_of_the_store_each :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credit_test_left(t, credit_test_run(t, .Responses))
}

@(test)
h3_requests_that_arrive_together_are_all_served_with_the_store_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	ASKED :: 8
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(16)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	victim := abuse_connect(t, server, pool, port, roots)
	pool_test_handover(blocks)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, { victim })
	}

	held := pool_test_empty(&blocks.streams)
	calls := server.calls
	pool_test_ask(t, victim, 0, ASKED)
	answers := pool_test_answers_wait(server, victim, 0, ASKED)
	testing.expect_value(t, answers, Pool_Test_Answers{ answered = ASKED })
	testing.expect_value(t, server.calls - calls, ASKED)
	testing.expect_value(t, len(held), POOL_TEST_STREAM_BLOCKS)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), len(held))
	pool_test_refill(&blocks.streams, &held)
}

CREDIT_TEST_OPEN :: 20

credit_test_peer :: proc(server: ^Abuse_Server) -> ^Live {
	for c in server.listener.peers {
		if p := live_of(c); p != nil && p.adopted && !p.dead {
			return p
		}
	}

	return nil
}

credit_test_open :: proc(server: ^Abuse_Server, clients: []^Client, from, to: int) -> int {
	opened := from

	for _ in 0 ..< CREDIT_TEST_STEPS {
		for opened < to && abuse_get(clients[0], u64(opened) << 2, "/hold") {
			opened += 1
		}

		credit_test_step(server, clients)
		thread.yield()
	}

	return opened
}

@(test)
h3_a_client_is_allowed_more_streams_as_it_opens_them :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(8 * CREDIT_TEST_OPEN, 2)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	c := abuse_connect(t, server, pool, port, roots)
	pool_test_handover(blocks)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, {c})
	}

	peer := credit_test_peer(server)
	assert(peer != nil)
	first := u64(START_REQUEST_STREAMS) + 1
	testing.expect_value(t, peer.transport.recv_streams[0], first)
	pages := pool_test_empty(&blocks.pages)
	opened := credit_test_open(server, {c}, 1, 1 + CREDIT_TEST_OPEN)
	testing.expect_value(t, u64(opened), first)
	testing.expect_value(t, peer.transport.recv_streams[0], first)
	alive := !peer.dead && quic.established(&peer.transport)
	testing.expect(t, alive, "a client that may open no more streams lost its connection")
	pool_test_refill(&blocks.pages, &pages)

	stopped := quic.stop_sending_with_error(&c.transport, 1 << 2, u64(Error_Code.H3_Request_Cancelled))
	testing.expect_value(t, stopped, quic.Connection_Error.None)
	opened = credit_test_open(server, {c}, opened, 2 + CREDIT_TEST_OPEN)
	testing.expect_value(t, opened, 2 + CREDIT_TEST_OPEN)
	open := peer.transport.opened[0] - peer.transport.credit.reaped[0]
	allowed := peer.transport.recv_streams[0] - peer.transport.credit.reaped[0]
	testing.expect_value(t, open, u64(CREDIT_TEST_OPEN))
	testing.expectf(
		t,
		allowed >= 2 * open && allowed < 2 * open + quic.CREDIT_STREAM_STEP,
		"%d streams are allowed with %d open",
		allowed,
		open,
	)
	testing.expect_value(t, u64(c.transport.peer_bidi_streams), peer.transport.recv_streams[0])
	records := quic.credit_records(&peer.transport)
	testing.expect_value(t, budget.block_pool_out(&blocks.pages), peer.transport.page_count)
	testing.expect(t, quic.buf_slots(&peer.transport) - records < quic.STREAM_PAGE, "a page nobody needs")
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), 0)

	pool_close(pool)
	free(pool)
	closed := time.tick_now()

	for budget.block_pool_out(&blocks.connections) > 0 && time.tick_since(closed) < 60 * time.Second {
		listener_step(&server.listener)
		thread.yield()
	}

	testing.expect_value(t, budget.block_pool_out(&blocks.connections), 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.pages), 0)
}

@(test)
h3_a_client_that_holds_its_requests_leaves_records_for_the_next_one :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	LEFT :: 50
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(256, 2)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pools := new([2]Pool)
	defer free(pools)
	clients: [2]^Client

	for &pool, i in pools {
		clients[i] = abuse_connect(t, server, &pool, port, roots)
		pool_test_handover(blocks)
	}

	defer for &pool in pools {
		pool_close(&pool)
	}

	others: [dynamic][^]u8

	for budget.block_pool_reach(&blocks.records) > LEFT {
		record, failed := budget.block_take(&blocks.records)
		assert(failed == nil)
		append(&others, record)
	}

	opened := credit_test_open(server, clients[:], 1, 1 + LEFT + START_REQUEST_STREAMS)
	testing.expect(t, opened > 1 + START_REQUEST_STREAMS)
	held := 0

	for c in server.listener.peers {
		if p := live_of(c); p != nil && p.adopted {
			held = max(held, p.requests.count)
		}
	}

	testing.expect_value(t, held, START_REQUEST_STREAMS)
	pool_test_ask(t, clients[1], 0, START_REQUEST_STREAMS)
	answers := pool_test_answers_wait(server, clients[1], 0, START_REQUEST_STREAMS)
	testing.expect_value(t, answers, Pool_Test_Answers{ answered = START_REQUEST_STREAMS })
	pool_test_refill(&blocks.records, &others)
}

CLOSING_TEST_ACK_DELAY :: 16_383 * 1000
CLOSING_TEST_CONTROL :: 2

closing_test_out :: proc(blocks: ^Pool_Test_Blocks) -> [3]int {
	return {
		budget.block_pool_out(&blocks.streams),
		budget.block_pool_out(&blocks.pages),
		budget.block_pool_out(&blocks.flights),
	}
}

closing_test_run :: proc(t: ^testing.T, ours: bool) {
	testing.set_fail_timeout(t, 120 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(2 * CREDIT_TEST_OPEN, 2)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	c := abuse_connect(t, server, pool, port, roots)
	pool_test_handover(blocks)
	opened := credit_test_open(server, {c}, 1, 1 + CREDIT_TEST_OPEN)
	testing.expect_value(t, opened, 1 + CREDIT_TEST_OPEN)
	testing.expect(t, abuse_get(c, u64(opened) << 2, "/big"))
	peer := credit_test_peer(server)
	assert(peer != nil)
	held: [3]int
	holds := false

	for began := time.tick_now(); !holds && time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, {c})

		if peer.transport.model.bytes_in_flight > 0 {
			_ = quic.flight_take(&peer.transport)
		}

		held = closing_test_out(blocks)
		holds = held[0] > 0 && held[1] > 0 && held[2] > 0
	}

	if !testing.expectf(t, holds, "the connection holds %v", held) {
		return
	}

	late: [1200]u8
	testing.expect_value(t, quic.queue_ping(&c.transport), quic.Connection_Error.None)
	late_n, _, late_error := application_pump(&c.transport, c.migration_ready, c.peer, transport_now_us(), late[:])
	testing.expect(t, late_n > 0 && late_error == .None, "the datagram that comes late was not written")

	peer.transport.model.max_ack_delay = CLOSING_TEST_ACK_DELAY

	if ours {
		n, e := quic.write(&c.transport, CLOSING_TEST_CONTROL, []u8{u8(FRAME_DATA), 0}, false)
		testing.expect(t, n == 2 && e == .None, "the frame that ends the connection was not written")
	} else {
		testing.expect_value(
			t,
			quic.close_with_application_error(&c.transport, u64(Error_Code.H3_No_Error)),
			quic.Connection_Error.None,
		)
	}

	for began := time.tick_now(); !live_closing(peer) && time.tick_since(began) < ABUSE_WAIT; {
		abuse_flush(c)
		listener_step(&server.listener)
	}

	testing.expect(t, live_closing(peer), "the connection is not closing")
	listener_step(&server.listener)
	left := peer.transport.draining_until - transport_now_us()
	testing.expectf(t, left > 40 * 1000 * 1000, "the closing period ends in %d us", left)
	testing.expect_value(t, budget.block_pool_out(&blocks.connections), 1)
	testing.expect_value(t, closing_test_out(blocks), [3]int{})
	arrived := peer.bytes_in
	credit_test_send(c, late[:late_n])

	for began := time.tick_now(); peer.bytes_in == arrived && time.tick_since(began) < ABUSE_WAIT; {
		listener_step(&server.listener)
	}

	testing.expect(t, live_closing(peer), "a late datagram ended the closing period")
	testing.expect_value(t, peer.transport.closing_received, int(ours))
	testing.expect(t, !peer.transport.closing_due, "the close owed for a late datagram was not sent")
	testing.expect_value(t, closing_test_out(blocks), [3]int{})
}

@(test)
h3_a_connection_the_server_closes_gives_its_stream_storage_back_with_the_close :: proc(t: ^testing.T) {
	closing_test_run(t, true)
}

@(test)
h3_a_connection_its_peer_closes_gives_its_stream_storage_back_with_the_close :: proc(t: ^testing.T) {
	closing_test_run(t, false)
}

POOL_TEST_NEWCOMER_WAIT :: 30 * time.Second

Pool_Test_Newcomer :: struct {
	port:   int,
	roots:  ^tls.Cert_Pool,
	target: string,
	pool:   ^Pool,
	result: Client_Result,
	done:   bool,
}

pool_test_newcomer :: proc(n: ^Pool_Test_Newcomer) {
	n.result = abuse_request(n.pool, n.port, n.roots, n.target, POOL_TEST_NEWCOMER_WAIT)
	sync.atomic_store(&n.done, true)
}

@(test)
h3_a_connection_without_a_block_to_send_from_waits_for_one :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(16)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks, slotted = false)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	held := pool_test_empty(&blocks.streams)
	newcomer := new(Pool_Test_Newcomer)
	defer free(newcomer)
	newcomer^ = {port = port, roots = roots, target = "/", pool = new(Pool)}
	arriving := thread.create_and_start_with_poly_data(newcomer, pool_test_newcomer, context)
	started := time.tick_now()

	for sync.atomic_load(&server.calls) == 0 && !sync.atomic_load(&newcomer.done) {
		if time.tick_since(started) > POOL_TEST_NEWCOMER_WAIT {
			break
		}

		listener_step(&server.listener)
		thread.yield()
	}

	for _ in 0 ..< CREDIT_TEST_STEPS {
		listener_step(&server.listener)
	}

	peer := credit_test_peer(server)
	testing.expect_value(t, sync.atomic_load(&server.calls), 1)
	testing.expect(t, !sync.atomic_load(&newcomer.done), "a connection with no block to send from was answered or closed")
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), POOL_TEST_STREAM_BLOCKS)

	if testing.expect(t, peer != nil, "the connection did not outlive its wait") {
		testing.expect_value(t, peer.control.sent, 0)
		testing.expect(t, quic.established(&peer.transport) && peer.transport.fail_code == 0)
	}

	pool_test_refill(&blocks.streams, &held)

	for !sync.atomic_load(&newcomer.done) {
		listener_step(&server.listener)
		thread.yield()
	}

	thread.join(arriving)
	thread.destroy(arriving)
	result := &newcomer.result
	testing.expectf(t, result.error == .None && result.status == .OK, "the newcomer: %v %d", result.error, result.status)
	testing.expect(t, peer != nil && live_streams_sent(peer), "the control streams did not go out once a block came")
	pool_close(newcomer.pool)
	free(newcomer.pool)
	closed := time.tick_now()

	for server.listener.ln.occupied > 0 && time.tick_since(closed) < 60 * time.Second {
		listener_step(&server.listener)
		thread.yield()
	}

	testing.expect_value(t, server.listener.ln.occupied, 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), 0)
}

own_block_test_home :: proc(server: ^Abuse_Server) -> bool {
	home := 0

	for c in server.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}

		if !live_streams_sent(p) || p.transport.streams.held != {} {
			return false
		}

		home += int(!p.transport.streams.own_used)
	}

	return home == 2
}

@(test)
h3_a_connection_is_served_from_its_own_block_while_the_store_is_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)

	for &v, i in abuse_kilobyte {
		v = u8(i * 13 + i / 255)
	}

	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(16)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	victim := abuse_connect(t, server, pool, port, roots)
	pool_test_handover(blocks)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, {victim})
	}

	held := pool_test_empty(&blocks.streams)
	testing.expect_value(t, len(held), POOL_TEST_STREAM_BLOCKS)
	newcomer := new(Pool_Test_Newcomer)
	defer free(newcomer)
	newcomer^ = {port = port, roots = roots, target = "/1k", pool = new(Pool)}
	defer free(newcomer.pool)
	defer pool_close(newcomer.pool)
	arriving := thread.create_and_start_with_poly_data(newcomer, pool_test_newcomer, context)
	testing.expect(t, abuse_get(victim, 4, "/1k"))
	answer: [2 * len(abuse_kilobyte)]u8
	answered, ended := 0, false

	for !ended || !sync.atomic_load(&newcomer.done) {
		credit_test_step(server, {victim})
		n, fin, failed := quic.read(&victim.transport, 4, answer[answered:])

		if failed == .None {
			answered += n
			ended = ended || fin
		}

		thread.yield()
	}

	thread.join(arriving)
	thread.destroy(arriving)
	body := string(abuse_kilobyte[:])
	testing.expect(t, strings.has_suffix(string(answer[:answered]), body), "the response changed")
	result := &newcomer.result
	testing.expectf(t, result.error == .None && result.status == .OK, "the newcomer: %v %d", result.error, result.status)
	testing.expect(t, string(result.body[:result.body_len]) == body, "the newcomer's response changed")

	late := abuse_client(newcomer.pool)
	assert(late != nil)
	assert(net.set_blocking(late.socket, false) == nil)

	for began := time.tick_now(); !own_block_test_home(server) && time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, {victim, late})
		thread.yield()
	}

	testing.expect(t, own_block_test_home(server), "a connection did not get its own block back")
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), len(held))
	pool_test_refill(&blocks.streams, &held)
}

TICKET_TEST_WAIT :: 30 * time.Second

Ticket_Test_Stage :: struct {
	window, requests: int,
	accepted:         bool,
}

Ticket_Test_Seen :: struct {
	window:  u64,
	streams: [2]u64,
	peers:   int,
}

ticket_test_hook :: proc(f: ^E2E) {
	seen := cast(^Ticket_Test_Seen)f.hook_data

	for c in f.listener.peers {
		p := live_of(c)

		if p == nil || !quic.established(&p.transport) {
			continue
		}

		credit := &p.transport.credit
		seen.window = credit.start.window
		seen.streams[0] = p.transport.recv_streams[0] - credit.reaped[0]
		seen.streams[1] = p.transport.recv_streams[1] - credit.reaped[2]
		seen.peers += 1
	}
}

ticket_test_fresh :: proc(cache: ^tls.Session_Cache, used: []u8, window: u64) -> bool {
	session := tls.session_cache_lookup(cache, "synthetic.invalid", time.now())

	if session == nil {
		return false
	}

	if string(session.ticket[:session.ticket_len]) == string(used) {
		return false
	}

	if session.quic_profile_len != EARLY_PROFILE_SIZE {
		return false
	}

	return early_get64(session.quic_profile[3 * 8:]) == window
}

@(test)
h3_a_ticket_that_remembers_more_credit_carries_no_early_data :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	keys: tls.Server_Ticket_Keys
	assert(tls.server_ticket_keys_init(&keys) == nil)
	defer tls.server_ticket_keys_close(&keys)
	replay: tls.Anti_Replay
	assert(tls.anti_replay_init(&replay) == nil)
	defer tls.anti_replay_close(&replay)
	early := tls.Server_Early_Data_Config {
		replay  = &replay,
		max_age = 10 * time.Second,
	}
	tickets := tls.Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &early,
	}
	cache := new(tls.Session_Cache)
	defer free(cache)
	defer tls.session_cache_clear(cache)
	result := new(Client_Result)
	defer free(result)
	used := make([]u8, tls.SESSION_TICKET_MAX)
	defer delete(used)
	used_len := 0
	port := 0
	stages := [?]Ticket_Test_Stage {
		{0, 0, false},
		{4 * 1024, 1, false},
		{4 * 1024, 1, true},
		{0, 0, true},
		{4 << 20, MAX_REQUEST_STREAMS, true},
		{0, 0, true},
	}

	for stage, index in stages {
		blocks := pool_test_blocks(16)
		defer pool_test_blocks_free(blocks)
		seen := new(Ticket_Test_Seen)
		defer free(seen)
		f := new(E2E)
		defer free(f)
		f.hook = ticket_test_hook
		f.hook_data = seen
		config := listener_config_default()
		config.endpoint.port = port
		config.tickets = &tickets
		config.early_request_policy = e2e_early_policy
		config.max_window_bytes = stage.window
		config.max_request_streams = stage.requests
		config.request_pool = &blocks.pool
		config.record_pool = &blocks.records
		config.stream_store = {
			pool       = &blocks.streams,
			base       = raw_data(blocks.stream_region),
			blocks     = POOL_TEST_STREAM_BLOCKS,
			pages      = &blocks.pages,
			flights    = &blocks.flights,
		}
		config.connection_pool = &blocks.connections
		start := live_credit(config).start

		if !e2e_start(t, f, config) {
			return
		}

		port = f.port
		pool := new(Pool)
		defer free(pool)
		e2e_exchange(
			f,
			pool,
			{method = "GET", target = "/fix/300", session_cache = cache, early_data = true},
			TICKET_TEST_WAIT,
			result,
		)
		testing.expectf(
			t,
			result.error == .None && result.status == .OK && result.body_len == 300,
			"stage %d: %v %q status %d, %d octets",
			index,
			result.error,
			e2e_reason(result),
			result.status,
			result.body_len,
		)
		testing.expectf(
			t,
			result.resumed == (index > 0) && result.early_sent == (index > 0),
			"stage %d: resumed %v, early data sent %v",
			index,
			result.resumed,
			result.early_sent,
		)
		testing.expectf(
			t,
			result.early_accepted == stage.accepted,
			"stage %d: early data accepted %v",
			index,
			result.early_accepted,
		)
		until := time.tick_add(time.tick_now(), TICKET_TEST_WAIT)

		for !ticket_test_fresh(cache, used[:used_len], start.window) && time.tick_diff(time.tick_now(), until) > 0 {
			e2e_pump(pool)
			time.sleep(time.Millisecond)
		}

		fresh := testing.expectf(
			t,
			ticket_test_fresh(cache, used[:used_len], start.window),
			"stage %d: no ticket of this listener's limits reached the cache",
			index,
		)
		sync.lock(&f.lock)
		granted := seen^
		early_calls := f.early_calls
		deaths := f.death_count
		sync.unlock(&f.lock)
		testing.expectf(t, granted.peers > 0, "stage %d: the listener saw no connection", index)
		testing.expect_value(t, granted.window, start.window)
		testing.expect_value(t, granted.streams, start.streams)
		testing.expect_value(t, early_calls, 1 if stage.accepted else 0)
		testing.expectf(t, deaths == 0, "stage %d: the server ended a connection: %v", index, f.deaths[:deaths])
		pool_close(pool)
		e2e_stop(f)

		if !fresh {
			return
		}

		session := tls.session_cache_lookup(cache, "synthetic.invalid", time.now())
		used_len = copy(used, session.ticket[:session.ticket_len])
	}
}
