package http3

import "base:sanitizer"
import "base:runtime"
import "core:mem"
import "core:net"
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
	pages:   budget.Block_Pool,
	streams: budget.Block_Pool,
	rings:   budget.Block_Pool,
	extensions: budget.Block_Pool,
	extension_region: []u8,
	connections: budget.Block_Pool,
	connection_region: []u8,
	flights: budget.Block_Pool,
	flight_region: []u8,
	region:  []u8,
	regions: []u8,
	stream_region: []u8,
	ring_region: []u8,
}

POOL_TEST_STREAM_BLOCKS :: 2048
POOL_TEST_STREAM_RINGS :: 64
POOL_TEST_EXTENSIONS :: 4
POOL_TEST_CONNECTIONS :: 4
POOL_TEST_FLIGHTS :: 4

pool_test_blocks :: proc(
	count: int,
	resident := quic.Stream_Resident{},
	live_connections := POOL_TEST_CONNECTIONS,
) -> ^Pool_Test_Blocks {
	stride := request_block_bytes(listener_config_default())
	blocks := new(Pool_Test_Blocks, runtime.heap_allocator())
	region, failed := mem.alloc_bytes(count * stride, budget.BLOCK_ALIGNMENT, runtime.heap_allocator())
	assert(failed == nil)
	pages, pages_failed := mem.alloc_bytes(count * SLOT_PAGE_BYTES, budget.BLOCK_ALIGNMENT, runtime.heap_allocator())
	assert(pages_failed == nil)
	streams, streams_failed := mem.alloc_bytes(
		POOL_TEST_STREAM_BLOCKS * quic.STREAM_STORE_STRIDE,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(streams_failed == nil)
	blocks.region, blocks.regions, blocks.stream_region = region, pages, streams
	assert(budget.block_pool_init_fixed(&blocks.pool, region, stride, count, nil) == .None)
	assert(budget.block_pool_init_fixed(&blocks.pages, pages, SLOT_PAGE_BYTES, count, nil) == .None)
	stream_stride := quic.STREAM_STORE_STRIDE
	stream_count := POOL_TEST_STREAM_BLOCKS
	assert(budget.block_pool_init_fixed(&blocks.streams, streams, stream_stride, stream_count, nil) == .None)
	ring_bytes := quic.stream_ring_bytes(SEND_STREAM_WINDOW, RECEIVE_STREAM_WINDOW)
	rings, rings_failed := mem.alloc_bytes(
		POOL_TEST_STREAM_RINGS * ring_bytes,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(rings_failed == nil)
	blocks.ring_region = rings
	assert(budget.block_pool_init_fixed(&blocks.rings, rings, ring_bytes, POOL_TEST_STREAM_RINGS, nil) == .None)
	extension_bytes := pool_test_extension_bytes()
	extensions, extensions_failed := mem.alloc_bytes(
		POOL_TEST_EXTENSIONS * extension_bytes,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(extensions_failed == nil)
	blocks.extension_region = extensions
	extensions_made := budget.block_pool_init_fixed(
		&blocks.extensions,
		extensions,
		extension_bytes,
		POOL_TEST_EXTENSIONS,
		nil,
	)
	assert(extensions_made == .None)
	connection_bytes := live_slot_bytes(resident)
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

pool_test_extension_bytes :: proc() -> int {
	align := budget.BLOCK_ALIGNMENT

	return (size_of(quic.Stream_Extension) + align - 1) &~ (align - 1)
}

pool_test_blocks_free :: proc(blocks: ^Pool_Test_Blocks) {
	budget.block_pool_destroy(&blocks.pool)
	budget.block_pool_destroy(&blocks.pages)
	budget.block_pool_destroy(&blocks.streams)
	budget.block_pool_destroy(&blocks.rings)
	budget.block_pool_destroy(&blocks.extensions)
	budget.block_pool_destroy(&blocks.connections)
	budget.block_pool_destroy(&blocks.flights)
	sanitizer.address_unpoison(blocks.flight_region)
	_ = mem.free_bytes(blocks.flight_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.connection_region)
	_ = mem.free_bytes(blocks.connection_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.extension_region)
	_ = mem.free_bytes(blocks.extension_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.ring_region)
	_ = mem.free_bytes(blocks.ring_region, runtime.heap_allocator())
	sanitizer.address_unpoison(blocks.region)
	sanitizer.address_unpoison(blocks.regions)
	sanitizer.address_unpoison(blocks.stream_region)
	_ = mem.free_bytes(blocks.region, runtime.heap_allocator())
	_ = mem.free_bytes(blocks.regions, runtime.heap_allocator())
	_ = mem.free_bytes(blocks.stream_region, runtime.heap_allocator())
	free(blocks, runtime.heap_allocator())
}

pool_test_handover :: proc(blocks: ^Pool_Test_Blocks) {
	for pool in ([]^budget.Block_Pool {
		&blocks.pool,
		&blocks.pages,
		&blocks.streams,
		&blocks.rings,
		&blocks.extensions,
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
	shape := Credit_Test_Shape{},
	send_floor := 0,
) -> int {
	server.listener.config = listener_config_default()
	server.listener.config.send_floor_blocks = send_floor
	server.listener.config.resident_window_bytes = shape.window
	server.listener.config.resident_request_streams = shape.requests
	server.listener.config.resident_uni_streams = shape.uni
	server.listener.config.max_request_streams = shape.most_requests
	server.listener.config.endpoint = {net.IP4_Loopback, 0}
	server.listener.config.get_certificate = h3_test_get_certificate
	server.listener.config.get_certificate_user = store
	server.listener.config.on_request = abuse_handler
	server.listener.config.on_request_user = server
	server.listener.config.on_request_release = abuse_release
	server.listener.config.request_pool = &blocks.pool
	server.listener.config.page_pool = &blocks.pages
	server.listener.config.stream_store = {
		pool   = &blocks.streams,
		base   = raw_data(blocks.stream_region),
		blocks = POOL_TEST_STREAM_BLOCKS,
		rings  = &blocks.rings,
		extensions = &blocks.extensions,
		flights = &blocks.flights,
	}
	server.listener.config.connection_pool = &blocks.connections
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
	testing.expect(t, blocks.rings.stats.reused > 0, "the stream rings did not come from the store")
	testing.expect(t, blocks.extensions.stats.reused > 0, "the stream extensions did not come from the store")
	testing.expect_value(t, budget.block_pool_out(&blocks.connections), 1)
}

@(test)
h3_request_refused_when_the_pool_is_empty :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(3)
	defer pool_test_blocks_free(blocks)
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
	setup := abuse_request(pool, port, roots)
	testing.expectf(t, setup.error == .None && setup.status == .OK, "setup request: %v %d", setup.error, setup.status)
	c := abuse_client(pool)
	assert(c != nil)
	assert(net.set_blocking(c.socket, false) == nil)
	sync.atomic_store(&server.calls, 0)

	held := [3]u64{4, 8, 12}
	refused := [2]u64{16, 20}
	for id in held do testing.expect(t, abuse_get(c, id, "/hold"))
	pool_test_until(c, proc(s: ^Abuse_Server) -> bool {
		return sync.atomic_load(&s.calls) == 3
	}, server)
	for id in refused do testing.expect(t, abuse_get(c, id, "/hold"))

	rejected := 0
	until := time.tick_add(time.tick_now(), ABUSE_WAIT)
	for rejected < len(refused) && time.tick_diff(time.tick_now(), until) > 0 {
		abuse_drive(c, false)
		rejected = 0
		for id in refused {
			code, reset := quic.receive_reset_error(&c.transport, id)
			if reset && code == u64(Error_Code.H3_Request_Rejected) do rejected += 1
		}
		thread.yield()
	}

	testing.expect_value(t, rejected, len(refused))
	testing.expect_value(t, sync.atomic_load(&server.calls), 3)
	for id in held {
		_, reset := quic.receive_reset_error(&c.transport, id)
		testing.expectf(t, !reset, "the held request %d was reset", id)
	}

	stopped := quic.stop_sending_with_error(&c.transport, held[0], u64(Error_Code.H3_Request_Cancelled))
	testing.expect_value(t, stopped, quic.Connection_Error.None)
	until = time.tick_add(time.tick_now(), ABUSE_WAIT)
	for budget.block_pool_out(&blocks.pool) > 2 && time.tick_diff(time.tick_now(), until) > 0 {
		abuse_drive(c, false)
		thread.yield()
	}
	testing.expect_value(t, budget.block_pool_out(&blocks.pool), 2)
	next := u64(24)
	served := pool_test_window(c, &next, 1, 1, ABUSE_WAIT)
	testing.expect_value(t, served, 1)
	testing.expect_value(t, c.transport.phase, quic.Connection_Phase.Established)
}

@(test)
h3_a_connection_is_served_from_its_floor_when_no_flight_is_to_be_had :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(3)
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

@(test)
h3_a_connection_without_its_floor_blocks_is_refused_aloud_and_counted :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(3)
	defer pool_test_blocks_free(blocks)
	held := make([][^]u8, POOL_TEST_STREAM_BLOCKS - quic.STREAM_FLOOR_BLOCKS + 1, runtime.heap_allocator())
	defer delete(held, runtime.heap_allocator())
	for &block in held {
		taken, failed := budget.block_take(&blocks.streams)
		assert(failed == nil)
		block = taken
	}
	sync.atomic_store(&blocks.streams.owner, 0)
	defer {
		sync.atomic_store(&blocks.streams.owner, 0)
		budget.block_claim(&blocks.streams)
		for block in held {
			budget.block_give(&blocks.streams, block)
		}
	}
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker, context)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	result := new(Client_Result)
	defer free(result)
	result^ = abuse_request(pool, port, roots, "/", 4 * time.Second)
	reason := string(result.reason[:result.reason_len])
	testing.expectf(t, result.error == .Network && reason == "peer closed", "request: %v %q", result.error, reason)
	testing.expect(t, !result.retried, "the refused connection was dialled again")
	c := abuse_client(pool)

	if testing.expect(t, c != nil, "the pool dropped the refused lane") {
		code, application, closed := quic.peer_close(&c.transport)
		testing.expectf(t, closed && !application && code == 0x02, "close: %v application %v code %d", closed, application, code)
	}

	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect_value(t, server.listener.ln.refused_capacity, u64(1))
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), len(held))
}

pool_test_until :: proc(c: ^Client, done: proc(s: ^Abuse_Server) -> bool, server: ^Abuse_Server) {
	until := time.tick_add(time.tick_now(), ABUSE_WAIT)
	for !done(server) && time.tick_diff(time.tick_now(), until) > 0 {
		abuse_drive(c, false)
		thread.yield()
	}
}

Credit_Test_Shape :: struct {
	window, requests, uni: int,
	most_requests:         int,
}

CREDIT_TEST_HOLDERS :: 4
CREDIT_TEST_STEPS :: 256
CREDIT_TEST_M :: Credit_Test_Shape{15 * 1024, 9, 4, 0}
CREDIT_TEST_M_ALONE :: Credit_Test_Shape{15 * 1024, 9, 4, 9}

Credit_Test_Result :: struct {
	advertised:    u64,
	streams:       u64,
	idle, out:     int,
	lent:          int,
	most:          int,
	discarded:     u64,
	answered:      bool,
	handled:       bool,
	alive:         int,
}

credit_test_resident :: proc(shape: Credit_Test_Shape, send_floor := 0) -> quic.Stream_Resident {
	config := Live_Config {
		resident_window_bytes    = shape.window,
		resident_request_streams = shape.requests,
		resident_uni_streams     = shape.uni,
		send_floor_blocks        = send_floor,
	}

	return live_credit(config).resident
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

credit_test_hold :: proc(server: ^Abuse_Server, clients: []^Client, c: ^Client, shape: Credit_Test_Shape) {
	streams := 16
	window := u64(RECEIVE_CONNECTION_WINDOW)

	if shape.window != 0 {
		streams = shape.requests
		window = u64(shape.window)
	}

	hold := raw.hold_blocks(streams, RECEIVE_STREAM_WINDOW, window)
	hold.each = min(hold.each, POOL_TEST_STREAM_BLOCKS / streams)
	packet: [quic.K_MIN_INITIAL_DATAGRAM]u8

	for !raw.hold_done(hold) {
		n, _ := raw.hold_packet(&c.transport, &hold, packet[:], 1)
		credit_test_send(c, packet[:n])

		if hold.sent % 16 == 0 {
			credit_test_step(server, clients)
		}
	}

	sent := &c.transport.model.spaces[int(quic.Space.Application)]
	last := sent.next_send - 1
	assert(quic.queue_ping(&c.transport) == .None)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		if sent.has_largest_acked && sent.largest_acked > last {
			break
		}

		credit_test_step(server, clients)
		thread.yield()
	}
}

credit_test_run :: proc(t: ^testing.T, shape: Credit_Test_Shape) -> Credit_Test_Result {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(8, credit_test_resident(shape), CREDIT_TEST_HOLDERS + 1)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks, shape)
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

	for c in clients[1:] {
		credit_test_hold(server, clients[:], c, shape)
	}

	for c in server.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead {
			continue
		}

		result.alive += 1
		result.most = max(result.most, p.transport.streams.held[.Recv])
	}

	result.out = budget.block_pool_out(&blocks.streams)
	result.lent = server.listener.credit.lent
	calls := sync.atomic_load(&server.calls)
	id := u64(4)
	posted := abuse_post_head(victim, id)
	body := [?]u8{0x00, 5, 'h', 'e', 'l', 'l', 'o'}
	n, e := quic.write(&victim.transport, id, body[:], true)
	testing.expect(t, posted && e == .None && n == len(body), "the victim could not queue its upload")
	scratch: [512]u8
	after := 0

	for after < CREDIT_TEST_STEPS && !result.answered {
		credit_test_step(server, clients[:])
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

@(test)
h3_resident_connections_keep_the_store_for_a_victim :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	resident := credit_test_resident(CREDIT_TEST_M_ALONE)
	backed := credit_test_run(t, CREDIT_TEST_M_ALONE)
	testing.expect_value(t, backed.advertised, u64(CREDIT_TEST_M.window))
	testing.expect_value(t, backed.streams, u64(CREDIT_TEST_M.requests))
	testing.expect_value(t, backed.alive, CREDIT_TEST_HOLDERS + 1)
	testing.expect_value(t, backed.idle, 0)
	testing.expect_value(t, backed.out, 0)
	testing.expect_value(t, backed.lent, 0)
	testing.expect_value(t, backed.most, CREDIT_TEST_M.requests - 1)
	testing.expect(t, backed.most <= resident.blocks, "a holder held more than its resident part")
	testing.expect(t, backed.handled, "the victim's request was not dispatched")
	testing.expect(t, backed.answered, "the victim got no response")
}

@(test)
h3_connections_without_a_resident_part_take_the_store_from_a_victim :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	today := credit_test_run(t, {})
	testing.expect_value(t, today.advertised, u64(RECEIVE_CONNECTION_WINDOW))
	testing.expect_value(t, today.streams, u64(REQUEST_STREAMS))
	testing.expect_value(t, today.lent, 0)
	testing.expect_value(t, today.alive, CREDIT_TEST_HOLDERS + 1)
	testing.expect_value(t, today.idle, (CREDIT_TEST_HOLDERS + 1) * quic.STREAM_FLOOR_BLOCKS)
	testing.expect_value(t, today.out, POOL_TEST_STREAM_BLOCKS)
	testing.expect_value(t, today.most, POOL_TEST_STREAM_BLOCKS / quic.STREAM_STORE_SHARE)
	testing.expect(t, today.handled, "the victim's request was not dispatched")
	testing.expect(t, !today.answered, "the victim was answered from an empty store")
}

@(test)
h3_requests_that_arrive_together_are_handled_or_refused_with_the_store_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	HANDLED :: 4
	ASKED :: 8
	#assert(ASKED > quic.STREAM_FLOOR_BLOCKS)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(HANDLED)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker, context)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	defer free(pool)
	defer pool_close(pool)
	setup := abuse_request(pool, port, roots)
	testing.expectf(t, setup.error == .None && setup.status == .OK, "setup: %v %d", setup.error, setup.status)
	clients := [1]^Client{abuse_client(pool)}
	victim := clients[0]
	assert(victim != nil)
	assert(net.set_blocking(victim.socket, false) == nil)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	pool_test_handover(blocks)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, clients[:])
	}

	held := make([dynamic][^]u8, runtime.heap_allocator())
	defer delete(held)

	for {
		block, failed := budget.block_take(&blocks.streams)

		if failed != nil {
			break
		}

		append(&held, block)
	}

	calls := server.calls
	rejected, answered := 0, 0

	for request in 0 ..< ASKED {
		testing.expect(t, abuse_get(victim, 4 + 4 * u64(request), "/"))
	}

	for began := time.tick_now(); time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, clients[:])
		rejected = 0

		for request in 0 ..< ASKED {
			code, reset := quic.receive_reset_error(&victim.transport, 4 + 4 * u64(request))
			rejected += int(reset && code == u64(Error_Code.H3_Request_Rejected))
		}

		if rejected == ASKED - HANDLED && server.calls - calls == HANDLED {
			break
		}

		thread.yield()
	}

	testing.expect_value(t, server.calls - calls, HANDLED)
	testing.expect_value(t, rejected, ASKED - HANDLED)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), POOL_TEST_STREAM_BLOCKS)

	for block in held {
		budget.block_give(&blocks.streams, block)
	}

	for began := time.tick_now(); answered < HANDLED && time.tick_since(began) < ABUSE_WAIT; {
		credit_test_step(server, clients[:])

		for request in 0 ..< ASKED {
			octets: [512]u8
			_, fin, error := quic.read(&victim.transport, 4 + 4 * u64(request), octets[:])
			answered += int(fin && error == .None)
		}

		thread.yield()
	}

	testing.expect_value(t, answered, HANDLED)
}

CREDIT_TEST_OPEN :: 20
CREDIT_TEST_ALLOWED :: 41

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
h3_request_streams_are_lent_and_counted_by_the_listener :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	resident := credit_test_resident(CREDIT_TEST_M)
	blocks := pool_test_blocks(2 * CREDIT_TEST_OPEN, resident, 2)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks, CREDIT_TEST_M)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	pool := new(Pool)
	worker := thread.create_and_start_with_poly_data(server, abuse_worker, context)
	r := abuse_request(pool, port, roots)
	testing.expectf(t, r.error == .None && r.status == .OK, "setup: %v %d", r.error, r.status)
	clients := [1]^Client{abuse_client(pool)}
	assert(clients[0] != nil)
	assert(net.set_blocking(clients[0].socket, false) == nil)
	sync.atomic_store(&server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	pool_test_handover(blocks)

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, clients[:])
	}

	credit := &server.listener.credit
	peer := credit_test_peer(server)
	assert(peer != nil)
	testing.expect_value(t, credit^, quic.Credit_Stats{})
	testing.expect_value(t, peer.transport.recv_streams[0], u64(CREDIT_TEST_M.requests) + 1)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), 0)

	opened := credit_test_open(server, clients[:], 1, 1 + CREDIT_TEST_OPEN)
	testing.expect_value(t, opened, 1 + CREDIT_TEST_OPEN)
	lent := 2 * (CREDIT_TEST_ALLOWED - CREDIT_TEST_M.requests)
	records := CREDIT_TEST_ALLOWED + CREDIT_TEST_M.uni + SERVER_UNI_STREAMS
	groups := (records + quic.POOL_RING_RECORDS - 1) / quic.POOL_RING_RECORDS - resident.ring_groups
	testing.expect_value(t, peer.transport.recv_streams[0], u64(1 + CREDIT_TEST_ALLOWED))
	testing.expect_value(t, u64(clients[0].transport.peer_bidi_streams), u64(1 + CREDIT_TEST_ALLOWED))
	testing.expect_value(t, credit^, quic.Credit_Stats{refused = 0, lent = lent})
	testing.expect_value(t, peer.transport.streams.lent, lent)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), lent)
	testing.expect_value(t, budget.block_pool_out(&blocks.rings), groups)
	testing.expect_value(t, budget.block_pool_out(&blocks.extensions), 1)

	rings: [POOL_TEST_STREAM_RINGS][^]u8
	taken := 0

	for {
		ring, failed := budget.block_take(&blocks.rings)

		if failed != nil {
			break
		}

		rings[taken] = ring
		taken += 1
	}

	testing.expect_value(t, taken, POOL_TEST_STREAM_RINGS - groups)
	opened = credit_test_open(server, clients[:], opened, opened + 2)
	testing.expect_value(t, opened, 3 + CREDIT_TEST_OPEN)
	testing.expect(t, credit.refused > 0, "a lease with no ring group to be had was not counted")
	testing.expect_value(t, credit.lent, lent)
	testing.expect_value(t, peer.transport.recv_streams[0], u64(1 + CREDIT_TEST_ALLOWED))
	testing.expect(t, !peer.dead && quic.established(&peer.transport), "a refused lease closed the connection")

	for ring in rings[:taken] {
		budget.block_give(&blocks.rings, ring)
	}

	pool_close(pool)
	free(pool)
	closed := time.tick_now()

	for budget.block_pool_out(&blocks.connections) > 0 && time.tick_since(closed) < 60 * time.Second {
		listener_step(&server.listener)
		thread.yield()
	}

	testing.expect_value(t, budget.block_pool_out(&blocks.connections), 0)
	testing.expect_value(t, credit.lent, 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.rings), 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.extensions), 0)
}

CLOSING_TEST_ACK_DELAY :: 16_383 * 1000
CLOSING_TEST_CONTROL :: 2

closing_test_out :: proc(blocks: ^Pool_Test_Blocks) -> [4]int {
	return {
		budget.block_pool_out(&blocks.streams),
		budget.block_pool_out(&blocks.rings),
		budget.block_pool_out(&blocks.extensions),
		budget.block_pool_out(&blocks.flights),
	}
}

closing_test_run :: proc(t: ^testing.T, ours: bool) {
	testing.set_fail_timeout(t, 120 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(2 * CREDIT_TEST_OPEN, credit_test_resident(CREDIT_TEST_M), 2)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks, CREDIT_TEST_M)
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
	testing.expect(t, abuse_get(c, u64(opened) << 2, "/200k"))

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(server, {c})
	}

	peer := credit_test_peer(server)
	assert(peer != nil)
	held := closing_test_out(blocks)
	testing.expectf(t, held[0] > 0 && held[1] > 0 && held[2] > 0, "the connection holds %v", held)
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
		credit_test_step(server, {c})
	}

	testing.expect(t, live_closing(peer), "the connection is not closing")
	listener_step(&server.listener)
	left := peer.transport.draining_until - transport_now_us()
	testing.expectf(t, left > 40 * 1000 * 1000, "the closing period ends in %d us", left)
	testing.expect_value(t, budget.block_pool_out(&blocks.connections), 1)
	testing.expect_value(t, closing_test_out(blocks), [4]int{})
	testing.expect_value(t, server.listener.credit.lent, 0)
	arrived := peer.bytes_in
	credit_test_send(c, late[:late_n])

	for began := time.tick_now(); peer.bytes_in == arrived && time.tick_since(began) < ABUSE_WAIT; {
		listener_step(&server.listener)
	}

	testing.expect(t, live_closing(peer), "a late datagram ended the closing period")
	testing.expect_value(t, peer.transport.closing_received, int(ours))
	testing.expect(t, !peer.transport.closing_due, "the close owed for a late datagram was not sent")
	testing.expect_value(t, closing_test_out(blocks), [4]int{})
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
	pool:   ^Pool,
	result: Client_Result,
	done:   bool,
}

pool_test_newcomer :: proc(n: ^Pool_Test_Newcomer) {
	n.result = abuse_request(n.pool, n.port, n.roots, "/", POOL_TEST_NEWCOMER_WAIT)
	sync.atomic_store(&n.done, true)
}

@(test)
h3_a_connection_adopted_without_a_block_to_send_from_waits_for_one :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	blocks := pool_test_blocks(8)
	defer pool_test_blocks_free(blocks)
	server := new(Abuse_Server)
	defer free(server)
	port := pool_test_listen(t, server, store, blocks)
	defer listener_close(&server.listener)
	roots := abuse_roots()
	defer abuse_roots_free(roots)
	held := make([][^]u8, POOL_TEST_STREAM_BLOCKS)
	defer delete(held)
	taken := 0

	for budget.block_pool_out(&blocks.streams) < POOL_TEST_STREAM_BLOCKS - quic.STREAM_FLOOR_BLOCKS {
		block, failed := budget.block_take(&blocks.streams)
		assert(failed == nil)
		held[taken] = block
		taken += 1
	}

	newcomer := new(Pool_Test_Newcomer)
	defer free(newcomer)
	newcomer^ = {port = port, roots = roots, pool = new(Pool)}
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

	for block in held[:taken] {
		budget.block_give(&blocks.streams, block)
	}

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

	for budget.block_pool_out(&blocks.connections) > 0 && time.tick_since(closed) < 60 * time.Second {
		listener_step(&server.listener)
		thread.yield()
	}

	testing.expect_value(t, budget.block_pool_out(&blocks.connections), 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.streams), 0)
	testing.expect_value(t, budget.block_pool_out(&blocks.rings), 0)
}

FLOOR_TEST_HOLDERS :: quic.STREAM_STORE_SHARE + 1
FLOOR_TEST_PEERS :: FLOOR_TEST_HOLDERS + 1
FLOOR_TEST_STREAMS :: 3
FLOOR_TEST_REQUESTS :: 32
FLOOR_TEST_WAIT :: POOL_TEST_NEWCOMER_WAIT
FLOOR_TEST_STREAM :: 4

Floor_Test :: struct {
	floor:    int,
	backed:   bool,
	store:    ^tls.Certificate,
	blocks:   ^Pool_Test_Blocks,
	server:   ^Abuse_Server,
	roots:    ^tls.Cert_Pool,
	pools:    [FLOOR_TEST_PEERS]^Pool,
	clients:  [FLOOR_TEST_PEERS]^Client,
	driven:   [2]^Client,
	driven_n: int,
	asked:    int,
	answered: bool,
	newcomer: Pool_Test_Newcomer,
	arriving: ^thread.Thread,
}

floor_test_open :: proc(t: ^testing.T, shape: Credit_Test_Shape, floor: int) -> ^Floor_Test {
	x := new(Floor_Test)
	x.floor = floor
	x.backed = shape.window != 0
	x.store = retry_test_store(t)
	x.blocks = pool_test_blocks(FLOOR_TEST_REQUESTS, credit_test_resident(shape, floor), FLOOR_TEST_PEERS + 1)
	x.server = new(Abuse_Server)
	x.newcomer.port = pool_test_listen(t, x.server, x.store, x.blocks, shape, floor)
	x.roots = abuse_roots()
	x.newcomer.roots = x.roots
	worker := thread.create_and_start_with_poly_data(x.server, abuse_worker, context)

	for &pool, index in x.pools {
		pool = new(Pool)
		r := abuse_request(pool, x.newcomer.port, x.roots)
		testing.expectf(t, r.error == .None && r.status == .OK, "setup %d: %v %d", index, r.error, r.status)
		x.clients[index] = abuse_client(pool)
		assert(x.clients[index] != nil)
		assert(net.set_blocking(x.clients[index].socket, false) == nil)
	}

	sync.atomic_store(&x.server.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	pool_test_handover(x.blocks)
	x.driven[0] = x.clients[0]
	x.driven_n = 1

	for _ in 0 ..< CREDIT_TEST_STEPS {
		credit_test_step(x.server, x.clients[:])
	}

	return x
}

floor_test_release :: proc(x: ^Floor_Test, from: int) {
	for &pool in x.pools[from:] {
		if pool == nil {
			continue
		}

		pool_close(pool)
		free(pool)
		pool = nil
	}
}

floor_test_arrived :: proc(x: ^Floor_Test) {
	if x.arriving == nil {
		return
	}

	thread.join(x.arriving)
	thread.destroy(x.arriving)
	x.arriving = nil
	c := abuse_client(x.newcomer.pool)

	if c == nil {
		return
	}

	assert(net.set_blocking(c.socket, false) == nil)
	x.driven[x.driven_n] = c
	x.driven_n += 1
}

floor_test_close :: proc(t: ^testing.T, x: ^Floor_Test) {
	floor_test_arrived(x)
	floor_test_release(x, 0)

	if x.newcomer.pool != nil {
		pool_close(x.newcomer.pool)
		free(x.newcomer.pool)
	}

	x.driven_n = 0
	testing.expect(t, floor_test_until(x, floor_test_reaped), "the connections were not reaped")
	testing.expect_value(t, budget.block_pool_out(&x.blocks.connections), 0)
	testing.expect_value(t, budget.block_pool_out(&x.blocks.streams), 0)
	testing.expect_value(t, budget.block_pool_out(&x.blocks.rings), 0)
	testing.expect_value(t, x.server.listener.credit, quic.Credit_Stats{})
	listener_close(&x.server.listener)
	abuse_roots_free(x.roots)
	pool_test_blocks_free(x.blocks)
	tls.certificate_destroy(x.store)
	free(x.server)
	free(x)
}

floor_test_step :: proc(x: ^Floor_Test) {
	scratch: [512]u8
	credit_test_step(x.server, x.driven[:x.driven_n])

	if x.clients[0] == nil || x.pools[0] == nil {
		return
	}

	for !x.answered {
		got, fin, failed := quic.read(&x.clients[0].transport, FLOOR_TEST_STREAM, scratch[:])
		x.answered = fin && failed == .None

		if failed != .None || got == 0 {
			break
		}
	}
}

floor_test_until :: proc(x: ^Floor_Test, reached: proc(x: ^Floor_Test) -> bool) -> bool {
	started := time.tick_now()

	for !reached(x) {
		if time.tick_since(started) > 2 * FLOOR_TEST_WAIT {
			return false
		}

		floor_test_step(x)
		thread.yield()
	}

	return true
}

floor_test_reaped :: proc(x: ^Floor_Test) -> bool {
	return budget.block_pool_out(&x.blocks.connections) == 0
}

floor_test_full :: proc(x: ^Floor_Test) -> bool {
	return budget.block_pool_out(&x.blocks.streams) == POOL_TEST_STREAM_BLOCKS
}

floor_test_asked :: proc(x: ^Floor_Test) -> bool {
	return sync.atomic_load(&x.server.calls) >= x.asked
}

floor_test_served :: proc(x: ^Floor_Test) -> bool {
	return x.answered && (!x.backed || sync.atomic_load(&x.newcomer.done))
}

floor_test_light :: proc(x: ^Floor_Test, skip: ^Live) -> ^Live {
	for c in x.server.listener.peers {
		p := live_of(c)

		if p == nil || !p.adopted || p.dead || p == skip {
			continue
		}

		if p.transport.streams.held[quic.Direction.Send] > x.floor {
			continue
		}

		return p
	}

	return nil
}

floor_test_home :: proc(x: ^Floor_Test) -> bool {
	first := floor_test_light(x, nil)
	second := floor_test_light(x, first)

	for p in ([2]^Live{first, second}) {
		if p != nil && p.transport.streams.send_n != x.floor {
			return false
		}
	}

	return first != nil && (!x.backed || second != nil)
}

floor_test_empty :: proc(t: ^testing.T, x: ^Floor_Test) {
	for c in x.clients[1:] {
		for stream in 1 ..= FLOOR_TEST_STREAMS {
			testing.expect(t, abuse_get(c, u64(stream) << 2, "/big"), "a holder could not queue its request")
		}

		abuse_flush(c)
	}

	testing.expect(t, floor_test_until(x, floor_test_full), "the holders did not empty the store")
	testing.expect_value(t, budget.block_pool_out(&x.blocks.streams), POOL_TEST_STREAM_BLOCKS)
}

floor_test_ask :: proc(t: ^testing.T, x: ^Floor_Test) {
	x.asked = sync.atomic_load(&x.server.calls) + 1
	testing.expect(t, abuse_get(x.clients[0], FLOOR_TEST_STREAM, "/"), "the victim could not queue its request")

	if !x.backed {
		return
	}

	x.asked += 1
	x.newcomer.pool = new(Pool)
	x.arriving = thread.create_and_start_with_poly_data(&x.newcomer, pool_test_newcomer, context)
}

floor_test_said :: proc(t: ^testing.T, x: ^Floor_Test, p: ^Live) {
	for out in ([3]^Out_Stream{&p.control, &p.encoder, &p.decoder}) {
		testing.expectf(t, out.n > 0 && out.sent == out.n, "stream %d: %d of %d octets written", out.id, out.sent, out.n)
	}

	testing.expect_value(t, p.transport.streams.send_n, x.floor)
	testing.expect_value(t, p.transport.streams.held[quic.Direction.Send], 0)
	testing.expect_value(t, p.transport.streams.lent, 0)
}

floor_test_serves :: proc(t: ^testing.T, shape: Credit_Test_Shape, floor: int) {
	x := floor_test_open(t, shape, floor)
	defer floor_test_close(t, x)
	peers := FLOOR_TEST_PEERS + int(x.backed)
	floor_test_empty(t, x)
	victim := floor_test_light(x, nil)

	if !testing.expect(t, victim != nil, "no connection was left without blocks of the store") {
		return
	}

	floor_test_ask(t, x)

	if floor == 0 {
		testing.expect(t, floor_test_until(x, floor_test_asked), "the requests did not reach the handler")

		for _ in 0 ..< CREDIT_TEST_STEPS {
			floor_test_step(x)
		}

		testing.expect(t, !x.answered, "a response left a connection that had no block to send from")
		testing.expect(t, !sync.atomic_load(&x.newcomer.done), "a newcomer was answered without a block to send from")
		testing.expect_value(t, budget.block_pool_out(&x.blocks.streams), POOL_TEST_STREAM_BLOCKS)
		testing.expect_value(t, abuse_held(&x.server.listener), peers)

		if late := floor_test_light(x, victim); x.backed && testing.expect(t, late != nil, "the newcomer is gone") {
			testing.expect_value(t, late.control.sent, 0)
		}

		floor_test_release(x, 1)
		testing.expect(t, floor_test_until(x, floor_test_served), "no response once the store had blocks again")
		floor_test_arrived(x)
		return
	}

	testing.expectf(t, floor_test_until(x, floor_test_served), "floor %d: no response from blocks of its own", floor)
	floor_test_arrived(x)
	testing.expectf(t, floor_test_until(x, floor_test_home), "floor %d: the blocks to send from did not come back", floor)
	testing.expect_value(t, budget.block_pool_out(&x.blocks.streams), POOL_TEST_STREAM_BLOCKS)
	testing.expect_value(t, abuse_held(&x.server.listener), peers)
	floor_test_said(t, x, victim)

	if !x.backed {
		return
	}

	result := &x.newcomer.result
	testing.expectf(t, result.error == .None && result.status == .OK, "the newcomer: %v %d", result.error, result.status)

	if late := floor_test_light(x, victim); testing.expect(t, late != nil, "the newcomer is gone") {
		floor_test_said(t, x, late)
	}
}

@(test)
h3_a_connection_answers_from_its_send_floor_when_the_store_is_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)

	for floor in ([]int{0, 1, 4}) {
		floor_test_serves(t, CREDIT_TEST_M_ALONE, floor)
	}
}

@(test)
h3_a_send_floor_serves_a_connection_that_grants_what_was_always_advertised :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 300 * time.Second)

	for floor in ([]int{0, 1, 4}) {
		floor_test_serves(t, Credit_Test_Shape{}, floor)
	}
}

TICKET_TEST_S :: Credit_Test_Shape{4 * 1024, 1, 4, 1}
TICKET_TEST_WAIT :: 30 * time.Second

Ticket_Test_Stage :: struct {
	shape:    Credit_Test_Shape,
	accepted: bool,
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
		seen.window = credit.window
		seen.streams[0] = p.transport.recv_streams[0] - credit.reaped[0]
		seen.streams[1] = p.transport.recv_streams[1] - credit.reaped[2]
		seen.peers += 1
	}
}

ticket_test_window :: proc(shape: Credit_Test_Shape) -> u64 {
	if shape.window == 0 {
		return RECEIVE_CONNECTION_WINDOW
	}

	return u64(shape.window)
}

ticket_test_streams :: proc(shape: Credit_Test_Shape) -> [2]u64 {
	if shape.window == 0 {
		return {REQUEST_STREAMS, PEER_UNI_STREAMS}
	}

	return {u64(shape.requests), u64(shape.uni)}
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
		{{}, false},
		{CREDIT_TEST_M_ALONE, false},
		{CREDIT_TEST_M_ALONE, true},
		{TICKET_TEST_S, false},
		{CREDIT_TEST_M_ALONE, true},
		{{}, true},
	}

	for stage, index in stages {
		blocks := pool_test_blocks(8, credit_test_resident(stage.shape))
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
		config.resident_window_bytes = stage.shape.window
		config.resident_request_streams = stage.shape.requests
		config.resident_uni_streams = stage.shape.uni
		config.max_request_streams = stage.shape.most_requests
		config.request_pool = &blocks.pool
		config.page_pool = &blocks.pages
		config.stream_store = {
			pool       = &blocks.streams,
			base       = raw_data(blocks.stream_region),
			blocks     = POOL_TEST_STREAM_BLOCKS,
			rings      = &blocks.rings,
			extensions = &blocks.extensions,
			flights    = &blocks.flights,
		}
		config.connection_pool = &blocks.connections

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
		window := ticket_test_window(stage.shape)
		until := time.tick_add(time.tick_now(), TICKET_TEST_WAIT)

		for !ticket_test_fresh(cache, used[:used_len], window) && time.tick_diff(time.tick_now(), until) > 0 {
			e2e_pump(pool)
			time.sleep(time.Millisecond)
		}

		fresh := testing.expectf(
			t,
			ticket_test_fresh(cache, used[:used_len], window),
			"stage %d: no ticket of this listener's limits reached the cache",
			index,
		)
		sync.lock(&f.lock)
		granted := seen^
		early_calls := f.early_calls
		deaths := f.death_count
		sync.unlock(&f.lock)
		testing.expectf(t, granted.peers > 0, "stage %d: the listener saw no connection", index)
		testing.expect_value(t, granted.window, window)
		testing.expect_value(t, granted.streams, ticket_test_streams(stage.shape))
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
