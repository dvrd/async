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

pool_test_blocks :: proc(count: int) -> ^Pool_Test_Blocks {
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
	connection_bytes := (size_of(Live) + budget.BLOCK_ALIGNMENT - 1) &~ (budget.BLOCK_ALIGNMENT - 1)
	connections, connections_failed := mem.alloc_bytes(
		POOL_TEST_CONNECTIONS * connection_bytes,
		budget.BLOCK_ALIGNMENT,
		runtime.heap_allocator(),
	)
	assert(connections_failed == nil)
	blocks.connection_region = connections
	connections_made := budget.block_pool_init_fixed(
		&blocks.connections,
		connections,
		connection_bytes,
		POOL_TEST_CONNECTIONS,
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

pool_test_listen :: proc(t: ^testing.T, server: ^Abuse_Server, store: ^tls.Certificate, blocks: ^Pool_Test_Blocks) -> int {
	server.listener.config = listener_config_default()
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
	served := pool_test_window(c, &next, REQUEST_STREAMS, 1000, 30 * time.Second, 300, counter)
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
	until := time.tick_add(time.tick_now(), 5 * time.Second)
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
	until = time.tick_add(time.tick_now(), 5 * time.Second)
	for budget.block_pool_out(&blocks.pool) > 2 && time.tick_diff(time.tick_now(), until) > 0 {
		abuse_drive(c, false)
		thread.yield()
	}
	testing.expect_value(t, budget.block_pool_out(&blocks.pool), 2)
	next := u64(24)
	served := pool_test_window(c, &next, 1, 1, 5 * time.Second)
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
	until := time.tick_add(time.tick_now(), 5 * time.Second)
	for !done(server) && time.tick_diff(time.tick_now(), until) > 0 {
		abuse_drive(c, false)
		thread.yield()
	}
}
