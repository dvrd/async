package http3

// A listener's request pool (Live_Config.request_pool, plan 148): its
// requests allocate nothing once warm, and a request that finds the pool
// empty is refused unprocessed while the connection goes on. One worker
// steps the listener for the whole test (a pool is taken from on one
// thread); the test's thread drives the client's transport by hand.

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

// A fixed request pool of count blocks of the default configuration's
// stride, and a page pool of as many slot pages, over heap storage of their
// own.
Pool_Test_Blocks :: struct {
	pool:    budget.Block_Pool,
	pages:   budget.Block_Pool,
	region:  []u8,
	regions: []u8,
}

pool_test_blocks :: proc(count: int) -> ^Pool_Test_Blocks {
	stride := request_block_bytes(listener_config_default())
	blocks := new(Pool_Test_Blocks, runtime.heap_allocator())
	region, failed := mem.alloc_bytes(count * stride, budget.BLOCK_ALIGNMENT, runtime.heap_allocator())
	assert(failed == nil)
	pages, pages_failed := mem.alloc_bytes(count * SLOT_PAGE_BYTES, budget.BLOCK_ALIGNMENT, runtime.heap_allocator())
	assert(pages_failed == nil)
	blocks.region, blocks.regions = region, pages
	assert(budget.block_pool_init_fixed(&blocks.pool, region, stride, count, nil) == .None)
	assert(budget.block_pool_init_fixed(&blocks.pages, pages, SLOT_PAGE_BYTES, count, nil) == .None)
	return blocks
}

pool_test_blocks_free :: proc(blocks: ^Pool_Test_Blocks) {
	budget.block_pool_destroy(&blocks.pool)
	budget.block_pool_destroy(&blocks.pages)
	// The pools poisoned the blocks given back; the memory outlives them.
	sanitizer.address_unpoison(blocks.region)
	sanitizer.address_unpoison(blocks.regions)
	_ = mem.free_bytes(blocks.region, runtime.heap_allocator())
	_ = mem.free_bytes(blocks.regions, runtime.heap_allocator())
	free(blocks, runtime.heap_allocator())
}

// The server of a pool test: its listener on the default configuration with
// the abuse handlers and the request pool blocks, listening.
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
	port, ok := listener_listen(&server.listener)
	assert(ok)
	return port
}

// Keeps window GET requests in flight on c, the next written as one is
// answered whole, until count are answered or wait is out; ids go on from
// next. Once warm are answered, counter (when set) counts, the window still
// full. The requests answered.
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

// Counts the allocations made through it while active, and keeps the first
// sites, for a failure to name them.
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

// Requests served back to back with as many in flight as the connection
// allows (REQUEST_STREAMS) take their storage from the pool and give it
// back: once the connection is warm (its slot pages taken for every stream
// it may hold, from the page pool), the listener allocates nothing for them.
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
	testing.expectf(t, setup.error == .None && setup.status == 200, "setup request: %v %d", setup.error, setup.status)
	c := abuse_client(pool)
	assert(c != nil)
	assert(net.set_blocking(c.socket, false) == nil)

	// Counted from the 300th answer on, the window full throughout.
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
}

// A request that finds the pool empty is refused unprocessed: reset with
// H3_REQUEST_REJECTED (plan 148, 4.4), without its handler, while the
// requests that hold the pool's blocks and the connection go on. Once a
// block is back, the next request is served.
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
	testing.expectf(t, setup.error == .None && setup.status == 200, "setup request: %v %d", setup.error, setup.status)
	c := abuse_client(pool)
	assert(c != nil)
	assert(net.set_blocking(c.socket, false) == nil)
	sync.atomic_store(&server.calls, 0)

	// Three requests hold the three blocks; the next two find none.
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

	// A held request is cancelled: once its block is back, it serves the
	// next request.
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

// Drives c until done(server) holds, or 5 s pass.
pool_test_until :: proc(c: ^Client, done: proc(s: ^Abuse_Server) -> bool, server: ^Abuse_Server) {
	until := time.tick_add(time.tick_now(), 5 * time.Second)
	for !done(server) && time.tick_diff(time.tick_now(), until) > 0 {
		abuse_drive(c, false)
		thread.yield()
	}
}
