#+build darwin
package async

import "base:intrinsics"
import "core:sync"
import "core:net"
import "core:sys/posix"
import "core:testing"
import "core:time"

foreign import heap_count_system "system:System"

Heap_Count_Logger :: #type proc "c" (kind: u32, a, b, c, result: uintptr, skip: u32)

@(default_calling_convention = "c")
foreign heap_count_system {
	malloc_logger: Heap_Count_Logger
}

HEAP_COUNT_ALLOCATE :: 2

heap_count_mutex: sync.Mutex
heap_count_thread: posix.pthread_t
heap_count_allocations: int

heap_count_logger :: proc "c" (kind: u32, a, b, c, result: uintptr, skip: u32) {
	if kind & HEAP_COUNT_ALLOCATE == 0 do return
	if !posix.pthread_equal(posix.pthread_self(), heap_count_thread) do return
	intrinsics.atomic_add(&heap_count_allocations, 1)
}

heap_count_begin :: proc(thread: posix.pthread_t) {
	sync.mutex_lock(&heap_count_mutex)
	heap_count_thread = thread
	intrinsics.atomic_store(&heap_count_allocations, 0)
	intrinsics.atomic_store(&malloc_logger, heap_count_logger)
}

heap_count_end :: proc() -> int {
	intrinsics.atomic_store(&malloc_logger, nil)
	count := intrinsics.atomic_load(&heap_count_allocations)
	sync.mutex_unlock(&heap_count_mutex)
	return count
}

@(test)
heap_count_h1_over_tls_keep_alive_allocates_nothing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)

	for body_bytes in ([]int{16, 40 * 1024}) {
		r: Runtime
		if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
			return
		}
		testing.expect(t, start(&r) == nil)
		body := make([]u8, body_bytes)
		defer delete(body)
		run := new(Pool_Server)
		defer free(run)
		run.body = body
		run.config = {
			tls       = Accept_TLS_Config{certificates = {credentials.store}},
			protocols = {.HTTP1},
		}
		if !pool_server_start(t, &r, run) {
			return
		}

		client: Pool_Client
		if pool_client_open(t, &client, run.port, &credentials.roots) {
			testing.expect(t, pool_client_get(&client, 50, body_bytes), "the warm-up")
			heap_count_begin(run.worker)
			served := pool_client_get(&client, 200, body_bytes)
			allocations := heap_count_end()
			testing.expect(t, served, "200 requests served")
			want := 0 if body_bytes <= H1_OUT_START_BYTES else 2 * 200
			testing.expectf(t, allocations == want, "%d heap allocations on the worker for 200 requests of %d octets", allocations, body_bytes)
			pool_client_close(&client)
		}
		pool_server_stop(t, &r, run)
	}
}

@(test)
heap_count_h1_long_heads_and_chunked_bodies_allocate_nothing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	long := pool_long_request()
	defer delete(long)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {protocols = {.HTTP1}}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	socket, ok := pool_plain_dial(t, run.port)
	if !ok {
		return
	}
	defer net.close(socket)
	split := pool_long_head_bytes(long)
	testing.expect_value(t, pool_plain_exchange(socket, long, 50, split), 200)
	heap_count_begin(run.worker)
	status := pool_plain_exchange(socket, long, 200, split)
	allocations := heap_count_end()
	testing.expect_value(t, status, 200)
	testing.expectf(t, allocations == 0, "%d heap allocations on the worker for 200 requests", allocations)
	buffers := server_memory(&run.s).pools[SERVER_POOL_H1_BUFFER]
	testing.expectf(t, buffers.peak >= 2, "the head and the staging held at once: peak %d", buffers.peak)
	for _ in 0 ..< 200 {
		if server_memory(&run.s).pools[SERVER_POOL_H1_BUFFER].used == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_H1_BUFFER].used, 0)
}

@(test)
heap_count_h1_fresh_connections_allocate_nothing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {protocols = {.HTTP1}}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	request := "GET /a HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
	serve :: proc(t: ^testing.T, port: int, request: string, count: int) -> bool {
		for _ in 0 ..< count {
			socket, ok := pool_plain_dial(t, port)
			if !ok {
				return false
			}
			status := pool_plain_exchange(socket, request, 1)
			net.close(socket)
			if status != 200 {
				return false
			}
		}
		return true
	}
	testing.expect(t, serve(t, run.port, request, 20), "the warm-up")
	for _ in 0 ..< 200 {
		if server_memory(&run.s).pools[SERVER_POOL_CONNECTION].used == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	heap_count_begin(run.worker)
	served := serve(t, run.port, request, 100)
	for _ in 0 ..< 200 {
		if server_memory(&run.s).pools[SERVER_POOL_CONNECTION].used == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	allocations := heap_count_end()
	testing.expect(t, served, "100 connections served")
	testing.expectf(t, allocations == 0, "%d heap allocations on the worker for 100 connections", allocations)
}

@(test)
heap_count_ws_echo_allocates_nothing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.ws = true
	run.config = {protocols = {.HTTP1}}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	socket, ok := pool_plain_dial(t, run.port)
	if !ok {
		return
	}
	defer net.close(socket)
	if !testing.expect_value(t, pool_ws_upgrade(socket), 101) {
		return
	}
	payloads := [3]string{"hello", "a longer message of some sixty octets, echoed back as it came", "x"}
	for i in 0 ..< 30 {
		testing.expect(t, pool_ws_echo(socket, payloads[i % 3]), "the warm-up")
	}
	heap_count_begin(run.worker)
	echoed := true
	for i in 0 ..< 300 {
		echoed = echoed && pool_ws_echo(socket, payloads[i % 3])
	}
	allocations := heap_count_end()
	testing.expect(t, echoed, "300 messages echoed")
	testing.expectf(t, allocations == 0, "%d heap allocations on the worker for 300 messages", allocations)
}
