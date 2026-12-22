#+build darwin
package async

import "base:intrinsics"
import "core:fmt"
import "core:log"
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
HEAP_COUNT_TIME_LIMIT :: 120 * time.Second
HEAP_COUNT_IDLE_TIMEOUT :: time.Hour

#assert(HEAP_COUNT_IDLE_TIMEOUT > HEAP_COUNT_TIME_LIMIT)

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
	when .Address in ODIN_SANITIZER_FLAGS {
		log.info("skipped: the address sanitizer replaces malloc, so malloc_logger sees nothing")
		return
	}

	testing.set_fail_timeout(t, HEAP_COUNT_TIME_LIMIT)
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
			http1     = {idle_timeout = HEAP_COUNT_IDLE_TIMEOUT},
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
	testing.set_fail_timeout(t, HEAP_COUNT_TIME_LIMIT)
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
	run.config = {protocols = {.HTTP1}, http1 = {idle_timeout = HEAP_COUNT_IDLE_TIMEOUT}}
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
	testing.set_fail_timeout(t, HEAP_COUNT_TIME_LIMIT)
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
	testing.set_fail_timeout(t, HEAP_COUNT_TIME_LIMIT)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.ws = true
	run.ws_config = {idle_timeout = HEAP_COUNT_IDLE_TIMEOUT, ping_interval = WS_PING_OFF}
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

HEAP_COUNT_H2C_PREFACE ::
	"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
	"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff" +
	"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00"

HEAP_COUNT_H2C_STATUS_200 :: 0x88

Heap_Count_H2c :: struct {
	socket:   net.TCP_Socket,
	next:     u32,
	buffer:   [dynamic]u8,
	answered: time.Tick,
}

heap_count_h2c_open :: proc(t: ^testing.T, c: ^Heap_Count_H2c, port: int) -> bool {
	socket, ok := pool_plain_dial(t, port)
	if !ok {
		return false
	}
	c.socket = socket
	c.next = 1
	c.answered = time.tick_now()
	_, error := net.send_tcp(socket, transmute([]u8)string(HEAP_COUNT_H2C_PREFACE))
	return testing.expectf(t, error == nil, "the preface was not sent: %v", error)
}

heap_count_h2c_close :: proc(c: ^Heap_Count_H2c) {
	net.close(c.socket)
	delete(c.buffer)
}

heap_count_h2c_u32 :: proc(b: []u8) -> u32 {
	return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
}

heap_count_h2c_ending :: proc(type: u8, stream: u32, payload: []u8) -> string {
	switch {
	case type == 3 && len(payload) == 4:
		return fmt.tprintf("RST_STREAM on stream %d with error code %d", stream, heap_count_h2c_u32(payload))
	case type == 7 && len(payload) >= 8:
		last := heap_count_h2c_u32(payload[:4]) & 0x7fffffff
		return fmt.tprintf("GOAWAY with last stream %d, error code %d and debug data %q", last, heap_count_h2c_u32(payload[4:8]), string(payload[8:]))
	}
	return fmt.tprintf("a frame of type %d on stream %d with the payload %x", type, stream, payload)
}

heap_count_h2c_requests :: proc(t: ^testing.T, c: ^Heap_Count_H2c, count, batch: int, block: []u8) -> bool {
	frames: [dynamic]u8
	defer delete(frames)
	done := 0
	for done < count {
		clear(&frames)
		sent := min(batch, count - done)
		first := c.next
		for _ in 0 ..< sent {
			length := len(block)
			id := c.next
			c.next += 2
			append(&frames, u8(length >> 16), u8(length >> 8), u8(length), 1, 5)
			append(&frames, u8(id >> 24), u8(id >> 16), u8(id >> 8), u8(id))
			append(&frames, ..block)
		}
		last := c.next - 2
		quiet := time.tick_since(c.answered)
		if _, error := net.send_tcp(c.socket, frames[:]); error != nil {
			return testing.expectf(t, false, "streams %d to %d were not sent after %v of quiet: %v", first, last, quiet, error)
		}
		asked := time.tick_now()
		ended := 0
		for ended < sent {
			chunk: [16384]u8
			reading := time.tick_now()
			n, error := net.recv_tcp(c.socket, chunk[:])
			if error != nil || n <= 0 {
				return testing.expectf(
					t,
					false,
					"a read ended after %v with %d octets and %v: %d of streams %d to %d were answered %v after they were sent; the connection had been quiet for %v before them",
					time.tick_since(reading),
					n,
					error,
					ended,
					first,
					last,
					time.tick_since(asked),
					quiet,
				)
			}
			append(&c.buffer, ..chunk[:n])
			at := 0
			for at + 9 <= len(c.buffer) {
				b := c.buffer[at:]
				length := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
				if at + 9 + length > len(c.buffer) {
					break
				}
				stream := heap_count_h2c_u32(b[5:9])
				payload := b[9:9 + length]
				switch b[3] {
				case 0, 1:
					if b[3] == 1 && (length == 0 || payload[0] != HEAP_COUNT_H2C_STATUS_200) {
						return testing.expectf(t, false, "stream %d was answered with the header block %x, not with status 200", stream, payload)
					}
					if b[4] & 1 != 0 {
						ended += 1
					}
				case 3, 7:
					return testing.expectf(
						t,
						false,
						"%s: %d of streams %d to %d were answered %v after they were sent; the connection had been quiet for %v before them",
						heap_count_h2c_ending(b[3], stream, payload),
						ended,
						first,
						last,
						time.tick_since(asked),
						quiet,
					)
				case 4:
					if b[4] & 1 == 0 {
						ack := "\x00\x00\x00\x04\x01\x00\x00\x00\x00"
						if _, failed := net.send_tcp(c.socket, transmute([]u8)ack); failed != nil {
							return testing.expectf(t, false, "the SETTINGS acknowledgement was not sent: %v", failed)
						}
					}
				}
				at += 9 + length
			}
			remove_range(&c.buffer, 0, at)
		}
		c.answered = time.tick_now()
		done += sent
	}
	return true
}

heap_count_h2c_serve :: proc(t: ^testing.T, body: []u8) -> (allocations: int, served: bool) {
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = body
	run.config = {protocols = {.HTTP2}, http2 = {idle_timeout = HEAP_COUNT_IDLE_TIMEOUT}}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	c: Heap_Count_H2c
	if !heap_count_h2c_open(t, &c, run.port) {
		return
	}
	defer heap_count_h2c_close(&c)
	block := []u8{0x82, 0x86, 0x84, 0x41, 0x01, 'a', 0x0f, 0x2b, 0x01, 'h'}
	testing.expect(t, heap_count_h2c_requests(t, &c, 256, 16, block), "the warm-up fills the tables")
	heap_count_begin(run.worker)
	served = heap_count_h2c_requests(t, &c, 320, 16, block)
	allocations = heap_count_end()
	return
}

@(test)
heap_count_h2c_requests_allocate_nothing_once_warm :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HEAP_COUNT_TIME_LIMIT)
	allocations, served := heap_count_h2c_serve(t, transmute([]u8)string("hello"))
	testing.expect(t, served, "320 requests served")
	testing.expectf(t, allocations == 0, "%d heap allocations on the worker for 320 requests", allocations)
}

@(test)
heap_count_h2c_16k_answers_allocate_nothing_once_warm :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HEAP_COUNT_TIME_LIMIT)
	body := make([]u8, 16 * 1024)
	defer delete(body)
	allocations, served := heap_count_h2c_serve(t, body)
	testing.expect(t, served, "320 requests of 16 KiB served")
	testing.expectf(t, allocations == 0, "%d heap allocations on the worker for 320 answers of 16 KiB", allocations)
}
