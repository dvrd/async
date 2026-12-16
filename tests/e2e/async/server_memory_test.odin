package async_e2e

// A Server's memory plan, begun for real (plan 148): its pools reserved and
// prefaulted at server_begin, read back through server_memory, and its
// HTTP/1.1 connections held back, never refused, while the request pool is
// empty.

import "base:runtime"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import async "shared:async"

// The least plan of a one-worker server whose arenas hold one block: a few
// request blocks, so a handful of connections empties them.
@(test)
server_memory_holds_connections_back_while_its_pool_is_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	request_bytes := async.REQUEST_BLOCK_BYTES
	// Small sessions, so the least plan is the request pools'.
	sessions := async.WS_Session_Config{max_frame_bytes = 1024, max_message_bytes = 1024, max_output_bytes = 1024, max_output_messages = 4}
	limit := async.server_memory_required({
		workers = 1,
		request_bytes = request_bytes,
		h3_block_bytes = async.h3_request_block_bytes({}),
		protocols = {.HTTP1},
		ws_session = async.ws_session_slot_bytes(sessions),
	})
	config := async.Server_Config {
		protocols        = {.HTTP1},
		memory_limit     = limit,
		request_bytes    = request_bytes,
		websocket_limits = sessions,
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}

	memory := async.server_memory(&app.server)
	blocks := memory.pools[async.SERVER_POOL_REQUEST_BLOCK]
	large := memory.pools[async.SERVER_POOL_REQUEST_LARGE]
	testing.expect_value(t, memory.limit_bytes, limit)
	testing.expect(t, memory.reserved_bytes > 0, "the pools reserved")
	testing.expect_value(t, memory.prefaulted_bytes, memory.reserved_bytes)
	testing.expect(t, memory.reserved_bytes < limit, "the pools alone, not the limit")
	testing.expect(t, memory.used_bytes >= memory.prefaulted_bytes, "the gauge counts the region")
	testing.expect_value(t, blocks.name, "request.block")
	testing.expect(t, blocks.count >= 4, "two blocks for the worker and two for the overflow")
	testing.expect_value(t, blocks.used, 0)
	testing.expect(t, large.count >= 2, "a large slot each")
	testing.expect_value(t, large.stride, request_bytes)

	// Each holder sent part of a head: it holds its head block and its
	// arena's first block until it ends.
	holders: [dynamic]net.TCP_Socket
	holders.allocator = runtime.heap_allocator()
	defer delete(holders)
	for _ in 0 ..< blocks.count / 2 {
		holder := sm_dial(app.port)
		sm_send(holder, "GET /a HTTP/1.1\r\nHost: a\r\n")
		append(&holders, holder)
	}
	testing.expect(t, sm_used_reaches(app, 2 * len(holders)), "every holder took its blocks")

	// The pool has fewer than two blocks: a whole request waits unread.
	starved := sm_dial(app.port)
	defer net.close(starved)
	sm_send(starved, "GET /b HTTP/1.1\r\nHost: a\r\n\r\n")
	assert(net.set_option(starved, .Receive_Timeout, 300 * time.Millisecond) == .None)
	buffer: [512]u8
	n, quiet := net.recv_tcp(starved, buffer[:])
	testing.expectf(t, n == 0 && quiet != nil, "no answer while the pool is empty: %d bytes", n)

	// A holder leaves: its blocks wake the waiting connection, which serves
	// its request.
	net.close(holders[0])
	assert(net.set_option(starved, .Receive_Timeout, 10 * time.Second) == .None)
	n, _ = net.recv_tcp(starved, buffer[:])
	testing.expectf(
		t,
		strings.has_prefix(string(buffer[:n]), "HTTP/1.1 "),
		"answered once blocks came back: %q",
		string(buffer[:n]),
	)
	for holder in holders[1:] do net.close(holder)
	us_stop(t, app)
	us_end(t, app)
}

// An explicit memory_limit past what the machine allows is refused at
// server_begin: it would be reserved and prefaulted only to be killed.
@(test)
server_memory_refuses_a_limit_past_the_machine :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.r = &r
	app.config = {endpoint = {net.IP4_Loopback, 0}, protocols = {.HTTP1}, memory_limit = max(i64) / 2}
	app.task = {
		data = app,
		resume = us_resume,
		on_done = proc(data: rawptr) {
			sync.post(&(cast(^US_App)data).done)
		},
	}
	assert(async.spawn(&r, &app.task) == nil)
	testing.expect(t, sync.sema_wait_with_timeout(&app.ready, 5 * time.Second), "begin answered")
	testing.expect_value(t, app.begin_error, async.Error(async.General_Error.Invalid_Config))
	testing.expect(t, sync.sema_wait_with_timeout(&app.done, 5 * time.Second), "the task ended")
	end_runtime(t, &r)
}

sm_dial :: proc(port: int) -> net.TCP_Socket {
	socket, error := net.dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	return socket
}

sm_send :: proc(socket: net.TCP_Socket, text: string) {
	sent, error := net.send_tcp(socket, transmute([]u8)text)
	assert(error == nil && sent == len(text))
}

// Waits, as a hang guard, until the request pool's used blocks reach want.
sm_used_reaches :: proc(app: ^US_App, want: int) -> bool {
	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		memory := async.server_memory(&app.server)
		if memory.pools[async.SERVER_POOL_REQUEST_BLOCK].used == want {
			return true
		}
		time.sleep(5 * time.Millisecond)
	}

	return false
}
