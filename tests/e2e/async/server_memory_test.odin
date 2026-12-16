package async_e2e

// A Server's memory plan, begun for real (plan 148): its pools reserved and
// prefaulted at server_begin, read back through server_memory, and its
// HTTP/1.1 connections held back, never refused, while the request pool is
// empty.

import "base:runtime"
import "core:log"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import tls "shared:async/tls"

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
		ws_session = async.ws_session_slot_bytes(sessions) or_else 0,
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

// One TLS client of the deadlock test: an HTTP/1.1 or HTTP/2 request sent in
// two parts with a pause between, so its connection holds a partial frame
// or head (and with it its record unit) while others wait for theirs.
SMD_Client :: struct {
	port:   int,
	h2:     bool,
	roots:  ^async.Cert_Pool,
	served: bool,
	stage:  int,
	done:   sync.Sema,
}

smd_client_run :: proc(data: rawptr) {
	c := cast(^SMD_Client)data
	defer sync.post(&c.done)
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, c.port})
	if dialed != nil {
		return
	}
	_ = net.set_option(socket, .Receive_Timeout, 150 * time.Second)
	client: Sim_Client
	client.transport.socket = socket
	alpn := [1]string{"h2" if c.h2 else "http/1.1"}
	config := tls.Config {
		server_name = "synthetic.invalid",
		root_cas    = c.roots.roots[:c.roots.count],
		next_protos = alpn[:],
	}
	if tls.client(&client.conn, net.tcp_connection(&client.transport), config, runtime.heap_allocator()) != nil {
		e2e_close_tcp(socket)
		return
	}
	defer tls.abort(&client.conn)
	c.stage = 1
	if tls.handshake_until(&client.conn, time.time_add(time.now(), 150 * time.Second)) != nil {
		return
	}
	c.stage = 2
	request: string
	if c.h2 {
		request = strings.concatenate({H2I_PREFACE, H2I_SETTINGS, h2i_get(1, "/hello")}, context.temp_allocator)
	} else {
		request = "GET /hello HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n"
	}
	// The first part ends inside the request's frame (or head): the server
	// holds it, and its records, until the rest comes.
	cut := len(request) - 5
	_, _ = tls.write(&client.conn, transmute([]u8)request[:cut])
	time.sleep(100 * time.Millisecond)
	_, _ = tls.write(&client.conn, transmute([]u8)request[cut:])
	if c.h2 {
		c.served = sim_h2_until_end(&client.conn)
	} else {
		buffer: [512]u8
		n, _ := tls.read(&client.conn, buffer[:])
		c.served = n > 0 && string(buffer[:min(n, 12)]) == "HTTP/1.1 200"
	}
	free_all(context.temp_allocator)
}

// Plan 148, 4.4: TLS connections take their records as a unit and never wait
// while they hold one, so connections that hold a partial frame or head
// cannot stall the others for good. Many HTTP/1.1 and HTTP/2 clients against
// record pools that hold far fewer units than connections each send a
// request in two parts: every one is served.
@(test)
server_tls_record_units_cannot_deadlock_on_partial_frames :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 256, io_capacity = 512}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	shape := async.Server_Memory_Shape {
		workers        = 1,
		request_bytes  = async.SERVER_DEFAULT_REQUEST_BYTES,
		h3_block_bytes = async.h3_request_block_bytes({}),
		protocols      = {.HTTP1, .HTTP2},
		tls            = true,
		ws_session     = async.ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	// Timeouts far past the test's run: a client waits for a unit behind
	// others (one worker does every handshake, slowly under the address
	// sanitizer), which the default 5 s head and idle timeouts would cut
	// short; the test is about every client being served, not how fast.
	tls_config := us_tls(app)
	tls_config.handshake_timeout = 120 * time.Second
	config := async.Server_Config {
		tls             = tls_config,
		protocols       = {.HTTP1, .HTTP2},
		memory_limit    = async.server_memory_required(shape),
		max_connections = 64,
		http1           = {head_timeout = 120 * time.Second, idle_timeout = 120 * time.Second},
		http2           = {idle_timeout = 120 * time.Second, settings_timeout = 120 * time.Second},
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	memory := async.server_memory(&app.server)
	units := memory.pools[async.SERVER_POOL_TLS_RECORD].count / async.TLS_UNIT_RECORDS
	CLIENTS :: 48
	testing.expectf(t, units < CLIENTS / 2, "%d record units for %d clients", units, CLIENTS)
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	clients := make([]SMD_Client, CLIENTS, runtime.heap_allocator())
	defer delete(clients, runtime.heap_allocator())
	threads := make([]^thread.Thread, CLIENTS, runtime.heap_allocator())
	defer delete(threads, runtime.heap_allocator())
	started := time.tick_now()
	for &c, i in clients {
		c.port, c.h2, c.roots = app.port, i % 2 == 1, roots
		threads[i] = thread.create_and_start_with_data(&c, smd_client_run)
	}
	served := 0
	for &c, i in clients {
		testing.expect(t, sync.sema_wait_with_timeout(&c.done, 250 * time.Second), "a client ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
		served += int(c.served)
		if !c.served {
			log.infof("client %d (h2 %v) failed at stage %d", i, c.h2, c.stage)
		}
	}
	log.infof("%d of %d clients served in %v", served, CLIENTS, time.tick_since(started))
	testing.expect_value(t, served, CLIENTS)
	us_stop(t, app)
	us_end(t, app)
}
