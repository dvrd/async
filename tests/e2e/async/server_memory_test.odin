package async_e2e

// A Server's memory plan, begun for real (plan 148): its pools reserved and
// prefaulted at server_begin, read back through server_memory, and its
// HTTP/1.1 connections held back, never refused, while the request pool is
// empty.

import "base:runtime"
import "core:fmt"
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

// A client transport that, while split is on, sends each write in two
// halves with a pause between: a TLS record the client writes reaches the
// server partial, and the server holds it, with its record unit, across the
// pause.
SMD_Split :: struct {
	inner: net.Connection,
	split: bool,
}

smd_split_connection :: proc(s: ^SMD_Split) -> net.Connection {
	return {
		data = s,
		read = proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
			s := cast(^SMD_Split)data
			return s.inner.read(s.inner.data, dst)
		},
		write = proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
			s := cast(^SMD_Split)data
			if !s.split || len(src) < 2 {
				return s.inner.write(s.inner.data, src)
			}
			half := len(src) / 2
			for part, index in ([2][]u8{src[:half], src[half:]}) {
				if index == 1 {
					time.sleep(SMD_PAUSE)
				}
				for at := 0; at < len(part); {
					n, error := s.inner.write(s.inner.data, part[at:])
					if error != nil {
						return 0, error
					}
					at += n
				}
			}
			return len(src), nil
		},
		close = proc(data: rawptr) -> net.Network_Error {
			s := cast(^SMD_Split)data
			return s.inner.close(s.inner.data)
		},
		set_read_deadline = proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
			s := cast(^SMD_Split)data
			return s.inner.set_read_deadline(s.inner.data, deadline)
		},
		set_write_deadline = proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
			s := cast(^SMD_Split)data
			return s.inner.set_write_deadline(s.inner.data, deadline)
		},
	}
}

// A client's pauses inside a request: short of SERVER_RECORD_EVICT_QUIET
// in all, so no connection is cut to free its unit, long enough that
// connections holding units overlap.
SMD_PAUSE :: 50 * time.Millisecond

// One TLS client of the deadlock test: an HTTP/1.1 or HTTP/2 request sent in
// two parts with a pause between, each part a TLS record that itself
// arrives in two halves, so its connection holds a partial record and a
// partial frame or head (and with them its record unit) while others wait
// for theirs. An HTTP/2 client first asks for a body (/big) and sends the
// second request while the server writes it: a read and a write in flight
// together.
SMD_Client :: struct {
	port:   int,
	h2:     bool,
	roots:  ^async.Cert_Pool,
	// The clients that finished their handshakes, shared: each waits for all
	// before it sends, so more connections hold partial records at once than
	// there are units.
	ready:  ^int,
	count:  int,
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
	split := SMD_Split{inner = net.tcp_connection(&client.transport)}
	alpn := [1]string{"h2" if c.h2 else "http/1.1"}
	config := tls.Config {
		server_name = "synthetic.invalid",
		root_cas    = c.roots.roots[:c.roots.count],
		next_protos = alpn[:],
	}
	if tls.client(&client.conn, smd_split_connection(&split), config, runtime.heap_allocator()) != nil {
		e2e_close_tcp(socket)
		return
	}
	defer tls.abort(&client.conn)
	c.stage = 1
	if tls.handshake_until(&client.conn, time.time_add(time.now(), 150 * time.Second)) != nil {
		sync.atomic_add(c.ready, 1)
		return
	}
	c.stage = 2
	sync.atomic_add(c.ready, 1)
	for _ in 0 ..< 3000 {
		if sync.atomic_load(c.ready) >= c.count do break
		time.sleep(10 * time.Millisecond)
	}
	c.stage = 3
	request: string
	if c.h2 {
		first := strings.concatenate({H2I_PREFACE, H2I_SETTINGS, h2i_get(1, "/big")}, context.temp_allocator)
		_, _ = tls.write(&client.conn, transmute([]u8)first)
		request = h2i_get(3, "/hello")
	} else {
		request = "GET /hello HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n"
	}
	// The first part ends inside the request's frame (or head): the server
	// holds it, and its records, until the rest comes. Each part arrives as
	// a partial record first.
	split.split = true
	cut := len(request) - 5
	_, _ = tls.write(&client.conn, transmute([]u8)request[:cut])
	time.sleep(SMD_PAUSE)
	_, _ = tls.write(&client.conn, transmute([]u8)request[cut:])
	split.split = false
	if c.h2 {
		c.served = smd_h2_until_ends(&client.conn, {1, 3})
	} else {
		buffer: [512]u8
		n, _ := tls.read(&client.conn, buffer[:])
		c.served = n > 0 && string(buffer[:min(n, 12)]) == "HTTP/1.1 200"
	}
	free_all(context.temp_allocator)
}

// Reads HTTP/2 frames from conn until every stream of streams ended: SETTINGS
// are acked, everything else is skipped. False on a reset, a GOAWAY, an end
// or a failure.
smd_h2_until_ends :: proc(conn: ^tls.Conn, streams: [2]u32) -> bool {
	buffer: [32768]u8
	have := 0
	ended: [2]bool
	for {
		for have >= 9 {
			length := int(buffer[0]) << 16 | int(buffer[1]) << 8 | int(buffer[2])
			if have < 9 + length {
				break
			}
			kind, flags := buffer[3], buffer[4]
			stream := (u32(buffer[5]) & 0x7f) << 24 | u32(buffer[6]) << 16 | u32(buffer[7]) << 8 | u32(buffer[8])
			if kind == 4 && flags & 1 == 0 {
				_, _ = tls.write(conn, transmute([]u8)string(H2I_SETTINGS_ACK))
			}
			if kind == 3 || kind == 7 {
				return false
			}
			for id, index in streams {
				if stream == id && (kind == 0 || kind == 1) && flags & 1 != 0 {
					ended[index] = true
				}
			}
			if ended[0] && ended[1] {
				return true
			}
			copy(buffer[:], buffer[9 + length:have])
			have -= 9 + length
		}
		n, error := tls.read(conn, buffer[have:])
		if error != nil || n <= 0 {
			return false
		}
		have += n
	}
}

// Plan 148, 4.4: TLS connections take their records as a unit and never wait
// while they hold one, so connections that hold a partial record and a
// partial frame or head cannot stall the others for good. Many HTTP/1.1 and
// HTTP/2 clients on two workers, against record pools that hold far fewer
// units than connections, finish their handshakes, then each send a request
// in two parts at once (an HTTP/2 client while its first response is being
// written): every one is served, and connections did wait for units.
@(test)
server_tls_record_units_cannot_deadlock_on_partial_frames :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 256, io_capacity = 512}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	// Under one HTTP/2 window, so the client needs no WINDOW_UPDATE.
	app.big = make([]u8, 48 * 1024, runtime.heap_allocator())
	defer delete(app.big, runtime.heap_allocator())
	shape := async.Server_Memory_Shape {
		workers        = 2,
		request_bytes  = async.SERVER_DEFAULT_REQUEST_BYTES,
		h3_block_bytes = async.h3_request_block_bytes({}),
		protocols      = {.HTTP1, .HTTP2},
		tls            = true,
		ws_session     = async.ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	// Timeouts far past the test's run: a client waits for a unit behind
	// others (slowly under the address sanitizer), which the default 5 s
	// head and idle timeouts would cut short; the test is about every client
	// being served, not how fast.
	tls_config := us_tls(app)
	tls_config.handshake_timeout = 120 * time.Second
	config := async.Server_Config {
		tls             = tls_config,
		protocols       = {.HTTP1, .HTTP2},
		memory_limit    = async.server_memory_required(shape),
		max_connections = 64,
		// Every client may queue: the test is about waits, not shedding.
		record_wait_shed = 64,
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
	ready := 0
	started := time.tick_now()
	for &c, i in clients {
		c.port, c.h2, c.roots, c.ready, c.count = app.port, i % 2 == 1, roots, &ready, CLIENTS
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
	memory = async.server_memory(&app.server)
	log.infof(
		"%d of %d clients served in %v; %d waits for a unit, %d holders cut",
		served,
		CLIENTS,
		time.tick_since(started),
		memory.record_waits,
		memory.record_evictions,
	)
	testing.expect_value(t, served, CLIENTS)
	testing.expect(t, memory.record_waits > 0, "no connection waited for a unit")
	us_stop(t, app)
	us_end(t, app)
}

// One client of the held-request tests: an attacker that opens a request
// and leaves it open (a body that never comes, or a request the handler
// holds), or an honest GET.
SMH_Client :: struct {
	port:   int,
	h2:     bool,
	roots:  ^async.Cert_Pool,
	attack: bool,
	path:   string,
	hold:   time.Duration,
	served: bool,
	done:   sync.Sema,
}

smh_client_run :: proc(data: rawptr) {
	c := cast(^SMH_Client)data
	defer sync.post(&c.done)
	started := time.tick_now()
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, c.port})
	if dialed != nil do return
	_ = net.set_option(socket, .Receive_Timeout, 60 * time.Second)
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
	if tls.handshake_until(&client.conn, time.time_add(time.now(), 60 * time.Second)) != nil do return
	if !c.attack {
		request := "GET /hello HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n"
		_, _ = tls.write(&client.conn, transmute([]u8)request)
		buffer: [512]u8
		n, _ := tls.read(&client.conn, buffer[:])
		c.served = n > 0 && string(buffer[:min(n, 12)]) == "HTTP/1.1 200"
		return
	}
	_ = net.set_option(socket, .Receive_Timeout, time.Second)
	// The request's head only: its body never comes.
	first: string
	if c.h2 {
		headers := transmute([]u8)strings.clone(h2i_get(1, c.path), context.temp_allocator)
		headers[4] = 0x04
		first = strings.concatenate({H2I_PREFACE, H2I_SETTINGS, string(headers)}, context.temp_allocator)
	} else {
		first = fmt.tprintf("POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n", c.path)
	}
	_, _ = tls.write(&client.conn, transmute([]u8)first)
	buffer: [4096]u8
	acked := false
	for time.tick_since(started) < c.hold {
		n, error := tls.read(&client.conn, buffer[:])
		if error == nil && n > 0 && !acked && c.h2 {
			_, _ = tls.write(&client.conn, transmute([]u8)string(H2I_SETTINGS_ACK))
			acked = true
		}
		if error != nil {
			text := fmt.tprintf("%v", error)
			if !strings.contains(text, "Timeout") && !strings.contains(text, "Would_Block") do break
		}
	}
	free_all(context.temp_allocator)
}

// Plan 148, 4.4: a connection holds its unit of records only while a record
// is in flight to or from its peer. Requests left open, their body never
// coming (/echo) or held by the handler (/hold), over HTTP/1.1 and HTTP/2,
// by more connections than units, hold no unit while they wait: an honest
// client that comes later is served.
@(test)
server_tls_open_requests_hold_no_record_unit_h1_echo :: proc(t: ^testing.T) {
	smh_run(t, false, "/echo")
}

@(test)
server_tls_open_requests_hold_no_record_unit_h1_hold :: proc(t: ^testing.T) {
	smh_run(t, false, "/hold")
}

@(test)
server_tls_open_requests_hold_no_record_unit_h2_echo :: proc(t: ^testing.T) {
	smh_run(t, true, "/echo")
}

@(test)
server_tls_open_requests_hold_no_record_unit_h2_hold :: proc(t: ^testing.T) {
	smh_run(t, true, "/hold")
}

smh_run :: proc(t: ^testing.T, h2: bool, path: string) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 256, io_capacity = 512}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	shape := async.Server_Memory_Shape {
		workers        = 2,
		request_bytes  = async.SERVER_DEFAULT_REQUEST_BYTES,
		h3_block_bytes = async.h3_request_block_bytes({}),
		protocols      = {.HTTP1, .HTTP2},
		tls            = true,
		ws_session     = async.ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	config := async.Server_Config {
		tls             = us_tls(app),
		protocols       = {.HTTP1, .HTTP2},
		memory_limit    = async.server_memory_required(shape),
		max_connections = 64,
	}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	units := async.server_memory(&app.server).pools[async.SERVER_POOL_TLS_RECORD].count / async.TLS_UNIT_RECORDS
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	attackers := make([]SMH_Client, units + 2, runtime.heap_allocator())
	defer delete(attackers, runtime.heap_allocator())
	threads := make([]^thread.Thread, len(attackers), runtime.heap_allocator())
	defer delete(threads, runtime.heap_allocator())
	for &c, i in attackers {
		c = {port = app.port, h2 = h2, attack = true, path = path, roots = roots, hold = 20 * time.Second}
		threads[i] = thread.create_and_start_with_data(&c, smh_client_run)
	}
	time.sleep(2 * time.Second)
	honest := SMH_Client{port = app.port, roots = roots}
	honest_thread := thread.create_and_start_with_data(&honest, smh_client_run)
	testing.expect(t, sync.sema_wait_with_timeout(&honest.done, 15 * time.Second), "the honest client ended")
	thread.join(honest_thread)
	thread.destroy(honest_thread)
	testing.expectf(t, honest.served, "h2 %v %s: the honest client was not served", h2, path)
	for &c, i in attackers {
		testing.expect(t, sync.sema_wait_with_timeout(&c.done, 60 * time.Second), "an attacker ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
	}
	us_stop(t, app)
	us_end(t, app)
}
