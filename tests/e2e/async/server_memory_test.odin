package async_e2e

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import tls "shared:async/tls"

@(test)
server_memory_holds_connections_back_while_its_pool_is_empty :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	request_bytes := async.REQUEST_BLOCK_BYTES
	sessions := async.WS_Session_Config{max_frame_bytes = 1024, max_message_bytes = 1024, max_output_bytes = 1024, max_output_messages = 4}
	limit := async.server_memory_required({
		workers = 1,
		request_bytes = request_bytes,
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
	connections := (sm_slot_bytes(memory) + 4095) / 4096 * 4096
	testing.expect_value(t, memory.prefaulted_bytes, memory.reserved_bytes - connections)
	testing.expect(t, memory.reserved_bytes < limit, "the pools alone, not the limit")
	testing.expect(t, memory.used_bytes >= memory.prefaulted_bytes, "the gauge counts the region")
	testing.expect_value(t, blocks.name, "request.block")
	testing.expect(t, blocks.count >= 4, "two blocks for the worker and two for the overflow")
	testing.expect_value(t, blocks.used, 0)
	testing.expect(t, large.count >= 2, "a large slot each")
	testing.expect_value(t, large.stride, request_bytes)

	holders: [dynamic]net.TCP_Socket
	holders.allocator = runtime.heap_allocator()
	defer delete(holders)
	for _ in 0 ..< blocks.count / 2 {
		holder := sm_dial(app.port)
		sm_send(holder, "GET /a HTTP/1.1\r\nHost: a\r\n")
		append(&holders, holder)
	}
	testing.expect(t, sm_used_reaches(app, 2 * len(holders)), "every holder took its blocks")

	starved := sm_dial(app.port)
	defer net.close(starved)
	sm_send(starved, "GET /b HTTP/1.1\r\nHost: a\r\n\r\n")
	assert(net.set_option(starved, .Receive_Timeout, 300 * time.Millisecond) == .None)
	buffer: [512]u8
	n, quiet := net.recv_tcp(starved, buffer[:])
	testing.expectf(t, n == 0 && quiet != nil, "no answer while the pool is empty: %d bytes", n)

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

sm_slot_bytes :: proc(memory: async.Server_Memory) -> i64 {
	tcp := memory.pools[async.SERVER_POOL_CONNECTION]
	h2 := memory.pools[async.SERVER_POOL_H2_CONNECTION]
	h3 := memory.pools[async.SERVER_POOL_H3_CONNECTION]
	bytes := i64(tcp.stride) * i64(tcp.count) + i64(h2.stride) * i64(h2.count)
	return bytes + i64(h3.stride) * i64(h3.count)
}

SM_REST_BYTES :: 1 << 20

@(test)
server_memory_holds_nothing_for_connections_that_have_not_come :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		tls             = us_tls(app),
		protocols       = {.HTTP1, .HTTP2, .HTTP3},
		memory_limit    = 512 << 20,
		max_connections = 1000,
		http3           = {max_connections = 256, listeners = 2},
	}
	if us_start_shared(t, app, &r, config) {
		memory := async.server_memory(&app.server)
		slots := sm_slot_bytes(memory)
		testing.expectf(t, slots > 16 << 20, "the connections are %d octets of the plan", slots)
		testing.expectf(
			t,
			memory.prefaulted_bytes <= memory.reserved_bytes - slots,
			"%d of %d octets taken at the start, %d of them for connections",
			memory.prefaulted_bytes,
			memory.reserved_bytes,
			slots,
		)
		testing.expectf(
			t,
			memory.used_bytes <= memory.reserved_bytes - slots + SM_REST_BYTES,
			"%d octets used with no connection open",
			memory.used_bytes,
		)
	}
	us_stop(t, app)
	us_end(t, app)
}

SM_FOLLOWED :: 200
SM_EDGE_BYTES :: 2 * 65_536

@(test)
server_memory_follows_the_connections_that_are_open :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 512, io_capacity = 1024}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := async.Server_Config {
		protocols       = {.HTTP1, .HTTP2},
		memory_limit    = 256 << 20,
		max_connections = 2 * SM_FOLLOWED,
	}
	if us_start(t, app, &r, config) {
		start := async.server_memory(&app.server)
		stride := i64(start.pools[async.SERVER_POOL_CONNECTION].stride)
		for round in 0 ..< 2 {
			open: [SM_FOLLOWED]net.TCP_Socket
			for &socket in open {
				socket = sm_dial(app.port)
				sm_send(socket, "GET /hello HTTP/1.1\r\nHost: a\r\n\r\n")
				buffer: [512]u8
				n, _ := net.recv_tcp(socket, buffer[:])
				testing.expect(t, strings.has_prefix(string(buffer[:n]), "HTTP/1.1 200"), "served")
			}
			full := async.server_memory(&app.server)
			testing.expect_value(t, full.pools[async.SERVER_POOL_CONNECTION].used, SM_FOLLOWED)
			testing.expect_value(t, full.pools[async.SERVER_POOL_H2_CONNECTION].used, 0)
			grown := full.used_bytes - start.used_bytes
			testing.expectf(
				t,
				grown >= SM_FOLLOWED * stride - SM_EDGE_BYTES && grown <= SM_FOLLOWED * stride + SM_REST_BYTES,
				"round %d: %d connections of %d octets took %d",
				round,
				SM_FOLLOWED,
				stride,
				grown,
			)
			for socket in open do net.close(socket)
			testing.expect(t, sm_connections_reach(app, 0), "every connection ended")
			kept := async.SERVER_CONNECTIONS_KEPT * sm_slot_pages_bytes(stride)
			left := sm_bytes_fall_to(app, start.used_bytes + kept) - start.used_bytes
			testing.expectf(
				t,
				left <= kept,
				"round %d: %d octets still held once the connections left, %d at most in %d slots, %d while they were open",
				round,
				left,
				kept,
				async.SERVER_CONNECTIONS_KEPT,
				grown,
			)
		}
	}
	us_stop(t, app)
	us_end(t, app)
}

sm_slot_pages_bytes :: proc(stride: i64) -> i64 {
	page := i64(posix.sysconf(._PAGESIZE))
	touched_wherever_it_begins := stride / page + 2
	return touched_wherever_it_begins * page
}

sm_bytes_fall_to :: proc(app: ^US_App, most: i64) -> (used: i64) {
	for start := time.tick_now(); time.tick_since(start) < 10 * time.Second; {
		used = async.server_memory(&app.server).used_bytes
		if used <= most do return used
		time.sleep(5 * time.Millisecond)
	}

	return used
}

sm_connections_reach :: proc(app: ^US_App, want: int) -> bool {
	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		memory := async.server_memory(&app.server)
		if memory.pools[async.SERVER_POOL_CONNECTION].used == want {
			return true
		}
		time.sleep(5 * time.Millisecond)
	}

	return false
}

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

SMD_PAUSE :: 50 * time.Millisecond

SMD_Client :: struct {
	port:   int,
	h2:     bool,
	roots:  ^async.Cert_Pool,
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

@(test)
server_tls_record_units_cannot_deadlock_on_partial_frames :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 280 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 256, io_capacity = 512}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.big = make([]u8, 48 * 1024, runtime.heap_allocator())
	defer delete(app.big, runtime.heap_allocator())
	shape := async.Server_Memory_Shape {
		workers        = 2,
		request_bytes  = async.SERVER_DEFAULT_REQUEST_BYTES,
		protocols      = {.HTTP1, .HTTP2},
		tls            = true,
		ws_session     = async.ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	tls_config := us_tls(app)
	tls_config.handshake_timeout = 120 * time.Second
	tls_config.record_timeout = 120 * time.Second
	config := async.Server_Config {
		tls             = tls_config,
		protocols       = {.HTTP1, .HTTP2},
		memory_limit    = async.server_memory_required(shape),
		max_connections = 64,
		record_wait_shed = 64,
		record_wait_timeout = 120 * time.Second,
		record_min_rate = 1,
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
		"%d of %d clients served in %v; %d waits for a unit, %d holders cut, %d waiters cut",
		served,
		CLIENTS,
		time.tick_since(started),
		memory.record_waits,
		memory.record_evictions,
		memory.record_wait_cuts,
	)
	testing.expect_value(t, memory.record_wait_cuts, 0)
	testing.expect_value(t, memory.record_evictions, 0)
	testing.expect_value(t, served, CLIENTS)
	testing.expect(t, memory.record_waits > 0, "no connection waited for a unit")
	us_stop(t, app)
	us_end(t, app)
}

SMH_GUARD :: 5 * time.Minute
SMH_TEST_GUARD :: 3 * SMH_GUARD
SMH_OUT_OF_REACH :: time.Hour

SMH_Client :: struct {
	port:    int,
	h2:      bool,
	roots:   ^async.Cert_Pool,
	attack:  bool,
	path:    string,
	release: ^bool,
	holding: bool,
	settled: sync.Sema,
	served:  bool,
	done:    sync.Sema,
}

smh_client_run :: proc(data: rawptr) {
	c := cast(^SMH_Client)data
	defer sync.post(&c.done)
	defer if !sync.atomic_load(&c.holding) {
		sync.post(&c.settled)
	}
	socket, dialed := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, c.port})
	if dialed != nil do return
	_ = net.set_option(socket, .Receive_Timeout, SMH_GUARD)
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
	if tls.handshake_until(&client.conn, time.time_add(time.now(), SMH_GUARD)) != nil do return
	if !c.attack {
		request := "GET /hello HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n"
		_, _ = tls.write(&client.conn, transmute([]u8)request)
		buffer: [512]u8
		n, _ := tls.read(&client.conn, buffer[:])
		c.served = n > 0 && string(buffer[:min(n, 12)]) == "HTTP/1.1 200"
		return
	}
	_ = net.set_option(socket, .Receive_Timeout, time.Second)
	first: string
	if c.h2 {
		headers := transmute([]u8)strings.clone(h2i_get(1, c.path), context.temp_allocator)
		headers[4] = 0x04
		first = strings.concatenate({H2I_PREFACE, H2I_SETTINGS, string(headers)}, context.temp_allocator)
	} else {
		first = fmt.tprintf("POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n", c.path)
	}
	if _, sent := tls.write(&client.conn, transmute([]u8)first); sent != nil do return
	sync.atomic_store(&c.holding, true)
	sync.post(&c.settled)
	buffer: [4096]u8
	acked := false
	for !sync.atomic_load(c.release) {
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
	if !sync.atomic_load(c.release) {
		sync.atomic_store(&c.holding, false)
	}
	free_all(context.temp_allocator)
}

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

smh_records_out :: proc(server: ^async.Server) -> int {
	return async.server_memory(server).pools[async.SERVER_POOL_TLS_RECORD].used
}

smh_run :: proc(t: ^testing.T, h2: bool, path: string) {
	testing.set_fail_timeout(t, SMH_TEST_GUARD)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 256, io_capacity = 512}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	shape := async.Server_Memory_Shape {
		workers        = 2,
		request_bytes  = async.SERVER_DEFAULT_REQUEST_BYTES,
		protocols      = {.HTTP1, .HTTP2},
		tls            = true,
		ws_session     = async.ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	tls_config := us_tls(app)
	tls_config.handshake_timeout = SMH_OUT_OF_REACH
	tls_config.record_timeout = SMH_OUT_OF_REACH
	config := async.Server_Config {
		tls                 = tls_config,
		protocols           = {.HTTP1, .HTTP2},
		memory_limit        = async.server_memory_required(shape),
		max_connections     = 64,
		record_wait_timeout = SMH_OUT_OF_REACH,
		http1               = {
			head_timeout = SMH_OUT_OF_REACH,
			body_timeout = SMH_OUT_OF_REACH,
			idle_timeout = SMH_OUT_OF_REACH,
		},
		http2               = {
			idle_timeout          = SMH_OUT_OF_REACH,
			settings_timeout      = SMH_OUT_OF_REACH,
			body_timeout          = SMH_OUT_OF_REACH,
			body_rate_grace       = SMH_OUT_OF_REACH,
			response_timeout      = SMH_OUT_OF_REACH,
			response_idle_timeout = SMH_OUT_OF_REACH,
		},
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
	protocol: async.Protocol = .HTTP2 if h2 else .HTTP1
	release := false
	started := 0
	open := 0
	for &c, i in attackers {
		c = {port = app.port, h2 = h2, attack = true, path = path, roots = roots, release = &release}
		threads[i] = thread.create_and_start_with_data(&c, smh_client_run)
		started += 1
		sync.sema_wait(&c.settled)
		if !testing.expectf(t, sync.atomic_load(&c.holding), "attacker %d of %d sent its open request", i + 1, len(attackers)) {
			break
		}
		began := time.tick_now()
		for us_count(&app.requests, protocol) < started && time.tick_since(began) < SMH_GUARD {
			time.sleep(time.Millisecond)
		}
		if !testing.expect_value(t, us_count(&app.requests, protocol), started) {
			break
		}
		open += 1
	}
	if open == len(attackers) {
		began := time.tick_now()
		for smh_records_out(&app.server) != 0 && time.tick_since(began) < SMH_GUARD {
			time.sleep(time.Millisecond)
		}
		testing.expect_value(t, smh_records_out(&app.server), 0)
		testing.expect_value(t, sync.atomic_load(&app.failure_seen[protocol]), 0)
		honest := SMH_Client{port = app.port, roots = roots}
		honest_thread := thread.create_and_start_with_data(&honest, smh_client_run)
		thread.join(honest_thread)
		thread.destroy(honest_thread)
		testing.expectf(t, honest.served, "h2 %v %s: the honest client was not served", h2, path)
		holding := 0
		for &c in attackers {
			holding += int(sync.atomic_load(&c.holding))
		}
		memory := async.server_memory(&app.server)
		log.infof(
			"h2 %v %s: the honest client was served past %d open requests on %d record units; %d waits for a unit",
			h2,
			path,
			holding,
			units,
			memory.record_waits,
		)
		testing.expect_value(t, holding, len(attackers))
		testing.expect_value(t, memory.record_evictions, 0)
		testing.expect_value(t, memory.record_wait_cuts, 0)
	}
	sync.atomic_store(&release, true)
	for &c, i in attackers[:started] {
		sync.sema_wait(&c.done)
		thread.join(threads[i])
		thread.destroy(threads[i])
	}
	us_stop(t, app)
	us_end(t, app)
}

SML_CONNECTIONS :: 19_984

sml_shape :: proc(connections: int) -> async.Server_Memory_Shape {
	return {
		workers        = 2,
		request_bytes  = async.SERVER_DEFAULT_REQUEST_BYTES,
		protocols      = {.HTTP1, .HTTP2},
		tls            = true,
		ws_session     = async.ws_session_slot_bytes({}) or_else 0,
		connections    = connections,
	}
}

sml_config :: proc(app: ^US_App, limit: i64, connections: int) -> async.Server_Config {
	return {
		endpoint        = {net.IP4_Loopback, 0},
		tls             = us_tls(app),
		protocols       = {.HTTP1, .HTTP2},
		max_connections = connections,
		memory_limit    = limit,
	}
}

sml_serves_one :: proc(t: ^testing.T, limit: i64) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	if !us_start(t, app, &r, sml_config(app, limit, 0)) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	memory := async.server_memory(&app.server)
	connections := memory.pools[async.SERVER_POOL_CONNECTION].count
	fit := async.server_memory_connections(limit, sml_shape(0))
	testing.expect_value(t, memory.limit_bytes, limit)
	testing.expectf(t, connections > 0 && connections <= fit, "%d connections derived, %d fit", connections, fit)
	testing.expect(t, memory.pools[async.SERVER_POOL_TLS_RECORD].count >= 3 * async.TLS_UNIT_RECORDS, "a unit a share")
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	client := SMH_Client{port = app.port, roots = roots}
	worker := thread.create_and_start_with_data(&client, smh_client_run)
	testing.expect(t, sync.sema_wait_with_timeout(&client.done, 60 * time.Second), "the client ended")
	thread.join(worker)
	thread.destroy(worker)
	testing.expectf(t, client.served, "one HTTP/1.1 request over TLS at %d bytes", limit)
	us_stop(t, app)
	us_end(t, app)
}

sml_refused :: proc(t: ^testing.T, limit: i64, connections: int) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	app.r = &r
	app.config = sml_config(app, limit, connections)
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
	us_end(t, app)
}

@(test)
server_memory_limit_of_512_mib_serves :: proc(t: ^testing.T) {
	sml_serves_one(t, 512 << 20)
}

@(test)
server_memory_limit_of_64_mib_serves :: proc(t: ^testing.T) {
	sml_serves_one(t, 64 << 20)
}

@(test)
server_memory_limit_of_64_mib_leaves_every_protocol_room :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	TASKS :: 4096
	limit := i64(64 << 20)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = TASKS, io_capacity = 2 * TASKS}) == nil)
	assert(async.start(&r) == nil)
	app := new(US_App, runtime.heap_allocator())
	defer free(app, runtime.heap_allocator())
	config := sml_config(app, limit, 0)
	config.protocols = {.HTTP1, .HTTP2, .HTTP3}
	if !us_start(t, app, &r, config) {
		us_stop(t, app)
		us_end(t, app)
		return
	}
	memory := async.server_memory(&app.server)
	connections := memory.pools[async.SERVER_POOL_CONNECTION].count
	testing.expectf(t, connections > 0 && connections < TASKS, "%d connections: the limit is the tighter bound", connections)
	shed := limit / 100 * i64(async.SERVER_LOAD_SHED)
	testing.expectf(t, memory.used_bytes < shed, "an idle server uses %d of %d", memory.used_bytes, limit)
	roots := usl_roots()
	defer usl_roots_destroy(roots)
	client := SMH_Client{port = app.port, roots = roots}
	worker := thread.create_and_start_with_data(&client, smh_client_run)
	testing.expect(t, sync.sema_wait_with_timeout(&client.done, 60 * time.Second), "the client ended")
	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, client.served, "one HTTP/1.1 request over TLS")
	us_stop(t, app)
	us_end(t, app)
}

@(test)
server_memory_limit_at_the_minimum_serves :: proc(t: ^testing.T) {
	sml_serves_one(t, async.server_memory_required(sml_shape(0)))
}

@(test)
server_memory_limit_below_the_minimum_is_refused :: proc(t: ^testing.T) {
	minimum := async.server_memory_required(sml_shape(0))
	testing.expect_value(t, async.server_memory_plan(minimum - 1, sml_shape(0)).shortfall_bytes, i64(1))
	sml_refused(t, minimum - 1, 0)
}

@(test)
server_memory_refuses_explicit_connections_past_the_share :: proc(t: ^testing.T) {
	limit := i64(512 << 20)
	shape := sml_shape(SML_CONNECTIONS)
	testing.expect(t, async.server_memory_connections(limit, shape) < SML_CONNECTIONS, "past the share")
	needed := async.server_memory_required(shape)
	testing.expectf(t, needed > limit, "%d connections need %d bytes", SML_CONNECTIONS, needed)
	testing.expect_value(t, async.server_memory_plan(limit, shape).shortfall_bytes, needed - limit)
	sml_refused(t, limit, SML_CONNECTIONS)
}

SMR_PIECES :: [3]int{100, 5_000, 20_000}
SMR_REQUESTS :: 24

SMR_App :: struct {
	site:                          UC_Site,
	served, past, cleared, damaged: int,
}

smr_handler :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	if async.request_closed(r) {
		return .Done
	}
	a := cast(^SMR_App)user
	allocator := async.request_allocator(r)
	whole := true
	for size in SMR_PIECES {
		piece, error := make([]u8, size, allocator)
		whole &&= error == nil && len(piece) == size
		for &octet in piece do octet = 'x'
	}
	_, past := make([]u8, 1 << 20, allocator)
	a.past += int(past == .Out_Of_Memory)
	a.cleared += int(mem.free_all(allocator) != .Mode_Not_Implemented)
	a.damaged += int(async.request_path(r) != "/memory")
	a.served += int(whole)
	_ = async.response_text(w, .OK, "ok")
	return .Done
}

smr_requests :: proc(t: ^testing.T, a: ^SMR_App, r: ^async.Runtime, protocol: async.Protocol, count: int) {
	app := &a.site.app
	configs := [?]async.Client_Config {
		{dial = uc_dial(app.port, &a.site.roots), protocols = {protocol}, h3_pool = &a.site.pool},
	}
	jobs: [SMR_REQUESTS]UC_Job
	for &job, i in jobs do job = {method = .GET, path = "/memory", after = i}
	run := UC_Runner{port = app.port, configs = configs[:], jobs = jobs[:count]}
	uc_run(t, &run, r)
	for job in jobs[:count] {
		testing.expectf(t, job.error == nil && job.status == 200, "%v: %v, status %d", protocol, job.error, job.status)
	}
	uc_free(&run)
}

smr_used_settles :: proc(app: ^US_App) -> (used: i64) {
	used = async.server_memory(&app.server).used_bytes
	for same := 0; same < 10; {
		time.sleep(20 * time.Millisecond)
		now := async.server_memory(&app.server).used_bytes
		same = same + 1 if now == used else 0
		used = now
	}

	return used
}

smr_used_falls_to :: proc(app: ^US_App, most: i64) -> (used: i64, fell: bool) {
	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		used = async.server_memory(&app.server).used_bytes
		if used <= most do return used, true
		time.sleep(5 * time.Millisecond)
	}

	return used, false
}

@(test)
server_request_memory_goes_with_its_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	defer free_all(context.temp_allocator)
	r: async.Runtime
	a := new(SMR_App, runtime.heap_allocator())
	defer free(a, runtime.heap_allocator())
	app := &a.site.app
	app.handler = smr_handler
	if uc_site_start(t, &a.site, &r, {.HTTP1, .HTTP2, .HTTP3}) {
		one := i64(0)
		for size in SMR_PIECES do one += i64(size)
		for protocol in async.Protocol {
			smr_requests(t, a, &r, protocol, 2)
			before := smr_used_settles(app)
			a.served, a.past = 0, 0
			smr_requests(t, a, &r, protocol, SMR_REQUESTS)
			after, fell := smr_used_falls_to(app, before + one / 2)
			testing.expectf(t, fell, "%v: %d requests left %d octets behind", protocol, SMR_REQUESTS, after - before)
			testing.expect_value(t, a.served, SMR_REQUESTS)
			testing.expect_value(t, a.past, SMR_REQUESTS)
		}
		testing.expect_value(t, a.cleared, 0)
		testing.expect_value(t, a.damaged, 0)
	}
	uc_site_stop(t, &a.site)
}
