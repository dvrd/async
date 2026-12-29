package async

import "core:fmt"
import "core:mem"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import budget "budget"
import http3 "http/v3"
import "quic"
import rt "runtime"
import tls_api "tls"

Pool_Server :: struct {
	task:   Task,
	s:      Server,
	config: Server_Config,
	body:   []u8,
	sized:     bool,
	refused:   int,
	ws:        bool,
	ws_config: WS_Session_Config,
	ws_error:  Error,
	ws_open:   bool,
	ws_leak:   bool,
	read_body: bool,
	hold:      bool,
	held:      int,
	read_last:    time.Tick,
	read_longest: time.Duration,
	session:   WS_Session,
	custom: Handler,
	begun:  bool,
	begin:  Error,
	port:   int,
	worker: posix.pthread_t,
	ready:  sync.Sema,
	done:   sync.Sema,
}

pool_server_resume :: proc(data: rawptr) -> Resume_Result {
	run := cast(^Pool_Server)data
	if !run.begun {
		run.begun = true
		handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
			run := cast(^Pool_Server)user
			run.worker = posix.pthread_self()
			if run.custom != nil {
				return run.custom(request, response, run)
			}
			if run.ws {
				return pool_server_ws(run, request, response)
			}
			for route in ([]string{"/stream/", "/open/", "/cut/", "/late/"}) {
				if strings.has_prefix(request_path(request), route) {
					return pool_server_stream(run, request, response, route)
				}
			}
			if run.hold && request_path(request) == "/hold" {
				if request_closed(request) {
					return .Done
				}
				if request.user == nil {
					request.user = run
					sync.atomic_add(&run.held, 1)
				}
				return .Waiting
			}
			if run.read_body {
				buffer: [4096]u8
				for {
					n, error := request_body_read(request, buffer[:])
					if n > 0 {
						now := time.tick_now()
						if run.read_last != {} {
							run.read_longest = max(run.read_longest, time.tick_diff(run.read_last, now))
						}
						run.read_last = now
					}
					if error == .Pending do return .Waiting
					if error != nil do break
				}
			}
			size := len(run.body)
			if strings.has_prefix(request_path(request), "/size/") {
				size, _ = strconv.parse_int(request_path(request)[len("/size/"):])
			}
			if run.sized {
				socket := request._via.(Server_H1).connection._stream._socket
				raw := rt.socket_reactor(socket).slots[u32(socket._token) - 1].socket
				assert(net.set_option(raw, .Send_Buffer_Size, 16 * 1024) == .None)
			}
			if response_bytes(response, .OK, run.body[:size]) != nil {
				sync.atomic_add(&run.refused, 1)
				_ = response_bytes(response, .Service_Unavailable, nil)
			}
			return .Done
		}
		run.begin = server_begin(&run.s, &run.task, run.config, handler, run)
		if run.begin == nil {
			run.port = server_port(&run.s)
		}
		sync.post(&run.ready)
		if run.begin != nil {
			return .Done
		}
	}

	return server_resume(&run.s)
}

pool_server_stream :: proc(
	run: ^Pool_Server,
	request: ^Server_Request,
	response: ^Server_Response,
	route: string,
) -> Resume_Result {
	Answer :: struct {
		body: Exchange_Body,
		left: int,
	}
	answer := cast(^Answer)request.user
	if request_closed(request) {
		if answer != nil do exchange_destroy(&answer.body)
		return .Done
	}
	if answer == nil {
		answer = new(Answer, request_allocator(request))
		answer.left, _ = strconv.parse_int(request_path(request)[len(route):])
		assert(response_exchange_init(response, &answer.body) == nil)
		length := i64(answer.left) if route == "/stream/" else -1
		head := HTTP_Response_Head{status = .OK, content_length = length}
		assert(exchange_respond(&answer.body, head) == nil)
		assert(response_send(response, &answer.body) == nil)
		request.user = answer
		if route == "/late/" {
			deadline := deadline_after(run.s._runtime, 300 * time.Millisecond)
			assert(response_deadline(response, deadline) == nil)
		}
	}
	for answer.left > 0 {
		size := min(answer.left, len(run.body), 16 << 10)
		chunk, failed := owned_copy_bounded(run.body[:size], size)
		assert(failed == nil)
		if exchange_submit(&answer.body, &chunk) != .Accepted {
			owned_destroy(&chunk)
			return .Waiting
		}
		answer.left -= size
	}
	switch route {
	case "/late/":
		return .Waiting
	case "/cut/":
		if exchange_retained_bytes(&answer.body) > 0 do return .Waiting
		_ = exchange_cancel(&answer.body)
		return .Done
	}
	_ = exchange_finish(&answer.body)
	return .Waiting
}

pool_server_start :: proc(t: ^testing.T, r: ^Runtime, run: ^Pool_Server) -> bool {
	run.config.endpoint = {net.IP4_Loopback, 0}
	run.task = {
		data      = run,
		resume    = pool_server_resume,
		on_cancel = proc(data: rawptr) -> Resume_Result {
			return server_cancel(&(cast(^Pool_Server)data).s)
		},
		on_done   = proc(data: rawptr) {
			run := cast(^Pool_Server)data
			server_destroy(&run.s)
			sync.post(&run.done)
		},
	}
	if !testing.expect(t, spawn(r, &run.task) == nil, "the server task spawned") {
		return false
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&run.ready, 10 * time.Second), "the server began") {
		return false
	}
	return testing.expectf(t, run.begin == nil, "server_begin: %v", run.begin)
}

pool_server_stop :: proc(t: ^testing.T, r: ^Runtime, run: ^Pool_Server) {
	server_shutdown(&run.s, {})
	testing.expect(t, sync.sema_wait_with_timeout(&run.done, 30 * time.Second), "the server retired")
	testing.expect(t, wait_idle(r) == nil)
	shutdown(r)
	testing.expect(t, join(r) == nil)
	testing.expect(t, destroy(r) == nil)
}

Pool_Client :: struct {
	transport: net.TCP_Connection,
	conn:      tls_api.Conn,
	text:      [dynamic]u8,
}

pool_client_open :: proc(t: ^testing.T, c: ^Pool_Client, port: int, roots: ^Cert_Pool) -> bool {
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return false
	}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	c.transport.socket = socket
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{ALPN_HTTP1},
	}
	if !testing.expect(t, tls_api.client(&c.conn, net.tcp_connection(&c.transport), config) == nil) {
		return false
	}
	handshake := tls_api.handshake_until(&c.conn, time.time_add(time.now(), 10 * time.Second))
	return testing.expectf(t, handshake == nil, "handshake: %v", handshake)
}

pool_client_close :: proc(c: ^Pool_Client) {
	tls_api.conn_close(&c.conn)
	delete(c.text)
}

pool_client_get :: proc(c: ^Pool_Client, count, body_bytes: int) -> bool {
	request := "GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n"
	buffer: [16384]u8
	for _ in 0 ..< count {
		if _, error := tls_api.write(&c.conn, transmute([]u8)request); error != nil {
			return false
		}
		clear(&c.text)
		for {
			text := string(c.text[:])
			if end := strings.index(text, "\r\n\r\n"); end >= 0 {
				if !strings.has_prefix(text, "HTTP/1.1 200") {
					return false
				}
				at := strings.index(text, "content-length: ")
				if at < 0 {
					at = strings.index(text, "Content-Length: ")
				}
				if at < 0 {
					return false
				}
				line := text[at + len("content-length: "):]
				length, _ := strconv.parse_int(line[:strings.index(line, "\r\n")])
				if length != body_bytes {
					return false
				}
				if len(text) >= end + 4 + length {
					break
				}
			}
			n, error := tls_api.read(&c.conn, buffer[:])
			if error != nil || n <= 0 {
				return false
			}
			append(&c.text, ..buffer[:n])
		}
	}
	return true
}

Pool_Credentials :: struct {
	store: ^Certificate,
	roots: Cert_Pool,
}

pool_credentials_load :: proc(t: ^testing.T, c: ^Pool_Credentials) -> bool {
	pem := #load("../tests/testdata/credentials/rsa2048-valid.pem")
	store, loaded := certificate_from_pem(pem, #load("../tests/testdata/credentials/rsa2048.pem"), context.allocator)
	if !testing.expectf(t, loaded == nil, "credentials: %v", loaded) {
		return false
	}
	c.store = store
	if added, roots_error := cert_pool_parse(&c.roots, pem); !added || roots_error != nil {
		testing.expectf(t, false, "the trust roots did not load: %v", roots_error)
		testing.expect(t, certificate_destroy(store) == nil)
		return false
	}
	return true
}

pool_credentials_destroy :: proc(t: ^testing.T, c: ^Pool_Credentials) {
	cert_pool_destroy(&c.roots)
	testing.expect(t, certificate_destroy(c.store) == nil)
}

Pool_Drain :: struct {
	task:  Task,
	pools: []^budget.Sharded_Pool,
	give:  bool,
	count: int,
	held:  [4][dynamic][^]u8,
	done:  sync.Sema,
}

pool_drain_resume :: proc(data: rawptr) -> Resume_Result {
	d := cast(^Pool_Drain)data
	worker := int(rt.current_worker())
	for sharded, index in d.pools {
		shard := &sharded.pools[worker - 1]
		if d.give {
			n := len(d.held[index]) if d.count == 0 else min(d.count, len(d.held[index]))
			for _ in 0 ..< n {
				budget.block_give(shard, pop(&d.held[index]))
			}
			continue
		}
		for {
			block, error := budget.block_take(shard)
			if error != nil do break
			append(&d.held[index], block)
		}
	}
	return .Done
}

pool_drain_destroy :: proc(d: ^Pool_Drain) {
	for &held in d.held {
		delete(held)
	}
}

pool_drain_run :: proc(t: ^testing.T, r: ^Runtime, d: ^Pool_Drain, give: bool, count := 0) -> bool {
	d.give, d.count = give, count
	d.task = {
		data    = d,
		resume  = pool_drain_resume,
		on_done = proc(data: rawptr) { sync.post(&(cast(^Pool_Drain)data).done) },
	}
	if !testing.expect(t, spawn(r, &d.task) == nil, "the drain task spawned") {
		return false
	}
	return testing.expect(t, sync.sema_wait_with_timeout(&d.done, 10 * time.Second), "the drain ran")
}

Pool_Handshake :: struct {
	client: Pool_Client,
	port:   int,
	roots:  ^Cert_Pool,
	error:  tls_api.Error,
	done:   sync.Sema,
	ended:  bool,
}

pool_handshake_start :: proc(h: ^Pool_Handshake) -> ^thread.Thread {
	run :: proc(data: rawptr) {
		h := cast(^Pool_Handshake)data
		socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, h.port})
		if dialed != nil {
			h.error = tls_api.Error(net.Network_Error(dialed))
		} else {
			_ = net.set_option(socket, .Receive_Timeout, 20 * time.Second)
			h.client.transport.socket = socket
			config := tls_api.Config {
				server_name = "synthetic.invalid",
				root_cas    = h.roots.roots[:h.roots.count],
				next_protos = []string{ALPN_HTTP1},
			}
			h.error = tls_api.client(&h.client.conn, net.tcp_connection(&h.client.transport), config)
			if h.error == nil {
				h.error = tls_api.handshake_until(&h.client.conn, time.time_add(time.now(), 20 * time.Second))
			}
		}
		sync.atomic_store(&h.ended, true)
		sync.post(&h.done)
	}
	return thread.create_and_start_with_data(h, run)
}

@(test)
pool_tls_records_at_exhaustion_stall_a_connection_until_one_comes_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls       = Accept_TLS_Config{certificates = {credentials.store}},
		protocols = {.HTTP1},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)

	drain: Pool_Drain
	pools := []^budget.Sharded_Pool{&run.s._records.records, &run.s._records.batches}
	drain.pools = pools
	defer pool_drain_destroy(&drain)
	if !pool_drain_run(t, &r, &drain, false) {
		return
	}

	h := new(Pool_Handshake)
	defer free(h)
	h.port, h.roots = run.port, &credentials.roots
	worker := pool_handshake_start(h)
	time.sleep(300 * time.Millisecond)
	testing.expect(t, !sync.atomic_load(&h.ended), "the handshake waits for a record, not failed")

	if !pool_drain_run(t, &r, &drain, true, TLS_UNIT_RECORDS) {
		return
	}
	testing.expect(t, sync.sema_wait_with_timeout(&h.done, 30 * time.Second), "the handshake ended")
	thread.join(worker)
	thread.destroy(worker)
	if testing.expectf(t, h.error == nil, "handshake: %v", h.error) {
		testing.expect(t, pool_client_get(&h.client, 3, len(run.body)), "served with one unit")
	}
	pool_client_close(&h.client)

	if !pool_drain_run(t, &r, &drain, true) {
		return
	}
	for _ in 0 ..< 1000 {
		sync.lock(&run.s._mutex)
		open := len(run.s._connections)
		sync.unlock(&run.s._mutex)
		if open == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].used, 0)
}

pool_plain_dial :: proc(t: ^testing.T, port: int) -> (net.TCP_Socket, bool) {
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return {}, false
	}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	return socket, true
}

pool_plain_exchange :: proc(socket: net.TCP_Socket, request: string, count: int, split := 0) -> int {
	text: [dynamic]u8
	defer delete(text)
	buffer: [16384]u8
	status := 0
	for _ in 0 ..< count {
		if split > 0 {
			if _, error := net.send_tcp(socket, transmute([]u8)request[:split]); error != nil {
				return 0
			}
			time.sleep(time.Millisecond)
		}
		if _, error := net.send_tcp(socket, transmute([]u8)request[split:]); error != nil {
			return 0
		}
		clear(&text)
		status = 0
		for status == 0 {
			view := string(text[:])
			if end := strings.index(view, "\r\n\r\n"); end >= 0 {
				length := 0
				lower := strings.to_lower(view[:end], context.temp_allocator)
				if at := strings.index(lower, "content-length: "); at >= 0 {
					line := lower[at + len("content-length: "):]
					if stop := strings.index(line, "\r\n"); stop >= 0 {
						line = line[:stop]
					}
					length, _ = strconv.parse_int(line)
				}
				if len(view) >= end + 4 + length {
					status, _ = strconv.parse_int(view[len("HTTP/1.1 "):][:3])
					break
				}
			}
			n, error := net.recv_tcp(socket, buffer[:])
			if error != nil || n <= 0 {
				return 0
			}
			append(&text, ..buffer[:n])
		}
	}
	return status
}

pool_long_request :: proc() -> string {
	value := strings.repeat("v", 3072)
	defer delete(value)
	return strings.concatenate(
		{
			"POST /a HTTP/1.1\r\nHost: a\r\nX-Long: ",
			value,
			"\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		},
	)
}

pool_long_head_bytes :: proc(request: string) -> int {
	return strings.index(request, "\r\n\r\n") + 4
}

@(test)
pool_h1_buffers_at_exhaustion_answer_a_long_head_503_until_they_come_back :: proc(t: ^testing.T) {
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
	needs := Server_Memory_Shape{workers = 1, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1}, ws_session = ws_session_slot_bytes({}) or_else 0}
	run.config = {protocols = {.HTTP1}, memory_limit = server_memory_required(needs)}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	memory := server_memory(&run.s)
	testing.expect(t, memory.pools[SERVER_POOL_H1_BUFFER].count >= 6, "three slots a share")

	drain: Pool_Drain
	pools := []^budget.Sharded_Pool{&run.s._blocks.buffers}
	drain.pools = pools
	defer pool_drain_destroy(&drain)
	if !pool_drain_run(t, &r, &drain, false) {
		return
	}
	testing.expect_value(t, len(drain.held[0]), memory.pools[SERVER_POOL_H1_BUFFER].count)

	if socket, ok := pool_plain_dial(t, run.port); ok {
		short := "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
		testing.expect_value(t, pool_plain_exchange(socket, short, 2), 200)
		testing.expect_value(t, pool_plain_exchange(socket, long, 1), 503)
		buffer: [16]u8
		n, error := net.recv_tcp(socket, buffer[:])
		testing.expect(t, n == 0 || error != nil, "closed after the 503")
		net.close(socket)
	}

	if !pool_drain_run(t, &r, &drain, true) {
		return
	}
	if socket, ok := pool_plain_dial(t, run.port); ok {
		testing.expect_value(t, pool_plain_exchange(socket, long, 3), 200)
		net.close(socket)
	}
	for _ in 0 ..< 1000 {
		sync.lock(&run.s._mutex)
		open := len(run.s._connections)
		sync.unlock(&run.s._mutex)
		if open == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	memory = server_memory(&run.s)
	testing.expect_value(t, memory.pools[SERVER_POOL_H1_BUFFER].used, 0)
}

@(test)
pool_connections_at_exhaustion_hold_accept_until_a_slot_comes_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {protocols = {.HTTP1}, max_connections = 2}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_CONNECTION].count, 2)
	short := "GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
	held: [2]net.TCP_Socket
	for &socket in held {
		ok: bool
		socket, ok = pool_plain_dial(t, run.port)
		if !ok {
			return
		}
		testing.expect_value(t, pool_plain_exchange(socket, short, 1), 200)
	}
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_CONNECTION].used, 2)

	waiting, ok := pool_plain_dial(t, run.port)
	if !ok {
		return
	}
	defer net.close(waiting)
	_, _ = net.send_tcp(waiting, transmute([]u8)short)
	_ = net.set_option(waiting, .Receive_Timeout, 300 * time.Millisecond)
	buffer: [64]u8
	n, error := net.recv_tcp(waiting, buffer[:])
	testing.expectf(t, n == 0 && error != nil && error != .Connection_Closed, "held in the queue, neither served nor closed: %d, %v", n, error)

	net.close(held[0])
	_ = net.set_option(waiting, .Receive_Timeout, 10 * time.Second)
	text: [dynamic]u8
	defer delete(text)
	for !strings.contains(string(text[:]), "hello") {
		got, failed := net.recv_tcp(waiting, buffer[:])
		if failed != nil || got <= 0 {
			break
		}
		append(&text, ..buffer[:got])
	}
	testing.expectf(t, strings.has_prefix(string(text[:]), "HTTP/1.1 200"), "served once a slot came back: %q", string(text[:]))
	net.close(held[1])
}

pool_server_ws :: proc(run: ^Pool_Server, request: ^Server_Request, response: ^Server_Response) -> Resume_Result {
	if run.ws_open {
		if !request_closed(request) {
			return .Waiting
		}
		if !run.ws_leak {
			ws_session_destroy(&run.session)
			run.ws_open = false
		}
		return .Done
	}
	config := run.ws_config
	config.events.on_message = proc(s: ^WS_Session, message: ^WS_Message, user: rawptr) {
		_ = ws_session_message_send(s, message.kind, message.payload)
	}
	run.ws_error = ws_accept(request, response, {}, &run.session, config)
	if run.ws_error == nil {
		run.ws_open = true
		return .Waiting
	}
	_ = response_text(response, .Service_Unavailable if run.ws_error == .Capacity else .Bad_Request, "")
	return .Done
}

pool_ws_upgrade :: proc(socket: net.TCP_Socket) -> int {
	upgrade := "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, error := net.send_tcp(socket, transmute([]u8)upgrade); error != nil {
		return 0
	}
	text: [dynamic]u8
	defer delete(text)
	buffer: [1024]u8
	for !strings.contains(string(text[:]), "\r\n\r\n") {
		n, error := net.recv_tcp(socket, buffer[:])
		if error != nil || n <= 0 {
			return 0
		}
		append(&text, ..buffer[:n])
	}
	status, _ := strconv.parse_int(string(text[len("HTTP/1.1 "):][:3]))
	return status
}

pool_ws_echo :: proc(socket: net.TCP_Socket, payload: string) -> bool {
	assert(len(payload) <= 125)
	frame: [131]u8
	frame[0] = 0x81
	frame[1] = 0x80 | u8(len(payload))
	mask := [4]u8{1, 2, 3, 4}
	copy(frame[2:6], mask[:])
	for i in 0 ..< len(payload) {
		frame[6 + i] = payload[i] ~ mask[i % 4]
	}
	if _, error := net.send_tcp(socket, frame[:6 + len(payload)]); error != nil {
		return false
	}
	got: [dynamic]u8
	defer delete(got)
	buffer: [256]u8
	for len(got) < 2 + len(payload) {
		n, error := net.recv_tcp(socket, buffer[:])
		if error != nil || n <= 0 {
			return false
		}
		append(&got, ..buffer[:n])
	}
	return got[0] == 0x81 && int(got[1]) == len(payload) && string(got[2:][:len(payload)]) == payload
}

@(test)
pool_ws_sessions_refuse_at_exhaustion_and_above_the_planned_slot :: proc(t: ^testing.T) {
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
	sessions := server_memory(&run.s).pools[SERVER_POOL_WS_SESSION]
	testing.expect_value(t, sessions.stride, ws_session_slot_bytes({}) or_else 0)
	testing.expect(t, sessions.count > 0, "sessions planned")

	run.ws_config = {max_message_bytes = 4 * WS_DEFAULT_MESSAGE_BYTES, max_output_bytes = 4 * WS_DEFAULT_MESSAGE_BYTES}
	if socket, ok := pool_plain_dial(t, run.port); ok {
		testing.expect_value(t, pool_ws_upgrade(socket), 400)
		net.close(socket)
	}
	testing.expect_value(t, run.ws_error, Error(General_Error.Invalid_Config))
	run.ws_config = {}

	drain: Pool_Drain
	pools := []^budget.Sharded_Pool{&run.s._records_pools.sessions}
	drain.pools = pools
	defer pool_drain_destroy(&drain)
	if !pool_drain_run(t, &r, &drain, false) {
		return
	}
	testing.expect_value(t, len(drain.held[0]), sessions.count)
	if socket, ok := pool_plain_dial(t, run.port); ok {
		testing.expect_value(t, pool_ws_upgrade(socket), 503)
		net.close(socket)
	}
	testing.expect_value(t, run.ws_error, Error(.Capacity))

	if !pool_drain_run(t, &r, &drain, true) {
		return
	}
	if socket, ok := pool_plain_dial(t, run.port); ok {
		testing.expect_value(t, pool_ws_upgrade(socket), 101)
		testing.expect(t, pool_ws_echo(socket, "hello"), "echoed")
		testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_WS_SESSION].used, 1)
		net.close(socket)
	}
	for _ in 0 ..< 200 {
		if server_memory(&run.s).pools[SERVER_POOL_WS_SESSION].used == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_WS_SESSION].used, 0)
}

@(test)
pool_ws_session_destroyed_after_the_server_leaves_the_server_alone :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.ws, run.ws_leak = true, true
	run.config = {protocols = {.HTTP1}}
	if !pool_server_start(t, &r, run) {
		return
	}
	if socket, ok := pool_plain_dial(t, run.port); ok {
		testing.expect_value(t, pool_ws_upgrade(socket), 101)
		testing.expect(t, pool_ws_echo(socket, "hello"), "echoed")
		net.close(socket)
	}
	before := sync.atomic_load(&server_ws_sessions_leaked)
	server_shutdown(&run.s, {})
	testing.expect(t, sync.sema_wait_with_timeout(&run.done, 30 * time.Second), "the server retired")
	testing.expect_value(t, sync.atomic_load(&server_ws_sessions_leaked) - before, 1)
	testing.expect(t, ws_session_valid(&run.session), "the leaked session is still there")
	overflow := run.session._slot_pool.overflow
	testing.expect(t, overflow != nil, "the session's shard has an overflow")
	testing.expect(t, overflow != &run.s._records_pools.sessions.overflow, "the overflow is the released Server's")

	Late :: struct {
		task:    Task,
		session: ^WS_Session,
		done:    sync.Sema,
	}
	late := Late{session = &run.session}
	late.task = {
		data   = &late,
		resume = proc(data: rawptr) -> Resume_Result {
			late := cast(^Late)data
			ws_session_destroy(late.session)
			sync.post(&late.done)
			return .Done
		},
	}
	testing.expect(t, spawn(&r, &late.task) == nil, "the late destroy spawned")
	testing.expect(t, sync.sema_wait_with_timeout(&late.done, 10 * time.Second), "the late destroy ran")
	testing.expect(t, !ws_session_valid(&run.session), "the session ended")
	pools := run.s._records_pools
	testing.expect_value(t, pools.sessions.overflow.spares, 0)
	testing.expect(t, pools.sessions.overflow.spare == nil, "the slot went into the released Server")
	sync.mutex_lock(&server_ws_keeps_mu)
	testing.expect(t, server_ws_keeps == nil, "the kept sessions' pool outlived its last session")
	sync.mutex_unlock(&server_ws_keeps_mu)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

pool_partial_record :: proc(c: ^Pool_Client, length: int) -> bool {
	partial := [6]u8{0x17, 0x03, 0x03, u8(length >> 8), u8(length), 0}
	_, error := net.send_tcp(c.transport.socket, partial[:])
	return error == nil
}

pool_closed_within :: proc(c: ^Pool_Client, bound: time.Duration) -> bool {
	_ = net.set_option(c.transport.socket, .Receive_Timeout, bound)
	buffer: [64]u8
	for {
		n, error := net.recv_tcp(c.transport.socket, buffer[:])
		if error != nil {
			return !net_error_is_timeout(error)
		}
		if n == 0 {
			return true
		}
	}
}

net_error_is_timeout :: proc(error: net.TCP_Recv_Error) -> bool {
	return error == .Timeout || error == .Would_Block
}

@(test)
pool_tls_partial_record_is_cut_at_record_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls       = Accept_TLS_Config{certificates = {credentials.store}, record_timeout = 300 * time.Millisecond},
		protocols = {.HTTP1},
		http1     = {head_timeout = time.Minute, idle_timeout = time.Minute},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)

	c: Pool_Client
	if !pool_client_open(t, &c, run.port, &credentials.roots) {
		return
	}
	defer pool_client_close(&c)
	testing.expect(t, pool_client_get(&c, 1, len(run.body)), "served")
	started := time.tick_now()
	testing.expect(t, pool_partial_record(&c, 64), "the partial record sent")
	testing.expect(t, pool_closed_within(&c, 10 * time.Second), "the connection was cut")
	took := time.tick_since(started)
	testing.expectf(t, took >= 250 * time.Millisecond && took < 5 * time.Second, "cut after %v", took)
	for _ in 0 ..< 500 {
		sync.lock(&run.s._mutex)
		open := len(run.s._connections)
		sync.unlock(&run.s._mutex)
		if open == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].used, 0)
}

POOL_ATTACK_HOLD :: 5 * time.Minute
POOL_HONEST_PATIENCE :: POOL_ATTACK_HOLD - time.Minute

Pool_Attack_Client :: struct {
	port:     int,
	roots:    ^Cert_Pool,
	attacker: bool,
	patience: time.Duration,
	sent:     bool,
	served:   bool,
	done:     sync.Sema,
}

pool_attack_client_run :: proc(data: rawptr) {
	c := cast(^Pool_Attack_Client)data
	defer sync.post(&c.done)
	assert(c.patience > 0)
	client := new(Pool_Client)
	defer free(client)
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, c.port})
	if dialed != nil {
		return
	}
	_ = net.set_option(socket, .Receive_Timeout, c.patience)
	client.transport.socket = socket
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = c.roots.roots[:c.roots.count],
		next_protos = []string{ALPN_HTTP1},
	}
	if tls_api.client(&client.conn, net.tcp_connection(&client.transport), config) != nil {
		net.close(socket)
		return
	}
	defer pool_client_close(client)
	if tls_api.handshake_until(&client.conn, time.time_add(time.now(), c.patience)) != nil {
		return
	}
	if c.attacker {
		c.sent = pool_partial_record(client, 64)
		_ = pool_closed_within(client, POOL_ATTACK_HOLD)
		return
	}
	c.served = pool_client_get(client, 1, 5)
}

@(test)
pool_tls_partial_record_holders_cannot_keep_others_out :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 2 * POOL_ATTACK_HOLD)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 2, task_capacity = 256, io_capacity = 512}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	shape := Server_Memory_Shape {
		workers        = 2,
		request_bytes  = SERVER_DEFAULT_REQUEST_BYTES,
		protocols      = {.HTTP1},
		tls            = true,
		ws_session     = ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls                 = Accept_TLS_Config {
			certificates      = {credentials.store},
			record_timeout    = 5 * time.Minute,
			handshake_timeout = POOL_ATTACK_HOLD,
		},
		protocols           = {.HTTP1},
		memory_limit        = server_memory_required(shape),
		max_connections     = 64,
		record_wait_timeout = 5 * time.Minute,
		record_wait_shed    = 64,
		http1               = {head_timeout = POOL_ATTACK_HOLD, idle_timeout = POOL_ATTACK_HOLD},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	units := server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].count / TLS_UNIT_RECORDS
	ATTACKERS :: 24
	HONEST :: 8
	testing.expectf(t, units < ATTACKERS, "%d units for %d attackers", units, ATTACKERS)

	clients := make([]Pool_Attack_Client, ATTACKERS + HONEST)
	defer delete(clients)
	threads := make([]^thread.Thread, len(clients))
	defer delete(threads)
	for i in 0 ..< ATTACKERS {
		clients[i] = {port = run.port, roots = &credentials.roots, attacker = true, patience = POOL_ATTACK_HOLD}
		threads[i] = thread.create_and_start_with_data(&clients[i], pool_attack_client_run)
	}
	for _ in 0 ..< 3000 {
		if server_memory(&run.s).record_waits > 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, server_memory(&run.s).record_waits > 0, "the attackers never ran out of units")

	honest_began := time.tick_now()
	for i in ATTACKERS ..< len(clients) {
		clients[i] = {port = run.port, roots = &credentials.roots, patience = POOL_HONEST_PATIENCE}
		threads[i] = thread.create_and_start_with_data(&clients[i], pool_attack_client_run)
	}
	for i in ATTACKERS ..< len(clients) {
		c := &clients[i]
		left := max(POOL_HONEST_PATIENCE - time.tick_since(honest_began), time.Millisecond)
		testing.expect(t, sync.sema_wait_with_timeout(&c.done, left), "an honest client ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
		testing.expectf(t, c.served, "honest client %d served", i)
	}
	memory := server_memory(&run.s)
	testing.expect(t, memory.record_waits > 0, "no connection waited for a unit")
	testing.expect(t, memory.record_evictions > 0, "no holder was cut")
	testing.expect_value(t, memory.record_wait_cuts, 0)

	server_shutdown(&run.s, deadline_after(&r, time.Second))
	for i in 0 ..< ATTACKERS {
		testing.expect(t, sync.sema_wait_with_timeout(&clients[i].done, 60 * time.Second), "an attacker ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
	}
}

pool_client_hello :: proc(t: ^testing.T, roots: ^Cert_Pool) -> [dynamic]u8 {
	wire := make([dynamic]u8)
	conn := new(tls_api.Conn)
	defer free(conn)
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{ALPN_HTTP1},
	}
	silent := net.Connection {
		data = &wire,
		read = proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
			return 0, net.TCP_Recv_Error.Timeout
		},
		write = proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
			append(cast(^[dynamic]u8)data, ..src)
			return len(src), nil
		},
		close = proc(data: rawptr) -> net.Network_Error {return nil},
	}
	testing.expect(t, tls_api.client(conn, silent, config) == nil, "the TLS client began")
	testing.expect(t, tls_api.handshake(conn) != nil, "no server answered the client")
	_ = tls_api.conn_close(conn)
	assert(len(wire) > 5 && wire[0] == 0x16)
	resize(&wire, 5 + (int(wire[3]) << 8 | int(wire[4])))
	return wire
}

pool_silent_handshake :: proc(t: ^testing.T, port: int, hello: []u8) -> (net.TCP_Socket, bool) {
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return 0, false
	}
	_, sent := net.send_tcp(socket, hello)
	return socket, testing.expectf(t, sent == nil, "the hello: %v", sent)
}

pool_handshake_answered :: proc(socket: net.TCP_Socket, guard: time.Duration) -> bool {
	_ = net.set_option(socket, .Receive_Timeout, guard)
	first: [1]u8
	n, error := net.recv_tcp(socket, first[:])
	return error == nil && n == 1 && first[0] == 0x16
}

@(test)
pool_tls_silent_handshakes_leave_the_records_to_others :: proc(t: ^testing.T) {
	GUARD :: 60 * time.Second
	SILENT :: 48
	testing.set_fail_timeout(t, 3 * GUARD)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 2, task_capacity = 256, io_capacity = 512}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	shape := Server_Memory_Shape {
		workers        = 2,
		request_bytes  = SERVER_DEFAULT_REQUEST_BYTES,
		protocols      = {.HTTP1},
		tls            = true,
		ws_session     = ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls                   = Accept_TLS_Config {
			certificates      = {credentials.store},
			handshake_timeout = POOL_ATTACK_HOLD,
		},
		min_handshake_timeout = POOL_ATTACK_HOLD,
		protocols             = {.HTTP1},
		memory_limit          = server_memory_required(shape),
		max_connections       = 64,
		record_wait_timeout   = POOL_ATTACK_HOLD,
		record_wait_shed      = 64,
		http1                 = {head_timeout = POOL_ATTACK_HOLD, idle_timeout = POOL_ATTACK_HOLD},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	units := server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].count / TLS_UNIT_RECORDS
	testing.expectf(t, units < SILENT, "%d units for %d silent clients", units, SILENT)

	connected, newcomer: Pool_Client
	if !pool_client_open(t, &connected, run.port, &credentials.roots) {
		return
	}
	defer pool_client_close(&connected)
	testing.expect(t, pool_client_get(&connected, 1, len(run.body)), "served before")

	hello := pool_client_hello(t, &credentials.roots)
	defer delete(hello)
	silent := make([dynamic]net.TCP_Socket)
	defer {
		for socket in silent do net.close(socket)
		delete(silent)
	}
	for _ in 0 ..< SILENT {
		socket, opened := pool_silent_handshake(t, run.port, hello[:])
		append(&silent, socket)
		if !opened do return
	}
	for socket, i in silent {
		if !testing.expectf(t, pool_handshake_answered(socket, GUARD), "silent client %d of %d got no answer", i, SILENT) {
			return
		}
	}

	testing.expect(t, server_lockout_await(&run.s, SILENT, GUARD), "the silent handshakes stay open")
	used := -1
	for began := time.tick_now(); used != 0 && time.tick_since(began) < GUARD; {
		time.sleep(time.Millisecond)
		used = server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].used
	}
	testing.expectf(t, used == 0, "%d records held by clients that say nothing", used)
	testing.expect(t, pool_client_get(&connected, 1, len(run.body)), "a connected client was served")
	if pool_client_open(t, &newcomer, run.port, &credentials.roots) {
		testing.expect(t, pool_client_get(&newcomer, 1, len(run.body)), "a new client was served")
	}
	pool_client_close(&newcomer)
	testing.expect_value(t, server_memory(&run.s).record_evictions, 0)
}

@(test)
pool_tls_record_wait_is_cut_at_record_wait_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls                 = Accept_TLS_Config{certificates = {credentials.store}},
		protocols           = {.HTTP1},
		record_wait_timeout = 300 * time.Millisecond,
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)

	drain: Pool_Drain
	pools := []^budget.Sharded_Pool{&run.s._records.records, &run.s._records.batches}
	drain.pools = pools
	defer pool_drain_destroy(&drain)
	if !pool_drain_run(t, &r, &drain, false) {
		return
	}

	h := new(Pool_Handshake)
	defer free(h)
	h.port, h.roots = run.port, &credentials.roots
	started := time.tick_now()
	worker := pool_handshake_start(h)
	testing.expect(t, sync.sema_wait_with_timeout(&h.done, 30 * time.Second), "the handshake ended")
	took := time.tick_since(started)
	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, h.error != nil, "the handshake went through with no record")
	testing.expectf(t, took >= 250 * time.Millisecond && took < 10 * time.Second, "cut after %v", took)
	pool_client_close(&h.client)
	memory := server_memory(&run.s)
	testing.expect_value(t, memory.record_wait_cuts, 1)
	testing.expect(t, memory.record_waits >= 1, "the wait was counted")

	if !pool_drain_run(t, &r, &drain, true) {
		return
	}
	c: Pool_Client
	if pool_client_open(t, &c, run.port, &credentials.roots) {
		testing.expect(t, pool_client_get(&c, 1, len(run.body)), "served once the records are back")
	}
	pool_client_close(&c)
}

Pool_Trickle :: struct {
	inner: net.Connection,
	chunk: int,
	lead:  int,
	gap:   time.Duration,
	due:   time.Tick,
	on:    bool,
}

pool_trickle_connection :: proc(p: ^Pool_Trickle) -> net.Connection {
	return {
		data = p,
		read = proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
			p := cast(^Pool_Trickle)data
			return p.inner.read(p.inner.data, dst)
		},
		write = proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
			p := cast(^Pool_Trickle)data
			if !p.on {
				return p.inner.write(p.inner.data, src)
			}
			for at := 0; at < len(src); {
				size := max(p.chunk, p.lead) if at == 0 else p.chunk
				part := src[at:min(at + size, len(src))]
				for sent := 0; sent < len(part); {
					n, error := p.inner.write(p.inner.data, part[sent:])
					if error != nil do return at + sent, error
					sent += n
				}
				at += len(part)
				if p.due == {} do p.due = time.tick_now()
				p.due = time.tick_add(p.due, p.gap)
				time.sleep(max(time.tick_diff(time.tick_now(), p.due), 0))
			}
			return len(src), nil
		},
		close = proc(data: rawptr) -> net.Network_Error {
			p := cast(^Pool_Trickle)data
			return p.inner.close(p.inner.data)
		},
		set_read_deadline = proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
			p := cast(^Pool_Trickle)data
			return p.inner.set_read_deadline(p.inner.data, deadline)
		},
		set_write_deadline = proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
			p := cast(^Pool_Trickle)data
			return p.inner.set_write_deadline(p.inner.data, deadline)
		},
	}
}

Pool_Uploader :: struct {
	port:    int,
	roots:   ^Cert_Pool,
	chunk:   int,
	lead:    int,
	gap:     time.Duration,
	body:    int,
	piece:   int,
	pad:     int,
	gated:   bool,
	gate:    sync.Sema,
	served:  bool,
	cut:     bool,
	done:    sync.Sema,
}

pool_uploader_run :: proc(data: rawptr) {
	u := cast(^Pool_Uploader)data
	defer sync.post(&u.done)
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, u.port})
	if dialed != nil do return
	_ = net.set_option(socket, .Receive_Timeout, 60 * time.Second)
	transport := net.TCP_Connection{socket = socket}
	trickle := Pool_Trickle {
		inner = net.tcp_connection(&transport),
		chunk = u.chunk,
		lead  = u.lead,
		gap   = u.gap,
	}
	conn: tls_api.Conn
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = u.roots.roots[:u.roots.count],
		next_protos = []string{ALPN_HTTP1},
	}
	if tls_api.client(&conn, pool_trickle_connection(&trickle), config) != nil {
		net.close(socket)
		return
	}
	defer tls_api.conn_close(&conn)
	if tls_api.handshake_until(&conn, time.time_add(time.now(), 60 * time.Second)) != nil do return
	pad := strings.repeat("p", u.pad, context.temp_allocator)
	head := fmt.tprintf("POST /up?%s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", pad, u.body)
	trickle.on = true
	if _, error := tls_api.write(&conn, transmute([]u8)head); error != nil {
		u.cut = true
		return
	}
	if u.gated {
		sync.wait(&u.gate)
		trickle.due = {}
	}
	storage: [16384]u8
	piece := storage[:u.piece if u.piece > 0 else 200]
	for sent := 0; sent < u.body; sent += len(piece) {
		if _, error := tls_api.write(&conn, piece[:min(len(piece), u.body - sent)]); error != nil {
			u.cut = true
			return
		}
	}
	trickle.on = false
	buffer: [512]u8
	n, error := tls_api.read(&conn, buffer[:])
	u.served = error == nil && n > 12 && string(buffer[:12]) == "HTTP/1.1 200"
	u.cut = !u.served
}

pool_pressure_run :: proc(t: ^testing.T, uploaders: []^Pool_Uploader) {
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 256, io_capacity = 512}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	shape := Server_Memory_Shape {
		workers        = 1,
		request_bytes  = SERVER_DEFAULT_REQUEST_BYTES,
		protocols      = {.HTTP1},
		tls            = true,
		ws_session     = ws_session_slot_bytes({}) or_else 0,
		connections    = 96,
	}
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.read_body = true
	run.config = {
		tls                 = Accept_TLS_Config {
			certificates      = {credentials.store},
			record_timeout    = 5 * time.Minute,
			handshake_timeout = time.Minute,
		},
		protocols           = {.HTTP1},
		memory_limit        = server_memory_required(shape),
		max_connections     = 96,
		record_wait_timeout = 5 * time.Minute,
		http1               = {head_timeout = time.Minute, idle_timeout = time.Minute, body_timeout = time.Minute, min_transfer_rate = 1},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	units := server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].count / TLS_UNIT_RECORDS
	testing.expectf(t, units >= len(uploaders) + 1, "%d units", units)
	threads := make([]^thread.Thread, len(uploaders))
	defer delete(threads)
	for u, i in uploaders {
		u.port, u.roots, u.gated = run.port, &credentials.roots, true
		threads[i] = thread.create_and_start_with_data(u, pool_uploader_run)
	}
	under_way := pool_uploads_under_way(&run.s, len(uploaders), 60 * time.Second)
	testing.expect(t, under_way, "an uploader had neither a unit nor an exchange before the pressure")
	drain: Pool_Drain
	pools := []^budget.Sharded_Pool{&run.s._records.records}
	drain.pools = pools
	defer pool_drain_destroy(&drain)
	_ = pool_drain_run(t, &r, &drain, false)
	newcomers := make([]Pool_Attack_Client, 3 * units)
	defer delete(newcomers)
	newcomer_threads := make([]^thread.Thread, len(newcomers))
	defer delete(newcomer_threads)
	for i in 0 ..< len(newcomers) {
		newcomers[i] = {port = run.port, roots = &credentials.roots, patience = time.Minute}
		newcomer_threads[i] = thread.create_and_start_with_data(&newcomers[i], pool_attack_client_run)
	}
	pool_uploads_release(t, &run.s, uploaders)
	for u, i in uploaders {
		testing.expect(t, sync.sema_wait_with_timeout(&u.done, 90 * time.Second), "an uploader ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
	}
	testing.expect(t, server_memory(&run.s).record_evictions > 0, "no holder was cut")
	_ = pool_drain_run(t, &r, &drain, true)
	server_shutdown(&run.s, deadline_after(&r, time.Second))
	for i in 0 ..< len(newcomers) {
		testing.expect(t, sync.sema_wait_with_timeout(&newcomers[i].done, 60 * time.Second), "a client ended")
		thread.join(newcomer_threads[i])
		thread.destroy(newcomer_threads[i])
	}
}

@(test)
pool_tls_record_eviction_spares_a_slow_transfer_above_the_floor :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 240 * time.Second)
	steady := Pool_Uploader{chunk = 16384, gap = 100 * time.Millisecond, body = 8 * 1024}
	dribbler := Pool_Uploader{chunk = 1, gap = 200 * time.Millisecond, body = 8 * 1024, pad = 1024}
	uploaders := [2]^Pool_Uploader{&steady, &dribbler}
	pool_pressure_run(t, uploaders[:])
	testing.expect(t, dribbler.cut && !dribbler.served, "the dribbler below the floor kept its unit")
	testing.expect(t, steady.served && !steady.cut, "the steady uploader above the floor was cut")
}

@(test)
pool_tls_record_eviction_counts_a_large_record_as_it_comes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 240 * time.Second)
	large := Pool_Uploader {
		chunk = 100,
		lead  = 8192,
		gap   = 50 * time.Millisecond,
		body  = 20 * 1024,
		piece = 16384,
	}
	dribbler := Pool_Uploader{chunk = 1, gap = 200 * time.Millisecond, body = 8 * 1024, pad = 1024}
	uploaders := [2]^Pool_Uploader{&large, &dribbler}
	pool_pressure_run(t, uploaders[:])
	testing.expect(t, dribbler.cut && !dribbler.served, "the dribbler below the floor kept its unit")
	testing.expect(t, large.served && !large.cut, "the large-record uploader was cut")
}

@(test)
pool_tls_exchanges_under_way_outlast_new_demand :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 2, task_capacity = 256, io_capacity = 512}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	shape := Server_Memory_Shape {
		workers        = 2,
		request_bytes  = SERVER_DEFAULT_REQUEST_BYTES,
		protocols      = {.HTTP1},
		tls            = true,
		ws_session     = ws_session_slot_bytes({}) or_else 0,
		connections    = 96,
	}
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.read_body = true
	run.config = {
		tls                 = Accept_TLS_Config {
			certificates      = {credentials.store},
			record_timeout    = 5 * time.Minute,
			handshake_timeout = time.Minute,
		},
		protocols           = {.HTTP1},
		memory_limit        = server_memory_required(shape),
		max_connections     = 96,
		record_wait_timeout = 5 * time.Minute,
		http1               = {head_timeout = time.Minute, idle_timeout = time.Minute, body_timeout = time.Minute, min_transfer_rate = 1},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	units := server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].count / TLS_UNIT_RECORDS

	upload := new(Pool_Uploader)
	defer free(upload)
	upload^ = {port = run.port, roots = &credentials.roots, chunk = 16384, gap = 20 * time.Millisecond, body = 64 * 4096, piece = 4096, gated = true}
	upload_thread := thread.create_and_start_with_data(upload, pool_uploader_run)
	testing.expect(t, pool_exchange_under_way(&run.s, 60 * time.Second), "the upload began its exchange")

	ATTACKERS :: 80
	testing.expectf(t, ATTACKERS > 3 * units, "%d units for %d attackers", units, ATTACKERS)
	attackers := make([]Pool_Attack_Client, ATTACKERS)
	defer delete(attackers)
	attack_threads := make([]^thread.Thread, ATTACKERS)
	defer delete(attack_threads)
	for i in 0 ..< ATTACKERS {
		attackers[i] = {port = run.port, roots = &credentials.roots, attacker = true, patience = time.Minute}
		attack_threads[i] = thread.create_and_start_with_data(&attackers[i], pool_attack_client_run)
	}

	testing.expect(t, pool_sheds_begun(&run.s, 60 * time.Second), "no newcomer was shed")
	sync.post(&upload.gate)
	testing.expect(t, sync.sema_wait_with_timeout(&upload.done, 60 * time.Second), "the upload ended")
	thread.join(upload_thread)
	thread.destroy(upload_thread)
	testing.expect(t, upload.served && !upload.cut, "the upload was cut or shed")
	server_shutdown(&run.s, deadline_after(&r, time.Second))
	for i in 0 ..< ATTACKERS {
		testing.expect(t, sync.sema_wait_with_timeout(&attackers[i].done, 60 * time.Second), "an attacker ended")
		thread.join(attack_threads[i])
		thread.destroy(attack_threads[i])
	}
}

pool_uploads_under_way :: proc(s: ^Server, uploads: int, limit: time.Duration) -> bool {
	start := time.tick_now()
	for time.tick_since(start) < limit {
		sync.lock(&s._mutex)
		under_way := 0
		for conn in s._connections {
			holds := sync.atomic_load(&conn.unit_until) != 0
			if conn.phase == .Serve_H1 && (holds || conn._records.established) do under_way += 1
		}
		sync.unlock(&s._mutex)
		if under_way == uploads do return true
		time.sleep(5 * time.Millisecond)
	}

	return false
}

pool_uploads_release :: proc(t: ^testing.T, s: ^Server, uploaders: []^Pool_Uploader) {
	for _ in 0 ..< 6000 {
		if server_memory(s).record_waits > 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, server_memory(s).record_waits > 0, "no newcomer waited for a unit")
	for u in uploaders do sync.post(&u.gate)
}

pool_sheds_begun :: proc(s: ^Server, limit: time.Duration) -> bool {
	start := time.tick_now()
	for time.tick_since(start) < limit {
		if server_memory(s).record_wait_sheds > 0 do return true
		time.sleep(5 * time.Millisecond)
	}

	return false
}

pool_exchange_under_way :: proc(s: ^Server, limit: time.Duration) -> bool {
	start := time.tick_now()
	for time.tick_since(start) < limit {
		sync.lock(&s._mutex)
		under_way := false
		for conn in s._connections {
			under_way ||= conn._records.established
		}
		sync.unlock(&s._mutex)
		if under_way do return true
		time.sleep(5 * time.Millisecond)
	}

	return false
}

pool_wrong_task_calls: int

@(test)
pool_ws_bound_session_refuses_a_destroy_from_no_task :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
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
	if !ok do return
	testing.expect_value(t, pool_ws_upgrade(socket), 101)
	testing.expect(t, pool_ws_echo(socket, "before"), "echoed")
	wrong_task_probe = proc(name: string) {
		sync.atomic_add(&pool_wrong_task_calls, 1)
	}
	ws_session_destroy(&run.session)
	wrong_task_probe = nil
	testing.expect_value(t, sync.atomic_load(&pool_wrong_task_calls), 1)
	testing.expect(t, ws_session_valid(&run.session), "destroyed from no task")
	testing.expect(t, pool_ws_echo(socket, "after"), "the session ended")
	net.close(socket)
}

pool_h2_frame :: proc(out: ^[dynamic]u8, kind, flags: u8, stream: u32, payload: []u8) {
	length := len(payload)
	append(out, u8(length >> 16), u8(length >> 8), u8(length), kind, flags)
	append(out, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream))
	append(out, ..payload)
}

pool_h2_read_until :: proc(c: ^Pool_Client, kind, flags: u8) -> bool {
	buffer: [16384]u8
	for {
		at := 0
		for len(c.text) - at >= 9 {
			length := int(c.text[at]) << 16 | int(c.text[at + 1]) << 8 | int(c.text[at + 2])
			if len(c.text) - at < 9 + length do break
			if c.text[at + 3] == kind && c.text[at + 4] & flags == flags {
				remove_range(&c.text, 0, at + 9 + length)
				return true
			}
			at += 9 + length
		}
		n, error := tls_api.read(&c.conn, buffer[:])
		if error != nil || n <= 0 {
			return false
		}
		append(&c.text, ..buffer[:n])
	}
}

pool_slot_heap :: proc(s: ^Server) -> (live, spilled: int, ok: bool) {
	sync.lock(&s._mutex)
	defer sync.unlock(&s._mutex)
	if len(s._connections) != 1 {
		return
	}
	heap := &server_h2_slot(s._connections[0]).heap
	return budget.slot_heap_live(heap), heap.refused, true
}

@(test)
pool_h2_connection_over_tls_holds_no_heap_outside_its_slot :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls       = Accept_TLS_Config{certificates = {credentials.store}},
		protocols = {.HTTP1, .HTTP2},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	stride := server_memory(&run.s).pools[SERVER_POOL_CONNECTION].stride
	testing.expect_value(t, stride, server_connection_stride(server_memory_shape(run.s._config, 1)))
	before := server_memory(&run.s).used_bytes

	c: Pool_Client
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return
	}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	c.transport.socket = socket
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = credentials.roots.roots[:credentials.roots.count],
		next_protos = []string{"h2"},
	}
	testing.expect(t, tls_api.client(&c.conn, net.tcp_connection(&c.transport), config) == nil)
	handshake := tls_api.handshake_until(&c.conn, time.time_add(time.now(), 10 * time.Second))
	if !testing.expectf(t, handshake == nil, "handshake: %v", handshake) {
		return
	}
	defer pool_client_close(&c)
	wire: [dynamic]u8
	defer delete(wire)
	append(&wire, ..transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	pool_h2_frame(&wire, 4, 0, 0, nil)
	_, _ = tls_api.write(&c.conn, wire[:])
	testing.expect(t, pool_h2_read_until(&c, 4, 0), "the server's SETTINGS")
	clear(&wire)
	pool_h2_frame(&wire, 4, 1, 0, nil)
	_, _ = tls_api.write(&c.conn, wire[:])
	testing.expect(t, pool_h2_read_until(&c, 4, 1), "the ACK of ours")
	time.sleep(100 * time.Millisecond)

	live, spilled, found := pool_slot_heap(&run.s)
	testing.expect(t, found, "one connection")
	testing.expect(t, live > 0, "the connection's state lives in its slot")
	testing.expect_value(t, spilled, 0)
	pools := &run.s._records_pools
	edges := i64(2 * budget.system_page_bytes())
	h2 := server_memory(&run.s).pools[SERVER_POOL_H2_CONNECTION].stride
	slot := pools.connection.overflow.demand.bytes
	testing.expectf(t, abs(slot - i64(stride)) <= edges, "%d octets for a slot of %d", slot, stride)
	own := pools.h2.overflow.demand.bytes
	testing.expectf(t, abs(own - i64(h2)) <= edges, "%d octets for an HTTP/2 slot of %d", own, h2)
	slot += own
	testing.expect_value(t, server_memory(&run.s).used_bytes, before + slot)

	head := []u8{0x82, 0x87, 0x84, 0x41, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'}
	for i in 0 ..< 3 {
		clear(&wire)
		pool_h2_frame(&wire, 1, 5, u32(2 * i + 1), head)
		_, _ = tls_api.write(&c.conn, wire[:])
		testing.expectf(t, pool_h2_read_until(&c, 0, 1), "response %d", i)
	}
	time.sleep(100 * time.Millisecond)

	live_after, spilled_after, _ := pool_slot_heap(&run.s)
	testing.expect_value(t, spilled_after, 0)
	testing.expect(t, live_after >= live, "the slot's heap serves the requests")
	memory := server_memory(&run.s)
	testing.expect_value(t, memory.used_bytes, before + slot)
	testing.expect_value(t, memory.pools[SERVER_POOL_TLS_RECORD].used, 0)
	testing.expect_value(t, memory.pools[SERVER_POOL_TLS_BATCH].used, 0)
}

@(test)
pool_h2_buffers_at_exhaustion_stop_reading_until_one_comes_back :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls       = Accept_TLS_Config{certificates = {credentials.store}},
		protocols = {.HTTP1, .HTTP2},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)

	c: Pool_Client
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return
	}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	c.transport.socket = socket
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = credentials.roots.roots[:credentials.roots.count],
		next_protos = []string{"h2"},
	}
	testing.expect(t, tls_api.client(&c.conn, net.tcp_connection(&c.transport), config) == nil)
	handshake := tls_api.handshake_until(&c.conn, time.time_add(time.now(), 10 * time.Second))
	if !testing.expectf(t, handshake == nil, "handshake: %v", handshake) {
		return
	}
	defer pool_client_close(&c)
	wire: [dynamic]u8
	defer delete(wire)
	append(&wire, ..transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	pool_h2_frame(&wire, 4, 0, 0, nil)
	_, _ = tls_api.write(&c.conn, wire[:])
	testing.expect(t, pool_h2_read_until(&c, 4, 0), "the server's SETTINGS")
	clear(&wire)
	pool_h2_frame(&wire, 4, 1, 0, nil)
	_, _ = tls_api.write(&c.conn, wire[:])
	testing.expect(t, pool_h2_read_until(&c, 4, 1), "the ACK of ours")
	time.sleep(100 * time.Millisecond)

	drain: Pool_Drain
	drain.pools = []^budget.Sharded_Pool{&run.s._blocks.h2_buffers}
	defer pool_drain_destroy(&drain)
	if !pool_drain_run(t, &r, &drain, false) {
		return
	}
	testing.expect(t, len(drain.held[0]) > 0, "the pool drained")
	before := server_memory(&run.s)

	head := []u8{0x82, 0x87, 0x84, 0x41, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'}
	clear(&wire)
	pool_h2_frame(&wire, 1, 5, 1, head)
	_, _ = tls_api.write(&c.conn, wire[:])
	time.sleep(300 * time.Millisecond)

	during := server_memory(&run.s)
	testing.expect_value(t, during.used_bytes, before.used_bytes)
	testing.expect_value(t, during.pools[SERVER_POOL_TLS_RECORD].used, 0)
	testing.expect_value(t, during.pools[SERVER_POOL_H2_BUFFER].used, before.pools[SERVER_POOL_H2_BUFFER].used)
	testing.expect_value(t, server_h2_slot(run.s._connections[0]).heap.refused, 0)
	testing.expect(t, sync.atomic_load(&run.s._connections[0].h2._driver.buffer_waits), "the connection waits for a buffer")

	if !pool_drain_run(t, &r, &drain, true, 1) {
		return
	}
	testing.expect(t, pool_h2_read_until(&c, 0, 1), "answered once a buffer came back")
	if !pool_drain_run(t, &r, &drain, true) {
		return
	}
	time.sleep(100 * time.Millisecond)
	after := server_memory(&run.s)
	testing.expect_value(t, after.used_bytes, before.used_bytes)
	testing.expect_value(t, after.pools[SERVER_POOL_H2_BUFFER].used, 0)
	testing.expect_value(t, after.pools[SERVER_POOL_TLS_RECORD].used, 0)
}


pool_h2_open :: proc(t: ^testing.T, c: ^Pool_Client, run: ^Pool_Server, roots: ^Cert_Pool) -> bool {
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, run.port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return false
	}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	c.transport.socket = socket
	config := tls_api.Config {
		server_name = "synthetic.invalid",
		root_cas    = roots.roots[:roots.count],
		next_protos = []string{"h2"},
	}
	testing.expect(t, tls_api.client(&c.conn, net.tcp_connection(&c.transport), config) == nil)
	handshake := tls_api.handshake_until(&c.conn, time.time_add(time.now(), 10 * time.Second))
	if !testing.expectf(t, handshake == nil, "handshake: %v", handshake) {
		return false
	}
	wire: [dynamic]u8
	defer delete(wire)
	append(&wire, ..transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	pool_h2_frame(&wire, 4, 0, 0, nil)
	_, _ = tls_api.write(&c.conn, wire[:])
	if !testing.expect(t, pool_h2_read_until(c, 4, 0), "the server's SETTINGS") {
		return false
	}
	clear(&wire)
	pool_h2_frame(&wire, 4, 1, 0, nil)
	_, _ = tls_api.write(&c.conn, wire[:])
	return testing.expect(t, pool_h2_read_until(c, 4, 1), "the ACK of ours")
}

pool_h2_count_until :: proc(c: ^Pool_Client, want: int) -> (ends, refused: int) {
	buffer: [16384]u8
	for ends + refused < want {
		for len(c.text) >= 9 {
			length := int(c.text[0]) << 16 | int(c.text[1]) << 8 | int(c.text[2])
			if len(c.text) < 9 + length do break
			kind, flags := c.text[3], c.text[4]
			if kind == 0 && flags & 1 == 1 do ends += 1
			if kind == 3 && length == 4 && c.text[12] == 7 do refused += 1
			remove_range(&c.text, 0, 9 + length)
		}
		if ends + refused >= want do break
		n, error := tls_api.read(&c.conn, buffer[:])
		if error != nil || n <= 0 do break
		append(&c.text, ..buffer[:n])
	}
	return
}

pool_h2_tls_server :: proc(t: ^testing.T, r: ^Runtime, run: ^Pool_Server) -> bool {
	if !testing.expect(t, init(r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return false
	}
	testing.expect(t, start(r) == nil)
	run.body = transmute([]u8)string("hello")
	run.read_body = true
	return pool_server_start(t, r, run)
}

pool_h2_open_streams :: proc(c: ^Pool_Client, first, count: int) {
	head := []u8{0x83, 0x87, 0x84, 0x41, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'}
	wire: [dynamic]u8
	defer delete(wire)
	for i in 0 ..< count {
		pool_h2_frame(&wire, 1, 4, u32(2 * (first + i) + 1), head)
	}
	_, _ = tls_api.write(&c.conn, wire[:])
}

pool_h2_end_streams :: proc(c: ^Pool_Client, first, count: int) {
	body: [1000]u8
	wire: [dynamic]u8
	defer delete(wire)
	for i in 0 ..< count {
		pool_h2_frame(&wire, 0, 1, u32(2 * (first + i) + 1), body[:])
	}
	_, _ = tls_api.write(&c.conn, wire[:])
}

pool_h2_settle :: proc(s: ^Server, heap: ^budget.Slot_Heap) {
	for _ in 0 ..< 200 {
		if budget.slot_heap_held(heap) == 0 && server_memory(s).pools[SERVER_POOL_REQUEST_BLOCK].used == 0 {
			return
		}
		time.sleep(10 * time.Millisecond)
	}
}

@(test)
pool_h2_streams_without_a_request_block_are_refused_without_allocating :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	run := new(Pool_Server)
	defer free(run)
	certificates := []^Certificate{credentials.store}
	run.config = {
		tls       = Accept_TLS_Config{certificates = certificates},
		protocols = {.HTTP1, .HTTP2},
	}
	if !pool_h2_tls_server(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	c: Pool_Client
	defer pool_client_close(&c)
	if !pool_h2_open(t, &c, run, &credentials.roots) {
		return
	}
	time.sleep(100 * time.Millisecond)
	heap := &server_h2_slot(run.s._connections[0]).heap

	drain: Pool_Drain
	drain.pools = []^budget.Sharded_Pool{&run.s._blocks.blocks}
	defer pool_drain_destroy(&drain)
	if !pool_drain_run(t, &r, &drain, false) {
		return
	}
	testing.expect(t, len(drain.held[0]) > 0, "the request blocks are all taken")
	before := server_memory(&run.s).used_bytes

	asked := 20
	pool_h2_open_streams(&c, 0, asked)
	time.sleep(300 * time.Millisecond)
	pool_h2_end_streams(&c, 0, asked)
	ends, refused := pool_h2_count_until(&c, asked)
	testing.expect_value(t, refused, asked)
	testing.expect_value(t, ends, 0)
	testing.expect(t, heap.refused > 0, "the slot refused what it could not hold")
	testing.expect_value(t, budget.slot_heap_held(heap), 0)
	time.sleep(100 * time.Millisecond)
	testing.expect_value(t, server_memory(&run.s).used_bytes, before)

	if !pool_drain_run(t, &r, &drain, true) {
		return
	}
	pool_h2_open_streams(&c, asked, 1)
	pool_h2_end_streams(&c, asked, 1)
	again, _ := pool_h2_count_until(&c, 1)
	testing.expect_value(t, again, 1)
}

@(test)
pool_h2_blocks_go_back_when_the_streams_close :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	run := new(Pool_Server)
	defer free(run)
	certificates := []^Certificate{credentials.store}
	run.config = {
		tls       = Accept_TLS_Config{certificates = certificates},
		protocols = {.HTTP1, .HTTP2},
	}
	if !pool_h2_tls_server(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	c: Pool_Client
	defer pool_client_close(&c)
	if !pool_h2_open(t, &c, run, &credentials.roots) {
		return
	}
	time.sleep(100 * time.Millisecond)
	heap := &server_h2_slot(run.s._connections[0]).heap
	pool_h2_open_streams(&c, 0, 1)
	pool_h2_end_streams(&c, 0, 1)
	first, _ := pool_h2_count_until(&c, 1)
	testing.expect_value(t, first, 1)
	time.sleep(100 * time.Millisecond)
	idle := budget.slot_heap_live(heap)
	before := server_memory(&run.s).used_bytes

	asked := 40
	pool_h2_open_streams(&c, 1, asked)
	time.sleep(300 * time.Millisecond)
	held := budget.slot_heap_held(heap)
	testing.expect(t, held > 0, "the open streams hold blocks of the heap")
	counted := budget.block_tally_read(&run.s._connections[0].h2._tally)
	testing.expect(t, counted.blocks >= held + asked)
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_REQUEST_BLOCK].used, counted.blocks)
	pool_h2_end_streams(&c, 1, asked)
	ends, refused := pool_h2_count_until(&c, asked)
	testing.expect_value(t, ends, asked)
	testing.expect_value(t, refused, 0)

	pool_h2_settle(&run.s, heap)
	testing.expect_value(t, budget.slot_heap_held(heap), 0)
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_REQUEST_BLOCK].used, 0)
	testing.expect_value(t, budget.slot_heap_live(heap), idle)
	testing.expect_value(t, heap.refused, 0)
	testing.expect_value(t, server_memory(&run.s).used_bytes, before)
}

POOL_SECRET :: "a cookie nobody else may ever see"

@(no_sanitize_address)
pool_secret_find :: proc(memory: []u8, from: int) -> int {
	secret := transmute([]u8)string(POOL_SECRET)

	#no_bounds_check for at := from; at + len(secret) <= len(memory); at += 1 {
		if at % 8 == 0 && (cast(^u64)&memory[at])^ == 0 {
			at += 7
			continue
		}

		same := 0
		for same < len(secret) && memory[at + same] == secret[same] do same += 1
		if same == len(secret) do return at
	}

	return -1
}

pool_secret_holders :: proc(s: ^Server) -> string {
	region := s._region.base[:s._region.reserved_bytes]
	offsets: [SERVER_POOLS]i64
	_, valid := budget.memory_plan_layout({specs = s._plan.specs[:]}, offsets[:])
	assert(valid)
	holders := strings.builder_make(context.temp_allocator)

	for spec, i in s._plan.specs {
		pool := region[offsets[i]:][:spec.stride * spec.count]
		blocks, last := 0, -1

		for at := pool_secret_find(pool, 0); at >= 0; at = pool_secret_find(pool, at + 1) {
			if at / spec.stride != last do blocks += 1
			last = at / spec.stride
		}

		if blocks > 0 do fmt.sbprintf(&holders, "%d of %s ", blocks, spec.name)
	}

	return strings.to_string(holders)
}

pool_secret_echo :: proc(request: ^Server_Request, response: ^Server_Response, run: ^Pool_Server) -> Resume_Result {
	Echo :: struct {
		body: [8192]u8,
		size: int,
	}
	if run.ws do return pool_server_ws(run, request, response)
	if request_closed(request) do return .Done
	echo := cast(^Echo)request.user
	if echo == nil {
		echo = new(Echo, request_allocator(request))
		request.user = echo
	}
	for {
		n, error := request_body_read(request, echo.body[echo.size:])
		echo.size += n
		if error == .Pending do return .Waiting
		if error != nil do break
	}
	secret, _ := request_header(request, "x-secret")
	assert(response_bytes(response, .OK, echo.body[:echo.size], {{"x-secret", secret}}) == nil)
	return .Done
}

Pool_Secret_Part :: enum {
	All,
	Body,
	Head,
}

pool_secret_send :: proc(c: ^Pool_Client, multiplexed: bool, secret: string, part: Pool_Secret_Part) -> bool {
	wire: [dynamic]u8
	defer delete(wire)

	if !multiplexed {
		request := "POST /a HTTP/1.1\r\nHost: localhost\r\nX-Secret: %s\r\nContent-Length: %d\r\n\r\n%s"
		append(&wire, fmt.tprintf(request, secret, len(secret), secret))
		if part == .Body do resize(&wire, len(wire) - 1)
		if part == .Head do resize(&wire, len(wire) - len(secret) - 1)
		_, failed := tls_api.write(&c.conn, wire[:])
		if part != .All do return failed == nil
		answer: [16384]u8
		got := 0

		for failed == nil && got < 2 * len(secret) {
			n: int
			n, failed = tls_api.read(&c.conn, answer[got:])
			got += n
		}

		return failed == nil && strings.has_prefix(string(answer[:got]), "HTTP/1.1 200")
	}

	head: [dynamic]u8
	defer delete(head)
	append(&head, 0x83, 0x87, 0x84, 0x41, 9)
	append(&head, "localhost")
	append(&head, 0x40, 8)
	append(&head, "x-secret")

	if len(secret) < 127 {
		append(&head, u8(len(secret)))
	} else {
		rest := len(secret) - 127
		append(&head, 127, u8(rest) | 0x80, u8(rest >> 7))
	}

	append(&head, secret)
	pool_h2_frame(&wire, 1, 0 if part == .Head else 4, 1, head[:])
	if part != .Head do pool_h2_frame(&wire, 0, 1, 1, transmute([]u8)secret)
	if part == .Body do resize(&wire, len(wire) - 1)
	_, failed := tls_api.write(&c.conn, wire[:])
	if part != .All do return failed == nil
	ends, _ := pool_h2_count_until(c, 1)
	return failed == nil && ends == 1
}

pool_secret_send_h3 :: proc(run: ^Pool_Server, roots: ^Cert_Pool, secret: string) -> bool {
	pool := new(http3.Pool)
	defer free(pool)
	assert(http3.pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	defer http3.pool_close(pool)
	result := new(http3.Client_Result)
	defer free(result)
	http3.pool_exchange_request(
		result,
		pool,
		{net.IP4_Loopback, server_quic_port(&run.s)},
		"synthetic.invalid",
		{
			method    = "POST",
			target    = "/",
			authority = "synthetic.invalid",
			headers   = {{name = "x-secret", value = secret}},
			body      = transmute([]u8)secret,
		},
		roots.roots[:roots.count],
		time.time_add(time.now(), 30 * time.Second),
	)
	return result.error == .None && result.status == .OK
}

pool_secret_gone :: proc(t: ^testing.T, run: ^Pool_Server, name: string) {
	for _ in 0 ..< 500 {
		memory := server_memory(&run.s)
		held := memory.pools[SERVER_POOL_CONNECTION].used + memory.pools[SERVER_POOL_H3_CONNECTION].used
		if held + memory.pools[SERVER_POOL_H2_CONNECTION].used == 0 do break
		time.sleep(10 * time.Millisecond)
	}

	holders := pool_secret_holders(&run.s)
	testing.expectf(t, holders == "", "%s: the secret is still in %s", name, holders)
}

@(test)
pool_a_closed_connection_leaves_nothing_of_its_requests_in_memory :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	run := new(Pool_Server)
	defer free(run)
	certificates := []^Certificate{credentials.store}
	run.custom = proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
		return pool_secret_echo(request, response, cast(^Pool_Server)user)
	}
	run.config = {
		tls       = Accept_TLS_Config{certificates = certificates},
		protocols = {.HTTP1, .HTTP2, .HTTP3},
		http3     = {max_connections = 4},
	}
	if !pool_h2_tls_server(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)

	for copies in ([2]int{1, 150}) {
		secret := strings.repeat(POOL_SECRET, copies, context.temp_allocator)

		for part in Pool_Secret_Part {
			for multiplexed in ([2]bool{false, true}) {
				name := fmt.tprintf("HTTP/%s, %v of %d octets", "2" if multiplexed else "1.1", part, len(secret))
				c: Pool_Client
				roots := &credentials.roots
				opened := pool_h2_open(t, &c, run, roots) if multiplexed else pool_client_open(t, &c, run.port, roots)
				testing.expectf(t, opened && pool_secret_send(&c, multiplexed, secret, part), "%s: sent", name)

				for _ in 0 ..< 500 {
					if part == .All || pool_secret_holders(&run.s) != "" do break
					time.sleep(10 * time.Millisecond)
				}

				if part != .All || multiplexed && copies == 1 {
					testing.expectf(t, pool_secret_holders(&run.s) != "", "%s: an open connection holds it", name)
				}

				pool_client_close(&c)
				pool_secret_gone(t, run, name)
			}
		}

		testing.expect(t, pool_secret_send_h3(run, &credentials.roots, secret), "HTTP/3: answered")
		pool_secret_gone(t, run, fmt.tprintf("HTTP/3, %d octets", len(secret)))
	}
}

@(test)
pool_a_closed_websocket_leaves_nothing_of_its_messages_in_memory :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.ws = true
	run.config = {protocols = {.HTTP1}}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	socket, ok := pool_plain_dial(t, run.port)
	assert(ok)
	testing.expect_value(t, pool_ws_upgrade(socket), 101)
	testing.expect(t, pool_ws_echo(socket, POOL_SECRET), "echoed")
	net.close(socket)

	for _ in 0 ..< 500 {
		if server_memory(&run.s).pools[SERVER_POOL_WS_SESSION].used == 0 do break
		time.sleep(10 * time.Millisecond)
	}

	pool_secret_gone(t, run, "WebSocket")
}

@(test)
pool_h2_a_connection_waiting_for_a_record_holds_no_h2_buffer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	run.config = {
		tls       = Accept_TLS_Config{certificates = {credentials.store}},
		protocols = {.HTTP1, .HTTP2},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	c: Pool_Client
	defer pool_client_close(&c)
	if !pool_h2_open(t, &c, run, &credentials.roots) {
		return
	}
	time.sleep(100 * time.Millisecond)

	drain: Pool_Drain
	drain.pools = []^budget.Sharded_Pool{&run.s._records.records}
	defer pool_drain_destroy(&drain)
	if !pool_drain_run(t, &r, &drain, false) {
		return
	}
	testing.expect(t, len(drain.held[0]) > 0, "the records drained")

	head := []u8{0x82, 0x87, 0x84, 0x41, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'}
	wire: [dynamic]u8
	defer delete(wire)
	pool_h2_frame(&wire, 1, 5, 1, head)
	_, _ = tls_api.write(&c.conn, wire[:])
	time.sleep(300 * time.Millisecond)

	during := server_memory(&run.s)
	testing.expect(t, sync.atomic_load(&run.s._connections[0].h2._driver.ingress_waits), "the connection waits for a record")
	testing.expect_value(t, during.pools[SERVER_POOL_H2_BUFFER].used, 0)

	if !pool_drain_run(t, &r, &drain, true) {
		return
	}
	testing.expect(t, pool_h2_read_until(&c, 0, 1), "answered once the records came back")
	time.sleep(100 * time.Millisecond)
	after := server_memory(&run.s)
	testing.expect_value(t, after.pools[SERVER_POOL_H2_BUFFER].used, 0)
	testing.expect_value(t, after.pools[SERVER_POOL_TLS_RECORD].used, 0)
}

LISTENER_REACH_CONNECTIONS :: 256

Listener_Reach :: struct {
	r:             Runtime,
	task:          Task,
	s:             Server,
	config:        Server_Config,
	begin:         Error,
	conns:         []quic.Connection,
	slots:         [][^]u8,
	opened:        int,
	sending:       int,
	blocks:        int,
	slot_bytes:    int,
	slots_reached: int,
	taken:         [dynamic][^]u8,
	done:          sync.Sema,
}

listener_reach_drain :: proc(pool: ^budget.Block_Pool, into: ^[dynamic][^]u8) {
	for {
		block, failed := budget.block_take(pool)

		if failed != nil {
			return
		}

		append(into, block)
	}
}

listener_reach_refill :: proc(pool: ^budget.Block_Pool, from: ^[dynamic][^]u8) {
	for block in from {
		budget.block_give(pool, block)
	}

	clear(from)
}

listener_reach_resume :: proc(data: rawptr) -> Resume_Result {
	p := cast(^Listener_Reach)data
	handler :: proc(request: ^Server_Request, response: ^Server_Response, user: rawptr) -> Resume_Result {
		return .Done
	}
	p.begin = server_begin(&p.s, &p.task, p.config, handler, nil)
	if p.begin != nil {
		return .Done
	}
	live := p.s._h3._live.config
	window := http3.live_credit(live).start.window
	p.blocks = budget.block_pool_capacity(live.stream_store.pool)
	p.slot_bytes = live.connection_pool.block_bytes
	p.slots_reached = budget.block_pool_capacity(live.connection_pool)
	listener_reach_drain(live.stream_store.pool, &p.taken)
	for &c, index in p.conns {
		slot, failed := budget.block_take(live.connection_pool)
		if failed != nil {
			break
		}
		windows := quic.Stream_Windows {
			send      = http3.SEND_STREAM_WINDOW,
			recv      = http3.RECEIVE_STREAM_WINDOW,
			store     = live.stream_store,
			allocator = mem.panic_allocator(),
			own       = slot[http3.live_record_bytes():],
		}
		if quic.pool_setup(&c, windows, window) != .None {
			budget.block_give(live.connection_pool, slot)
			break
		}
		p.slots[index] = slot
		p.opened += 1
		p.sending += quic.pool_spares(&c, .Send)
	}
	for &c, index in p.conns[:p.opened] {
		quic.pool_release(&c)
		budget.block_give(live.connection_pool, p.slots[index])
	}
	listener_reach_refill(live.stream_store.pool, &p.taken)
	server_destroy(&p.s)
	return .Done
}

@(test)
h3_listener_holds_a_slot_and_a_send_block_for_every_connection_planned_for_it :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)

	for workers in ([]int{4, 8}) {
		p := new(Listener_Reach)
		defer free(p)
		p.conns = make([]quic.Connection, LISTENER_REACH_CONNECTIONS)
		defer delete(p.conns)
		p.slots = make([][^]u8, LISTENER_REACH_CONNECTIONS)
		defer delete(p.slots)
		defer delete(p.taken)
		testing.expect(t, init(&p.r, {workers = workers, task_capacity = 8, io_capacity = 16}) == nil)
		testing.expect(t, start(&p.r) == nil)
		p.config = Server_Config {
			endpoint  = {net.IP4_Loopback, 0},
			tls       = Accept_TLS_Config{certificates = {credentials.store}},
			protocols = {.HTTP3},
			http3     = {listeners = 1, max_connections = LISTENER_REACH_CONNECTIONS},
		}
		settings, valid := server_config_resolve(&p.r, p.config)
		assert(valid)
		shape := server_memory_shape(settings, workers)
		testing.expect_value(t, shape.h3_connections, LISTENER_REACH_CONNECTIONS)
		p.config.memory_limit = server_memory_required(shape)
		p.task = {
			data = p,
			resume = listener_reach_resume,
			on_done = proc(data: rawptr) {sync.post(&(cast(^Listener_Reach)data).done)},
		}
		testing.expect(t, spawn(&p.r, &p.task) == nil)
		testing.expect(t, sync.sema_wait_with_timeout(&p.done, 60 * time.Second), "the server began")
		testing.expect(t, wait_idle(&p.r) == nil)
		shutdown(&p.r)
		testing.expect(t, join(&p.r) == nil)
		testing.expect(t, destroy(&p.r) == nil)
		testing.expectf(t, p.begin == nil, "server_begin: %v", p.begin)
		testing.expect_value(t, p.slot_bytes, server_h3_slot_bytes())
		testing.expectf(
			t,
			p.blocks >= SERVER_MIN_QUIC_STREAMS_PER_SHARE,
			"%d workers: the listener reaches %d stream blocks",
			workers,
			p.blocks,
		)
		testing.expectf(
			t,
			p.slots_reached >= LISTENER_REACH_CONNECTIONS,
			"%d workers: the listener reaches %d slots for %d connections",
			workers,
			p.slots_reached,
			LISTENER_REACH_CONNECTIONS,
		)
		testing.expectf(
			t,
			p.opened == LISTENER_REACH_CONNECTIONS,
			"%d workers: %d of %d planned connections opened with the store empty",
			workers,
			p.opened,
			LISTENER_REACH_CONNECTIONS,
		)
		testing.expect_value(t, p.sending, LISTENER_REACH_CONNECTIONS)
	}
}

@(test)
h3_listeners_each_reach_a_slot_for_their_share_of_connections :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	WORKERS :: 4
	LISTENERS :: 2
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = WORKERS, task_capacity = 16, io_capacity = 32}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.config = {
		endpoint  = {net.IP4_Loopback, 0},
		tls       = Accept_TLS_Config{certificates = {credentials.store}},
		protocols = {.HTTP3},
		http3     = {listeners = LISTENERS, max_connections = LISTENER_REACH_CONNECTIONS},
	}
	settings, valid := server_config_resolve(&r, run.config)
	assert(valid)
	shape := server_memory_shape(settings, WORKERS)
	testing.expect_value(t, shape.h3_connections, LISTENERS * LISTENER_REACH_CONNECTIONS)
	run.config.memory_limit = server_memory_required(shape)
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	testing.expect_value(t, len(run.s._h3._shards), LISTENERS)
	seen: [LISTENERS]^budget.Block_Pool

	for shard, index in run.s._h3._shards {
		if !testing.expectf(t, shard != nil, "listener %d did not start", index) {
			continue
		}
		store := shard._live.config.stream_store
		seen[index] = store.pool
		blocks := budget.block_pool_capacity(store.pool)
		slots := budget.block_pool_capacity(shard._live.config.connection_pool)
		testing.expectf(
			t,
			slots >= LISTENER_REACH_CONNECTIONS,
			"listener %d reaches %d slots for its %d connections",
			index,
			slots,
			LISTENER_REACH_CONNECTIONS,
		)
		testing.expectf(
			t,
			blocks >= SERVER_MIN_QUIC_STREAMS_PER_SHARE,
			"listener %d reaches %d stream blocks",
			index,
			blocks,
		)
	}

	testing.expect(t, seen[0] != seen[1], "two listeners take from one pool")
	testing.expect_value(t, len(run.s._h3_requests.streams.pools), LISTENERS)
}

LANE_WAIT :: 30 * time.Second

lane_client :: proc(pool: ^http3.Pool) -> ^http3.Client {
	for &slot in pool.slots {
		if slot.used && slot.client != nil {
			return slot.client
		}
	}
	return nil
}

lane_drive :: proc(c: ^http3.Client) {
	now := http3.transport_now_us()
	buf: [4096]u8
	for {
		n, from, md, e := net.recv_udp_metadata(c.socket, buf[:])
		if e != nil || n <= 0 {
			break
		}
		_ = quic.ingest_from_ecn(&c.transport, now, from, buf[:n], md.ecn, md.ecn_valid)
	}
	out: [1500]u8
	if timer := quic.connection_timer(&c.transport, now); timer.armed && timer.at <= now {
		n, _ := quic.connection_on_timeout(&c.transport, now, out[:1200])
		if n > 0 {
			_, _ = net.send_udp(c.socket, out[:n], http3.application_destination(&c.transport, c.migration_ready, c.peer))
		}
	}
	for _ in 0 ..< 32 {
		n, to, e := http3.application_pump(&c.transport, c.migration_ready, c.peer, now, out[:1200])
		if e != .None || n == 0 {
			break
		}
		_, _ = net.send_udp(c.socket, out[:n], to)
	}
}

@(test)
h3_stats_count_the_unstored_packets_of_every_listener :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	LISTENERS :: 2
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = LISTENERS, task_capacity = 16, io_capacity = 32}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.config = {
		endpoint  = {net.IP4_Loopback, 0},
		tls       = Accept_TLS_Config{certificates = {credentials.store}},
		protocols = {.HTTP3},
		http3     = {listeners = LISTENERS},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	testing.expect_value(t, len(run.s._h3._shards), LISTENERS)
	testing.expect_value(t, server_h3_stats(&run.s).packets_unstored, 0)

	for shard, index in run.s._h3._shards {
		sync.atomic_add(&shard._live.refused_packets, u64(index + 1))
	}

	testing.expect_value(t, server_h3_stats(&run.s).packets_unstored, 3)
	testing.expect_value(t, h3_server_stats(&run.s._h3).packets_unstored, 3)
}

IDLE_BLOCKS_WAIT :: 60 * time.Second
IDLE_BLOCKS_PAGE :: 30 * 1024

idle_blocks_rest :: proc(run: ^Pool_Server, client: ^http3.Client) -> bool {
	started := time.tick_now()

	for time.tick_since(started) < IDLE_BLOCKS_WAIT {
		most := 0

		for &pool in run.s._h3_requests.streams.pools {
			most = max(most, sync.atomic_load(&pool.spares))
		}

		if most <= budget.BLOCK_STEAL_BATCH {
			return true
		}

		if client != nil { lane_drive(client) }
		time.sleep(time.Millisecond)
	}

	return false
}

idle_blocks_connections :: proc(run: ^Pool_Server) -> (count: int) {
	for shard in run.s._h3._shards {
		count += sync.atomic_load(&shard._live.ln.occupied)
	}

	return count
}

@(test)
h3_listeners_hand_back_the_stream_blocks_they_leave_unused :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 180 * time.Second)
	LISTENERS :: 2
	credentials: Pool_Credentials
	if !pool_credentials_load(t, &credentials) {
		return
	}
	defer pool_credentials_destroy(t, &credentials)
	r: Runtime
	if !testing.expect(t, init(&r, {workers = LISTENERS, task_capacity = 16, io_capacity = 32}) == nil) {
		return
	}
	testing.expect(t, start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = make([]u8, IDLE_BLOCKS_PAGE)
	defer delete(run.body)
	run.config = {
		tls       = Accept_TLS_Config{certificates = {credentials.store}},
		protocols = {.HTTP3},
		http3     = {listeners = LISTENERS},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	streams := &run.s._h3_requests.streams
	testing.expect_value(t, len(streams.pools), LISTENERS)
	testing.expect(t, streams.pools[0].keep > 4 * budget.BLOCK_STEAL_BATCH, "each listener has a large part")
	testing.expect(t, idle_blocks_rest(run, nil), "listeners without a connection keep their parts")
	testing.expect_value(t, idle_blocks_connections(run), 0)

	pool := new(http3.Pool)
	defer free(pool)
	assert(http3.pool_init(pool, {max_lanes = 1}, context.allocator) == .None)
	defer http3.pool_close(pool)
	result := new(http3.Client_Result)
	defer free(result)
	http3.pool_exchange_request(
		result,
		pool,
		{net.IP4_Loopback, server_quic_port(&run.s)},
		"synthetic.invalid",
		{method = "GET", target = "/", authority = "synthetic.invalid"},
		credentials.roots.roots[:credentials.roots.count],
		time.time_add(time.now(), LANE_WAIT),
	)
	testing.expectf(t, result.error == .None && result.status == .OK, "page: %v %d", result.error, result.status)
	c := lane_client(pool)
	if !testing.expect(t, c != nil, "the lane kept no connection") {
		return
	}
	assert(net.set_blocking(c.socket, false) == nil)
	testing.expect(t, idle_blocks_rest(run, c), "a listener with an idle connection keeps what the page used")
	testing.expect_value(t, idle_blocks_connections(run), 1)
}

unread_ask :: proc(t: ^testing.T, port, octets: int) -> net.TCP_Socket {
	socket, ok := pool_plain_dial(t, port)
	assert(ok)
	assert(net.set_option(socket, .Receive_Buffer_Size, 4096) == .None)
	ask := fmt.tprintf("GET /size/%d HTTP/1.1\r\nHost: a\r\n\r\n", octets)
	_, error := net.send_tcp(socket, transmute([]u8)ask)
	assert(error == nil)
	return socket
}

unread_wait :: proc(run: ^Pool_Server, least, most: int) -> int {
	for _ in 0 ..< 1000 {
		used := server_memory(&run.s).pools[SERVER_POOL_REQUEST_BLOCK].used
		if used >= least && used <= most {
			return used
		}
		time.sleep(5 * time.Millisecond)
	}
	return server_memory(&run.s).pools[SERVER_POOL_REQUEST_BLOCK].used
}

unread_most_held :: proc(run: ^Pool_Server) -> int {
	sync.lock(&run.s._mutex)
	defer sync.unlock(&run.s._mutex)
	most := 0
	for conn in run.s._connections {
		most = max(most, int(budget.block_tally_read(&conn.h1._tally).blocks))
	}
	return most
}

@(test)
clients_that_read_no_answer_leave_memory_for_the_others :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(start(&r) == nil)
	run := new(Pool_Server)
	defer free(run)
	run.body = make([]u8, 16 << 20)
	defer delete(run.body)
	run.sized = true
	run.config = {protocols = {.HTTP1}, max_connections = 32, http1 = {idle_timeout = time.Hour, write_timeout = time.Hour}}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	total := server_memory(&run.s).pools[SERVER_POOL_REQUEST_BLOCK].count
	first_blocks := total / 4
	first := unread_ask(t, run.port, first_blocks * 4000)
	defer net.close(first)
	assert(net.set_option(first, .Receive_Timeout, 30 * time.Second) == .None)
	held := unread_wait(run, first_blocks, total)
	testing.expectf(t, held >= first_blocks, "%d of %d blocks held by one client", held, total)
	much := total / 8
	testing.expect(t, unread_most_held(run) > much, "one client holds much")

	others: [24]net.TCP_Socket
	for &other in others do other = unread_ask(t, run.port, total / 16 * 4000)
	defer for other in others do net.close(other)
	for _ in 0 ..< 6000 {
		cut := unread_most_held(run) < much
		if cut && server_memory(&run.s).pools[SERVER_POOL_CONNECTION].used == len(others) do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, sync.atomic_load(&run.refused) > 0, "nobody was refused, so nothing ran short")
	testing.expect(t, unread_most_held(run) < much, "the client that held more than was left still holds it")
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_CONNECTION].used, len(others))

	buffer := make([]u8, 1 << 20)
	defer delete(buffer)
	got := 0
	for {
		n, error := net.recv_tcp(first, buffer)
		if n <= 0 || error != nil do break
		got += n
	}
	testing.expectf(t, got < first_blocks * 4000, "the client that held more than was left was served %d octets", got)

	honest, ok := pool_plain_dial(t, run.port)
	assert(ok)
	defer net.close(honest)
	for size in ([3]int{100, 30_000, 100_000}) {
		request := fmt.tprintf("GET /size/%d HTTP/1.1\r\nHost: a\r\n\r\n", size)
		testing.expect_value(t, pool_plain_exchange(honest, request, 5, 0), 200)
	}
	free_all(context.temp_allocator)
}
