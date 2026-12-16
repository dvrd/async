package async

// The server's memory pools (plan 148) under a real runtime: a pool at
// exhaustion refuses as plan 148, 4.4 says, and the server goes on serving
// once its slots come back.

import "core:fmt"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import budget "budget"
import rt "runtime"
import tls_api "tls"

// A unified server whose handler answers body and records its worker's
// thread (one worker: the thread every connection runs on).
Pool_Server :: struct {
	task:   Task,
	s:      Server,
	config: Server_Config,
	body:   []u8,
	// A websocket echo at every request instead (pool_server_ws): its
	// session config, what ws_accept returned, and its session.
	ws:        bool,
	ws_config: WS_Session_Config,
	ws_error:  Error,
	ws_open:   bool,
	// The handler keeps the session past its request (a leak).
	ws_leak:   bool,
	// The handler reads the whole request body before it answers, and keeps
	// the longest pause between two of its reads that brought octets.
	read_body: bool,
	read_last:    time.Tick,
	read_longest: time.Duration,
	session:   WS_Session,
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
			if run.ws {
				return pool_server_ws(run, request, response)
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
			_ = response_bytes(response, 200, run.body)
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

// A blocking TLS client on the calling thread.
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

// Sends count GETs one at a time, each read to the end of its body; false
// on any error or a response that is not 200 with body_bytes octets.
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


// The credentials and trust roots of the pool tests; nil error when loaded.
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

// A task that takes, on the worker it runs on, every slot of each of pools
// (the worker's shard steals the overflow), or gives back what it holds.
Pool_Drain :: struct {
	task:  Task,
	pools: []^budget.Sharded_Pool,
	give:  bool,
	// With give: at most this many of each pool's blocks; zero gives all.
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
	sync.post(&d.done)
	return .Done
}

pool_drain_destroy :: proc(d: ^Pool_Drain) {
	for &held in d.held {
		delete(held)
	}
}

pool_drain_run :: proc(t: ^testing.T, r: ^Runtime, d: ^Pool_Drain, give: bool, count := 0) -> bool {
	d.give, d.count = give, count
	d.task = {data = d, resume = pool_drain_resume}
	if !testing.expect(t, spawn(r, &d.task) == nil, "the drain task spawned") {
		return false
	}
	return testing.expect(t, sync.sema_wait_with_timeout(&d.done, 10 * time.Second), "the drain ran")
}

// A TLS handshake run on a thread of its own, so the test can look at the
// server while the client waits.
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

// With every TLS record and batch taken (plan 148, 4.4: backpressure), a new
// connection stalls: it reads nothing, is not failed and its client waits.
// One unit's records coming back wake it (the pool's waiter FIFO) and are
// enough for the whole connection, which takes them at once and gives them
// back whole when it is idle: a handshake and three requests complete.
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

	// One unit's records: the connection takes them at once.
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
	// The connection's close lingers (reading out what the peer still
	// sends), taking and giving its unit back meanwhile, and a view read
	// while a unit is taken sees part of it: once the connection is gone, no
	// record may be out.
	for _ in 0 ..< 1000 {
		sync.lock(&run.s._mutex)
		open := len(run.s._connections)
		sync.unlock(&run.s._mutex)
		if open == 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect_value(t, server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].used, 0)
}

// A cleartext connection to port, with a receive timeout.
pool_plain_dial :: proc(t: ^testing.T, port: int) -> (net.TCP_Socket, bool) {
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, port})
	if !testing.expectf(t, dialed == nil, "dial: %v", dialed) {
		return {}, false
	}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	return socket, true
}

// Sends request count times on socket, one at a time, and reads each
// answer to the end of its body: its status, or 0 on any error. A split
// sends the first split octets, then the rest a millisecond later, so the
// server reads them apart.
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

// A request whose head passes H1_HEAD_START_BYTES (a 3 KiB field) and
// whose body is chunked: its head takes an h1.buffer slot, and its body,
// which the handler leaves unread and the connection drains, another for
// the staging when it comes apart from the head (pool_long_head_bytes).
// Delete it after.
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

// The head of pool_long_request, its body excluded.
pool_long_head_bytes :: proc(request: string) -> int {
	return strings.index(request, "\r\n\r\n") + 4
}

// With every h1.buffer slot taken (plan 148, 4.4), a head that outgrows
// its start region is answered 503 and its connection closed, while a head
// that fits is served; the server goes on, and once the slots come back the
// long head is served on a new connection, whose slots go back with each
// request.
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
	needs := Server_Memory_Shape{h3_block_bytes = h3_request_block_bytes({}), workers = 1, request_bytes = SERVER_DEFAULT_REQUEST_BYTES, protocols = {.HTTP1}, ws_session = ws_session_slot_bytes({}) or_else 0}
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
	// The connection gives its slot back as it finishes, after the client
	// read the answer: once it is gone, none may be out.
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

// With every connection slot held (plan 148, 4.4: max_connections records),
// the accept task stops accepting: a newcomer waits in the listen queue,
// unanswered but not closed, and is served once a held connection retires
// and gives its slot back.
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

// The websocket echo of a Pool_Server: ws_accept with ws_config and an echo
// for on_message; a refusal is answered 503 for .Capacity and 400 for any
// other error, recorded in ws_error.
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
	_ = response_text(response, 503 if run.ws_error == .Capacity else 400, "")
	return .Done
}

// A cleartext websocket upgrade on socket; the status of the answer.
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

// Sends a masked text frame of payload (at most 125 octets) and reads the
// server's unmasked echo; false on any error or a different echo.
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

// A session's storage is one slot of the server's ws.session pool (plan 148):
// with every slot taken ws_accept is .Capacity and the handler answers 503;
// a config asking for more than the server planned (websocket_limits) is
// .Invalid_Config whatever is free; once a slot comes back a session opens
// and echoes, and its slot goes back when it ends.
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

	// Above the planned slot: refused, nothing taken.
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

// A handler that never destroys its session keeps its slot, and the region,
// past the server's release (server_leaked_ws_sessions). Destroyed late, on a
// worker as a handler's task would, the session gives its slot back into the
// pool's own storage, the released Server's pools untouched, and, as the
// last such session, releases that storage and the region.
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
	// Its slot goes back through its shard to the shard's overflow: no longer
	// the released Server's.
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
	// The last kept session gave back what the server kept for it, region
	// and all: no other test keeps one.
	sync.mutex_lock(&server_ws_keeps_mu)
	testing.expect(t, server_ws_keeps == nil, "the kept sessions' pool outlived its last session")
	sync.mutex_unlock(&server_ws_keeps_mu)
	testing.expect(t, wait_idle(&r) == nil)
	shutdown(&r)
	testing.expect(t, join(&r) == nil)
	testing.expect(t, destroy(&r) == nil)
}

// Sends a TLS record header promising length octets and one octet of it,
// straight onto the client's socket after its handshake: the server takes a
// record for it (a unit) and waits for the rest, which never comes.
pool_partial_record :: proc(c: ^Pool_Client, length: int) -> bool {
	partial := [6]u8{0x17, 0x03, 0x03, u8(length >> 8), u8(length), 0}
	_, error := net.send_tcp(c.transport.socket, partial[:])
	return error == nil
}

// Whether the server closed c's connection within bound: a read that ends,
// rather than one that times out.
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

// A record whose header came holds a unit of the connection's records until
// its rest comes (plan 148, 4.4). A peer that never sends the rest is cut
// at record_timeout, counted from the server's first wait for it, and the
// unit goes back.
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

// One client of the attack test: a peer that pins a unit with a partial
// record (attacker), or one that wants a response (honest).
Pool_Attack_Client :: struct {
	port:     int,
	roots:    ^Cert_Pool,
	attacker: bool,
	// Attacker: its partial record went out. Honest: served, and how long
	// it took from its start.
	sent:     bool,
	served:   bool,
	took:     time.Duration,
	done:     sync.Sema,
}

pool_attack_client_run :: proc(data: rawptr) {
	c := cast(^Pool_Attack_Client)data
	defer sync.post(&c.done)
	started := time.tick_now()
	client := new(Pool_Client)
	defer free(client)
	socket, dialed := net.dial_tcp_from_endpoint({net.IP4_Loopback, c.port})
	if dialed != nil {
		return
	}
	_ = net.set_option(socket, .Receive_Timeout, 60 * time.Second)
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
	if tls_api.handshake_until(&client.conn, time.time_add(time.now(), 60 * time.Second)) != nil {
		return
	}
	if c.attacker {
		c.sent = pool_partial_record(client, 64)
		// Holds on until the server cuts it.
		_ = pool_closed_within(client, 60 * time.Second)
		return
	}
	c.served = pool_client_get(client, 1, 5)
	c.took = time.tick_since(started)
}

// Plan 148, 4.4: peers that pin the record units with partial records, more
// of them than units, cannot keep the others out. Each such peer holds its
// unit parked on its peer; once honest connections wait for a unit, the
// longest parked holders are cut (server_records_tend) and their units go
// to the waiters in turn, well before any record or wait timeout. Every
// honest client is served within a bound, the waits and the evictions were
// counted, and once all is over no record is out.
@(test)
pool_tls_partial_record_holders_cannot_keep_others_out :: proc(t: ^testing.T) {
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
		h3_block_bytes = h3_request_block_bytes({}),
		protocols      = {.HTTP1},
		tls            = true,
		ws_session     = ws_session_slot_bytes({}) or_else 0,
		connections    = 64,
	}
	run := new(Pool_Server)
	defer free(run)
	run.body = transmute([]u8)string("hello")
	// The record and wait timeouts are far past the test: only the
	// evictions can serve the honest clients in time.
	run.config = {
		tls                 = Accept_TLS_Config {
			certificates      = {credentials.store},
			record_timeout    = 5 * time.Minute,
			handshake_timeout = time.Minute,
		},
		protocols           = {.HTTP1},
		memory_limit        = server_memory_required(shape),
		max_connections     = 64,
		record_wait_timeout = 5 * time.Minute,
		// Every client may queue: the test is about the evictions.
		record_wait_shed    = 64,
		http1               = {head_timeout = time.Minute, idle_timeout = time.Minute},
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
		clients[i] = {port = run.port, roots = &credentials.roots, attacker = true}
		threads[i] = thread.create_and_start_with_data(&clients[i], pool_attack_client_run)
	}
	// The attackers hold every unit, and the last of them wait for one (and
	// cut the longest parked of the others in turn).
	for _ in 0 ..< 3000 {
		if server_memory(&run.s).record_waits > 0 do break
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, server_memory(&run.s).record_waits > 0, "the attackers never ran out of units")

	BOUND :: 20 * time.Second
	for i in ATTACKERS ..< len(clients) {
		clients[i] = {port = run.port, roots = &credentials.roots}
		threads[i] = thread.create_and_start_with_data(&clients[i], pool_attack_client_run)
	}
	for i in ATTACKERS ..< len(clients) {
		c := &clients[i]
		testing.expect(t, sync.sema_wait_with_timeout(&c.done, 60 * time.Second), "an honest client ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
		testing.expectf(t, c.served, "honest client %d served", i)
		testing.expectf(t, c.took < BOUND, "honest client %d took %v", i, c.took)
	}
	memory := server_memory(&run.s)
	testing.expect(t, memory.record_waits > 0, "no connection waited for a unit")
	testing.expect(t, memory.record_evictions > 0, "no holder was cut")
	testing.expect_value(t, memory.record_wait_cuts, 0)

	// The attackers left are cut at shutdown.
	server_shutdown(&run.s, deadline_after(&r, time.Second))
	for i in 0 ..< ATTACKERS {
		testing.expect(t, sync.sema_wait_with_timeout(&clients[i].done, 60 * time.Second), "an attacker ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
	}
}

// A connection waits for a unit of records at most record_wait_timeout: with
// every record taken by no connection (nothing to evict), a newcomer's
// handshake waits, is cut at the bound and counted, and a newcomer once the
// records are back is served.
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


// A client transport whose writes go out a few octets at a time, a pause
// between: a TLS record reaches the server in pieces, so the server holds a
// partial record most of the time, at a rate the test chooses.
Pool_Trickle :: struct {
	inner: net.Connection,
	chunk: int,
	gap:   time.Duration,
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
			for at := 0; at < len(src); at += p.chunk {
				part := src[at:min(at + p.chunk, len(src))]
				for sent := 0; sent < len(part); {
					n, error := p.inner.write(p.inner.data, part[sent:])
					if error != nil do return at + sent, error
					sent += n
				}
				time.sleep(p.gap)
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

// An uploader of the progress test: its POST body goes out chunk octets
// every gap; served is the 200 that answers it whole, cut that the server
// closed the connection first.
Pool_Uploader :: struct {
	port:    int,
	roots:   ^Cert_Pool,
	chunk:   int,
	gap:     time.Duration,
	body:    int,
	// The octets of each write, a record each; zero is 200.
	piece:   int,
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
	trickle := Pool_Trickle{inner = net.tcp_connection(&transport), chunk = u.chunk, gap = u.gap}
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
	head := fmt.tprintf("POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", u.body)
	trickle.on = true
	if _, error := tls_api.write(&conn, transmute([]u8)head); error != nil {
		u.cut = true
		return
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

// Runs uploaders against a server whose record units are all held and
// kept so: once they started, a wave every second of attackers_per_unit
// times the units of peers that pin a unit with a partial record and never
// move, so those past the units queue, up to the shed line, and each cut
// one's unit goes to another. The uploaders' port and roots are filled in;
// each is ended when this returns, and the server counted evictions.
pool_pressure_run :: proc(
	t: ^testing.T,
	uploaders: []^Pool_Uploader,
	attackers_per_unit: int,
	waves := 1,
) {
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
		h3_block_bytes = h3_request_block_bytes({}),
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
		u.port, u.roots = run.port, &credentials.roots
		threads[i] = thread.create_and_start_with_data(u, pool_uploader_run)
	}
	time.sleep(500 * time.Millisecond)
	wave := attackers_per_unit * units
	attackers := make([]Pool_Attack_Client, wave * waves)
	defer delete(attackers)
	attack_threads := make([]^thread.Thread, len(attackers))
	defer delete(attack_threads)
	for i in 0 ..< len(attackers) {
		if i > 0 && i % wave == 0 do time.sleep(time.Second)
		attackers[i] = {port = run.port, roots = &credentials.roots, attacker = true}
		attack_threads[i] = thread.create_and_start_with_data(&attackers[i], pool_attack_client_run)
	}
	for u, i in uploaders {
		testing.expect(t, sync.sema_wait_with_timeout(&u.done, 90 * time.Second), "an uploader ended")
		thread.join(threads[i])
		thread.destroy(threads[i])
	}
	testing.expect(t, server_memory(&run.s).record_evictions > 0, "no holder was cut")
	server_shutdown(&run.s, deadline_after(&r, time.Second))
	for i in 0 ..< len(attackers) {
		testing.expect(t, sync.sema_wait_with_timeout(&attackers[i].done, 60 * time.Second), "a client ended")
		thread.join(attack_threads[i])
		thread.destroy(attack_threads[i])
	}
}

// Plan 148, 4.4: the record units go, under pressure, to the waiters from
// the holders that make the least progress on their peer, and only from
// those below record_min_rate (500 octets a second). With every unit held
// (attackers with a partial record and no progress, a dribbler uploading
// at about 5 octets a second, and a slow but steady uploader at about
// 2 KB/s) and more attackers waiting, the dribbler is cut among the
// attackers; the slow uploader keeps its unit and its whole upload is
// answered.
@(test)
pool_tls_record_eviction_spares_a_slow_transfer_above_the_floor :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 240 * time.Second)
	steady := Pool_Uploader{chunk = 100, gap = 50 * time.Millisecond, body = 8 * 1024}
	dribbler := Pool_Uploader{chunk = 1, gap = 200 * time.Millisecond, body = 8 * 1024}
	uploaders := [2]^Pool_Uploader{&steady, &dribbler}
	pool_pressure_run(t, uploaders[:], 4, waves = 4)
	testing.expect(t, dribbler.cut && !dribbler.served, "the dribbler below the floor kept its unit")
	testing.expect(t, steady.served, "the steady uploader above the floor was cut")
}

// A record that arrives slowly moves as its octets come, not only once it
// is whole: an upload in 16 KB records at about 2 KB/s, each record eight
// seconds in coming, keeps its unit under pressure and is answered whole.
@(test)
pool_tls_record_eviction_counts_a_large_record_as_it_comes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 240 * time.Second)
	large := Pool_Uploader{chunk = 100, gap = 50 * time.Millisecond, body = 20 * 1024, piece = 16384}
	uploaders := [1]^Pool_Uploader{&large}
	pool_pressure_run(t, uploaders[:], 4, waves = 8)
	testing.expect(t, large.served && !large.cut, "the large-record uploader was cut")
}

// Plan 148, 4.4: new demand cannot push out exchanges under way. With an
// honest upload in progress, a record every 20 ms that the handler reads as
// it comes, many connections each send a record's header and nothing more:
// each pins a unit until it is cut, and far more of them than units queue.
// The upload's connection is established, so its waits between records
// queue ahead of the new ones and it is never shed; it moves well above the
// floor, so it is never evicted: its whole upload is answered on the one
// connection. New connections past record_wait_shed times the units are
// shed instead of queueing.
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
		h3_block_bytes = h3_request_block_bytes({}),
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
		http1               = {head_timeout = time.Minute, idle_timeout = time.Minute},
	}
	if !pool_server_start(t, &r, run) {
		return
	}
	defer pool_server_stop(t, &r, run)
	units := server_memory(&run.s).pools[SERVER_POOL_TLS_RECORD].count / TLS_UNIT_RECORDS

	upload := new(Pool_Uploader)
	defer free(upload)
	upload^ = {port = run.port, roots = &credentials.roots, chunk = 16384, gap = 20 * time.Millisecond, body = 64 * 4096, piece = 4096}
	upload_thread := thread.create_and_start_with_data(upload, pool_uploader_run)
	time.sleep(200 * time.Millisecond)

	ATTACKERS :: 80
	testing.expectf(t, ATTACKERS > 3 * units, "%d units for %d attackers", units, ATTACKERS)
	attackers := make([]Pool_Attack_Client, ATTACKERS)
	defer delete(attackers)
	attack_threads := make([]^thread.Thread, ATTACKERS)
	defer delete(attack_threads)
	for i in 0 ..< ATTACKERS {
		attackers[i] = {port = run.port, roots = &credentials.roots, attacker = true}
		attack_threads[i] = thread.create_and_start_with_data(&attackers[i], pool_attack_client_run)
	}

	testing.expect(t, sync.sema_wait_with_timeout(&upload.done, 60 * time.Second), "the upload ended")
	thread.join(upload_thread)
	thread.destroy(upload_thread)
	// Cut or shed, its connection would end before the answer.
	testing.expect(t, upload.served && !upload.cut, "the upload was cut or shed")
	memory := server_memory(&run.s)
	testing.expect(t, memory.record_wait_sheds > 0, "no newcomer was shed")
	server_shutdown(&run.s, deadline_after(&r, time.Second))
	for i in 0 ..< ATTACKERS {
		testing.expect(t, sync.sema_wait_with_timeout(&attackers[i].done, 60 * time.Second), "an attacker ended")
		thread.join(attack_threads[i])
		thread.destroy(attack_threads[i])
	}
}

// What wrong_task reported while the owner test watched it.
pool_wrong_task_calls: int

// A bound session's owner can still run while the server runs: a thread
// that runs no task may not destroy it (its owner could step it at the same
// moment), and is refused as another task is; the session goes on.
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
