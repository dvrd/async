package async

import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import budget "budget"
import http "http"
import rt "runtime"
import tls_api "tls"

Unread_Server :: struct {
	r:           Runtime,
	run:         Pool_Server,
	drain:       Pool_Drain,
	pools:       [2]^budget.Sharded_Pool,
	credentials: Pool_Credentials,
	store:       [1]^Certificate,
	out:         int,
}

unread_server_start :: proc(
	t: ^testing.T,
	u: ^Unread_Server,
	units: int,
	wait: time.Duration,
	protocol := Protocol.HTTP1,
) -> bool {
	testing.set_fail_timeout(t, 120 * time.Second)
	if !pool_credentials_load(t, &u.credentials) {
		return false
	}
	assert(init(&u.r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(start(&u.r) == nil)
	u.run.body = make([]u8, 16 << 10)
	u.store = { u.credentials.store }
	u.run.config = {
		tls                 = Accept_TLS_Config{certificates = u.store[:]},
		protocols           = {protocol},
		max_connections     = 32,
		record_wait_timeout = wait,
		http1               = {idle_timeout = time.Hour, write_timeout = time.Hour},
		http2               = {idle_timeout = time.Hour, response_timeout = time.Hour, write_timeout = time.Hour},
	}
	if !pool_server_start(t, &u.r, &u.run) {
		return false
	}
	u.pools = { &u.run.s._records.records, &u.run.s._records.batches }
	u.drain.pools = u.pools[:]
	assert(pool_drain_run(t, &u.r, &u.drain, false))
	u.drain.pools = u.pools[:1]
	assert(pool_drain_run(t, &u.r, &u.drain, true, units * TLS_UNIT_RECORDS))
	u.out = unread_records(u)
	return true
}

unread_server_stop :: proc(t: ^testing.T, u: ^Unread_Server) {
	u.drain.pools = u.pools[:]
	assert(pool_drain_run(t, &u.r, &u.drain, true))
	pool_server_stop(t, &u.r, &u.run)
	pool_drain_destroy(&u.drain)
	delete(u.run.body)
	pool_credentials_destroy(t, &u.credentials)
}

UNREAD_ANSWER_BYTES :: 8 << 20
UNREAD_BEGUN_BYTES :: 32 << 10

unread_records :: proc(u: ^Unread_Server) -> int {
	return server_memory(&u.run.s).pools[SERVER_POOL_TLS_RECORD].used - u.out
}

unread_answers_blocked :: proc(u: ^Unread_Server) -> (count: int) {
	sync.lock(&u.run.s._mutex)
	defer sync.unlock(&u.run.s._mutex)

	for conn in u.run.s._connections {
		begun := sync.atomic_load(&conn.unit_moved) > UNREAD_BEGUN_BYTES
		if begun && sync.atomic_load(&conn.unit_until) != 0 do count += 1
	}

	return
}

unread_holds_without_limit :: proc(u: ^Unread_Server) -> bool {
	sync.lock(&u.run.s._mutex)
	defer sync.unlock(&u.run.s._mutex)

	for conn in u.run.s._connections {
		state, error := task_state(&u.r, &conn.task)
		if error != nil || state != .Waiting do continue
		holds := sync.atomic_load(&conn.unit_records) != 0
		if holds && sync.atomic_load(&conn.unit_until) == 0 do return true
	}

	return false
}

unread_client_open :: proc(t: ^testing.T, u: ^Unread_Server, c: ^Pool_Client, records: int) {
	assert(pool_client_open(t, c, u.run.port, &u.credentials.roots))
	ask := fmt.tprintf("GET /stream/%d HTTP/1.1\r\nHost: a\r\n\r\n", UNREAD_ANSWER_BYTES)
	_, error := tls_api.write(&c.conn, transmute([]u8)ask)
	assert(error == nil)

	blocked := false
	for _ in 0 ..< 1000 {
		blocked = unread_answers_blocked(u) == records && unread_records(u) == records
		if blocked do break
		unread_write_without_asking(&u.r, &u.run.s)
		time.sleep(5 * time.Millisecond)
	}
	testing.expectf(t, blocked, "%d answers wait for their client and hold %d records", unread_answers_blocked(u), unread_records(u))
}

unread_write_without_asking :: proc(r: ^Runtime, s: ^Server) {
	_ = unread_visit(r, s, proc(s: ^Server, _: ^Server_Connection) -> int {
		for conn in s._connections {
			serves := conn.phase == .Serve_H1 || conn.phase == .Serve_H2
			if !serves || !stream_blocked(&conn.stream) || stream_sending(&conn.stream) do continue
			conn.stream._tls.room_used = min(int) / 2
			_ = wake(s._runtime, &conn.task)
		}

		return 0
	})
}

unread_expect_little_in_the_kernel :: proc(t: ^testing.T, u: ^Unread_Server) {
	most := 0
	for _ in 0 ..< 1000 {
		most = 0
		sync.lock(&u.run.s._mutex)
		for conn in u.run.s._connections {
			queued, error := rt.unconfirmed(conn.socket)
			testing.expect_value(t, error, nil)
			most = max(most, queued)
		}
		sync.unlock(&u.run.s._mutex)
		if most <= 4 * SERVER_UNSENT_BYTES do return
		time.sleep(5 * time.Millisecond)
	}
	testing.expectf(t, false, "the kernel holds %d octets for a client that reads nothing", most)
}

unread_client_read :: proc(c: ^Pool_Client, octets, piece: int, pause: time.Duration) -> int {
	buffer := make([]u8, piece)
	defer delete(buffer)
	got := 0

	for got < octets {
		n, error := tls_api.read(&c.conn, buffer)
		if n <= 0 || error != nil do break
		got += n
		if pause > 0 do time.sleep(pause)
	}

	return got
}

@(test)
clients_that_read_no_answer_hold_one_record_each :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 2, time.Minute) do return
	defer unread_server_stop(t, u)
	unread: [4]Pool_Client
	defer for &c in unread do pool_client_close(&c)
	for &c, i in unread do unread_client_open(t, u, &c, i + 1)
	when ODIN_OS == .Linux do unread_expect_little_in_the_kernel(t, u)

	honest: Pool_Client
	defer pool_client_close(&honest)
	assert(pool_client_open(t, &honest, u.run.port, &u.credentials.roots))
	testing.expect(t, pool_client_get(&honest, 2, len(u.run.body)), "the honest client was not served")
	testing.expect_value(t, server_memory(&u.run.s).record_evictions, 0)
	testing.expect_value(t, server_memory(&u.run.s).record_wait_cuts, 0)
}

@(test)
a_client_that_stopped_reading_gives_its_record_to_one_that_waits :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 1, 4 * time.Second) do return
	defer unread_server_stop(t, u)
	unread, honest: Pool_Client
	defer pool_client_close(&unread)
	defer pool_client_close(&honest)
	unread_client_open(t, u, &unread, 1)

	assert(pool_client_open(t, &honest, u.run.port, &u.credentials.roots))
	testing.expect(t, pool_client_get(&honest, 2, len(u.run.body)), "the honest client was not served")
	memory := server_memory(&u.run.s)
	testing.expect(t, memory.record_waits > 0, "nobody waited")
	testing.expect_value(t, memory.record_evictions, 1)
	testing.expect_value(t, memory.record_wait_cuts, 0)
	when ODIN_OS == .Linux {
		_, error := net.send_tcp(unread.transport.socket, {0})
		testing.expect(t, error != nil, "the system still holds the connection that was closed")
	}
}

@(test)
a_client_that_stopped_reading_has_limited_time_while_it_waits_for_records :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 1, time.Hour) do return
	defer unread_server_stop(t, u)
	unread: Pool_Client
	defer pool_client_close(&unread)
	unread_client_open(t, u, &unread, 1)
	assert(pool_drain_run(t, &u.r, &u.drain, false))
	_, sent := tls_api.write(&unread.conn, transmute([]u8)string("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	assert(sent == nil)

	for _ in 0 ..< 2000 {
		if server_memory(&u.run.s).record_waits > 0 do break
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, server_memory(&u.run.s).record_waits > 0, "the connection waited for no record")
	unlimited := 0
	for _ in 0 ..< 20 {
		unlimited = unlimited + 1 if unread_holds_without_limit(u) else 0
		if unlimited == 3 do break
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, unlimited < 3, "it may hold its record for as long as it waits")
}

@(test)
a_client_that_pauses_after_progress_gets_its_whole_answer :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 1, time.Minute) do return
	defer unread_server_stop(t, u)
	paused: Pool_Client
	defer pool_client_close(&paused)
	unread_client_open(t, u, &paused, 1)

	h := new(Pool_Handshake)
	defer free(h)
	h.port, h.roots = u.run.port, &u.credentials.roots
	worker := pool_handshake_start(h)
	time.sleep(SERVER_RECORD_EVICT_QUIET + 500 * time.Millisecond)
	testing.expect(t, server_memory(&u.run.s).record_waits > 0, "nobody waited")
	testing.expect(t, !sync.atomic_load(&h.ended), "served without a record")

	got := unread_client_read(&paused, UNREAD_ANSWER_BYTES, 1 << 20, 0)
	testing.expectf(t, got >= UNREAD_ANSWER_BYTES, "%d octets of the answer", got)
	testing.expect(t, sync.sema_wait_with_timeout(&h.done, 30 * time.Second), "the handshake ended")
	thread.join(worker)
	thread.destroy(worker)
	testing.expectf(t, h.error == nil, "handshake: %v", h.error)
	pool_client_close(&h.client)
	testing.expect_value(t, server_memory(&u.run.s).record_evictions, 0)
}

Unread_Look :: proc(s: ^Server, conn: ^Server_Connection) -> int

Unread_Visit :: struct {
	task:  Task,
	s:     ^Server,
	visit: Unread_Look,
	seen:  int,
	done:  sync.Sema,
}

unread_visit :: proc(r: ^Runtime, s: ^Server, visit: Unread_Look) -> int {
	v := new(Unread_Visit)
	defer free(v)
	v.s, v.visit = s, visit
	v.task = {
		data    = v,
		resume  = proc(data: rawptr) -> Resume_Result {
			v := cast(^Unread_Visit)data
			conn := v.s._connections[0] if len(v.s._connections) > 0 else nil
			v.seen = v.visit(v.s, conn)
			return .Done
		},
		on_done = proc(data: rawptr) { sync.post(&(cast(^Unread_Visit)data).done) },
	}
	assert(spawn(r, &v.task) == nil)
	sync.wait(&v.done)
	return v.seen
}

unread_parked_holds :: proc(conn: ^Server_Connection, result: Resume_Result) -> int {
	records := &conn._records
	extra := tls_record_take(records, TLS_RECORD_BYTES)
	assert(extra != nil)
	uses_two := records.unit_home < TLS_UNIT_RECORDS - 1
	if uses_two do tls_record_give(records, extra, TLS_RECORD_BYTES)
	defer if !uses_two do tls_record_give(records, extra, TLS_RECORD_BYTES)
	assert(records.unit_size == TLS_UNIT_RECORDS && records.unit_home == TLS_UNIT_RECORDS - 1)
	server_connection_parked(conn, result)
	return records.unit_size
}

@(test)
a_connection_that_yields_keeps_the_record_it_sends :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 2, time.Minute) do return
	defer unread_server_stop(t, u)
	unread: Pool_Client
	defer pool_client_close(&unread)
	unread_client_open(t, u, &unread, 1)
	kept := unread_visit(&u.r, &u.run.s, proc(_: ^Server, conn: ^Server_Connection) -> int {
		assert(tls_api.server_async_sends_record(conn.stream._tls.server))
		return unread_parked_holds(conn, .Yield)
	})
	testing.expect_value(t, kept, 1)
}

@(test)
a_connection_whose_request_waits_for_memory_keeps_no_spare_record :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 2, time.Minute) do return
	defer unread_server_stop(t, u)
	client: Pool_Client
	defer pool_client_close(&client)
	assert(pool_client_open(t, &client, u.run.port, &u.credentials.roots))
	testing.expect(t, pool_client_get(&client, 1, len(u.run.body)), "served before")

	kept := unread_visit(&u.r, &u.run.s, proc(_: ^Server, conn: ^Server_Connection) -> int {
		return unread_parked_holds(conn, .Waiting)
	})
	testing.expect_value(t, kept, TLS_UNIT_RECORDS)
	kept = unread_visit(&u.r, &u.run.s, proc(_: ^Server, conn: ^Server_Connection) -> int {
		conn.h1._starving = true
		defer conn.h1._starving = false
		return unread_parked_holds(conn, .Waiting)
	})
	testing.expect_value(t, kept, 1)
}

@(test)
clients_that_arrive_together_share_the_records_of_two :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 2, time.Minute) do return
	defer unread_server_stop(t, u)
	hello := pool_client_hello(t, &u.credentials.roots)
	defer delete(hello)
	sockets: [16]net.TCP_Socket
	gate: Crowd_Gate
	crowd_gate_close(&u.r, &gate)
	for &socket in sockets {
		opened: bool
		socket, opened = pool_silent_handshake(t, u.run.port, hello[:])
		assert(opened)
	}
	crowd_gate_open(&gate)

	for socket, i in sockets {
		testing.expectf(t, pool_handshake_answered(socket, time.Minute), "client %d got no answer", i)
		net.close(socket)
	}
	testing.expect_value(t, server_memory(&u.run.s).record_waits, 0)
}

@(test)
a_request_that_waits_for_memory_leaves_its_octets_with_the_system :: proc(t: ^testing.T) {
	u := new(Unread_Server)
	defer free(u)
	if !unread_server_start(t, u, 2, time.Minute) do return
	defer unread_server_stop(t, u)
	client: Pool_Client
	defer pool_client_close(&client)
	assert(pool_client_open(t, &client, u.run.port, &u.credentials.roots))
	ask := fmt.tprintf("GET /stream/%d HTTP/1.1\r\nHost: a\r\n\r\n", UNREAD_ANSWER_BYTES)
	_, asked := tls_api.write(&client.conn, transmute([]u8)ask)
	assert(asked == nil)
	bodies: [dynamic]u8
	defer delete(bodies)
	testing.expect(t, td_read_responses(t, &client.conn, 1, &bodies), "the first answer")

	blocks: Pool_Drain
	defer pool_drain_destroy(&blocks)
	pools := [1]^budget.Sharded_Pool{ &u.run.s._blocks.blocks }
	blocks.pools = pools[:]
	assert(pool_drain_run(t, &u.r, &blocks, false))
	_, asked = tls_api.write(&client.conn, transmute([]u8)string("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	assert(asked == nil)
	waits := false
	for _ in 0 ..< 2000 {
		waits = unread_visit(&u.r, &u.run.s, proc(_: ^Server, conn: ^Server_Connection) -> int {
			return int(conn.h1._starving)
		}) == 1
		if waits do break
		time.sleep(time.Millisecond)
	}
	testing.expect(t, waits, "the request does not wait for memory")
	time.sleep(50 * time.Millisecond)
	testing.expect_value(t, unread_records(u), 0)

	assert(pool_drain_run(t, &u.r, &blocks, true))
	clear(&bodies)
	testing.expect(t, td_read_responses(t, &client.conn, 1, &bodies), "the second answer")
	testing.expect_value(t, len(bodies), len(u.run.body))
}

unread_client_ask :: proc(t: ^testing.T, u: ^Unread_Server, c: ^Pool_Client, protocol: Protocol) {
	path := fmt.tprintf("/stream/%d", UNREAD_ANSWER_BYTES)
	head, wire: [dynamic]u8
	defer delete(head)
	defer delete(wire)

	if protocol == .HTTP1 {
		assert(pool_client_open(t, c, u.run.port, &u.credentials.roots))
		append(&wire, ..transmute([]u8)fmt.tprintf("GET %s HTTP/1.1\r\nHost: a\r\n\r\n", path))
	} else {
		assert(pool_h2_open(t, c, &u.run, &u.credentials.roots))
		pool_h2_frame(&wire, 4, 0, 0, {0, 4, 0x40, 0, 0, 0})
		pool_h2_frame(&wire, 8, 0, 0, {0x40, 0, 0, 0})
		append(&head, 0x82, 0x87, 0x41, 1, 'a', 0x04, u8(len(path)))
		append(&head, ..transmute([]u8)path)
		pool_h2_frame(&wire, 1, 5, 1, head[:])
	}

	_, error := tls_api.write(&c.conn, wire[:])
	assert(error == nil)
}

@(test)
clients_that_read_no_answer_leave_the_records_to_others :: proc(t: ^testing.T) {
	for protocol in ([]Protocol{ .HTTP1, .HTTP2 }) {
		u := new(Unread_Server)
		defer free(u)
		if !unread_server_start(t, u, 2, time.Minute, protocol) do return
		defer unread_server_stop(t, u)
		unread: [4]Pool_Client
		defer for &c in unread do pool_client_close(&c)
		for &c in unread do unread_client_ask(t, u, &c, protocol)

		moved, same := 0, 0
		for _ in 0 ..< 4000 {
			now := unread_moved(u)
			same = same + 1 if now == moved && now > len(unread) * UNREAD_BEGUN_BYTES else 0
			moved = now
			if same == 40 do break
			time.sleep(5 * time.Millisecond)
		}
		testing.expectf(t, same == 40, "%v: the answers never came to rest: %d octets", protocol, moved)
		held := unread_records(u)
		testing.expectf(t, held == 0 || ODIN_OS != .Linux, "%v: they hold %d records", protocol, held)
		testing.expect_value(t, server_memory(&u.run.s).record_waits, 0)
	}
	free_all(context.temp_allocator)
}

unread_moved :: proc(u: ^Unread_Server) -> (moved: int) {
	sync.lock(&u.run.s._mutex)
	defer sync.unlock(&u.run.s._mutex)
	for conn in u.run.s._connections do moved += stream_sent(&conn.stream)
	return
}

Confirmed_Pair :: struct {
	r:      Runtime,
	server: Server,
	conn:   Server_Connection,
	client: net.TCP_Socket,
	sent:   int,
}

confirmed_pair_open :: proc(t: ^testing.T, p: ^Confirmed_Pair) {
	assert(init(&p.r, {workers = 1, task_capacity = 2, io_capacity = 4}) == nil)
	assert(start(&p.r) == nil)
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	defer net.close(listener)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == .None)
	dialed: net.Network_Error
	p.client, dialed = net.dial_tcp(endpoint)
	assert(dialed == nil)
	accepted, _, accept_error := net.accept_tcp(listener)
	assert(accept_error == .None)
	assert(net.set_blocking(accepted, false) == nil)
	octets: [16384]u8
	for full := 0; full < 30; {
		n, failed := net.send_tcp(accepted, octets[:])
		p.sent += n
		full = 0 if failed == nil else full + 1
		if full > 0 do time.sleep(5 * time.Millisecond)
	}
	p.conn.task.resume = proc(_: rawptr) -> Resume_Result { return .Done }
	assert(register(&p.r, &p.conn.task) == nil)
	adopted: Runtime_Error
	p.conn.socket, adopted = adopt(&p.r, &p.conn.task, accepted)
	assert(adopted == nil)
}

confirmed_pair_close :: proc(t: ^testing.T, p: ^Confirmed_Pair) {
	net.close(p.client)
	assert(close(p.conn.socket) == nil)
	assert(wake(&p.r, &p.conn.task))
	assert(wait_idle(&p.r) == nil)
	shutdown(&p.r)
	assert(join(&p.r) == nil)
	assert(destroy(&p.r) == nil)
}

confirmed_pair_settle :: proc(t: ^testing.T, p: ^Confirmed_Pair) -> int {
	last, same := -1, 0
	for _ in 0 ..< 2000 {
		queued, error := rt.unconfirmed(p.conn.socket)
		testing.expect_value(t, error, nil)
		same = same + 1 if queued == last else 0
		last = queued
		if same == 60 do return queued
		time.sleep(5 * time.Millisecond)
	}
	testing.fail_now(t, "the client's confirmations never settled")
}

@(test)
server_takes_as_progress_only_what_a_client_confirmed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	p := new(Confirmed_Pair)
	defer free(p)
	confirmed_pair_open(t, p)
	defer confirmed_pair_close(t, p)
	p.server._config.record_wait_timeout = 10 * time.Second
	p.conn.server, p.conn.unit_moved = &p.server, p.sent
	second := i64(time.Second)
	look :: proc(p: ^Confirmed_Pair, now: i64, rate: f64) -> bool {
		return server_connection_progressed(&p.conn, p.conn.unit_until, now, rate)
	}

	queued := confirmed_pair_settle(t, p)
	testing.expectf(t, queued > 0 && queued < p.sent, "%d of %d octets unconfirmed", queued, p.sent)
	p.conn.unit_until = second
	testing.expect(t, !look(p, 2 * second, 1e12), "a client slower than the floor was spared")
	testing.expect_value(t, p.conn.unit_until, second)
	testing.expect(t, look(p, 2 * second, 500), "what the client confirmed is no progress")
	testing.expect_value(t, p.conn.unit_until, 7 * second)
	testing.expect(t, !look(p, 8 * second, 500), "old progress counted twice")

	buffer := make([]u8, 1 << 20)
	defer delete(buffer)
	for got := 0; got < p.sent; {
		n, failed := net.recv_tcp(p.client, buffer)
		assert(failed == nil && n > 0)
		got += n
	}
	testing.expect_value(t, confirmed_pair_settle(t, p), 0)
	testing.expect(t, look(p, 8 * second, 500), "octets taken from the socket's buffer are no progress")
	testing.expect_value(t, p.conn.unit_until, 13 * second)
	testing.expect(t, server_connection_progressed(&p.conn, 12 * second, 14 * second, 500), "a connection that ran meanwhile was closed")
}

UNREAD_LIMIT :: 300 * time.Millisecond

Unread_Protocol :: enum {
	Plain,
	TLS,
	H2,
}

Unread_Whole :: struct {
	r:           Runtime,
	run:         Pool_Server,
	credentials: Pool_Credentials,
	store:       [1]^Certificate,
	protocol:    Unread_Protocol,
}

unread_whole_start :: proc(t: ^testing.T, u: ^Unread_Whole, protocol: Unread_Protocol, config: Server_Config) -> bool {
	testing.set_fail_timeout(t, 120 * time.Second)
	if !pool_credentials_load(t, &u.credentials) {
		return false
	}
	assert(init(&u.r, {workers = 1, task_capacity = 64, io_capacity = 128}) == nil)
	assert(start(&u.r) == nil)
	u.protocol = protocol
	u.store = { u.credentials.store }
	u.run.body = make([]u8, 1500 << 10)
	u.run.config = config
	u.run.config.protocols = {.HTTP2} if protocol == .H2 else {.HTTP1}
	if config.max_connections == 0 do u.run.config.max_connections = 16
	if protocol != .Plain {
		u.run.config.tls = Accept_TLS_Config{certificates = u.store[:]}
	}
	return pool_server_start(t, &u.r, &u.run)
}

unread_whole_stop :: proc(t: ^testing.T, u: ^Unread_Whole) {
	pool_server_stop(t, &u.r, &u.run)
	delete(u.run.body)
	pool_credentials_destroy(t, &u.credentials)
}

unread_whole_connections :: proc(u: ^Unread_Whole) -> int {
	return server_memory(&u.run.s).pools[SERVER_POOL_CONNECTION].used
}

unread_whole_open :: proc(t: ^testing.T, u: ^Unread_Whole, c: ^Pool_Client) {
	switch u.protocol {
	case .Plain:
		socket, ok := pool_plain_dial(t, u.run.port)
		assert(ok)
		c.transport.socket = socket
	case .TLS:
		assert(pool_client_open(t, c, u.run.port, &u.credentials.roots))
	case .H2:
		assert(pool_h2_open(t, c, &u.run, &u.credentials.roots))
		wire: [dynamic]u8
		defer delete(wire)
		pool_h2_frame(&wire, 4, 0, 0, {0, 4, 0x40, 0, 0, 0})
		pool_h2_frame(&wire, 8, 0, 0, {0x40, 0, 0, 0})
		_, error := tls_api.write(&c.conn, wire[:])
		assert(error == nil)
	}

	for _ in 0 ..< 2000 {
		if unread_whole_listed(u) do return
		time.sleep(5 * time.Millisecond)
	}
	panic("the server never listed the connection")
}

unread_whole_listed :: proc(u: ^Unread_Whole) -> bool {
	sync.lock(&u.run.s._mutex)
	defer sync.unlock(&u.run.s._mutex)
	assert(len(u.run.s._connections) <= 1)
	for conn in u.run.s._connections {
		assert(rt.set_option(conn.socket, .Send_Buffer_Size, 16 * 1024) == nil)
	}

	return len(u.run.s._connections) == 1
}

unread_whole_close :: proc(u: ^Unread_Whole, c: ^Pool_Client) {
	if u.protocol == .Plain {
		net.close(c.transport.socket)
	} else {
		pool_client_close(c)
	}
}

unread_whole_send :: proc(u: ^Unread_Whole, c: ^Pool_Client, wire: []u8) {
	if u.protocol == .Plain {
		_, error := net.send_tcp(c.transport.socket, wire)
		assert(error == nil)
	} else {
		_, error := tls_api.write(&c.conn, wire)
		assert(error == nil)
	}
}

unread_whole_ask :: proc(u: ^Unread_Whole, c: ^Pool_Client, stream: u32, path: string, body := 0) {
	if u.protocol != .H2 {
		unread_whole_send(u, c, transmute([]u8)fmt.tprintf("GET %s HTTP/1.1\r\nHost: a\r\n\r\n", path))
		return
	}
	head, wire: [dynamic]u8
	defer delete(head)
	defer delete(wire)
	append(&head, 0x83 if body > 0 else 0x82, 0x87, 0x41, 1, 'a', 0x04, u8(len(path)))
	append(&head, ..transmute([]u8)path)
	pool_h2_frame(&wire, 1, 4 if body > 0 else 5, stream, head[:])
	unread_whole_send(u, c, wire[:])

	for left := body; left > 0; {
		size := min(left, 8000)
		left -= size
		clear(&wire)
		pool_h2_frame(&wire, 0, 1 if left == 0 else 0, stream, u.run.body[:size])
		unread_whole_send(u, c, wire[:])
	}
}

unread_client_is_cut_sooner :: proc(t: ^testing.T, protocol: Unread_Protocol) {
	u := new(Unread_Whole)
	defer free(u)
	config := Server_Config {
		max_connections = 1,
		http1 = {write_timeout = time.Hour, min_transfer_rate = -1, idle_timeout = time.Hour},
		http2 = {write_timeout = time.Hour, response_min_rate = -1, idle_timeout = time.Hour},
	}
	if !unread_whole_start(t, u, protocol, config) do return
	defer unread_whole_stop(t, u)
	c: Pool_Client
	unread_whole_open(t, u, &c)
	defer unread_whole_close(u, &c)
	unread_whole_ask(u, &c, 1, fmt.tprintf("/size/%d", len(u.run.body)))
	asked := time.tick_now()

	for _ in 0 ..< 12_000 {
		if unread_whole_connections(u) == 0 do break
		time.sleep(5 * time.Millisecond)
	}

	lasted := time.tick_since(asked)
	testing.expect(t, unread_whole_connections(u) == 0, "a silent client keeps the only connection")
	testing.expectf(t, lasted > http.RATE_PRESSED_GRACE - time.Second, "cut after %v", lasted)
	free_all(context.temp_allocator)
}

@(test)
a_connection_is_pressed_while_less_than_a_quarter_of_the_request_memory_is_free :: proc(t: ^testing.T) {
	u := new(Unread_Whole)
	defer free(u)
	if !unread_whole_start(t, u, .TLS, {}) do return
	defer unread_whole_stop(t, u)
	c: Pool_Client
	unread_whole_open(t, u, &c)
	defer unread_whole_close(u, &c)
	pools := [1]^budget.Sharded_Pool{&u.run.s._blocks.blocks}
	drain := Pool_Drain{pools = pools[:]}
	defer pool_drain_destroy(&drain)
	pressed :: proc(_: ^Server, conn: ^Server_Connection) -> int { return int(server_connection_pressed(conn)) }
	testing.expect(t, unread_visit(&u.r, &u.run.s, pressed) == 0, "pressed with all its memory free")
	assert(pool_drain_run(t, &u.r, &drain, false))
	testing.expect(t, unread_visit(&u.r, &u.run.s, pressed) == 1, "not pressed without memory for requests")
	assert(pool_drain_run(t, &u.r, &drain, true))
	testing.expect(t, unread_visit(&u.r, &u.run.s, pressed) == 0, "pressed after its memory came back")
}

@(test)
a_silent_client_leaves_a_full_server_sooner_over_http1 :: proc(t: ^testing.T) {
	unread_client_is_cut_sooner(t, .TLS)
}

@(test)
a_silent_client_leaves_a_full_server_sooner_over_http2 :: proc(t: ^testing.T) {
	unread_client_is_cut_sooner(t, .H2)
}

unread_client_is_cut :: proc(t: ^testing.T, protocol: Unread_Protocol) {
	u := new(Unread_Whole)
	defer free(u)
	config := Server_Config {
		http1 = {write_timeout = UNREAD_LIMIT, idle_timeout = time.Hour},
		http2 = {write_timeout = UNREAD_LIMIT, response_timeout = time.Hour, idle_timeout = time.Hour},
	}
	if !unread_whole_start(t, u, protocol, config) do return
	defer unread_whole_stop(t, u)

	for kind in ([]string{"size", "stream"}) {
		c: Pool_Client
		unread_whole_open(t, u, &c)
		defer unread_whole_close(u, &c)
		unread_whole_ask(u, &c, 1, fmt.tprintf("/%s/%d", kind, len(u.run.body)))
		for _ in 0 ..< 6000 {
			if unread_whole_connections(u) == 0 do break
			time.sleep(5 * time.Millisecond)
		}
		testing.expectf(t, unread_whole_connections(u) == 0, "/%s: a client that reads nothing keeps its connection", kind)
		when ODIN_OS == .Linux {
			_, error := net.send_tcp(c.transport.socket, {0})
			testing.expectf(t, error != nil, "/%s: the system still holds the connection", kind)
		}
	}
	free_all(context.temp_allocator)
}

@(test)
a_client_that_reads_nothing_is_cut_over_http1 :: proc(t: ^testing.T) {
	unread_client_is_cut(t, .Plain)
}

@(test)
a_client_that_reads_nothing_is_cut_over_http1_with_tls :: proc(t: ^testing.T) {
	unread_client_is_cut(t, .TLS)
}

@(test)
a_client_that_reads_nothing_is_cut_over_http2 :: proc(t: ^testing.T) {
	unread_client_is_cut(t, .H2)
}

Unread_Tail :: struct {
	sent, accepted: int,
	whole, sending: bool,
}

unread_tail_look :: proc(u: ^Unread_Whole) -> (tail: Unread_Tail) {
	sync.lock(&u.run.s._mutex)
	defer sync.unlock(&u.run.s._mutex)
	for conn in u.run.s._connections {
		tail.sent, tail.sending = stream_sent(&conn.stream), stream_sending(&conn.stream)
		if u.protocol == .H2 {
			d := &conn.h2._driver
			tail.accepted, tail.whole = int(sync.atomic_load(&d.bytes_sent)), conn.h2._high == 0
		} else {
			tail.accepted = int(sync.atomic_load(&conn.h1._stats.bytes_sent))
			tail.whole = conn.h1._response_done || conn.h1._requests > 0
		}
	}
	return
}

unread_tail_settled :: proc(t: ^testing.T, u: ^Unread_Whole, c: ^Pool_Client, size: int) -> (tail: Unread_Tail) {
	unread_whole_open(t, u, c)
	_ = unread_visit(&u.r, &u.run.s, proc(_: ^Server, conn: ^Server_Connection) -> int {
		conn.stream._refused, conn.stream._tls.room_used = true, min(int) / 2
		return 0
	})
	unread_whole_ask(u, c, 1, fmt.tprintf("/size/%d", size))
	for same := 0; same < 20; {
		time.sleep(5 * time.Millisecond)
		next := unread_tail_look(u)
		same = same + 1 if next.sent == tail.sent && next.accepted > 0 else 0
		tail = next
	}
	return
}

unread_tail_leave :: proc(t: ^testing.T, u: ^Unread_Whole, c: ^Pool_Client) -> int {
	FRAME :: 16384
	frame_head := 9 if u.protocol == .H2 else 0
	size, around := 100, 0
	for attempt in 0 ..< 60 {
		tail := unread_tail_settled(t, u, c, size)
		if tail.whole && tail.sending do return size
		if around == 0 {
			around, size = tail.accepted - size - frame_head, len(u.run.body)
		} else if tail.whole {
			size += FRAME
		} else {
			size = tail.accepted - 32 * (1 + attempt % 7) - around
			size -= frame_head * (1 + size / FRAME)
		}
		unread_whole_close(u, c)
		c^ = {}
		for _ in 0 ..< 2000 {
			if unread_whole_connections(u) == 0 do break
			time.sleep(5 * time.Millisecond)
		}
	}
	testing.fail_now(t, "no answer left a tail")
}

unread_tail_keeps_the_connection :: proc(t: ^testing.T, protocol: Unread_Protocol) {
	u := new(Unread_Whole)
	defer free(u)
	config := Server_Config {
		http1 = {write_timeout = time.Hour, idle_timeout = UNREAD_LIMIT},
		http2 = {response_timeout = time.Hour, write_timeout = time.Hour, idle_timeout = UNREAD_LIMIT},
	}
	if !unread_whole_start(t, u, protocol, config) do return
	defer unread_whole_stop(t, u)
	c: Pool_Client
	size := unread_tail_leave(t, u, &c)
	defer unread_whole_close(u, &c)
	time.sleep(4 * UNREAD_LIMIT)
	testing.expect(t, unread_tail_look(u).sending, "the tail left while nobody read")

	for path, i in ([]string{fmt.tprintf("/size/%d", size), "/size/5"}) {
		if i > 0 do unread_whole_ask(u, &c, 3, path)
		if protocol == .H2 {
			ends, _ := pool_h2_count_until(&c, 1)
			testing.expectf(t, ends == 1, "%s did not end", path)
		} else {
			bodies: [dynamic]u8
			defer delete(bodies)
			testing.expectf(t, td_read_responses(t, &c.conn, 1, &bodies), "%s did not end", path)
		}
	}
	free_all(context.temp_allocator)
}

@(test)
a_connection_is_idle_once_its_answer_was_sent_over_http1 :: proc(t: ^testing.T) {
	unread_tail_keeps_the_connection(t, .TLS)
}

@(test)
a_connection_is_idle_once_its_answer_was_sent_over_http2 :: proc(t: ^testing.T) {
	unread_tail_keeps_the_connection(t, .H2)
}

@(test)
a_stream_counts_the_octets_its_socket_moved :: proc(t: ^testing.T) {
	BODY :: 40_000
	for protocol in Unread_Protocol {
		u := new(Unread_Whole)
		defer free(u)
		u.run.read_body = true
		if !unread_whole_start(t, u, protocol, {}) do return
		defer unread_whole_stop(t, u)
		c: Pool_Client
		unread_whole_open(t, u, &c)
		defer unread_whole_close(u, &c)
		path := fmt.tprintf("/size/%d", BODY)
		if protocol == .H2 {
			unread_whole_ask(u, &c, 1, path, BODY)
		} else {
			head := fmt.tprintf("POST %s HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n", path, BODY)
			unread_whole_send(u, &c, transmute([]u8)head)
			unread_whole_send(u, &c, u.run.body[:BODY])
		}

		sent, received := 0, 0
		for _ in 0 ..< 2000 {
			sync.lock(&u.run.s._mutex)
			for conn in u.run.s._connections {
				sent, received = stream_sent(&conn.stream), stream_moved(&conn.stream) - sent
			}
			sync.unlock(&u.run.s._mutex)
			if sent > BODY && (received > BODY || protocol == .Plain) do break
			time.sleep(5 * time.Millisecond)
		}
		testing.expectf(t, sent > BODY, "%v: %d octets sent", protocol, sent)
		testing.expectf(t, received > BODY || protocol == .Plain, "%v: %d octets received", protocol, received)
	}
	free_all(context.temp_allocator)
}

Http_1_0_Client :: enum {
	Plain,
	TLS,
	TLS_Without_Goodbyes,
}

@(test)
an_http_1_0_answer_that_was_cut_does_not_look_whole :: proc(t: ^testing.T) {
	SIZE :: 20_000
	for client in Http_1_0_Client {
		if client == .TLS_Without_Goodbyes && ODIN_OS != .Linux do continue
		u := new(Unread_Whole)
		defer free(u)
		if !unread_whole_start(t, u, .Plain if client == .Plain else .TLS, {}) do return
		defer unread_whole_stop(t, u)

		for route in ([]string{"/open/", "/cut/", "/late/"}) {
			c: Pool_Client
			unread_whole_open(t, u, &c)
			defer unread_whole_close(u, &c)
			assert(net.set_option(c.transport.socket, .Receive_Timeout, 30 * time.Second) == nil)
			ask := fmt.tprintf("GET %s%d HTTP/1.0\r\n\r\n", route, SIZE)
			unread_whole_send(u, &c, transmute([]u8)ask)
			piece: [4096]u8
			got := 0
			looks_whole := false
			for {
				n: int
				ended: bool
				if client == .TLS {
					error: tls_api.Error
					n, error = tls_api.read(&c.conn, piece[:])
					looks_whole = error == tls_api.Protocol_Error.Close_Notify
					ended = error != nil
				} else {
					error: net.TCP_Recv_Error
					n, error = net.recv_tcp(c.transport.socket, piece[:])
					looks_whole = n == 0 && error == nil
					ended = n == 0 || error != nil
				}
				got += n
				if ended do break
			}
			testing.expectf(
				t,
				looks_whole == (route == "/open/"),
				"%v: %s looks whole after %d octets: %v",
				client,
				route,
				got,
				looks_whole,
			)
			testing.expectf(t, got > SIZE || route != "/open/", "%v: %s sent %d octets", client, route, got)
			for _ in 0 ..< 2000 {
				if unread_whole_connections(u) == 0 do break
				time.sleep(5 * time.Millisecond)
			}
		}
	}
	free_all(context.temp_allocator)
}
