package async

import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import rt "runtime"
import tls_api "tls"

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
	u.run.config.max_connections = 16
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
		if unread_whole_connections(u) == 1 do break
		time.sleep(5 * time.Millisecond)
	}
	sync.lock(&u.run.s._mutex)
	defer sync.unlock(&u.run.s._mutex)
	assert(len(u.run.s._connections) == 1)
	for conn in u.run.s._connections {
		assert(rt.set_option(conn.socket, .Send_Buffer_Size, 16 * 1024) == nil)
	}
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

unread_client_is_cut :: proc(t: ^testing.T, protocol: Unread_Protocol) {
	u := new(Unread_Whole)
	defer free(u)
	config := Server_Config {
		http1 = {write_timeout = UNREAD_LIMIT, idle_timeout = time.Hour},
		http2 = {response_timeout = UNREAD_LIMIT, idle_timeout = time.Hour},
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
		_, error := net.send_tcp(c.transport.socket, {0})
		testing.expectf(t, error != nil, "/%s: the system still holds the connection", kind)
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
		http2 = {response_timeout = time.Hour, idle_timeout = UNREAD_LIMIT},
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
