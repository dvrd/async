package async

import "core:fmt"
import "core:net"
import "core:sync"
import "core:testing"
import "core:time"
import rt "runtime"
import tls_api "tls"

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
