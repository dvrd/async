package tls

// The blocking client's TCP transport (tcp_transport, plan 084): a read
// with a deadline after the peer reset the connection still returns what
// arrived before the reset, then the reset. On macOS the per-read timeout
// update (setsockopt SO_RCVTIMEO) fails with EINVAL once the socket received
// an RST, and the fork's adapter (net.tcp_connection) returned that failure
// without trying recv, so the octets already in the socket were never read.

import "core:log"
import "core:net"
import "core:testing"
import "core:thread"
import "core:time"

// A connected loopback pair.
transport_pair :: proc(t: ^testing.T) -> (client, server: net.TCP_Socket, ok: bool) {
	listener, listen_error := net.listen_tcp({address = net.IP4_Loopback, port = 0})
	if !testing.expect(t, listen_error == nil, "listen") {
		return
	}
	defer net.close(listener)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	if !testing.expect(t, endpoint_error == nil, "bound endpoint") {
		return
	}
	dial_error: net.Network_Error
	client, dial_error = net.dial_tcp(endpoint)
	if !testing.expect(t, dial_error == nil, "dial") {
		return
	}
	accept_error: net.Network_Error
	server, _, accept_error = net.accept_tcp(listener)
	if !testing.expect(t, accept_error == nil, "accept") {
		net.close(client)
		return
	}

	return client, server, true
}

// Waits until n octets are queued in the socket (30 s is a hang guard).
transport_wait_queued :: proc(t: ^testing.T, socket: net.TCP_Socket, n: int) {
	began := time.tick_now()
	for tls_test_tcp_queued(socket) < n && time.tick_since(began) < 30 * time.Second {
		time.sleep(time.Millisecond)
	}
	testing.expectf(t, tls_test_tcp_queued(socket) >= n, "%d octets reached the client's socket", n)
}

// The server end sends text and then resets the connection (SO_LINGER 0);
// both reach the client's socket. The text is observable there; the reset is
// not (see tcp_transport_reads_what_arrived_before_a_reset).
transport_reset :: proc(t: ^testing.T, client, server: net.TCP_Socket, text: string) {
	sent, send_error := net.send_tcp(server, transmute([]u8)text)
	testing.expect(t, send_error == nil && sent == len(text), "sent")
	_ = net.set_option(server, .Linger, time.Duration(0))
	net.close(server)
	transport_wait_queued(t, client, len(text))
}

@(test)
tcp_transport_reads_what_arrived_before_a_reset :: proc(t: ^testing.T) {
	// The deadline set before the reset arrived, and after it.
	for late in ([]bool{false, true}) {
		tcp: net.TCP_Connection
		conn := tcp_transport(&tcp)
		client, server, ok := transport_pair(t)
		if !ok {
			return
		}
		tcp.socket = client
		if !late {
			testing.expect(t, net.set_read_deadline(conn, time.time_add(time.now(), time.Minute)) == nil)
			transport_reset(t, client, server, "response")
		} else {
			// The socket is reset by now: its timeout may not be settable,
			// and that is no reason to refuse the deadline.
			transport_reset(t, client, server, "response")
			testing.expectf(t, net.set_read_deadline(conn, time.time_add(time.now(), time.Minute)) == nil, "late: the deadline was taken")
		}

		buffer: [64]u8
		n, error := conn.read(conn.data, buffer[:])
		testing.expectf(t, error == nil && string(buffer[:n]) == "response", "late %v: read %q, %v", late, string(buffer[:n]), error)

		began := time.tick_now()
		n, error = conn.read(conn.data, buffer[:])
		took := time.tick_since(began)
		if error == net.TCP_Recv_Error.Timeout {
			// On macOS loopback a peer's SO_LINGER 0 reset sometimes never
			// reaches the socket (at v0.9.0 too): the read then ends at its
			// deadline, which is all that can be asked of it.
			log.warnf("late %v: no reset arrived; the read ended at its deadline after %v", late, took)
		} else {
			testing.expectf(t, n == 0 && error != nil, "late %v: after the data, the reset: %d, %v", late, n, error)
			// The deadline is a minute: ending at it is the wrong behaviour, and
			// the bound is a hang guard below it.
			testing.expectf(t, took < 30 * time.Second, "late %v: the reset, not the deadline: %v after %v", late, error, took)
		}
		_ = conn.close(conn.data)
	}
}

// The same through the TLS client (dial_until, read with a deadline): the
// server echoes "ping" and resets the connection before the client reads; the
// read returns the echo.
@(test)
tls_read_with_a_deadline_after_a_reset_returns_the_data :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)
	config := Config{root_cas = roots.roots[:roots.count], offer = .Upstream}

	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo_Then_Reset) {
		return
	}
	conn := new(Conn)
	defer free(conn)
	dialed := dial_until(conn, "localhost", server.endpoint.port, config, time.time_add(time.now(), 10 * time.Second), nil, nil)
	if !testing.expect_value(t, dialed, nil) {
		socket_test_join(&server)
		return
	}
	testing.expect_value(t, set_read_deadline(conn, time.time_add(time.now(), 5 * time.Second)), nil)
	_, sent := write(conn, transmute([]u8)string("ping"))
	testing.expect_value(t, sent, nil)
	socket_test_join(&server)
	// The echo reaches the client's socket (the RST is not observable there).
	transport_wait_queued(t, conn.tcp.socket, len("ping"))

	reply: [16]u8
	n, received := read(conn, reply[:])
	testing.expectf(t, received == nil && string(reply[:n]) == "ping", "read %q, %v", string(reply[:n]), received)
	_ = abort(conn)
}

// What the fork's adapter does stays: the plain recv, a deadline that passes
// while the read waits ends it with Timeout, and one already passed fails the
// read before any recv; a closed transport is Closed.
@(test)
tcp_transport_keeps_the_adapter_contract :: proc(t: ^testing.T) {
	tcp: net.TCP_Connection
	conn := tcp_transport(&tcp)
	client, server, ok := transport_pair(t)
	if !ok {
		return
	}
	defer net.close(server)
	tcp.socket = client
	sent, _ := net.send_tcp(server, transmute([]u8)string("abc"))
	testing.expect_value(t, sent, 3)

	buffer: [8]u8
	n, error := conn.read(conn.data, buffer[:])
	testing.expectf(t, error == nil && string(buffer[:n]) == "abc", "read %q, %v", string(buffer[:n]), error)

	testing.expect(t, net.set_read_deadline(conn, time.time_add(time.now(), 50 * time.Millisecond)) == nil)
	began := time.tick_now()
	n, error = conn.read(conn.data, buffer[:])
	testing.expectf(t, n == 0 && error == net.TCP_Recv_Error.Timeout, "a deadline that passed while waiting: %d, %v", n, error)
	testing.expectf(t, time.tick_since(began) < 30 * time.Second, "the wait ended at the deadline: %v", time.tick_since(began))

	testing.expect(t, net.set_read_deadline(conn, time.time_add(time.now(), -time.Second)) == nil)
	n, error = conn.read(conn.data, buffer[:])
	testing.expectf(t, n == 0 && error == net.TCP_Recv_Error.Timeout, "a passed deadline: %d, %v", n, error)

	// Cleared after both: no bound, and what the peer sends 200 ms later (past
	// the 50 ms the first deadline put on the socket) is read.
	testing.expect(t, net.set_read_deadline(conn, {}) == nil)
	late := Transport_Late{server, 200 * time.Millisecond}
	th := thread.create_and_start_with_poly_data(&late, proc(l: ^Transport_Late) {
		time.sleep(l.after)
		net.send_tcp(l.server, transmute([]u8)string("d"))
	})
	n, error = conn.read(conn.data, buffer[:])
	testing.expectf(t, error == nil && n == 1, "a read after the deadline was cleared: %d, %v", n, error)
	thread.join(th)
	thread.destroy(th)
	// A write deadline set and cleared leaves writes unbounded too.
	testing.expect(t, net.set_write_deadline(conn, time.time_add(time.now(), time.Millisecond)) == nil)
	testing.expect(t, net.set_write_deadline(conn, {}) == nil)
	written, write_error := conn.write(conn.data, transmute([]u8)string("e"))
	testing.expectf(t, write_error == nil && written == 1, "a write after the deadline was cleared: %d, %v", written, write_error)

	_ = conn.close(conn.data)
	n, error = conn.read(conn.data, buffer[:])
	testing.expectf(t, error == net.Connection_Error.Closed, "after close: %v", error)
}

Transport_Late :: struct {
	server: net.TCP_Socket,
	after:  time.Duration,
}

// After a read with a deadline, clearing the deadline makes the next read
// unbounded: the peer answers after 1.2 s, past the timeout the deadline put
// on the socket. A transport that only recorded the deadline left that
// timeout in place, and the read failed with Would_Block.
@(test)
tcp_transport_cleared_read_deadline_is_unbounded :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	tcp: net.TCP_Connection
	conn := tcp_transport(&tcp)
	client, server, ok := transport_pair(t)
	if !ok {
		return
	}
	defer net.close(server)
	tcp.socket = client
	sent, _ := net.send_tcp(server, transmute([]u8)string("a"))
	testing.expect_value(t, sent, 1)
	testing.expect(t, net.set_read_deadline(conn, time.time_add(time.now(), 400 * time.Millisecond)) == nil)
	buffer: [8]u8
	n, error := conn.read(conn.data, buffer[:])
	testing.expectf(t, error == nil && n == 1, "the first read: %d %v", n, error)
	testing.expect(t, net.set_read_deadline(conn, {}) == nil)

	late := Transport_Late{server, 1200 * time.Millisecond}
	th := thread.create_and_start_with_poly_data(&late, proc(l: ^Transport_Late) {
		time.sleep(l.after)
		net.send_tcp(l.server, transmute([]u8)string("b"))
	})
	began := time.tick_now()
	n, error = conn.read(conn.data, buffer[:])
	took := time.tick_since(began)
	testing.expectf(t, error == nil && n == 1 && buffer[0] == 'b', "a read with no deadline: %d %v after %v", n, error, took)
	testing.expectf(t, took >= time.Second, "the read waited for the peer: %v", took)
	thread.join(th)
	thread.destroy(th)
	_ = conn.close(conn.data)
}

// The same for writes: a write deadline fired while the socket was full, was
// cleared, and a write with no deadline waits until the peer drains.
@(test)
tcp_transport_cleared_write_deadline_is_unbounded :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	tcp: net.TCP_Connection
	conn := tcp_transport(&tcp)
	client, server, ok := transport_pair(t)
	if !ok {
		return
	}
	defer net.close(server)
	tcp.socket = client
	_ = net.set_option(client, .Send_Buffer_Size, 8 * 1024)
	_ = net.set_option(server, .Receive_Buffer_Size, 8 * 1024)
	testing.expect(t, net.set_write_deadline(conn, time.time_add(time.now(), 300 * time.Millisecond)) == nil)
	block := make([]u8, 1 << 20)
	defer delete(block)
	for {
		_, error := conn.write(conn.data, block[:])
		if error != nil {
			testing.expectf(t, error == net.TCP_Send_Error.Timeout, "the full socket: %v", error)
			break
		}
	}
	testing.expect(t, net.set_write_deadline(conn, {}) == nil)
	drain := Transport_Late{server, 1200 * time.Millisecond}
	th := thread.create_and_start_with_poly_data(&drain, proc(l: ^Transport_Late) {
		time.sleep(l.after)
		buf: [64 * 1024]u8
		for {
			n, e := net.recv_tcp(l.server, buf[:])
			if e != nil || n <= 0 {
				return
			}
		}
	})
	began := time.tick_now()
	n, error := conn.write(conn.data, block[:64 * 1024])
	took := time.tick_since(began)
	testing.expectf(t, error == nil && n > 0, "a write with no deadline: %d %v after %v", n, error, took)
	testing.expectf(t, took >= time.Second, "the write waited for the peer: %v", took)
	_ = conn.close(conn.data)
	thread.join(th)
	thread.destroy(th)
}

// End to end: dial_until bounds the handshake, then a read with no deadline
// waits as long as the peer takes, past what was left of the handshake's
// bound.
//
// The bound is a hang guard, generous for a loaded host (a handshake beside
// the rest of the package's tests took more than 3.2 s under the address
// sanitizer on a Linux VM with 8 cores and 16 busy loops, and more than
// 800 ms on a Mac at a load of 300), so the test takes as long as the
// bound. The peer answers only once the bound has passed, half a second
// after it, measured from the dial's start: a read that inherited the
// handshake's deadline would time out first.
TRD_HANDSHAKE_BOUND :: 20 * time.Second when .Address in ODIN_SANITIZER_FLAGS else 5 * time.Second
TRD_PAST_BOUND :: 500 * time.Millisecond
TRD_FAIL_TIMEOUT :: 3 * TRD_HANDSHAKE_BOUND

@(test)
tls_read_without_deadline_after_dial_until :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, TRD_FAIL_TIMEOUT)
	roots: Cert_Pool
	matrix_roots(&roots, false)
	defer cert_pool_destroy(&roots)
	config := Config{root_cas = roots.roots[:roots.count], offer = .Upstream}
	server: Socket_Test_Server
	if !socket_test_start(t, &server, .Echo) {
		return
	}
	conn := new(Conn)
	defer free(conn)
	dial_began := time.tick_now()
	dialed := dial_until(conn, "localhost", server.endpoint.port, config, time.time_add(time.now(), TRD_HANDSHAKE_BOUND), nil, nil)
	log.infof("the handshake took %v of its %v", time.tick_since(dial_began), TRD_HANDSHAKE_BOUND)
	if !testing.expect_value(t, dialed, nil) {
		socket_test_join(&server)
		return
	}
	// The peer's delay ends half a second past the handshake's bound.
	Late_Ping :: struct {
		conn:  ^Conn,
		delay: time.Duration,
	}
	late := Late_Ping{conn, TRD_HANDSHAKE_BOUND + TRD_PAST_BOUND - time.tick_since(dial_began)}
	th := thread.create_and_start_with_poly_data(&late, proc(l: ^Late_Ping) {
		time.sleep(l.delay)
		_, _ = write(l.conn, transmute([]u8)string("ping"))
	})
	began := time.tick_now()
	reply: [16]u8
	n, received := read(conn, reply[:])
	testing.expectf(t, received == nil && string(reply[:n]) == "ping", "read %q, %v after %v", string(reply[:n]), received, time.tick_since(began))
	thread.join(th)
	thread.destroy(th)
	_ = abort(conn)
	socket_test_join(&server)
}
