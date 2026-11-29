package tls

// The blocking client's TCP transport (tcp_transport, plan 084): a read
// with a deadline after the peer reset the connection still returns what
// arrived before the reset, then the reset. On macOS the per-read timeout
// update (setsockopt SO_RCVTIMEO) fails with EINVAL once the socket received
// an RST, and the fork's adapter (net.tcp_connection) returned that failure
// without trying recv, so the octets already in the socket were never read.

import "core:net"
import "core:testing"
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

// The server end sends text and then resets the connection (SO_LINGER 0);
// both reach the client's socket.
transport_reset :: proc(t: ^testing.T, server: net.TCP_Socket, text: string) {
	sent, send_error := net.send_tcp(server, transmute([]u8)text)
	testing.expect(t, send_error == nil && sent == len(text), "sent")
	_ = net.set_option(server, .Linger, time.Duration(0))
	net.close(server)
	time.sleep(100 * time.Millisecond)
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
			testing.expect(t, net.set_read_deadline(conn, time.time_add(time.now(), 2 * time.Second)) == nil)
			transport_reset(t, server, "response")
		} else {
			// The socket is reset by now: its timeout may not be settable,
			// and that is no reason to refuse the deadline.
			transport_reset(t, server, "response")
			testing.expectf(t, net.set_read_deadline(conn, time.time_add(time.now(), 2 * time.Second)) == nil, "late: the deadline was taken")
		}

		buffer: [64]u8
		n, error := conn.read(conn.data, buffer[:])
		testing.expectf(t, error == nil && string(buffer[:n]) == "response", "late %v: read %q, %v", late, string(buffer[:n]), error)

		began := time.tick_now()
		n, error = conn.read(conn.data, buffer[:])
		took := time.tick_since(began)
		testing.expectf(t, n == 0 && error != nil, "late %v: after the data, the reset: %d, %v", late, n, error)
		testing.expectf(t, error != net.TCP_Recv_Error.Timeout && took < time.Second, "late %v: the reset, not the deadline: %v after %v", late, error, took)
		_ = conn.close(conn.data)
	}
}

// The same through the TLS client (dial_until, read with a deadline): the
// server echoes "ping" and resets the connection before the client reads; the
// read returns the echo.
@(test)
tls_read_with_a_deadline_after_a_reset_returns_the_data :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	roots: Root_Pool
	matrix_roots(&roots, false)
	defer root_pool_destroy(&roots)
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
	// The echo and the RST are in the client's socket now.
	time.sleep(100 * time.Millisecond)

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
	testing.expectf(t, time.tick_since(began) < time.Second, "the wait ended at the deadline: %v", time.tick_since(began))

	testing.expect(t, net.set_read_deadline(conn, time.time_add(time.now(), -time.Second)) == nil)
	n, error = conn.read(conn.data, buffer[:])
	testing.expectf(t, n == 0 && error == net.TCP_Recv_Error.Timeout, "a passed deadline: %d, %v", n, error)

	_ = conn.close(conn.data)
	n, error = conn.read(conn.data, buffer[:])
	testing.expectf(t, error == net.Connection_Error.Closed, "after close: %v", error)
}
