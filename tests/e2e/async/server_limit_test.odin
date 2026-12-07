package async_e2e

// Server_Config.max_connections_per_address (plan 082, audit 080 finding F3):
// TCP connections from one address beyond the limit are closed as soon as
// they are accepted; zero, the default, has no such limit.

import "core:log"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"
import async "shared:async"

// A GET /hello on socket: true when it was answered 200.
usl_hello :: proc(socket: net.TCP_Socket) -> bool {
	request := "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"
	if _, error := net.send_tcp(socket, transmute([]u8)request); error != nil {
		return false
	}
	buffer: [512]u8
	n, error := net.recv_tcp(socket, buffer[:])
	return error == nil && strings.has_prefix(string(buffer[:n]), "HTTP/1.1 200")
}

// Whether the server closed socket within the receive timeout, without a
// word.
usl_closed :: proc(socket: net.TCP_Socket) -> bool {
	buffer: [64]u8
	n, error := net.recv_tcp(socket, buffer[:])
	return error == nil && n == 0 || error != nil && error != .Would_Block && error != .Timeout && error != .Interrupted
}

usl_dial :: proc(port: int) -> net.TCP_Socket {
	socket, error := e2e_dial_tcp(net.Endpoint{net.IP4_Loopback, port})
	assert(error == nil)
	_ = net.set_option(socket, .Receive_Timeout, 2 * time.Second)
	return socket
}

// Two connections from 127.0.0.1 are served; a third is closed at once, and
// once one of the two closed a new one is served again. A server without the
// limit serves all three.
@(test)
server_limits_connections_per_address :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	r: async.Runtime
	us_runtime(&r)
	app: US_App
	if us_start(t, &app, &r, {protocols = {.HTTP1}, max_connections_per_address = 2}) {
		a, b := usl_dial(app.port), usl_dial(app.port)
		testing.expect(t, usl_hello(a), "the first connection was served")
		testing.expect(t, usl_hello(b), "the second connection was served")
		c := usl_dial(app.port)
		closed := usl_closed(c)
		log.infof("a third connection from the address: closed %v", closed)
		testing.expect(t, closed, "the third connection from the address was closed")
		net.close(c)

		e2e_close_tcp(a)
		// The server retires the closed connection, then admits a new one;
		// 30 s is the hang guard.
		served := false
		began := time.tick_now()
		for !served && time.tick_since(began) < 30 * time.Second {
			d := usl_dial(app.port)
			served = usl_hello(d)
			e2e_close_tcp(d)
			if !served {
				time.sleep(50 * time.Millisecond)
			}
		}
		testing.expect(t, served, "a new connection was served once one closed")
		e2e_close_tcp(b)
		us_stop(t, &app)
	}
	us_end(t, &app)

	r2: async.Runtime
	us_runtime(&r2)
	open: US_App
	if us_start(t, &open, &r2, {protocols = {.HTTP1}}) {
		sockets: [3]net.TCP_Socket
		for &socket, i in sockets {
			socket = usl_dial(open.port)
			testing.expectf(t, usl_hello(socket), "connection %d served without a per-address limit", i)
		}
		for socket in sockets {
			e2e_close_tcp(socket)
		}
		us_stop(t, &open)
	}
	us_end(t, &open)
}
