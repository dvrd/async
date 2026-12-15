package http3

// The UDP receive buffer of the listener (Live_Config.receive_buffer_bytes),
// a client (Client_Request) and a pool's lanes (Pool_Config): what each asks
// for, what the system grants, and the values refused. The system
// caps the request (net.core.rmem_max on Linux, which also reports double
// what it grants), so each listener is compared with a plain socket that asked
// for the same size, never with the size itself.

import "core:log"
import "core:net"
@(require) import "core:sys/linux"
@(require) import "core:sys/posix"
import "core:testing"
import "core:time"
import "shared:async/quic"
import "shared:async/tls"

// The receive buffer the system gives socket, as getsockopt reports it.
receive_buffer_of :: proc(socket: net.UDP_Socket) -> (int, bool) {
	value: i32
	when ODIN_OS == .Linux {
		length := u32(size_of(value))
		SOL_SOCKET :: 1
		SO_RCVBUF :: 8
		if linux.syscall(linux.SYS_getsockopt, linux.Fd(socket), SOL_SOCKET, SO_RCVBUF, &value, &length) < 0 {
			return 0, false
		}
	} else {
		length := posix.socklen_t(size_of(value))
		if posix.getsockopt(posix.FD(socket), posix.SOL_SOCKET, .RCVBUF, &value, &length) != .OK {
			return 0, false
		}
	}

	return int(value), true
}

// The receive buffer of a fresh UDP socket that asked for wanted (zero: asked
// for nothing).
receive_buffer_granted :: proc(t: ^testing.T, wanted: int) -> int {
	socket, error := net.make_unbound_udp_socket(.IP4)
	if !testing.expectf(t, error == nil, "a UDP socket: %v", error) {
		return 0
	}
	defer net.close(socket)
	if wanted > 0 {
		_ = net.set_option(socket, .Receive_Buffer_Size, wanted)
	}
	size, ok := receive_buffer_of(socket)
	testing.expect(t, ok, "getsockopt SO_RCVBUF")

	return size
}

// The receive buffer of a listener with receive_buffer_bytes set to wanted.
receive_buffer_of_listener :: proc(t: ^testing.T, store: ^tls.Certificate, wanted: int) -> int {
	l: Server
	l.config = listener_config_default()
	l.config.get_certificate = h3_test_get_certificate
	l.config.get_certificate_user = store
	l.config.endpoint = {net.IP4_Loopback, 0}
	l.config.receive_buffer_bytes = wanted
	_, listened := listener_listen(&l)
	defer listener_close(&l)
	if !testing.expectf(t, listened, "a listener with receive_buffer_bytes %d", wanted) {
		return 0
	}
	socket, ok := listener_socket(&l)
	testing.expect(t, ok, "the listener's socket")
	size, read := receive_buffer_of(socket)
	testing.expect(t, read, "getsockopt SO_RCVBUF on the listener")

	return size
}

@(test)
listener_asks_for_its_receive_buffer :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	system := receive_buffer_granted(t, 0)
	granted := receive_buffer_granted(t, LISTENER_RECEIVE_BUFFER)

	// Zero asks for LISTENER_RECEIVE_BUFFER: at least the system's default,
	// and more where the system grants it.
	by_default := receive_buffer_of_listener(t, store, 0)
	log.infof("receive buffers: the system's %d, a socket that asks for %d gets %d, the default listener %d", system, LISTENER_RECEIVE_BUFFER, granted, by_default)
	testing.expectf(t, by_default == granted, "the default listener has %d bytes; a socket that asks for %d gets %d", by_default, LISTENER_RECEIVE_BUFFER, granted)
	testing.expectf(t, by_default >= system, "the default listener has %d bytes, under the system's %d", by_default, system)
	if granted > system {
		testing.expectf(t, by_default > system, "the system grants %d over its %d, the listener has %d", granted, system, by_default)
	}

	// An explicit size is asked for as it is.
	testing.expect_value(t, receive_buffer_of_listener(t, store, 1 << 20), receive_buffer_granted(t, 1 << 20))

	// LISTENER_RECEIVE_BUFFER_OFF leaves the system's default.
	testing.expect_value(t, receive_buffer_of_listener(t, store, LISTENER_RECEIVE_BUFFER_OFF), system)
}

// The listener reads back the receive buffer the system gave it. No system
// grants an unprivileged socket 1 GiB (Linux caps it at net.core.rmem_max,
// macOS caps or refuses it past kern.ipc.maxsockbuf), so that listener records less
// than it asked for, where a host can see it (h3_server_stats). Before, the
// shortfall passed in silence: at 25,000 connections a VM capped at 212,992
// octets dropped 95,196 datagrams on a listener that had asked for 4 MiB.
@(test)
listener_reports_the_receive_buffer_it_was_granted :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	listen := proc(
		t: ^testing.T,
		store: ^tls.Certificate,
		wanted: int,
	) -> (asked, granted, reported: int) {
		l: Server
		l.config = listener_config_default()
		l.config.get_certificate = h3_test_get_certificate
		l.config.get_certificate_user = store
		l.config.endpoint = {net.IP4_Loopback, 0}
		l.config.receive_buffer_bytes = wanted
		_, listened := listener_listen(&l)
		defer listener_close(&l)
		testing.expectf(t, listened, "a listener with receive_buffer_bytes %d", wanted)
		socket, ok := listener_socket(&l)
		testing.expect(t, ok, "the listener's socket")
		raw, read := receive_buffer_of(socket)
		testing.expect(t, read, "getsockopt SO_RCVBUF on the listener")

		return l.ln.receive_wanted, l.ln.receive_granted, raw
	}

	plain := proc(t: ^testing.T, wanted: int) -> int {
		socket, error := net.make_unbound_udp_socket(.IP4)
		assert(error == nil)
		defer net.close(socket)
		if wanted > 0 {
			_ = net.set_option(socket, .Receive_Buffer_Size, wanted)
		}
		size, ok := quic.socket_receive_buffer(socket)
		testing.expect(t, ok, "getsockopt SO_RCVBUF")

		return size
	}

	// A size every system grants is recorded as it was asked: Linux reports
	// it doubled through getsockopt, and the listener halves that.
	asked_small, small, reported := listen(t, store, 64 * 1024)
	testing.expect_value(t, asked_small, 64 * 1024)
	testing.expect_value(t, small, 64 * 1024)
	when ODIN_OS == .Linux {
		testing.expect_value(t, reported, 2 * 64 * 1024)
	} else {
		testing.expect_value(t, reported, 64 * 1024)
	}

	asked, huge, _ := listen(t, store, LISTENER_RECEIVE_BUFFER_MAX)
	testing.expect_value(t, asked, LISTENER_RECEIVE_BUFFER_MAX)
	testing.expectf(t, huge > 0 && huge < asked, "a listener that asked for 1 GiB records %d", huge)

	// What it records is what a plain socket that asked the same was given.
	asked_default, by_default, _ := listen(t, store, 0)
	testing.expect_value(t, asked_default, LISTENER_RECEIVE_BUFFER)
	testing.expect_value(t, by_default, plain(t, LISTENER_RECEIVE_BUFFER))
	asked_off, system, _ := listen(t, store, LISTENER_RECEIVE_BUFFER_OFF)
	testing.expect_value(t, asked_off, 0)
	testing.expect_value(t, system, plain(t, 0))
}

@(test)
listener_refuses_an_invalid_receive_buffer :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	config := listener_config_default()
	config.get_certificate = h3_test_get_certificate
	config.get_certificate_user = store
	config.endpoint = {net.IP4_Loopback, 0}
	testing.expect_value(t, config.receive_buffer_bytes, 0)
	testing.expect_value(t, listener_receive_buffer(config), LISTENER_RECEIVE_BUFFER)

	for valid in ([]int{0, LISTENER_RECEIVE_BUFFER_OFF, 1, LISTENER_RECEIVE_BUFFER_MAX}) {
		config.receive_buffer_bytes = valid
		testing.expectf(t, live_config_valid(config), "receive_buffer_bytes %d is valid", valid)
	}
	for invalid in ([]int{-2, min(int), LISTENER_RECEIVE_BUFFER_MAX + 1}) {
		config.receive_buffer_bytes = invalid
		testing.expectf(t, !live_config_valid(config), "receive_buffer_bytes %d is refused", invalid)
		l: Server
		l.config = config
		_, listened := listener_listen(&l)
		testing.expectf(t, !listened, "listener_listen refuses receive_buffer_bytes %d", invalid)
		listener_close(&l)
	}
}

// The client's socket (Client_Request.receive_buffer_bytes): client_start_open
// makes it and sends the first flight, which needs no server on the port.
receive_buffer_of_client :: proc(t: ^testing.T, wanted: int) -> int {
	c := new(Client)
	defer free(c)
	request := Client_Request {
		method               = "GET",
		target               = "/",
		authority            = "synthetic.invalid",
		receive_buffer_bytes = wanted,
	}
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	opened := client_start_open(c, {net.IP4_Loopback, 9}, "synthetic.invalid", nil, deadline, &request, {}, true)
	defer client_close(c)
	if !testing.expectf(t, opened && c.have_socket, "a client with receive_buffer_bytes %d", wanted) {
		return 0
	}
	size, read := receive_buffer_of(c.socket)
	testing.expect(t, read, "getsockopt SO_RCVBUF on the client")

	return size
}

// A non-blocking pool's lane (Pool_Config.receive_buffer_bytes, which
// replaces the request's): pool_exchange_begin opens it and sends the first
// flight.
receive_buffer_of_lane :: proc(t: ^testing.T, wanted: int) -> int {
	pool := new(Pool)
	defer free(pool)
	if !testing.expect_value(t, pool_init(pool, {nonblocking = true, receive_buffer_bytes = wanted}), Client_Error.None) {
		return 0
	}
	defer pool_close(pool)
	request := Client_Request {
		method               = "GET",
		target               = "/",
		authority            = "synthetic.invalid",
		// The pool's setting wins over the request's.
		receive_buffer_bytes = RECEIVE_BUFFER_OFF if wanted != RECEIVE_BUFFER_OFF else 0,
	}
	x: Pool_Exchange
	deadline := time.time_add(time.now(), E2E_EXCHANGE_WAIT)
	begun := pool_exchange_begin(pool, &x, {net.IP4_Loopback, 9}, "synthetic.invalid", request, nil, deadline, false, nil)
	if !testing.expectf(t, begun == .None, "a lane with receive_buffer_bytes %d: %v", wanted, begun) {
		return 0
	}
	defer pool_exchange_end(&x)
	size, read := receive_buffer_of(pool.slots[0].client.socket)
	testing.expect(t, read, "getsockopt SO_RCVBUF on the lane")

	return size
}

@(test)
client_asks_for_its_receive_buffer :: proc(t: ^testing.T) {
	system := receive_buffer_granted(t, 0)
	granted := receive_buffer_granted(t, RECEIVE_BUFFER)
	explicit := receive_buffer_granted(t, 1 << 20)
	testing.expect_value(t, RECEIVE_BUFFER, LISTENER_RECEIVE_BUFFER)
	testing.expect_value(t, RECEIVE_BUFFER_MAX, LISTENER_RECEIVE_BUFFER_MAX)
	testing.expect_value(t, RECEIVE_BUFFER_OFF, LISTENER_RECEIVE_BUFFER_OFF)

	// Zero asks for RECEIVE_BUFFER, an explicit size as it is, and
	// RECEIVE_BUFFER_OFF leaves the system's default.
	by_default := receive_buffer_of_client(t, 0)
	log.infof("receive buffers: the system's %d, a socket that asks for %d gets %d, the default client %d", system, RECEIVE_BUFFER, granted, by_default)
	testing.expectf(t, by_default == granted, "the default client has %d bytes; a socket that asks for %d gets %d", by_default, RECEIVE_BUFFER, granted)
	testing.expectf(t, by_default >= system, "the default client has %d bytes, under the system's %d", by_default, system)
	testing.expect_value(t, receive_buffer_of_client(t, 1 << 20), explicit)
	testing.expect_value(t, receive_buffer_of_client(t, RECEIVE_BUFFER_OFF), system)

	// A pool's lane asks for the pool's setting.
	testing.expect_value(t, receive_buffer_of_lane(t, 0), granted)
	testing.expect_value(t, receive_buffer_of_lane(t, 1 << 20), explicit)
	testing.expect_value(t, receive_buffer_of_lane(t, RECEIVE_BUFFER_OFF), system)
}

@(test)
client_refuses_an_invalid_receive_buffer :: proc(t: ^testing.T) {
	request := Client_Request {
		method    = "GET",
		target    = "/",
		authority = "synthetic.invalid",
	}
	testing.expect_value(t, client_receive_buffer(request), RECEIVE_BUFFER)
	for valid in ([]int{0, RECEIVE_BUFFER_OFF, 1, RECEIVE_BUFFER_MAX}) {
		request.receive_buffer_bytes = valid
		testing.expectf(t, client_request_valid(request), "receive_buffer_bytes %d is valid", valid)
		testing.expectf(t, receive_buffer_valid(valid), "receive_buffer_valid(%d)", valid)
	}
	request.receive_buffer_bytes = RECEIVE_BUFFER_OFF
	testing.expect_value(t, client_receive_buffer(request), 0)

	pool := new(Pool)
	defer free(pool)
	for invalid in ([]int{-2, min(int), RECEIVE_BUFFER_MAX + 1}) {
		request.receive_buffer_bytes = invalid
		testing.expectf(t, !client_request_valid(request), "receive_buffer_bytes %d is refused", invalid)
		testing.expectf(t, pool_init(pool, {receive_buffer_bytes = invalid}) == .Invalid_Request, "pool_init refuses receive_buffer_bytes %d", invalid)
		// A pool used without pool_init is refused at admission.
		pool^ = {}
		pool.config.receive_buffer_bytes = invalid
		request.receive_buffer_bytes = 0
		deadline := time.time_add(time.now(), time.Second)
		result: Client_Result
		pool_exchange_request(&result, pool, {net.IP4_Loopback, 9}, "synthetic.invalid", request, nil, deadline)
		testing.expectf(t, result.error == .Invalid_Request, "a pool with receive_buffer_bytes %d refuses an exchange: %v", invalid, result.error)
		pool_close(pool)
		pool^ = {}
	}
}
