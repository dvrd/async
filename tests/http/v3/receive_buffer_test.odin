package http3

// The listener's UDP receive buffer (Live_Config.receive_buffer_bytes): what
// it asks for, what the system grants, and the values it refuses. The system
// caps the request (net.core.rmem_max on Linux, which also reports double
// what it grants), so each listener is compared with a plain socket that asked
// for the same size, never with the size itself.

import "core:log"
import "core:net"
@(require) import "core:sys/linux"
@(require) import "core:sys/posix"
import "core:testing"
import credential_store "shared:async/tls/credentials/store"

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
receive_buffer_of_listener :: proc(t: ^testing.T, store: ^credential_store.Store, wanted: int) -> int {
	l: Listener
	l.config = listener_config_default()
	l.config.credentials = store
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
	defer credential_store.destroy(&store)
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

@(test)
listener_refuses_an_invalid_receive_buffer :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer credential_store.destroy(&store)
	config := listener_config_default()
	config.credentials = store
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
		l: Listener
		l.config = config
		_, listened := listener_listen(&l)
		testing.expectf(t, !listened, "listener_listen refuses receive_buffer_bytes %d", invalid)
		listener_close(&l)
	}
}
