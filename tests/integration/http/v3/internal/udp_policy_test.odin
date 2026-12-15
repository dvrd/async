package http3

import "core:net"
@(require) import "core:sys/posix"
import "core:testing"
import "shared:async/tls"

@(test)
h3_server_and_standalone_publish_nonfragmenting_sockets :: proc(t: ^testing.T) {
	store := retry_test_store(t)
	defer tls.certificate_destroy(store)
	endpoints := [?]net.Endpoint{{net.IP4_Loopback, 0}, {net.IP6_Loopback, 0}}

	for endpoint in endpoints {
		listener := new(Server)
		defer free(listener)
		listener.config = {
			endpoint    = endpoint,
			get_certificate = h3_test_get_certificate,
			get_certificate_user = store,
		}

		_, ok := listener_listen(listener)
		assert(ok)
		defer listener_close(listener)
		family := net.family_from_endpoint(endpoint)
		testing.expect_value(t, net.udp_fragmentation_policy(listener.socket, family).status, .Configured)
		testing.expectf(t, udp_close_on_exec(listener.socket), "the listener's %v socket is close-on-exec", family)
		live := new(Live)
		defer free(live)
		defer live_slots_free(live)
		live.config = {
			endpoint    = endpoint,
			get_certificate = h3_test_get_certificate,
			get_certificate_user = store,
		}

		_, opened := live_listen(live)
		assert(opened)
		defer live_close(live)
		testing.expect_value(t, net.udp_fragmentation_policy(live.socket, family).status, .Configured)
		testing.expectf(t, udp_close_on_exec(live.socket), "the standalone %v socket is close-on-exec", family)
	}
}

// Whether socket is close-on-exec (FD_CLOEXEC), so a child process started
// with exec does not inherit it. Every UDP socket the capsule creates is.
udp_close_on_exec :: proc(socket: net.UDP_Socket) -> bool {
	when ODIN_OS == .Windows {
		return true
	} else {
		flags := posix.fcntl(posix.FD(socket), .GETFD)
		return flags >= 0 && flags & posix.FD_CLOEXEC != 0
	}
}

@(test)
udp_socket_open_marks_the_socket_close_on_exec :: proc(t: ^testing.T) {
	for family in ([?]net.Address_Family{.IP4, .IP6}) {
		socket, opened := udp_socket_open(family)
		if !testing.expectf(t, opened, "a %v socket", family) {
			continue
		}
		testing.expectf(t, udp_close_on_exec(socket), "the %v socket is close-on-exec", family)
		net.close(socket)
	}
}
