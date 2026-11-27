#+build linux
package async_runtime

import "core:net"
import linux "core:sys/linux"
import "core:testing"
import "core:time"

// epoll_collect waits until one token has reported the wanted directions.
epoll_collect :: proc(t: ^testing.T, r: ^Reactor, token: u64, wanted: Directions) -> Directions {
	seen: Directions
	events: [128]Ready_Event

	for _ in 0 ..< 50 {
		if wanted <= seen {
			break
		}

		count, error := reactor_kernel_wait(r, events[:], 100 * time.Millisecond)

		if !testing.expect_value(t, error.kind, Error_Kind.None) {
			break
		}

		for event in events[:count] {
			testing.expect_value(t, event.token, token)
			seen += event.directions
		}
	}

	return seen
}

@(test)
epoll_interrupt_ends_a_wait_without_reporting_an_event :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r).kind, Error_Kind.None)
	testing.expect(t, r.kernel >= 0)
	testing.expect(t, r.wake_fd >= 0)
	events: [128]Ready_Event
	count, error := reactor_kernel_wait(&r, events[:], 0)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect_value(t, reactor_kernel_interrupt(&r).kind, Error_Kind.None)
	began := time.tick_now()
	count, error = reactor_kernel_wait(&r, events[:], 10 * time.Second)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect(t, time.tick_since(began) < 5 * time.Second)
	reactor_kernel_destroy(&r)
	testing.expect_value(t, r.kernel, i32(-1))
	testing.expect_value(t, r.wake_fd, i32(-1))
	reactor_kernel_destroy(&r)
	testing.expect_value(t, r.kernel, i32(-1))
	testing.expect_value(t, r.wake_fd, i32(-1))
}

@(test)
epoll_reports_attached_socket_directions_with_its_token :: proc(t: ^testing.T) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})

	if !testing.expect_value(t, listen_error, nil) {
		return
	}

	defer net.close(listener)
	endpoint, _ := net.bound_endpoint(listener)
	client, dial_error := net.dial_tcp(endpoint)

	if !testing.expect_value(t, dial_error, nil) {
		return
	}

	defer net.close(client)
	peer, _, accept_error := net.accept_tcp(listener)

	if !testing.expect_value(t, accept_error, nil) {
		return
	}

	defer net.close(peer)
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r).kind, Error_Kind.None)
	defer reactor_kernel_destroy(&r)
	token := u64(0x1_0000_0007)
	testing.expect_value(t, reactor_kernel_attach(&r, client, token).kind, Error_Kind.None)
	testing.expect(t, .Write in epoll_collect(t, &r, token, {.Write}))
	sent, send_error := net.send_tcp(peer, {1})
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	testing.expect(t, .Read in epoll_collect(t, &r, token, {.Read}))
	testing.expect(t, reactor_kernel_attach(&r, net.TCP_Socket(-1), token).kind != .None)
}

// A dup of a socket that stays open elsewhere keeps its epoll interest after
// it closes. dup3 over the open dup closes and reuses its number in one step,
// as a later dup that gets the same number would.
@(test)
epoll_detach_lets_a_reused_dup_number_attach_again :: proc(t: ^testing.T) {
	socket, socket_error := net.make_unbound_udp_socket(.IP4)

	if !testing.expect_value(t, socket_error, nil) {
		return
	}

	defer net.close(socket)
	bind_error := net.bind(socket, {net.IP4_Loopback, 0})
	testing.expect_value(t, bind_error, nil)
	endpoint, _ := net.bound_endpoint(socket)
	duplicate, dup_error := linux.dup(linux.Fd(socket))

	if !testing.expect_value(t, dup_error, linux.Errno.NONE) {
		return
	}

	defer linux.close(duplicate)
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r).kind, Error_Kind.None)
	defer reactor_kernel_destroy(&r)
	first := u64(0x1_0000_0003)
	second := u64(0x2_0000_0003)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), first).kind, Error_Kind.None)
	// Without the detach the interest survives the reuse: EEXIST.
	_, reuse_error := linux.dup3(linux.Fd(socket), duplicate, {})
	testing.expect_value(t, reuse_error, linux.Errno.NONE)
	attach_error := reactor_kernel_attach(&r, net.TCP_Socket(duplicate), second)
	testing.expect_value(t, attach_error.kind, Error_Kind.System_Error)
	testing.expect_value(t, attach_error.system_code, i32(linux.Errno.EEXIST))
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
	_, reuse_error = linux.dup3(linux.Fd(socket), duplicate, {})
	testing.expect_value(t, reuse_error, linux.Errno.NONE)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), second).kind, Error_Kind.None)
	sender, sender_error := net.make_unbound_udp_socket(.IP4)

	if !testing.expect_value(t, sender_error, nil) {
		return
	}

	defer net.close(sender)
	sent, send_error := net.send_udp(sender, {1}, endpoint)
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	// epoll_collect fails on any token but second: the first interest is gone.
	testing.expect(t, .Read in epoll_collect(t, &r, second, {.Read}))
	// Detaching twice, or a descriptor never attached, is harmless.
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
}
