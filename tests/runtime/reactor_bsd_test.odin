#+build darwin, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import "core:sys/posix"
import "core:testing"
import "core:time"

// kqueue_collect waits until one token has reported the wanted directions.
kqueue_collect :: proc(t: ^testing.T, r: ^Reactor, token: u64, wanted: Directions) -> Directions {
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
kqueue_interrupt_ends_a_wait_without_reporting_an_event :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r).kind, Error_Kind.None)
	testing.expect(t, r.kernel >= 0)
	// The kqueue does not survive an exec.
	flags := posix.fcntl(posix.FD(r.kernel), .GETFD)
	testing.expect(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0, "kqueue: FD_CLOEXEC clear")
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
	reactor_kernel_destroy(&r)
	testing.expect_value(t, r.kernel, i32(-1))
}

@(test)
kqueue_reports_attached_socket_directions_with_its_token :: proc(t: ^testing.T) {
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
	testing.expect(t, .Write in kqueue_collect(t, &r, token, {.Write}))
	sent, send_error := net.send_tcp(peer, {1})
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	testing.expect(t, .Read in kqueue_collect(t, &r, token, {.Read}))
	testing.expect(t, reactor_kernel_attach(&r, net.TCP_Socket(-1), token).kind != .None)
}

// kqueue drops a descriptor's filters when it closes, a dup included, so a
// reused dup number attaches again with the new token; detach changes nothing.
@(test)
kqueue_reused_dup_number_attaches_again :: proc(t: ^testing.T) {
	socket, socket_error := net.make_unbound_udp_socket(.IP4)

	if !testing.expect_value(t, socket_error, nil) {
		return
	}

	defer net.close(socket)
	bind_error := net.bind(socket, {net.IP4_Loopback, 0})
	testing.expect_value(t, bind_error, nil)
	endpoint, _ := net.bound_endpoint(socket)
	duplicate := posix.dup(posix.FD(socket))

	if !testing.expect(t, duplicate >= 0) {
		return
	}

	defer posix.close(duplicate)
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r).kind, Error_Kind.None)
	defer reactor_kernel_destroy(&r)
	first := u64(0x1_0000_0003)
	second := u64(0x2_0000_0003)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), first).kind, Error_Kind.None)
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
	testing.expect_value(t, posix.dup2(posix.FD(socket), duplicate), duplicate)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), second).kind, Error_Kind.None)
	sender, sender_error := net.make_unbound_udp_socket(.IP4)

	if !testing.expect_value(t, sender_error, nil) {
		return
	}

	defer net.close(sender)
	sent, send_error := net.send_udp(sender, {1}, endpoint)
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	testing.expect(t, .Read in kqueue_collect(t, &r, second, {.Read}))
}
