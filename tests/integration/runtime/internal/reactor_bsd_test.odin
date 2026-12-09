#+build darwin, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import kq "core:sys/kqueue"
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

		if !testing.expect_value(t, error, nil) {
			break
		}

		for event in events[:count] {
			testing.expect_value(t, event.token, token)
			seen += event.directions
		}
	}

	return seen
}

// kqueue_drain takes what one wait reports within 100 ms.
kqueue_drain :: proc(t: ^testing.T, r: ^Reactor, token: u64) -> Directions {
	seen: Directions
	events: [128]Ready_Event
	count, error := reactor_kernel_wait(r, events[:], 100 * time.Millisecond)
	testing.expect_value(t, error, nil)

	for event in events[:count] {
		testing.expect_value(t, event.token, token)
		seen += event.directions
	}

	return seen
}

// Attached, a socket reports reads only: the ACKs that free its send space
// are no events. reactor_kernel_arm_write asks for one write event.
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

	testing.expect_value(t, reactor_kernel_init(&r), nil)
	defer reactor_kernel_destroy(&r)
	token := u64(0x1_0000_0007)
	testing.expect_value(t, reactor_kernel_attach(&r, client, token), nil)
	sent, send_error := net.send_tcp(peer, {1})
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	seen := kqueue_collect(t, &r, token, {.Read})
	testing.expect_value(t, seen, Directions{.Read})

	// Each byte the client sends is acknowledged; none of it is an event.
	for _ in 0 ..< 3 {
		sent, send_error = net.send_tcp(client, {2})
		testing.expect_value(t, sent, 1)
		testing.expect_value(t, send_error, nil)
		testing.expect_value(t, kqueue_drain(t, &r, token), Directions{})
	}

	testing.expect_value(t, reactor_kernel_arm_write(&r, client, token), nil)
	testing.expect_value(t, kqueue_collect(t, &r, token, {.Write}), Directions{.Write})

	// One event: the next acknowledgement reports nothing.
	sent, send_error = net.send_tcp(client, {3})
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	testing.expect_value(t, kqueue_drain(t, &r, token), Directions{})
	testing.expect(t, reactor_kernel_attach(&r, net.TCP_Socket(-1), token) != nil)
	testing.expect(t, reactor_kernel_arm_write(&r, net.TCP_Socket(-1), token) != nil)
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

	testing.expect_value(t, reactor_kernel_init(&r), nil)
	defer reactor_kernel_destroy(&r)
	first := u64(0x1_0000_0003)
	second := u64(0x2_0000_0003)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), first), nil)
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
	testing.expect_value(t, posix.dup2(posix.FD(socket), duplicate), duplicate)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), second), nil)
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

kqueue_test_socket_pair :: proc(t: ^testing.T) -> (client, peer: net.TCP_Socket, valid: bool) {
	fds: [2]posix.FD
	if !testing.expect_value(t, posix.socketpair(.UNIX, .STREAM, posix.Protocol(0), &fds), .OK) do return
	client = net.TCP_Socket(fds[0])
	peer = net.TCP_Socket(fds[1])
	return client, peer, true
}

@(test)
kqueue_closed_peer_is_reported_as_readiness :: proc(t: ^testing.T) {
	first, first_peer, first_valid := kqueue_test_socket_pair(t)
	if !first_valid do return
	defer net.close(first)
	defer net.close(first_peer)
	second, second_peer, second_valid := kqueue_test_socket_pair(t)
	if !second_valid do return
	defer net.close(second)
	defer net.close(second_peer)
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}
	if !testing.expect_value(t, reactor_kernel_init(&r), nil) do return
	defer reactor_kernel_destroy(&r)
	first_token := u64(0x1_0000_0001)
	second_token := u64(0x2_0000_0002)
	if !testing.expect_value(t, reactor_kernel_attach(&r, first, first_token), nil) do return
	if !testing.expect_value(t, reactor_kernel_attach(&r, second, second_token), nil) do return
	net.close(first_peer)
	first_peer = -1
	events: [128]Ready_Event
	count, error := reactor_kernel_wait(&r, events[:], time.Second)
	if !testing.expect_value(t, error, nil) do return
	first_read := false
	for event in events[:count] {
		if event.token == first_token && .Read in event.directions {
			first_read = true
		}
	}
	testing.expect(t, first_read, "closed peer did not report Read readiness for its socket")
}

@(test)
kqueue_refused_connect_is_not_ev_error :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}
	if !testing.expect_value(t, reactor_kernel_init(&r), nil) do return
	defer reactor_kernel_destroy(&r)
	socket := posix.socket(.INET, .STREAM, .TCP)
	if !testing.expect(t, socket >= 0) do return
	defer posix.close(socket)
	flags := posix.fcntl(socket, .GETFL)
	if !testing.expect(t, posix.fcntl(socket, .SETFL, flags | posix.O_NONBLOCK) >= 0) do return
	address := posix.sockaddr_in {
		sin_family = .INET,
		sin_port   = 1,
		sin_addr   = {s_addr = 0x7f000001},
	}
	when ODIN_OS == .Darwin {
		address.sin_len = u8(size_of(address))
	}
	connected := posix.connect(socket, cast(^posix.sockaddr)&address, posix.socklen_t(size_of(address)))
	if connected != .OK && posix.get_errno() != .EINPROGRESS {
		return
	}
	token := u64(0x1_0000_0001)
	if !testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(socket), token), nil) do return
	events: [128]kq.KEvent
	timeout := posix.timespec {
		tv_sec = 1,
	}
	count, error := reactor_kevent(&r, nil, events[:], &timeout)
	if !testing.expect_value(t, error, nil) do return
	for event in events[:count] {
		testing.expect(t, !(uintptr(event.udata) == uintptr(token) && .Error in event.flags))
	}
}

@(test)
kqueue_closed_descriptor_reports_nothing :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}
	if !testing.expect_value(t, reactor_kernel_init(&r), nil) do return
	defer reactor_kernel_destroy(&r)
	closed, peer, valid := kqueue_test_socket_pair(t)
	if !valid do return
	defer net.close(peer)
	token := u64(0x2_0000_0002)
	if !testing.expect_value(t, reactor_kernel_attach(&r, closed, token), nil) do return
	net.close(closed)
	events: [128]kq.KEvent
	timeout := posix.timespec {
		tv_nsec = i64(100 * time.Millisecond),
	}
	count, error := reactor_kevent(&r, nil, events[:], &timeout)
	if !testing.expect_value(t, error, nil) do return
	for event in events[:count] {
		testing.expect(t, uintptr(event.udata) != uintptr(token))
	}
}

@(test)
kqueue_rejected_changelist_entry_is_ev_error :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}
	if !testing.expect_value(t, reactor_kernel_init(&r), nil) do return
	defer reactor_kernel_destroy(&r)
	bogus := [1]kq.KEvent{{ident = 999999, filter = .Read, flags = {.Add}}}
	events: [128]kq.KEvent
	timeout: posix.timespec
	count, error := reactor_kevent(&r, bogus[:], events[:], &timeout)
	if !testing.expect_value(t, error, nil) do return
	rejected := false
	for event in events[:count] {
		rejected ||= .Error in event.flags
	}
	testing.expect(t, rejected)
}
