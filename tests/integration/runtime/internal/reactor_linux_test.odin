#+build linux
package async_runtime

import "core:net"
import "core:slice"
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

	testing.expect_value(t, reactor_kernel_init(&r), nil)
	defer reactor_kernel_destroy(&r)
	token := u64(0x1_0000_0007)
	testing.expect_value(t, reactor_kernel_attach(&r, client, token), nil)
	testing.expect(t, .Write in epoll_collect(t, &r, token, {.Write}))
	sent, send_error := net.send_tcp(peer, {1})
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	testing.expect(t, .Read in epoll_collect(t, &r, token, {.Read}))

	// Write interest stays registered and edge-triggered: the ACKs of what the
	// client sends report nothing, and arming a write wait needs no call.
	for _ in 0 ..< 3 {
		sent, send_error = net.send_tcp(client, {2})
		testing.expect_value(t, sent, 1)
		testing.expect_value(t, send_error, nil)
		events: [128]Ready_Event
		count, error := reactor_kernel_wait(&r, events[:], 100 * time.Millisecond)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, count, 0)
	}

	testing.expect_value(t, reactor_kernel_arm_write(&r, client, token), nil)
	testing.expect(t, reactor_kernel_attach(&r, net.TCP_Socket(-1), token) != nil)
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

	testing.expect_value(t, reactor_kernel_init(&r), nil)
	defer reactor_kernel_destroy(&r)
	first := u64(0x1_0000_0003)
	second := u64(0x2_0000_0003)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), first), nil)
	// Without the detach the interest survives the reuse: EEXIST.
	_, reuse_error := linux.dup3(linux.Fd(socket), duplicate, {})
	testing.expect_value(t, reuse_error, linux.Errno.NONE)
	attach_error := reactor_kernel_attach(&r, net.TCP_Socket(duplicate), second)
	testing.expect_value(t, attach_error, Platform_Error.EEXIST)
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
	_, reuse_error = linux.dup3(linux.Fd(socket), duplicate, {})
	testing.expect_value(t, reuse_error, linux.Errno.NONE)
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(duplicate), second), nil)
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

// A 200 us timeout ends a wait with nothing to report under the millisecond.
// The kernel's hrtimer never fires before its expiry, so no wait is shorter
// than 200 us. Late is bounded from the fast end: the fastest tenth of 51 waits
// ends within 700 us of the deadline. An idle machine adds the thread's timer
// slack (50 us) and the wakeup, about 100 us in all; a loaded one (the bench VM
// under a host load of 30) moves the median past 700 us at times, but a
// tenth of the waits stays near 300 us. Through epoll_pwait, which counts whole
// milliseconds, no wait is under 1 ms; that fallback is checked too.
@(test)
epoll_waits_under_the_millisecond :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	if !testing.expect_value(t, reactor_kernel_init(&r), nil) {
		return
	}

	defer reactor_kernel_destroy(&r)
	events: [128]Ready_Event
	WAITS :: 51
	took: [WAITS]time.Duration

	measure :: proc(t: ^testing.T, r: ^Reactor, events: []Ready_Event, took: []time.Duration) {
		for &d in took {
			began := time.tick_now()
			count, error := reactor_kernel_wait(r, events, 200 * time.Microsecond)
			d = time.tick_since(began)
			testing.expect_value(t, count, 0)
			testing.expect_value(t, error, nil)
		}

		slice.sort(took)
	}

	measure(t, &r, events[:], took[:])
	testing.expect(t, !r.pwait2_refused, "this kernel has epoll_pwait2")
	testing.expectf(t, took[0] >= 200 * time.Microsecond, "a wait ended early: %v", took[0])
	testing.expectf(t, took[WAITS / 10] < 900 * time.Microsecond, "the fastest tenth: %v", took[WAITS / 10])

	r.pwait2_refused = true
	measure(t, &r, events[:], took[:])
	testing.expectf(t, took[0] >= time.Millisecond, "epoll_pwait waits whole milliseconds: %v", took[0])
}
