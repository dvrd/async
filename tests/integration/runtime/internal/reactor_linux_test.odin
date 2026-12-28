#+build linux
package async_runtime

import "core:fmt"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import linux "core:sys/linux"
import "core:testing"
import "core:time"
import "../../tests/support/dead_line"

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
	testing.expect(t, .Read in epoll_collect(t, &r, second, {.Read}))
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
	reactor_kernel_detach(&r, net.TCP_Socket(duplicate))
}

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

@(test)
limit_unsent_leaves_little_in_a_socket_whose_peer_stopped_reading :: proc(t: ^testing.T) {
	LIMIT :: 16 << 10
	stalled :: proc(t: ^testing.T, limit: int) -> int {
		client, peer, valid := posix_pair(t)

		if !valid {
			return 0
		}

		defer net.close(client)
		defer net.close(peer)

		if limit > 0 {
			testing.expect_value(t, socket_limit_unsent(client, limit), nil)
		}

		chunk := make([]u8, 64 << 10)
		defer delete(chunk)

		for full := 0; full < 40; {
			_, failed := socket_send_once(client, chunk)
			full = 0 if failed == nil else full + 1

			if full > 0 {
				time.sleep(5 * time.Millisecond)
			}
		}

		queued, error := socket_unconfirmed(client)
		testing.expect_value(t, error, nil)

		return queued
	}

	free, limited := stalled(t, 0), stalled(t, LIMIT)
	testing.expectf(t, limited <= 4 * LIMIT, "%d octets left under a limit of %d", limited, LIMIT)
	testing.expectf(t, free > 4 * LIMIT, "%d octets left with no limit", free)
}

given_up :: proc(t: ^testing.T, socket: net.TCP_Socket, farewell: time.Duration, expected: bool) {
	says, error := socket_give_up(socket, farewell)
	testing.expect_value(t, error, nil)
	testing.expect_value(t, says, expected)
}

given_up_read :: proc(peer: net.TCP_Socket) -> (got: int, error: net.TCP_Recv_Error) {
	assert(net.set_option(peer, .Receive_Timeout, 30 * time.Second) == nil)
	buffer := make([]u8, 64 << 10)
	defer delete(buffer)

	for {
		n, failed := net.recv_tcp(peer, buffer)

		if n <= 0 || failed != nil {
			return got, failed
		}

		got += n
	}
}

unanswered_send :: proc(t: ^testing.T, socket: net.TCP_Socket, octets: []u8) {
	sent, error := socket_send_once(socket, octets)
	testing.expect_value(t, sent, len(octets))
	testing.expect_value(t, error, nil)

	for _ in 0 ..< 2000 {
		info: TCP_Info_Start
		_, failed := linux.getsockopt(linux.Fd(socket), linux.SOL_TCP, .INFO, &info)
		assert(failed == nil)

		if info.retransmits > 0 {
			return
		}

		time.sleep(5 * time.Millisecond)
	}

	testing.expect(t, false, "the system never sent the octets again")
}

@(test)
give_up_resets_a_peer_that_answers_but_does_not_read :: proc(t: ^testing.T) {
	socket, peer, valid := posix_pair(t)

	if !valid {
		return
	}

	defer net.close(peer)
	chunk := make([]u8, 64 << 10)
	defer delete(chunk)

	for full := 0; full < 40; {
		_, failed := socket_send_once(socket, chunk)
		full = 0 if failed == nil else full + 1

		if full > 0 {
			time.sleep(5 * time.Millisecond)
		}
	}

	given_up(t, socket, time.Minute, false)
	net.close(socket)
	got, ended := given_up_read(peer)
	testing.expect_value(t, ended, net.TCP_Recv_Error.Connection_Closed)
	testing.expect(t, got > 0, "what the peer already had is still there")
}

@(test)
give_up_lets_a_peer_hear_the_end_when_its_line_comes_back :: proc(t: ^testing.T) {
	socket, peer, valid := posix_pair(t)

	if !valid {
		return
	}

	defer net.close(peer)
	octets: [1000]u8
	dead_line.begin(peer)
	unanswered_send(t, socket, octets[:])
	before: TCP_Info_Start
	_, asked := linux.getsockopt(linux.Fd(socket), linux.SOL_TCP, .INFO, &before)
	assert(asked == nil && before.last_ack_recv > 0)
	given_up(t, socket, time.Minute, true)
	allowed: u32
	_, asked = linux.getsockopt(linux.Fd(socket), linux.SOL_TCP, .USER_TIMEOUT, &allowed)
	assert(asked == nil)
	testing.expectf(
		t,
		allowed >= before.last_ack_recv + 60_000,
		"%d ms allowed after %d ms of silence",
		allowed,
		before.last_ack_recv,
	)
	net.close(socket)
	dead_line.end(peer)
	got, ended := given_up_read(peer)
	testing.expect_value(t, got, len(octets))
	testing.expect_value(t, ended, nil)
}

@(test)
give_up_forgets_a_peer_whose_line_stays_dead :: proc(t: ^testing.T) {
	socket, peer, valid := posix_pair(t)

	if !valid {
		return
	}

	defer net.close(peer)
	near, near_error := net.bound_endpoint(socket)
	far, far_error := net.bound_endpoint(peer)
	assert(near_error == nil && far_error == nil)
	octets: [1000]u8
	dead_line.begin(peer)
	unanswered_send(t, socket, octets[:])
	given_up(t, socket, 300 * time.Millisecond, true)
	net.close(socket)
	entry := fmt.tprintf("0100007F:%04X 0100007F:%04X", near.port, far.port)
	held := true

	for start := time.tick_now(); held && time.tick_since(start) < 20 * time.Second; {
		time.sleep(20 * time.Millisecond)
		table, error := os.read_entire_file("/proc/net/tcp", context.temp_allocator)
		assert(error == nil)
		held = strings.contains(string(table), entry)
	}

	testing.expect(t, !held, "the system still tries to reach the peer")
	free_all(context.temp_allocator)
}

@(test)
give_up_says_one_farewell_per_slot_at_a_time :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	assert(start(&r) == nil)
	task := Task{resume = proc(_: rawptr) -> Resume_Result { return .Done }}
	assert(register(&r, &task) == nil)
	octets: [1000]u8
	says: [3]bool

	for &farewell, i in says {
		socket, peer, valid := posix_pair(t)
		assert(valid)
		defer net.close(peer)
		adopted, error := adopt(&r, &task, socket)
		assert(error == nil)
		dead_line.begin(peer)
		unanswered_send(t, socket, octets[:])
		first_ones_time_is_over := i == 2

		if first_ones_time_is_over {
			r.started._nsec -= i64(time.Minute) + i64(time.Second)
		}

		testing.expect_value(t, give_up(adopted, time.Minute), nil)
		linger: linux.Linger
		_, asked := linux.getsockopt(linux.Fd(socket), linux.SOL_SOCKET, .LINGER, &linger)
		assert(asked == nil)
		farewell = linger.l_onoff == 0
		assert(close(adopted) == nil)
	}

	testing.expect_value(t, says, [3]bool{true, false, true})
	assert(wake(&r, &task))
	assert(wait_idle(&r) == nil)
	shutdown(&r)
	assert(join(&r) == nil)
	assert(destroy(&r) == nil)
}
