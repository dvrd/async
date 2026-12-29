#+build darwin, linux, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:time"

posix_pair :: proc(t: ^testing.T) -> (client, peer: net.TCP_Socket, valid: bool) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	testing.expect_value(t, listen_error, nil) or_return
	defer net.close(listener)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	testing.expect_value(t, endpoint_error, nil) or_return
	dial_error: net.Network_Error
	client, dial_error = net.dial_tcp(endpoint)
	testing.expect_value(t, dial_error, nil) or_return
	accept_error: net.Network_Error
	peer, _, accept_error = net.accept_tcp(listener)

	if !testing.expect_value(t, accept_error, nil) || !testing.expect_value(t, net.set_blocking(client, false), nil) {
		net.close(client)
		return client, peer, false
	}

	return client, peer, true
}

@(test)
probe_reports_empty_data_and_closed_without_consuming :: proc(t: ^testing.T) {
	client, peer, valid := posix_pair(t)

	if !valid {
		return
	}

	defer net.close(client)
	state, error := socket_probe_once(client)
	testing.expect_value(t, state, Stream_Probe.Empty)
	testing.expect_value(t, error, nil)
	sent, send_error := net.send_tcp(peer, {42})
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	net.close(peer)

	descriptor := posix.pollfd {
		fd     = posix.FD(client),
		events = {.IN},
	}

	testing.expect_value(t, posix.poll(&descriptor, 1, 5000), 1)

	for _ in 0 ..< 2 {
		state, error = socket_probe_once(client)
		testing.expect_value(t, state, Stream_Probe.Data)
		testing.expect_value(t, error, nil)
	}

	byte: [1]u8
	received, receive_error := net.recv_tcp(client, byte[:])
	testing.expect_value(t, received, 1)
	testing.expect_value(t, receive_error, nil)
	testing.expect_value(t, byte[0], 42)

	testing.expect_value(t, posix.poll(&descriptor, 1, 5000), 1)
	state, error = socket_probe_once(client)
	testing.expect_value(t, state, Stream_Probe.Closed)
	testing.expect_value(t, error, nil)
}

@(test)
send_reports_progress_then_pending_when_the_peer_stops_reading :: proc(t: ^testing.T) {
	client, peer, valid := posix_pair(t)

	if !valid {
		return
	}

	defer net.close(client)
	defer net.close(peer)
	chunk := make([]u8, 64 << 10)
	defer delete(chunk)
	count, error := socket_send_once(client, chunk[:16])
	testing.expect_value(t, count, 16)
	testing.expect_value(t, error, nil)
	pending := false

	for _ in 0 ..< 4096 {
		count, error = socket_send_once(client, chunk)

		if error == .Pending {
			pending = true
			testing.expect_value(t, count, 0)
			break
		}

		if !testing.expect_value(t, error, nil) || !testing.expect(t, count > 0) {
			break
		}
	}

	testing.expect(t, pending)
}

unconfirmed_settles :: proc(socket: net.TCP_Socket, most: int) -> (queued: int, error: Error) {
	for _ in 0 ..< 1000 {
		queued = socket_unconfirmed(socket) or_return

		if queued <= most {
			return
		}

		time.sleep(5 * time.Millisecond)
	}

	return
}

@(test)
unconfirmed_counts_what_the_peer_has_not_taken :: proc(t: ^testing.T) {
	client, peer, valid := posix_pair(t)

	if !valid {
		return
	}

	defer net.close(client)
	defer net.close(peer)
	queued, error := socket_unconfirmed(client)

	if error == .Unsupported_Operation {
		testing.expect_value(t, queued, 0)
		return
	}

	testing.expect(t, queued == 0 && error == nil)
	chunk := make([]u8, 64 << 10)
	defer delete(chunk)
	sent := 0

	for {
		n, failed := socket_send_once(client, chunk)
		sent += n

		if failed != nil {
			testing.expect_value(t, failed, General_Error.Pending)
			break
		}
	}

	queued, error = socket_unconfirmed(client)
	testing.expect_value(t, error, nil)
	testing.expectf(t, queued > 0 && queued <= sent, "%d of %d octets unconfirmed", queued, sent)
	stalled := queued

	for got := 0; got < sent; {
		n, failed := net.recv_tcp(peer, chunk)

		if !testing.expect(t, failed == nil && n > 0) {
			return
		}

		got += n
	}

	queued, error = unconfirmed_settles(client, 0)
	testing.expect_value(t, error, nil)
	testing.expectf(t, queued == 0, "%d of %d octets still unconfirmed", queued, stalled)
}

@(test)
send_parts_sends_up_to_the_vector_limit_in_one_call :: proc(t: ^testing.T) {
	client, peer, valid := posix_pair(t)

	if !valid {
		return
	}

	defer net.close(client)
	defer net.close(peer)
	head, body := "head", "body!"
	parts := [5][]u8{{}, transmute([]u8)head, nil, transmute([]u8)body, {}}
	count, error := socket_send_parts_once(client, parts[:])
	testing.expect_value(t, count, 9)
	testing.expect_value(t, error, nil)
	letters: [WRITE_PARTS_MAX + 4]u8
	many: [WRITE_PARTS_MAX + 4][]u8
	for &part, i in many {
		letters[i] = 'a' + u8(i % 26)
		part = letters[i:i + 1]
	}
	count, error = socket_send_parts_once(client, many[:])
	testing.expect_value(t, count, WRITE_PARTS_MAX)
	testing.expect_value(t, error, nil)
	none := [2][]u8{}
	count, error = socket_send_parts_once(client, none[:])
	testing.expect(t, count == 0 && error == nil)

	got: [25]u8
	have := 0
	for have < len(got) {
		n, received := net.recv_tcp(peer, got[have:])
		if received != nil || n <= 0 {
			break
		}
		have += n
	}
	testing.expect_value(t, string(got[:have]), "headbody!abcdefghijklmnop")

	chunk := make([]u8, 64 << 10)
	defer delete(chunk)
	big := [3][]u8{chunk[:9], chunk, chunk[:100]}
	pending := false
	for _ in 0 ..< 4096 {
		count, error = socket_send_parts_once(client, big[:])

		if error == .Pending {
			pending = true
			testing.expect_value(t, count, 0)
			break
		}

		if !testing.expect_value(t, error, nil) || !testing.expect(t, count > 0) {
			break
		}
	}

	testing.expect(t, pending)
	count, error = socket_send_parts_once(net.TCP_Socket(-1), parts[:])
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, Platform_Error.EBADF)
}

@(test)
set_close_on_exec_sets_the_flag_once_and_reports_a_bad_descriptor :: proc(t: ^testing.T) {
	raw, create_error := net.create_socket(.IP4, .TCP)
	assert(create_error == nil)
	socket := raw.(net.TCP_Socket)
	defer net.close(socket)
	assert(posix.fcntl(posix.FD(socket), .SETFD, i32(0)) == 0)

	testing.expect_value(t, set_close_on_exec(socket), nil)
	flags := posix.fcntl(posix.FD(socket), .GETFD)
	testing.expect(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0)
	testing.expect_value(t, set_close_on_exec(socket), nil)
	testing.expect_value(t, posix.fcntl(posix.FD(socket), .GETFD), flags)

	error := set_close_on_exec(net.TCP_Socket(-1))
	testing.expect_value(t, error, Platform_Error.EBADF)
}

Reset_Node :: struct {
	runtime:   ^Runtime,
	task:      Task,
	socket:    Socket,
	operation: enum {
		Read,
		Write,
		Write_Parts,
	},
	deadline:  Deadline,
	error:     Error,
	calls:     int,
	completed: sync.Sema,
}

reset_resume :: proc(p: rawptr) -> Resume_Result {
	n := cast(^Reset_Node)p
	chunk: [16 << 10]u8
	for n.calls < 256 {
		n.calls += 1
		count: int
		error: Error
		switch n.operation {
		case .Read:
			count, error = read(n.socket, chunk[:], n.deadline)
		case .Write:
			count, error = write(n.socket, chunk[:], n.deadline)
		case .Write_Parts:
			parts := [3][]u8{chunk[:7], chunk[:], chunk[:100]}
			count, error = write_parts(n.socket, parts[:], n.deadline)
		}
		if error == .Pending {
			return .Waiting
		}
		if error != nil {
			n.error = error
			return .Done
		}
		if n.operation == .Read {
			n.error = .Invalid_Config
			return .Done
		}
	}

	return .Done
}

reset_arrived :: proc(client: net.TCP_Socket) -> bool {
	descriptor := posix.pollfd {
		fd     = posix.FD(client),
		events = {.IN},
	}
	return posix.poll(&descriptor, 1, 60_000) == 1
}

@(test)
operations_on_a_reset_connection_fail_without_a_signal :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	for operation in ([]int{0, 1, 2}) {
		client, peer, valid := posix_pair(t)
		if !valid {
			return
		}
		runtime: Runtime
		assert(init(&runtime, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
		n := new(Reset_Node)
		defer free(n)
		n.runtime = &runtime
		n.operation = auto_cast operation
		n.task = {
			resume  = reset_resume,
			on_done = proc(p: rawptr) {sync.sema_post(&(cast(^Reset_Node)p).completed)},
			data    = n,
		}
		assert(register(&runtime, &n.task) == nil)
		socket, error := adopt(&runtime, &n.task, client)
		assert(error == nil)
		n.socket = socket
		n.deadline = deadline_after(&runtime, 3 * time.Second)
		linger := posix.linger {
			l_onoff  = 1,
			l_linger = 0,
		}
		assert(posix.setsockopt(posix.FD(peer), posix.SOL_SOCKET, .LINGER, &linger, size_of(linger)) == .OK)
		net.close(peer)
		testing.expectf(t, reset_arrived(client), "%v: the reset never arrived", n.operation)
		assert(wake(&runtime, &n.task) && start(&runtime) == nil)
		completed := sync.sema_wait_with_timeout(&n.completed, 5 * time.Second)
		if !completed {
			shutdown(&runtime)
			assert(join(&runtime) == nil)
		}
		assert(wait_idle(&runtime) == nil)
		testing.expectf(t, completed, "%v did not end", n.operation)
		testing.expectf(t, n.error != nil, "%v: no error", n.operation)
		testing.expectf(t, n.error != .EOF, "%v: the reset read as the orderly end", n.operation)
		testing.expectf(t, !is_timeout(n.error), "%v: %v is a timeout", n.operation, n.error)
		_, system := n.error.(Platform_Error)
		testing.expectf(t, system || is_network_error(n.error), "%v: %v is not a connection failure", n.operation, n.error)
		if n.operation != .Read {
			testing.expectf(t, n.calls <= 8, "%v: %d calls before the error", n.operation, n.calls)
			when ODIN_OS == .Darwin || ODIN_OS == .Linux {
				code := n.error.(Platform_Error) or_else {}
				testing.expectf(t, code == .EPIPE || code == .ECONNRESET, "%v: %v", n.operation, n.error)
			}
		}
		assert(destroy(&runtime) == nil)
	}
}
