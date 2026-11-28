#+build darwin, linux, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import "core:sys/posix"
import "core:testing"

// posix_pair returns a connected nonblocking client and its blocking peer.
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
	testing.expect_value(t, error.kind, Error_Kind.None)
	sent, send_error := net.send_tcp(peer, {42})
	testing.expect_value(t, sent, 1)
	testing.expect_value(t, send_error, nil)
	net.close(peer)

	// Loopback delivery is asynchronous: wait for the byte without reading it.
	descriptor := posix.pollfd {
		fd     = posix.FD(client),
		events = {.IN},
	}

	testing.expect_value(t, posix.poll(&descriptor, 1, 5000), 1)

	for _ in 0 ..< 2 {
		state, error = socket_probe_once(client)
		testing.expect_value(t, state, Stream_Probe.Data)
		testing.expect_value(t, error.kind, Error_Kind.None)
	}

	byte: [1]u8
	received, receive_error := net.recv_tcp(client, byte[:])
	testing.expect_value(t, received, 1)
	testing.expect_value(t, receive_error, nil)
	testing.expect_value(t, byte[0], 42)

	// The peer's close travels separately from its byte: wait for it as well.
	testing.expect_value(t, posix.poll(&descriptor, 1, 5000), 1)
	state, error = socket_probe_once(client)
	testing.expect_value(t, state, Stream_Probe.Closed)
	testing.expect_value(t, error.kind, Error_Kind.None)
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
	testing.expect_value(t, error.kind, Error_Kind.None)
	pending := false

	// The peer never reads, so bounded kernel buffers must fill.
	for _ in 0 ..< 4096 {
		count, error = socket_send_once(client, chunk)

		if error.kind == .Pending {
			pending = true
			testing.expect_value(t, count, 0)
			break
		}

		if !testing.expect_value(t, error.kind, Error_Kind.None) || !testing.expect(t, count > 0) {
			break
		}
	}

	testing.expect(t, pending)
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
	testing.expect_value(t, error.kind, Error_Kind.None)
	letters := "abcdefghijklmnopqrst"
	many: [20][]u8
	for &part, i in many {
		part = transmute([]u8)(letters[i:i + 1])
	}
	count, error = socket_send_parts_once(client, many[:])
	testing.expect_value(t, count, WRITE_PARTS_MAX)
	testing.expect_value(t, error.kind, Error_Kind.None)
	none := [2][]u8{}
	count, error = socket_send_parts_once(client, none[:])
	testing.expect(t, count == 0 && error.kind == .None)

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

	// The peer never reads, so bounded kernel buffers must fill.
	chunk := make([]u8, 64 << 10)
	defer delete(chunk)
	big := [3][]u8{chunk[:9], chunk, chunk[:100]}
	pending := false
	for _ in 0 ..< 4096 {
		count, error = socket_send_parts_once(client, big[:])

		if error.kind == .Pending {
			pending = true
			testing.expect_value(t, count, 0)
			break
		}

		if !testing.expect_value(t, error.kind, Error_Kind.None) || !testing.expect(t, count > 0) {
			break
		}
	}

	testing.expect(t, pending)
	count, error = socket_send_parts_once(net.TCP_Socket(-1), parts[:])
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.kind, Error_Kind.System_Error)
	testing.expect_value(t, error.system_code, i32(posix.Errno.EBADF))
}

@(test)
invalid_descriptor_is_a_system_error_not_an_empty_stream :: proc(t: ^testing.T) {
	count, error := socket_send_once(net.TCP_Socket(-1), {1})
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.kind, Error_Kind.System_Error)
	testing.expect_value(t, error.system_code, i32(posix.Errno.EBADF))
	state, probe_error := socket_probe_once(net.TCP_Socket(-1))
	testing.expect_value(t, state, Stream_Probe.Invalid)
	testing.expect_value(t, probe_error.kind, Error_Kind.System_Error)
	testing.expect_value(t, probe_error.system_code, i32(posix.Errno.EBADF))
}

@(test)
set_close_on_exec_sets_the_flag_once_and_reports_a_bad_descriptor :: proc(t: ^testing.T) {
	raw, create_error := net.create_socket(.IP4, .TCP)
	assert(create_error == nil)
	socket := raw.(net.TCP_Socket)
	defer net.close(socket)
	assert(posix.fcntl(posix.FD(socket), .SETFD, i32(0)) == 0)

	testing.expect_value(t, set_close_on_exec(socket).kind, Error_Kind.None)
	flags := posix.fcntl(posix.FD(socket), .GETFD)
	testing.expect(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0)
	// Setting it again leaves it set.
	testing.expect_value(t, set_close_on_exec(socket).kind, Error_Kind.None)
	testing.expect_value(t, posix.fcntl(posix.FD(socket), .GETFD), flags)

	error := set_close_on_exec(net.TCP_Socket(-1))
	testing.expect_value(t, error.kind, Error_Kind.System_Error)
	testing.expect_value(t, error.system_code, i32(posix.Errno.EBADF))
}
