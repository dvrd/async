#+build darwin, linux, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import "core:sys/posix"

// set_close_on_exec marks a descriptor close-on-exec (FD_CLOEXEC), so a child
// process started with exec does not inherit it. listen, accept, begin_connect
// and bind_udp set it on every descriptor they create or accept; adopt and
// adopt_udp leave a caller's descriptor as it is. core:net creates sockets
// without the flag on Darwin and accepts without it everywhere, so the flag is
// set after the call: a fork+exec on another thread in between still inherits
// the descriptor.
set_close_on_exec :: proc(socket: net.TCP_Socket) -> Error {
	fd := posix.FD(socket)
	flags := posix.fcntl(fd, .GETFD)
	if flags < 0 {
		return {kind = .System_Error, system_code = i32(posix.errno())}
	}
	if flags & posix.FD_CLOEXEC != 0 {
		return {}
	}
	if posix.fcntl(fd, .SETFD, flags | posix.FD_CLOEXEC) < 0 {
		return {kind = .System_Error, system_code = i32(posix.errno())}
	}
	return {}
}

socket_send_once :: proc(socket: net.TCP_Socket, src: []byte) -> (int, Error) {
	for {
		n := posix.send(posix.FD(socket), raw_data(src), len(src), {.NOSIGNAL})
		if n >= 0 {
			return int(n), {}
		}
		err := posix.errno()
		if err == .EINTR {
			continue
		}
		if err == .EAGAIN {
			return 0, {kind = .Pending}
		}
		return 0, {kind = .System_Error, system_code = i32(err)}
	}
}

// One sendmsg of up to WRITE_PARTS_MAX non-empty parts, in order.
socket_send_parts_once :: proc(socket: net.TCP_Socket, parts: [][]byte) -> (int, Error) {
	vector: [WRITE_PARTS_MAX]posix.iovec
	count := 0
	for part in parts {
		if len(part) == 0 {
			continue
		}
		if count == len(vector) {
			break
		}
		vector[count] = {raw_data(part), len(part)}
		count += 1
	}
	if count == 0 {
		return 0, {}
	}
	message: posix.msghdr
	message.msg_iov = raw_data(vector[:])
	message.msg_iovlen = auto_cast count

	for {
		n := posix.sendmsg(posix.FD(socket), &message, {.NOSIGNAL})
		if n >= 0 {
			return int(n), {}
		}
		err := posix.errno()
		if err == .EINTR {
			continue
		}
		if err == .EAGAIN {
			return 0, {kind = .Pending}
		}
		return 0, {kind = .System_Error, system_code = i32(err)}
	}
}

socket_probe_once :: proc(socket: net.TCP_Socket) -> (Stream_Probe, Error) {
	byte: u8
	count := posix.recv(posix.FD(socket), &byte, 1, {.PEEK})
	if count > 0 {
		return .Data, {}
	}
	if count == 0 {
		return .Closed, {}
	}
	cause := posix.errno()
	if cause == .EAGAIN || cause == .EWOULDBLOCK {
		return .Empty, {}
	}
	// EINTR is deliberately returned: a bounded probe never loops on signals.
	return .Invalid, {kind = .System_Error, system_code = i32(cause)}
}
