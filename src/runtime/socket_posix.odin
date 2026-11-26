#+build darwin, linux, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import "core:sys/posix"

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
