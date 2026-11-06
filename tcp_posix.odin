#+build darwin, linux, freebsd, openbsd, netbsd
#+private
package async

import "core:net"
import "core:sys/posix"

socket_send_once :: proc(socket: net.TCP_Socket, src: []byte) -> (int, Error) {
	for {
		n := posix.send(posix.FD(socket), raw_data(src), len(src), {.NOSIGNAL})
		if n >= 0 do return int(n), {}
		err := posix.errno()
		if err == .EINTR do continue
		if err == .EAGAIN do return 0, {kind = .Pending}
		return 0, {kind = .System_Error, system_code = i32(err)}
	}
}
