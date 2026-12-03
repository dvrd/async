#+build linux
package async_e2e

import "core:net"
import "core:sys/linux"

// The octets a TCP socket has received and its owner not read yet.
e2e_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x541B
	n: i32
	assert(linux.ioctl(linux.Fd(socket), FIONREAD, uintptr(&n)) == 0)

	return int(n)
}
