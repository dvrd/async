#+build darwin
package tls

import "core:c"
import "core:net"
import "core:sys/darwin"

tls_test_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x4004667f
	n: c.int
	assert(darwin.syscall_ioctl(c.int(socket), FIONREAD, &n) == 0)

	return int(n)
}
