#+build darwin
package async

import "core:c"
import "core:net"
import "core:sys/darwin"

// Copy of e2e_tcp_queued in tests/e2e/async/queued_darwin_test.odin (the test
// packages are separate): keep them identical.
//
// The octets a TCP socket has received and its owner not read yet.
client_test_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x4004667f
	n: c.int
	assert(darwin.syscall_ioctl(c.int(socket), FIONREAD, &n) == 0)

	return int(n)
}
