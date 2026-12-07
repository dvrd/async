#+build linux
package async

import "core:net"
import "core:sys/linux"

// Copy of e2e_tcp_queued in tests/e2e/async/queued_linux_test.odin (the test
// packages are separate): keep them identical.
//
// The octets a TCP socket has received and its owner not read yet.
client_test_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x541B
	n: i32
	assert(linux.ioctl(linux.Fd(socket), FIONREAD, uintptr(&n)) == 0)

	return int(n)
}
