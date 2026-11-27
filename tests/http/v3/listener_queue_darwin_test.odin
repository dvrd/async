#+build darwin
package http3

import "core:c"
import "core:net"
import "core:sys/darwin"

// What the socket's receive buffer holds, in the kernel's own unit: each
// queued datagram adds the same amount for the same payload (FIONREAD counts
// the buffer, its address records included).
@(private)
batch_test_queued_units :: proc(socket: net.UDP_Socket) -> int {
	FIONREAD :: 0x4004667f
	n: c.int
	assert(darwin.syscall_ioctl(c.int(socket), FIONREAD, &n) == 0)

	return int(n)
}
