#+build darwin
package async_e2e

import "core:c"
import "core:net"
import "core:sys/darwin"

// The octets a TCP socket has received and its owner not read yet.
e2e_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x4004667f
	n: c.int
	assert(darwin.syscall_ioctl(c.int(socket), FIONREAD, &n) == 0)

	return int(n)
}

// Holds the window a TCP socket advertises to about window octets. macOS has
// no window clamp, and its receive buffer sets the window.
e2e_tcp_small_window :: proc(socket: net.TCP_Socket, window: int) {
	assert(net.set_option(socket, .Receive_Buffer_Size, window) == nil)
}
