#+build linux
package async_e2e

import "core:net"
import "core:sys/linux"
import "core:sys/posix"

// The octets a TCP socket has received and its owner not read yet.
e2e_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x541B
	n: i32
	assert(linux.ioctl(linux.Fd(socket), FIONREAD, uintptr(&n)) == 0)

	return int(n)
}

// Holds the window a TCP socket advertises to window octets, with a receive
// buffer far larger: Linux 7.0 counts the memory of each received segment,
// and a buffer the size of the window fills with small segments before the
// window closes. The next segment then fails the memory check, the window is
// taken back, and every later segment of the peer, its ACKs included, is
// dropped as out of window, so this socket stops sending as well.
e2e_tcp_small_window :: proc(socket: net.TCP_Socket, window: int) {
	TCP_WINDOW_CLAMP :: 10
	assert(net.set_option(socket, .Receive_Buffer_Size, 1024 * 1024) == nil)
	clamp := i32(window)
	assert(posix.setsockopt(posix.FD(socket), posix.IPPROTO_TCP, posix.Sock_Option(TCP_WINDOW_CLAMP), &clamp, size_of(clamp)) == .OK)
}
