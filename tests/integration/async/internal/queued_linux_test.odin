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

// The connections a listener's kernel queue holds for accept: TCP_INFO's
// tcpi_unacked (offset 24) is the accept backlog of a listening socket. A
// dial returns once the client side is established; the listener queues the
// connection only when the final ACK was taken, which can come later.
server_test_listen_queued :: proc(listener: net.TCP_Socket) -> int {
	info: [104]u8
	_, error := linux.getsockopt(linux.Fd(listener), linux.SOL_TCP, linux.Socket_TCP_Option.INFO, &info)
	assert(error == .NONE)

	return int((cast(^u32)&info[24])^)
}
