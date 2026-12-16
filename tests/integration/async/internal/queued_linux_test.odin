#+build linux
package async

import "core:net"
import "core:sys/linux"

client_test_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x541B
	n: i32
	assert(linux.ioctl(linux.Fd(socket), FIONREAD, uintptr(&n)) == 0)

	return int(n)
}

server_test_listen_queued :: proc(listener: net.TCP_Socket) -> int {
	info: [104]u8
	_, error := linux.getsockopt(linux.Fd(listener), linux.SOL_TCP, linux.Socket_TCP_Option.INFO, &info)
	assert(error == .NONE)

	return int((cast(^u32)&info[24])^)
}
