#+build linux
package http3

import "core:net"
import "core:sys/linux"

batch_test_queued_units :: proc(socket: net.UDP_Socket) -> int {
	info: [2]u32
	_, error := linux.getsockopt_base(linux.Fd(socket), int(linux.Socket_API_Level.SOCKET), .MEMINFO, &info)
	assert(error == .NONE)

	return int(info[0])
}
