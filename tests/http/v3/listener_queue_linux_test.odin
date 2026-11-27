#+build linux
package http3

import "core:net"
import "core:sys/linux"

// What the socket's receive buffer holds, in the kernel's own unit: each
// queued datagram adds its truesize, the same for the same payload
// (SO_MEMINFO's first field, the receive memory allocated).
@(private)
batch_test_queued_units :: proc(socket: net.UDP_Socket) -> int {
	// getsockopt_base passes the size of its pointer argument: the first two
	// fields, of which the first is the one wanted.
	info: [2]u32
	_, error := linux.getsockopt_base(linux.Fd(socket), int(linux.Socket_API_Level.SOCKET), .MEMINFO, &info)
	assert(error == .NONE)

	return int(info[0])
}
