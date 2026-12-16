#+build darwin
package async

import "core:c"
import "core:net"
import "core:sys/darwin"
import kq "core:sys/kqueue"
import "core:sys/posix"

client_test_tcp_queued :: proc(socket: net.TCP_Socket) -> int {
	FIONREAD :: 0x4004667f
	n: c.int
	assert(darwin.syscall_ioctl(c.int(socket), FIONREAD, &n) == 0)

	return int(n)
}

server_test_listen_queued :: proc(listener: net.TCP_Socket) -> int {
	kq_fd, created := kq.kqueue()
	assert(created == nil)
	defer posix.close(posix.FD(kq_fd))
	change := [1]kq.KEvent{{ident = uintptr(listener), filter = .Read, flags = {.Add}}}
	events: [1]kq.KEvent
	zero: posix.timespec
	n, error := kq.kevent(kq_fd, change[:], events[:], &zero)
	assert(error == nil)

	return int(events[0].data) if n == 1 else 0
}
