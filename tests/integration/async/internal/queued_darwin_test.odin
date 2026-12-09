#+build darwin
package async

import "core:c"
import "core:net"
import "core:sys/darwin"
import kq "core:sys/kqueue"
import "core:sys/posix"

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

// The connections a listener's kernel queue holds for accept: a read filter
// on a listening socket reports its backlog in data. A dial returns once the
// client side is established; the listener queues the connection only when
// its loopback input has taken the final ACK, which can come later.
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
