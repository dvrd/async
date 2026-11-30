#+build darwin, linux
package async_runtime

import "core:net"
import "core:sys/posix"
import "core:testing"

// close_slot_locked detaches a descriptor before it closes it. A dup of a
// socket that stays open (the HTTP/3 client watches its lane through one)
// otherwise keeps its epoll interest, and the next dup, which usually gets the
// same number, fails to adopt with EEXIST.
@(test)
closing_an_adopted_dup_lets_the_next_dup_adopt :: proc(t: ^testing.T) {
	r: Runtime
	assert(init(&r, {workers = 1, task_capacity = 1, io_capacity = 1}).kind == .None)
	owner := Task {
		resume = proc(_: rawptr) -> Resume_Result {return .Waiting},
	}

	assert(register(&r, &owner).kind == .None)
	socket, socket_error := net.make_unbound_udp_socket(.IP4)
	assert(socket_error == nil)

	for round in 0 ..< 8 {
		duplicate := posix.dup(posix.FD(socket))
		assert(duplicate >= 0)
		handle, error := adopt_udp(&r, &owner, net.UDP_Socket(duplicate))

		if !testing.expectf(t, error.kind == .None, "round %d: %v", round, error) {
			break
		}

		assert(close(handle).kind == .None)
	}

	net.close(socket)
	assert(unregister(&r, &owner).kind == .None)
	assert(destroy(&r).kind == .None)
}
