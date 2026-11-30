#+build darwin, linux, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import "core:sys/posix"
import "core:testing"

@(test)
invalid_descriptor_is_a_system_error_not_an_empty_stream :: proc(t: ^testing.T) {
	count, error := socket_send_once(net.TCP_Socket(-1), {1})
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.kind, Error_Kind.System_Error)
	testing.expect_value(t, error.system_code, i32(posix.Errno.EBADF))
	state, probe_error := socket_probe_once(net.TCP_Socket(-1))
	testing.expect_value(t, state, Stream_Probe.Invalid)
	testing.expect_value(t, probe_error.kind, Error_Kind.System_Error)
	testing.expect_value(t, probe_error.system_code, i32(posix.Errno.EBADF))
}

// test_pipe returns both ends of a pipe: descriptors that are not sockets.
test_pipe :: proc() -> [2]posix.FD {
	fds: [2]posix.FD
	assert(posix.pipe(&fds) == .OK)

	return fds
}

// The flag is a property of any descriptor: it is set once, a second call
// leaves the flags as they are, and a closed number is EBADF.
@(test)
set_close_on_exec_marks_any_descriptor_and_keeps_a_set_flag :: proc(t: ^testing.T) {
	fds := test_pipe()
	defer posix.close(fds[1])

	for fd in fds {
		assert(posix.fcntl(fd, .SETFD, i32(0)) == 0)
		testing.expect_value(t, set_close_on_exec(net.TCP_Socket(fd)).kind, Error_Kind.None)
		flags := posix.fcntl(fd, .GETFD)
		testing.expect(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0)
		testing.expect_value(t, set_close_on_exec(net.TCP_Socket(fd)).kind, Error_Kind.None)
		testing.expect_value(t, posix.fcntl(fd, .GETFD), flags)
	}

	posix.close(fds[0])
	error := set_close_on_exec(net.TCP_Socket(fds[0]))
	testing.expect_value(t, error.kind, Error_Kind.System_Error)
	testing.expect_value(t, error.system_code, i32(posix.Errno.EBADF))
}

// A descriptor that is not a socket is a system error, never Pending, Empty
// or Closed, and nothing reaches it.
@(test)
socket_calls_on_a_descriptor_that_is_not_a_socket_report_enotsock :: proc(t: ^testing.T) {
	fds := test_pipe()
	defer posix.close(fds[0])
	defer posix.close(fds[1])
	count, error := socket_send_once(net.TCP_Socket(fds[1]), {1, 2, 3})
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.kind, Error_Kind.System_Error)
	testing.expect_value(t, error.system_code, i32(posix.Errno.ENOTSOCK))
	parts := [2][]u8{{}, {4, 5}}
	count, error = socket_send_parts_once(net.TCP_Socket(fds[1]), parts[:])
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.kind, Error_Kind.System_Error)
	testing.expect_value(t, error.system_code, i32(posix.Errno.ENOTSOCK))
	state, probe_error := socket_probe_once(net.TCP_Socket(fds[0]))
	testing.expect_value(t, state, Stream_Probe.Invalid)
	testing.expect_value(t, probe_error.kind, Error_Kind.System_Error)
	testing.expect_value(t, probe_error.system_code, i32(posix.Errno.ENOTSOCK))
	// Neither send wrote to the pipe.
	descriptor := posix.pollfd {
		fd     = fds[0],
		events = {.IN},
	}

	testing.expect_value(t, posix.poll(&descriptor, 1, 0), 0)
}

// With nothing to send there is no system call: even a descriptor that is
// not open reports zero bytes and no error, however many empty parts.
@(test)
send_parts_of_only_empty_parts_sends_nothing_without_a_system_call :: proc(t: ^testing.T) {
	empty := [3][]u8{{}, nil, {}}
	count, error := socket_send_parts_once(net.TCP_Socket(-1), empty[:])
	testing.expect(t, count == 0 && error.kind == .None)
	count, error = socket_send_parts_once(net.TCP_Socket(-1), nil)
	testing.expect(t, count == 0 && error.kind == .None)
	many: [WRITE_PARTS_MAX + 4][]u8
	count, error = socket_send_parts_once(net.TCP_Socket(-1), many[:])
	testing.expect(t, count == 0 && error.kind == .None)
	// One non-empty part after the empty ones does reach the descriptor.
	many[len(many) - 1] = {1}
	count, error = socket_send_parts_once(net.TCP_Socket(-1), many[:])
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error.system_code, i32(posix.Errno.EBADF))
}
