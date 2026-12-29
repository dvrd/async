#+build darwin, linux, freebsd, openbsd, netbsd
package async_runtime

import "core:net"
import "core:sys/posix"
import "core:testing"
import "core:time"

@(test)
invalid_descriptor_is_a_system_error_not_an_empty_stream :: proc(t: ^testing.T) {
	count, error := socket_send_once(net.TCP_Socket(-1), {1})
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, Platform_Error.EBADF)
	state, probe_error := socket_probe_once(net.TCP_Socket(-1))
	testing.expect_value(t, state, Stream_Probe.Invalid)
	testing.expect_value(t, probe_error, Platform_Error.EBADF)
	queued, queue_error := socket_unconfirmed(net.TCP_Socket(-1))
	testing.expect_value(t, queued, 0)
	testing.expect(t, queue_error == Platform_Error.EBADF || queue_error == .Unsupported_Operation)
	limit_error := socket_limit_unsent(net.TCP_Socket(-1), 4096)
	testing.expect(t, limit_error == Platform_Error.EBADF || limit_error == .Unsupported_Operation)
	farewell, give_up_error := socket_give_up(net.TCP_Socket(-1), time.Second)
	testing.expect(t, !farewell)
	testing.expect(t, give_up_error == Platform_Error.EBADF || give_up_error == .Unsupported_Operation)
}

test_pipe :: proc() -> [2]posix.FD {
	fds: [2]posix.FD
	assert(posix.pipe(&fds) == .OK)

	return fds
}

@(test)
socket_has_room_until_its_buffer_is_full :: proc(t: ^testing.T) {
	fds := test_pipe()
	defer posix.close(fds[0])
	defer posix.close(fds[1])
	assert(posix.fcntl(fds[1], .SETFL, posix.O_Flags{.NONBLOCK}) != -1)
	testing.expect(t, socket_has_room(net.TCP_Socket(fds[1])), "an empty buffer has room")

	chunk: [4096]u8
	held := 0
	for {
		count := posix.write(fds[1], raw_data(chunk[:]), len(chunk))
		if count <= 0 do break
		held += int(count)
	}
	testing.expectf(t, held > 0 && !socket_has_room(net.TCP_Socket(fds[1])), "a buffer with %d octets has room", held)

	for held > 0 {
		count := posix.read(fds[0], raw_data(chunk[:]), uint(min(held, len(chunk))))
		if !testing.expect(t, count > 0) do return
		held -= int(count)
	}
	testing.expect(t, socket_has_room(net.TCP_Socket(fds[1])), "a buffer that was read has room again")
}

@(test)
set_close_on_exec_marks_any_descriptor_and_keeps_a_set_flag :: proc(t: ^testing.T) {
	fds := test_pipe()
	defer posix.close(fds[0])
	defer posix.close(fds[1])

	for fd in fds {
		assert(posix.fcntl(fd, .SETFD, i32(0)) == 0)
		testing.expect_value(t, set_close_on_exec(net.TCP_Socket(fd)), nil)
		flags := posix.fcntl(fd, .GETFD)
		testing.expect(t, flags >= 0 && flags & posix.FD_CLOEXEC != 0)
		testing.expect_value(t, set_close_on_exec(net.TCP_Socket(fd)), nil)
		testing.expect_value(t, posix.fcntl(fd, .GETFD), flags)
	}

	error := set_close_on_exec(net.TCP_Socket(-1))
	testing.expect_value(t, error, Platform_Error.EBADF)
}

@(test)
socket_calls_on_a_descriptor_that_is_not_a_socket_report_enotsock :: proc(t: ^testing.T) {
	fds := test_pipe()
	defer posix.close(fds[0])
	defer posix.close(fds[1])
	count, error := socket_send_once(net.TCP_Socket(fds[1]), {1, 2, 3})
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, Platform_Error.ENOTSOCK)
	parts := [2][]u8{{}, {4, 5}}
	count, error = socket_send_parts_once(net.TCP_Socket(fds[1]), parts[:])
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, Platform_Error.ENOTSOCK)
	state, probe_error := socket_probe_once(net.TCP_Socket(fds[0]))
	testing.expect_value(t, state, Stream_Probe.Invalid)
	testing.expect_value(t, probe_error, Platform_Error.ENOTSOCK)
	descriptor := posix.pollfd {
		fd     = fds[0],
		events = {.IN},
	}

	testing.expect_value(t, posix.poll(&descriptor, 1, 0), 0)
}

@(test)
send_parts_of_only_empty_parts_sends_nothing_without_a_system_call :: proc(t: ^testing.T) {
	empty := [3][]u8{{}, nil, {}}
	count, error := socket_send_parts_once(net.TCP_Socket(-1), empty[:])
	testing.expect(t, count == 0 && error == nil)
	count, error = socket_send_parts_once(net.TCP_Socket(-1), nil)
	testing.expect(t, count == 0 && error == nil)
	many: [WRITE_PARTS_MAX + 4][]u8
	count, error = socket_send_parts_once(net.TCP_Socket(-1), many[:])
	testing.expect(t, count == 0 && error == nil)
	many[len(many) - 1] = {1}
	count, error = socket_send_parts_once(net.TCP_Socket(-1), many[:])
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, Platform_Error.EBADF)
}
