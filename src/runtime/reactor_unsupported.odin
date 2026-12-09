#+build !darwin
#+build !linux
#+build !freebsd
#+build !openbsd
#+build !netbsd
package async_runtime

import "core:net"
import "core:time"

// No system call of the runtime reports an error number here.
_Platform_Error :: enum i32 {
	NONE,
}

// clock_tick is time.tick_now (the Linux backend reads it through the vDSO).
clock_tick :: proc "contextless" () -> time.Tick {
	return time.tick_now()
}

// clock_wall is time.now, as clock_tick is time.tick_now.
clock_wall :: proc "contextless" () -> time.Time {
	return time.now()
}

reactor_kernel_init :: proc(_: ^Reactor) -> Error {
	return .Unsupported_Operation
}

reactor_kernel_attach :: proc(_: ^Reactor, _: net.TCP_Socket, _: u64) -> Error {
	return .Unsupported_Operation
}

reactor_kernel_arm_write :: proc(_: ^Reactor, _: net.TCP_Socket, _: u64) -> Error {
	return .Unsupported_Operation
}

reactor_kernel_detach :: proc(_: ^Reactor, _: net.TCP_Socket) {}
reactor_kernel_interrupt :: proc(_: ^Reactor) -> Error {
	return .Unsupported_Operation
}

reactor_kernel_wait :: proc(_: ^Reactor, _: []Ready_Event, _: time.Duration) -> (int, Error) {
	return 0, .Unsupported_Operation
}

reactor_kernel_destroy :: proc(_: ^Reactor) {}

// set_close_on_exec has nothing to mark without a reactor backend.
set_close_on_exec :: proc(_: net.TCP_Socket) -> Error {
	return {}
}

socket_send_once :: proc(_: net.TCP_Socket, _: []byte) -> (int, Error) {
	return 0, .Unsupported_Operation
}

// Without a vectored send: the parts one write at a time, as socket_send_once
// writes them (which has nothing to write to here either).
socket_send_parts_once :: proc(socket: net.TCP_Socket, parts: [][]byte) -> (int, Error) {
	total := 0

	for part in parts {
		if len(part) == 0 {
			continue
		}

		n, error := socket_send_once(socket, part)
		total += n
		if error != nil {
			return total, {} if total > 0 else error
		}

		if n < len(part) {
			break
		}
	}

	return total, {}
}

socket_probe_once :: proc(_: net.TCP_Socket) -> (Stream_Probe, Error) {
	return .Invalid, .Unsupported_Operation
}
