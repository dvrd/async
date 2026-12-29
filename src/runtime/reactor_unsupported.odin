#+build !darwin
#+build !linux
#+build !freebsd
#+build !openbsd
#+build !netbsd
package async_runtime

import "core:net"
import "core:time"

_Platform_Error :: enum i32 {
	NONE,
}

clock_tick :: proc "contextless" () -> time.Tick {
	return time.tick_now()
}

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

socket_unconfirmed :: proc(_: net.TCP_Socket) -> (int, Error) {
	return 0, .Unsupported_Operation
}

socket_limit_unsent :: proc(_: net.TCP_Socket, _: int) -> Error {
	return .Unsupported_Operation
}

socket_give_up :: proc(_: net.TCP_Socket, _: time.Duration) -> (bool, Error) {
	return false, .Unsupported_Operation
}

set_close_on_exec :: proc(_: net.TCP_Socket) -> Error {
	return {}
}

socket_send_once :: proc(_: net.TCP_Socket, _: []byte) -> (int, Error) {
	return 0, .Unsupported_Operation
}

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

socket_has_room :: proc(_: net.TCP_Socket) -> bool {
	return true
}

socket_probe_once :: proc(_: net.TCP_Socket) -> (Stream_Probe, Error) {
	return .Invalid, .Unsupported_Operation
}
