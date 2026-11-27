#+build !darwin
#+build !linux
#+build !freebsd
#+build !openbsd
#+build !netbsd
package async_runtime

import "core:net"
import "core:time"

reactor_kernel_init :: proc(_: ^Reactor) -> Error {
	return {kind = .Unsupported}
}
reactor_kernel_attach :: proc(_: ^Reactor, _: net.TCP_Socket, _: u64) -> Error {
	return {kind = .Unsupported}
}
reactor_kernel_detach :: proc(_: ^Reactor, _: net.TCP_Socket) {}
reactor_kernel_interrupt :: proc(_: ^Reactor) -> Error {
	return {kind = .Unsupported}
}
reactor_kernel_wait :: proc(_: ^Reactor, _: []Ready_Event, _: time.Duration) -> (int, Error) {
	return 0, {kind = .Unsupported}
}
reactor_kernel_destroy :: proc(_: ^Reactor) {}

socket_send_once :: proc(_: net.TCP_Socket, _: []byte) -> (int, Error) {
	return 0, {kind = .Unsupported}
}

socket_probe_once :: proc(_: net.TCP_Socket) -> (Stream_Probe, Error) {
	return .Invalid, {kind = .Unsupported}
}
