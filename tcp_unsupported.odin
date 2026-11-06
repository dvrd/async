#+build !darwin
#+build !linux
#+build !freebsd
#+build !openbsd
#+build !netbsd
#+private
package async
import "core:net"
socket_send_once :: proc(_: net.TCP_Socket, _: []byte) -> (int, Error) {
	return 0, {kind = .Unsupported}
}
