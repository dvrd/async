#+build !darwin
#+build !linux
#+build !freebsd
#+build !openbsd
#+build !netbsd
#+private
package async

import "core:net"

socket_probe_once :: proc(_:net.TCP_Socket)->(Stream_Probe,Error) {
 return .Invalid,{kind=.Unsupported}
}
