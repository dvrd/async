#+build darwin, linux, freebsd, openbsd, netbsd
#+private
package async

import "core:net"
import "core:sys/posix"

socket_probe_once :: proc(socket:net.TCP_Socket)->(Stream_Probe,Error) {
 byte:u8
 count:=posix.recv(posix.FD(socket),&byte,1,{.PEEK})
 if count>0 do return .Data,{}
 if count==0 do return .Closed,{}
 cause:=posix.errno()
 if cause==.EAGAIN || cause==.EWOULDBLOCK do return .Empty,{}
 // EINTR is deliberately returned: a bounded probe never loops on signals.
 return .Invalid,{kind=.System_Error,system_code=i32(cause)}
}
