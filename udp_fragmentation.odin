package async

import "core:net"
import "core:sync"

// Borrow a generation-checked descriptor only while holding the reactor lock.
// Neither operation exposes the descriptor or changes its task ownership.
udp_disable_fragmentation :: proc(socket:Datagram_Socket,family:net.Address_Family)->(net.UDP_Fragmentation_Result,Error) {
 return udp_fragmentation_policy_locked(socket,family,true)
}
udp_fragmentation_policy :: proc(socket:Datagram_Socket,family:net.Address_Family)->(net.UDP_Fragmentation_Result,Error) {
 return udp_fragmentation_policy_locked(socket,family,false)
}
@(private)
udp_fragmentation_policy_locked :: proc(socket:Datagram_Socket,family:net.Address_Family,configure:bool)->(net.UDP_Fragmentation_Result,Error) {
 r:=socket._socket._runtime
 if r==nil {return {status=.Invalid_Socket},{kind=.Closed}}
 sync.lock(&r.reactor.mu);defer sync.unlock(&r.reactor.mu)
 slot,_,error:=lookup_socket_locked(socket._socket)
 if error.kind!=.None {return {status=.Invalid_Socket},error}
 if slot.kind!=.Datagram {return {status=.Invalid_Socket},{kind=.Invalid_Socket}}
 result:net.UDP_Fragmentation_Result
 if configure {result=net.udp_disable_fragmentation(net.UDP_Socket(slot.socket),family)}
 else {result=net.udp_fragmentation_policy(net.UDP_Socket(slot.socket),family)}
 switch result.status {
 case .Configured,.Not_Configured:return result,{}
 case .Unsupported:return result,{kind=.Unsupported,system_code=result.native_error}
 case .Invalid_Family:return result,{kind=.Invalid_Config}
 case .Invalid_Socket:return result,{kind=.Invalid_Socket}
 case .Failed:return result,{kind=.System_Error,system_code=result.native_error}
 }
 return result,{kind=.System_Error}
}
