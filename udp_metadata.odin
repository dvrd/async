package async
import "core:net"
import "core:sync"

// Metadata variants retain the same pending/deadline and datagram ownership
// rules as receive_udp/send_udp. Ancillary truncation is explicit metadata.
receive_udp_metadata :: proc(
	socket: Datagram_Socket,
	dst: []u8,
	deadline: Deadline = {},
) -> (
	int,
	net.Endpoint,
	net.UDP_Metadata,
	Error,
) {
	if len(dst) == 0 {
		return 0, {}, {}, {kind = .Invalid_Config}
	}
	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Read)
		if error.kind != .None {
			return 0, {}, {}, error
		}
		n, peer, metadata, cause := net.recv_udp_metadata(net.UDP_Socket(fd), dst)
		if cause == .Interrupted {
			continue
		}
		if cause == .Would_Block {
			pending := wait_socket(socket._socket, .Read, deadline)
			if pending.kind == .None {
				continue
			}
			return 0, {}, {}, pending
		}
		if cause == .Excess_Truncated {
			return n, peer, metadata, {kind = .Datagram_Truncated, network_cause = cause}
		}
		if cause != nil {
			return n, peer, metadata, {kind = .Network_Error, network_cause = cause}
		}
		return n, peer, metadata, {}
	}
}

send_udp_ecn :: proc(
	socket: Datagram_Socket,
	peer: net.Endpoint,
	src: []u8,
	ecn:net.ECN_Codepoint,
	deadline: Deadline = {},
) -> (
	int,
	Error,
) {
	if u8(ecn)>3 || len(src) > MAX_DATAGRAM_PAYLOAD ||
	   peer.address == nil ||
	   peer.port <= 0 ||
	   peer.port > 65535 {
		return 0, {kind = .Invalid_Config}
	}
	for {
		fd, error := operation_socket(socket._socket, deadline, .Datagram, .Write)
		if error.kind != .None {
			return 0, error
		}
		n, cause := net.send_udp_ecn(net.UDP_Socket(fd), src, peer, ecn)
		if cause == .Interrupted {
			continue
		}
		if cause == .Would_Block {
			pending := wait_socket(socket._socket, .Write, deadline)
			if pending.kind == .None {
				continue
			}
			return 0, pending
		}
		if cause != nil {
			return n, {kind = .Network_Error, network_cause = cause}
		}
		if n != len(src) {
			return n, {kind = .Partial_Datagram}
		}
		return n, {}
	}
}


// Capability failure leaves the socket usable for unmarked traffic.
udp_enable_ecn :: proc(socket:Datagram_Socket,family:net.Address_Family)->(bool,Error) {
 r:=socket._socket._runtime
 if r==nil {return false,{kind=.Closed}}
 sync.lock(&r.reactor.mu);defer sync.unlock(&r.reactor.mu)
 slot,_,e:=lookup_socket_locked(socket._socket)
 if e.kind!=.None {return false,e}
 if slot.kind!=.Datagram {return false,{kind=.Invalid_Socket}}
 return net.udp_enable_ecn(net.UDP_Socket(slot.socket),family),{}
}
