#+feature using-stmt
package async

import "core:net"

// Isolated compatibility probe for older cores. The supported compiler's
// qualified #defined(import.member) checks the import declaration scope, so
// only this file opts into procedure-local using and unqualified probes.
connect_supported :: proc() -> bool {
	using net
	when #defined(
		TCP_NONBLOCKING_CONNECT_SUPPORTED,
	) && #defined(begin_tcp_connect) && #defined(poll_tcp_connect) {
		return TCP_NONBLOCKING_CONNECT_SUPPORTED
	} else {return false}
}

@(private)
connect_native_begin :: proc(endpoint: net.Endpoint) -> (net.TCP_Socket, bool, Error) {
	using net
	when #defined(
		TCP_NONBLOCKING_CONNECT_SUPPORTED,
	) && #defined(begin_tcp_connect) && #defined(poll_tcp_connect) {
		when TCP_NONBLOCKING_CONNECT_SUPPORTED {
			socket, connected, cause := begin_tcp_connect(endpoint)
			if cause != nil {
				return 0, false, {kind = .Network_Error, network_cause = cause}
			}
			return socket, connected, {}
		}
	}
	return 0, false, {kind = .Unsupported}
}

@(private)
connect_native_poll :: proc(socket: net.TCP_Socket) -> (bool, Error) {
	using net
	when #defined(
		TCP_NONBLOCKING_CONNECT_SUPPORTED,
	) && #defined(begin_tcp_connect) && #defined(poll_tcp_connect) {
		when TCP_NONBLOCKING_CONNECT_SUPPORTED {
			connected, cause := poll_tcp_connect(socket)
			if cause != nil {
				return false, {kind = .Network_Error, network_cause = cause}
			}
			return connected, {}
		}
	}
	return false, {kind = .Unsupported}
}
