package async

import "core:net"

// Copies borrow one task-owned generation-checked socket. The runtime retains
// readiness interest only, never a datagram buffer or a completion callback.
Datagram_Socket :: struct {
	_socket: Socket,
}
MAX_DATAGRAM_PAYLOAD :: 65507 // Fits ordinary IPv4 and IPv6 UDP; no jumbograms.

// Consumes the descriptor even on failure, matching adopt's ownership rule.
adopt_udp :: proc(r: ^Runtime, owner: ^Task, socket: net.UDP_Socket) -> (Datagram_Socket, Error) {
	if r == nil {
		net.close(socket); return {}, {kind = .Not_Initialized}
	}
	if !udp_supported() {
		net.close(socket); return {}, {kind = .Unsupported}
	} else {
		// Reactor backends operate on descriptors. The private TCP-typed field
		// is not used for TCP I/O on this slot: operation_socket checks its kind.
		handle, error := adopt_socket(r, owner, net.TCP_Socket(socket), false, true)
		return {_socket = handle}, error
	}
}

bind_udp :: proc(r: ^Runtime, owner: ^Task, endpoint: net.Endpoint) -> (Datagram_Socket, Error) {
	if r == nil || !r.scheduler.initialized {
		return {}, {kind = .Not_Initialized}
	}
	if endpoint.address == nil || endpoint.port < 0 || endpoint.port > 65535 {
		return {}, {kind = .Invalid_Config}
	}
	if !udp_supported() {
		return {}, {kind = .Unsupported}
	} else {
		socket, cause := net.make_unbound_udp_socket(net.family_from_endpoint(endpoint))
		if cause != nil {
			return {}, {kind = .Network_Error, network_cause = cause}
		}
		if error := net.bind(socket, endpoint); error != .None {
			net.close(socket); return {}, {kind = .Network_Error, network_cause = error}
		}
		return adopt_udp(r, owner, socket)
	}
}

// Each successful call consumes exactly one message. Zero bytes with no error
// is a valid empty datagram, not EOF. dst must be nonempty. Truncation consumes
// that message, returns its copied prefix/source and Datagram_Truncated; the
// remainder is discarded, never returned as a second datagram. Pending consumes
// nothing and borrows dst only during this call; retry after the task resumes.
receive_udp :: proc(
	socket: Datagram_Socket,
	dst: []u8,
	deadline: Deadline = {},
) -> (
	int,
	net.Endpoint,
	Error,
) {
	if len(dst) == 0 {
		return 0, {}, {kind = .Invalid_Config}
	}
	for {
		fd, error := operation_socket(socket._socket, deadline, false, .Read, true)
		if error.kind != .None {
			return 0, {}, error
		}
		n, peer, cause := net.recv_udp(net.UDP_Socket(fd), dst)
		if cause == .Interrupted {
			continue
		}
		if cause == .Would_Block {
			pending := wait_socket(socket._socket, .Read, deadline)
			if pending.kind == .None {
				continue
			}
			return 0, {}, pending
		}
		if cause == .Excess_Truncated {
			return n, peer, {kind = .Datagram_Truncated, network_cause = cause}
		}
		if cause != nil {
			return n, peer, {kind = .Network_Error, network_cause = cause}
		}
		return n, peer, {}
	}
}

// Sends one complete datagram, including an empty payload. Pending means no
// datagram was sent; retry the whole payload, never a stream-style remainder.
// src is borrowed only for this call. Larger/jumbo payloads are rejected before I/O.
send_udp :: proc(
	socket: Datagram_Socket,
	peer: net.Endpoint,
	src: []u8,
	deadline: Deadline = {},
) -> (
	int,
	Error,
) {
	if len(src) > MAX_DATAGRAM_PAYLOAD ||
	   peer.address == nil ||
	   peer.port <= 0 ||
	   peer.port > 65535 {
		return 0, {kind = .Invalid_Config}
	}
	for {
		fd, error := operation_socket(socket._socket, deadline, false, .Write, true)
		if error.kind != .None {
			return 0, error
		}
		n, cause := net.send_udp(net.UDP_Socket(fd), src, peer)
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

close_udp :: proc(socket: Datagram_Socket) -> Error {return close(socket._socket)}
udp_bound_endpoint :: proc(socket: Datagram_Socket) -> (net.Endpoint, Error) {
	return bound_endpoint(socket._socket)
}
udp_set_option :: proc(socket: Datagram_Socket, option: net.Socket_Option, value: any) -> Error {
	return set_option(socket._socket, option, value)
}
