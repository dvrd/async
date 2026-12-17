package quic

import "core:net"
@(require) import "core:sys/linux"
@(require) import "core:sys/posix"

RECEIVE_BATCH :: 16

Received_Datagram :: struct {
	bytes:    []u8,
	n:        int,
	from:     net.Endpoint,
	local:    net.Address,
	metadata: net.UDP_Metadata,
	error:    net.UDP_Recv_Error,
}

Receive_Batch :: struct {
	storage:     [RECEIVE_BATCH][CONNECTION_MAX_RECEIVE]u8,
	slots:       [RECEIVE_BATCH]Received_Datagram,
	count, next: int,
}

receive_batch_init :: proc(b: ^Receive_Batch) {
	for &slot, i in b.slots {
		slot = { bytes = b.storage[i][:] }
	}

	b.count, b.next = 0, 0
}

receive_batch_view :: proc(
	b: ^Receive_Batch,
) -> ([]u8, net.Endpoint, net.Address, net.UDP_Metadata, net.UDP_Recv_Error) {
	assert(b.next < b.count)
	slot := &b.slots[b.next]
	b.next += 1

	return slot.bytes[:slot.n], slot.from, slot.local, slot.metadata, slot.error
}

receive_batch_take :: proc(
	b: ^Receive_Batch,
	buf: []u8,
) -> (int, net.Endpoint, net.Address, net.UDP_Metadata, net.UDP_Recv_Error) {
	assert(b.next < b.count)
	slot := &b.slots[b.next]
	b.next += 1
	n := copy(buf, slot.bytes[:slot.n])

	return n, slot.from, slot.local, slot.metadata, slot.error
}

receive_batch_put :: proc(
	slot: ^Received_Datagram,
	n: int,
	from: net.Endpoint,
	local: net.Address,
	metadata: net.UDP_Metadata,
	error: net.UDP_Recv_Error,
) {
	slot.n, slot.from, slot.local, slot.metadata, slot.error = n, from, local, metadata, error
}

socket_receive_many :: proc(
	socket: net.UDP_Socket,
	batch: []Received_Datagram,
) -> (int, net.UDP_Recv_Error) {
	assert(len(batch) > 0)

	when ODIN_OS == .Linux {
		return socket_receive_many_linux(socket, batch)
	} else when ODIN_OS == .Darwin {
		return socket_receive_one_darwin(socket, &batch[0])
	} else {
		n, from, metadata, e := net.recv_udp_metadata(socket, batch[0].bytes)

		if e != nil && n == 0 {
			return 0, e
		}

		receive_batch_put(&batch[0], n, from, nil, metadata, e)
		return 1, nil
	}
}

when ODIN_OS == .Linux {
	CONTROL_HEAD :: 16
	CONTROL_ALIGN :: 8
	IP_TOS :: 1
	IP_PKTINFO :: 8
	IPV6_RECVPKTINFO :: 49
	IPV6_PKTINFO :: 50
	IPV6_TCLASS :: 67
	IP_RECEIVED_TOS :: IP_TOS
} else {
	CONTROL_HEAD :: 12
	CONTROL_ALIGN :: 4
	IP_TOS :: 3
	IP_PKTINFO :: 26
	IPV6_RECVPKTINFO :: 61
	IPV6_PKTINFO :: 46
	IPV6_TCLASS :: 36
	IP_RECEIVED_TOS :: 27
}

IPPROTO_IP :: 0
IPPROTO_IPV6 :: 41
IN_PKTINFO_SIZE :: 12
IN6_PKTINFO_SIZE :: 20
CONTROL_RECEIVE_WORDS :: 12

#assert(CONTROL_HEAD % 4 == 0)
#assert(CONTROL_RECEIVE_WORDS * 8 >= 2 * (CONTROL_HEAD + 24))

control_space :: proc(length: int) -> int {
	return (length + CONTROL_ALIGN - 1) &~ (CONTROL_ALIGN - 1)
}

control_put :: proc(control: []u8, at: int, level, kind: i32, data: []u8) -> int {
	length := CONTROL_HEAD + len(data)
	space := control_space(length)
	assert(at % CONTROL_ALIGN == 0)
	assert(at + space <= len(control))

	when ODIN_OS == .Linux {
		header_length := uint(length)
	} else {
		header_length := u32(length)
	}

	copy(control[at:], (cast([^]u8)(&header_length))[:size_of(header_length)])
	level_bytes, kind_bytes := level, kind
	copy(control[at + CONTROL_HEAD - 8:], (cast([^]u8)(&level_bytes))[:4])
	copy(control[at + CONTROL_HEAD - 4:], (cast([^]u8)(&kind_bytes))[:4])
	copy(control[at + CONTROL_HEAD:], data)

	for i in at + length ..< at + space {
		control[i] = 0
	}

	return space
}

control_header :: proc(control: []u8) -> (length: int, level, kind: i32) {
	assert(len(control) >= CONTROL_HEAD)

	when ODIN_OS == .Linux {
		header_length: uint
	} else {
		header_length: u32
	}

	copy((cast([^]u8)(&header_length))[:size_of(header_length)], control)
	copy((cast([^]u8)(&level))[:4], control[CONTROL_HEAD - 8:])
	copy((cast([^]u8)(&kind))[:4], control[CONTROL_HEAD - 4:])

	return int(header_length), level, kind
}

receive_control_parse :: proc(control: []u8, truncated: bool) -> (net.UDP_Metadata, net.Address) {
	result := net.UDP_Metadata {
		control_truncated = truncated,
	}

	if truncated {
		return result, nil
	}

	local: net.Address
	at := 0

	for len(control) - at >= CONTROL_HEAD {
		length, level, kind := control_header(control[at:])

		if length < CONTROL_HEAD || length > len(control) - at {
			return {}, nil
		}

		data := control[at + CONTROL_HEAD:at + length]
		value := -1

		if level == IPPROTO_IP && kind == IP_RECEIVED_TOS && len(data) >= 1 {
			value = int(data[0])
		} else if level == IPPROTO_IPV6 && kind == IPV6_TCLASS && len(data) >= 4 {
			class: i32
			copy((cast([^]u8)(&class))[:4], data)
			value = int(class)
		} else if level == IPPROTO_IP && kind == IP_PKTINFO && len(data) >= IN_PKTINFO_SIZE {
			address: [4]u8
			copy(address[:], data[8:12])
			local = net.IP4_Address(address)
		} else if level == IPPROTO_IPV6 && kind == IPV6_PKTINFO && len(data) >= IN6_PKTINFO_SIZE {
			address: [16]u8
			copy(address[:], data[:16])
			local = transmute(net.IP6_Address)address
		}

		if value >= 0 {
			if result.ecn_valid || value > 255 {
				return {}, nil
			}

			result.ecn = net.ECN_Codepoint(value & 3)
			result.ecn_valid = true
		}

		at += control_space(length)
	}

	return result, local
}

receive_local_of :: proc(local: net.Address, from: net.Endpoint) -> net.Address {
	v4, local_v4 := local.(net.IP4_Address)

	if !local_v4 {
		return local
	}

	if _, from_v6 := from.address.(net.IP6_Address); !from_v6 {
		return local
	}

	return net.IP6_Address {
		0,
		0,
		0,
		0,
		0,
		0xffff,
		u16be(v4[0]) << 8 | u16be(v4[1]),
		u16be(v4[2]) << 8 | u16be(v4[3]),
	}
}

address_unspecified :: proc(address: net.Address) -> bool {
	switch ip in address {
	case net.IP4_Address:
		return ip == net.IP4_Any
	case net.IP6_Address:
		return ip == net.IP6_Any
	}

	return false
}

socket_local_address_enable :: proc(socket: net.UDP_Socket, family: net.Address_Family) -> bool {
	on: i32 = 1

	when ODIN_OS == .Linux || ODIN_OS == .Darwin {
		if family == .IP4 {
			return socket_option_set(socket, IPPROTO_IP, IP_PKTINFO, on)
		}

		if !socket_option_set(socket, IPPROTO_IPV6, IPV6_RECVPKTINFO, on) {
			return false
		}

		when ODIN_OS == .Linux {
			_ = socket_option_set(socket, IPPROTO_IP, IP_PKTINFO, on)
		}

		return true
	} else {
		return false
	}
}

socket_option_set :: proc(socket: net.UDP_Socket, level, option: i32, value: i32) -> bool {
	value := value

	when ODIN_OS == .Linux {
		return linux.setsockopt_base(linux.Fd(socket), int(level), int(option), &value) == .NONE
	} else {
		result := posix.setsockopt(
			posix.FD(socket),
			level,
			posix.Sock_Option(option),
			&value,
			size_of(value),
		)

		return result == .OK
	}
}

control_put_source :: proc(control: []u8, at: int, local: net.Address, peer: net.Endpoint) -> int {
	switch ip in local {
	case net.IP4_Address:
		if _, peer_v4 := peer.address.(net.IP4_Address); !peer_v4 {
			return 0
		}

		info: [IN_PKTINFO_SIZE]u8
		address := ip
		copy(info[4:8], address[:])
		return control_put(control, at, IPPROTO_IP, IP_PKTINFO, info[:])
	case net.IP6_Address:
		if _, peer_v6 := peer.address.(net.IP6_Address); !peer_v6 {
			return 0
		}

		when ODIN_OS != .Linux {
			if ip6_mapped(ip) {
				return 0
			}
		}

		info: [IN6_PKTINFO_SIZE]u8
		address := transmute([16]u8)ip
		copy(info[:16], address[:])
		return control_put(control, at, IPPROTO_IPV6, IPV6_PKTINFO, info[:])
	}

	return 0
}

control_put_ecn :: proc(
	control: []u8,
	at: int,
	peer: net.Endpoint,
	ecn: net.ECN_Codepoint,
) -> int {
	level, kind := i32(IPPROTO_IP), i32(IP_TOS)

	if ip, is6 := peer.address.(net.IP6_Address); is6 && !control_ip4_mapped(ip) {
		level, kind = IPPROTO_IPV6, IPV6_TCLASS
	}

	value := i32(ecn)

	return control_put(control, at, level, kind, (cast([^]u8)(&value))[:4])
}

control_ip4_mapped :: proc(ip: net.IP6_Address) -> bool {
	when ODIN_OS == .Linux {
		return ip6_mapped(ip)
	} else {
		return false
	}
}

ip6_mapped :: proc(ip: net.IP6_Address) -> bool {
	return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0 && ip[5] == 0xffff
}

socket_address :: proc(peer: net.Endpoint) -> (posix.sockaddr_storage, posix.socklen_t) {
	storage: posix.sockaddr_storage

	switch ip in peer.address {
	case net.IP4_Address:
		address := (^posix.sockaddr_in)(&storage)
		address^ = {
			sin_family = .INET,
			sin_port   = posix.in_port_t(u16be(peer.port)),
			sin_addr   = transmute(posix.in_addr)ip,
		}

		when ODIN_OS == .Darwin {
			address.sin_len = size_of(posix.sockaddr_in)
		}

		return storage, size_of(posix.sockaddr_in)
	case net.IP6_Address:
		address := (^posix.sockaddr_in6)(&storage)
		address^ = {
			sin6_family = .INET6,
			sin6_port   = posix.in_port_t(u16be(peer.port)),
			sin6_addr   = transmute(posix.in6_addr)ip,
		}

		when ODIN_OS == .Darwin {
			address.sin6_len = size_of(posix.sockaddr_in6)
		}

		return storage, size_of(posix.sockaddr_in6)
	}

	return storage, 0
}

socket_send_from :: proc(
	socket: net.UDP_Socket,
	datagram: []u8,
	peer: net.Endpoint,
	local: net.Address,
	ecn: net.ECN_Codepoint,
) -> (int, net.UDP_Send_Error) {
	if local == nil {
		return net.send_udp_ecn(socket, datagram, peer, ecn)
	}

	when ODIN_OS == .Linux || ODIN_OS == .Darwin {
		control: [CONTROL_RECEIVE_WORDS]u64
		control_bytes := (cast([^]u8)(&control))[:size_of(control)]
		used := control_put_source(control_bytes, 0, local, peer)
		used += control_put_ecn(control_bytes, used, peer, ecn)
		address, address_length := socket_address(peer)
		vector := posix.iovec {
			iov_base = raw_data(datagram),
			iov_len  = uint(len(datagram)),
		}

		message := posix.msghdr {
			msg_name       = &address,
			msg_namelen    = address_length,
			msg_iov        = &vector,
			msg_iovlen     = 1,
			msg_control    = &control,
			msg_controllen = auto_cast used,
		}

		sent := posix.sendmsg(posix.FD(socket), &message, {})

		if sent < 0 {
			return 0, send_error_posix(posix.errno())
		}

		return int(sent), nil
	} else {
		return net.send_udp_ecn(socket, datagram, peer, ecn)
	}
}

send_error_posix :: proc(errno: posix.Errno) -> net.UDP_Send_Error {
	#partial switch errno {
	case .EACCES, .EBADF, .EFAULT, .EMSGSIZE, .ENOTSOCK, .EOPNOTSUPP, .EAFNOSUPPORT:
		return .Invalid_Argument
	case .EDESTADDRREQ, .EINVAL, .EADDRNOTAVAIL:
		return .Invalid_Argument
	case .ENOBUFS, .ENOMEM:
		return .Insufficient_Resources
	case .ECONNRESET, .EPIPE:
		return .Connection_Refused
	case .EHOSTUNREACH:
		return .Host_Unreachable
	case .ENETDOWN, .ENETUNREACH:
		return .Network_Unreachable
	case .ETIMEDOUT:
		return .Timeout
	case .EAGAIN:
		return .Would_Block
	case .EINTR:
		return .Interrupted
	}

	return .Unknown
}

when ODIN_OS == .Darwin {
	socket_receive_one_darwin :: proc(
		socket: net.UDP_Socket,
		slot: ^Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		name: posix.sockaddr_storage
		control: [CONTROL_RECEIVE_WORDS]u64
		vector := posix.iovec {
			iov_base = raw_data(slot.bytes),
			iov_len  = uint(len(slot.bytes)),
		}

		message := posix.msghdr {
			msg_name       = &name,
			msg_namelen    = size_of(name),
			msg_iov        = &vector,
			msg_iovlen     = 1,
			msg_control    = &control,
			msg_controllen = size_of(control),
		}

		got := posix.recvmsg(posix.FD(socket), &message, {})

		if got < 0 {
			return 0, receive_error_posix(posix.errno())
		}

		control_bytes := (cast([^]u8)(&control))[:int(message.msg_controllen)]
		metadata, local := receive_control_parse(control_bytes, .CTRUNC in message.msg_flags)
		error := net.UDP_Recv_Error.Excess_Truncated if .TRUNC in message.msg_flags else nil
		from := receive_endpoint_posix(&name)
		n := min(int(got), len(slot.bytes))
		receive_batch_put(slot, n, from, receive_local_of(local, from), metadata, error)

		return 1, nil
	}

	receive_error_posix :: proc(errno: posix.Errno) -> net.UDP_Recv_Error {
		#partial switch errno {
		case .EAGAIN:
			return .Would_Block
		case .EINTR:
			return .Interrupted
		case .ETIMEDOUT:
			return .Timeout
		case .ENOMEM, .ENOBUFS:
			return .Insufficient_Resources
		case .ECONNREFUSED, .ENOTCONN, .ECONNRESET:
			return .Connection_Refused
		case .EBADF, .ENOTSOCK, .EFAULT, .EINVAL:
			return .Invalid_Argument
		}

		return .Unknown
	}

	receive_endpoint_posix :: proc(name: ^posix.sockaddr_storage) -> net.Endpoint {
		#partial switch name.ss_family {
		case .INET:
			address := (^posix.sockaddr_in)(name)

			return { transmute(net.IP4_Address)address.sin_addr, int(u16be(address.sin_port)) }
		case .INET6:
			address := (^posix.sockaddr_in6)(name)

			return { transmute(net.IP6_Address)address.sin6_addr, int(u16be(address.sin6_port)) }
		}

		return {}
	}
}

when ODIN_OS == .Linux {
	socket_receive_many_linux :: proc(
		socket: net.UDP_Socket,
		batch: []Received_Datagram,
	) -> (int, net.UDP_Recv_Error) {
		count := min(len(batch), RECEIVE_BATCH)
		headers: [RECEIVE_BATCH]linux.MMsg_Hdr
		names: [RECEIVE_BATCH]linux.Sock_Addr_Any
		vectors: [RECEIVE_BATCH][1]linux.IO_Vec
		controls: [RECEIVE_BATCH][CONTROL_RECEIVE_WORDS]u64

		for i in 0 ..< count {
			vectors[i][0] = { base = raw_data(batch[i].bytes), len = len(batch[i].bytes) }
			headers[i].hdr = {
				name    = &names[i],
				namelen = size_of(names[i]),
				iov     = vectors[i][:],
				control = (cast([^]u8)(&controls[i]))[:size_of(controls[i])],
			}
		}

		flags := linux.Socket_Msg{ .WAITFORONE }
		result := linux.syscall(
			linux.SYS_recvmmsg,
			linux.Fd(socket),
			raw_data(headers[:count]),
			count,
			transmute(i32)flags,
			uintptr(0),
		)

		if result < 0 {
			return 0, receive_error_linux(linux.Errno(-result))
		}

		got := int(result)

		for i in 0 ..< got {
			message := headers[i].hdr
			metadata, local := receive_control_parse(message.control, .CTRUNC in message.flags)
			error := net.UDP_Recv_Error.Excess_Truncated if .TRUNC in message.flags else nil
			n := min(int(headers[i].len), len(batch[i].bytes))
			from := receive_endpoint(names[i])
			receive_batch_put(&batch[i], n, from, receive_local_of(local, from), metadata, error)
		}

		return got, nil
	}

	receive_error_linux :: proc(errno: linux.Errno) -> net.UDP_Recv_Error {
		#partial switch errno {
		case .EAGAIN:
			return .Would_Block
		case .EINTR:
			return .Interrupted
		case .ETIMEDOUT:
			return .Timeout
		case .ENOMEM, .ENOBUFS:
			return .Insufficient_Resources
		case .ECONNREFUSED, .ENOTCONN, .ECONNRESET:
			return .Connection_Refused
		case .EBADF, .ENOTSOCK, .EFAULT, .EINVAL:
			return .Invalid_Argument
		}

		return .Unknown
	}

	receive_endpoint :: proc(name: linux.Sock_Addr_Any) -> net.Endpoint {
		#partial switch name.family {
		case .INET:
			return { net.IP4_Address(name.sin_addr), int(name.sin_port) }
		case .INET6:
			return { transmute(net.IP6_Address)name.sin6_addr, int(name.sin6_port) }
		}

		return {}
	}
}

socket_receive_buffer :: proc(socket: net.UDP_Socket) -> (octets: int, ok: bool) {
	value: i32

	when ODIN_OS == .Linux {
		length := u32(size_of(value))
		SOL_SOCKET :: 1
		SO_RCVBUF :: 8

		got := linux.syscall(
			linux.SYS_getsockopt,
			linux.Fd(socket),
			SOL_SOCKET,
			SO_RCVBUF,
			&value,
			&length,
		)

		if got < 0 {
			return 0, false
		}

		return int(value) / 2, true
	} else {
		length := posix.socklen_t(size_of(value))

		if posix.getsockopt(posix.FD(socket), posix.SOL_SOCKET, .RCVBUF, &value, &length) != .OK {
			return 0, false
		}

		return int(value), true
	}
}
