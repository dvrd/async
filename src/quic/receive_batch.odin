package quic

import "core:net"
@(require) import "core:sys/linux"
@(require) import "core:sys/posix"

// Datagrams a listener takes from its socket in one system call (on Linux,
// recvmmsg) and hands out one at a time (listener_socket_receive).
RECEIVE_BATCH :: 16

// One received datagram: n bytes of bytes, or the error that came with them
// (.Excess_Truncated for a datagram larger than bytes).
Received_Datagram :: struct {
	bytes:    []u8,
	n:        int,
	from:     net.Endpoint,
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

// The next datagram of the batch, copied into buf.
receive_batch_take :: proc(
	b: ^Receive_Batch,
	buf: []u8,
) -> (int, net.Endpoint, net.UDP_Metadata, net.UDP_Recv_Error) {
	assert(b.next < b.count)
	slot := &b.slots[b.next]
	b.next += 1
	n := copy(buf, slot.bytes[:slot.n])

	return n, slot.from, slot.metadata, slot.error
}

// Fills one datagram of a batch, for a receive hook that reads one at a time.
receive_batch_put :: proc(
	slot: ^Received_Datagram,
	n: int,
	from: net.Endpoint,
	metadata: net.UDP_Metadata,
	error: net.UDP_Recv_Error,
) {
	slot.n, slot.from, slot.metadata, slot.error = n, from, metadata, error
}

// Up to len(batch) datagrams from socket, at least one unless it fails. On
// Linux one recvmmsg that waits for the first datagram only; elsewhere one
// datagram.
socket_receive_many :: proc(
	socket: net.UDP_Socket,
	batch: []Received_Datagram,
) -> (int, net.UDP_Recv_Error) {
	assert(len(batch) > 0)

	when ODIN_OS == .Linux {
		return socket_receive_many_linux(socket, batch)
	} else {
		n, from, metadata, e := net.recv_udp_metadata(socket, batch[0].bytes)

		if e != nil && n == 0 {
			return 0, e
		}

		receive_batch_put(&batch[0], n, from, metadata, e)
		return 1, nil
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
		controls: [RECEIVE_BATCH][8]u64

		for i in 0 ..< count {
			vectors[i][0] = { base = raw_data(batch[i].bytes), len = len(batch[i].bytes) }
			headers[i].hdr = {
				name    = &names[i],
				namelen = size_of(names[i]),
				iov     = vectors[i][:],
				control = (cast([^]u8)(&controls[i]))[:size_of(controls[i])],
			}
		}

		// The fork's linux.recvmmsg leaves out the timeout argument, so the
		// kernel would read a stray register as a pointer: the system call is
		// made here with no timeout.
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
			metadata := receive_ecn_parse(message.control, .CTRUNC in message.flags)
			error := net.UDP_Recv_Error.Excess_Truncated if .TRUNC in message.flags else nil
			n := min(int(headers[i].len), len(batch[i].bytes))
			receive_batch_put(&batch[i], n, receive_endpoint(names[i]), metadata, error)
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

	// The ECN codepoint of a datagram's control messages: IP_TOS (one byte)
	// for IPv4, IPV6_TCLASS (an int) for IPv6, each with a 16-byte header.
	receive_ecn_parse :: proc(control: []u8, truncated: bool) -> net.UDP_Metadata {
		HEAD :: 16
		result := net.UDP_Metadata {
			control_truncated = truncated,
		}

		if truncated {
			return result
		}

		at := 0

		for len(control) - at >= HEAD {
			length := int((^uint)(&control[at])^)
			level := (^i32)(&control[at + 8])^
			kind := (^i32)(&control[at + 12])^

			if length < HEAD || length > len(control) - at {
				return {}
			}

			value := -1

			if level == 0 && kind == 1 && length > HEAD {
				value = int(control[at + HEAD])
			} else if level == 41 && kind == 67 && length >= HEAD + 4 {
				value = int((^i32)(&control[at + HEAD])^)
			}

			if value >= 0 {
				if result.ecn_valid || value > 255 {
					return {}
				}

				result.ecn = net.ECN_Codepoint(value & 3)
				result.ecn_valid = true
			}

			at += (length + 7) &~ 7
		}

		return result
	}
}

// The receive buffer the system gives socket, as the request size the
// kernel's accounting corresponds to: Linux doubles a request for its
// bookkeeping (socket(7)) and reports the doubled value, so it is halved;
// other systems report what they grant. Linux reports net.core.rmem_default
// itself for a socket that asked for nothing, so there it is half that.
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
