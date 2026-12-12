package http3

import "base:runtime"
import "core:mem"
import "core:net"
@(require) import "core:sync"
@(require) import "core:sys/posix"
import "shared:async/quic"

// The datagrams one pass of a connection sends, gathered so that they leave
// in one system call: on Linux one sendmsg with UDP generic segmentation
// offload (UDP_SEGMENT), which splits the buffer into datagrams of the first
// one's size, the last one possibly shorter. A datagram of another size,
// peer or ECN mark starts a new batch. Elsewhere, or where the kernel
// refuses segmentation, each datagram is sent by itself. Segments larger than
// the path carries are lost, and the connection falls back to the floor
// (quic.pmtu_too_large). A batch the socket
// has no room for keeps its first datagram in the connection's pending
// output; the rest are lost, as the kernel would drop them, and recovery
// sends their frames again.
UDP_BATCH_BYTES :: 65000
UDP_BATCH_SEGMENTS :: 32

// A datagram larger than the bound takes an empty batch alone, so used never
// passes the largest datagram.
#assert(UDP_BATCH_BYTES <= quic.CONNECTION_MAX_DATAGRAM)

Datagram_Batch :: struct {
	// Room for one datagram past the most used holds: the pump writes the
	// next one at used before the batch knows whether it joins.
	bytes:     [2 * quic.CONNECTION_MAX_DATAGRAM]u8,
	sizes:     [UDP_BATCH_SEGMENTS]int,
	// Whether each datagram is ack-eliciting; a path MTU probe never joins.
	elicits:   [UDP_BATCH_SEGMENTS]bool,
	count:     int,
	used:      int,
	peer:      net.Endpoint,
	ecn:       net.ECN_Codepoint,
	eliciting: bool,
}

// One per thread: a pass fills and sends it before it returns. Taken from the
// heap the first time a thread sends a pass (udp_batch_take), not static
// thread-local storage, which glibc carves out of every thread's stack; a
// thread of core:thread frees it when it ends (udp_batch_release).
@(thread_local)
udp_batch: ^Datagram_Batch

@(init)
udp_batch_init :: proc "contextless" () {
	runtime.add_thread_local_cleaner(udp_batch_release)
}

// The thread's batch, empty. Nil when the heap cannot give one.
udp_batch_take :: proc() -> ^Datagram_Batch {
	if udp_batch == nil {
		memory, failed := mem.alloc_bytes_non_zeroed(
			size_of(Datagram_Batch),
			align_of(Datagram_Batch),
			runtime.heap_allocator(),
		)

		if failed != nil {
			return nil
		}

		udp_batch = cast(^Datagram_Batch)raw_data(memory)
		udp_batch.count = 0
		udp_batch.used = 0
		udp_batch.eliciting = false
	}

	assert(udp_batch.count == 0)

	return udp_batch
}

udp_batch_release :: proc() {
	free(udp_batch, runtime.heap_allocator())
	udp_batch = nil
}

// Set once a kernel refused UDP_SEGMENT: every batch then goes out a
// datagram at a time.
udp_segmentation_refused: bool

// Where the pump writes the next datagram.
batch_slot :: proc(b: ^Datagram_Batch) -> []u8 {
	return b.bytes[b.used:][:quic.CONNECTION_MAX_DATAGRAM]
}

// Whether a datagram of n bytes for peer, marked ecn, can join the batch:
// one segment size, only the last segment shorter, within the bounds.
batch_joins :: proc(
	b: ^Datagram_Batch,
	n: int,
	peer: net.Endpoint,
	ecn: net.ECN_Codepoint,
) -> bool {
	if b.count == 0 {
		return true
	}

	segment := b.sizes[0]

	return(
		b.count < UDP_BATCH_SEGMENTS &&
		b.used + n <= UDP_BATCH_BYTES &&
		peer == b.peer &&
		ecn == b.ecn &&
		n <= segment &&
		b.sizes[b.count - 1] == segment \
	)
}

// Adds the n-byte datagram the pump wrote at batch_slot.
batch_add :: proc(
	b: ^Datagram_Batch,
	n: int,
	peer: net.Endpoint,
	ecn: net.ECN_Codepoint,
	eliciting: bool,
) {
	assert(batch_joins(b, n, peer, ecn))
	assert(b.used + n <= quic.CONNECTION_MAX_DATAGRAM)
	b.sizes[b.count] = n
	b.elicits[b.count] = eliciting
	b.count += 1
	b.used += n
	b.peer = peer
	b.ecn = ecn
	b.eliciting = b.eliciting || eliciting
}

// Sends the batch and empties it. The datagram at batch_slot, written after
// it, moves to the front of the now empty batch. False when the socket
// failed.
batch_flush :: proc(
	socket: net.UDP_Socket,
	b: ^Datagram_Batch,
	pending: ^Pending_Datagram,
	transport: ^quic.Connection,
	next: int = 0,
) -> bool {
	ok := batch_send(socket, b, pending, transport)
	copy(b.bytes[:next], b.bytes[b.used:b.used + next])
	b.count = 0
	b.used = 0
	b.eliciting = false
	return ok
}

// Sends the batch, then the path MTU probe after it. When the socket left
// part of the batch pending (its buffer is full) the probe is not sent: it
// is dropped and not taken for lost (quic.pmtu_unsent). False when the
// socket failed.
batch_send_probe :: proc(
	socket: net.UDP_Socket,
	b: ^Datagram_Batch,
	pending: ^Pending_Datagram,
	transport: ^quic.Connection,
	probe: []u8,
	peer: net.Endpoint,
	ecn: net.ECN_Codepoint,
) -> bool {
	if !batch_flush(socket, b, pending, transport) {
		return false
	}

	if pending.n > 0 {
		quic.pmtu_unsent(transport)
		return true
	}

	return udp_submit(socket, pending, probe, peer, ecn, transport)
}

batch_send :: proc(
	socket: net.UDP_Socket,
	b: ^Datagram_Batch,
	pending: ^Pending_Datagram,
	transport: ^quic.Connection,
) -> bool {
	if b.count == 0 {
		return true
	}

	when ODIN_OS == .Linux {
		if b.count > 1 && !sync.atomic_load(&udp_segmentation_refused) {
			switch batch_send_segmented(socket, b) {
			case .Sent:
				quic.output_sent(transport, transport_now_us(), b.eliciting)
				return true
			case .Would_Block:
				return udp_submit_as(
					socket,
					pending,
					b.bytes[:b.sizes[0]],
					b.peer,
					b.ecn,
					transport,
					b.elicits[0],
					false,
				)
			case .Refused:
				sync.atomic_store(&udp_segmentation_refused, true)
			case .Too_Large:
				quic.pmtu_too_large(transport, b.sizes[0])
				return true
			case .Invalid:
				// Sent a datagram at a time below, a segment the path refuses
				// lowers max_datagram; if none is refused, the kernel refuses
				// segmentation itself.
				floor := transport.max_datagram
				ok := batch_send_each(socket, b, pending, transport)

				if ok && transport.max_datagram == floor {
					sync.atomic_store(&udp_segmentation_refused, true)
				}

				return ok
			case .Failed:
				return false
			}
		}
	}

	return batch_send_each(socket, b, pending, transport)
}

// Sends the batch a datagram at a time.
batch_send_each :: proc(
	socket: net.UDP_Socket,
	b: ^Datagram_Batch,
	pending: ^Pending_Datagram,
	transport: ^quic.Connection,
) -> bool {
	at := 0

	for i in 0 ..< b.count {
		size := b.sizes[i]

		datagram := b.bytes[at:at + size]

		eliciting := b.elicits[i]

		if !udp_submit_as(socket, pending, datagram, b.peer, b.ecn, transport, eliciting, false) {
			return false
		}

		at += size

		// The socket has no room: the rest are lost.
		if pending.n > 0 {
			break
		}
	}

	return true
}

Segmented_Result :: enum {
	Sent,
	// No room in the socket's buffer or the kernel's (EAGAIN, ENOBUFS,
	// ENOMEM): the first datagram is sent alone (udp_submit_as), and waits
	// in the pending output if that fails too.
	Would_Block,
	// The kernel does not segment UDP: send a datagram at a time.
	Refused,
	// The segments are larger than the path carries (EMSGSIZE).
	Too_Large,
	// EINVAL: a kernel without segmentation, or segments larger than the
	// path carries; sending a datagram at a time tells which.
	Invalid,
	Failed,
}

// What a failed segmented send means, from its errno and segment size:
// EINVAL at the floor, which every path carries, can only be the kernel
// refusing segmentation.
segmented_failure :: proc(errno: posix.Errno, segment: int) -> Segmented_Result {
	#partial switch errno {
	case .EAGAIN, .ENOBUFS, .ENOMEM:
		return .Would_Block
	case .EIO, .ENOPROTOOPT, .EOPNOTSUPP:
		return .Refused
	case .EINVAL:
		return .Invalid if segment > quic.K_MIN_INITIAL_DATAGRAM else .Refused
	case .EMSGSIZE:
		return .Too_Large
	}

	return .Failed
}

when ODIN_OS == .Linux {
	SOL_UDP :: 17
	UDP_SEGMENT :: 103
	IP_TOS :: 1
	IPV6_TCLASS :: 67

	// A control message of one int (or u16), Linux's layout: a 16-byte
	// header, the value, padded to eight bytes.
	Control_Int :: struct {
		length:      uint,
		level, kind: i32,
		value:       i32,
		_:           i32,
	}

	batch_send_segmented :: proc(socket: net.UDP_Socket, b: ^Datagram_Batch) -> Segmented_Result {
		address, length := batch_sockaddr(b.peer)
		iov := posix.iovec {
			iov_base = raw_data(b.bytes[:]),
			iov_len  = uint(b.used),
		}

		control: [2]Control_Int
		control[0] = {
			length = 18,
			level  = SOL_UDP,
			kind   = UDP_SEGMENT,
			value  = i32(b.sizes[0]),
		}

		controls := 1

		if b.ecn != .Not_ECT {
			level, kind := i32(posix.IPPROTO_IP), i32(IP_TOS)

			if ip, is6 := b.peer.address.(net.IP6_Address); is6 && !ip6_mapped(ip) {
				level, kind = i32(posix.IPPROTO_IPV6), i32(IPV6_TCLASS)
			}

			control[1] = {
				length = 20,
				level  = level,
				kind   = kind,
				value  = i32(b.ecn),
			}

			controls = 2
		}

		message := posix.msghdr {
			msg_name       = &address,
			msg_namelen    = length,
			msg_iov        = &iov,
			msg_iovlen     = 1,
			msg_control    = &control,
			msg_controllen = uint(controls * size_of(Control_Int)),
		}

		sent := posix.sendmsg(posix.FD(socket), &message, {})

		if int(sent) == b.used {
			return .Sent
		}

		if sent >= 0 {
			return .Failed
		}

		return segmented_failure(posix.errno(), b.sizes[0])
	}

	ip6_mapped :: proc(ip: net.IP6_Address) -> bool {
		return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0 && ip[5] == 0xffff
	}

	batch_sockaddr :: proc(peer: net.Endpoint) -> (posix.sockaddr_storage, posix.socklen_t) {
		storage: posix.sockaddr_storage

		switch ip in peer.address {
		case net.IP4_Address:
			address := (^posix.sockaddr_in)(&storage)
			address^ = {
				sin_family = .INET,
				sin_port   = posix.in_port_t(u16be(peer.port)),
				sin_addr   = transmute(posix.in_addr)ip,
			}

			return storage, size_of(posix.sockaddr_in)
		case net.IP6_Address:
			address := (^posix.sockaddr_in6)(&storage)
			address^ = {
				sin6_family = .INET6,
				sin6_port   = posix.in_port_t(u16be(peer.port)),
				sin6_addr   = transmute(posix.in6_addr)ip,
			}

			return storage, size_of(posix.sockaddr_in6)
		}

		return storage, 0
	}
}
