package http3

import "base:runtime"
import "core:mem"
import "core:net"
@(require) import "core:sync"
@(require) import "core:sys/posix"
import "shared:async/quic"

UDP_BATCH_BYTES :: 65000
UDP_BATCH_SEGMENTS :: 32

#assert(UDP_BATCH_BYTES <= quic.CONNECTION_MAX_DATAGRAM)

Datagram_Batch :: struct {
	bytes:     [2 * quic.CONNECTION_MAX_DATAGRAM]u8,
	sizes:     [UDP_BATCH_SEGMENTS]int,
	elicits:   [UDP_BATCH_SEGMENTS]bool,
	count:     int,
	used:      int,
	peer:      net.Endpoint,
	ecn:       net.ECN_Codepoint,
	eliciting: bool,
}

@(thread_local)
udp_batch: ^Datagram_Batch

@(init)
udp_batch_init :: proc "contextless" () {
	runtime.add_thread_local_cleaner(udp_batch_release)
}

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

udp_segmentation_refused: bool

batch_slot :: proc(b: ^Datagram_Batch) -> []u8 {
	return b.bytes[b.used:][:quic.CONNECTION_MAX_DATAGRAM]
}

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
			switch batch_send_segmented(socket, b, pending.local) {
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

		if pending.n > 0 {
			break
		}
	}

	return true
}

Segmented_Result :: enum {
	Sent,
	Would_Block,
	Refused,
	Too_Large,
	Invalid,
	Failed,
}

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

	batch_send_segmented :: proc(
		socket: net.UDP_Socket,
		b: ^Datagram_Batch,
		local: net.Address,
	) -> Segmented_Result {
		address, length := batch_sockaddr(b.peer)
		iov := posix.iovec {
			iov_base = raw_data(b.bytes[:]),
			iov_len  = uint(b.used),
		}

		control: [quic.CONTROL_RECEIVE_WORDS]u64
		control_bytes := (cast([^]u8)(&control))[:size_of(control)]
		segment := u16(b.sizes[0])
		used := quic.control_put(
			control_bytes,
			0,
			SOL_UDP,
			UDP_SEGMENT,
			(cast([^]u8)(&segment))[:size_of(segment)],
		)

		if b.ecn != .Not_ECT {
			used += quic.control_put_ecn(control_bytes, used, b.peer, b.ecn)
		}

		if local != nil {
			used += quic.control_put_source(control_bytes, used, local, b.peer)
		}

		message := posix.msghdr {
			msg_name       = &address,
			msg_namelen    = length,
			msg_iov        = &iov,
			msg_iovlen     = 1,
			msg_control    = &control,
			msg_controllen = uint(used),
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
