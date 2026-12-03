package tls

// The blocking client's TCP transport: the fork's adapter (net.tcp_connection)
// over the same net.TCP_Connection, with its own read and deadlines.
//
// The fork's read sets SO_RCVTIMEO before every recv and returns at once when
// that fails. On Darwin a socket that received an RST refuses the option
// (EINVAL) while octets that arrived before the reset are still unread in its
// receive buffer, so a read with a deadline never saw them: the response a
// server wrote just before it reset the connection was lost. Here a failed
// timeout update is no reason to fail: the read waits for the socket with
// poll for what remains of the deadline instead, then tries recv and reports
// what recv says (the octets, then the reset).
//
// Setting a deadline applies its timeout to the socket at once, as the fork's
// setters do, and clearing one clears it (SO_RCVTIMEO/SO_SNDTIMEO 0), so a
// read or write with no deadline waits without a bound, as it did with the
// fork's adapter; a reset socket that refuses the option still takes the
// deadline (its recv and send no longer block anyway). A read with no deadline
// that still meets a timeout left on the socket clears it again and waits
// with poll, without a bound, rather than report Would_Block. As with the
// fork's adapter, callers serialize a Conn's calls (see engine_set_read_deadline).

import "core:net"
import "core:sys/posix"
import "core:time"

// A Connection over tcp, which must stay at a stable address while it is used
// (as for net.tcp_connection). Writes and close are the fork's.
tcp_transport :: proc(tcp: ^net.TCP_Connection) -> net.Connection {
	if tcp == nil {
		return {}
	}

	fork := net.tcp_connection(tcp)

	return {
		data = tcp,
		read = tcp_transport_read,
		write = fork.write,
		close = fork.close,
		set_read_deadline = tcp_transport_set_read_deadline,
		set_write_deadline = tcp_transport_set_write_deadline,
	}
}

// What a recv's result means for the read loop.
@(private)
Tcp_Recv_Step :: enum {
	// Return count and the error as recv reported them (nil included).
	Return,
	// Recv again: a signal, or the receive timeout of a deadline still ahead.
	Retry,
	// The receive timeout of an earlier deadline fired with none set now:
	// clear it, wait for the socket and recv again.
	Wait_Without_Timeout,
	// The receive timeout fired and the deadline has passed.
	Deadline_Passed,
}

// The receive timeout (SO_RCVTIMEO) expires as EAGAIN, .Would_Block, which
// is the deadline's and is handled here; .Timeout is ETIMEDOUT, the kernel
// giving the connection up, and is returned as received.
@(private)
tcp_transport_recv_step :: proc(recv_error: net.TCP_Recv_Error, count: int, deadline, now: time.Time) -> Tcp_Recv_Step {
	if recv_error == .Interrupted && count == 0 {
		return .Retry
	}

	if recv_error != .Would_Block {
		return .Return
	}

	if deadline == (time.Time{}) {
		return .Wait_Without_Timeout if count == 0 else .Return
	}

	if time.diff(now, deadline) > 0 {
		return .Retry
	}

	return .Deadline_Passed
}

@(private)
tcp_transport_read :: proc(data: rawptr, dst: []u8) -> (n: int, err: net.Network_Error) {
	tcp := cast(^net.TCP_Connection)data

	if tcp.closed {
		return 0, net.Connection_Error.Closed
	}

	if len(dst) == 0 {
		return 0, nil
	}

	for {
		if tcp.read_deadline != (time.Time{}) {
			remaining := time.diff(time.now(), tcp.read_deadline)

			if remaining <= 0 {
				return 0, net.TCP_Recv_Error.Timeout
			}

			// Never a sub-millisecond positive timeout the OS could take for
			// none at all (an unbounded wait).
			remaining = max(remaining, time.Millisecond)
			if option_error := net.set_option(tcp.socket, .Receive_Timeout, remaining); option_error != nil {
				ready, wait_error := tcp_transport_wait(tcp.socket, remaining)

				if wait_error != nil {
					return 0, option_error
				}

				if !ready {
					continue
				}
			}
		}

		count, recv_error := net.recv_tcp(tcp.socket, dst)

		switch tcp_transport_recv_step(recv_error, count, tcp.read_deadline, time.now()) {
		case .Retry:
			continue
		case .Wait_Without_Timeout:
			// A timeout of an earlier deadline the socket would not let go
			// of: no deadline means no bound.
			_ = net.set_option(tcp.socket, .Receive_Timeout, time.Duration(0))
			if _, wait_error := tcp_transport_wait(tcp.socket, 0); wait_error != nil {
				return 0, recv_error
			}

			continue
		case .Deadline_Passed:
			return count, net.TCP_Recv_Error.Timeout
		case .Return:
		}

		if recv_error != nil {
			return count, recv_error
		}

		if count == 0 {
			return 0, net.Connection_Error.Peer_Closed
		}

		return count, nil
	}
}

// Whether the socket became readable (or failed, or hung up: recv then says
// which) within timeout, or with no bound when it is zero; an error when it
// cannot be waited for at all.
@(private)
tcp_transport_wait :: proc(socket: net.TCP_Socket, timeout: time.Duration) -> (ready: bool, err: net.Network_Error) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		bound := i32(-1)

		if timeout > 0 {
			milliseconds := max(i64(1), i64((timeout + time.Millisecond - 1) / time.Millisecond))
			bound = i32(min(milliseconds, i64(max(i32))))
		}

		descriptor := posix.pollfd {
			fd     = posix.FD(socket),
			events = { .IN },
		}

		result := posix.poll(&descriptor, 1, bound)

		if result < 0 {
			if posix.errno() == .EINTR {
				return false, nil
			}

			return false, net.TCP_Recv_Error.Unknown
		}

		return result > 0, nil
	} else {
		return false, net.Connection_Error.Deadline_Unsupported
	}
}

@(private)
tcp_transport_set_read_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
	tcp := cast(^net.TCP_Connection)data
	tcp_transport_deadline_check(tcp, deadline) or_return
	tcp_transport_apply(tcp, .Receive_Timeout, deadline)
	tcp.read_deadline = deadline

	return nil
}

@(private)
tcp_transport_set_write_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
	tcp := cast(^net.TCP_Connection)data
	tcp_transport_deadline_check(tcp, deadline) or_return
	tcp_transport_apply(tcp, .Send_Timeout, deadline)
	tcp.write_deadline = deadline

	return nil
}

// The timeout deadline calls for, on the socket now: none for the zero
// deadline, what remains (at least 1 ms) otherwise. A socket that refuses it
// (EINVAL once reset, on Darwin) keeps the deadline all the same.
@(private)
tcp_transport_apply :: proc(tcp: ^net.TCP_Connection, option: net.Socket_Option, deadline: time.Time) {
	when net.TCP_DEADLINES_SUPPORTED {
		timeout: time.Duration
		if deadline != (time.Time{}) {
			timeout = max(time.diff(time.now(), deadline), time.Millisecond)
		}

		_ = net.set_option(tcp.socket, option, timeout)
	}
}

@(private)
tcp_transport_deadline_check :: proc(tcp: ^net.TCP_Connection, deadline: time.Time) -> net.Network_Error {
	if tcp == nil {
		return net.Connection_Error.Invalid_Connection
	}

	if tcp.closed {
		return net.Connection_Error.Closed
	}

	if !net.TCP_DEADLINES_SUPPORTED && deadline != (time.Time{}) {
		return net.Connection_Error.Deadline_Unsupported
	}

	return nil
}
