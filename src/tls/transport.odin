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
// what recv says (the octets, then the reset). Setting a deadline only records
// it, since every read and write applies it again before its syscall.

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
		if recv_error == .Interrupted && count == 0 {
			continue
		}
		if recv_error == .Timeout || recv_error == .Would_Block && tcp.read_deadline != (time.Time{}) {
			if recv_error == .Would_Block && time.diff(time.now(), tcp.read_deadline) > 0 {
				continue
			}
			return count, net.TCP_Recv_Error.Timeout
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
// which) within timeout; an error when it cannot be waited for at all.
@(private)
tcp_transport_wait :: proc(socket: net.TCP_Socket, timeout: time.Duration) -> (ready: bool, err: net.Network_Error) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		milliseconds := max(i64(1), i64((timeout + time.Millisecond - 1) / time.Millisecond))
		descriptor := posix.pollfd {
			fd     = posix.FD(socket),
			events = {.IN},
		}
		result := posix.poll(&descriptor, 1, i32(min(milliseconds, i64(max(i32)))))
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
	tcp.read_deadline = deadline

	return nil
}

@(private)
tcp_transport_set_write_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
	tcp := cast(^net.TCP_Connection)data
	tcp_transport_deadline_check(tcp, deadline) or_return
	tcp.write_deadline = deadline

	return nil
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
