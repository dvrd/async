package tls

import "core:net"
import "core:sys/posix"
import "core:time"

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

Tcp_Recv_Step :: enum {
	Return,
	Retry,
	Wait_Without_Timeout,
	Deadline_Passed,
}

tcp_transport_recv_step :: proc(
	recv_error: net.TCP_Recv_Error,
	count: int,
	deadline,
	now: time.Time,
) -> Tcp_Recv_Step {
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

			remaining = max(remaining, time.Millisecond)
			if option_error := net.set_option(tcp.socket, .Receive_Timeout, remaining);
			   option_error != nil {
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

tcp_transport_wait :: proc(
	socket: net.TCP_Socket,
	timeout: time.Duration,
) -> (ready: bool, err: net.Network_Error) {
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

tcp_transport_set_read_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
	tcp := cast(^net.TCP_Connection)data
	tcp_transport_deadline_check(tcp, deadline) or_return
	tcp_transport_apply(tcp, .Receive_Timeout, deadline)
	tcp.read_deadline = deadline

	return nil
}

tcp_transport_set_write_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
	tcp := cast(^net.TCP_Connection)data
	tcp_transport_deadline_check(tcp, deadline) or_return
	tcp_transport_apply(tcp, .Send_Timeout, deadline)
	tcp.write_deadline = deadline

	return nil
}

tcp_transport_apply :: proc(
	tcp: ^net.TCP_Connection,
	option: net.Socket_Option,
	deadline: time.Time,
) {
	when net.TCP_DEADLINES_SUPPORTED {
		timeout: time.Duration
		if deadline != (time.Time{}) {
			timeout = max(time.diff(time.now(), deadline), time.Millisecond)
		}

		_ = net.set_option(tcp.socket, option, timeout)
	}
}

tcp_transport_deadline_check :: proc(
	tcp: ^net.TCP_Connection,
	deadline: time.Time,
) -> net.Network_Error {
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
