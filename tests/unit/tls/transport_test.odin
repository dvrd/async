package tls

import "core:net"
import "core:testing"
import "core:time"

// What tcp_transport does without a socket: these paths decide before any
// system call. tests/integration/tls/internal/transport_test.odin drives it
// over loopback TCP.

@(test)
tcp_transport_of_nil_is_the_zero_connection :: proc(t: ^testing.T) {
	testing.expect_value(t, tcp_transport(nil), net.Connection{})
}

// Its own read and deadlines over the connection it was given, the fork's
// write and close.
@(test)
tcp_transport_wires_its_read_and_deadlines_over_the_forks_adapter :: proc(t: ^testing.T) {
	tcp: net.TCP_Connection
	transport := tcp_transport(&tcp)
	fork := net.tcp_connection(&tcp)
	testing.expect(t, transport.data == &tcp)
	testing.expect(t, transport.read == tcp_transport_read)
	testing.expect(t, transport.set_read_deadline == tcp_transport_set_read_deadline)
	testing.expect(t, transport.set_write_deadline == tcp_transport_set_write_deadline)
	testing.expect(t, transport.write == fork.write)
	testing.expect(t, transport.close == fork.close)
}

@(test)
tcp_transport_read_without_a_socket_call :: proc(t: ^testing.T) {
	tcp: net.TCP_Connection
	transport := tcp_transport(&tcp)
	storage: [8]u8

	// An empty read asks nothing of the socket.
	n, err := transport.read(transport.data, storage[:0])
	testing.expect_value(t, n, 0)
	testing.expect_value(t, err, nil)

	// A deadline already past times out before recv.
	tcp.read_deadline = time.time_add(time.now(), -time.Second)
	n, err = transport.read(transport.data, storage[:])
	testing.expect_value(t, n, 0)
	testing.expect_value(t, err, net.Network_Error(net.TCP_Recv_Error.Timeout))

	tcp.closed = true
	n, err = transport.read(transport.data, storage[:])
	testing.expect_value(t, n, 0)
	testing.expect_value(t, err, net.Network_Error(net.Connection_Error.Closed))
}

// The receive timeout a deadline puts on the socket expires as EAGAIN
// (.Would_Block), which the read loop handles: retried while the deadline is
// ahead, Timeout once it passed, and with no deadline set a stale timeout is
// cleared and waited out. ETIMEDOUT (.Timeout) is the kernel giving up the
// connection and is returned as it came, deadline or not; so is every other
// failure, and a read that returned bytes.
@(test)
tcp_transport_recv_step_retries_only_the_receive_timeout :: proc(t: ^testing.T) {
	now := time.now()
	none := time.Time{}
	ahead := time.time_add(now, time.Second)
	passed := time.time_add(now, -time.Second)
	testing.expect_value(t, tcp_transport_recv_step(.Would_Block, 0, none, now), Tcp_Recv_Step.Wait_Without_Timeout)
	testing.expect_value(t, tcp_transport_recv_step(.Would_Block, 0, ahead, now), Tcp_Recv_Step.Retry)
	testing.expect_value(t, tcp_transport_recv_step(.Would_Block, 0, passed, now), Tcp_Recv_Step.Deadline_Passed)
	testing.expect_value(t, tcp_transport_recv_step(.Interrupted, 0, none, now), Tcp_Recv_Step.Retry)
	testing.expect_value(t, tcp_transport_recv_step(.Interrupted, 0, ahead, now), Tcp_Recv_Step.Retry)
	testing.expect_value(t, tcp_transport_recv_step(.Timeout, 0, none, now), Tcp_Recv_Step.Return)
	testing.expect_value(t, tcp_transport_recv_step(.Timeout, 0, ahead, now), Tcp_Recv_Step.Return)
	testing.expect_value(t, tcp_transport_recv_step(.Timeout, 0, passed, now), Tcp_Recv_Step.Return)
	testing.expect_value(t, tcp_transport_recv_step(.Connection_Closed, 0, ahead, now), Tcp_Recv_Step.Return)
	testing.expect_value(t, tcp_transport_recv_step(.None, 4, ahead, now), Tcp_Recv_Step.Return)
	testing.expect_value(t, tcp_transport_recv_step(.None, 0, none, now), Tcp_Recv_Step.Return)
}

// A closed connection keeps the deadlines it had; no connection has none to set.
@(test)
tcp_transport_deadlines_refuse_a_closed_or_missing_connection :: proc(t: ^testing.T) {
	tcp := net.TCP_Connection{closed = true}
	transport := tcp_transport(&tcp)
	deadline := time.time_add(time.now(), time.Minute)

	testing.expect_value(t, transport.set_read_deadline(transport.data, deadline), net.Network_Error(net.Connection_Error.Closed))
	testing.expect_value(t, transport.set_write_deadline(transport.data, deadline), net.Network_Error(net.Connection_Error.Closed))
	testing.expect_value(t, tcp.read_deadline, time.Time{})
	testing.expect_value(t, tcp.write_deadline, time.Time{})

	testing.expect_value(t, tcp_transport_deadline_check(nil, deadline), net.Network_Error(net.Connection_Error.Invalid_Connection))
	testing.expect_value(t, tcp_transport_deadline_check(nil, {}), net.Network_Error(net.Connection_Error.Invalid_Connection))
	tcp.closed = false
	testing.expect_value(t, tcp_transport_deadline_check(&tcp, {}), nil)
	when net.TCP_DEADLINES_SUPPORTED {
		testing.expect_value(t, tcp_transport_deadline_check(&tcp, deadline), nil)
	} else {
		testing.expect_value(t, tcp_transport_deadline_check(&tcp, deadline), net.Network_Error(net.Connection_Error.Deadline_Unsupported))
	}
}

// poll ignores a negative descriptor: the wait runs out its bound and
// reports nothing ready.
@(test)
tcp_transport_wait_honours_its_bound :: proc(t: ^testing.T) {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		started := time.tick_now()
		ready, err := tcp_transport_wait(net.TCP_Socket(-1), 5 * time.Millisecond)
		testing.expect_value(t, err, nil)
		testing.expect(t, !ready)
		testing.expect(t, time.tick_since(started) >= 4 * time.Millisecond)
	}
}
