package async

import "core:net"
import "core:testing"
import "core:time"

// The facade's declarations keep the shapes plans 021-024 build on. The
// procedures are not called until they are implemented.
@(test)
transport_declares_the_stream_interface :: proc(t: ^testing.T) {
	testing.expect(t, ALPN_HTTP1 == "http/1.1")
	testing.expect(t, ALPN_H2 == "h2")
	testing.expect(t, STREAM_DEFAULT_STAGING == 16 * 1024)

	s: Stream
	testing.expect(t, s.kind == .TCP && s.protocol == "")

	drive: proc(_: ^Stream) -> Error = stream_drive
	read: proc(_: ^Stream, _: []u8, _: Deadline) -> (int, Error) = stream_read
	write: proc(_: ^Stream, _: []u8, _: Deadline) -> (int, Error) = stream_write
	wait: proc(_: ^Stream, _, _: bool, _: Deadline) -> Error = stream_wait
	close: proc(_: ^Stream, _: Deadline) -> Error = stream_close
	abort: proc(_: ^Stream) = stream_abort
	quiescent: proc(_: ^Stream) -> bool = stream_quiescent
	destroy: proc(_: ^Stream) = stream_destroy
	connection: proc(_: ^Stream) -> (net.Async_Connection, Error) = stream_connection
	peer: proc(_: ^Stream) -> Peer_Identity = stream_peer
	tls_error: proc(_: ^Stream) -> TLS_Error = stream_tls_error
	testing.expect(t, drive != nil && read != nil && write != nil && wait != nil && close != nil)
	testing.expect(t, abort != nil && quiescent != nil && destroy != nil && connection != nil)
	testing.expect(t, peer != nil && tls_error != nil)

	to_tick: proc(_: ^Runtime, _: Deadline) -> time.Tick = deadline_to_tick
	to_time: proc(_: ^Runtime, _: Deadline) -> time.Time = deadline_to_time
	from_tick: proc(_: ^Runtime, _: time.Tick) -> Deadline = deadline_from_tick
	from_time: proc(_: ^Runtime, _: time.Time) -> Deadline = deadline_from_time
	expired: proc(_: ^Runtime, _: Deadline) -> bool = deadline_expired
	from_net: proc(_: net.Network_Error) -> Error = error_from_net
	from_tls: proc(_: TLS_Error) -> Error = error_from_tls
	testing.expect(t, to_tick != nil && to_time != nil && from_tick != nil && from_time != nil)
	testing.expect(t, expired != nil && from_net != nil && from_tls != nil)
}
