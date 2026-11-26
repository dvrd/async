package async

// The transport facade: a duplex byte stream, plain TCP or TLS, that a task
// reads, writes and waits on, whatever began it (dial.odin, accept.odin).
//
// Lifetime, for every Stream:
//
// - The task passed to a begin call (dial_begin, accept_tcp, accept_tls_begin)
//   is the task running that call. A TLS Stream, and a TCP Stream once
//   stream_connection has bound it, also needs that task's on_cancel set.
// - Call stream_drive once at the start of every resume, before any other
//   stream_ call, and from the task's on_cancel.
// - Never copy or move a Stream after its begin call: the bridge, the TLS
//   connection and the DNS query inside it hold its address.
// - stream_close or stream_abort starts teardown. Keep driving and waiting until
//   stream_quiescent reports true; only then call stream_destroy, free the
//   Stream or let the task retire.

import "core:mem"
import "core:net"
import "core:time"
import bridge "connection"
import tls_api "tls"

// ALPN protocol names the HTTP facades offer and match.
ALPN_HTTP1 :: "http/1.1"
ALPN_H2 :: "h2"

// The largest ALPN protocol name, as RFC 7301 bounds it.
@(private)
ALPN_MAX :: 255

// Bytes of TLS plaintext a Stream stages when Stream_Config.staging_bytes is zero.
STREAM_DEFAULT_STAGING :: 16 * mem.Kilobyte

Stream_Kind :: enum {
	TCP,
	TLS_Client,
	TLS_Server,
}

// Settings every begin call takes.
Stream_Config :: struct {
	// Allocates the Stream's TLS state, staging buffer and DNS workspace. It
	// may be used from any worker. Zero uses context.allocator at the begin call.
	allocator:     mem.Allocator,
	// TLS plaintext staging buffer: a pending TLS read keeps its buffer until
	// its callback, so a Stream reads into its own and copies out. Zero uses
	// STREAM_DEFAULT_STAGING. Ignored for TCP.
	staging_bytes: int,
	// A cap on the whole life of the bridge, as connection.init_executor takes
	// it. Zero for none.
	lifetime:      Deadline,
}

// A duplex byte stream, plain or TLS. Never copy or move it after a begin call
// until stream_quiescent reports true after stream_abort or stream_close; then
// stream_destroy releases what it owns.
Stream :: struct {
	kind:       Stream_Kind,
	// The negotiated ALPN protocol, "" when none was. Set once the handshake
	// completes; it borrows the Stream's own storage until stream_destroy.
	protocol:   string,
	_self:      ^Stream,
	_runtime:   ^Runtime,
	_task:      ^Task,
	_socket:    Socket,
	_phase:     Stream_Phase,
	_allocator: mem.Allocator,
	_config:    Stream_Config,
	// TLS kinds always; TCP once stream_connection bound it.
	_bridge:    ^Stream_Bridge,
	_tls:       ^Stream_TLS,
	// Dial only, until connected.
	_dial:      ^Stream_Dial,
	_error:     Error,
	_tls_error: TLS_Error,
	_protocol:  [ALPN_MAX]u8,
}

@(private)
Stream_Phase :: enum u8 {
	Empty,
	Resolving,
	Connecting,
	Handshaking,
	Open,
	Closing,
	Closed,
	Failed,
}

// The connection bridge a Stream drives: net.Async_Connection over the
// runtime's socket, for the TLS engines and for stream_connection.
@(private)
Stream_Bridge :: struct {
	executor:  bridge.Executor,
	transport: bridge.Transport,
}

// The TLS engine of a TLS Stream and the operations the Stream submits to it.
@(private)
Stream_TLS :: struct {
	client:           ^tls_api.Async_Conn,
	server:           ^tls_api.Server_Async_Conn,
	client_handshake: tls_api.Async_Handshake_Operation,
	server_handshake: tls_api.Server_Async_Handshake_Operation,
	read, write:      net.Async_Operation,
	close:            net.Async_Operation,
	// Owned staging buffer for plaintext; [staged_at, staged_end) is unread.
	staging:          []u8,
	staged_at:        int,
	staged_end:       int,
	read_pending:     bool,
	write_pending:    bool,
	close_pending:    bool,
	close_done:       bool,
	handshake_done:   bool,
	alpn:             [2]string,
}

// Drives the Stream's bridge: runs the TLS callbacks that completed since the
// last resume. Call it once at the start of every resume, before any other
// stream_ call, and from the task's on_cancel. A TCP Stream that was never
// bound by stream_connection has nothing to drive and returns no error.
//
// An error other than .None is terminal for the Stream: begin teardown with
// stream_abort and keep driving until stream_quiescent.
stream_drive :: proc(s: ^Stream) -> Error {
	unimplemented()
}

// Reads at most len(buffer) bytes. .Pending means nothing is available yet:
// call stream_wait and return .Waiting from the resume. .Peer_Closed means
// the peer finished sending (for TLS, close_notify). A zero deadline is none.
// The buffer is borrowed only during the call.
//
// After stream_connection the byte stream belongs to the returned connection
// and this returns .Invalid_Config.
stream_read :: proc(s: ^Stream, buffer: []u8, deadline: Deadline) -> (int, Error) {
	unimplemented()
}

// Writes a prefix of data and returns its length. .Pending means no byte could
// be accepted yet: call stream_wait. For TLS the bytes are copied, so data is
// borrowed only during the call. A zero deadline is none.
//
// After stream_connection this returns .Invalid_Config, as stream_read does.
stream_write :: proc(s: ^Stream, data: []u8, deadline: Deadline) -> (int, Error) {
	unimplemented()
}

// Arms one combined wait for the next resume: readable, writable, or both, and
// the deadline. On TCP this is wait_stream; on TLS it waits for the bridge's
// pending socket operations and the TLS operations the Stream has submitted.
//
// .None means progress is possible now: retry, or return .Yield. .Pending
// means the wait is armed: return .Waiting. Any other error is the Stream's
// failure. During handshake and teardown pass read = write = false: the Stream
// waits for what it needs itself.
stream_wait :: proc(s: ^Stream, read, write: bool, deadline: Deadline) -> Error {
	unimplemented()
}

// Closes gracefully: TLS close_notify, then the socket. .Pending until the
// close completed; keep driving and waiting. Not the runtime's close_stream,
// which closes a bare Socket at once: this one closes the TLS session first and
// leaves the Stream to stream_quiescent and stream_destroy.
stream_close :: proc(s: ^Stream, deadline: Deadline) -> Error {
	unimplemented()
}

// Starts teardown without close_notify: pending operations end with
// .Cancelled and the socket is closed. Keep driving until stream_quiescent.
// Call it from on_cancel, or after a terminal error.
stream_abort :: proc(s: ^Stream) {
	unimplemented()
}

// True once teardown completed and no callback into the Stream remains: the
// task may retire and the Stream may be destroyed. Also true for a Stream whose
// begin call failed or that was never begun.
stream_quiescent :: proc(s: ^Stream) -> bool {
	unimplemented()
}

// Releases what the Stream owns (TLS state, staging buffer, DNS workspace) and
// zeroes it. Call it once stream_quiescent is true, or from the task's on_done:
// there, a Stream whose bridge failed (connection.fault) is abandoned (the TLS
// keys erased without a close), as connection.fault requires.
stream_destroy :: proc(s: ^Stream) {
	unimplemented()
}

// The byte stream as core:net's async connection, for code written against
// it (a TLS engine, a protocol library). For TLS it is the plaintext stream,
// available once the handshake completed.
//
// The first call on a TCP Stream binds a connection bridge to it, which needs
// the task's on_cancel set; a TCP Stream that never calls this never pays for a
// bridge. From then on all I/O goes through the returned connection, and
// stream_read and stream_write refuse; stream_drive, stream_wait, stream_close,
// stream_abort and stream_quiescent stay the Stream's.
stream_connection :: proc(s: ^Stream) -> (net.Async_Connection, Error) {
	unimplemented()
}

// The authenticated client certificate a TLS server Stream received, or the
// zero value: for TCP, for a TLS client, and before the handshake completed.
stream_peer :: proc(s: ^Stream) -> Peer_Identity {
	unimplemented()
}

// The TLS failure behind the Stream's last error (an alert, a certificate
// rejection), or nil. Error.network_cause carries only the transport's part.
stream_tls_error :: proc(s: ^Stream) -> TLS_Error {
	unimplemented()
}

// A runtime deadline as the monotonic tick that core:net's async operations
// take. Zero stays zero (none). A deadline of another runtime's epoch converts
// as already expired.
deadline_to_tick :: proc(r: ^Runtime, d: Deadline) -> time.Tick {
	unimplemented()
}

// A runtime deadline as wall time, for calls that take one, such as the TLS
// handshakes. Zero stays zero (none); another runtime's epoch converts as
// already expired.
deadline_to_time :: proc(r: ^Runtime, d: Deadline) -> time.Time {
	unimplemented()
}

// A monotonic tick as a deadline of r. A zero tick is no deadline.
deadline_from_tick :: proc(r: ^Runtime, t: time.Tick) -> Deadline {
	unimplemented()
}

// A wall time as a deadline of r, measured from now. A zero time is no
// deadline; a time in the past is a deadline that has already expired.
deadline_from_time :: proc(r: ^Runtime, t: time.Time) -> Deadline {
	unimplemented()
}

// True when d has passed on r's clock. A zero deadline never expires; a
// deadline of another runtime's epoch has.
deadline_expired :: proc(r: ^Runtime, d: Deadline) -> bool {
	unimplemented()
}

// A core:net error as the runtime's Error: timeouts as .Timeout, cancellation
// as .Cancelled, a peer's close as .Peer_Closed, a local close as .Closed, and
// everything else as .Network_Error with network_cause set. nil is no error.
error_from_net :: proc(e: net.Network_Error) -> Error {
	unimplemented()
}

// A TLS error as the runtime's Error: its transport cause through
// error_from_net, and a protocol or local TLS failure as .Network_Error with
// network_cause Connection_Error.Protocol_Failed. nil is no error.
error_from_tls :: proc(e: TLS_Error) -> Error {
	unimplemented()
}
