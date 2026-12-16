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

import "base:runtime"
import "core:crypto"
import "core:io"
import "core:mem"
import "core:net"
import "core:time"
import rt "runtime"
import tls_api "tls"

// ALPN protocol names the HTTP facades offer and match.
ALPN_HTTP1 :: "http/1.1"
ALPN_H2 :: "h2"

// The largest ALPN protocol name, as RFC 7301 bounds it.
ALPN_MAX :: 255

// Bytes of TLS plaintext a Stream stages when Stream_Config.staging_bytes is zero.
STREAM_DEFAULT_STAGING :: 16 * mem.Kilobyte

// The most plaintext one TLS write of a Stream takes: a batch of records,
// which a TLS server seals and sends as one write.
STREAM_TLS_WRITE_BYTES :: TLS_BATCH_RECORDS * TLS_MAX_PLAINTEXT

Stream_Kind :: enum {
	TCP,
	TLS_Client,
	TLS_Server,
}

// Settings every begin call takes.
Stream_Config :: struct {
	// Allocates the Stream's TLS state, staging buffer and DNS workspace. It
	// may be used from any worker. Zero is context.allocator at the begin call.
	allocator:     mem.Allocator,
	// TLS plaintext staging buffer: a pending TLS read keeps its buffer until
	// its callback, so a Stream reads into its own and copies out. Ignored for
	// TCP. Zero is STREAM_DEFAULT_STAGING.
	staging_bytes: int,
	// A cap on the whole life of the bridge, as connection.init_executor takes
	// it. Zero is none.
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
	// Bounds the handshake (and a dial's DNS and connect): stream_wait wakes the
	// task at it.
	_deadline:  Deadline,
	// What the last unbridged step asked of the task, for stream_wait.
	_resume:    Resume_Result,
	// A completion a write's flush saw (stream_tls_flush) that the caller has
	// not seen yet: stream_wait returns at once, with progress.
	_yield:     bool,
	// The Stream asked to run again: a step it cannot take yet (a budget it
	// cannot change while an operation is out, a dial's next step).
	// stream_wait returns at once, without progress, so the caller yields.
	_yield_requested: bool,
	// stream_connection handed the byte stream out.
	_handed:    bool,
	_protocol:  [ALPN_MAX]u8,
	// stream_teardown waits no longer than this for the Stream to settle.
	_teardown:  Deadline,
	// A closing TCP Stream that no bridge holds reads out the peer's input
	// before its socket closes (stream_linger).
	_linger:    Stream_Linger,
	// A dial's resolver status when DNS failed, for stream_failure.
	_dns_error: DNS_Error,
	// The begin failed: the Stream holds only its failure, and a new begin
	// starts over.
	_begin_failed: bool,
}

// How long an aborted Stream's teardown waits for it to settle before the
// driver retires and stream_destroy releases what is left.
STREAM_TEARDOWN_TIMEOUT :: time.Second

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
Stream_Bridge :: struct {
	executor:        Connection_Executor,
	transport:       Connection_Transport,
	// The Stream's own close of whatever it hands the bridge to: the TLS
	// engine, or the raw transport of a bound TCP Stream.
	close:           net.Async_Operation,
	close_submitted: bool,
	close_done:      bool,
	close_error:     net.Network_Error,
	aborted:         bool,
	// The bridge faulted, or a close was refused: the TLS engine was released
	// without its close, and no callback will come.
	abandoned:       bool,
}

// The TLS engine of a TLS Stream and the operations the Stream submits to it.
Stream_TLS :: struct {
	client:           ^tls_api.Async_Conn,
	server:           ^tls_api.Server_Async_Conn,
	client_handshake: tls_api.Async_Handshake_Operation,
	server_handshake: tls_api.Server_Async_Handshake_Operation,
	read, write:      net.Async_Operation,
	// Owned plaintext buffers: [staged_at, staged_end) of staging is unread,
	// outgoing holds the write in flight, taken for it and given back when it
	// completes (stream_tls_outgoing_take), so an idle Stream holds none.
	// A server Stream takes staging the same way when its engine has
	// plaintext for a read and gives it back once the plaintext is read
	// (staging_class, stream_tls_staging_take): one waiting for its peer
	// holds none either. Otherwise staging is the Stream's own, for its life.
	staging:          []u8,
	staging_class:    int,
	staging_lazy:     bool,
	// The staging held is paid for by the standing charge
	// (tls_record_take_standing).
	staging_standing: bool,
	// The last direct read found nothing (.Would_Block), so the socket was
	// read until empty and a wait for its readiness cannot miss input
	// (stream_tls_direct_wait).
	direct_dry:       bool,
	outgoing:         []u8,
	outgoing_class:   int,
	// The last write found the records' pool empty and waits for a record
	// (tls_api.Server_Async_Records.wait): the write is .Pending, and
	// stream_wait sleeps until the pool's wake instead of reporting the
	// write ready.
	outgoing_waits:   bool,
	// Where outgoing comes from: a server's pool (accept_tls_begin_records),
	// else the Stream's allocator.
	records:          TLS_Records,
	// A server's bound on a partial record (Accept_TLS_Config.record_timeout),
	// and when the record it waits on must be whole, with the records read
	// whole when the count began: a record read whole since starts it over
	// (stream_tls_record_deadline).
	record_timeout:   time.Duration,
	partial_limit:    Deadline,
	partial_reads:    int,
	staged_at:        int,
	staged_end:       int,
	read_started:     bool,
	read_done:        bool,
	write_started:    bool,
	write_done:       bool,
	// Sticky: the read side ended (close_notify is Peer_Closed), or the write
	// side failed.
	read_error:       net.Network_Error,
	write_error:      net.Network_Error,
	handshake_done:   bool,
	handshake_error:  net.Network_Error,
	handshake_failed: TLS_Error,
}

// Drives the Stream's bridge: runs the TLS callbacks that completed since the
// last resume. Call it once at the start of every resume, before any other
// stream_ call, and from the task's on_cancel. A TCP Stream that was never
// bound by stream_connection has nothing to drive and returns no error.
//
// An error other than .None is terminal for the Stream: begin teardown with
// stream_abort and keep driving until stream_quiescent.
stream_drive :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s._bridge == nil {
		return {}
	}

	_, error := stream_pump(s)

	return error
}

// The TLS engine's read at once (tls_api.Server_Async_Try_Read): the
// runtime's own socket read, so a short read drains the socket's readiness
// and a would-block arms the wait the engine's asynchronous read then takes,
// exactly as that read's would.
stream_tls_try_read :: proc(
	user: rawptr,
	dst: []u8,
) -> (int, tls_api.Server_Async_Try_Read_Result, net.Network_Error) {
	s := cast(^Stream)user
	n, error := read(s._socket, dst)

	if error == nil {
		return n, .Read, nil
	}

	if general, ok := error.(rt.General_Error); ok {
		#partial switch general {
		case .Pending:
			return 0, .Would_Block, nil
		case .EOF:
			return 0, .End, nil
		case .Wrong_Task, .Handle_Closed:
			return 0, .Unavailable, nil
		}
	}

	return 0, .Failed, connection_translate_kept(&s._bridge.transport, error, false)
}

// Whether the engine still sends what a direct write reported as written
// (tls_api.server_async_sending): the Stream's write in flight, as an
// asynchronous one is while write_started. Writes wait for it, and so does
// a close, so close_notify follows the whole response.
stream_tls_sending :: proc(s: ^Stream) -> bool {
	t := s._tls

	return t != nil && t.server != nil && tls_api.server_async_sending(t.server)
}

// True while the Stream's refused write waits for the server's own record
// pool (plan 148, 4.4), not for the peer: the connection then holds no
// record, so nothing of it sits unread at the peer.
stream_waits_for_records :: proc(s: ^Stream) -> bool {
	t := s._tls

	if t == nil {
		return false
	}

	return t.outgoing_waits || t.server != nil && tls_api.server_async_records_stalled(t.server)
}

// The TLS engine's hint that a read would find nothing
// (tls_api.Server_Async_Try_Read.empty): the runtime's read_would_block.
stream_tls_read_empty :: proc(user: rawptr) -> bool {
	s := cast(^Stream)user

	return rt.read_would_block(s._socket)
}

// The TLS engine's write at once (tls_api.Server_Async_Try_Write): the
// runtime's own socket write, which takes what the socket takes now.
stream_tls_try_write :: proc(
	user: rawptr,
	src: []u8,
) -> (int, TLS_Try_Write_Result, net.Network_Error) {
	s := cast(^Stream)user
	n, error := write(s._socket, src)

	if error == nil {
		return n, .Wrote, nil
	}

	if general, ok := error.(rt.General_Error); ok {
		#partial switch general {
		case .Pending:
			return 0, .Would_Block, nil
		case .Wrong_Task, .Handle_Closed:
			return 0, .Unavailable, nil
		}
	}

	return 0, .Failed, connection_translate_kept(&s._bridge.transport, error, true)
}

// Whether a TLS server Stream may take the direct path now
// (tls_api.server_async_read_direct, _write_direct): open, not handed, and
// its bridge idle: no operation in its slots, no readable wait, no job
// queued, not driving and not faulted. The engine checks its own side. The
// Stream, the bridge and the engine run only in callbacks of the Stream's
// task, one at a time, so nothing changes this between the check and the
// call but the call itself.
stream_tls_direct_idle :: proc(s: ^Stream) -> bool {
	t, b := s._tls, s._bridge

	if t == nil || t.server == nil || s._handed || s._phase != .Open || b == nil {
		return false
	}

	e, tr := &b.executor, &b.transport

	when ODIN_TEST {
		assert(rt.is_current_task(e._task), "the direct path is the Stream's task's only")
	}

	return(
		!b.abandoned &&
		!b.aborted &&
		!b.close_submitted &&
		e._count == 0 &&
		!e._driving &&
		e._active == tr &&
		connection_fault(e) == .None &&
		tr._read.op == nil &&
		tr._write.op == nil &&
		tr._close.op == nil &&
		!tr._readable.active &&
		!tr._closing &&
		!tr._closed
	)
}

// A direct write of parts (tls_api.server_async_write_direct) when the
// Stream may take the direct path; handled false otherwise, and when the
// engine falls back. What the transport did not take stays the engine's
// send, which a drive starts at once, as stream_tls_flush does for a
// write's record.
stream_tls_write_direct :: proc(
	s: ^Stream,
	parts: [][]u8,
	deadline: Deadline,
) -> (
	n: int,
	error: Error,
	handled: bool,
) {
	t := s._tls

	if t.write_started || !stream_tls_direct_idle(s) {
		return 0, {}, false
	}

	// As a TCP write: nothing is written past the caller's deadline.
	if deadline_expired(s._runtime, deadline) {
		return 0, .Deadline_Exceeded, true
	}

	if e := connection_budget_error(&s._bridge.executor); e != nil {
		// The budget ran out for a write: a send's timeout, as the
		// asynchronous path's write reports it.
		if tls_api.network_error_is(e, net.TCP_Recv_Error.Timeout) {
			e = net.TCP_Send_Error.Timeout
		}

		t.write_error = e
		stream_note_tls(s)
		return 0, stream_net_error(s, e), true
	}

	written, outcome, e := tls_api.server_async_write_direct(t.server, parts)

	#partial switch outcome {
	case .Done:
		if !tls_api.server_async_direct_ready(t.server, true) {
			// The rest of the records is the engine's send now.
			stream_tls_flush(s)
		}

		return written, {}, true
	case .Failed:
		t.write_error = e if e != nil else net.Network_Error(net.TCP_Send_Error.Unknown)
		stream_note_tls(s)
		return 0, stream_net_error(s, t.write_error), true
	}

	return 0, {}, false
}

// The wait of a TLS server Stream on the direct path for its peer's input:
// the runtime's wait on the Stream's socket, as a TCP Stream's, with the
// earlier of deadline and the bridge's budget. Plaintext or a whole record
// the engine already holds is progress at once, so no record read ahead
// waits for a readiness that already came. A wait that consumed the
// socket's readiness may take what the bridge's next read would have waited
// on: that read makes its recv (_read_parked).
//
// Only after the Stream's last direct read found nothing (direct_dry, which
// stream_wait_progress checks): readiness that came before that read was
// spent on it, so only an edge after it, which the wait reports, means more
// input. A caller may wait for input without reading first; that wait takes
// the asynchronous path, whose read arms the wait itself.
stream_tls_direct_wait :: proc(s: ^Stream, deadline: Deadline) -> (Error, bool) {
	t, b := s._tls, s._bridge
	assert(t.direct_dry)

	if tls_api.server_async_direct_pending(t.server) {
		return {}, true
	}

	t.direct_dry = false

	wake := deadline

	if budget := connection_effective_budget(&b.executor);
	   budget.epoch != 0 && (wake == {} || budget.at < wake.at) {
		wake = budget
	}

	b.transport._read_parked = false
	error := wait_stream(s._socket, true, false, wake)

	switch error {
	case nil:
		return {}, true
	case .Pending:
		return error_from_runtime(error), false
	case .Deadline_Exceeded, .Host_Cancelled:
		// As stream_sleep: the caller yields, and its next read reports the
		// deadline, the budget or the cancellation.
		return {}, false
	}

	return error_from_runtime(error), false
}

// The TLS engine's readability wait (tls_api.Server_Async_Try_Read): the
// bridge's, on the Stream's socket.
stream_tls_wait_readable :: proc(
	user: rawptr,
	deadline: time.Tick,
	done: proc(done_user: rawptr, error: net.Network_Error),
	done_user: rawptr,
) -> net.Network_Error {
	s := cast(^Stream)user

	return connection_wait_readable(&s._bridge.transport, deadline, done, done_user)
}

stream_tls_cancel_readable :: proc(user: rawptr) {
	s := cast(^Stream)user

	connection_cancel_readable(&s._bridge.transport)
}

// Reads at most len(buffer) bytes. .Pending means nothing is available yet:
// call stream_wait and return .Waiting from the resume. .EOF means
// the peer finished sending (for TLS, close_notify). A zero deadline is none.
// The buffer is borrowed only during the call.
//
// After stream_connection the byte stream belongs to the returned connection
// and this returns .Not_Initialized. A deadline of another runtime is
// .Invalid_Config.
stream_read :: proc(s: ^Stream, buffer: []u8, deadline: Deadline) -> (int, Error) {
	if error := stream_io_check(s, deadline); error != nil {
		return 0, error
	}

	if s._phase != .Open {
		return 0, stream_phase_error(s)
	}

	if s.kind == .TCP {
		n, error := read(s._socket, buffer, deadline)

		return n, error_from_runtime(error)
	}

	t := s._tls

	for {
		if len(buffer) == 0 {
			return 0, {}
		}

		if t.staged_at < t.staged_end {
			n := copy(buffer, t.staging[t.staged_at:t.staged_end])
			t.staged_at += n
			if t.staged_at == t.staged_end && t.staging_lazy {
				stream_tls_staging_give(t, s._allocator)
			}

			return n, {}
		}

		if t.read_done {
			t.read_started, t.read_done = false, false
			t.staged_at, t.staged_end = 0, clamp(t.read.result.count, 0, len(t.staging))
			if t.read.result.err != nil {
				t.read_error = t.read.result.err
			}

			if t.staged_end == 0 && t.staging_lazy {
				stream_tls_staging_give(t, s._allocator)
			}

			continue
		}

		if t.read_error != nil {
			stream_note_tls(s)
			return 0, stream_net_error(s, t.read_error)
		}

		if !t.read_started &&
		   stream_tls_direct_idle(s) &&
		   tls_api.server_async_direct_ready(t.server, false) {
			n, outcome, e := tls_api.server_async_read_direct(t.server, buffer)
			t.direct_dry = outcome == .Would_Block

			switch outcome {
			case .Done:
				return n, {}
			case .Would_Block:
				if deadline_expired(s._runtime, deadline) {
					return 0, .Deadline_Exceeded
				}

				if budget := connection_budget_error(&s._bridge.executor); budget != nil {
					t.read_error = budget
					continue
				}

				return 0, .Pending
			case .End:
				t.read_error = net.Connection_Error.Peer_Closed
				continue
			case .Failed:
				failed := net.Network_Error(net.Connection_Error.Protocol_Failed)
				t.read_error = e if e != nil else failed
				continue
			case .Fallback:
			}
		}

		if deadline_expired(s._runtime, deadline) {
			return 0, .Deadline_Exceeded
		}

		if error := stream_tls_submit_read(s); error != nil {
			return 0, error
		}

		return 0, .Pending
	}
}

// Writes a prefix of data and returns its length. .Pending means no byte could
// be accepted yet: call stream_wait. For TLS the bytes are copied, so data is
// borrowed only during the call, and sealed into a record that is offered to
// the socket before the call returns, as on TCP: a task may write and then
// wait on something other than the Stream. What the socket refuses goes out
// as the task drives and waits on the Stream. A zero deadline is none.
//
// After stream_connection this returns .Not_Initialized, as stream_read does.
stream_write :: proc(s: ^Stream, data: []u8, deadline: Deadline) -> (int, Error) {
	if error := stream_io_check(s, deadline); error != nil {
		return 0, error
	}

	if s._phase != .Open {
		return 0, stream_phase_error(s)
	}

	if s.kind == .TCP {
		n, error := write(s._socket, data, deadline)

		return n, error_from_runtime(error)
	}

	if error := stream_tls_write_ready(s, len(data), deadline); error != nil || len(data) == 0 {
		return 0, error
	}

	direct := [1][]u8{ data }

	if n, error, handled := stream_tls_write_direct(s, direct[:], deadline); handled {
		return n, error
	}

	if error := stream_tls_outgoing_take(s, len(data)); error != nil {
		return 0, error
	}

	return stream_tls_submit_write(s, copy(s._tls.outgoing, data))
}

// Writes a prefix of the concatenation of parts, in order, and returns its
// length, which may end inside a part; empty parts are skipped. One call
// sends what it can at once: over TCP one system call (write_parts, sendmsg
// with up to WRITE_PARTS_MAX parts, nothing copied), so a frame's header and
// its payload leave together; over TLS the parts are copied into a buffer
// taken for the write (stream_tls_outgoing_take) and go out as one write, so
// small parts share a record with their neighbours instead of each ending
// one: up to one record, or past it whole records up to
// STREAM_TLS_WRITE_BYTES (a batch), the rest left for the next call.
// Otherwise as stream_write: .Pending means no byte could be accepted yet,
// the parts are borrowed only during the call, and after stream_connection
// it returns .Not_Initialized.
stream_write_parts :: proc(s: ^Stream, parts: [][]u8, deadline: Deadline) -> (int, Error) {
	if error := stream_io_check(s, deadline); error != nil {
		return 0, error
	}

	if s._phase != .Open {
		return 0, stream_phase_error(s)
	}

	if s.kind == .TCP {
		n, error := write_parts(s._socket, parts, deadline)

		return n, error_from_runtime(error)
	}

	total := 0

	for part in parts {
		total += len(part)
	}

	if error := stream_tls_write_ready(s, total, deadline); error != nil || total == 0 {
		return 0, error
	}

	if n, error, handled := stream_tls_write_direct(s, parts, deadline); handled {
		return n, error
	}

	if error := stream_tls_outgoing_take(s, total); error != nil {
		return 0, error
	}

	t := s._tls
	n := 0

	for part in parts {
		n += copy(t.outgoing[n:], part)
		if n == len(t.outgoing) {
			break
		}
	}

	return stream_tls_submit_write(s, n)
}

// Whether a TLS Stream can take a write of size bytes now: collects the write
// that completed, reports a failed one, and is .Pending (or .Deadline_Exceeded past
// deadline) while one is in flight. Nothing to write is always ready.
stream_tls_write_ready :: proc(s: ^Stream, size: int, deadline: Deadline) -> Error {
	t := s._tls

	if t.write_done {
		t.write_started, t.write_done = false, false
		if t.write.result.err != nil {
			t.write_error = t.write.result.err
		}
	}

	if t.write_error != nil {
		stream_note_tls(s)
		return stream_net_error(s, t.write_error)
	}

	if size == 0 {
		return {}
	}

	if t.write_started || stream_tls_sending(s) {
		if deadline_expired(s._runtime, deadline) {
			return .Deadline_Exceeded
		}

		return .Pending
	}

	return {}
}

// Takes outgoing for a write of size bytes: one record's buffer, or a batch's
// past it. Past one record it takes whole records, at most
// STREAM_TLS_WRITE_BYTES, and leaves the rest for the next write, so every
// record but a write's last one is full. A batch's buffer refused (the
// pool's scope, the allocator) falls back to one record's.
stream_tls_outgoing_take :: proc(s: ^Stream, size: int) -> Error {
	t := s._tls
	assert(t.outgoing == nil)
	n := min(size, STREAM_TLS_WRITE_BYTES)

	if n > TLS_MAX_PLAINTEXT {
		n -= n % TLS_MAX_PLAINTEXT
	}

	if n > TLS_MAX_PLAINTEXT {
		if buffer, ok := stream_tls_outgoing_grant(s, TLS_BATCH_BYTES); ok {
			t.outgoing, t.outgoing_class = buffer[:n], TLS_BATCH_BYTES
			return nil
		}

		n = TLS_MAX_PLAINTEXT
	}

	t.outgoing_waits = false

	buffer, ok := stream_tls_outgoing_grant(s, TLS_RECORD_BYTES)

	if !ok && t.records.wait != nil {
		// The pool was empty: wait for a record, or take the one that came
		// back meanwhile (plan 148, 4.4).
		switch t.records.wait(t.records.user, TLS_RECORD_BYTES, 1) {
		case .Retry:
			buffer, ok = stream_tls_outgoing_grant(s, TLS_RECORD_BYTES)
		case .Waiting:
			t.outgoing_waits = true
			return .Pending
		case .Refused:
		}
	}

	if !ok {
		return mem.Allocator_Error.Out_Of_Memory
	}

	t.outgoing, t.outgoing_class = buffer[:n], TLS_RECORD_BYTES
	return nil
}

// The engine's take of a lazy server Stream's staging (tls_api.Server_Async_Read_Buffer):
// a record buffer from the Stream's records, charged and counted as its
// records are, else from its allocator; empty when neither has one.
stream_tls_staging_take :: proc(user: rawptr) -> []u8 {
	s := cast(^Stream)user
	t := s._tls
	assert(t.staging == nil, "a lazy Stream's staging is taken once per read")

	// Paid for by the standing charge (tls_record_stand): no charge moves.
	if buffer := tls_record_take_standing(t.records, TLS_RECORD_BYTES); buffer != nil {
		t.staging, t.staging_class = buffer[:s._config.staging_bytes], TLS_RECORD_BYTES
		t.staging_standing = true
		return t.staging
	}

	buffer, ok := stream_tls_outgoing_grant(s, TLS_RECORD_BYTES)

	if !ok {
		return nil
	}

	t.staging, t.staging_class = buffer[:s._config.staging_bytes], TLS_RECORD_BYTES
	return t.staging
}

// Gives a lazy Stream's staging back once it was read, zeroing what the read
// wrote into it, so no plaintext goes to the next connection that takes it.
// A Stream's own staging (not lazy) is freed whole.
stream_tls_staging_give :: proc(t: ^Stream_TLS, allocator: mem.Allocator) {
	if t.staging == nil {
		return
	}

	if t.staging_class == 0 {
		delete(t.staging, allocator)
		t.staging = nil
		return
	}

	// What the read that took it wrote, whether read yet or not. A read still
	// in flight may have written plaintext it never reported (an abandoned
	// engine resets its count): all of the buffer is zeroed then.
	written := max(t.staged_end, clamp(t.read.result.count, 0, len(t.staging)))

	if t.read_started && !t.read_done {
		written = len(t.staging)
	}

	buffer := raw_data(t.staging)
	crypto.zero_explicit(buffer, written)
	class := t.staging_class
	t.staging, t.staging_class = nil, 0
	t.staged_at, t.staged_end = 0, 0

	if t.staging_standing {
		t.staging_standing = false
		tls_record_give_standing(t.records, buffer, class)
	} else if t.records.give != nil {
		t.records.give(t.records.user, buffer, class)
	} else {
		mem.free_bytes(buffer[:class], allocator)
	}
}

// A buffer of class octets from the Stream's records, else its allocator.
stream_tls_outgoing_grant :: proc(s: ^Stream, class: int) -> ([^]u8, bool) {
	t := s._tls

	if t.records.take != nil {
		buffer := t.records.take(t.records.user, class)

		return buffer, buffer != nil
	}

	buffer, allocation := mem.alloc_bytes_non_zeroed(class, 16, s._allocator)

	return raw_data(buffer), allocation == nil
}

// Gives outgoing back, zeroed: it held plaintext.
stream_tls_outgoing_give :: proc(t: ^Stream_TLS, allocator: mem.Allocator) {
	if t.outgoing == nil {
		return
	}

	class := t.outgoing_class
	buffer := raw_data(t.outgoing)
	crypto.zero_explicit(buffer, len(t.outgoing))
	t.outgoing, t.outgoing_class = nil, 0

	if t.records.give != nil {
		t.records.give(t.records.user, buffer, class)
	} else {
		mem.free_bytes(buffer[:class], allocator)
	}
}

// Submits the first n bytes of the TLS Stream's outgoing buffer as one write.
stream_tls_submit_write :: proc(s: ^Stream, n: int) -> (int, Error) {
	t := s._tls
	t.outgoing = t.outgoing[:n]

	if error := net.async_write(stream_engine(s), &t.write, t.outgoing); error != nil {
		stream_tls_outgoing_give(t, s._allocator)
		t.write_error = error
		stream_note_tls(s)
		return 0, stream_net_error(s, error)
	}

	t.write_started = true
	stream_tls_flush(s)

	return n, {}
}

// Drives the bridge once after a TLS write was submitted, so the engine seals
// the record and the bridge offers it to the socket now, as Go's
// tls.Conn.Write does, instead of at the caller's next stream_drive or
// stream_wait: a caller that writes and then waits on something else (its own
// timer, another Stream, a job) would otherwise hold the record back until
// its next resume. What the socket refuses stays with the bridge, which the
// caller's stream_wait arms as before. Whatever else the drive completed (a
// read, the write itself) is kept for the caller's next stream_wait, which
// yields at once, as a completion seen by its own pump would. A drive that
// fails the Stream leaves its error to the caller's next call.
stream_tls_flush :: proc(s: ^Stream) {
	before := stream_progress(s)
	_, _ = stream_pump(s)
	if stream_progress(s) != before {
		s._yield = true
	}
}

// Arms one combined wait for the next resume: readable, writable, or both, and
// the deadline. On TCP this is wait_stream; on TLS it waits for the bridge's
// pending socket operations and the TLS operations the Stream has submitted.
//
// .None means progress is possible now: retry, or return .Yield. .Pending
// means the wait is armed: return .Waiting. Any other error is the Stream's
// failure. During handshake and teardown pass read = write = false: the Stream
// waits for what it needs itself. On an open TCP Stream with read = write =
// false only the deadline (and whatever else wakes the task) ends the wait.
stream_wait :: proc(s: ^Stream, read, write: bool, deadline: Deadline) -> Error {
	error, _ := stream_wait_progress(s, read, write, deadline)

	return error
}

// stream_wait, and whether the Stream made progress the caller can use now:
// a read or write completed (also one a write's flush saw, stream_tls_flush),
// data is staged, the drive ran work that queued more, or the socket reported
// the readiness asked for. A nil without progress (a deadline that passed, a
// cancelled task's sleep, a yield the Stream requested) asks the caller to
// yield, not to retry at once: a caller that retries in the same resume only
// on progress cannot spin on nothing.
stream_wait_progress :: proc(
	s: ^Stream,
	read, write: bool,
	deadline: Deadline,
) -> (Error, bool) {
	if !stream_valid(s) {
		return .Not_Initialized, false
	}

	if error := task_check(s._task); error != nil {
		return error, false
	}

	if !deadline_valid(s._runtime, deadline) {
		return General_Error.Invalid_Config, false
	}

	if s._yield {
		// A completion a flush saw (stream_tls_flush): progress the caller
		// can use now, as one its own pump sees.
		s._yield = false
		return {}, true
	}

	if s._yield_requested {
		s._yield_requested = false
		return {}, false
	}

	if stream_quiescent(s) && s._phase != .Open {
		return {}, false
	}

	open := s._phase == .Open && !s._handed
	wake := deadline

	if s._phase != .Open && s._deadline != {} && (wake == {} || s._deadline.at < wake.at) {
		wake = s._deadline
	}

	if s._linger.active {
		// A lingering close armed the read; its bound wakes the task too.
		wake = h2_earlier(wake, s._linger.until)
	}

	if s._bridge == nil {
		if open && (read || write) {
			// nil: the readiness asked for is recorded; retry the operation.
			error := error_from_runtime(wait_stream(s._socket, read, write, deadline))

			return error, error == nil
		}

		if open {
			// Neither direction on an open TCP Stream: the socket has nothing
			// to wake the task for, only the deadline does (or the task's own
			// wakes, such as a Deferred's). As on TLS, not a yield.
			return stream_sleep(s, wake), false
		}

		if s._resume != .Waiting {
			return {}, false
		}

		return stream_sleep(s, wake), false
	}

	t := s._tls

	if open && t != nil {
		if read {
			if t.staged_at < t.staged_end || t.read_done || t.read_error != nil {
				t.partial_limit = {}
				return {}, true
			}

			record, expired := stream_tls_record_deadline(s)

			if expired {
				return stream_fail(s, .Deadline_Exceeded), false
			}

			wake = h2_earlier(wake, record)

			if !t.read_started &&
			   t.direct_dry &&
			   stream_tls_direct_idle(s) &&
			   tls_api.server_async_direct_ready(t.server, false) {
				if write && (!t.write_started || t.write_done) {
					return {}, true
				}

				return stream_tls_direct_wait(s, h2_earlier(deadline, record))
			}

			if error := stream_tls_submit_read(s); error != nil {
				return error, false
			}
		}

		if write &&
		   (!t.write_started || t.write_done) &&
		   !stream_tls_sending(s) &&
		   !t.outgoing_waits {
			return {}, true
		}

		if !read {
			// Not waiting on the peer's input: a record it left partial is
			// not the peer's to finish now.
			t.partial_limit = {}
		}
	}

	before := stream_progress(s)
	result, error := stream_pump(s)

	if error != nil {
		return error, false
	}

	after := stream_progress(s)

	if open && t != nil && (read || write) {
		// A read or write completed that the caller does not wait on: the
		// call that collects it (stream_read, stream_write) needs no resume
		// of its own. Each TLS write would otherwise cost one more resume.
		// A caller that waits on neither waits for what the Stream needs
		// itself (a close behind the write in flight), and any completion
		// moves that.
		if !read {
			after[0] = before[0]
		}

		if !write {
			after[1] = before[1]
		}
	}

	if result == .Yield || after != before {
		// A completion, or work the drive ran and queued more of (.Yield:
		// the next step of a record's chain), is progress.
		return {}, true
	}

	return stream_sleep(s, wake), false
}

// When the record a server Stream waits to read must be whole
// (Accept_TLS_Config.record_timeout), and whether that passed; zero when it
// waits on no partial record. The count starts at the first wait that finds
// the record partial, and again once a record was read whole since.
stream_tls_record_deadline :: proc(s: ^Stream) -> (Deadline, bool) {
	t := s._tls

	if t.server == nil || t.record_timeout == 0 || !tls_api.server_async_record_partial(t.server) {
		t.partial_limit = {}
		return {}, false
	}

	reads := tls_api.server_async_records_read(t.server)

	if t.partial_limit == {} || reads != t.partial_reads {
		t.partial_limit = deadline_after(s._runtime, t.record_timeout)
		t.partial_reads = reads
	}

	return t.partial_limit, deadline_expired(s._runtime, t.partial_limit)
}

// Closes gracefully. A TLS Stream sends close_notify first. Then the write
// side is shut, so the peer reads everything sent and then the end, and what
// the peer still sends is read and dropped until its end, a failed read, one
// second (STREAM_CLOSE_LINGER) or deadline, whichever comes first; only
// then does the socket close. A socket closed with input unread is answered
// with a TCP reset, and a reset can cost the peer what it had not read yet,
// such as the end of the last response (RFC 9112 section 9.6). A peer that
// closes when it sees the end, as most do, ends the wait at once.
//
// .Pending until the close completed; keep driving and waiting (stream_wait
// with read = write = false wakes the task for the linger too). Past deadline
// a TLS close is aborted and returns .Deadline_Exceeded. stream_abort closes at once,
// without close_notify and without the linger. Not the runtime's close_stream,
// which closes a bare Socket at once: this one leaves the Stream to
// stream_quiescent and stream_destroy.
stream_close :: proc(s: ^Stream, deadline: Deadline) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if !deadline_valid(s._runtime, deadline) {
		return General_Error.Invalid_Config
	}

	if s._bridge == nil {
		return stream_close_tcp(s, deadline)
	}

	b := s._bridge

	if !b.close_submitted {
		if deadline_expired(s._runtime, deadline) {
			stream_abort(s)
		} else if t := s._tls;
		          t != nil &&
		          t.write_error == nil &&
		          (t.write_started && !t.write_done || stream_tls_sending(s)) {
			// close_notify goes out only after the record in flight.
			return .Pending
		} else {
			// The bridge shuts the write side once the engine's close (TLS:
			// after close_notify) reaches the socket, and reads out the
			// peer's input until the bound.
			_ = connection_linger(
				&b.transport,
				h2_earlier(deadline, deadline_after(s._runtime, STREAM_CLOSE_LINGER)),
			)
			stream_submit_close(s)
		}

	} else if !b.aborted && deadline_expired(s._runtime, deadline) {
		stream_abort(s)
	}

	if !stream_quiescent(s) {
		return .Pending
	}

	// A Stream that failed keeps its failure for the calls after the close.
	if s._phase != .Failed {
		s._phase = .Closed
	}

	if b.aborted && deadline_expired(s._runtime, deadline) {
		return .Deadline_Exceeded
	}

	return stream_net_error(s, b.close_error)
}

// Starts teardown without close_notify: pending operations end with
// .Host_Cancelled and the socket is closed. Keep driving until stream_quiescent.
// Call it from on_cancel, or after a terminal error.
stream_abort :: proc(s: ^Stream) {
	if !stream_valid(s) || !owner_or_idle(s._task, "stream_abort") {
		return
	}

	if s._bridge == nil {
		// A lingering close ends here too.
		s._linger.active = false
		_ = stream_close_bare(s)
		return
	}

	b := s._bridge

	if b.abandoned {
		return
	}

	if t := s._tls; t != nil && !t.handshake_done {
		if t.server != nil {
			_ = tls_api.server_async_cancel_handshake(t.server)
		} else if t.client != nil {
			_ = tls_api.async_cancel_handshake(t.client)
		}
	}

	if !b.close_submitted {
		stream_submit_close(s)
	}

	if !b.aborted && !b.abandoned {
		b.aborted = true
		connection_abort(&b.executor)
	}
}

// True once teardown completed and no callback into the Stream remains: the
// task may retire and the Stream may be destroyed. Also true for a Stream whose
// begin call failed or that was never begun.
stream_quiescent :: proc(s: ^Stream) -> bool {
	if s == nil || s._self != s {
		return true
	}

	if !owner_or_idle(s._task, "stream_quiescent") {
		return false
	}

	if b := s._bridge; b != nil {
		return b.close_done && (b.abandoned || connection_quiescent(&b.executor))
	}

	return s._phase == .Empty || s._phase == .Closed || s._phase == .Failed
}

// For a pool deciding whether an idle connection can be reused: true when the
// Stream is open, has no read or write in flight, holds no unread input (staged
// plaintext, a finished read nobody consumed, or bytes or a close waiting in the
// socket), and, for TLS, its engine is established with nothing pending
// (tls.async_idle_state reports .Ready for a client; a TLS server Stream, whose
// engine has no such report, must be established and not closing). False in every
// other case, including a Stream that was never begun, was handed to
// stream_connection, or was closed, aborted or failed.
//
// A point-in-time answer, never a promise about the peer. Call it only from the
// Stream's task, between resumes of the code that drives it.
stream_idle :: proc(s: ^Stream) -> bool {
	if !stream_valid(s) { return false }
	if s._phase != .Open { return false }
	if s._handed { return false }
	if s._error != nil { return false }
	if s._tls_error != nil { return false }

	if !owner_or_idle(s._task, "stream_idle") {
		return false
	}

	if b := s._bridge; b != nil && (b.abandoned || b.aborted || b.close_submitted) {
		return false
	}

	if t := s._tls; t != nil {
		if t.staged_at < t.staged_end { return false }
		if t.read_started { return false }
		if t.read_done { return false }
		if t.read_error != nil { return false }
		if t.write_error != nil { return false }
		if (t.write_started && !t.write_done) { return false }
		if (t.write_done && t.write.result.err != nil) { return false }
		if !t.handshake_done { return false }

		if t.server != nil {
			if !tls_api.server_async_connection_state(t.server).handshake_complete {
				return false
			}

		} else if t.client == nil || tls_api.async_idle_state(t.client) != .Ready {
			return false
		}
	}

	probe, error := probe_stream(s._socket)

	return error == nil && probe == .Empty
}

// Releases what the Stream owns (TLS state, staging buffer, DNS workspace) and
// zeroes it. Call it once stream_quiescent is true, or from the task's on_done:
// there, a Stream whose bridge failed (connection.fault) is abandoned (the TLS
// keys erased without a close), as connection.fault requires.
stream_destroy :: proc(s: ^Stream) {
	if s == nil {
		return
	}

	if s._self != s {
		s^ = {}
		return
	}

	if !owner_or_idle(s._task, "stream_destroy") {
		return
	}

	allocator := s._allocator
	stream_dial_release(s)

	if d := s._dial; d != nil {
		free(d, allocator)
	}

	if b := s._bridge; b != nil {
		if !b.close_done {
			stream_abandon(s)
			_ = close_stream(s._socket)
		}

		free(b, allocator)
	} else if s._phase == .Open || s._phase == .Closing {
		_ = close_stream(s._socket)
	}

	if t := s._tls; t != nil {
		stream_tls_free(t, allocator)
	}

	s^ = {}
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
	if !stream_valid(s) {
		return {}, .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return {}, error
	}

	if s._phase != .Open {
		return {}, stream_phase_error(s)
	}

	if t := s._tls; t != nil && (t.read_started || t.write_started || t.staged_at < t.staged_end) {
		// The Stream's own operations still use the engine's slots or bytes.
		return {}, .Wrong_Phase
	}

	if s._bridge == nil {
		if error := stream_bind(s); error != nil {
			return {}, error
		}
	}

	connection := stream_engine(s)

	if connection.submit == nil {
		return {}, internal_fault(.Invalid_Connection)
	}

	// The consumer brings its own buffers: a read it submits without one
	// completes with nothing, and never takes the Stream's staging.
	if t := s._tls; t != nil && t.server != nil {
		tls_api.server_async_read_buffer_clear(t.server)
	}

	s._handed = true

	return connection, {}
}

// The authenticated client certificate a TLS server Stream received, or the
// zero value: for TCP, for a TLS client, and before the handshake completed.
stream_peer_identity :: proc(s: ^Stream) -> Peer_Identity {
	if !stream_valid(s) || s._tls == nil || s._tls.server == nil || s._phase != .Open {
		return {}
	}

	if !owner_or_idle(s._task, "stream_peer_identity") {
		return {}
	}

	return tls_api.server_async_connection_state(s._tls.server).peer_identity
}

// Why the Stream failed (docs/errors.md, section 2), its most specific cause:
// the TLS failure behind it (an alert, a certificate rejection, a
// configuration the engine refused: a TLS_*_Error, as tls_cause keeps it),
// else its terminal Error. The TLS cause may be there before the Stream's own
// error, while the engine reports a failure the Stream has not returned yet.
// nil until it failed; valid until stream_destroy, after a failed begin too. A
// dial's resolver status is stream_dns_status.
stream_failure :: proc(s: ^Stream) -> Error {
	if s == nil || s._self != s || !owner_or_idle(s._task, "stream_failure") {
		return nil
	}

	if tls := stream_tls_failure(s); tls != nil {
		return tls_cause(tls)
	}

	return s._error
}

// The resolver's status when a dial's DNS lookup failed (.Success otherwise):
// .Name_Error for a name that does not exist, .No_Data for one without
// addresses, .Deadline_Exceeded, ... Valid until stream_destroy, after a failed begin too.
stream_dns_status :: proc(s: ^Stream) -> DNS_Status {
	if s == nil || s._self != s || !owner_or_idle(s._task, "stream_dns_status") {
		return .Success
	}

	return s._dns_error.status
}

// The TLS failure behind the Stream's error: the one it recorded, else the
// live engine's.
stream_tls_failure :: proc(s: ^Stream) -> TLS_Error {
	if s._tls_error != nil {
		return s._tls_error
	}

	t := s._tls

	if t == nil || (s._bridge != nil && (s._bridge.abandoned || s._bridge.close_done)) {
		return nil
	}

	if t.server != nil {
		return tls_api.server_async_failure(t.server)
	}

	if t.client != nil {
		return tls_api.async_failure(t.client)
	}

	return nil
}

// A runtime deadline as the monotonic tick that core:net's async operations
// take. Zero stays zero (none). A deadline of another runtime's epoch converts
// as already expired.
deadline_to_tick :: proc(r: ^Runtime, d: Deadline) -> time.Tick {
	if d == {} {
		return {}
	}

	if r == nil || d.epoch != r.epoch {
		return time.tick_add(rt.clock_tick(), -time.Nanosecond)
	}

	now_at, now := rt.operation_clock(r)
	at := i128(now._nsec) + i128(d.at) - i128(now_at)
	tick := time.Tick {
		_nsec = i64(clamp(at, i128(min(i64)), i128(max(i64)))),
	}

	// Zero means no deadline: one that lands exactly there stays a deadline.
	return tick if tick != {} else time.Tick{ _nsec = 1 }
}

// A runtime deadline as wall time, for calls that take one, such as the TLS
// handshakes. Zero stays zero (none); another runtime's epoch converts as
// already expired.
deadline_to_time :: proc(r: ^Runtime, d: Deadline) -> time.Time {
	if d == {} {
		return {}
	}

	now := rt.clock_wall()

	if r == nil || d.epoch != r.epoch {
		return time.time_add(now, -time.Nanosecond)
	}

	at := i128(time.time_to_unix_nano(now)) + i128(d.at) - i128(deadline_after(r, 0).at)
	result := time.Time {
		_nsec = i64(clamp(at, i128(min(i64)), i128(max(i64)))),
	}

	return result if result != {} else time.Time{ _nsec = 1 }
}

// A monotonic tick as a deadline of r. A zero tick is no deadline.
deadline_from_tick :: proc(r: ^Runtime, t: time.Tick) -> Deadline {
	if t == {} || r == nil {
		return {}
	}

	now_at, now := rt.operation_clock(r)
	at := i128(now_at) + i128(t._nsec) - i128(now._nsec)

	return { at = i64(clamp(at, 1, i128(max(i64)))), epoch = r.epoch }
}

// A wall time as a deadline of r, measured from now. A zero time is no
// deadline; a time in the past is a deadline that has already expired.
deadline_from_time :: proc(r: ^Runtime, t: time.Time) -> Deadline {
	if t == {} || r == nil {
		return {}
	}

	now := rt.clock_wall()
	at :=
		i128(deadline_after(r, 0).at) +
		i128(time.time_to_unix_nano(t)) -
		i128(time.time_to_unix_nano(now))

	return { at = i64(clamp(at, 1, i128(max(i64)))), epoch = r.epoch }
}

// True when d has passed on r's clock. A zero deadline never expires; a
// deadline of another runtime's epoch has.
deadline_expired :: proc(r: ^Runtime, d: Deadline) -> bool {
	if d == {} {
		return false
	}

	if r == nil || d.epoch != r.epoch {
		return true
	}

	return rt.operation_now(r) >= d.at
}

// A core:net error as the root's Error: its per-call enum, as core:net
// reported it (net.Dial_Error.Network_Unreachable stays that). nil is no
// error. A resolver's DNS_Error or Parse_Endpoint_Error, which no facade
// produces, is Resolve_Error.Unable_To_Resolve; an Interfaces_Error is
// Connection_Error.Invalid_Operation.
error_from_net :: proc(e: net.Network_Error) -> Error {
	switch cause in e {
	case net.Create_Socket_Error:
		return cause
	case net.Dial_Error:
		return cause
	case net.Listen_Error:
		return cause
	case net.Accept_Error:
		return cause
	case net.Bind_Error:
		return cause
	case net.TCP_Send_Error:
		return cause
	case net.UDP_Send_Error:
		return cause
	case net.TCP_Recv_Error:
		return cause
	case net.UDP_Recv_Error:
		return cause
	case net.Socket_Info_Error:
		return cause
	case net.Socket_Option_Error:
		return cause
	case net.Set_Blocking_Error:
		return cause
	case net.Connection_Error:
		return cause
	case net.Resolve_Error:
		return cause
	case net.Shutdown_Error:
		return cause
	case net.DNS_Error, net.Parse_Endpoint_Error:
		return net.Resolve_Error.Unable_To_Resolve
	case net.Interfaces_Error:
		return net.Connection_Error.Invalid_Operation
	}

	return nil
}

// A TLS error as the Error a facade's call returns (docs/errors.md, section
// 1): a configuration the engine refused is .Invalid_Config, a certificate or
// handshake failure net.Connection_Error.Protocol_Failed, its transport cause
// through error_from_net. stream_failure gives the TLS cause itself. nil is no
// error.
error_from_tls :: proc(e: TLS_Error) -> Error {
	// The variants the TLS facade returns; the engine's own causes behind
	// them never leave it, and would be a protocol failure.
	#partial switch cause in e {
	case nil:
		return {}
	case runtime.Allocator_Error:
		return cause
	case io.Error:
		#partial switch cause {
		case .None:
			return {}
		case .EOF:
			return .EOF
		}

		// A truncated record (Unexpected_EOF) is invalid peer data too.
		return protocol_failed()
	case net.TCP_Send_Error:
		return error_from_net(cause)
	case net.TCP_Recv_Error:
		return error_from_net(cause)
	case net.Dial_Error:
		return error_from_net(cause)
	case net.Network_Error:
		// A transport cause the engine kept whole (a socket's close or
		// shutdown under it): core:net's value, as it reported it
		// (docs/errors.md row 20), not a protocol failure.
		return error_from_net(cause)
	case tls_api.General_Error:
		switch cause {
		case .None:
			return {}
		case .Invalid_Config, .Invalid_Input, .Invalid_Trust_Roots, .Invalid_SNI_Hostname:
			return General_Error.Invalid_Config
		case .Deadline_Unsupported, .Nonblocking_Socket:
			return .Unsupported_Operation
		case .Invalid_State:
			return .Wrong_Phase
		case .Destination_Undersized:
			// The engine's own; the facade reports io.Error.Short_Buffer.
			return protocol_failed()
		case .Limit_Exceeded:
			return .Capacity
		case .Address_Refused:
			return .Policy_Refused
		case .Name_Resolution_Failed:
			return net.Resolve_Error.Unable_To_Resolve
		case .Cancelled:
			return .Host_Cancelled
		case .Clock_Unavailable, .Failed_Key_Share_Generation:
			// The system failed the engine, with no error number: the cause
			// itself.
			return cause
		case .Early_Data_Rejected:
			return protocol_failed()
		}

		return protocol_failed()
	case tls_api.Protocol_Error:
		if cause == .Close_Notify {
			return .EOF
		}

		return protocol_failed()
	case tls_api.Certificate_Error:
		// The caller's certificates: a chain or key that cannot be used, or a
		// Certificate refusing the call. Memory that ran out while loading one
		// is the runtime.Allocator_Error above.
		#partial switch cause {
		case .None:
			return {}
		case .Certificate_Closed:
			return .Handle_Closed
		case .Busy:
			return .Wrong_Phase
		case .Too_Many_Generations, .Identity_Exhausted:
			return .Capacity
		}

		return General_Error.Invalid_Config
	}

	return protocol_failed()
}

// A transport error the TLS engine or the bridge reported, as the Stream's
// Error: the runtime Error the bridge kept when it had to flatten it (a
// Platform_Error, an allocator's error, a cause core:net has no value for),
// else error_from_net.
stream_net_error :: proc(s: ^Stream, e: net.Network_Error) -> Error {
	if b := s._bridge; b != nil && b.transport.cause != nil {
		flattened := false
		#partial switch cause in e {
		case net.TCP_Send_Error:
			flattened = cause == .Unknown
		case net.TCP_Recv_Error:
			flattened = cause == .Unknown
		case net.Connection_Error:
			flattened = cause == .Close_Failed
		}

		if flattened {
			return error_from_runtime(b.transport.cause)
		}
	}

	// What connection_translate made of the runtime's own events, which the
	// TLS engine hands back: the Stream reports them as the runtime did. A
	// cause core:net itself reported stays as it is.
	#partial switch cause in e {
	case net.Connection_Error:
		#partial switch cause {
		case .Peer_Closed:
			return .EOF
		case .Closed:
			return .Handle_Closed
		case .Cancelled:
			return .Host_Cancelled
		}
	case net.TCP_Recv_Error:
		if cause == .Timeout {
			return .Deadline_Exceeded
		}
	case net.TCP_Send_Error:
		if cause == .Timeout {
			return .Deadline_Exceeded
		}
	}

	return error_from_net(e)
}

// A TLS error as the Stream reports it: error_from_tls, with the transport
// causes the engine handed back through stream_net_error.
stream_tls_error :: proc(s: ^Stream, e: TLS_Error) -> Error {
	#partial switch cause in e {
	case net.TCP_Send_Error:
		return stream_net_error(s, cause)
	case net.TCP_Recv_Error:
		return stream_net_error(s, cause)
	case net.Dial_Error:
		return stream_net_error(s, cause)
	case net.Network_Error:
		return stream_net_error(s, cause)
	}

	return error_from_tls(e)
}

// Keeps the engine's TLS failure once the Stream returns an error for it:
// after close the engine is gone, and stream_failure still says why.
stream_note_tls :: proc(s: ^Stream) {
	if s._tls_error == nil && s._tls != nil {
		s._tls_error = stream_tls_failure(s)
	}
}

// The checks of stream_read and stream_write.
stream_io_check :: proc(s: ^Stream, deadline: Deadline) -> Error {
	if !stream_valid(s) || s._handed {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if !deadline_valid(s._runtime, deadline) {
		return General_Error.Invalid_Config
	}

	return {}
}

stream_valid :: proc(s: ^Stream) -> bool {
	return s != nil && s._self == s && s._runtime != nil
}

// Validates a Stream_Config and fills its defaults.
stream_config :: proc(r: ^Runtime, config: Stream_Config) -> (Stream_Config, bool) {
	result := config

	if result.allocator.procedure == nil {
		result.allocator = context.allocator
	}

	if result.staging_bytes == 0 {
		result.staging_bytes = STREAM_DEFAULT_STAGING
	}

	return result, result.staging_bytes > 0 && deadline_valid(r, result.lifetime)
}

// Checks what every begin call needs of its Stream and task.
stream_begin_check :: proc(s: ^Stream, task: ^Task) -> Error {
	if s == nil || task == nil || task.runtime == nil {
		return General_Error.Invalid_Config
	}

	if s._self != nil && !s._begin_failed {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	return {}
}

// The error of an operation that needs an open Stream.
stream_phase_error :: proc(s: ^Stream) -> Error {
	switch s._phase {
	case .Empty:
		return .Not_Initialized
	case .Resolving, .Connecting, .Handshaking:
		return .Wrong_Phase
	case .Open:
		return {}
	case .Closing, .Closed:
		return .Handle_Closed
	case .Failed:
		if s._error != nil {
			return s._error
		}

		return .Handle_Closed
	}

	return .Handle_Closed
}

// Records the Stream's terminal error; the first one wins.
stream_fail :: proc(s: ^Stream, error: Error, failure: TLS_Error = nil) -> Error {
	if s._error == nil {
		s._error = error
		if s._error == nil {
			s._error = internal_fault()
		}
	}

	if s._tls_error == nil {
		s._tls_error = failure
	}

	if s._phase != .Closing && s._phase != .Closed {
		s._phase = .Failed
	}

	return s._error
}

// The connection the Stream's own operations and close go through: the TLS
// engine's plaintext stream, or the raw bridge of a bound TCP Stream.
stream_engine :: proc(s: ^Stream) -> net.Async_Connection {
	if t := s._tls; t != nil {
		if t.server != nil {
			return tls_api.server_async_connection(t.server)
		}

		if t.client != nil {
			return tls_api.async_connection(t.client)
		}

		return {}
	}

	if b := s._bridge; b != nil {
		return connection_stream(&b.transport)
	}

	return {}
}

// Binds a connection bridge to the Stream's socket.
stream_bind :: proc(s: ^Stream) -> Error {
	b, allocation := new(Stream_Bridge, s._allocator)

	if allocation != nil {
		return allocation
	}

	if error := connection_init_executor(&b.executor, s._runtime, s._task, s._config.lifetime);
	   error != nil {
		free(b, s._allocator)
		return error_from_runtime(error)
	}

	if error := connection_init_transport(&b.transport, &b.executor, s._socket); error != nil {
		free(b, s._allocator)
		return error_from_runtime(error)
	}

	b.close = {
		callback  = stream_close_done,
		user_data = s,
	}

	s._bridge = b

	return {}
}

// Allocates the TLS state and, unless it is lazy (taken per read,
// stream_tls_staging_take), its staging buffer.
stream_tls_new :: proc(s: ^Stream, lazy_staging := false) -> Error {
	allocator := s._allocator
	t, allocation := new(Stream_TLS, allocator)

	if allocation != nil {
		return allocation
	}

	t.staging_lazy = lazy_staging

	if !lazy_staging {
		t.staging, allocation = make([]u8, s._config.staging_bytes, allocator)

		if allocation != nil {
			stream_tls_free(t, allocator)
			return allocation
		}
	}

	t.read = {
		callback  = stream_read_done,
		user_data = s,
	}

	t.write = {
		callback  = stream_write_done,
		user_data = s,
	}

	s._tls = t

	return {}
}

// Frees the TLS state. The engine must be closed or abandoned.
stream_tls_free :: proc(t: ^Stream_TLS, allocator: mem.Allocator) {
	if t.server != nil {
		free(t.server, allocator)
	}

	if t.client != nil {
		free(t.client, allocator)
	}

	stream_tls_staging_give(t, allocator)
	stream_tls_outgoing_give(t, allocator)

	if t.staging_lazy {
		tls_record_unstand(t.records)
	}

	free(t, allocator)
}

// Undoes a begin call that failed after the bridge was bound but before the
// engine received any operation: nothing calls back, so the engine is abandoned
// and everything freed. The socket stays the caller's.
stream_unwind :: proc(s: ^Stream, error: Error, failure: TLS_Error = nil) -> Error {
	allocator := s._allocator
	kind, runtime, task := s.kind, s._runtime, s._task

	if t := s._tls; t != nil {
		if t.server != nil {
			tls_api.server_async_abandon(t.server)
		}

		if t.client != nil {
			tls_api.async_abandon(t.client)
		}

		stream_tls_free(t, allocator)
	}

	if b := s._bridge; b != nil {
		free(b, allocator)
	}

	if d := s._dial; d != nil {
		free(d, allocator)
	}

	// What is left is the failure: stream_failure reads it, stream_destroy
	// zeroes it, and a new begin starts over.
	s^ = {
		kind          = kind,
		_self         = s,
		_runtime      = runtime,
		_task         = task,
		_phase        = .Failed,
		_error        = error,
		_tls_error    = failure,
		_begin_failed = true,
	}

	return error
}

// Releases the TLS engine without its close (erasing its keys); no callback
// will come.
stream_abandon :: proc(s: ^Stream) {
	b := s._bridge

	if b == nil || b.abandoned {
		return
	}

	if t := s._tls; t != nil {
		if t.server != nil {
			tls_api.server_async_abandon(t.server)
		}

		if t.client != nil {
			tls_api.async_abandon(t.client)
		}
	}

	b.abandoned, b.close_done = true, true
}

// Drives the bridge once. A fault fails the Stream: the bridge closed the
// socket and calls nothing back, so the engine is abandoned here.
stream_pump :: proc(s: ^Stream) -> (Resume_Result, Error) {
	b := s._bridge

	if b.abandoned {
		return .Done, s._error if s._error != nil else .Handle_Closed
	}

	if t := s._tls; t != nil && t.server != nil {
		// An engine that stalled for a record runs its steps again: the
		// pool's wake is what resumed the task, or another wake was, and
		// the engine waits again if the pool is still empty.
		tls_api.server_async_records_ready(t.server)
	}

	result := connection_drive(&b.executor)

	if fault := connection_fault(&b.executor); fault != .None {
		stream_abandon(s)
		cause := net.Connection_Error.Invalid_Connection
		#partial switch fault {
		case .Wrong_Owner, .Reentrant_Drive:
			cause = .Invalid_Operation
		}

		return .Done, stream_fail(s, internal_fault(cause))
	}

	return result, {}
}

// A fingerprint of the completions stream_wait watches for.
stream_progress :: proc(s: ^Stream) -> [5]bool {
	result: [5]bool
	if t := s._tls; t != nil {
		result = { t.read_done, t.write_done, t.handshake_done, false, false }
	}

	if b := s._bridge; b != nil {
		result[3] = b.close_done
		result[4] = b.close_done && (b.abandoned || connection_quiescent(&b.executor))
	}

	return result
}

// Drives an aborted or closing Stream toward quiescence, from a resume or an
// on_cancel: .Done once it is quiescent, once it can no longer be waited on,
// or once STREAM_TEARDOWN_TIMEOUT passed (stream_destroy then releases what is
// left); .Waiting while it waits, a cancelled task included (the runtime lets
// it wait with a deadline); .Yield when progress is possible now.
stream_teardown :: proc(s: ^Stream) -> Resume_Result {
	_ = stream_drive(s)
	if stream_quiescent(s) || !stream_valid(s) {
		return .Done
	}

	if s._teardown == {} {
		s._teardown = deadline_after(s._runtime, STREAM_TEARDOWN_TIMEOUT)
	}

	if s._bridge == nil && s._linger.active {
		// A lingering close goes on, bounded by the teardown too.
		if stream_close_tcp(s, s._teardown) != .Pending {
			return .Done
		}
	}

	if deadline_expired(s._runtime, s._teardown) {
		return .Done
	}

	error := stream_wait(s, false, false, s._teardown)

	switch error {
	case .Pending:
		return .Waiting
	case nil:
		return .Yield
	}

	return .Done
}

// Arms a timer at wake, if any, after the bridge or the resolver armed their
// own waits. A cancelled task may sleep too (its teardown waits with a
// deadline); without one it is woken only by what the bridge armed.
stream_sleep :: proc(s: ^Stream, wake: Deadline) -> Error {
	if wake == {} {
		return .Pending
	}

	error := sleep_until_earlier(s._runtime, wake)

	switch error {
	case .Pending:
		return error_from_runtime(error)
	case nil, .Host_Cancelled:
		return {}
	}

	return error_from_runtime(error)
}

stream_tls_submit_read :: proc(s: ^Stream) -> Error {
	t := s._tls

	if t.read_started || t.read_error != nil {
		return {}
	}

	t.staged_at, t.staged_end = 0, 0

	// A lazy Stream holds no staging here (stream_read gave it back once read):
	// the engine takes it when it has plaintext (stream_tls_staging_take).
	if error := net.async_read(stream_engine(s), &t.read, t.staging); error != nil {
		t.read_error = error
		stream_note_tls(s)
		return stream_net_error(s, error)
	}

	t.read_started = true

	return {}
}

// Submits the Stream's close to its engine. A refusal means the engine can no
// longer close: it is abandoned and the bridge aborted instead.
stream_submit_close :: proc(s: ^Stream) {
	b := s._bridge

	if b.close_submitted || b.abandoned {
		return
	}

	b.close_submitted = true
	if s._phase != .Failed {
		s._phase = .Closing
	}

	if error := net.async_close(stream_engine(s), &b.close); error != nil {
		b.close_error = error
		stream_abandon(s)
		if !b.aborted {
			b.aborted = true
			connection_abort(&b.executor)
		}
	}
}

// Ends the write side of an open TCP Stream that no bridge holds: the peer
// reads what was sent and then its end, while this side can still read. Before
// a close it lets the caller read out what the peer still sends: a socket
// closed with input unread is answered with a reset, and a reset can cost the
// peer what it had not read yet. A TLS Stream returns .Wrong_Phase.
stream_close_write :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if s.kind != .TCP || s._bridge != nil || s._handed || s._phase != .Open {
		return .Wrong_Phase
	}

	return error_from_runtime(rt.shutdown_write(s._socket))
}

// Reads and drops what the peer of a TCP Stream sent after
// stream_close_write. .Done once the peer's end or a failed read came, with
// that read's Error; .Waiting when nothing is there (the read wait is armed);
// .Yield when more may be there and the task should run again.
stream_discard_input :: proc(s: ^Stream) -> (Resume_Result, Runtime_Error) {
	scratch: [4096]u8
	for _ in 0 ..< 16 {
		// The socket itself: the closing Stream no longer reads.
		_, error := read(s._socket, scratch[:], {})

		switch error {
		case nil:
		case .Pending:
			return .Waiting, nil
		case:
			return .Done, error
		}
	}

	return .Yield, nil
}

// How long stream_close reads out what the peer still sends before it closes
// anyway (stream_linger, connection.linger). Go's HTTP/2 server gives a peer
// the same second after its GOAWAY (goAwayTimeout); a peer that closes when it
// sees the end, as most do, ends the wait at once.
STREAM_CLOSE_LINGER :: time.Second

// Why a lingering close ended (stream_linger, connection_linger_step). None
// while it goes on, and for a close that never lingered: an abort, no linger
// asked, or a write side that would not shut. Deadline once the linger's bound
// had passed by the step that ended it, whatever that step's reads found: the
// linger lasted its whole bound.
Linger_End :: enum u8 {
	None,
	// A read met the peer's end.
	Peer_Closed,
	// A read failed: a reset, among others.
	Read_Failed,
	Deadline,
}

// Why a read that ended a linger ended it.
linger_end_of_read :: proc(error: Runtime_Error) -> Linger_End {
	return .Peer_Closed if error == .EOF else .Read_Failed
}

// The lingering close of one TCP Stream (stream_linger): active while it reads
// out the peer's input until until, done once that ended, and why it ended.
Stream_Linger :: struct {
	active, done: bool,
	until:        Deadline,
	ended:        Linger_End,
}

// Why the Stream's lingering close ended: its own linger over TCP, its
// bridge's (connection_linger) when a bridge holds it. Read it after
// stream_close returned, before stream_destroy.
stream_linger_end :: proc(s: ^Stream) -> Linger_End {
	if s == nil {
		return .None
	}

	if b := s._bridge; b != nil {
		return b.transport.linger_ended
	}

	return s._linger.ended
}

// Before a TCP Stream that no bridge holds closes, its write side is shut, so
// the peer reads what was sent and then the end, and what the peer still sends
// is read and dropped until its end, a failed read, STREAM_CLOSE_LINGER or
// deadline (RFC 9112 section 9.6). A socket closed with that input unread is
// answered with a TCP reset, and a reset can cost the peer what it had not
// read yet, such as the end of the last response. The Stream is .Closing from
// the shutdown on. .Done once the Stream may close; .Waiting while it lingers
// with the read armed (the caller also wakes by l.until); .Yield when more
// input may be there. A bridged Stream lingers in its bridge instead
// (connection.linger), after its engine's close.
stream_linger :: proc(s: ^Stream, l: ^Stream_Linger, deadline: Deadline) -> Resume_Result {
	if l.done || s._bridge != nil {
		return .Done
	}

	r := s._socket._runtime

	if !l.active {
		if s._phase != .Open || stream_close_write(s) != nil {
			l.done = true
			return .Done
		}

		s._phase = .Closing
		l.active = true
		l.until = h2_earlier(deadline, deadline_after(r, STREAM_CLOSE_LINGER))
	}

	result, error := stream_discard_input(s)

	if deadline_expired(r, l.until) {
		l.ended = .Deadline
	} else if result == .Done {
		l.ended = linger_end_of_read(error)
	}

	if l.ended != .None {
		l.active, l.done = false, true
		return .Done
	}

	return result
}

// stream_close of a Stream that no bridge holds: the linger, then the socket.
stream_close_tcp :: proc(s: ^Stream, deadline: Deadline) -> Error {
	result := stream_linger(s, &s._linger, deadline)

	if result != .Done {
		// stream_wait sleeps (.Waiting: the read is armed) or yields.
		s._resume = result
		return .Pending
	}

	return stream_close_bare(s)
}

// Closes an unbridged Stream at once: its DNS state, then its socket.
stream_close_bare :: proc(s: ^Stream) -> Error {
	stream_dial_release(s)
	error: Error

	if s._phase == .Open || s._phase == .Closing {
		error = error_from_runtime(close_stream(s._socket))
		if error == .Handle_Closed {
			error = {}
		}
	}

	if s._phase != .Failed {
		s._phase = .Closed
	}

	return error
}

stream_close_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Stream)op.user_data
	b := s._bridge
	b.close_done = true
	if b.close_error == nil {
		b.close_error = op.result.err
	}
}

stream_read_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Stream)op.user_data
	s._tls.read_done = true
}

stream_write_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Stream)op.user_data
	s._tls.write_done = true
	stream_tls_outgoing_give(s._tls, s._allocator)
}

// Keeps the negotiated ALPN protocol in the Stream's own storage.
stream_set_protocol :: proc(s: ^Stream, protocol: string) {
	n := copy(s._protocol[:], protocol)
	s.protocol = string(s._protocol[:n])
}

// The handshake outcome as the Stream reports it, once its callback ran.
stream_handshake_error :: proc(s: ^Stream) -> Error {
	t := s._tls

	if t.handshake_error != nil {
		return stream_fail(s, stream_net_error(s, t.handshake_error), t.handshake_failed)
	}

	if t.handshake_failed != nil {
		return stream_fail(s, stream_tls_error(s, t.handshake_failed), t.handshake_failed)
	}

	return {}
}
