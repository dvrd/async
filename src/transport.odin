package async

import "base:runtime"
import "core:crypto"
import "core:io"
import "core:mem"
import "core:net"
import "core:time"
import rt "runtime"
import tls_api "tls"

ALPN_HTTP1 :: "http/1.1"
ALPN_H2 :: "h2"

ALPN_MAX :: 255

STREAM_DEFAULT_STAGING :: 16 * mem.Kilobyte

STREAM_TLS_WRITE_BYTES :: TLS_BATCH_RECORDS * TLS_MAX_PLAINTEXT

STREAM_TLS_ROOM_BYTES :: 2 * TLS_MAX_PLAINTEXT

Stream_Kind :: enum {
	TCP,
	TLS_Client,
	TLS_Server,
}

Stream_Config :: struct {
	allocator:     mem.Allocator,
	staging_bytes: int,
	lifetime:      Deadline,
}

Stream :: struct {
	kind:       Stream_Kind,
	protocol:   string,
	_self:      ^Stream,
	_runtime:   ^Runtime,
	_task:      ^Task,
	_socket:    Socket,
	_phase:     Stream_Phase,
	_allocator: mem.Allocator,
	_config:    Stream_Config,
	_bridge:    ^Stream_Bridge,
	_tls:       ^Stream_TLS,
	_dial:      ^Stream_Dial,
	_error:     Error,
	_tls_error: TLS_Error,
	_deadline:  Deadline,
	_resume:    Resume_Result,
	_yield:     bool,
	_yield_requested: bool,
	_handed:    bool,
	_protocol:  [ALPN_MAX]u8,
	_teardown:  Deadline,
	_linger:    Stream_Linger,
	_dns_error: DNS_Error,
	_begin_failed: bool,
	_refused:   bool,
	_sent:      int,
	_slot:      ^Stream_Slot,
}

Stream_Slot :: struct {
	tls:    Stream_TLS,
	bridge: Stream_Bridge,
	server: tls_api.Server_Async_Conn,
	keys:   tls_api.Server_Async_Keys,
}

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

Stream_Bridge :: struct {
	executor:        Connection_Executor,
	transport:       Connection_Transport,
	close:           net.Async_Operation,
	close_submitted: bool,
	close_done:      bool,
	close_error:     net.Network_Error,
	aborted:         bool,
	abandoned:       bool,
}

Stream_TLS_Handshake :: struct #raw_union {
	client_handshake: tls_api.Async_Handshake_Operation,
	server_handshake: tls_api.Server_Async_Handshake_Operation,
}

Stream_TLS :: struct {
	client:           ^tls_api.Async_Conn,
	server:           ^tls_api.Server_Async_Conn,
	using handshake:  Stream_TLS_Handshake,
	read, write:      net.Async_Operation,
	staging:          []u8,
	staging_class:    int,
	staging_lazy:     bool,
	staging_standing: bool,
	direct_dry:       bool,
	room_waits:       bool,
	room_used:        int,
	room_heard:       int,
	outgoing:         []u8,
	outgoing_class:   int,
	outgoing_waits:   bool,
	records:          TLS_Records,
	record_timeout:   time.Duration,
	partial_limit:    Deadline,
	partial_reads:    int,
	staged_at:        int,
	staged_end:       int,
	read_started:     bool,
	read_done:        bool,
	write_started:    bool,
	write_done:       bool,
	read_error:       net.Network_Error,
	write_error:      net.Network_Error,
	handshake_done:   bool,
	handshake_error:  net.Network_Error,
	handshake_failed: TLS_Error,
	slot:             ^Stream_Slot,
}

stream_drive :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s._bridge == nil || stream_at_rest(s) {
		return {}
	}

	_, error := stream_pump(s)

	return error
}

stream_at_rest :: proc(s: ^Stream) -> bool {
	return(
		stream_tls_direct_idle(s) &&
		s._tls.outgoing == nil &&
		!tls_api.server_async_records_stalled(s._tls.server)
	)
}

stream_read_dry :: proc(s: ^Stream) -> bool {
	if !rt.read_would_block(s._socket) {
		return false
	}

	return s.kind == .TCP || stream_at_rest(s) && !stream_tls_holds_input(s)
}

stream_tls_holds_input :: proc(s: ^Stream) -> bool {
	t := s._tls

	return(
		t.read_started ||
		t.read_error != nil ||
		t.staged_at < t.staged_end ||
		tls_api.server_async_direct_pending(t.server)
	)
}

stream_tls_try_read :: proc(
	user: rawptr,
	dst: []u8,
) -> (int, tls_api.Server_Async_Try_Read_Result, net.Network_Error) {
	s := cast(^Stream)user
	n, error := read(s._socket, dst)

	if error == nil {
		s._bridge.transport.received += n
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

stream_tls_sending :: proc(s: ^Stream) -> bool {
	t := s._tls

	return t != nil && t.server != nil && tls_api.server_async_sending(t.server)
}

stream_sending :: proc(s: ^Stream) -> bool {
	t := s._tls

	return t != nil && (t.write_started && !t.write_done || stream_tls_sending(s))
}

stream_blocked :: proc(s: ^Stream) -> bool {
	return s._refused || s.kind != .TCP && stream_sending(s)
}

stream_sent :: proc(s: ^Stream) -> int {
	b := s._bridge

	return b.transport.sent if b != nil else s._sent
}

stream_confirmed :: proc(s: ^Stream) -> int {
	sent := stream_sent(s)
	queued, error := rt.unconfirmed(s._socket)

	return sent - queued if error == nil else sent
}

stream_tcp_wrote :: proc(s: ^Stream, n, wanted: int) {
	s._sent += n
	s._refused = n < wanted
}

stream_waits_for_records :: proc(s: ^Stream) -> bool {
	t := s._tls

	if t == nil {
		return false
	}

	return t.outgoing_waits || t.server != nil && tls_api.server_async_records_stalled(t.server)
}

stream_tls_read_empty :: proc(user: rawptr) -> bool {
	s := cast(^Stream)user

	return rt.read_would_block(s._socket)
}

stream_tls_try_write :: proc(
	user: rawptr,
	src: []u8,
) -> (int, TLS_Try_Write_Result, net.Network_Error) {
	s := cast(^Stream)user
	n, error := write(s._socket, src)

	if error == nil {
		s._bridge.transport.sent += n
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

stream_tls_direct_idle :: proc(s: ^Stream, withdrawn := false) -> bool {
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
		(withdrawn || !tr._readable.active) &&
		!tr._closing &&
		!tr._closed
	)
}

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

	if deadline_expired(s._runtime, deadline) {
		return 0, .Deadline_Exceeded, true
	}

	if e := connection_budget_error(&s._bridge.executor); e != nil {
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
		t.room_used += written

		if !tls_api.server_async_direct_ready(t.server, true) {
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

stream_tls_direct_wait :: proc(s: ^Stream, room: bool, deadline: Deadline) -> (Error, bool) {
	t, b := s._tls, s._bridge
	assert(t.direct_dry)

	if tls_api.server_async_direct_pending(t.server) {
		return {}, true
	}

	t.direct_dry, t.room_waits = false, false

	wake := deadline

	if budget := connection_effective_budget(&b.executor);
	   budget.epoch != 0 && (wake == {} || budget.at < wake.at) {
		wake = budget
	}

	b.transport._read_parked = false
	error := wait_stream(s._socket, true, room, wake)

	switch error {
	case nil:
		return {}, true
	case .Pending:
		return error_from_runtime(error), false
	case .Deadline_Exceeded, .Host_Cancelled:
		return {}, false
	}

	return error_from_runtime(error), false
}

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

stream_write :: proc(s: ^Stream, data: []u8, deadline: Deadline) -> (int, Error) {
	if error := stream_io_check(s, deadline); error != nil {
		return 0, error
	}

	if s._phase != .Open {
		return 0, stream_phase_error(s)
	}

	if s.kind == .TCP {
		n, error := write(s._socket, data, deadline)
		stream_tcp_wrote(s, n, len(data))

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

stream_write_parts :: proc(s: ^Stream, parts: [][]u8, deadline: Deadline) -> (int, Error) {
	if error := stream_io_check(s, deadline); error != nil {
		return 0, error
	}

	if s._phase != .Open {
		return 0, stream_phase_error(s)
	}

	total := 0

	for part in parts {
		total += len(part)
	}

	if s.kind == .TCP {
		n, error := write_parts(s._socket, parts, deadline)
		stream_tcp_wrote(s, n, total)

		return n, error_from_runtime(error)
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

	if t.write_started || stream_tls_sending(s) || !stream_tls_has_room(s) {
		if deadline_expired(s._runtime, deadline) {
			return .Deadline_Exceeded
		}

		return .Pending
	}

	return {}
}

stream_tls_has_room :: proc(s: ^Stream) -> bool {
	t := s._tls
	heard := s._bridge.transport.received
	t.room_waits = false

	if t.server == nil {
		return true
	}

	if !s._refused && t.room_heard != heard {
		t.room_used = 0
	}

	t.room_heard = heard

	if t.room_used < STREAM_TLS_ROOM_BYTES {
		return true
	}

	s._refused = rt.is_error(rt.write_room(s._socket), .Pending)
	t.room_waits = s._refused

	if !s._refused {
		t.room_used = 0
	}

	return !s._refused
}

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

stream_tls_staging_take :: proc(user: rawptr) -> []u8 {
	s := cast(^Stream)user
	t := s._tls
	assert(t.staging == nil, "a lazy Stream's staging is taken once per read")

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

stream_tls_staging_give :: proc(t: ^Stream_TLS, allocator: mem.Allocator) {
	if t.staging == nil {
		return
	}

	if t.staging_class == 0 {
		delete(t.staging, allocator)
		t.staging = nil
		return
	}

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

stream_tls_outgoing_grant :: proc(s: ^Stream, class: int) -> ([^]u8, bool) {
	t := s._tls

	if t.records.take != nil {
		buffer := t.records.take(t.records.user, class)

		return buffer, buffer != nil
	}

	buffer, allocation := mem.alloc_bytes_non_zeroed(class, 16, s._allocator)

	return raw_data(buffer), allocation == nil
}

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
	t.room_used += n
	stream_tls_flush(s)

	return n, {}
}

stream_tls_flush :: proc(s: ^Stream) {
	before := stream_progress(s)
	_, _ = stream_pump(s)
	if stream_progress(s) != before {
		s._yield = true
	}
}

stream_wait :: proc(s: ^Stream, read, write: bool, deadline: Deadline) -> Error {
	error, _ := stream_wait_progress(s, read, write, deadline)

	return error
}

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
	wake := h2_earlier(deadline, s._deadline)

	if s._linger.active {
		wake = h2_earlier(wake, s._linger.until)
	}

	if s._bridge == nil {
		if open && (read || write) {
			error := error_from_runtime(wait_stream(s._socket, read, write, deadline))

			return error, error == nil
		}

		if open {
			return stream_sleep(s, wake), false
		}

		if s._resume != .Waiting {
			return {}, false
		}

		return stream_sleep(s, wake), false
	}

	t := s._tls
	room := write && t != nil && t.room_waits

	if open && t != nil {
		stream_tls_withdraw_read(s, read)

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
				if write && !room && (!t.write_started || t.write_done) {
					return {}, true
				}

				return stream_tls_direct_wait(s, room, h2_earlier(deadline, record))
			}

			if error := stream_tls_submit_read(s); error != nil {
				return error, false
			}
		}

		if write && !room && !stream_sending(s) && !t.outgoing_waits {
			return {}, true
		}

		if !read {
			t.partial_limit = {}
		}

		t.room_waits = false
	}

	before := stream_progress(s)
	s._bridge.transport._wants_room = room
	result, error := stream_pump(s)
	s._bridge.transport._wants_room = false

	if error != nil {
		return error, false
	}

	after := stream_progress(s)

	if open && t != nil && (read || write) {
		if !read {
			after[0] = before[0]
		}

		if !write {
			after[1], after[5] = before[1], before[5]
		}
	}

	if result == .Yield || after != before {
		return {}, true
	}

	return stream_sleep(s, wake), false
}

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
	s._deadline = deadline

	if !b.close_submitted {
		if deadline_expired(s._runtime, deadline) {
			stream_abort(s)
		} else if stream_sending(s) && s._tls.write_error == nil {
			return .Pending
		} else {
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

	if s._phase != .Failed {
		s._phase = .Closed
	}

	if b.aborted && deadline_expired(s._runtime, deadline) {
		return .Deadline_Exceeded
	}

	return stream_net_error(s, b.close_error)
}

stream_abort :: proc(s: ^Stream) {
	if !stream_valid(s) || !owner_or_idle(s._task, "stream_abort") {
		return
	}

	if stream_blocked(s) {
		_ = rt.give_up(s._socket, STREAM_ABORT_FAREWELL)
	}

	if s._bridge == nil {
		s._linger.active = false
		_ = stream_close_bare(s)
		return
	}

	b := s._bridge
	s._deadline = {}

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

stream_reset :: proc(s: ^Stream) {
	if !stream_valid(s) || !owner_or_idle(s._task, "stream_reset") {
		return
	}

	peer_misses_the_tls_goodbye := s.kind != .TCP
	system_loses_resets := ODIN_OS != .Linux

	if !(peer_misses_the_tls_goodbye && system_loses_resets) {
		_ = rt.set_option(s._socket, .Linger, time.Duration(0))
	}

	stream_abort(s)
}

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

		stream_bridge_free(s, b)
	} else if s._phase == .Open || s._phase == .Closing {
		_ = close_stream(s._socket)
	}

	if t := s._tls; t != nil {
		stream_tls_free(t, allocator)
	}

	s^ = {}
}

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

	if t := s._tls; t != nil && t.server != nil {
		tls_api.server_async_read_buffer_clear(t.server)
	}

	s._handed = true

	return connection, {}
}

stream_peer_identity :: proc(s: ^Stream) -> Peer_Identity {
	if !stream_valid(s) || s._tls == nil || s._tls.server == nil || s._phase != .Open {
		return {}
	}

	if !owner_or_idle(s._task, "stream_peer_identity") {
		return {}
	}

	return tls_api.server_async_connection_state(s._tls.server).peer_identity
}

stream_failure :: proc(s: ^Stream) -> Error {
	if s == nil || s._self != s || !owner_or_idle(s._task, "stream_failure") {
		return nil
	}

	if tls := stream_tls_failure(s); tls != nil {
		return tls_cause(tls)
	}

	return s._error
}

stream_dns_status :: proc(s: ^Stream) -> DNS_Status {
	if s == nil || s._self != s || !owner_or_idle(s._task, "stream_dns_status") {
		return .Success
	}

	return s._dns_error.status
}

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

	return tick if tick != {} else time.Tick{ _nsec = 1 }
}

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

deadline_from_tick :: proc(r: ^Runtime, t: time.Tick) -> Deadline {
	if t == {} || r == nil {
		return {}
	}

	now_at, now := rt.operation_clock(r)
	at := i128(now_at) + i128(t._nsec) - i128(now._nsec)

	return { at = i64(clamp(at, 1, i128(max(i64)))), epoch = r.epoch }
}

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

deadline_expired :: proc(r: ^Runtime, d: Deadline) -> bool {
	if d == {} {
		return false
	}

	if r == nil || d.epoch != r.epoch {
		return true
	}

	return rt.operation_now(r) >= d.at
}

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

error_from_tls :: proc(e: TLS_Error) -> Error {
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

		return protocol_failed()
	case net.TCP_Send_Error:
		return error_from_net(cause)
	case net.TCP_Recv_Error:
		return error_from_net(cause)
	case net.Dial_Error:
		return error_from_net(cause)
	case net.Network_Error:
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

stream_note_tls :: proc(s: ^Stream) {
	if s._tls_error == nil && s._tls != nil {
		s._tls_error = stream_tls_failure(s)
	}
}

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

stream_bind :: proc(s: ^Stream) -> Error {
	b: ^Stream_Bridge

	if s._slot != nil {
		b = &s._slot.bridge
		b^ = {}
	} else {
		allocation: mem.Allocator_Error
		b, allocation = new(Stream_Bridge, s._allocator)

		if allocation != nil {
			return allocation
		}
	}

	if error := connection_init_executor(&b.executor, s._runtime, s._task, s._config.lifetime);
	   error != nil {
		stream_bridge_free(s, b)
		return error_from_runtime(error)
	}

	if error := connection_init_transport(&b.transport, &b.executor, s._socket); error != nil {
		stream_bridge_free(s, b)
		return error_from_runtime(error)
	}

	b.close = {
		callback  = stream_close_done,
		user_data = s,
	}

	s._bridge = b

	return {}
}

stream_bridge_free :: proc(s: ^Stream, b: ^Stream_Bridge) {
	if s._slot != nil && b == &s._slot.bridge {
		b^ = {}
		return
	}

	free(b, s._allocator)
}

stream_tls_new :: proc(s: ^Stream, lazy_staging := false) -> Error {
	allocator := s._allocator
	t: ^Stream_TLS
	allocation: mem.Allocator_Error

	if s._slot != nil {
		t = &s._slot.tls
		t^ = { slot = s._slot }
	} else {
		t, allocation = new(Stream_TLS, allocator)

		if allocation != nil {
			return allocation
		}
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

stream_tls_server_new :: proc(t: ^Stream_TLS, allocator: mem.Allocator) -> mem.Allocator_Error {
	if t.slot != nil {
		t.server = &t.slot.server
		t.server^ = {}
		return nil
	}

	allocation: mem.Allocator_Error
	t.server, allocation = new(tls_api.Server_Async_Conn, allocator)

	return allocation
}

stream_tls_server_free :: proc(t: ^Stream_TLS, allocator: mem.Allocator) {
	if t.server != nil && t.slot == nil {
		free(t.server, allocator)
	}

	t.server = nil
}

stream_tls_free :: proc(t: ^Stream_TLS, allocator: mem.Allocator) {
	stream_tls_server_free(t, allocator)

	if t.client != nil {
		free(t.client, allocator)
	}

	stream_tls_staging_give(t, allocator)
	stream_tls_outgoing_give(t, allocator)

	if t.staging_lazy {
		tls_record_unstand(t.records)
	}

	if t.slot != nil {
		t^ = {}
		return
	}

	free(t, allocator)
}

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
		stream_bridge_free(s, b)
	}

	if d := s._dial; d != nil {
		free(d, allocator)
	}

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

stream_pump :: proc(s: ^Stream) -> (Resume_Result, Error) {
	b := s._bridge

	if b.abandoned {
		return .Done, s._error if s._error != nil else .Handle_Closed
	}

	if t := s._tls; t != nil && t.server != nil {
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

	if t := s._tls; t != nil && t.outgoing != nil && t.server != nil {
		if tls_api.server_async_write_sealed(t.server) {
			stream_tls_outgoing_give(t, s._allocator)
		}
	}

	return result, {}
}

stream_moved :: proc(s: ^Stream) -> int {
	b := s._bridge

	return b.transport.received + b.transport.sent if b != nil else 0
}

stream_progress :: proc(s: ^Stream) -> [6]bool {
	result: [6]bool
	if t := s._tls; t != nil {
		result = { t.read_done, t.write_done, t.handshake_done, false, false, false }
		result[5] = stream_tls_sending(s)
	}

	if b := s._bridge; b != nil {
		result[3] = b.close_done
		result[4] = b.close_done && (b.abandoned || connection_quiescent(&b.executor))
	}

	return result
}

stream_teardown :: proc(s: ^Stream) -> Resume_Result {
	_ = stream_drive(s)
	if stream_quiescent(s) || !stream_valid(s) {
		return .Done
	}

	if s._teardown == {} {
		s._teardown = deadline_after(s._runtime, STREAM_TEARDOWN_TIMEOUT)
	}

	if s._bridge == nil && s._linger.active {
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

stream_tls_withdraw_read :: proc(s: ^Stream, wanted: bool) {
	t := s._tls

	if t.server == nil || !t.read_started || t.read_done {
		return
	}

	ready := s._bridge.transport._readable.taken
	direct :=
		stream_tls_direct_idle(s, withdrawn = true) &&
		tls_api.server_async_direct_ready(t.server, false, withdrawn = true)

	if wanted && !direct {
		return
	}

	if tls_api.server_async_read_withdraw(t.server) {
		t.read_started, t.direct_dry = false, !ready
	}
}

stream_tls_submit_read :: proc(s: ^Stream) -> Error {
	t := s._tls

	if t.read_started || t.read_error != nil {
		return {}
	}

	t.staged_at, t.staged_end = 0, 0

	if error := net.async_read(stream_engine(s), &t.read, t.staging); error != nil {
		t.read_error = error
		stream_note_tls(s)
		return stream_net_error(s, error)
	}

	t.read_started = true

	return {}
}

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

stream_close_write :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if s.kind != .TCP || s._bridge != nil || s._handed || s._phase != .Open {
		return .Wrong_Phase
	}

	return error_from_runtime(rt.shutdown_write(s._socket))
}

stream_discard_input :: proc(s: ^Stream) -> (Resume_Result, Runtime_Error) {
	scratch: [4096]u8
	for _ in 0 ..< 16 {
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

STREAM_CLOSE_LINGER :: time.Second
STREAM_ABORT_FAREWELL :: 100 * time.Second

Linger_End :: enum u8 {
	None,
	Peer_Closed,
	Read_Failed,
	Deadline,
}

linger_end_of_read :: proc(error: Runtime_Error) -> Linger_End {
	return .Peer_Closed if error == .EOF else .Read_Failed
}

Stream_Linger :: struct {
	active, done: bool,
	until:        Deadline,
	ended:        Linger_End,
}

stream_linger_end :: proc(s: ^Stream) -> Linger_End {
	if s == nil {
		return .None
	}

	if b := s._bridge; b != nil {
		return b.transport.linger_ended
	}

	return s._linger.ended
}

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

stream_close_tcp :: proc(s: ^Stream, deadline: Deadline) -> Error {
	result := stream_linger(s, &s._linger, deadline)

	if result != .Done {
		s._resume = result
		return .Pending
	}

	return stream_close_bare(s)
}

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

stream_set_protocol :: proc(s: ^Stream, protocol: string) {
	n := copy(s._protocol[:], protocol)
	s.protocol = string(s._protocol[:n])
}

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
