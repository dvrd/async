package async

// Accepting: a Stream over a socket the runtime already accepted and adopted,
// plain or with a non-blocking TLS server handshake.

import "core:mem"
import "core:time"
import tls_api "tls"

// Accept_TLS_Config defaults, the TLS server's own (tls.server_async_server).
ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT :: 10 * time.Second
ACCEPT_DEFAULT_CLOSE_TIMEOUT :: time.Second
ACCEPT_DEFAULT_RECORD_TIMEOUT :: 10 * time.Second
ACCEPT_DEFAULT_MAX_OWNED_BYTES :: tls_api.SERVER_ASYNC_MAX_OWNED_BYTES
ACCEPT_DEFAULT_HANDSHAKE_RECORDS :: 4096

// What a TLS server Stream offers. Everything borrowed must outlive the Stream.
Accept_TLS_Config :: struct {
	// The certificates to serve, from certificate_from_pem (Go's
	// Certificates): the only one, or the first whose leaf names the server
	// the client asks for (SNI) and whose key signs with a scheme it offers;
	// when none does, the first that names it, else the first. certificate_replace rotates
	// one while Streams run.
	certificates:                           []^Certificate,
	// Chooses the certificate instead (Go's GetCertificate), called with the
	// ClientHello and get_certificate_user; nil from it falls back to
	// certificates. One of the two is required.
	get_certificate:                        Get_Certificate,
	get_certificate_user:                   rawptr,
	// ALPN protocols in server preference order (Go's NextProtos), such as
	// { ALPN_H2, ALPN_HTTP1 }. Nil negotiates none. With require_alpn a client
	// that offers none of them fails the handshake.
	next_protos:                            []string,
	require_alpn:                           bool,
	// The handshake, which also ends at the accept_tls_begin deadline when
	// that is earlier. Zero is ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT.
	handshake_timeout:                      time.Duration,
	// The close_notify exchange of stream_close. Zero is
	// ACCEPT_DEFAULT_CLOSE_TIMEOUT.
	close_timeout:                          time.Duration,
	// How long a record whose header came may wait for its rest while the
	// Stream waits to read: past it the Stream fails (.Deadline_Exceeded),
	// as a frame past HTTP/2's settings_timeout does. A partial record holds
	// the connection's records (plan 148, 4.4), so a peer that never sends
	// the rest cannot hold them for longer. Counted from the first wait
	// that found the record partial, and again after each record read
	// whole. Zero is ACCEPT_DEFAULT_RECORD_TIMEOUT.
	// It bounds one record only: a peer that finishes each record in time
	// and begins the next holds its records as long as it likes, as does a
	// peer that leaves no record partial between its requests. What bounds
	// those, while other connections wait for records, is the server's
	// eviction of holders below Server_Config.record_min_rate.
	record_timeout:                         time.Duration,
	// Bytes the TLS server owns at once, and records one handshake may take.
	// Zero is ACCEPT_DEFAULT_MAX_OWNED_BYTES and
	// ACCEPT_DEFAULT_HANDSHAKE_RECORDS.
	max_owned_bytes, max_handshake_records: int,
	// Optional client certificates and session tickets. Borrowed. TLS over
	// TCP never accepts early data: its tickets resume and allow none, and
	// tickets.early_data, which HTTP/3 uses, is ignored.
	client_auth:                            ^Client_Auth_Config,
	tickets:                                ^Server_Ticket_Config,
	stream:                                 Stream_Config,
}

// A plain TCP Stream over socket. task is the task running this call and owns
// socket (adopt). Nothing is exchanged; the Stream is open on return.
accept_tcp :: proc(s: ^Stream, task: ^Task, socket: Socket, config: Stream_Config) -> Error {
	if error := stream_begin_check(s, task); error != nil {
		return error
	}

	settings, valid := stream_config(task.runtime, config)

	if !valid {
		return General_Error.Invalid_Config
	}

	if error := check_stream_owner(socket); error != nil {
		return error_from_runtime(error)
	}

	s^ = {
		kind       = .TCP,
		_self      = s,
		_runtime   = task.runtime,
		_task      = task,
		_socket    = socket,
		_phase     = .Open,
		_allocator = settings.allocator,
		_config    = settings,
		_resume    = .Yield,
	}

	return {}
}

// Starts a TLS server handshake over socket. task is the task running this call,
// owns socket and has on_cancel set. deadline bounds the handshake (zero: only
// handshake_timeout). On success the Stream owns socket; on failure the socket
// is still the caller's.
accept_tls_begin :: proc(
	s: ^Stream,
	task: ^Task,
	socket: Socket,
	config: Accept_TLS_Config,
	deadline: Deadline = {},
) -> Error {
	return accept_tls_begin_records(s, task, socket, config, {}, deadline)
}

// accept_tls_begin with the TLS record buffers from records, such as a
// server's TLS_Record_Pool (tls_record_source_init). Zero records: from
// config.stream.allocator.
accept_tls_begin_records :: proc(
	s: ^Stream,
	task: ^Task,
	socket: Socket,
	config: Accept_TLS_Config,
	records: TLS_Records,
	deadline: Deadline = {},
) -> Error {
	if error := stream_begin_check(s, task); error != nil {
		return error
	}

	r := task.runtime
	settings, valid := stream_config(r, config.stream)

	if !valid { return General_Error.Invalid_Config }

	if len(config.certificates) == 0 && config.get_certificate == nil {
		return General_Error.Invalid_Config
	}

	if task.on_cancel == nil { return General_Error.Invalid_Config }
	if !deadline_valid(r, deadline) { return General_Error.Invalid_Config }

	if config.handshake_timeout < 0 { return General_Error.Invalid_Config }
	if config.close_timeout < 0 { return General_Error.Invalid_Config }
	if config.record_timeout < 0 { return General_Error.Invalid_Config }
	if config.max_owned_bytes < 0 { return General_Error.Invalid_Config }
	if config.max_handshake_records < 0 { return General_Error.Invalid_Config }

	if error := check_stream_owner(socket); error != nil {
		return error_from_runtime(error)
	}

	s^ = {
		kind       = .TLS_Server,
		_self      = s,
		_runtime   = r,
		_task      = task,
		_socket    = socket,
		_phase     = .Handshaking,
		_allocator = settings.allocator,
		_config    = settings,
		_resume    = .Yield,
	}

	// The staging is taken per read from the records when it fits one. Its
	// charge stands for the Stream's life, as the buffer it held did, so a
	// read never needs more of a full scope than before (tls_record_stand).
	lazy := settings.staging_bytes <= TLS_RECORD_BYTES && records.take != nil

	if error := stream_tls_new(s, lazy); error != nil {
		return stream_unwind(s, error)
	}

	s._tls.records = records

	if lazy && !tls_record_stand(records, TLS_RECORD_BYTES) {
		s._tls.records = {}
		return stream_unwind(s, mem.Allocator_Error.Out_Of_Memory)
	}

	if error := stream_bind(s); error != nil {
		return stream_unwind(s, error)
	}

	t, b := s._tls, s._bridge
	t.record_timeout = accept_default(config.record_timeout, ACCEPT_DEFAULT_RECORD_TIMEOUT)
	allocation: mem.Allocator_Error
	t.server, allocation = new(tls_api.Server_Async_Conn, s._allocator)

	if allocation != nil {
		return stream_unwind(s, allocation)
	}

	server := tls_api.Server_Async_Config {
		certificates = config.certificates,
		get_certificate = config.get_certificate,
		get_certificate_user = config.get_certificate_user,
		handshake_timeout = accept_default(
			config.handshake_timeout,
			ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT,
		),
		close_timeout = accept_default(config.close_timeout, ACCEPT_DEFAULT_CLOSE_TIMEOUT),
		max_owned_bytes = accept_default(config.max_owned_bytes, ACCEPT_DEFAULT_MAX_OWNED_BYTES),
		max_handshake_records = accept_default(
			config.max_handshake_records,
			ACCEPT_DEFAULT_HANDSHAKE_RECORDS,
		),
		parameters = { next_protos = config.next_protos, require_alpn = config.require_alpn },
		handshake = { client_auth = config.client_auth, tickets = config.tickets },
		records = records,
		try_read = {
			read = stream_tls_try_read,
			wait = stream_tls_wait_readable,
			cancel = stream_tls_cancel_readable,
			empty = stream_tls_read_empty,
			user = s,
		},
		try_write = { write = stream_tls_try_write, user = s },
		read_buffer = { take = stream_tls_staging_take, user = s } if lazy else {},
	}

	if failure := tls_api.server_async_server(
		t.server,
		connection_stream(&b.transport),
		connection_executor(&b.executor),
		server,
		s._allocator,
	); failure != nil {
		free(t.server, s._allocator)
		t.server = nil
		// A refused configuration (certificates, limits) is .Invalid_Config;
		// stream_failure(s) says which.
		return stream_unwind(s, stream_tls_error(s, failure), failure)
	}

	t.server_handshake = {
		callback  = stream_server_handshake_done,
		user_data = s,
	}

	duration := accept_default(config.handshake_timeout, ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT)
	s._deadline = deadline_after(r, duration)
	if deadline != {} && deadline.at < s._deadline.at {
		s._deadline = deadline
	}

	// The handshake's raw reads and writes end at its deadline too, but take
	// in what the socket holds first: the server does not charge the client
	// for the time its own task waited to be scheduled.
	if error := connection_set_request_budget(&b.executor, s._deadline); error != nil {
		return stream_unwind(s, error_from_runtime(error))
	}

	b.executor._input_first = true
	if failure := tls_api.server_async_handshake(
		t.server,
		&t.server_handshake,
		connection_wall_budget(&b.executor),
	);
	   failure != nil {
		return stream_unwind(s, stream_tls_error(s, failure), failure)
	}

	return {}
}

// The most drives accept_tls_finish and dial_finish give a handshake whose
// deadline passed to take in what the socket holds before they judge it.
// They stop as soon as no completed operation or queued callback is left;
// each drive moves one operation of a record along, and a server's flight
// with its certificate chain took 42 in a test, so the cap only bounds a
// handshake that keeps finding input.
HANDSHAKE_DEADLINE_PASSES :: 1024

// Advances the handshake. Call it on each resume until it stops returning
// .Pending; it drives the Stream itself (stream_drive). On .Pending call
// accept_tls_wait and return what it asks for. .None means established:
// s.protocol holds the negotiated ALPN protocol and stream_peer_identity the client
// identity; later calls return .None again. A TLS failure is .Network_Error
// (or .Invalid_Config for a refused configuration); stream_failure(s) has
// the alert.
accept_tls_finish :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s.kind != .TLS_Server {
		return General_Error.Invalid_Config
	}

	if s._phase != .Handshaking {
		return stream_phase_error(s)
	}

	if error := stream_drive(s); error != nil {
		return error
	}

	t, b := s._tls, s._bridge

	if !t.handshake_done && deadline_expired(s._runtime, s._deadline) {
		// I/O before timers: what the socket held when the deadline was found
		// passed is taken in and the handshake driven with it; only a
		// handshake that still waits on the client fails. Each pass completes
		// the operations the last one made progress on.
		for _ in 0 ..< HANDSHAKE_DEADLINE_PASSES {
			if t.handshake_done || !connection_local_work(&b.executor) {
				break
			}

			if error := stream_drive(s); error != nil {
				return error
			}
		}
	}

	if !t.handshake_done {
		if deadline_expired(s._runtime, s._deadline) {
			return stream_fail(s, .Deadline_Exceeded)
		}

		return .Pending
	}

	if error := stream_handshake_error(s); error != nil {
		return error
	}

	// Lift the handshake budget from the raw operations (Saba ~1003). It can
	// only change between operations; until then, run again.
	if error := connection_set_request_budget(&b.executor, {}); error != nil {
		if error == .Task_Busy {
			s._yield_requested = true
			return .Pending
		}

		return stream_fail(s, error_from_runtime(error))
	}

	b.executor._input_first = false
	state := tls_api.server_async_connection_state(t.server)
	stream_set_protocol(s, state.negotiated_protocol)
	s._phase, s._deadline = .Open, {}

	return {}
}

// Arms what accept_tls_finish waits for, with the handshake's deadline:
// .Pending means return .Waiting, .None return .Yield, as every *_wait call.
accept_tls_wait :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s.kind != .TLS_Server {
		return General_Error.Invalid_Config
	}

	return stream_wait(s, false, false, s._deadline)
}

stream_server_handshake_done :: proc(op: ^tls_api.Server_Async_Handshake_Operation) {
	s := cast(^Stream)op.user_data
	t := s._tls
	t.handshake_done = true
	t.handshake_error = op.err
	t.handshake_failed = tls_api.server_async_handshake_error(op)
	// A handshake that completed is not failed for completing past its
	// deadline: it completed from input the socket held when the server
	// looked (_input_first), which arrived in time or was there to take.
}

// value, or fallback when value is zero.
accept_default :: proc(value, fallback: $T) -> T {
	return fallback if value == 0 else value
}
