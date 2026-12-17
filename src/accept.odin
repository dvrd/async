package async

import "core:mem"
import "core:time"
import tls_api "tls"

ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT :: 10 * time.Second
ACCEPT_DEFAULT_CLOSE_TIMEOUT :: time.Second
ACCEPT_DEFAULT_RECORD_TIMEOUT :: 10 * time.Second
ACCEPT_DEFAULT_MAX_OWNED_BYTES :: tls_api.SERVER_ASYNC_MAX_OWNED_BYTES
ACCEPT_DEFAULT_HANDSHAKE_RECORDS :: 4096

Accept_TLS_Config :: struct {
	certificates:                           []^Certificate,
	get_certificate:                        Get_Certificate,
	get_certificate_user:                   rawptr,
	next_protos:                            []string,
	require_alpn:                           bool,
	handshake_timeout:                      time.Duration,
	close_timeout:                          time.Duration,
	record_timeout:                         time.Duration,
	max_owned_bytes, max_handshake_records: int,
	client_auth:                            ^Client_Auth_Config,
	tickets:                                ^Server_Ticket_Config,
	stream:                                 Stream_Config,
}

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

accept_tls_begin :: proc(
	s: ^Stream,
	task: ^Task,
	socket: Socket,
	config: Accept_TLS_Config,
	deadline: Deadline = {},
) -> Error {
	return accept_tls_begin_records(s, task, socket, config, {}, deadline)
}

accept_tls_begin_records :: proc(
	s: ^Stream,
	task: ^Task,
	socket: Socket,
	config: Accept_TLS_Config,
	records: TLS_Records,
	deadline: Deadline = {},
	slot: ^Stream_Slot = nil,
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
		_slot      = slot,
	}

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
	if allocation := stream_tls_server_new(t, s._allocator); allocation != nil {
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
		keys = &slot.keys if slot != nil else nil,
	}

	if failure := tls_api.server_async_server(
		t.server,
		connection_stream(&b.transport),
		connection_executor(&b.executor),
		server,
		s._allocator,
	); failure != nil {
		stream_tls_server_free(t, s._allocator)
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

HANDSHAKE_DEADLINE_PASSES :: 1024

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
}

accept_default :: proc(value, fallback: $T) -> T {
	return fallback if value == 0 else value
}
