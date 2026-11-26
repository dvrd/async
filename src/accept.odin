package async

// Accepting: a Stream over a socket the runtime already accepted and adopted,
// plain or with a non-blocking TLS server handshake.

import "core:mem"
import "core:time"
import bridge "connection"
import tls_api "tls"
import tls_credentials "tls/credentials"
import credential_store "tls/credentials/store"

// Accept_TLS_Config defaults, the TLS server's own (tls.server_async_server).
ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT :: 10 * time.Second
ACCEPT_DEFAULT_CLOSE_TIMEOUT :: time.Second
ACCEPT_DEFAULT_MAX_OWNED_BYTES :: tls_api.SERVER_ASYNC_MAX_OWNED_BYTES
ACCEPT_DEFAULT_HANDSHAKE_RECORDS :: 4096

// What a TLS server Stream offers. Everything borrowed must outlive the Stream.
Accept_TLS_Config :: struct {
	// The certificate chain and key, from credential_store_from_pem or a store
	// the host rotates. Required.
	store:                                  ^Credential_Store,
	// ALPN protocols in server preference order, such as {ALPN_H2, ALPN_HTTP1}.
	// Nil negotiates none. With require_alpn a client that offers none of them
	// fails the handshake.
	alpn:                                   []string,
	require_alpn:                           bool,
	// The handshake, which also ends at the accept_tls_begin deadline when
	// that is earlier. Zero is ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT.
	handshake_timeout:                      time.Duration,
	// The close_notify exchange of stream_close. Zero is
	// ACCEPT_DEFAULT_CLOSE_TIMEOUT.
	close_timeout:                          time.Duration,
	// Bytes the TLS server owns at once, and records one handshake may take.
	// Zero is ACCEPT_DEFAULT_MAX_OWNED_BYTES and
	// ACCEPT_DEFAULT_HANDSHAKE_RECORDS.
	max_owned_bytes, max_handshake_records: int,
	// Optional client certificates and session tickets. Borrowed.
	client_auth:                            ^Client_Auth_Config,
	tickets:                                ^Server_Ticket_Config,
	stream:                                 Stream_Config,
}

// A plain TCP Stream over socket. task is the task running this call and owns
// socket (adopt). Nothing is exchanged; the Stream is open on return.
accept_tcp :: proc(s: ^Stream, task: ^Task, socket: Socket, config: Stream_Config) -> Error {
	if error := stream_begin_check(s, task); error.kind != .None {
		return error
	}
	settings, valid := stream_config(task.runtime, config)
	if !valid {
		return {kind = .Invalid_Config}
	}
	if error := check_stream_owner(socket); error.kind != .None {
		return error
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
accept_tls_begin :: proc(s: ^Stream, task: ^Task, socket: Socket, config: Accept_TLS_Config, deadline: Deadline = {}) -> Error {
	if error := stream_begin_check(s, task); error.kind != .None {
		return error
	}
	r := task.runtime
	settings, valid := stream_config(r, config.stream)
	if !valid || config.store == nil || task.on_cancel == nil || !deadline_valid(r, deadline) {
		return {kind = .Invalid_Config}
	}
	if config.handshake_timeout < 0 ||
	   config.close_timeout < 0 ||
	   config.max_owned_bytes < 0 ||
	   config.max_handshake_records < 0 {
		return {kind = .Invalid_Config}
	}
	if error := check_stream_owner(socket); error.kind != .None {
		return error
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

	if error := stream_tls_new(s); error.kind != .None {
		return stream_unwind(s, error)
	}
	if error := stream_bind(s); error.kind != .None {
		return stream_unwind(s, error)
	}
	t, b := s._tls, s._bridge
	allocation: mem.Allocator_Error
	t.server, allocation = new(tls_api.Server_Async_Conn, s._allocator)

	if allocation != nil {
		return stream_unwind(s, {kind = .Allocation_Failed, allocation_cause = allocation})
	}

	// Lifted from Saba's tls_begin (src/core/connection.odin:817-891).
	server := tls_api.Server_Async_Config {
		store = config.store,
		handshake_timeout = accept_default(config.handshake_timeout, ACCEPT_DEFAULT_HANDSHAKE_TIMEOUT),
		close_timeout = accept_default(config.close_timeout, ACCEPT_DEFAULT_CLOSE_TIMEOUT),
		max_owned_bytes = accept_default(config.max_owned_bytes, ACCEPT_DEFAULT_MAX_OWNED_BYTES),
		max_handshake_records = accept_default(config.max_handshake_records, ACCEPT_DEFAULT_HANDSHAKE_RECORDS),
		parameters = {alpn_protocols = config.alpn, require_alpn = config.require_alpn},
		handshake = {client_auth = config.client_auth, tickets = config.tickets},
	}

	if failure := tls_api.server_async_server(
		t.server,
		bridge.stream(&b.transport),
		bridge.executor(&b.executor),
		server,
		s._allocator,
	); failure != nil {
		free(t.server, s._allocator)
		t.server = nil
		// A refused configuration (credentials, limits) is .Invalid_Config;
		// stream_failure(s).tls says which.
		return stream_unwind(s, error_from_tls(failure), failure)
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

	// The handshake's raw reads and writes end at its deadline too.
	if error := bridge.set_request_budget(&b.executor, s._deadline); error.kind != .None {
		return stream_unwind(s, error)
	}
	if failure := tls_api.server_async_handshake(t.server, &t.server_handshake, bridge.wall_budget(&b.executor));
	   failure != nil {
		return stream_unwind(s, error_from_tls(failure), failure)
	}

	return {}
}

// Advances the handshake. Call it on each resume until it stops returning
// .Pending; it drives the Stream itself (stream_drive). On .Pending call
// accept_tls_wait and return what it asks for. .None means established:
// s.protocol holds the negotiated ALPN protocol and stream_peer the client
// identity; later calls return .None again. A TLS failure is .Network_Error
// (or .Invalid_Config for a refused configuration); stream_failure(s).tls has
// the alert.
accept_tls_finish :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return {kind = .Not_Initialized}
	}
	if error := task_check(s._task); error.kind != .None {
		return error
	}
	if s.kind != .TLS_Server {
		return {kind = .Invalid_Config}
	}
	if s._phase != .Handshaking {
		return stream_phase_error(s)
	}
	if error := stream_drive(s); error.kind != .None {
		return error
	}
	t, b := s._tls, s._bridge

	if !t.handshake_done {
		if deadline_expired(s._runtime, s._deadline) {
			return stream_fail(s, {kind = .Timeout})
		}
		return {kind = .Pending}
	}
	if error := stream_handshake_error(s); error.kind != .None {
		return error
	}

	// Lift the handshake budget from the raw operations (Saba ~1003). It can
	// only change between operations; until then, run again.
	if error := bridge.set_request_budget(&b.executor, {}); error.kind != .None {
		if error.kind == .Task_Busy {
			s._yield = true
			return {kind = .Pending}
		}
		return stream_fail(s, error)
	}
	state := tls_api.server_async_connection_state(t.server)
	stream_set_protocol(s, state.negotiated_protocol)
	s._phase, s._deadline = .Open, {}

	return {}
}

// Arms what accept_tls_finish waits for, with the handshake's deadline:
// .Pending means return .Waiting, .None return .Yield, as every *_wait call.
accept_tls_wait :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return {kind = .Not_Initialized}
	}
	if error := task_check(s._task); error.kind != .None {
		return error
	}
	if s.kind != .TLS_Server {
		return {kind = .Invalid_Config}
	}

	return stream_wait(s, false, false, s._deadline)
}

@(private)
stream_server_handshake_done :: proc(op: ^tls_api.Server_Async_Handshake_Operation) {
	s := cast(^Stream)op.user_data
	t := s._tls
	t.handshake_done = true
	t.handshake_error = op.err
	t.handshake_failed = tls_api.server_async_handshake_error(op)

	if t.handshake_error == nil && t.handshake_failed == nil {
		t.handshake_error = bridge.budget_error(&s._bridge.executor)
	}
}

// A credential store holding one certificate chain and its private key, both
// PEM, for Accept_TLS_Config.store or Dial_TLS.client_credentials. The PEM is
// copied. Destroy it with credential_store_destroy once no Stream uses it.
credential_store_from_pem :: proc(chain_pem, key_pem: []u8, allocator := context.allocator) -> (^Credential_Store, Credential_Error) {
	credential, failure := tls_credentials.create(chain_pem, key_pem, {}, allocator)
	if failure != .None {
		return nil, {kind = .Credential_Failed, credential = failure}
	}
	result, error := credential_store.create({}, allocator)
	if error.kind != .None {
		tls_credentials.destroy(&credential)
		return nil, error
	}
	if error = credential_store.replace(result, &credential); error.kind != .None {
		if credential != nil {
			tls_credentials.destroy(&credential)
		}
		_ = credential_store.destroy(&result)
		return nil, error
	}

	return result, {}
}

// Closes and frees a store from credential_store_from_pem. .Busy while a TLS
// connection still holds a lease on it.
credential_store_destroy :: proc(s: ^Credential_Store) -> Credential_Error {
	if s == nil {
		return {kind = .Invalid_Store}
	}
	store := s

	return credential_store.destroy(&store)
}

// value, or fallback when value is zero.
@(private)
accept_default :: proc(value, fallback: $T) -> T {
	return fallback if value == 0 else value
}
