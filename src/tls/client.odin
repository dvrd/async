package tls

import "core:crypto"
import "core:crypto/aead"
import "core:crypto/x509"
import "core:io"
import "core:mem"
import trans "core:net"
import "core:os"
import "core:time"

Config :: struct {
	server_name:       string,
	root_cas:          []^x509.Certificate,
	handshake_timeout: time.Duration,
	next_protos: []string,
	session:              ^Session,
	client_session_cache: ^Session_Cache,
	remember_tickets:     bool,
	early_data: ^Early_Data_Policy,
	certificates: []^Certificate,
	get_client_certificate:      Get_Client_Certificate,
	get_client_certificate_user: rawptr,
	offer: Client_Offer,
	_cipher_suites: []Cipher_Suite,
	_groups: []Named_Group,
	insecure_skip_verify: bool,
	key_log_writer: ^os.File,
	no_system_roots: bool,
}

Client_Error :: enum {
	None,
	Nil_Connection,
	Already_Initialized,
	Invalid_Transport,
	Missing_Server_Name,
	Invalid_Server_Name,
	Missing_Trust_Roots,
	Invalid_Trust_Root,
	Invalid_Timeout,
	Invalid_ALPN,
	Invalid_Client_Certificate,
	Invalid_Offer,
}

Conn_Phase :: enum {
	Uninitialized,
	Handshake_Pending,
	Awaiting_Server_Hello,
	Hello_Retry_Received,
	Server_Hello_Received,
	Handshake_Keys_Ready,
	Server_Finished_Received,
	Established,
	Failed,
	Closed,
}

Conn :: struct {
	transport:                    trans.Connection,
	defer_key_updates:            bool,
	upstream_client:              bool,
	tls13_only:                   bool,
	send_ended:                   bool,
	config:                       Config,
	phase:                        Conn_Phase,
	client_hello:                 [MAX_CLIENT_HELLO_SIZE]u8,
	client_hello_size:            int,
	legacy_session_id:            [LEGACY_SESSION_ID_SIZE]u8,
	legacy_session_id_size:       int,
	ccs_sent:                     bool,
	ccs_received:                 int,
	ignored_ccs:                  int,
	alert_wire:                   [HANDSHAKE_ALERT_WIRE_SIZE]u8,
	alert_size:                   int,
	alert_staged:                 bool,
	peer_alerted:                 bool,
	ephemeral:                    Ephemeral_Keys,
	client_hello_error:           Error,
	server_hello:                 [MAX_UPSTREAM_SERVER_HELLO_SIZE]u8,
	server_hello_size:            int,
	server_parameters:            Server_Hello,
	server_hello_error:           Error,
	keys:                         Handshake_Keys,
	secrets:                      Connection_Secrets,
	handshake_send:               Record_Protection,
	handshake_receive:            Record_Protection,
	handshake_keys_error:         Error,
	handshake_record_error:       Error,
	server_handshake_header:      [4]u8,
	server_handshake_header_used: int,
	server_handshake_remaining:   int,
	server_handshake_type:        u8,
	application:                  Application_State,
	handshake_error:              Error,
	handshake_complete:           bool,
	alpn_selected:                [MAX_ALPN_PROTOCOL_SIZE]u8,
	alpn_selected_size:           int,
	tcp:                          trans.TCP_Connection,
	retry_transcript:             [MAX_RETRY_TRANSCRIPT_SIZE]u8,
	retry_transcript_size:        int,
	retry_message_hash_size:      int,
	retry_group:                  Named_Group,
	retry_client_hello:           [MAX_RETRY_CLIENT_HELLO_SIZE]u8,
	retry_client_hello_size:      int,
	system_roots:                 ^Cert_Pool,
	allocator:                    mem.Allocator,
	tls12:                        TLS12_Client,
	psk_offered:                  bool,
	psk_selected:                 bool,
	offered_session:              ^Session,
	offered:                      Session,
	peer_not_after:               time.Time,
 session_identity:[32]u8,
 session_roots_identity:[32]u8,
 session_identity_present,session_identity_valid:bool,
	early_offered:                bool,
	early_accepted:               bool,
	early_rejected:               bool,
	early_effect_done:            bool,
	resumption_master:            [MAX_TRANSCRIPT_HASH_SIZE]u8,
	have_resumption_master:       bool,
	server_finished_transcript:   Handshake_Transcript,
	have_server_finished_transcript: bool,
	application_transcript:       Handshake_Transcript,
	client_finished_hash:         [MAX_TRANSCRIPT_HASH_SIZE]u8,
	have_client_finished_hash:    bool,
	client_auth_requested: bool,
	client_auth_used: bool,
	client_auth_schemes: [32]u16,
	client_auth_scheme_count: int,
	client_auth_context: [255]u8,
	client_auth_context_size: int,
	client_auth_flight: []u8,
	client_auth_offset: int,
}

engine_config_validate :: proc(config: Config) -> Client_Error {
	for cert in config.certificates {
		if cert == nil do return .Invalid_Client_Certificate
	}

	if config.handshake_timeout < 0 {
		return .Invalid_Timeout
	}

	if len(config.server_name) == 0 {
		return .Missing_Server_Name
	}

	if !server_name_valid(config.server_name) {
		return .Invalid_Server_Name
	}

	if raw_data(config.root_cas) == nil && !config_roots_optional(config) {
		return .Missing_Trust_Roots
	}

	for root in config.root_cas {
		if root == nil do return .Invalid_Trust_Root
	}

	if _, valid := alpn_protocols_size(config.next_protos); !valid { return .Invalid_ALPN }

	if !config_offer_valid(config) {
		return .Invalid_Offer
	}

	return .None
}

engine_client :: proc(
	conn: ^Conn,
	underlying: trans.Connection,
	config: Config,
	allocator := context.allocator,
) -> Client_Error {
	if conn == nil do return .Nil_Connection

	if conn.phase != .Uninitialized {
		return .Already_Initialized
	}

	if !trans.connection_valid(underlying) do return .Invalid_Transport

	settings, roots, trust_error := client_trust(config, allocator)

	if trust_error != .None {
		return trust_error
	}

	if err := alpn_tcp_rejects_h3(settings.next_protos); err != .None {
		return err
	}

	conn^ = {
		transport = underlying,
		config    = settings,
		phase     = .Handshake_Pending,
		allocator = allocator,
	}

	conn.system_roots = roots
	return .None
}

config_roots_optional :: proc(config: Config) -> bool {
	return config.insecure_skip_verify || config.no_system_roots
}

client_trust :: proc(
	config: Config,
	allocator: mem.Allocator,
) -> (
	settings: Config,
	roots: ^Cert_Pool,
	err: Client_Error,
) {
	settings = config
	if len(settings.root_cas) == 0 && !config_roots_optional(config) {
		if raw_data(settings.root_cas) == nil {
			return {}, nil, .Missing_Trust_Roots
		}

		shared := system_roots_cache_get(&system_roots_cache)

		if shared == nil {
			return {}, nil, .Missing_Trust_Roots
		}

		settings.root_cas = shared.roots[:shared.count]
		roots = shared
	}

	if validate_error := engine_config_validate(settings); validate_error != .None {
		return {}, nil, validate_error
	}

	return settings, roots, .None
}

system_roots_release :: proc(conn: ^Conn) {
	if conn == nil || conn.system_roots == nil do return
	conn.config.root_cas = nil
	conn.system_roots = nil
}

engine_dial :: proc(
	conn: ^Conn,
	host: string,
	port: int,
	config: Config,
	allocator := context.allocator,
) -> Error {
	if conn == nil || conn.phase != .Uninitialized {
		return General_Error.Invalid_State
	}

	settings := config

	if settings.server_name == "" {
		settings.server_name = host
	}

	if err := engine_config_validate(settings); err != .None {
		return err
	}

	if err := alpn_tcp_rejects_h3(settings.next_protos); err != .None {
		return err
	}

	socket, dial_err := trans.dial_tcp(host, port)

	if dial_err != nil {
		if refused, is_dial := dial_err.(trans.Dial_Error); is_dial {
			return refused
		}

		return General_Error.Name_Resolution_Failed
	}

	underlying := tcp_transport(&conn.tcp)

	if err := engine_client(conn, underlying, settings, allocator); err != .None {
		trans.close(socket)
		return err
	}

	conn.tcp = {
		socket = socket,
	}

	if err := engine_handshake(conn); err != nil {
		engine_close(conn)
		return err
	}

	return {}
}

Connection_State :: struct {
	handshake_complete: bool,
	version:            u16,
	cipher_suite:       Cipher_Suite,
	tls12_cipher_suite: u16,
	server_name:        string,
	negotiated_protocol: string,
	peer_identity: Peer_Identity,
	resumed:bool,
}

connection_state :: proc(conn: ^Conn) -> Connection_State {
	if conn == nil do return {}

	protocol: string
	if conn.phase == .Established && conn.handshake_complete {
		protocol = string(conn.alpn_selected[:conn.alpn_selected_size])
	}

	tls12_cipher_suite: u16
	if conn.tls12.negotiated {
		tls12_cipher_suite = conn.tls12.cipher
	}

	return {
		handshake_complete = conn.handshake_complete,
		resumed=conn.handshake_complete&&conn.psk_selected,
		version = conn.server_parameters.version,
		cipher_suite = conn.server_parameters.cipher_suite,
		tls12_cipher_suite = tls12_cipher_suite,
		server_name = conn.config.server_name,
		negotiated_protocol = protocol,
	}
}

engine_set_read_deadline :: proc(conn: ^Conn, deadline: time.Time) -> trans.Network_Error {
	if conn == nil || conn.phase == .Uninitialized {
		return trans.Connection_Error.Invalid_Connection
	}

	if conn.phase == .Closed do return trans.Connection_Error.Closed

	return trans.set_read_deadline(conn.transport, deadline)
}

engine_set_write_deadline :: proc(conn: ^Conn, deadline: time.Time) -> trans.Network_Error {
	if conn == nil || conn.phase == .Uninitialized {
		return trans.Connection_Error.Invalid_Connection
	}

	if conn.phase == .Closed do return trans.Connection_Error.Closed

	return trans.set_write_deadline(conn.transport, deadline)
}

engine_set_deadline :: proc(conn: ^Conn, deadline: time.Time) -> trans.Network_Error {
	if conn == nil || conn.phase == .Uninitialized {
		return trans.Connection_Error.Invalid_Connection
	}

	if conn.phase == .Closed do return trans.Connection_Error.Closed

	return trans.set_deadline(conn.transport, deadline)
}

engine_abort :: proc(conn: ^Conn) -> Error {
	if conn == nil || conn.phase == .Uninitialized {
		return .Invalid_State
	}

	if conn.phase == .Closed do return {}

	conn.phase = .Closed
	alpn_clear(conn)
	application_clear(&conn.application)
	handshake_keys_clear(conn)
	if err := conn.transport.close(conn.transport.data); err != nil {
		return err
	}

	return {}
}

Async_Handshake_Operation :: struct {
	callback:  proc(op: ^Async_Handshake_Operation),
	user_data: rawptr,
	pending:   bool,
	err:       trans.Network_Error,
	result:    Error,
}

Async_Conn :: struct {
	protocol:                                                          Conn,
	transport:                                                         trans.Async_Connection,
	executor:                                                          trans.Async_Executor,
	allocator:                                                         mem.Allocator,
	initialized, queued, closing, transport_closing, transport_closed: bool,
	abandoned:                                                         bool,
	notify_allowed, notify_sent:                                       bool,
	failure:                                                           trans.Network_Error,
	write_failure:                                                     trans.Network_Error,
	io_error:                      Error,
	close_error:                   trans.Network_Error,
	handshake_op:                  ^Async_Handshake_Operation,
	handshake_deadline:            time.Time,
	flight:                        []u8,
	flight_used:                   int,
	hello:                         [MAX_SERVER_HELLO_MESSAGE_SIZE]u8,
	hello_used, ignored_ccs:       int,
	finishing:                     bool,
	read_op, write_op, close_op:   ^trans.Async_Operation,
	read_buffer, write_buffer:     []u8,
	read_deadline, write_deadline: time.Time,
	read_cancel, write_cancel:     bool,
	rx, tx, shutdown:              trans.Async_Operation,
	rx_wire:                       [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8,
	rx_plain:                      [MAX_CIPHERTEXT_SIZE]u8,
	rx_used, rx_expected:          int,
	rx_error:                      trans.Network_Error,
	tx_wire:                       [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8,
	tx_size, tx_plain_count:       int,
	tx_kind:                       Async_Send_Kind,
	tx_done:                       bool,
	useless_records:                                                   int,
}

async_connection_state :: proc(conn: ^Async_Conn) -> Connection_State {
	if conn == nil {return {}}
	return connection_state(&conn.protocol)
}

Async_Send_Kind :: enum {
	None,
	Hello,
	Retry,
	Finished,
	Client_Auth,
	Data,
	Key_Update,
	Notify,
	Alert,
}

engine_async_client :: proc(
	conn: ^Async_Conn,
	underlying: trans.Async_Connection,
	executor: trans.Async_Executor,
	config: Config,
	allocator := context.allocator,
) -> Client_Error {
	if conn == nil do return .Nil_Connection
	if conn.initialized do return .Already_Initialized
	if underlying.submit == nil { return .Invalid_Transport }
	if underlying.cancel == nil { return .Invalid_Transport }
	if executor.schedule == nil { return .Invalid_Transport }

	settings, roots, trust_error := client_trust(config, allocator)

	if trust_error != .None do return trust_error
	if err := alpn_tcp_rejects_h3(settings.next_protos); err != .None {
		return err
	}

	conn^ = {
		initialized = true,
		transport = underlying,
		executor = executor,
		allocator = allocator,
		protocol = {
			config = settings,
			phase = .Handshake_Pending,
			defer_key_updates = true,
			tls13_only = true,
			system_roots = roots,
			allocator = allocator,
		},
	}

	conn.rx = {
		callback  = async_receive_done,
		user_data = conn,
	}

	conn.tx = {
		callback  = async_send_done,
		user_data = conn,
	}

	conn.shutdown = {
		callback  = async_shutdown_done,
		user_data = conn,
	}

	return .None
}

engine_async_handshake :: proc(
	conn: ^Async_Conn,
	op: ^Async_Handshake_Operation,
	deadline := time.Time{},
) -> trans.Network_Error {
	if conn == nil || !conn.initialized do return trans.Connection_Error.Invalid_Connection
	if op == nil || op.callback == nil do return trans.Connection_Error.Invalid_Operation
	if conn.closing || conn.transport_closed do return trans.Connection_Error.Closed
	if op.pending || conn.handshake_op != nil do return trans.Connection_Error.Operation_Pending
	if conn.protocol.phase != .Handshake_Pending &&
	   conn.protocol.phase != .Established {
		return trans.Connection_Error.Protocol_Failed
	}

	op.pending, op.err, op.result = true, {}, {}
	conn.handshake_op = op
	timeout := conn.protocol.config.handshake_timeout
	now := time.now()

	if deadline == (time.Time{}) {
		if timeout == 0 do timeout = 10 * time.Second
		conn.handshake_deadline = time.time_add(now, timeout)
	} else {
		conn.handshake_deadline = handshake_cutoff(timeout, deadline, now)
	}

	async_queue(conn)
	return {}
}

engine_async_cancel_handshake :: proc(conn: ^Async_Conn) -> trans.Network_Error {
	if conn == nil || !conn.initialized do return trans.Connection_Error.Invalid_Connection
	if conn.handshake_op == nil || conn.protocol.phase == .Established do return {}
	async_terminal(conn, trans.Connection_Error.Cancelled, {})
	return {}
}

async_connection :: proc(conn: ^Async_Conn) -> trans.Async_Connection {
	if conn == nil || !conn.initialized do return {}
	return { data = conn, submit = async_submit, cancel = async_cancel }
}

engine_async_failure :: proc(conn: ^Async_Conn) -> Error {
	if conn == nil do return .Invalid_State
	return conn.io_error
}

async_submit :: proc(
	data: rawptr,
	op: ^trans.Async_Operation,
	kind: trans.Async_Operation_Kind,
	buffer: []u8,
	tick: time.Tick,
) -> trans.Network_Error {
	conn := cast(^Async_Conn)data
	deadline := deadline_time(tick)

	if kind != .Close && !conn.closing && conn.failure != nil do return conn.failure
	if conn.closing { return trans.Connection_Error.Closed }
	if conn.transport_closed && kind != .Close { return trans.Connection_Error.Closed }

	if kind != .Close {
		if kind == .Write && conn.write_failure != nil do return conn.write_failure
		if conn.protocol.phase != .Established do return trans.Connection_Error.Invalid_Connection
	}

	switch kind {
	case .Read:
		if conn.read_op != nil do return trans.Connection_Error.Operation_Pending
		conn.read_op, conn.read_buffer, conn.read_deadline, conn.read_cancel =
			op, buffer, deadline, false
	case .Write:
		if conn.write_op != nil do return trans.Connection_Error.Operation_Pending
		conn.write_op, conn.write_buffer, conn.write_deadline, conn.write_cancel =
			op, buffer, deadline, false
	case .Close:
		conn.close_op = op
		conn.closing = true
		conn.notify_allowed =
			conn.protocol.phase == .Established &&
			conn.failure == nil &&
			conn.write_failure == nil &&
			!conn.tx.pending &&
			!conn.tx_done
	}

	op.kind, op.pending, op.result, op._owner = kind, true, {}, conn
	async_queue(conn)
	return {}
}

async_cancel :: proc(data: rawptr, op: ^trans.Async_Operation) -> trans.Network_Error {
	conn := cast(^Async_Conn)data

	if !op.pending do return {}
	if op._owner != conn || op.kind == .Close do return trans.Connection_Error.Invalid_Operation
	if op == conn.read_op {
		conn.read_cancel = true
		if conn.rx.pending do trans.async_cancel(conn.transport, &conn.rx)
	} else if op == conn.write_op {
		conn.write_cancel = true
		if conn.tx.pending && conn.tx_kind == .Data do trans.async_cancel(conn.transport, &conn.tx)
	} else {
		return trans.Connection_Error.Invalid_Operation
	}

	async_queue(conn)
	return {}
}

async_queue :: proc(conn: ^Async_Conn) {
	if !conn.queued {
		conn.queued = true
		conn.executor.schedule(conn.executor.data, async_pump, conn)
	}
}

async_pump :: proc(data: rawptr) {
	conn := cast(^Async_Conn)data

	if conn.abandoned do return
	conn.queued = false
	if conn.tx_done {
		conn.tx_done = false
		async_send_process(conn)
	}

	if conn.closing || conn.failure != nil {
		async_shutdown_drive(conn)
		return
	}

	if conn.protocol.phase != .Established {
		if conn.handshake_op != nil do async_handshake_drive(conn)
	} else {
		if conn.handshake_op != nil do async_handshake_complete(conn, {})
		if !conn.closing && conn.failure == nil do async_application_drive(conn)
	}
}

async_terminal :: proc(conn: ^Async_Conn, error: trans.Network_Error, details: Error) {
	if conn.failure == nil {
		conn.failure = error
		if conn.write_failure == nil do conn.io_error = details
		if conn.handshake_op != nil && conn.protocol.handshake_error == nil {
			conn.protocol.handshake_error = Protocol_Error.Internal_Error
		}

		conn.protocol.phase = .Failed
		alpn_clear(&conn.protocol)
		crypto.zero_explicit(
			&conn.protocol.resumption_master,
			size_of(conn.protocol.resumption_master),
		)
		conn.protocol.have_resumption_master = false
		crypto.zero_explicit(
			&conn.protocol.server_finished_transcript,
			size_of(conn.protocol.server_finished_transcript),
		)
		conn.protocol.have_server_finished_transcript = false
	}

	async_queue(conn)
}

async_protocol_fail :: proc(conn: ^Async_Conn, details: Error) {
	p := &conn.protocol

	if p.phase != .Established {
		async_handshake_alert_send(conn, details)
	} else if conn.failure == nil &&
	          conn.write_failure == nil &&
	          !conn.tx.pending &&
	          !conn.tx_done {
		description := error_to_alert(socket_recv_error(p, details))
		content := [2]u8{ u8(alert_to_level(description)), u8(description) }
		size, seal_error := engine_record_seal(
			&p.application.send,
			conn.tx_wire[:],
			.Alert,
			content[:],
		)

		if seal_error == nil {
			async_send_start(conn, .Alert, size, time.time_add(time.now(), time.Second))
		}
	}

	async_terminal(conn, trans.Connection_Error.Protocol_Failed, details)
}

async_write_terminal :: proc(conn: ^Async_Conn, error: trans.Network_Error, details: Error) {
	if conn.failure == nil && conn.write_failure == nil {
		conn.write_failure = error
		conn.io_error = details
	}

	conn.notify_allowed = false
	async_queue(conn)
}

async_emit :: proc(
	conn: ^Async_Conn,
	kind: trans.Async_Operation_Kind,
	error: trans.Network_Error,
) {
	op := conn.read_op if kind == .Read else conn.write_op

	if op == nil do return
	if kind == .Read {
		conn.read_op = nil; conn.read_buffer = nil
	} else {
		conn.write_op = nil; conn.write_buffer = nil
	}

	op.result.err, op.pending, op._owner = error, false, nil
	op.callback(op)
}

async_handshake_complete :: proc(conn: ^Async_Conn, error: trans.Network_Error) {
	op := conn.handshake_op

	if op == nil do return
	conn.handshake_op = nil
	op.pending, op.err, op.result = false, error, conn.protocol.handshake_error
	op.callback(op)
}

async_shutdown_drive :: proc(conn: ^Async_Conn) {
	if conn.rx.pending do trans.async_cancel(conn.transport, &conn.rx)
	if conn.tx.pending {
		if conn.tx_kind != .Notify && conn.tx_kind != .Alert {
			trans.async_cancel(conn.transport, &conn.tx)
		}

		return
	}

	if conn.rx.pending do return
	error := conn.failure

	if conn.closing do error = trans.Connection_Error.Closed
	async_handshake_complete(conn, error)
	inbound := &conn.protocol.application

	if !conn.closing &&
	   conn.read_op != nil &&
	   len(conn.read_buffer) > 0 &&
	   inbound.inbound_at < inbound.inbound_size {
		n := copy(conn.read_buffer, inbound.inbound[inbound.inbound_at:inbound.inbound_size])
		inbound.inbound_at += n
		conn.read_op.result.count = n
		async_emit(conn, .Read, {})
	}

	async_emit(conn, .Read, error)
	async_emit(conn, .Write, error)
	if conn.closing &&
	   conn.notify_allowed &&
	   !conn.notify_sent &&
	   conn.failure == nil &&
	   conn.write_failure == nil {
		size, seal_error := engine_record_seal(
			&conn.protocol.application.send,
			conn.tx_wire[:],
			.Alert,
			[]u8{ 1, 0 },
		)
		conn.notify_allowed = false
		if seal_error == nil {
			async_send_start(conn, .Notify, size, time.time_add(time.now(), time.Second))
			return
		}
	}

	if !conn.transport_closing {
		conn.transport_closing = true
		close_error := trans.async_close(conn.transport, &conn.shutdown)

		if close_error != nil {
			conn.close_error = close_error; conn.transport_closed = true
		}
	}

	if !conn.transport_closed || conn.queued do return
	async_cleanup(conn)
	if conn.close_op != nil {
		op := conn.close_op
		conn.close_op = nil
		conn.protocol.phase = .Closed
		op.pending, op._owner, op.result.err = false, nil, conn.close_error
		op.callback(op)
	}
}

async_cleanup :: proc(conn: ^Async_Conn) {
	alpn_clear(&conn.protocol)
	application_clear(&conn.protocol.application)
	handshake_keys_clear(&conn.protocol)
	crypto.zero_explicit(&conn.rx_wire, size_of(conn.rx_wire))
	crypto.zero_explicit(&conn.tx_wire, size_of(conn.tx_wire))
	crypto.zero_explicit(&conn.rx_plain, size_of(conn.rx_plain))
	if conn.flight != nil {
		crypto.zero_explicit(raw_data(conn.flight), len(conn.flight))
		delete(conn.flight, conn.allocator); conn.flight = nil
	}
}

engine_async_abandon :: proc(conn: ^Async_Conn) {
	if conn == nil || !conn.initialized || conn.abandoned do return
	conn.abandoned = true
	async_cleanup(conn)
	closed := trans.Network_Error(trans.Connection_Error.Closed)

	if op := conn.handshake_op; op != nil {
		op.pending, op.err = false, closed
		conn.handshake_op = nil
	}

	for slot in ([3]^^trans.Async_Operation{ &conn.read_op, &conn.write_op, &conn.close_op }) {
		if op := slot^; op != nil {
			op.pending, op._owner, op.result = false, nil, { err = closed }
			slot^ = nil
		}
	}

	for op in ([3]^trans.Async_Operation{ &conn.rx, &conn.tx, &conn.shutdown }) {
		op.pending, op._owner, op._backend = false, nil, nil
	}

	conn.read_buffer, conn.write_buffer = nil, nil
	conn.closing, conn.transport_closing, conn.transport_closed = true, true, true
	conn.queued, conn.tx_done, conn.notify_allowed = true, false, false
	conn.protocol.phase = .Closed
	if conn.failure == nil do conn.failure = closed
}

async_shutdown_done :: proc(op: ^trans.Async_Operation) {
	conn := cast(^Async_Conn)op.user_data
	conn.transport_closed = true
	if conn.close_error == nil do conn.close_error = op.result.err
	async_queue(conn)
}

MAX_NEW_SESSION_TICKET_BODY_SIZE :: 4 + 4 + 1 + 255 + 2 + 65535 + 2 + 65534
MAX_NON_APPLICATION_RECORDS :: 1024
UPSTREAM_MAX_USELESS_RECORDS :: 16
NEW_SESSION_TICKET_TYPE :: cast(u8)4

Application_State :: struct {
	initialized:                                  bool,
	send, receive:                                Record_Protection,
	secrets:                                      Connection_Secrets,
	inbound:                                      [MAX_INNER_PLAINTEXT_SIZE]u8,
	inbound_at, inbound_size:                     int,
	post_handshake:                               [4 + MAX_NEW_SESSION_TICKET_BODY_SIZE]u8,
	post_used, post_expected:                     int,
	peer_closed:                                  bool,
	key_update_pending:                           bool,
	peer_rekey_asked:                             bool,
	peer_rekey_gen:                               u64,
	failure:                                      Error,
	resumption_secret:                            [MAX_TRANSCRIPT_HASH_SIZE]u8,
	resumption_secret_size:                       int,
	have_resumption:                              bool,
}

application_init :: proc {
	application_init_schedule,
	application_init_secrets,
}

application_init_schedule :: proc(
	state: ^Application_State,
	secrets: ^Connection_Secrets,
	resumption_master: []u8 = nil,
) {
	if state == nil || secrets == nil {
		return
	}

	application_clear(state)
	state.secrets = secrets^
	secrets.unsafe_secret_logger = nil
	record_protection_init(&state.send, &state.secrets.client_aead)
	record_protection_init(&state.receive, &state.secrets.server_aead)
	aead.reset(&secrets.client_aead.ctx)
	aead.reset(&secrets.server_aead.ctx)

	if len(resumption_master) > 0 {
		state.resumption_secret_size = copy(state.resumption_secret[:], resumption_master)
		state.have_resumption = true
	}

	state.initialized = true
}

application_init_secrets :: proc(
	state: ^Application_State,
	secrets: Application_Secrets,
	resumption_master: [32]u8 = {},
	remember: bool = false,
) {
	if state == nil {
		return
	}

	local := secrets
	defer crypto.zero_explicit(&local, size_of(local))

	application_clear(state)
	schedule_load_secret(
		&state.secrets,
		.TLS_AES_128_GCM_SHA256,
		local.client_traffic_secret[:],
		true,
	)
	copy(state.secrets.server_secret[:], local.server_traffic_secret[:])
	record_protection_init(&state.send, local.client_key, local.client_iv)
	record_protection_init(&state.receive, local.server_key, local.server_iv)

	if remember {
		master := resumption_master
		state.resumption_secret_size = copy(state.resumption_secret[:], master[:])
		state.have_resumption = true
	}

	state.initialized = true
}

application_clear :: proc(state: ^Application_State) {
	if state != nil {
		clear_connection_secrets(&state.secrets)
		crypto.zero_explicit(state, size_of(Application_State))
	}
}

engine_read :: proc(conn: ^Conn, dst: []u8) -> (received: int, error: Error) {
	if err := application_ensure(conn); err != nil {
		return 0, err
	}

	if conn.tls12.negotiated do return tls12_application_read(conn, dst)

	received, error = application_read_records(conn, dst)
	if error != nil && error != .Close_Notify {
		return 0, application_fail(conn, error)
	}

	if error == nil && application_peer_rekey_due(&conn.application) {
		if update_error := application_send_key_update(conn, .Update_Requested);
		   update_error != nil {
			return received, application_fail(conn, update_error)
		}

		application_peer_rekey_asked(&conn.application)
	}

	return received, error
}

application_read_records :: proc(conn: ^Conn, dst: []u8) -> (received: int, error: Error) {
	if len(dst) == 0 {
		return 0, {}
	}

	state := &conn.application

	if state.inbound_at < state.inbound_size {
		count := copy(dst, state.inbound[state.inbound_at:state.inbound_size])
		state.inbound_at += count
		return count, {}
	}

	if state.peer_closed {
		return 0, .Close_Notify
	}

	limit := MAX_NON_APPLICATION_RECORDS

	if conn.upstream_client {
		limit = UPSTREAM_MAX_USELESS_RECORDS
	}

	for useless := 0; useless < limit; useless += 1 {
		content_type, content, record_err := application_record_read(conn)

		if record_err != nil {
			return 0, record_err
		}

		if state.post_used > 0 && content_type != .Handshake {
			return 0, .Interleaved_Record
		}

		#partial switch content_type {
		case .Application_Data:
			if len(content) == 0 {
				continue
			}

			state.inbound_at = copy(dst, content)
			state.inbound_size = len(content)
			return state.inbound_at, {}
		case .Alert:
			if alert_error := application_alert_apply(state, content); alert_error != nil {
				return 0, alert_error
			}
		case .Handshake:
			if err := application_post_handshake(conn, content); err != nil {
				return 0, err
			}
		case:
			return 0, .Unexpected_Content_Type
		}
	}

	return 0, io.Error.No_Progress
}

application_alert_read :: proc(conn: ^Conn, content: []u8) -> Error {
	err := application_alert_apply(&conn.application, content)

	if _, alerted := err.(Protocol_Error); alerted && err != .Close_Notify {
		return application_fail(conn, err)
	}

	return err
}

application_alert_apply :: proc(state: ^Application_State, content: []u8) -> Error {
	switch content[1] {
	case 0:
		state.peer_closed = true
		record_protection_clear(&state.receive)
		crypto.zero_explicit(&state.secrets.server_secret, size_of(state.secrets.server_secret))
		return .Close_Notify
	case 90:
		return {}
	}

	return peer_alert_error(content[0], content[1])
}

engine_write :: proc(conn: ^Conn, src: []u8) -> (written: int, error: Error) {
	if err := application_ensure(conn); err != nil {
		return 0, err
	}

	if conn.tls12.negotiated do return tls12_application_write(conn, src)

	if conn.application.key_update_pending {
		if err := application_send_key_update(conn); err != nil {
			return 0, application_fail(conn, err)
		}

		conn.application.key_update_pending = false
	}

	written, error = application_write_records(conn, src)
	if error != nil {
		return written, application_fail(conn, error)
	}

	return written, {}
}

application_write_records :: proc(conn: ^Conn, src: []u8) -> (written: int, error: Error) {
	for written < len(src) {
		if application_send_key_exhausted(&conn.application) {
			if err := application_send_key_update(conn); err != nil {
				return written, err
			}
		}

		count := min(MAX_PLAINTEXT_SIZE, len(src) - written)

		if _, err := application_record_write(conn, .Application_Data, src[written:][:count]);
		   err != nil {
			return written, err
		}

		written += count
	}

	return written, {}
}

engine_close :: proc(conn: ^Conn) -> Error {
	if conn == nil do return .Invalid_State

	if conn.phase == .Closed do return {}

	if conn.phase == .Uninitialized {
		return .Invalid_State
	}

	err: Error
	if conn.phase == .Established && conn.application.initialized && !conn.send_ended {
		alert := [?]u8{ 1, 0 }

		if conn.tls12.negotiated {
			err = tls12_application_close_notify(conn)
		} else {
			_, err = application_record_write(conn, .Alert, alert[:])
		}
	}

	conn.phase = .Closed
	alpn_clear(conn)
	application_clear(&conn.application)
	handshake_keys_clear(conn)
	transport_err := conn.transport.close(conn.transport.data)

	if err == nil && transport_err != nil {
		err = transport_err
	}

	return err
}

application_ensure :: proc(conn: ^Conn) -> Error {
	if conn == nil do return .Invalid_State

	if conn.phase == .Closed do return io.Error.Closed

	if conn.phase == .Uninitialized {
		return .Invalid_State
	}

	if conn.application.failure != nil {
		return conn.application.failure
	}

	if conn.phase != .Established {
		if err := engine_handshake(conn); err != nil {
			return application_fail(conn, err)
		}
	}

	if !conn.application.initialized {
		return .Invalid_State
	}

	return {}
}

application_record_write :: proc(
	conn: ^Conn,
	content_type: TLS_Content_Type,
	content: []u8,
) -> (
	written: int,
	error: Error,
) {
	wire: [RECORD_HEADER_SIZE + MAX_INNER_PLAINTEXT_SIZE + GCM_TAG_SIZE]u8
	size, protection_err := engine_record_seal(
		&conn.application.send,
		wire[:],
		content_type,
		content,
	)

	if protection_err != nil {
		return 0, .Seal_Failed
	}

	transport_err: trans.Network_Error
	written, transport_err = trans.write_all(conn.transport, wire[:size])
	if transport_err != nil {
		return written, transport_err
	}

	return written, nil
}

application_record_read :: proc(conn: ^Conn) -> (TLS_Content_Type, []u8, Error) {
	wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
	wire_size, wire_error := application_record_wire_read(conn, wire[:])

	if wire_error != nil do return {}, nil, wire_error
	content_type, content, protection_err := engine_record_open(
		&conn.application.receive,
		conn.application.inbound[:],
		wire[:wire_size],
	)
	if protection_err != nil {
		return {}, nil, protection_err
	}

	return content_type, content, {}
}

application_record_wire_read :: proc(conn: ^Conn, wire: []u8) -> (received: int, error: Error) {
	header_err: trans.Network_Error
	received, header_err = trans.read_exact(conn.transport, wire[:RECORD_HEADER_SIZE])
	if header_err != nil {
		return received, header_err
	}

	header_bytes: [RECORD_HEADER_SIZE]u8
	copy(header_bytes[:], wire[:RECORD_HEADER_SIZE])
	header, header_decode_err := record_header_decode(header_bytes)

	if header_decode_err != nil {
		return received, header_decode_err
	}

	if header.content_type != .Application_Data {
		return received, .Unexpected_Content_Type
	}

	if cast(int)header.length > MAX_CIPHERTEXT_SIZE {
		return received, .Record_Oversized
	}

	body_count, body_err := trans.read_exact(
		conn.transport,
		wire[RECORD_HEADER_SIZE:][:cast(int)header.length],
	)
	received += body_count
	if body_err != nil {
		return received, body_err
	}

	return received, nil
}

application_post_handshake :: proc(conn: ^Conn, content: []u8) -> Error {
	state := &conn.application

	if conn.upstream_client && len(content) < 4 {
		return .Record_Boundary_Violation
	}

	at := 0

	for at < len(content) {
		if state.post_used < 4 {
			count := min(4 - state.post_used, len(content) - at)
			copy(state.post_handshake[state.post_used:], content[at:][:count])
			state.post_used += count
			at += count
			if state.post_used < 4 do return {}

			if header_error := application_post_header_validate(state);
			   header_error != nil {
				return header_error
			}
		}

		count := min(state.post_expected - state.post_used, len(content) - at)
		copy(state.post_handshake[state.post_used:], content[at:][:count])
		state.post_used += count
		at += count
		if state.post_used < state.post_expected {
			if conn.upstream_client && state.post_handshake[0] == u8(Handshake_Type.Key_Update) {
				return .Record_Boundary_Violation
			}

			return {}
		}

		message := state.post_handshake[:state.post_expected]

		if message_error := application_post_message(conn, message, at == len(content));
		   message_error != nil {
			return message_error
		}

		crypto.zero_explicit(raw_data(message), len(message))
		state.post_used, state.post_expected = 0, 0
	}

	return {}
}

application_post_message :: proc(conn: ^Conn, message: []u8, record_ended: bool) -> Error {
	state := &conn.application

	if message[0] == cast(u8)Handshake_Type.Key_Update {
		if !record_ended {
			return .Record_Boundary_Violation
		}

		if message[4] > u8(Key_Update_Request.Update_Requested) {
			return .Invalid_Post_Handshake
		}

		update_connection_secret(&state.secrets, false)
		record_protection_init(&state.receive, &state.secrets.server_aead)
		if message[4] == u8(Key_Update_Request.Update_Requested) {
			state.key_update_pending = true
		}

	} else if !application_ticket_valid(message[4:]) {
		return .Invalid_Post_Handshake
	} else if conn.config.remember_tickets && state.have_resumption {
		resumption_remember_ticket(conn, message)
	}

	return {}
}

application_post_header_validate :: proc(state: ^Application_State) -> Error {
	size := handshake_body_size(state.post_handshake[:4])
	message_type := state.post_handshake[0]

	if message_type != NEW_SESSION_TICKET_TYPE &&
	   message_type != cast(u8)Handshake_Type.Key_Update {
		return .Invalid_Post_Handshake
	}

	if size > MAX_NEW_SESSION_TICKET_BODY_SIZE {
		return .Post_Handshake_Oversized
	}

	if message_type == cast(u8)Handshake_Type.Key_Update && size != 1 {
		return .Invalid_Post_Handshake
	}

	if message_type == NEW_SESSION_TICKET_TYPE && size < 13 {
		return .Invalid_Post_Handshake
	}

	state.post_expected = size + 4
	return {}
}

application_send_key_update :: proc(
	conn: ^Conn,
	update_requested := Key_Update_Request.Update_Not_Requested,
) -> Error {
	response := [?]u8{ cast(u8)Handshake_Type.Key_Update, 0, 0, 1, u8(update_requested) }

	if _, err := application_record_write(conn, .Handshake, response[:]); err != nil {
		return err
	}

	application_rotate_send_key(conn)
	return {}
}

application_rotate_send_key :: proc(conn: ^Conn) {
	state := &conn.application
	update_connection_secret(&state.secrets, true)
	record_protection_init(&state.send, &state.secrets.client_aead)
}

application_send_key_exhausted :: proc(state: ^Application_State) -> bool {
	return state.send.seq >= record_protection_limit(&state.send) - 1
}

application_peer_rekey_due :: proc(state: ^Application_State) -> bool {
	receive := &state.receive

	if !receive.initialized do return false
	if receive.seq < record_protection_limit(receive) do return false
	if !record_protection_can_rekey(receive) do return false

	return !state.peer_rekey_asked || state.peer_rekey_gen != receive.gen
}

application_peer_rekey_asked :: proc(state: ^Application_State) {
	state.peer_rekey_asked = true
	state.peer_rekey_gen = state.receive.gen
}

application_ticket_valid :: proc(body: []u8) -> bool {
	if len(body) < 13 do return false

	lifetime :=
		cast(u32)body[0] << 24 | cast(u32)body[1] << 16 | cast(u32)body[2] << 8 | cast(u32)body[3]
	if lifetime > 7 * 24 * 60 * 60 do return false

	at := 9 + cast(int)body[8]

	if len(body) - at < 2 do return false

	ticket_size := cast(int)body[at] << 8 | cast(int)body[at + 1]
	at += 2
	if ticket_size == 0 || ticket_size > len(body) - at {
		return false
	}

	at += ticket_size
	if len(body) - at < 2 do return false

	extensions_size := cast(int)body[at] << 8 | cast(int)body[at + 1]
	at += 2
	if extensions_size > 65534 do return false

	if extensions_size != len(body) - at do return false

	seen: [1024]u64
	for at < len(body) {
		if len(body) - at < 4 do return false

		extension := cast(int)body[at] << 8 | cast(int)body[at + 1]
		size := cast(int)body[at + 2] << 8 | cast(int)body[at + 3]
		at += 4
		if size > len(body) - at do return false

		index, bit := extension / 64, cast(u64)1 << cast(uint)(extension % 64)

		if seen[index] & bit != 0 do return false

		seen[index] |= bit
		if extension == 42 && size != 4 {
			return false
		}

		at += size
	}

	return true
}

application_fail :: proc(conn: ^Conn, err: Error) -> Error {
	conn.phase = .Failed
	alpn_clear(conn)
	application_clear(&conn.application)
	conn.application.failure = err
	handshake_keys_clear(conn)
	return err
}

async_application_drive :: proc(conn: ^Async_Conn) {
	p := &conn.protocol
	state := &p.application

	if conn.read_op != nil {
		if len(conn.read_buffer) == 0 {
			async_emit(conn, .Read, {})
		} else if state.inbound_at < state.inbound_size {
			n := copy(conn.read_buffer, state.inbound[state.inbound_at:state.inbound_size])
			state.inbound_at += n
			conn.read_op.result.count = n
			async_emit(conn, .Read, {})
		} else if state.peer_closed {
			async_emit(conn, .Read, trans.Connection_Error.Peer_Closed)
		} else if conn.read_cancel &&
		   !conn.rx.pending &&
		   (conn.rx_expected == 0 || conn.rx_used < conn.rx_expected) {
			if conn.rx_error == trans.Connection_Error.Cancelled ||
			   conn.rx_error == trans.TCP_Recv_Error.Timeout {
				conn.rx_error = nil
			}

			async_emit(conn, .Read, trans.Connection_Error.Cancelled)
		} else {
			header, ready := async_receive_record(conn, conn.read_deadline)

			if ready {
				if header.content_type != .Application_Data {
					async_protocol_fail(conn, .Unexpected_Content_Type)
					return
				}

				content_type, content, err := engine_record_open(
					&state.receive,
					conn.rx_plain[:],
					conn.rx_wire[:conn.rx_expected],
				)
				if err != nil {
					async_protocol_fail(conn, err)
					return
				}

				if state.post_used > 0 && content_type != .Handshake {
					async_protocol_fail(conn, .Interleaved_Record)
					return
				}

				#partial switch content_type {
				case .Application_Data:
					state.inbound_size = copy(state.inbound[:], content)
					state.inbound_at = 0
				case .Alert:
					alert_error := application_alert_read(p, content)

					if alert_error != nil && alert_error != .Close_Notify {
						async_terminal(conn, trans.Connection_Error.Protocol_Failed, alert_error)
						return
					}
				case .Handshake:
					if post_error := application_post_handshake(p, content);
					   post_error != nil {
						async_protocol_fail(conn, post_error)
						return
					}
				case:
					async_protocol_fail(conn, .Unexpected_Content_Type)
					return
				}

				async_record_consumed(conn)
				if content_type == .Application_Data && len(content) > 0 {
					conn.useless_records = 0
				} else if !state.peer_closed {
					conn.useless_records += 1
					if conn.useless_records > MAX_NON_APPLICATION_RECORDS {
						async_protocol_fail(conn, io.Error.No_Progress)
						return
					}
				}

				async_queue(conn)
			}
		}
	}

	if conn.closing || conn.failure != nil || conn.tx.pending || conn.tx_done do return
	if conn.write_failure != nil {
		state.key_update_pending = false
		async_emit(conn, .Write, conn.write_failure)
		return
	}

	peer_rekey := application_peer_rekey_due(state)

	if state.key_update_pending || peer_rekey ||
	   conn.write_op != nil && application_send_key_exhausted(state) {
		request :=
			Key_Update_Request.Update_Requested if peer_rekey else
			Key_Update_Request.Update_Not_Requested
		message := [?]u8{ u8(Handshake_Type.Key_Update), 0, 0, 1, u8(request) }
		size, err := engine_record_seal(&state.send, conn.tx_wire[:], .Handshake, message[:])

		if err != nil {
			async_terminal(
				conn,
				trans.Connection_Error.Protocol_Failed,
				.Seal_Failed,
			)
			return
		}

		state.key_update_pending = false
		if peer_rekey do application_peer_rekey_asked(state)
		deadline := time.time_add(time.now(), time.Second)

		if conn.write_op != nil &&
		   conn.write_deadline != (time.Time{}) {
			deadline = conn.write_deadline
		}

		async_send_start(conn, .Key_Update, size, deadline)
		return
	}

	if conn.write_op == nil do return
	if conn.write_cancel {
		async_emit(conn, .Write, trans.Connection_Error.Cancelled)
		return
	}

	if conn.write_deadline != (time.Time{}) && time.diff(time.now(), conn.write_deadline) <= 0 {
		async_emit(conn, .Write, trans.TCP_Send_Error.Timeout); return
	}

	written := conn.write_op.result.count

	if written == len(conn.write_buffer) {
		async_emit(conn, .Write, {})
		return
	}

	count := min(MAX_PLAINTEXT_SIZE, len(conn.write_buffer) - written)
	size, err := engine_record_seal(
		&state.send,
		conn.tx_wire[:],
		.Application_Data,
		conn.write_buffer[written:][:count],
	)
	if err != nil {
		async_terminal(
			conn,
			trans.Connection_Error.Protocol_Failed,
			.Seal_Failed,
		)
		return
	}

	conn.tx_plain_count = count
	async_send_start(conn, .Data, size, conn.write_deadline)
}

Async_Idle_State :: enum {
	Ready,
	Busy,
	Buffered,
	Closed,
	Invalid,
}

async_idle_state :: proc(conn: ^Async_Conn) -> Async_Idle_State {
	if conn == nil || !conn.initialized {
		return .Invalid
	}

	p := &conn.protocol
	state := &p.application

	if conn.closing { return .Closed }
	if conn.transport_closing { return .Closed }
	if conn.transport_closed { return .Closed }
	if p.phase == .Closed { return .Closed }
	if p.phase == .Failed { return .Closed }
	if state.peer_closed { return .Closed }
	if conn.notify_sent { return .Closed }
	if conn.failure != nil { return .Closed }
	if conn.write_failure != nil { return .Closed }
	if conn.io_error != nil { return .Closed }
	if conn.close_error != nil { return .Closed }
	if p.handshake_error != nil { return .Closed }
	if state.failure != nil { return .Closed }
	if state.send.failure != nil { return .Closed }
	if state.receive.failure != nil { return .Closed }
	if conn.transport.submit == nil { return .Invalid }
	if conn.transport.cancel == nil { return .Invalid }
	if conn.executor.schedule == nil { return .Invalid }
	if state.inbound_at < 0 { return .Invalid }
	if state.inbound_size < state.inbound_at { return .Invalid }
	if state.inbound_size > len(state.inbound) { return .Invalid }
	if state.post_used < 0 { return .Invalid }
	if state.post_used > len(state.post_handshake) { return .Invalid }
	if state.post_expected < 0 { return .Invalid }
	if state.post_expected > len(state.post_handshake) { return .Invalid }
	if conn.rx_used < 0 { return .Invalid }
	if conn.rx_used > len(conn.rx_wire) { return .Invalid }
	if conn.rx_expected < 0 { return .Invalid }
	if conn.rx_expected > len(conn.rx_wire) { return .Invalid }
	if conn.tx_size < 0 { return .Invalid }
	if conn.tx_size > len(conn.tx_wire) { return .Invalid }
	if conn.tx_plain_count < 0 { return .Invalid }
	if conn.tx_plain_count > MAX_PLAINTEXT_SIZE { return .Invalid }
	if conn.hello_used < 0 { return .Invalid }
	if conn.hello_used > len(conn.hello) { return .Invalid }
	if conn.flight_used < 0 { return .Invalid }
	if p.server_handshake_header_used < 0 { return .Invalid }
	if p.server_handshake_header_used > len(p.server_handshake_header) { return .Invalid }
	if p.server_handshake_remaining < 0 { return .Invalid }

	switch p.phase {
	case .Handshake_Pending,
	     .Awaiting_Server_Hello,
	     .Hello_Retry_Received,
	     .Server_Hello_Received,
	     .Handshake_Keys_Ready,
	     .Server_Finished_Received:
		return .Busy
	case .Established:
	case .Uninitialized, .Failed, .Closed:
		return .Invalid
	case:
		return .Invalid
	}

	if !p.handshake_complete { return .Invalid }
	if !state.initialized { return .Invalid }
	if !state.send.initialized { return .Invalid }
	if !state.receive.initialized { return .Invalid }

	if state.send.seq >= record_protection_limit(&state.send) { return .Closed }
	if state.receive.seq >= record_receive_limit(&state.receive) { return .Closed }
	if conn.handshake_op != nil { return .Busy }
	if conn.read_op != nil { return .Busy }
	if conn.write_op != nil { return .Busy }
	if conn.close_op != nil { return .Busy }
	if conn.rx.pending { return .Busy }
	if conn.tx.pending { return .Busy }
	if conn.shutdown.pending { return .Busy }
	if conn.queued { return .Busy }
	if conn.tx_done { return .Busy }
	if state.inbound_at != state.inbound_size { return .Buffered }
	if state.post_used != 0 { return .Buffered }
	if state.post_expected != 0 { return .Buffered }
	if state.key_update_pending { return .Buffered }
	if application_peer_rekey_due(state) { return .Buffered }
	if application_send_key_exhausted(state) { return .Buffered }
	if conn.rx_used != 0 { return .Buffered }
	if conn.rx_expected != 0 { return .Buffered }
	if conn.rx_error != nil { return .Buffered }
	if conn.tx_kind != .None { return .Buffered }
	if conn.notify_allowed { return .Buffered }
	if raw_data(conn.read_buffer) != nil { return .Buffered }
	if raw_data(conn.write_buffer) != nil { return .Buffered }
	if raw_data(conn.flight) != nil { return .Buffered }
	if conn.hello_used != 0 { return .Buffered }
	if p.server_handshake_header_used != 0 { return .Buffered }
	if p.server_handshake_remaining != 0 { return .Buffered }
	if p.handshake_send.initialized { return .Buffered }
	if p.handshake_receive.initialized { return .Buffered }

	return .Ready
}
