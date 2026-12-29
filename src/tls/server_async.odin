package tls

import "core:crypto"
import "core:crypto/hash"
import "core:mem"
import "core:net"
import "core:time"

SERVER_ASYNC_MAX_OWNED_BYTES :: 256 * 1024

SERVER_ASYNC_RECORD_BYTES :: RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE
SERVER_ASYNC_BATCH_RECORDS :: 4
SERVER_ASYNC_BATCH_BYTES :: SERVER_ASYNC_BATCH_RECORDS * SERVER_ASYNC_RECORD_BYTES

SERVER_SKIPPED_EARLY_DATA_MAX :: 16384

Server_Async_Init_Error :: enum {
	None,
	Invalid_Owner,
	Invalid_State,
	Invalid_Config,
	Invalid_Transport,
}

Server_Async_Config :: struct {
	certificates:                           []^Certificate,
	get_certificate:                        Get_Certificate,
	get_certificate_user:                   rawptr,
	current_time:                           time.Time,
	handshake_timeout, close_timeout:       time.Duration,
	max_owned_bytes, max_handshake_records: int,
	handshake: Server_Handshake_Config,
	parameters: Server_Handshake_Parameters_Config,
	records:    Server_Async_Records,
	try_read:   Server_Async_Try_Read,
	read_buffer: Server_Async_Read_Buffer,
	try_write:   Server_Async_Try_Write,
	keys:        ^Server_Async_Keys,
}

Server_Async_Try_Write :: struct {
	write: proc(user: rawptr, src: []u8) -> (int, Server_Async_Try_Write_Result, net.Network_Error),
	user:  rawptr,
}

Server_Async_Try_Write_Result :: enum {
	Wrote,
	Would_Block,
	Failed,
	Unavailable,
}

Server_Async_Read_Buffer :: struct {
	take: proc(user: rawptr) -> []u8,
	user: rawptr,
}

Server_Async_Try_Read :: struct {
	read:   proc(user: rawptr, dst: []u8) -> (int, Server_Async_Try_Read_Result, net.Network_Error),
	wait:   proc(
		user: rawptr,
		deadline: time.Tick,
		done: proc(done_user: rawptr, error: net.Network_Error),
		done_user: rawptr,
	) -> net.Network_Error,
	cancel: proc(user: rawptr),
	empty:  proc(user: rawptr) -> bool,
	user:   rawptr,
}

Server_Async_Direct :: enum {
	Done,
	Would_Block,
	End,
	Failed,
	Fallback,
}

Server_Async_Try_Read_Result :: enum {
	Read,
	Would_Block,
	End,
	Failed,
	Unavailable,
}

Server_Async_Records :: struct {
	take:    proc(user: rawptr, size: int) -> [^]u8,
	give:    proc(user: rawptr, buffer: [^]u8, size: int),
	wait:    proc(user: rawptr, size, count: int) -> Server_Async_Record_Wait,
	user:    rawptr,
	control: []u8,
}

SERVER_ASYNC_CONTROL_BYTES :: 64
#assert(SERVER_ASYNC_CONTROL_BYTES >= RECORD_HEADER_SIZE + 5 + 1 + GCM_TAG_SIZE)

Server_Async_Record_Wait :: enum u8 {
	Refused,
	Retry,
	Waiting,
}

Server_Async_Handshake_Operation :: struct {
	callback:  proc(^Server_Async_Handshake_Operation),
	user_data: rawptr,
	pending:   bool,
	err:       net.Network_Error,
	result:    Error,
}

Server_Async_Stats :: struct {
	live_bytes, peak_bytes, requested_bytes, allocation_attempts:          int,
	read_records, written_records, received_key_updates, sent_key_updates: int,
	writes:                                                                int,
	direct_reads, direct_writes:                                           int,
	engine: Server_Handshake_Stats,
}

Server_Async_Phase :: enum {
	Uninitialized,
	Ready,
	Handshaking,
	Established,
	Closed,
}

Server_Async_Send :: enum {
	None,
	Handshake,
	Data,
	Key_Update,
	Notify,
	Fatal_Alert,
}

Server_Async_Keys :: struct {
	read, write:                  Record_Protection,
	client_secret, server_secret: [MAX_TRANSCRIPT_HASH_SIZE]u8,
}

Server_Async_Conn :: struct {
	_self:                                                              ^Server_Async_Conn,
	_transport:                                                         net.Async_Connection,
	_executor:                                                          net.Async_Executor,
	_allocator:                                                         mem.Allocator,
	_config:                                                            Server_Async_Config,
	_phase:                                                             Server_Async_Phase,
	_engine:                                                            ^Server_Handshake,
	_stats:                                                             Server_Async_Stats,
	_failure, _close_error, _write_failure:                             net.Network_Error,
	_detail:                                                            Error,
	_queued, _closing, _transport_closing, _transport_closed, _cleaned: bool,
	_abandoned:                                  bool,
	_direct:                                     bool,
	_notify_allowed, _notify_sent, _peer_closed: bool,
	_fatal_alert_allowed, _fatal_alert_sent:     bool,
	_fatal_alert:                                u8,
	_handshake_op:                               ^Server_Async_Handshake_Operation,
	_handshake_deadline, _close_deadline:        time.Time,
	_read_op, _write_op, _close_op:              ^net.Async_Operation,
	_read_buffer, _write_buffer:                 []u8,
	_read_deadline, _write_deadline:             time.Time,
	_read_cancel, _write_cancel:                 bool,
	_rx, _tx, _shutdown:                         net.Async_Operation,
	_rx_header:                                  [5]u8,
	_rx_header_used, _rx_used, _rx_expected:     int,
	_rx_into_header:                             bool,
	_rx_waiting:                                 bool,
	_rx_asked:                                   int,
	_rx_dry:                                                            bool,
	_rx_error:                                                          net.Network_Error,
	_rx_wire, _rx_plain, _tx_wire, _key_grant:                          []u8,
	_source_refused, _records_stalled, _tx_control: bool,
	_plain_dirty:                                                       int,
	_read_keys, _write_keys:                                            bool,
	_application_secrets:                                               u8,
	_cipher:                                                            Cipher_Suite,
	_tx_kind:                                                           Server_Async_Send,
	_tx_size, _tx_plain_count, _tx_records:                             int,
	_tx_done:                                                           bool,
	_tx_accepted:                                                       bool,
	_engine_event:                                                      u64,
	_plain_at, _plain_size:                                             int,
	_handshake_records, _non_application_records:                       int,
	_ccs_allowed:                                                       bool,
	_early_skip:                                                        bool,
	_early_skipped:                                                     int,
	_post:                                                              [5]u8,
	_post_used:                                                         int,
	_key_update_pending, _key_update_request:                           bool,
	_peer_rekey_requested:                                              bool,
	_alpn:                                                              [255]u8,
	_name:                                                              [253]u8,
	_alpn_size, _name_size:                                             int,
	_peer_identity:                                                     Peer_Identity,
	_resumed:                                                           bool,
	_tickets:                                                           Server_Ticket_Config,
}

server_async_valid :: proc(s: ^Server_Async_Conn) -> bool { return s != nil && s._self == s }

network_error_is :: #force_inline proc "contextless" (e: net.Network_Error, value: $T) -> bool {
	cause, ok := e.(T)

	return ok && cause == value
}

engine_server_async_server :: proc(
	s: ^Server_Async_Conn,
	transport: net.Async_Connection,
	executor: net.Async_Executor,
	source: Server_Async_Config,
	allocator: mem.Allocator,
) -> Server_Async_Init_Error {
	if s == nil {
		return .Invalid_Owner
	}

	if s._self != nil {
		return .Invalid_State
	}

	if transport.submit == nil || transport.cancel == nil || executor.schedule == nil {
		return .Invalid_Transport
	}

	config := source
	tickets: Server_Ticket_Config
	if config.handshake.tickets != nil {
		tickets = config.handshake.tickets^
		tickets.early_data = nil
		config.handshake.tickets = &tickets
	}

	if config.handshake_timeout == 0 {
		config.handshake_timeout = 10 * time.Second
	}

	if config.close_timeout == 0 {
		config.close_timeout = time.Second
	}

	if config.max_owned_bytes == 0 {
		config.max_owned_bytes = SERVER_ASYNC_MAX_OWNED_BYTES
	}

	if config.max_handshake_records == 0 {
		config.max_handshake_records = 4096
	}

	if config.handshake.max_client_hello_bytes == 0 && config.handshake.max_extensions == 0 {
		config.handshake.max_client_hello_bytes = SERVER_CLIENT_HELLO_MAX_WIRE
		config.handshake.max_extensions = SERVER_CLIENT_HELLO_MAX_ENTRIES
	}

	if config.handshake.max_client_certificate_bytes == 0 {
		config.handshake.max_client_certificate_bytes = MAX_CERTIFICATE_MESSAGE_SIZE
	}

	_, valid := alpn_protocols_size(config.parameters.next_protos)

	for cert in config.certificates {
		if cert == nil {
			return .Invalid_Config
		}
	}

	if !server_handshake_config_valid(config.handshake) { return .Invalid_Config }
	if allocator.procedure == nil { return .Invalid_Config }
	if len(config.certificates) == 0 && config.get_certificate == nil { return .Invalid_Config }
	if !valid { return .Invalid_Config }
	if config.parameters.mode != .TCP { return .Invalid_Config }
	if len(config.parameters.quic_transport_parameters) != 0 { return .Invalid_Config }
	if config.handshake_timeout < 0 { return .Invalid_Config }
	if config.close_timeout < 0 { return .Invalid_Config }
	if config.max_owned_bytes < 1024 { return .Invalid_Config }
	if config.max_owned_bytes > SERVER_ASYNC_MAX_OWNED_BYTES { return .Invalid_Config }
	if config.max_handshake_records < 1 { return .Invalid_Config }
	if config.max_handshake_records > 65536 { return .Invalid_Config }
	if (config.records.take == nil) != (config.records.give == nil) { return .Invalid_Config }

	try_read := config.try_read

	if (try_read.read == nil) != (try_read.wait == nil) { return .Invalid_Config }
	if (try_read.read == nil) != (try_read.cancel == nil) { return .Invalid_Config }

	if config.parameters.require_alpn && len(config.parameters.next_protos) == 0 {
		return .Invalid_Config
	}

	for name, i in config.parameters.next_protos {
		for old in config.parameters.next_protos[:i] {
			if name == old {
				return .Invalid_Config
			}
		}
	}

	s._self, s._transport, s._executor, s._allocator, s._config, s._phase =
		s, transport, executor, allocator, config, .Ready
	if config.handshake.tickets != nil {
		s._tickets = tickets
		s._config.handshake.tickets = &s._tickets
	}

	s._rx = {
		callback  = server_async_receive_done,
		user_data = s,
	}

	s._tx = {
		callback  = server_async_send_done,
		user_data = s,
	}

	s._shutdown = {
		callback  = server_async_shutdown_done,
		user_data = s,
	}

	return .None
}

engine_server_async_handshake :: proc(
	s: ^Server_Async_Conn,
	op: ^Server_Async_Handshake_Operation,
	deadline := time.Time{},
) -> net.Network_Error {
	if !server_async_valid(s) {
		return net.Connection_Error.Invalid_Connection
	}

	if op == nil || op.callback == nil {
		return net.Connection_Error.Invalid_Operation
	}

	if s._closing || s._transport_closed {
		return net.Connection_Error.Closed
	}

	if op.pending || s._handshake_op != nil {
		return net.Connection_Error.Operation_Pending
	}

	if s._failure != nil {
		return s._failure
	}

	if s._phase != .Ready && s._phase != .Established {
		return net.Connection_Error.Invalid_Connection
	}

	op.pending, op.err, op.result = true, {}, {}
	s._handshake_op = op
	if s._phase == .Ready {
		s._phase = .Handshaking
		s._handshake_deadline = time.time_add(time.now(), s._config.handshake_timeout)
		if deadline != (time.Time{}) && time.diff(deadline, s._handshake_deadline) > 0 {
			s._handshake_deadline = deadline
		}

		server_async_engine_start(s)
	}

	server_async_queue(s)
	return {}
}

server_async_engine_start :: proc(s: ^Server_Async_Conn) {
	assert(s._engine == nil)
	grant: []u8

	if !server_async_grant(s, &grant, size_of(Server_Handshake), align_of(Server_Handshake)) {
		return
	}

	s._engine = cast(^Server_Handshake)raw_data(grant)
	allocator := mem.Allocator{ server_async_allocator, s }
	refused := engine_server_handshake_init(s._engine, s._config.handshake, allocator)
	assert(refused == nil, "the settings of a handshake are checked before it starts")
}

server_async_engine_end :: proc(s: ^Server_Async_Conn) {
	if s._engine == nil {
		return
	}

	_ = engine_server_handshake_destroy(s._engine)
	s._stats.engine, _ = engine_server_handshake_stats(s._engine)
	grant := mem.ptr_to_bytes(s._engine)
	s._engine = nil
	server_async_free(s, &grant, align_of(Server_Handshake))
}

engine_server_async_cancel_handshake :: proc(s: ^Server_Async_Conn) -> net.Network_Error {
	if !server_async_valid(s) {
		return net.Connection_Error.Invalid_Connection
	}

	if s._handshake_op != nil && s._phase != .Established {
		server_async_fail(s, net.Connection_Error.Cancelled, General_Error.Cancelled)
	}

	return {}
}

server_async_connection :: proc(s: ^Server_Async_Conn) -> net.Async_Connection {
	if !server_async_valid(s) {
		return {}
	}

	return { data = s, submit = server_async_submit, cancel = server_async_cancel }
}

server_async_connection_state :: proc(s: ^Server_Async_Conn) -> Connection_State {
	if !server_async_valid(s) || s._phase != .Established || s._failure != nil || s._closing {
		return {}
	}

	return {
		handshake_complete = true,
		version = VERSION_TLS_1_3,
		cipher_suite = s._cipher,
		server_name = string(s._name[:s._name_size]),
		negotiated_protocol = string(s._alpn[:s._alpn_size]),
		peer_identity = s._peer_identity,
		resumed = s._resumed,
	}
}

engine_server_async_failure :: proc(s: ^Server_Async_Conn) -> Error {
	if !server_async_valid(s) {
		return .Invalid_State
	}

	return s._detail
}

server_async_stats :: proc(s: ^Server_Async_Conn) -> Server_Async_Stats {
	if !server_async_valid(s) {
		return {}
	}

	result := s._stats

	if s._engine != nil {
		result.engine, _ = engine_server_handshake_stats(s._engine)
	}

	return result
}

engine_server_async_key_update :: proc(
	s: ^Server_Async_Conn,
	request_peer := false,
) -> net.Network_Error {
	if !server_async_valid(s) || s._phase != .Established {
		return net.Connection_Error.Invalid_Connection
	}

	if s._closing || s._transport_closed {
		return net.Connection_Error.Closed
	}

	if s._failure != nil {
		return s._failure
	}

	if s._write_failure != nil {
		return s._write_failure
	}

	if s._key_update_pending || s._tx_kind == .Key_Update {
		return net.Connection_Error.Operation_Pending
	}

	s._key_update_pending, s._key_update_request = true, request_peer
	server_async_queue(s)
	return {}
}

server_async_allocator :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	s := cast(^Server_Async_Conn)data
	#partial switch mode {
	case .Alloc:
		s._stats.allocation_attempts += 1
		s._stats.requested_bytes += size
		if size < 0 || size > s._config.max_owned_bytes - s._stats.live_bytes {
			return nil, .Out_Of_Memory
		}

		grant, e := s._allocator.procedure(s._allocator.data, mode, size, alignment, nil, 0, loc)

		if e != nil || len(grant) != size || raw_data(grant) == nil {
			if raw_data(grant) != nil {
				crypto.zero_explicit(raw_data(grant), len(grant))
				_, _ = s._allocator.procedure(
					s._allocator.data,
					.Free,
					0,
					alignment,
					raw_data(grant),
					len(grant),
					loc,
				)
			}

			return nil, .Out_Of_Memory
		}

		crypto.zero_explicit(raw_data(grant), len(grant))
		s._stats.live_bytes += size
		s._stats.peak_bytes = max(s._stats.peak_bytes, s._stats.live_bytes)
		return grant, nil
	case .Free:
		if old != nil {
			crypto.zero_explicit(old, old_size)
			s._stats.live_bytes -= old_size
		}

		return s._allocator.procedure(s._allocator.data, mode, size, alignment, old, old_size, loc)
	case:
		return nil, .Mode_Not_Implemented
	}
}

server_async_grant :: proc(s: ^Server_Async_Conn, slot: ^[]u8, size: int, alignment := 1) -> bool {
	if len(slot^) != 0 {
		return true
	}

	grant, e := server_async_allocator(s, .Alloc, size, alignment, nil, 0)

	if e != nil {
		server_async_fail(s, net.Connection_Error.Protocol_Failed, .Limit_Exceeded)
		return false
	}

	slot^ = grant
	return true
}

server_async_free :: proc(s: ^Server_Async_Conn, slot: ^[]u8, alignment := 1) {
	if raw_data(slot^) == nil {
		return
	}

	_, _ = server_async_allocator(s, .Free, 0, alignment, raw_data(slot^), len(slot^))
	slot^ = nil
}

server_async_record_class :: proc(size: int) -> int {
	assert(size <= SERVER_ASYNC_BATCH_BYTES)
	if size <= SERVER_ASYNC_RECORD_BYTES {
		return SERVER_ASYNC_RECORD_BYTES
	}

	return SERVER_ASYNC_BATCH_BYTES
}

server_async_record_take :: proc(s: ^Server_Async_Conn, slot: ^[]u8, size: int) -> bool {
	records := s._config.records

	for _ in 0 ..< SERVER_ASYNC_TAKE_RETRIES {
		if server_async_record_try(s, slot, size) {
			return true
		}

		if !s._source_refused || records.wait == nil {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Limit_Exceeded)
			return false
		}

		switch records.wait(records.user, server_async_record_class(size), 1) {
		case .Retry:
		case .Waiting:
			s._records_stalled = true
			return false
		case .Refused:
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Limit_Exceeded)
			return false
		}
	}

	s._records_stalled = true
	server_async_queue(s)
	return false
}

SERVER_ASYNC_TAKE_RETRIES :: 8

server_async_record_reserve :: proc(s: ^Server_Async_Conn, slot: ^[]u8, size: int) -> bool {
	control := s._config.records.control

	if slot != &s._tx_wire || size > len(control) || s._tx_control {
		return false
	}

	assert(len(slot^) == 0)
	s._tx_wire = control[:size]
	s._tx_control = true
	return true
}

server_async_record_partial :: proc(s: ^Server_Async_Conn) -> bool {
	if len(s._rx_wire) == 0 {
		return false
	}

	if s._rx_expected != 0 {
		return s._rx_used < s._rx_expected
	}

	return s._rx_used >= 5 && !server_async_ahead_complete(s)
}

server_async_records_read :: proc(s: ^Server_Async_Conn) -> int {
	return s._stats.read_records
}

server_async_records_stalled :: proc(s: ^Server_Async_Conn) -> bool {
	return s._records_stalled
}

server_async_awaits_peer :: proc(s: ^Server_Async_Conn) -> bool {
	if !server_async_valid(s) || s._phase != .Handshaking {
		return false
	}

	if s._abandoned || s._closing || s._failure != nil {
		return false
	}

	if s._queued || s._records_stalled || s._tx_done {
		return false
	}

	return s._rx.pending || s._tx.pending
}

server_async_records_ready :: proc(s: ^Server_Async_Conn) {
	if !server_async_valid(s) || !s._records_stalled {
		return
	}

	s._records_stalled = false
	server_async_queue(s)
}

server_async_record_try :: proc(s: ^Server_Async_Conn, slot: ^[]u8, size: int) -> bool {
	if slot == &s._tx_wire && s._tx_control && len(slot^) < size {
		assert(!s._tx.pending)
		server_async_record_give(s, slot, len(slot^))
	}

	if len(slot^) != 0 {
		assert(len(slot^) >= size)
		return true
	}

	s._source_refused = false
	class := server_async_record_class(size)
	records := s._config.records

	if records.take == nil {
		grant, e := server_async_allocator(s, .Alloc, class, 1, nil, 0)

		if e != nil {
			return false
		}

		slot^ = grant[:size]
		return true
	}

	s._stats.allocation_attempts += 1
	s._stats.requested_bytes += class
	if class > s._config.max_owned_bytes - s._stats.live_bytes {
		return false
	}

	buffer := records.take(records.user, class)

	if buffer == nil {
		s._source_refused = true
		return false
	}

	slot^ = buffer[:size]
	s._stats.live_bytes += class
	s._stats.peak_bytes = max(s._stats.peak_bytes, s._stats.live_bytes)
	return true
}

server_async_record_give :: proc(s: ^Server_Async_Conn, slot: ^[]u8, dirty: int) {
	if raw_data(slot^) == nil {
		return
	}

	class := server_async_record_class(len(slot^))
	records := s._config.records

	if slot == &s._tx_wire && s._tx_control {
		crypto.zero_explicit(raw_data(slot^), len(slot^))
		slot^ = nil
		s._tx_control = false
		return
	}

	if records.give == nil {
		slot^ = raw_data(slot^)[:class]
		server_async_free(s, slot)
		return
	}

	buffer := raw_data(slot^)
	slot^ = nil
	s._stats.live_bytes -= class
	if dirty > 0 {
		crypto.zero_explicit(buffer, min(dirty, class))
	}

	records.give(records.user, buffer, class)
}

server_async_keys_grant :: proc(s: ^Server_Async_Conn) -> bool {
	keys := s._config.keys

	if len(s._key_grant) != 0 || keys == nil {
		return server_async_grant(
			s,
			&s._key_grant,
			size_of(Server_Async_Keys),
			align_of(Server_Async_Keys),
		)
	}

	s._key_grant = mem.ptr_to_bytes(keys)
	crypto.zero_explicit(keys, size_of(Server_Async_Keys))
	return true
}

server_async_keys_free :: proc(s: ^Server_Async_Conn) {
	keys := s._config.keys

	if keys == nil || raw_data(s._key_grant) != rawptr(keys) {
		server_async_free(s, &s._key_grant, align_of(Server_Async_Keys))
		return
	}

	crypto.zero_explicit(keys, size_of(Server_Async_Keys))
	s._key_grant = nil
}

server_async_keys :: proc(s: ^Server_Async_Conn) -> ^Server_Async_Keys {
	return cast(^Server_Async_Keys)raw_data(s._key_grant)
}

server_async_queue :: proc(s: ^Server_Async_Conn) {
	if !s._queued && !s._abandoned {
		s._queued = true
		s._executor.schedule(s._executor.data, server_async_pump, s)
	}
}

server_async_fail :: proc(s: ^Server_Async_Conn, e: net.Network_Error, detail: Error) {
	if s._failure == nil && s._read_op != nil && s._read_op.result.count > 0 {
		server_async_emit(s, .Read, {})
	}

	if s._failure == nil {
		s._failure = e
		if s._write_failure == nil {
			s._detail = detail
		}

		_, lost := detail.(net.Network_Error)
		_, alerted := detail.(Protocol_Error)

		if s._write_failure == nil &&
		   network_error_is(e, net.Connection_Error.Protocol_Failed) &&
		   !lost &&
		   !alerted &&
		   !s._tx.pending &&
		   !s._tx_done {
			s._fatal_alert_allowed = true
			s._fatal_alert = server_async_alert(detail)
			s._close_deadline = time.time_add(time.now(), s._config.close_timeout)
		}
	}

	server_async_queue(s)
}

server_async_write_fail :: proc(s: ^Server_Async_Conn, e: net.Network_Error, detail: Error) {
	if s._failure == nil && s._write_failure == nil {
		s._write_failure, s._detail = e, detail
	}

	s._notify_allowed = false
	server_async_queue(s)
}

server_async_emit :: proc(
	s: ^Server_Async_Conn,
	kind: net.Async_Operation_Kind,
	e: net.Network_Error,
) {
	op := s._read_op if kind == .Read else s._write_op

	if op == nil {
		return
	}

	if kind == .Read {
		s._read_op = nil
		s._read_buffer = nil
	} else {
		s._write_op = nil
		s._write_buffer = nil
	}

	op.pending, op._owner, op.result.err = false, nil, e
	op.callback(op)
}

server_async_handshake_emit :: proc(s: ^Server_Async_Conn, e: net.Network_Error) {
	op := s._handshake_op

	if op == nil {
		return
	}

	s._handshake_op = nil
	op.pending, op.err, op.result = false, e, s._detail
	op.callback(op)
}

server_async_submit :: proc(
	data: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	tick: time.Tick,
) -> net.Network_Error {
	s := cast(^Server_Async_Conn)data
	deadline := deadline_time(tick)

	if !server_async_valid(s) {
		return net.Connection_Error.Invalid_Connection
	}

	if s._abandoned {
		return net.Connection_Error.Closed
	}

	if kind != .Close {
		if !s._closing && s._failure != nil {
			return s._failure
		}

		if s._closing || s._transport_closed {
			return net.Connection_Error.Closed
		}

		if s._failure != nil {
			return s._failure
		}

		if kind == .Write && s._write_failure != nil {
			return s._write_failure
		}

		if s._phase != .Established {
			return net.Connection_Error.Invalid_Connection
		}
	}

	switch kind {
	case .Read:
		if s._read_op != nil {
			return net.Connection_Error.Operation_Pending
		}

		s._read_op, s._read_buffer, s._read_deadline, s._read_cancel = op, buffer, deadline, false
	case .Write:
		if s._write_op != nil {
			return net.Connection_Error.Operation_Pending
		}

		s._write_op, s._write_buffer, s._write_deadline, s._write_cancel = op, buffer, deadline,
			false
	case .Close:
		if s._close_op != nil {
			return net.Connection_Error.Operation_Pending
		}

		s._close_op, s._closing = op, true
		s._close_deadline = time.time_add(time.now(), s._config.close_timeout)
		s._notify_allowed =
			s._phase == .Established &&
				s._failure == nil &&
				s._write_failure == nil &&
				(!s._tx.pending && !s._tx_done || s._tx_accepted)
	}

	op.kind, op.pending, op.result, op._owner = kind, true, {}, s
	server_async_queue(s)
	return {}
}

server_async_cancel :: proc(data: rawptr, op: ^net.Async_Operation) -> net.Network_Error {
	s := cast(^Server_Async_Conn)data

	if !server_async_valid(s) {
		return net.Connection_Error.Invalid_Connection
	}

	if !op.pending {
		return {}
	}

	if op._owner != s || op.kind == .Close {
		return net.Connection_Error.Invalid_Operation
	}

	if op == s._read_op {
		s._read_cancel = true
		if s._rx.pending {
			_ = net.async_cancel(s._transport, &s._rx)
		}

		if server_async_cancel_wait(s) {
			server_async_queue(s)
		}

	} else if op == s._write_op {
		s._write_cancel = true
		if s._tx.pending && s._tx_kind == .Data {
			_ = net.async_cancel(s._transport, &s._tx)
		}

	} else {
		return net.Connection_Error.Invalid_Operation
	}

	server_async_queue(s)
	return {}
}

server_async_pump :: proc(data: rawptr) {
	s := cast(^Server_Async_Conn)data
	s._queued = false
	if s._abandoned {
		return
	}

	assert(!s._direct, "a pump ran inside a direct call")

	if s._tx_done {
		s._tx_done = false
		server_async_send_process(s)
	}

	if s._closing || s._failure != nil {
		server_async_shutdown_drive(s)
		return
	}

	if s._phase == .Handshaking {
		server_async_handshake_drive(s)
		return
	}

	if s._phase == .Established {
		if s._handshake_op != nil {
			server_async_handshake_emit(s, {})
			return
		}

		server_async_application_drive(s)
	}
}

server_async_shutdown_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Server_Async_Conn)op.user_data
	s._transport_closed = true
	if s._close_error == nil {
		s._close_error = op.result.err
	}

	server_async_queue(s)
}

server_async_cleanup :: proc(s: ^Server_Async_Conn) {
	if s._cleaned {
		return
	}

	s._cleaned = true
	server_async_engine_end(s)
	server_async_keys_free(s)
	server_async_record_give(s, &s._rx_wire, SERVER_ASYNC_BATCH_BYTES)
	server_async_record_give(s, &s._rx_plain, SERVER_ASYNC_BATCH_BYTES)
	s._plain_dirty = 0
	server_async_record_give(s, &s._tx_wire, SERVER_ASYNC_BATCH_BYTES)
	crypto.zero_explicit(&s._rx_header, size_of(s._rx_header))
	crypto.zero_explicit(&s._post, size_of(s._post))
	crypto.zero_explicit(&s._alpn, size_of(s._alpn))
	crypto.zero_explicit(&s._name, size_of(s._name))
	s._alpn_size, s._name_size, s._post_used, s._plain_at, s._plain_size = 0, 0, 0, 0, 0
	s._read_keys, s._write_keys, s._key_update_pending, s._key_update_request = false, false, false,
		false
	s._config = {}
	s._phase = .Closed
}

engine_server_async_abandon :: proc(s: ^Server_Async_Conn) {
	if !server_async_valid(s) || s._abandoned {
		return
	}

	s._abandoned = true
	server_async_cancel_wait(s)
	server_async_cleanup(s)
	closed := net.Network_Error(net.Connection_Error.Closed)

	if op := s._handshake_op; op != nil {
		op.pending, op.err = false, closed
		s._handshake_op = nil
	}

	for slot in ([3]^^net.Async_Operation{ &s._read_op, &s._write_op, &s._close_op }) {
		if op := slot^; op != nil {
			op.pending, op._owner, op.result = false, nil, { err = closed }
			slot^ = nil
		}
	}

	for op in ([3]^net.Async_Operation{ &s._rx, &s._tx, &s._shutdown }) {
		op.pending, op._owner, op._backend = false, nil, nil
	}

	s._read_buffer, s._write_buffer = nil, nil
	s._closing, s._transport_closing, s._transport_closed = true, true, true
	s._tx_done, s._notify_allowed, s._fatal_alert_allowed = false, false, false
	if s._failure == nil {
		s._failure = closed
	}
}

server_async_shutdown_drive :: proc(s: ^Server_Async_Conn) {
	if !s._closing &&
	   s._read_op != nil &&
	   s._plain_at < s._plain_size &&
	   server_async_read_buffer_ready(s) {
		n := copy(s._read_buffer, s._rx_plain[s._plain_at:s._plain_size])
		s._plain_at += n
		s._read_op.result.count = n
		server_async_emit(s, .Read, {})
	}

	if s._rx.pending {
		_ = net.async_cancel(s._transport, &s._rx)
	}

	server_async_cancel_wait(s)
	if s._tx.pending {
		keep := s._tx_accepted && s._failure == nil

		if s._tx_kind != .Notify && s._tx_kind != .Fatal_Alert && !keep {
			_ = net.async_cancel(s._transport, &s._tx)
		}

		return
	}

	if s._rx.pending {
		return
	}

	if s._fatal_alert_allowed && !s._fatal_alert_sent {
		s._fatal_alert_allowed = false
		sent: bool
		if s._detail == Error(Record_Error.Plaintext_HTTP) {
			sent = server_async_send_raw(
				s,
				transmute([]u8)string(SERVER_PLAINTEXT_HTTP_ANSWER),
				.Fatal_Alert,
				s._close_deadline,
			)
		} else {
			sent = server_async_send_record(
				s,
				.Alert,
				[]u8{ 2, s._fatal_alert },
				.Fatal_Alert,
				s._close_deadline,
			)
		}

		if sent {
			return
		}
	}

	if s._notify_allowed &&
	   !s._notify_sent &&
	   s._failure == nil &&
	   s._write_failure == nil &&
	   time.diff(time.now(), s._close_deadline) > 0 {
		s._notify_allowed = false
		if server_async_send_record(s, .Alert, []u8{ 1, 0 }, .Notify, s._close_deadline) {
			return
		}
	}

	if !s._transport_closing {
		s._transport_closing = true
		e := net.async_close(s._transport, &s._shutdown)

		if e != nil {
			s._close_error = e
			s._transport_closed = true
		}
	}

	if !s._transport_closed || s._queued {
		return
	}

	server_async_cleanup(s)
	e := s._failure

	if s._closing {
		e = net.Connection_Error.Closed
	}

	server_async_handshake_emit(s, e)
	server_async_emit(s, .Read, e)
	server_async_emit(s, .Write, e)
	if s._queued {
		return
	}

	if s._close_op != nil {
		op := s._close_op
		s._close_op = nil
		op.pending, op._owner, op.result.err = false, nil, s._close_error
		op.callback(op)
		return
	}
}

server_async_alert :: proc(detail: Error) -> u8 {
	if alert, ok := server_peer_failure_alert(detail); ok {
		return u8(alert)
	}

	switch detail {
	case .No_Common_Protocol:
		return 120
	case .Client_Authentication_Failed:
		return 42
	case .Binder_Failed, .Finished_Failed:
		return 51
	case .Malformed_Message:
		return 50
	case .Unsupported_Offer:
		return 40
	case .Tag_Mismatch, .Ciphertext_Too_Short:
		return 20
	case .Invalid_Record_Version:
		return 70
	case .Ciphertext_Oversized, .Record_Oversized, .Inner_Plaintext_Oversized:
		return 22
	case .Wrong_Level, .Invalid_Post_Handshake:
		return 10
	}

	if _, record := detail.(Record_Error); record {
		return 10
	}

	return 80
}

server_async_handshake_drive :: proc(s: ^Server_Async_Conn) {
	if s._tx.pending || s._tx_done {
		return
	}

	for _ in 0 ..< 32 {
		event, event_error := engine_server_handshake_peek(s._engine)

		if event_error != nil {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, event_error)
			return
		}

		switch event.kind {
		case .Fatal:
			if event.error == nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Handshake_Timeout)
			} else {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, event.error)
			}

			return
		case .Peer_Parameters:
			s._ccs_allowed = true
			s._early_skip = s._engine._hello.early_data
			s._name_size = copy(s._name[:], event.peer.server_name)
			e := engine_server_handshake_select_parameters(
				s._engine,
				event.id,
				s._config.parameters,
			)

			if e != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
				return
			}

			now := s._config.current_time

			if now == (time.Time{}) {
				now = time.now()
			}

			cert := server_handshake_select_certificate(
				s._engine,
				s._config.certificates,
				s._config.get_certificate,
				s._config.get_certificate_user,
			)
			e = engine_server_handshake_start_flight(s._engine, cert, now)
			if e != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
				return
			}

			if server_handshake_early_accepted(s._engine) {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Unsupported_Offer)
				return
			}
		case .Handshake_Bytes:
			if s._engine._hello.early_data {
				s._early_skip = true
			}

			s._ccs_allowed = true
			if event.level != .Application && (event.level == .Handshake) != s._write_keys {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Wrong_Level)
				return
			}

			s._engine_event = event.id
			_ = server_async_send_record(
				s,
				.Handshake,
				event.bytes,
				.Handshake,
				s._handshake_deadline,
			)
			return
		case .Early_Traffic_Secret:
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Unsupported_Offer)
			return
		case .Traffic_Secret:
			if !server_async_keys_grant(s) {
				return
			}

			s._cipher = event.cipher
			if event.level == .Handshake {
				server_async_install(s, event.direction, event.cipher, event.secret)
			} else if event.level == .Application {
				secret := server_async_secret(s, event.direction)
				assert(len(secret) == len(event.secret))
				copy(secret, event.secret)
				if event.direction == .Read {
					s._application_secrets |= 1
				} else {
					s._application_secrets |= 2
					server_async_application_install(s, .Write)
				}

			} else {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Wrong_Level)
				return
			}

			if e := engine_server_handshake_accept(s._engine, event.id); e != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
				return
			}
		case .Complete:
			if s._application_secrets != 3 {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_State)
				return
			}

			p, e := engine_server_handshake_parameters(s._engine)

			if e != nil || !p.authenticated {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_State)
				return
			}

			s._alpn_size = copy(s._alpn[:], p.alpn)
			s._peer_identity = server_handshake_peer_identity(s._engine)
			s._resumed = server_handshake_resumed(s._engine)
			if engine_server_handshake_accept(s._engine, event.id) != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Event)
				return
			}

			server_async_application_install(s, .Read)
			server_async_engine_end(s)
			server_async_handshake_buffers_give(s)
			s._phase = .Established
			s._ccs_allowed = false
			s._early_skip = false
			s._non_application_records = 0
			server_async_handshake_emit(s, {})
			return
		case .None:
			header, ready := server_async_receive_record(s, s._handshake_deadline)

			if !ready {
				return
			}

			s._handshake_records += 1
			if s._handshake_records > s._config.max_handshake_records {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Limit_Exceeded)
				return
			}

			kind := header.content_type
			body := s._rx_wire[5:s._rx_expected]

			if kind == .Change_Cipher_Spec {
				if !s._ccs_allowed || len(body) != 1 || body[0] != 1 {
					server_async_fail(
						s,
						net.Connection_Error.Protocol_Failed,
						.Unexpected_Content_Type,
					); return
				}

				server_async_record_consumed(s)
				continue
			}

			level := Server_Handshake_Level.Initial

			if kind == .Application_Data && s._early_skip && server_retry_active(s._engine) {
				if !server_async_skip_early(s, header) {
					return
				}

				continue
			} else if kind == .Application_Data && s._early_skip {
				if !server_async_record_take(s, &s._rx_plain, MAX_CIPHERTEXT_SIZE) {
					if s._records_stalled do s._handshake_records -= 1
					return
				}

				s._plain_dirty = max(s._plain_dirty, s._rx_expected)
				k, b, e := record_trial_open(
					&server_async_keys(s).read,
					s._rx_plain,
					s._rx_wire[:s._rx_expected],
				)

				if e == .Tag_Mismatch {
					if !server_async_skip_early(s, header) {
						return
					}

					continue
				}

				s._early_skip = false
				if e != nil {
					server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
					return
				}

				kind, body, level = k, b, .Handshake
			} else if kind == .Application_Data {
				k, b, ok := server_async_open(s)

				if !ok {
					if s._records_stalled do s._handshake_records -= 1
					return
				}

				kind, body, level = k, b, .Handshake
			} else if s._read_keys {
				server_async_fail(
					s,
					net.Connection_Error.Protocol_Failed,
					.Unexpected_Outer_Content_Type,
				); return
			}

			if kind == .Alert {
				server_async_fail(
					s,
					net.Connection_Error.Protocol_Failed,
					peer_alert_error(body[0], body[1]),
				); return
			}

			if kind != .Handshake {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Unexpected_Content_Type)
				return
			}

			n, _, e := engine_server_handshake_feed(s._engine, level, body)

			if e != nil || n != len(body) {
				if e == nil {
					e = .Malformed_Message
				}

				server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
				return
			}

			server_async_record_consumed(s)
		}
	}

	server_async_queue(s)
}

server_async_handshake_buffers_give :: proc(s: ^Server_Async_Conn) {
	if s._rx_used == 0 && s._rx_expected == 0 {
		server_async_record_give(s, &s._rx_wire, 0)
	}

	if s._plain_size == 0 {
		server_async_record_give(s, &s._rx_plain, s._plain_dirty)
		s._plain_dirty = 0
	}

	if s._tx_kind == .None {
		server_async_record_give(s, &s._tx_wire, 0)
	}
}

server_async_skip_early :: proc(s: ^Server_Async_Conn, header: Record_Header) -> bool {
	s._early_skipped += max(0, int(header.length) - GCM_TAG_SIZE - 1)
	if s._early_skipped > SERVER_SKIPPED_EARLY_DATA_MAX {
		server_async_fail(s, net.Connection_Error.Protocol_Failed, .Tag_Mismatch)
		return false
	}

	server_async_record_consumed(s)
	return true
}

server_async_receive_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Server_Async_Conn)op.user_data
	remaining := s._rx_asked
	n := op.result.count

	if n < 0 || n > remaining {
		s._rx_error = net.Connection_Error.Invalid_Count
	} else {
		if s._rx_into_header {
			s._rx_header_used += n
		} else {
			s._rx_used += n
		}

		s._rx_dry =
			s._phase == .Handshaking &&
			n < remaining &&
			time.diff(time.now(), s._handshake_deadline) <= 0
		s._rx_error = op.result.err
		if n == 0 && s._rx_error == nil {
			s._rx_error = net.Connection_Error.No_Progress
		}
	}

	server_async_queue(s)
}

server_async_receive_error :: proc(s: ^Server_Async_Conn) -> bool {
	e := s._rx_error

	if e == nil {
		return false
	}

	if s._phase == .Established &&
	   (network_error_is(e, net.TCP_Recv_Error.Timeout) ||
			   network_error_is(e, net.Connection_Error.Cancelled)) {
		s._rx_error = nil
		if s._read_cancel {
			e = net.Connection_Error.Cancelled
		}

		server_async_emit(s, .Read, e)
	} else {
		if network_error_is(e, net.Connection_Error.Peer_Closed) {
			e = net.Connection_Error.Protocol_Failed
		}

		if s._phase != .Established && network_error_is(e, net.TCP_Recv_Error.Timeout) {
			server_async_fail(s, e, .Handshake_Timeout)
		} else {
			server_async_fail(s, e, s._rx_error)
		}
	}

	return true
}

server_async_frame :: proc(s: ^Server_Async_Conn) -> (ready: bool, framed: bool) {
	if s._rx_header_used < 5 && s._rx_used > s._rx_header_used {
		n := copy(s._rx_header[s._rx_header_used:], s._rx_wire[s._rx_header_used:s._rx_used])
		s._rx_header_used += n
	}

	if s._rx_header_used == 5 && s._rx_expected == 0 {
		h, e := record_header_decode(s._rx_header)

		if e != nil {
			if s._phase == .Handshaking &&
			   s._handshake_records == 0 &&
			   record_header_looks_like_http(s._rx_header) {
				e = Record_Error.Plaintext_HTTP
			}

			server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
			return false, false
		}

		if h.content_type == .Application_Data {
			if !s._read_keys &&
			   !(s._phase == .Handshaking && s._early_skip && server_retry_active(s._engine)) {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .No_Read_Keys)
				return false, false
			}

			if int(h.length) > MAX_CIPHERTEXT_SIZE {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Ciphertext_Oversized)
				return false, false
			}

			if int(h.length) < GCM_TAG_SIZE + 1 {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Ciphertext_Too_Short)
				return false, false
			}

		} else {
			if error := record_header_validate_plaintext(h); error != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, error)
				return false, false
			}
		}

		if !server_async_record_take(s, &s._rx_wire, SERVER_ASYNC_RECORD_BYTES) {
			return false, false
		}

		copy(s._rx_wire, s._rx_header[:])
		s._rx_used = max(s._rx_used, 5)
		s._rx_expected = 5 + int(h.length)
	}

	if s._rx_expected != 0 && s._rx_used >= s._rx_expected {
		if network_error_is(s._rx_error, net.TCP_Recv_Error.Timeout) ||
		   network_error_is(s._rx_error, net.Connection_Error.Cancelled) {
			s._rx_error = nil
		}

		return true, true
	}

	return false, true
}

server_async_receive_record :: proc(
	s: ^Server_Async_Conn,
	deadline: time.Time,
) -> (Record_Header, bool) {
	if s._rx.pending || s._rx_waiting {
		return {}, false
	}

	if ready, framed := server_async_frame(s); !framed {
		return {}, false
	} else if ready {
		h, _ := record_header_decode(s._rx_header)

		return h, true
	}

	if server_async_receive_error(s) {
		return {}, false
	}

	if s._phase == .Established && s._read_cancel {
		server_async_emit(s, .Read, net.Connection_Error.Cancelled)
		return {}, false
	}

	if s._phase == .Established &&
	   deadline != (time.Time{}) &&
	   time.diff(time.now(), deadline) <= 0 {
		server_async_emit(s, .Read, net.TCP_Recv_Error.Timeout)
		return {}, false
	}

	if s._phase == .Handshaking &&
	   s._rx_dry &&
	   deadline != (time.Time{}) &&
	   time.diff(time.now(), deadline) <= 0 {
		server_async_fail(s, net.TCP_Recv_Error.Timeout, .Handshake_Timeout)
		return {}, false
	}

	if s._phase == .Established && s._rx_header_used < 5 && s._rx_used == 0 {
		switch server_async_try_record(s) {
		case .Read:
			return server_async_receive_record(s, deadline)
		case .Ended:
			return {}, false
		case .Fallback:
		case .Wait:
			e := s._config.try_read.wait(
				s._config.try_read.user,
				deadline_tick(deadline),
				server_async_readable,
				s,
			)

			if e == nil {
				s._rx_waiting = true
				return {}, false
			}
		}
	}

	if s._phase == .Handshaking {
		server_async_handshake_buffers_give(s)
	}

	s._rx_into_header = s._rx_header_used < 5
	dst := s._rx_header[s._rx_header_used:]

	if !s._rx_into_header {
		dst = s._rx_wire[s._rx_used:s._rx_expected]
		if s._phase == .Established {
			dst = s._rx_wire[s._rx_used:]
		}
	}

	s._rx_asked = len(dst)
	e := net.async_read(s._transport, &s._rx, dst, deadline_tick(deadline))

	if e != nil {
		s._rx_error = e
		server_async_queue(s)
	}

	return {}, false
}

server_async_readable :: proc(user: rawptr, error: net.Network_Error) {
	s := cast(^Server_Async_Conn)user

	if !s._rx_waiting {
		return
	}

	s._rx_waiting = false
	if error != nil {
		s._rx_error = error
	}

	server_async_queue(s)
}

server_async_cancel_wait :: proc(s: ^Server_Async_Conn) -> bool {
	if !s._rx_waiting {
		return false
	}

	s._rx_waiting = false
	s._config.try_read.cancel(s._config.try_read.user)
	return true
}

Server_Async_Try_Outcome :: enum {
	Read,
	Ended,
	Wait,
	Fallback,
}

server_async_try_record :: proc(s: ^Server_Async_Conn) -> Server_Async_Try_Outcome {
	try_read := s._config.try_read

	if try_read.read == nil {
		return .Fallback
	}

	if !server_async_record_try(s, &s._rx_wire, SERVER_ASYNC_RECORD_BYTES) {
		return .Fallback
	}

	held := copy(s._rx_wire, s._rx_header[:s._rx_header_used])
	n, result, e := try_read.read(try_read.user, s._rx_wire[held:])

	switch result {
	case .Read:
		assert(n > 0 && n <= len(s._rx_wire) - held)
		s._rx_used = held + n
		return .Read
	case .Would_Block:
		server_async_record_give(s, &s._rx_wire, held)
		return .Wait
	case .Unavailable:
		server_async_record_give(s, &s._rx_wire, held)
		return .Fallback
	case .End:
		server_async_record_give(s, &s._rx_wire, held)
		s._rx_error = net.Connection_Error.Peer_Closed
	case .Failed:
		server_async_record_give(s, &s._rx_wire, held)
		s._rx_error = e if e != nil else net.Connection_Error.Protocol_Failed
	}

	server_async_receive_error(s)
	return .Ended
}

server_async_ahead_complete :: proc(s: ^Server_Async_Conn) -> bool {
	if s._rx_expected != 0 || s._rx_used < 5 {
		return false
	}

	length := int(s._rx_wire[3]) << 8 | int(s._rx_wire[4])

	return s._rx_used >= 5 + length
}

server_async_record_consumed :: proc(s: ^Server_Async_Conn, keep_plain := false, release := false) {
	if s._stats.read_records < max(int) {
		s._stats.read_records += 1
	}

	next := max(0, s._rx_used - s._rx_expected)
	crypto.zero_explicit(&s._rx_header, size_of(s._rx_header))
	s._rx_header_used, s._rx_expected = 0, 0

	if next >= 5 {
		end := s._rx_used
		copy(s._rx_wire, s._rx_wire[end - next:end])
		crypto.zero_explicit(raw_data(s._rx_wire[next:]), end - next)
		s._rx_used = next
	} else {
		s._rx_header_used = copy(s._rx_header[:], s._rx_wire[s._rx_used - next:s._rx_used])
		s._rx_used = 0

		if release {
			server_async_record_give(s, &s._rx_wire, 0)
		} else if len(s._rx_wire) > 0 {
			crypto.zero_explicit(raw_data(s._rx_wire), len(s._rx_wire))
		}
	}

	if !keep_plain {
		server_async_plain_consumed(s, release)
	}
}

server_async_plain_consumed :: proc(s: ^Server_Async_Conn, release := false) {
	if release && !server_async_ahead_complete(s) {
		server_async_record_give(s, &s._rx_plain, s._plain_dirty)
	} else if s._plain_dirty > 0 && len(s._rx_plain) > 0 {
		crypto.zero_explicit(raw_data(s._rx_plain), min(s._plain_dirty, len(s._rx_plain)))
	}

	s._plain_dirty = 0
	s._plain_at, s._plain_size = 0, 0
}

server_async_open :: proc(s: ^Server_Async_Conn) -> (TLS_Content_Type, []u8, bool) {
	if !server_async_record_take(s, &s._rx_plain, MAX_CIPHERTEXT_SIZE) {
		return {}, nil, false
	}

	s._plain_dirty = max(s._plain_dirty, s._rx_expected)
	kind, body, e := engine_record_open(
		&server_async_keys(s).read,
		s._rx_plain,
		s._rx_wire[:s._rx_expected],
	)

	if e != nil {
		server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
		return {}, nil, false
	}

	return kind, body, true
}

server_async_send_record :: proc(
	s: ^Server_Async_Conn,
	content: TLS_Content_Type,
	body: []u8,
	kind: Server_Async_Send,
	deadline: time.Time,
) -> bool {
	sealed := RECORD_HEADER_SIZE + len(body) + 1 + GCM_TAG_SIZE

	control := len(s._tx_wire) == 0 && server_async_record_reserve(s, &s._tx_wire, sealed)
	control = control || s._tx_control && len(s._tx_wire) >= sealed

	if !control && !server_async_record_take(s, &s._tx_wire, SERVER_ASYNC_RECORD_BYTES) {
		return false
	}

	n := 0

	if s._write_keys {
		size, e := engine_record_seal(&server_async_keys(s).write, s._tx_wire, content, body)

		if e != nil {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Seal_Failed)
			return false
		}

		n = size
	} else {
		if len(body) > MAX_PLAINTEXT_SIZE {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Limit_Exceeded)
			return false
		}

		header := record_header_encode(
			{ content_type = content, legacy_version = LEGACY_TLS_1_2, length = u16(len(body)) },
		)
		copy(s._tx_wire, header[:])
		copy(s._tx_wire[5:], body)
		n = 5 + len(body)
	}

	server_async_send_wire(s, n, kind, deadline)
	return true
}

SERVER_PLAINTEXT_HTTP_ANSWER :: "HTTP/1.0 400 Bad Request\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Connection: close\r\n" +
	"\r\n" +
	"Client sent an HTTP request to an HTTPS server.\n"

server_async_send_raw :: proc(
	s: ^Server_Async_Conn,
	bytes: []u8,
	kind: Server_Async_Send,
	deadline: time.Time,
) -> bool {
	if !server_async_record_take(s, &s._tx_wire, SERVER_ASYNC_RECORD_BYTES) {
		return false
	}

	server_async_send_wire(s, copy(s._tx_wire, bytes), kind, deadline)
	return true
}

server_async_send_wire :: proc(
	s: ^Server_Async_Conn,
	n: int,
	kind: Server_Async_Send,
	deadline: time.Time,
) {
	s._tx_kind, s._tx_size = kind, n
	s._stats.writes += 1
	e := net.async_write(s._transport, &s._tx, s._tx_wire[:n], deadline_tick(deadline))

	if e != nil {
		s._tx.result = {
			err = e,
		}

		s._tx_done = true
		server_async_queue(s)
	}
}

server_async_send_done :: proc(op: ^net.Async_Operation) {
	s := cast(^Server_Async_Conn)op.user_data
	s._tx_done = true
	server_async_queue(s)
}

server_async_send_process :: proc(s: ^Server_Async_Conn) {
	kind := s._tx_kind
	s._tx_kind = .None
	s._tx_accepted = false
	n, e := s._tx.result.count, s._tx.result.err

	if n < 0 || n > s._tx_size {
		e = net.Connection_Error.Invalid_Count
	}

	if n == s._tx_size &&
	   (network_error_is(e, net.Connection_Error.Cancelled) ||
			   network_error_is(e, net.TCP_Send_Error.Timeout)) {
		e = {}
	}

	if n != s._tx_size || e != nil {
		if e == nil {
			e = net.TCP_Send_Error.Unknown
		}

		if kind == .Notify {
			s._close_error = e
		}

		if kind == .Data && s._phase == .Established {
			server_async_write_fail(s, e, e)
		} else if s._phase == .Handshaking && network_error_is(e, net.TCP_Send_Error.Timeout) {
			server_async_fail(s, e, .Handshake_Timeout)
		} else {
			server_async_fail(s, e, e)
		}

		return
	}

	if s._stats.written_records < max(int) - SERVER_ASYNC_BATCH_RECORDS {
		s._stats.written_records += max(s._tx_records, 1)
	}

	if kind == .Data {
		server_async_record_give(s, &s._tx_wire, 0)
	} else if len(s._tx_wire) > 0 {
		crypto.zero_explicit(raw_data(s._tx_wire), len(s._tx_wire))
	}

	switch kind {
	case .Handshake:
		e := engine_server_handshake_accept(s._engine, s._engine_event)
		s._engine_event = 0
		if e != nil {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
		}
	case .Data:
		if s._write_op != nil {
			s._write_op.result.count += s._tx_plain_count
			if s._write_op.result.count == len(s._write_buffer) {
				server_async_emit(s, .Write, {})
			}
		}
	case .Key_Update:
		server_async_rotate(s, .Write)
		if s._stats.sent_key_updates < max(int) {
			s._stats.sent_key_updates += 1
		}
	case .Notify:
		s._notify_sent = true
	case .Fatal_Alert:
		s._fatal_alert_sent = true
	case .None:
	}

	s._tx_size, s._tx_plain_count, s._tx_records = 0, 0, 0
}

server_async_install :: proc(
	s: ^Server_Async_Conn,
	direction: Server_Handshake_Direction,
	suite: Cipher_Suite,
	secret: []u8,
) {
	keys := server_async_keys(s)

	if direction == .Read {
		record_protection_init(&keys.read, suite, secret)
		s._read_keys = true
	} else {
		record_protection_init(&keys.write, suite, secret)
		s._write_keys = true
	}
}

server_async_secret :: proc(
	s: ^Server_Async_Conn,
	direction: Server_Handshake_Direction,
) -> []u8 {
	keys := server_async_keys(s)
	secret := &keys.client_secret if direction == .Read else &keys.server_secret

	return secret[:hash.DIGEST_SIZES[CIPHER_SUITE_HASH[s._cipher]]]
}

server_async_application_install :: proc(
	s: ^Server_Async_Conn,
	direction: Server_Handshake_Direction,
) {
	server_async_install(s, direction, s._cipher, server_async_secret(s, direction))
}

server_async_rotate :: proc(s: ^Server_Async_Conn, direction: Server_Handshake_Direction) {
	keys := server_async_keys(s)
	protection := &keys.read if direction == .Read else &keys.write
	secret := server_async_secret(s, direction)
	renewed := protection.gen + 1

	schedule_expand(CIPHER_SUITE_HASH[s._cipher], secret, "traffic upd", nil, secret)
	record_protection_init(protection, s._cipher, secret)
	protection.gen = renewed

	if direction == .Read {
		s._peer_rekey_requested = false
	}
}

server_async_post_handshake :: proc(s: ^Server_Async_Conn, body: []u8) -> bool {
	for b, i in body {
		if s._post_used >= 5 {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Post_Handshake)
			return false
		}

		s._post[s._post_used] = b
		s._post_used += 1
		if s._post[0] != 24 ||
		   s._post_used >= 4 && (s._post[1] != 0 || s._post[2] != 0 || s._post[3] != 1) {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Post_Handshake)
			return false
		}

		if s._post_used == 5 {
			if b > 1 || i != len(body) - 1 {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Post_Handshake)
				return false
			}

			server_async_rotate(s, .Read)
			if s._stats.received_key_updates < max(int) {
				s._stats.received_key_updates += 1
			}

			if b == 1 {
				s._key_update_pending = true
			}

			s._post, s._post_used = {}, 0
		}
	}

	return true
}

server_async_read_buffer_ready :: proc(s: ^Server_Async_Conn) -> bool {
	if len(s._read_buffer) > 0 {
		return true
	}

	take := s._config.read_buffer.take

	if take == nil {
		return false
	}

	s._read_buffer = take(s._config.read_buffer.user)

	return len(s._read_buffer) > 0
}

server_async_read_buffer_wait :: proc(s: ^Server_Async_Conn) -> bool {
	records := s._config.records

	if records.wait == nil {
		return false
	}

	switch records.wait(records.user, SERVER_ASYNC_RECORD_BYTES, 1) {
	case .Retry:
		server_async_queue(s)
		return true
	case .Waiting:
		s._records_stalled = true
		return true
	case .Refused:
	}

	return false
}

server_async_read_buffer_clear :: proc(s: ^Server_Async_Conn) {
	if server_async_valid(s) {
		s._config.read_buffer = {}
	}
}

server_async_read_waits :: proc(s: ^Server_Async_Conn) -> bool {
	return len(s._read_buffer) == 0 && s._config.read_buffer.take != nil
}

server_async_record_process :: proc(
	s: ^Server_Async_Conn,
	into: []u8 = nil,
) -> (
	delivered: int,
	ok: bool,
) {
	header, _ := record_header_decode(s._rx_header)

	if header.content_type != .Application_Data {
		server_async_fail(s, net.Connection_Error.Protocol_Failed, .Unexpected_Outer_Content_Type)
		return 0, false
	}

	inner := s._rx_expected - RECORD_HEADER_SIZE - GCM_TAG_SIZE
	direct := into != nil && inner > 0 && len(into) >= inner

	if direct {
		kind, body, e := engine_record_open(
			&server_async_keys(s).read,
			into[:inner],
			s._rx_wire[:s._rx_expected],
		)

		if e != nil {
			crypto.zero_explicit(raw_data(into), inner)
			server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
			return 0, false
		}

		if s._post_used > 0 && kind != .Handshake {
			crypto.zero_explicit(raw_data(into), inner)
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Post_Handshake)
			return 0, false
		}

		if kind == .Application_Data {
			crypto.zero_explicit(raw_data(into[len(body):]), inner - len(body))
			delivered = len(body)
			if delivered > 0 {
				s._non_application_records = 0
				server_async_record_consumed(s, release = true)
				return delivered, true
			}
		}

		ok = server_async_record_kind(s, kind, body, false)
		crypto.zero_explicit(raw_data(into), inner)
		return 0, ok
	}

	kind, body, opened := server_async_open(s)

	if !opened {
		return 0, false
	}

	return 0, server_async_record_kind(s, kind, body, true)
}

server_async_record_kind :: proc(
	s: ^Server_Async_Conn,
	kind: TLS_Content_Type,
	body: []u8,
	keep_data: bool,
) -> bool {
	if s._post_used > 0 && kind != .Handshake {
		server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Post_Handshake)
		return false
	}

	keep := false
	#partial switch kind {
	case .Application_Data:
		if keep_data && len(body) > 0 {
			s._plain_at, s._plain_size = 0, len(body)
			keep = true
		}
	case .Handshake:
		if !server_async_post_handshake(s, body) {
			return false
		}
	case .Alert:
		if body[1] == 0 {
			s._peer_closed = true
			record_protection_clear(&server_async_keys(s).read)
			secret := server_async_secret(s, .Read)
			crypto.zero_explicit(raw_data(secret), len(secret))
		} else if body[1] != 90 {
			server_async_fail(
				s,
				net.Connection_Error.Protocol_Failed,
				peer_alert_error(body[0], body[1]),
			)
			return false
		}
	case:
		server_async_fail(s, net.Connection_Error.Protocol_Failed, .Unexpected_Content_Type)
		return false
	}

	server_async_record_consumed(s, keep, release = true)
	if !keep && !s._peer_closed {
		s._non_application_records += 1
		if s._non_application_records > MAX_NON_APPLICATION_RECORDS {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Limit_Exceeded)
			return false
		}
	}

	return true
}

server_async_direct_ready :: proc(
	s: ^Server_Async_Conn,
	write: bool,
	withdrawn := false,
) -> bool {
	return(
		server_async_valid(s) &&
		!s._abandoned &&
		!s._direct &&
		s._phase == .Established &&
		(withdrawn || s._read_op == nil && !s._rx_waiting) &&
		s._write_op == nil &&
		s._handshake_op == nil &&
		s._close_op == nil &&
		!s._closing &&
		!s._transport_closed &&
		s._failure == nil &&
		!(write && s._write_failure != nil) &&
		!s._tx.pending &&
		!s._tx_done &&
		!s._queued &&
		!s._key_update_pending &&
		!s._rx.pending &&
		s._config.try_read.read != nil
	)
}

server_async_read_withdraw :: proc(s: ^Server_Async_Conn) -> bool {
	if !server_async_valid(s) || s._read_op == nil || !server_async_cancel_wait(s) {
		return false
	}

	op := s._read_op
	s._read_op, s._read_buffer = nil, nil
	op.pending, op._owner = false, nil

	return true
}

server_async_direct_pending :: proc(s: ^Server_Async_Conn) -> bool {
	return(
		s._plain_at < s._plain_size ||
		s._peer_closed ||
		server_async_ahead_complete(s) ||
		s._rx_expected != 0 && s._rx_used >= s._rx_expected
	)
}

server_async_read_direct :: proc(
	s: ^Server_Async_Conn,
	dst: []u8,
) -> (
	int,
	Server_Async_Direct,
	net.Network_Error,
) {
	if len(dst) == 0 || !server_async_direct_ready(s, false) {
		return 0, .Fallback, nil
	}

	s._direct = true
	defer s._direct = false

	for {
		if s._plain_at < s._plain_size {
			n := copy(dst, s._rx_plain[s._plain_at:s._plain_size])
			s._plain_at += n
			if s._plain_at == s._plain_size {
				server_async_plain_consumed(s, release = true)
			}

			s._non_application_records = 0
			return n, .Done, nil
		}

		if s._peer_closed {
			return 0, .End, nil
		}

		keys := server_async_keys(s)

		if !s._peer_rekey_requested &&
		   keys.read.initialized &&
		   keys.read.seq >= record_protection_limit(&keys.read) &&
		   record_protection_can_rekey(&keys.read) {
			server_async_queue(s)
			return 0, .Fallback, nil
		}

		ready, framed := server_async_frame(s)

		if !framed && s._records_stalled {
			return 0, .Fallback, nil
		}

		if !framed {
			return 0, .Failed, s._failure
		}

		if !ready {
			outcome := Server_Async_Try_Outcome.Wait
			empty := s._config.try_read.empty

			if empty == nil || !empty(s._config.try_read.user) {
				outcome = server_async_read_more(s)
			}

			switch outcome {
			case .Read:
				continue
			case .Wait:
				return 0, .Would_Block, nil
			case .Fallback:
				return 0, .Fallback, nil
			case .Ended:
				if s._failure != nil {
					return 0, .Failed, s._failure
				}

				return 0, .Fallback, nil
			}
		}

		delivered, ok := server_async_record_process(s, dst)
		s._stats.direct_reads += 1

		if !ok && s._records_stalled {
			return 0, .Fallback, nil
		}

		if !ok {
			return 0, .Failed, s._failure
		}

		if delivered > 0 {
			return delivered, .Done, nil
		}

		if s._key_update_pending {
			server_async_queue(s)
			return 0, .Fallback, nil
		}
	}
}

server_async_write_direct :: proc(
	s: ^Server_Async_Conn,
	parts: [][]u8,
) -> (
	int,
	Server_Async_Direct,
	net.Network_Error,
) {
	total := 0

	for part in parts {
		total += len(part)
	}

	try_write := s._config.try_write

	if total == 0 || try_write.write == nil || !server_async_direct_ready(s, true) {
		return 0, .Fallback, nil
	}

	assert(!s._tx.pending && !s._tx_done && s._write_op == nil && s._tx_kind == .None)
	keys := server_async_keys(s)
	count := min(total, SERVER_ASYNC_BATCH_RECORDS * MAX_PLAINTEXT_SIZE)

	if count > MAX_PLAINTEXT_SIZE {
		count -= count % MAX_PLAINTEXT_SIZE
	}

	if count < total && count < SERVER_ASYNC_BATCH_RECORDS * MAX_PLAINTEXT_SIZE {
		return 0, .Fallback, nil
	}

	records := (count + MAX_PLAINTEXT_SIZE - 1) / MAX_PLAINTEXT_SIZE

	if limit := record_protection_limit(&keys.write); limit != 0 &&
	   keys.write.seq + u64(records) >= limit - 1 {
		return 0, .Fallback, nil
	}

	s._direct = true
	defer s._direct = false
	size := records * SERVER_ASYNC_RECORD_BYTES

	if len(s._tx_wire) != 0 && len(s._tx_wire) < size {
		server_async_record_give(s, &s._tx_wire, 0)
	}

	if records > 1 && !server_async_record_try(s, &s._tx_wire, size) {
		count, records, size = MAX_PLAINTEXT_SIZE, 1, SERVER_ASYNC_RECORD_BYTES
	}

	if !server_async_record_take(s, &s._tx_wire, size) {
		if s._records_stalled {
			return 0, .Fallback, nil
		}

		return 0, .Failed, s._failure
	}

	n := 0

	for at := 0; at < count; at += MAX_PLAINTEXT_SIZE {
		sealed, e := engine_record_seal_parts(
			&keys.write,
			s._tx_wire[n:n + SERVER_ASYNC_RECORD_BYTES],
			.Application_Data,
			parts,
			at,
			min(MAX_PLAINTEXT_SIZE, count - at),
		)

		if e != nil {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Seal_Failed)
			return 0, .Failed, s._failure
		}

		n += sealed
	}

	s._stats.direct_writes += records
	sent, result, e := try_write.write(try_write.user, s._tx_wire[:n])

	switch result {
	case .Wrote:
		assert(sent > 0 && sent <= n)
	case .Would_Block, .Unavailable:
		sent = 0
	case .Failed:
		failure := e if e != nil else net.Network_Error(net.TCP_Send_Error.Unknown)
		server_async_record_give(s, &s._tx_wire, 0)
		server_async_write_fail(s, failure, failure)
		return 0, .Failed, failure
	}

	if sent == n {
		s._stats.writes += 1
		s._stats.written_records += records
		server_async_record_give(s, &s._tx_wire, 0)
		return count, .Done, nil
	}

	copy(s._tx_wire, s._tx_wire[sent:n])
	s._tx_plain_count, s._tx_records = 0, records
	s._tx_accepted = true
	server_async_send_wire(s, n - sent, .Data, {})
	return count, .Done, nil
}

server_async_sending :: proc(s: ^Server_Async_Conn) -> bool {
	return server_async_valid(s) && s._tx_accepted && (s._tx.pending || s._tx_done)
}

server_async_sends_data :: proc(s: ^Server_Async_Conn) -> bool {
	return server_async_valid(s) && s._tx_kind == .Data && (s._tx.pending || s._tx_done)
}

server_async_sends_record :: proc(s: ^Server_Async_Conn) -> bool {
	return(
		server_async_sends_data(s) &&
		server_async_record_class(len(s._tx_wire)) == SERVER_ASYNC_RECORD_BYTES
	)
}

server_async_write_sealed :: proc(s: ^Server_Async_Conn) -> bool {
	if s._write_op == nil || s._tx_accepted || !server_async_sends_data(s) {
		return false
	}

	return s._write_op.result.count + s._tx_plain_count == len(s._write_buffer)
}

server_async_read_more :: proc(s: ^Server_Async_Conn) -> Server_Async_Try_Outcome {
	if len(s._rx_wire) == 0 {
		return server_async_try_record(s)
	}

	try_read := s._config.try_read
	n, result, e := try_read.read(try_read.user, s._rx_wire[s._rx_used:])

	switch result {
	case .Read:
		assert(n > 0 && n <= len(s._rx_wire) - s._rx_used)
		s._rx_used += n
		return .Read
	case .Would_Block:
		return .Wait
	case .Unavailable:
		return .Fallback
	case .End:
		s._rx_error = net.Connection_Error.Peer_Closed
	case .Failed:
		s._rx_error = e if e != nil else net.Connection_Error.Protocol_Failed
	}

	server_async_receive_error(s)
	return .Ended
}

server_async_application_drive :: proc(s: ^Server_Async_Conn) {
	if s._read_op != nil {
		if len(s._read_buffer) == 0 && !server_async_read_waits(s) {
			server_async_emit(s, .Read, {})
		} else if s._plain_at < s._plain_size && !server_async_read_buffer_ready(s) {
			if !server_async_read_buffer_wait(s) {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Limit_Exceeded)
			}

			return
		} else if s._plain_at < s._plain_size {
			count := s._read_op.result.count
			n := copy(s._read_buffer[count:], s._rx_plain[s._plain_at:s._plain_size])
			s._plain_at += n
			s._read_op.result.count = count + n
			if s._plain_at == s._plain_size {
				server_async_plain_consumed(s, release = true)
			}

			s._non_application_records = 0
			if count + n < len(s._read_buffer) && server_async_ahead_complete(s) {
				server_async_queue(s)
			} else {
				server_async_emit(s, .Read, {})
			}

		} else if s._read_op.result.count > 0 &&
		   (s._peer_closed || !server_async_ahead_complete(s)) {
			server_async_emit(s, .Read, {})
		} else if s._peer_closed {
			server_async_emit(s, .Read, net.Connection_Error.Peer_Closed)
		} else {
			_, ready := server_async_receive_record(s, s._read_deadline)

			if ready {
				if _, ok := server_async_record_process(s); !ok {
					return
				}

				server_async_queue(s)
			}
		}
	}

	if s._closing || s._failure != nil || s._tx.pending || s._tx_done {
		return
	}

	if s._write_failure != nil {
		s._key_update_pending, s._key_update_request = false, false
		server_async_emit(s, .Write, s._write_failure)
		return
	}

	keys := server_async_keys(s)

	if !s._peer_rekey_requested &&
	   keys.read.initialized &&
	   keys.read.seq >= record_protection_limit(&keys.read) &&
	   record_protection_can_rekey(&keys.read) {
		s._key_update_pending, s._key_update_request = true, true
		s._peer_rekey_requested = true
	}

	if s._key_update_pending ||
	   s._write_op != nil && keys.write.seq >= record_protection_limit(&keys.write) - 1 {
		request := u8(1) if s._key_update_request else u8(0)
		s._key_update_pending, s._key_update_request = false, false
		deadline := time.time_add(time.now(), s._config.close_timeout)

		if s._write_op != nil &&
		   s._write_deadline != (time.Time{}) &&
		   time.diff(s._write_deadline, deadline) > 0 {
			deadline = s._write_deadline
		}

		_ = server_async_send_record(
			s,
			.Handshake,
			[]u8{ 24, 0, 0, 1, request },
			.Key_Update,
			deadline,
		)
		return
	}

	if s._write_op == nil {
		return
	}

	if s._write_cancel {
		server_async_emit(s, .Write, net.Connection_Error.Cancelled)
		return
	}

	written := s._write_op.result.count

	if written == len(s._write_buffer) {
		server_async_emit(s, .Write, {})
		return
	}

	if s._write_deadline != (time.Time{}) && time.diff(time.now(), s._write_deadline) <= 0 {
		server_async_emit(s, .Write, net.TCP_Send_Error.Timeout)
		return
	}

	records := SERVER_ASYNC_BATCH_RECORDS

	if limit := record_protection_limit(&keys.write); limit != 0 {
		records = int(min(u64(records), limit - 1 - keys.write.seq))
	}

	assert(records >= 1)

	count := min(records * MAX_PLAINTEXT_SIZE, len(s._write_buffer) - written)
	_ = server_async_send_data(s, s._write_buffer[written:written + count], s._write_deadline)
}

server_async_send_data :: proc(
	s: ^Server_Async_Conn,
	body: []u8,
	deadline: time.Time,
) -> bool {
	assert(s._write_keys)
	assert(len(body) > 0 && len(body) <= SERVER_ASYNC_BATCH_RECORDS * MAX_PLAINTEXT_SIZE)
	records := (len(body) + MAX_PLAINTEXT_SIZE - 1) / MAX_PLAINTEXT_SIZE
	size := records * SERVER_ASYNC_RECORD_BYTES

	if len(s._tx_wire) != 0 && len(s._tx_wire) < size {
		server_async_record_give(s, &s._tx_wire, 0)
	}

	body := body

	if records > 1 && !server_async_record_try(s, &s._tx_wire, size) {
		body, records, size = body[:MAX_PLAINTEXT_SIZE], 1, SERVER_ASYNC_RECORD_BYTES
	}

	if !server_async_record_take(s, &s._tx_wire, size) {
		return false
	}

	n := 0

	for at := 0; at < len(body); at += MAX_PLAINTEXT_SIZE {
		part := body[at:min(at + MAX_PLAINTEXT_SIZE, len(body))]
		sealed, e := engine_record_seal(
			&server_async_keys(s).write,
			s._tx_wire[n:n + SERVER_ASYNC_RECORD_BYTES],
			.Application_Data,
			part,
		)

		if e != nil {
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Seal_Failed)
			return false
		}

		n += sealed
	}

	s._tx_plain_count, s._tx_records = len(body), records
	server_async_send_wire(s, n, .Data, deadline)
	return true
}
