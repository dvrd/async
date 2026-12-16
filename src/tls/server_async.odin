package tls

import "core:crypto"
import "core:mem"
import "core:net"
import "core:time"

SERVER_ASYNC_MAX_OWNED_BYTES :: 256 * 1024

// The record buffers (_rx_wire, _rx_plain, _tx_wire) are this size, or
// _tx_wire SERVER_ASYNC_BATCH_BYTES for a batch. A connection holds one only
// while a record uses it (server_async_record_take): an idle connection holds
// none.
SERVER_ASYNC_RECORD_BYTES :: RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE
// The most application data records one write seals and sends at once: one
// system call for up to 64 KiB, as rustls and Go write theirs.
SERVER_ASYNC_BATCH_RECORDS :: 4
SERVER_ASYNC_BATCH_BYTES :: SERVER_ASYNC_BATCH_RECORDS * SERVER_ASYNC_RECORD_BYTES

// The TCP server never accepts 0-RTT. A ClientHello that offers early_data
// gets a full 1-RTT answer without early_data, and the client's 0-RTT records
// are skipped unread (RFC 8446 section 4.2.10): the records that fail to
// decrypt under the handshake key, or after a HelloRetryRequest the
// application_data records that precede the second ClientHello. This bounds
// what is skipped, counted as each record's length less the 16-byte tag and
// the content type byte; one byte more fails the handshake with
// bad_record_mac. The server issues no ticket that allows early data over TCP,
// so no ticket supplies a max_early_data_size; the bound is one record of
// plaintext, the receive limit OpenSSL's server applies by default. The
// early_data of Server_Ticket_Config, which only QUIC uses, is therefore
// ignored here: its tickets resume and allow no early data.
SERVER_SKIPPED_EARLY_DATA_MAX :: 16384

Server_Async_Init_Error :: enum {
	None,
	Invalid_Owner,
	Invalid_State,
	Invalid_Config,
	Invalid_Transport,
}

Server_Async_Config :: struct {
	// The certificates to serve (Go's Certificates): the only one, or the
	// first whose leaf names the server the client asks for and whose key
	// signs with a scheme it offers (client_hello_supports_certificate); when
	// none does, the first that names it, else the first.
	// Borrowed until the connection closes.
	certificates:                           []^Certificate,
	// Chooses the certificate instead (Go's GetCertificate); nil from it falls
	// back to certificates. One of the two is required.
	get_certificate:                        Get_Certificate,
	get_certificate_user:                   rawptr,
	// The time the leaf is checked at (Go's Time, a clock where this is an
	// instant). Zero is the clock at admission.
	current_time:                           time.Time,
	handshake_timeout, close_timeout:       time.Duration,
	max_owned_bytes, max_handshake_records: int,
	handshake: Server_Handshake_Config,
	// TCP only; preferences borrow until handshake completion.
	parameters: Server_Handshake_Parameters_Config,
	// Where the record buffers come from. Zero: the connection's allocator,
	// each one zeroed when it is granted and when it is freed.
	records:    Server_Async_Records,
	// A read the transport makes at once, without waiting. Zero: every read
	// is the transport's asynchronous one.
	try_read:   Server_Async_Try_Read,
	// Where a read submitted without a buffer gets one (Server_Async_Read_Buffer).
	// Zero: a read with a zero-length buffer completes at once, with nothing.
	read_buffer: Server_Async_Read_Buffer,
	// A write the transport makes at once (Server_Async_Try_Write), for
	// direct writes (server_async_write_direct). Zero: writes take the
	// asynchronous path.
	try_write:   Server_Async_Try_Write,
}

// A non-blocking write of the transport the connection runs over, for the
// connection's task: it writes what the transport takes now and reports how
// much, without waiting.
Server_Async_Try_Write :: struct {
	write: proc(user: rawptr, src: []u8) -> (int, Server_Async_Try_Write_Result, net.Network_Error),
	user:  rawptr,
}

Server_Async_Try_Write_Result :: enum {
	// Octets were written (count > 0, possibly fewer than asked).
	Wrote,
	// The transport takes nothing now.
	Would_Block,
	// The transport failed; the error says how.
	Failed,
	// The transport cannot write now (not on its task).
	Unavailable,
}

// The buffer of a read submitted with none. Such a read waits for plaintext
// as any read does, and calls take only when it has plaintext to hand over,
// then copies it into what take returned and completes: a connection waiting
// for its peer's next record holds no read buffer. An empty result from take
// fails the connection as a record buffer that could not be taken does.
Server_Async_Read_Buffer :: struct {
	take: proc(user: rawptr) -> []u8,
	user: rawptr,
}

// A non-blocking read of the transport the connection runs over, for an
// established connection waiting for its next record: it takes a record
// buffer, reads what the socket holds into it at once, and keeps the buffer
// only with octets in hand. On would-block it gives the buffer back and
// waits for readability with wait (no read, no buffer), then reads again:
// one read per record instead of a header read and a body read, and a
// connection waiting for a record holds no buffer.
// - read must leave the transport armed for readiness when it returns
//   .Would_Block, so the wait that follows sees what arrives after it.
// - wait calls done once: nil when the transport is readable, its read's
//   error otherwise (TCP_Recv_Error.Timeout at deadline); it never reads.
//   cancel ends a wait without its done.
// All three are set, or none: then every read is the transport's
// asynchronous one, the header first.
Server_Async_Try_Read :: struct {
	read:   proc(user: rawptr, dst: []u8) -> (int, Server_Async_Try_Read_Result, net.Network_Error),
	wait:   proc(
		user: rawptr,
		deadline: time.Tick,
		done: proc(done_user: rawptr, error: net.Network_Error),
		done_user: rawptr,
	) -> net.Network_Error,
	cancel: proc(user: rawptr),
	// Optional: true when the transport knows a read would find nothing now
	// (its last read emptied it and nothing was read since), without a
	// system call or a lock. A direct read (server_async_read_direct) then
	// takes no record buffer. A wrong true only delays a read until the
	// caller's wait for readiness, which reports what came.
	empty:  proc(user: rawptr) -> bool,
	user:   rawptr,
}

// The outcome of a direct read or write (server_async_read_direct,
// server_async_write_direct).
Server_Async_Direct :: enum {
	// Plaintext was read, or the write's plaintext was accepted: sealed and
	// sent, or left to the connection to send.
	Done,
	// Nothing to read now: wait for the transport's readiness, then call
	// again.
	Would_Block,
	// The peer sent close_notify: the read side ended.
	End,
	// The connection failed (the returned error); its next drive sends what
	// the failure calls for, as for any failure.
	Failed,
	// The direct path does not apply now: use the asynchronous operations.
	// The connection queued whatever work it needs.
	Fallback,
}

Server_Async_Try_Read_Result :: enum {
	// Octets were read (count > 0).
	Read,
	// Nothing to read now; the transport waits for readiness.
	Would_Block,
	// The peer ended its side.
	End,
	// The transport failed; the error says how.
	Failed,
	// The transport cannot read now (not on its task): take the
	// asynchronous path.
	Unavailable,
}

// A source of record buffers for the connection's records, such as a pool its
// host keeps. take returns one of size octets (SERVER_ASYNC_RECORD_BYTES or
// SERVER_ASYNC_BATCH_BYTES), or nil to refuse it as an allocation failure
// would; give takes one back with the size it was taken with. The connection
// zeroes what may hold plaintext before it gives a buffer back. Both are set,
// or neither.
//
// wait, when set, is asked after take refused: .Waiting when the source's
// pool was empty and it queued the connection until count buffers of size
// are free (plan 148, 4.4: backpressure); the connection then stalls,
// reading nothing more, until server_async_records_ready after the
// source's wake. .Retry: a buffer came back meanwhile, take again.
// .Refused: a refusal no wait helps (a scope's), which fails the
// connection as before.
//
// control, when set, is a small buffer the connection owns for its control
// records: a fatal alert, close_notify, a KeyUpdate (SERVER_ASYNC_CONTROL_BYTES
// holds any of them sealed). They are sealed there rather than in a buffer
// take gives, so a connection can always send them, and so always fail
// cleanly, whatever its source holds.
Server_Async_Records :: struct {
	take:    proc(user: rawptr, size: int) -> [^]u8,
	give:    proc(user: rawptr, buffer: [^]u8, size: int),
	wait:    proc(user: rawptr, size, count: int) -> Server_Async_Record_Wait,
	user:    rawptr,
	control: []u8,
}

// A control record sealed: its header, an alert's two octets or a KeyUpdate's
// five, the content type and the tag, with room to spare.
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
	// The record octets read whole and written, both ways together: what
	// the connection moved (server_async_moved).
	moved_bytes:                                                           int,
	// The writes submitted to the transport: a batch of records is one.
	writes:                                                                int,
	// Records read and written by direct calls.
	direct_reads, direct_writes:                                           int,
	engine: Server_Handshake_Stats, // Subset of owned bytes, not additional bytes.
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
	// The fatal alert, or the 400 that answers Record_Error.Plaintext_HTTP in its place.
	Fatal_Alert,
}

Server_Async_Keys :: struct {
	read, write: Record_Protection,
	// Application traffic secrets of the negotiated suite, in upstream's
	// schedule state: the client secret is the read direction.
	application: Connection_Secrets,
}

// Stable-address, serial owner. Calls/callbacks use the supplied executor's
// thread. Success transfers the transport; keep all state alive until close
// callback, the only callback permitted to free this owner. No copies/reentry
// from other threads. The backend/executor/allocator/certificates must outlive close.
Server_Async_Conn :: struct {
	_self:                                                              ^Server_Async_Conn,
	_transport:                                                         net.Async_Connection,
	_executor:                                                          net.Async_Executor,
	_allocator:                                                         mem.Allocator,
	_config:                                                            Server_Async_Config,
	_phase:                                                             Server_Async_Phase,
	_engine:                                                            Server_Handshake,
	_stats:                                                             Server_Async_Stats,
	// _failure ends both directions. _write_failure ends only the send
	// direction: an application record failed or was torn after the handshake,
	// and reads go on (see server_async_write_fail). _detail is the first.
	_failure, _close_error, _write_failure:                             net.Network_Error,
	_detail:                                                            Error,
	_queued, _closing, _transport_closing, _transport_closed, _cleaned: bool,
	// Set by abandon: nothing is scheduled, submitted or called back any more.
	_abandoned:                                  bool,
	// A direct read or write is running (server_async_read_direct): no
	// pump, and no other direct call, may run meanwhile.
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
	// A readability wait (Server_Async_Try_Read.wait) is in progress.
	_rx_waiting:                                 bool,
	// The octets the pending read asked for. An established connection
	// reads a record's body into the rest of _rx_wire, past the record: the
	// records that came with it (_rx_used past _rx_expected) stay there,
	// moved to its start, once it is consumed (server_async_record_consumed).
	_rx_asked:                                   int,
	// A handshake read completed past the handshake deadline with fewer
	// octets than it asked for: the socket held no more, so the handshake
	// would now wait on the client (server_async_receive_record).
	_rx_dry:                                                            bool,
	_rx_error:                                                          net.Network_Error,
	_rx_wire, _rx_plain, _tx_wire, _key_grant:                          []u8,
	// The records source refused the last take (Server_Async_Records.take);
	// the connection waits for its wake (Server_Async_Records.wait) and
	// reads nothing until server_async_records_ready; _tx_wire is the
	// connection's control buffer (Server_Async_Records.control).
	_source_refused, _records_stalled, _tx_control: bool,
	// The octets of _rx_plain a record was opened into since it was taken:
	// what may hold plaintext when it is given back.
	_plain_dirty:                                                       int,
	_read_keys, _write_keys:                                            bool,
	_application_secrets:                                               u8,
	_cipher:                                                            Cipher_Suite,
	_tx_kind:                                                           Server_Async_Send,
	// The send in flight: its octets, the plaintext and the records it holds.
	_tx_size, _tx_plain_count, _tx_records:                             int,
	_tx_done:                                                           bool,
	// The send in flight is application data a direct write already
	// reported as taken (server_async_write_direct): the caller sees it as
	// written, so it goes out whole before anything else, close_notify
	// included, and a graceful close never cancels it.
	_tx_accepted:                                                       bool,
	_engine_event:                                                      u64,
	_plain_at, _plain_size:                                             int,
	_handshake_records, _non_application_records:                       int,
	_ccs_allowed:                                                       bool,
	// The ClientHello offered early_data, which is never accepted here: 0-RTT
	// records are skipped until the first record that decrypts (see
	// SERVER_SKIPPED_EARLY_DATA_MAX). _early_skipped counts their bytes.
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
	// The caller's tickets without early_data, which the handshake uses.
	_tickets:                                                           Server_Ticket_Config,
}

server_async_valid :: proc(s: ^Server_Async_Conn) -> bool { return s != nil && s._self == s }

// Whether e holds value, in value's own variant: a tag check and one compare,
// where e == value compares the whole union through a generated procedure.
// The engine asks this of every record it reads and every write it sends.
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

	_, valid := alpn_protocols_size(config.parameters.next_protos)

	for cert in config.certificates {
		if cert == nil {
			return .Invalid_Config
		}
	}

	if !server_ticket_config_valid(config.handshake.tickets) { return .Invalid_Config }
	if !client_auth_config_valid(config.handshake.client_auth) { return .Invalid_Config }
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

	// Validate all engine limits without mutating the destination/transport.
	if config.handshake.max_client_hello_bytes < 45 { return .Invalid_Config }

	if config.handshake.max_client_hello_bytes > SERVER_CLIENT_HELLO_MAX_WIRE {
		return .Invalid_Config
	}

	if config.handshake.max_extensions < 1 { return .Invalid_Config }
	if config.handshake.max_extensions > SERVER_CLIENT_HELLO_MAX_ENTRIES { return .Invalid_Config }

	s._self, s._transport, s._executor, s._allocator, s._config, s._phase =
		s, transport, executor, allocator, config, .Ready
	if config.handshake.tickets != nil {
		s._tickets = tickets
		s._config.handshake.tickets = &s._tickets
	}

	if engine_server_handshake_init(
		&s._engine,
		s._config.handshake,
		{ server_async_allocator, s },
	) != nil {
		s^ = {}
		return .Invalid_Config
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
	}

	server_async_queue(s)
	return {}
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
	result.engine, _ = engine_server_handshake_stats(&s._engine)
	return result
}

// Bounded control request, serialized with all record writes. Completion/error
// belongs to the connection; this does not borrow an operation or caller bytes.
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

// The buffer size that holds size octets: SERVER_ASYNC_RECORD_BYTES, or
// SERVER_ASYNC_BATCH_BYTES past it.
server_async_record_class :: proc(size: int) -> int {
	assert(size <= SERVER_ASYNC_BATCH_BYTES)
	if size <= SERVER_ASYNC_RECORD_BYTES {
		return SERVER_ASYNC_RECORD_BYTES
	}

	return SERVER_ASYNC_BATCH_BYTES
}

// Takes a record buffer of size octets into slot, unless slot holds one
// (server_async_record_try). When the source's pool was empty, the
// connection stalls until a buffer comes back
// (server_async_records_stalled: false, the connection untouched, the
// caller returns and the step runs again after the wake). Any other
// refusal fails the connection as a failed allocation does.
server_async_record_take :: proc(s: ^Server_Async_Conn, slot: ^[]u8, size: int) -> bool {
	records := s._config.records

	// .Retry means a buffer came back meanwhile: take again, until the take
	// succeeds or the source waits or refuses. Bounded: past it the
	// connection waits as for an empty pool.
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

// The most takes server_async_record_take makes while the source answers
// .Retry before it waits for the next pass.
SERVER_ASYNC_TAKE_RETRIES :: 8

// _tx_wire as the control buffer (Server_Async_Records.control), when the
// record fits it (size: a control record sealed) and it is free.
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

// Whether the connection holds a record it has read only part of: a
// record's header came (or the last read took one past its record), so its
// wire buffer, a record of the pool, stays taken until the rest comes from
// the peer.
server_async_record_partial :: proc(s: ^Server_Async_Conn) -> bool {
	if len(s._rx_wire) == 0 {
		return false
	}

	if s._rx_expected != 0 {
		return s._rx_used < s._rx_expected
	}

	return s._rx_used >= 5 && !server_async_ahead_complete(s)
}

// The record octets the connection read and wrote since the handshake
// began, a record still arriving counted by what came of it: how far its
// peer moved. A large record that comes slowly moves as its octets come.
server_async_moved :: proc(s: ^Server_Async_Conn) -> int {
	arriving := s._rx_used if len(s._rx_wire) > 0 else s._rx_header_used

	return s._stats.moved_bytes + arriving
}

// The records read whole since the handshake began: one more each time a
// partial record completes.
server_async_records_read :: proc(s: ^Server_Async_Conn) -> int {
	return s._stats.read_records
}

// Whether the connection stalls for a record (server_async_record_take).
server_async_records_stalled :: proc(s: ^Server_Async_Conn) -> bool {
	return s._records_stalled
}

// The records source woke the connection: a buffer came back. A stalled
// connection runs its steps again. On the connection's task.
server_async_records_ready :: proc(s: ^Server_Async_Conn) {
	if !server_async_valid(s) || !s._records_stalled {
		return
	}

	s._records_stalled = false
	server_async_queue(s)
}

// Takes a record buffer of size octets into slot, unless slot holds one:
// from the configured source (Server_Async_Records), else from the
// connection's allocator. The buffer is server_async_record_class(size)
// octets. False, the connection untouched, when max_owned_bytes has no room
// for it or the source or the allocator refuses it.
server_async_record_try :: proc(s: ^Server_Async_Conn, slot: ^[]u8, size: int) -> bool {
	if slot == &s._tx_wire && s._tx_control && len(slot^) < size {
		// The control buffer held for a control record sent before: a larger
		// record takes a buffer of its own. No send is in flight from it
		// (one send at a time).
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

// Gives slot's record buffer back. Its first dirty octets may hold plaintext:
// a source's buffer is zeroed there first, so no other connection reads them;
// the allocator's free zeroes the whole of one.
server_async_record_give :: proc(s: ^Server_Async_Conn, slot: ^[]u8, dirty: int) {
	if raw_data(slot^) == nil {
		return
	}

	class := server_async_record_class(len(slot^))
	records := s._config.records

	if slot == &s._tx_wire && s._tx_control {
		// The control buffer stays the connection's: it is zeroed whole.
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
		// A read that holds the plaintext of records opened before the
		// failure (server_async_application_drive) completes with it: they
		// were authenticated. The next read reports the failure, as rustls
		// and Go's crypto/tls do.
		server_async_emit(s, .Read, {})
	}

	if s._failure == nil {
		s._failure = e
		if s._write_failure == nil {
			s._detail = detail
		}

		// No alert follows a torn record: the send direction is corrupt.
		// None answers a lost connection or the peer's own alert either.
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

// An outgoing application record failed after the handshake, possibly with
// part of it on the wire. Nothing is sent again, not close_notify, not an
// alert, not a KeyUpdate; the read direction has its own key and sequence
// number and keeps delivering plaintext until the peer closes, a read fails or
// the caller closes. The application drive completes the pending write.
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
		// Not even close: its callback could never be delivered.
		return net.Connection_Error.Closed
	}

	if kind != .Close {
		// A failure is reported to later reads and writes even once the
		// transport has closed: a read that took the last buffered plaintext
		// learns why here.
		if !s._closing && s._failure != nil {
			return s._failure
		}

		if s._closing || s._transport_closed {
			return net.Connection_Error.Closed
		}

		if s._failure != nil {
			return s._failure
		}

		// Reads go on after a write failure; writes never do.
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
		// close_notify follows the send in flight when the caller was told it
		// was written; any other send in flight is cancelled instead.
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

	// Only a callback of a direct call could run a pump during one (the
	// connection's task runs one callback at a time), and none does: the
	// transport's try_read and try_write never drive the connection.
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
	_ = engine_server_handshake_destroy(&s._engine)
	server_async_free(s, &s._key_grant, align_of(Server_Async_Keys))
	// What a failed record left in any of them is unknown: each is zeroed.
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

// The cleanup of a completed close, without the close. The normal close needs
// the transport and the executor to deliver its callbacks; when they have
// failed and never will, this is the only way to erase the keys and return the
// connection's memory. Accepted operations are dropped: their pending flags
// are cleared and no callback runs, now or later.
engine_server_async_abandon :: proc(s: ^Server_Async_Conn) {
	if !server_async_valid(s) || s._abandoned {
		return
	}

	s._abandoned = true
	// The transport's readability wait would call back into what cleanup
	// frees.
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

	// The transport no longer refers to the connection's own operations.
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
	// Plaintext opened before the failure goes to the reader first; the next
	// read gets the failure from server_async_submit.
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
		// Data a direct write reported as taken goes out whole on a graceful
		// close, as a write the caller waited for would have.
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
			// What Go's net/http answers a client that spoke plaintext HTTP to
			// a TLS port: a client of HTTP shows it, where an alert says nothing.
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
		return // close callback may free s and op.
	}
}

// The alert a server sends for the failure that ended the connection.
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

	// Any other record is unexpected; any other failure is the server's own.
	if _, record := detail.(Record_Error); record {
		return 10
	}

	return 80
}

server_async_handshake_drive :: proc(s: ^Server_Async_Conn) {
	if s._tx.pending || s._tx_done {
		return
	}

	// The handshake deadline is judged where the handshake would wait: a
	// record read past it (server_async_receive_record, and the transport's
	// own deadline on the read) fails with Handshake_Timeout only when the
	// socket holds nothing to take, so input that is already there is taken
	// in first, as a server looks at its I/O before its timers.
	for _ in 0 ..< 32 {
		event, event_error := engine_server_handshake_peek(&s._engine)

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
			// The ClientHello being answered. After a HelloRetryRequest it is
			// the second one, which cannot offer early_data: nothing is
			// skipped after it.
			s._early_skip = s._engine._hello.early_data
			s._name_size = copy(s._name[:], event.peer.server_name)
			e := engine_server_handshake_select_parameters(
				&s._engine,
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
				&s._engine,
				s._config.certificates,
				s._config.get_certificate,
				s._config.get_certificate_user,
			)
			e = engine_server_handshake_start_flight(&s._engine, cert, now)
			if e != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
				return
			}

			// The engine accepts early data only in QUIC mode; this binding
			// has no early traffic key and never delivers 0-RTT data.
			if server_handshake_early_accepted(&s._engine) {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Unsupported_Offer)
				return
			}
		case .Handshake_Bytes:
			// A stateful HRR can precede Peer_Parameters. When the first
			// ClientHello offered early_data, the application_data records
			// before the second one are 0-RTT data to skip.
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
			if !server_async_grant(
				s,
				&s._key_grant,
				size_of(Server_Async_Keys),
				align_of(Server_Async_Keys),
			) {
				return
			}

			s._cipher = event.cipher
			if event.level == .Handshake {
				server_async_install(s, event.direction, event.cipher, event.secret)
			} else if event.level == .Application {
				server_async_application_secret(s, event.direction, event.cipher, event.secret)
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

			// The secret event is wiped by acceptance; only active protections
			// and the two pending/current application secrets survive here. The
			// server write direction changes after its Finished, including alerts;
			// application API readiness still requires authenticated Complete.
			if e := engine_server_handshake_accept(&s._engine, event.id); e != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
				return
			}
		case .Complete:
			if s._application_secrets != 3 {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_State)
				return
			}

			p, e := engine_server_handshake_parameters(&s._engine)

			if e != nil || !p.authenticated {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_State)
				return
			}

			s._alpn_size = copy(s._alpn[:], p.alpn)
			s._peer_identity = server_handshake_peer_identity(&s._engine)
			s._resumed = server_handshake_resumed(&s._engine)
			if engine_server_handshake_accept(&s._engine, event.id) != nil {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Event)
				return
			}

			server_async_application_install(s, .Read)
			_ = engine_server_handshake_destroy(&s._engine)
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

			if kind == .Application_Data && s._early_skip && server_retry_active(&s._engine) {
				// After a HelloRetryRequest there is no key to try: every
				// application_data record before the second ClientHello is
				// 0-RTT data (RFC 8446 section 4.2.10).
				if !server_async_skip_early(s, header) {
					return
				}

				continue
			} else if kind == .Application_Data && s._early_skip {
				// Records that fail under the handshake key are 0-RTT data;
				// the first one that decrypts starts the client's flight.
				if !server_async_record_take(s, &s._rx_plain, MAX_CIPHERTEXT_SIZE) {
					// A stall reads this record again after the wake.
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

			n, _, e := engine_server_handshake_feed(&s._engine, level, body)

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

	server_async_queue(s) // Bound one pump's in-memory work without losing progress.
}

// Gives back the record buffers the handshake used, as an established
// connection holds them only while it uses them: a connection that completes
// its handshake and then idles (a browser's preconnect, or a client that
// never sends) would otherwise keep about 50 KiB until its first record or
// write. _rx_wire stays while it holds octets read past the client's Finished
// (the next records), _rx_plain while it holds plaintext not yet read, and
// _tx_wire while a write is in flight. Each was zeroed when its record was
// consumed or sent; _rx_plain is zeroed again where a record was opened.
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

// Drops the received record as skipped 0-RTT data. Past
// SERVER_SKIPPED_EARLY_DATA_MAX the handshake fails with bad_record_mac.
server_async_skip_early :: proc(s: ^Server_Async_Conn, header: Record_Header) -> bool {
	// The header check refuses shorter records; no record lowers the count.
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
		// An end of stream without close_notify: the detail keeps Peer_Closed.
		if network_error_is(e, net.Connection_Error.Peer_Closed) {
			e = net.Connection_Error.Protocol_Failed
		}

		if s._phase != .Established && network_error_is(e, net.TCP_Recv_Error.Timeout) {
			// The handshake read found nothing past the deadline.
			server_async_fail(s, e, .Handshake_Timeout)
		} else {
			server_async_fail(s, e, s._rx_error)
		}
	}

	return true
}

// The record framing of the octets already read: moves the next header out
// of the record buffer, checks it, takes the record buffer for its body, and
// reports whether a whole record is held (ready). framed is false when the
// header failed the connection.
server_async_frame :: proc(s: ^Server_Async_Conn) -> (ready: bool, framed: bool) {
	if s._rx_header_used < 5 && s._rx_used > s._rx_header_used {
		// The next record's header, among the octets the last read took.
		n := copy(s._rx_header[s._rx_header_used:], s._rx_wire[s._rx_header_used:s._rx_used])
		s._rx_header_used += n
	}

	if s._rx_header_used == 5 && s._rx_expected == 0 {
		h, e := record_header_decode(s._rx_header)

		if e != nil {
			// A plaintext HTTP request where the first record was due is
			// answered with a 400 rather than an alert (server_async_shutdown_drive).
			if s._phase == .Handshaking &&
			   s._handshake_records == 0 &&
			   record_header_looks_like_http(s._rx_header) {
				e = Record_Error.Plaintext_HTTP
			}

			server_async_fail(s, net.Connection_Error.Protocol_Failed, e)
			return false, false
		}

		// legacy_record_version is not checked: RFC 8446 section 5.1 says it
		// MUST be ignored for all purposes, and this server speaks only TLS 1.3.
		if h.content_type == .Application_Data {
			// 0-RTT records that follow a HelloRetryRequest are skipped unread.
			if !s._read_keys &&
			   !(s._phase == .Handshaking && s._early_skip && server_retry_active(&s._engine)) {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .No_Read_Keys)
				return false, false
			}

			if int(h.length) > MAX_CIPHERTEXT_SIZE {
				server_async_fail(s, net.Connection_Error.Protocol_Failed, .Ciphertext_Oversized)
				return false, false
			}

			// Too short for the tag and the content type: it cannot decrypt,
			// which is bad_record_mac (RFC 8446 section 5.2). It is never
			// skipped as early data either.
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

		// The only record a connection waits for: it holds none of the
		// read meanwhile (the plaintext's is its reserve).
		if !server_async_record_take(s, &s._rx_wire, SERVER_ASYNC_RECORD_BYTES) {
			return false, false
		}

		copy(s._rx_wire, s._rx_header[:])
		s._rx_used = max(s._rx_used, 5)
		s._rx_expected = 5 + int(h.length)
	}

	if s._rx_expected != 0 && s._rx_used >= s._rx_expected {
		// Complete authenticated records win transient cancellation/deadline
		// races. Other trailing transport errors stay visible at the next read.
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

	// During the handshake a read past the deadline is still made: the
	// transport takes what the socket holds and times out only when it would
	// wait (server_async_receive_error reports that as Handshake_Timeout).
	// The last resort, for a transport that does not honor the read's
	// deadline: once a read past the deadline came back short, the socket
	// had nothing more, and the next read would wait on the client.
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
			// The octets read go through the same framing as any read's.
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

			// The wait is refused (a read already in progress): read as
			// without try_read.
		}
	}

	s._rx_into_header = s._rx_header_used < 5
	dst := s._rx_header[s._rx_header_used:]

	if !s._rx_into_header {
		dst = s._rx_wire[s._rx_used:s._rx_expected]
		// An established connection reads what the socket holds, up to
		// the record buffer, as rustls' deframer does: the records that came
		// with this one need no read each. The header came first, alone, so
		// a connection that waits for a record holds no buffer.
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

// The readability wait's end: readable (error nil), or the read's error.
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

// Ends a readability wait in progress; true when there was one. It held
// nothing: no buffer goes back.
server_async_cancel_wait :: proc(s: ^Server_Async_Conn) -> bool {
	if !s._rx_waiting {
		return false
	}

	s._rx_waiting = false
	s._config.try_read.cancel(s._config.try_read.user)
	return true
}

Server_Async_Try_Outcome :: enum {
	// Octets came, and the record buffer holds them.
	Read,
	// The read ended the connection's read side or failed it (reported).
	Ended,
	// Nothing to read now: the buffer went back; wait for readability.
	Wait,
	// No try_read, no room for a buffer, or the transport cannot read now:
	// the header-only asynchronous read, as without try_read.
	Fallback,
}

// The established read with try_read: takes a record buffer, moves the
// header octets already held into it, and reads what the socket holds after
// them.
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
		// The header octets now live in the wire buffer as well.
		return .Read
	case .Would_Block:
		server_async_record_give(s, &s._rx_wire, held)
		return .Wait
	case .Unavailable:
		server_async_record_give(s, &s._rx_wire, held)
		return .Fallback
	case .End:
		// The transport's end, as an asynchronous read reports it.
		server_async_record_give(s, &s._rx_wire, held)
		s._rx_error = net.Connection_Error.Peer_Closed
	case .Failed:
		server_async_record_give(s, &s._rx_wire, held)
		s._rx_error = e if e != nil else net.Connection_Error.Protocol_Failed
	}

	server_async_receive_error(s)
	return .Ended
}

// Whether the octets the last read took past a record hold the next whole
// record: it is opened without a read.
server_async_ahead_complete :: proc(s: ^Server_Async_Conn) -> bool {
	if s._rx_expected != 0 || s._rx_used < 5 {
		return false
	}

	length := int(s._rx_wire[3]) << 8 | int(s._rx_wire[4])

	return s._rx_used >= 5 + length
}

// release: the buffers go back to the thread's spares (an established
// connection holds them only while it uses them): _rx_wire holds ciphertext
// only, and _rx_plain is zeroed where a record was opened into it. Otherwise
// they are zeroed and kept.
server_async_record_consumed :: proc(s: ^Server_Async_Conn, keep_plain := false, release := false) {
	if s._stats.read_records < max(int) {
		s._stats.read_records += 1
		s._stats.moved_bytes += s._rx_expected
	}

	// What the read took past the record: the next records' octets. A whole
	// header's worth moves to the buffer's start and keeps it; less moves to
	// the header, and the buffer goes as for none.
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
			// Ciphertext only: its plaintext was opened into _rx_plain.
			server_async_record_give(s, &s._rx_wire, 0)
		} else if len(s._rx_wire) > 0 {
			crypto.zero_explicit(raw_data(s._rx_wire), len(s._rx_wire))
		}
	}

	if !keep_plain {
		server_async_plain_consumed(s, release)
	}
}

// The plaintext was read. release gives _rx_plain back unless a whole record
// was read ahead, which opens into it next: it is kept for that one rather
// than given back and taken again. Otherwise, or when kept, it is zeroed
// where a record was opened into it.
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
	// The record's own size: a control record fits the control buffer.
	sealed := RECORD_HEADER_SIZE + len(body) + 1 + GCM_TAG_SIZE

	// A control record goes into the control buffer, so it never waits.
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

// The answer to a plaintext HTTP request on the TLS port (Record_Error.Plaintext_HTTP).
SERVER_PLAINTEXT_HTTP_ANSWER :: "HTTP/1.0 400 Bad Request\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Connection: close\r\n" +
	"\r\n" +
	"Client sent an HTTP request to an HTTPS server.\n"

// Sends bytes as they are, outside any record.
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

// Writes the first n bytes of s._tx_wire.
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

		// A torn application record corrupts only the send direction. Every
		// other record (handshake, KeyUpdate, alert, close_notify) ends both.
		// How much of the record went out stays in s._tx.result.count.
		if kind == .Data && s._phase == .Established {
			server_async_write_fail(s, e, e)
		} else if s._phase == .Handshaking && network_error_is(e, net.TCP_Send_Error.Timeout) {
			// A handshake write the client did not take by the deadline: the
			// handshake timed out, as a read that found nothing does.
			server_async_fail(s, e, .Handshake_Timeout)
		} else {
			server_async_fail(s, e, e)
		}

		return
	}

	if s._stats.written_records < max(int) - SERVER_ASYNC_BATCH_RECORDS {
		s._stats.written_records += max(s._tx_records, 1)
		s._stats.moved_bytes += n
	}

	if kind == .Data {
		// As the receive buffers: the next record takes it again (the free
		// zeroes it).
		// The sealed record: ciphertext only.
		server_async_record_give(s, &s._tx_wire, 0)
	} else if len(s._tx_wire) > 0 {
		crypto.zero_explicit(raw_data(s._tx_wire), len(s._tx_wire))
	}

	switch kind {
	case .Handshake:
		e := engine_server_handshake_accept(&s._engine, s._engine_event)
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

// Installs a handshake traffic secret of suite for one direction.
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

// Keeps an application traffic secret for KeyUpdate. The client's secret
// protects what this server reads.
server_async_application_secret :: proc(
	s: ^Server_Async_Conn,
	direction: Server_Handshake_Direction,
	suite: Cipher_Suite,
	secret: []u8,
) {
	keys := server_async_keys(s)
	schedule_load_secret(&keys.application, suite, secret, direction == .Read)
	keys.application.is_client = false
}

// Derives the keys of the current application secret of one direction
// (upstream's update_connection_aead) and moves them into its protection.
server_async_application_install :: proc(
	s: ^Server_Async_Conn,
	direction: Server_Handshake_Direction,
) {
	keys := server_async_keys(s)

	if direction == .Read {
		update_connection_aead(&keys.application, true, false)
		record_protection_init(&keys.read, &keys.application.client_aead)
		s._read_keys = true
	} else {
		update_connection_aead(&keys.application, false, false)
		record_protection_init(&keys.write, &keys.application.server_aead)
		s._write_keys = true
	}
}

// KeyUpdate: the next generation of one direction (upstream's
// update_connection_secret), installed at sequence zero.
server_async_rotate :: proc(s: ^Server_Async_Conn, direction: Server_Handshake_Direction) {
	keys := server_async_keys(s)
	update_connection_secret(&keys.application, direction == .Write)
	if direction == .Read {
		record_protection_init(&keys.read, &keys.application.client_aead)
		s._peer_rekey_requested = false
	} else {
		record_protection_init(&keys.write, &keys.application.server_aead)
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

// Whether the read in progress has a buffer for the plaintext in hand: its
// own, or one a read submitted without a buffer takes now
// (Server_Async_Read_Buffer). False when that take came back empty.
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

// A read buffer refused because the records source's pool was empty: the
// connection stalls for the next record (server_async_records_ready), or
// queues itself again when one came back meanwhile. False for any other
// refusal.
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

// Stops taking read buffers (Server_Async_Read_Buffer): from here on a read
// submitted without a buffer completes at once, with nothing, as with no
// read_buffer. For a connection handed to code that brings its own buffers.
server_async_read_buffer_clear :: proc(s: ^Server_Async_Conn) {
	if server_async_valid(s) {
		s._config.read_buffer = {}
	}
}

// A read with no buffer that waits for plaintext (Server_Async_Read_Buffer).
server_async_read_waits :: proc(s: ^Server_Async_Conn) -> bool {
	return len(s._read_buffer) == 0 && s._config.read_buffer.take != nil
}

// Opens the whole record server_async_receive_record reported ready and
// processes it: application data is kept for reads (_plain_at, _plain_size),
// a post-handshake message, close_notify or user_canceled is handled, and
// anything else fails the connection. False when the connection failed.
//
// into, when it has room for the record's inner plaintext, is where the
// record is opened instead of _rx_plain: delivered is the application data
// it holds then. Nothing unauthenticated or not application data is left in
// it: the inner range is zeroed when the open fails and after any other
// content type.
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

		// A post-handshake message in pieces allows nothing else between
		// them (RFC 8446 section 5.1), as server_async_record_kind holds
		// for the asynchronous path: checked before anything is delivered.
		if s._post_used > 0 && kind != .Handshake {
			crypto.zero_explicit(raw_data(into), inner)
			server_async_fail(s, net.Connection_Error.Protocol_Failed, .Invalid_Post_Handshake)
			return 0, false
		}

		if kind == .Application_Data {
			// The content type octet and any padding past the body.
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

// What server_async_record_process does with an opened record of kind;
// keep_data: application data stays in _rx_plain for reads.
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
			crypto.zero_explicit(
				&server_async_keys(s).application.client_secret,
				size_of(server_async_keys(s).application.client_secret),
			)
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

	// An established connection holds a record buffer only while it uses it:
	// an idle one holds none (the next record takes them again), so a
	// connection that waits costs its keys and little more.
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

// Whether the connection can be read (write false) or written (write true)
// directly now: established, nothing of its own in progress or queued (no
// operation, no send in flight, no pump queued, no KeyUpdate to send, no
// read or readability wait of its own), not failed, and not inside another
// direct call. The direct calls check it themselves; a caller asks it to
// choose its path before it waits.
server_async_direct_ready :: proc(s: ^Server_Async_Conn, write: bool) -> bool {
	return(
		server_async_valid(s) &&
		!s._abandoned &&
		!s._direct &&
		s._phase == .Established &&
		s._read_op == nil &&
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
		!s._rx_waiting &&
		s._config.try_read.read != nil
	)
}

// Whether a direct read would find something without the transport:
// plaintext already opened, a whole record already read, or the peer's end.
// A caller about to wait for the transport's readiness asks this first, so
// records read ahead are never left waiting for a readiness that already
// came.
server_async_direct_pending :: proc(s: ^Server_Async_Conn) -> bool {
	return(
		s._plain_at < s._plain_size ||
		s._peer_closed ||
		server_async_ahead_complete(s) ||
		s._rx_expected != 0 && s._rx_used >= s._rx_expected
	)
}

// Reads plaintext into dst without an operation: the plaintext already
// opened, else the records already read, else what the transport holds now
// (Server_Async_Try_Read), opening one record straight into dst when it has
// room. Only while server_async_direct_ready(s, false); .Fallback otherwise,
// and when a record calls for work of the asynchronous path (a KeyUpdate to
// send, the peer's key at its bound): the connection then queued that work.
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
			// The asynchronous drive asks the peer to update its key.
			server_async_queue(s)
			return 0, .Fallback, nil
		}

		ready, framed := server_async_frame(s)

		if !framed && s._records_stalled {
			// No record buffer: the asynchronous path waits for one.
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
			// A KeyUpdate that asks for ours: the asynchronous drive sends it.
			server_async_queue(s)
			return 0, .Fallback, nil
		}
	}
}

// Seals the plaintext of parts (their concatenation) into application data
// records and writes them to the transport at once (Server_Async_Try_Write),
// without an operation, when that is all of it: less than one record, or
// whole records up to SERVER_ASYNC_BATCH_RECORDS (one batch). A write with
// more, or with a part record past whole ones, falls back. When the batch's
// buffer is refused it takes the first record only: a short write. Returns the
// plaintext taken. The records go to _tx_wire, taken as an asynchronous
// write's are and charged alike, and
// what the transport does not take now stays there as the connection's
// send (_tx), which goes out through the asynchronous path before anything
// else: the connection is then not ready for another direct write until it
// went. Only while server_async_direct_ready(s, true) and try_write is set;
// .Fallback otherwise, and when the batch would reach the write key's bound
// (the asynchronous drive sends the KeyUpdate first). A transport failure
// fails the write direction (server_async_write_fail): .Failed.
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

	// Nothing sealed before may still be on its way: this one would pass it.
	assert(!s._tx.pending && !s._tx_done && s._write_op == nil && s._tx_kind == .None)
	keys := server_async_keys(s)
	count := min(total, SERVER_ASYNC_BATCH_RECORDS * MAX_PLAINTEXT_SIZE)

	if count > MAX_PLAINTEXT_SIZE {
		count -= count % MAX_PLAINTEXT_SIZE
	}

	if count < total {
		// The rest would be a record of its own on the next call. The
		// asynchronous path takes whole records and keeps the write in
		// flight, so the caller's next write joins the rest (an HTTP/2
		// driver queues its frames behind it) and records stay full.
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
		// A handshake record's buffer, zeroed when it was sent.
		server_async_record_give(s, &s._tx_wire, 0)
	}

	if records > 1 && !server_async_record_try(s, &s._tx_wire, size) {
		// No room for a batch (max_owned_bytes, the records source's scope):
		// the write's first record only, a short write the caller completes
		// with its next call, as an asynchronous write falls back to one
		// record. The record is full, so records stay full.
		count, records, size = MAX_PLAINTEXT_SIZE, 1, SERVER_ASYNC_RECORD_BYTES
	}

	if !server_async_record_take(s, &s._tx_wire, size) {
		if s._records_stalled {
			// No record for it now: the asynchronous path waits for one.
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

	s._stats.moved_bytes += sent

	if sent == n {
		s._stats.writes += 1
		s._stats.written_records += records
		server_async_record_give(s, &s._tx_wire, 0)
		return count, .Done, nil
	}

	// The rest is the connection's send now, as an asynchronous write's
	// would be: the transport takes it as it can, and nothing passes it.
	copy(s._tx_wire, s._tx_wire[sent:n])
	s._tx_plain_count, s._tx_records = 0, records
	s._tx_accepted = true
	server_async_send_wire(s, n - sent, .Data, {})
	return count, .Done, nil
}

// Whether application data a direct write reported as taken is still on
// its way (sent in part, or sent and not yet processed): the caller treats
// it as its write in flight, and closes only after it went.
server_async_sending :: proc(s: ^Server_Async_Conn) -> bool {
	return server_async_valid(s) && s._tx_accepted && (s._tx.pending || s._tx_done)
}

// Reads what the transport holds now into the record buffer, after the
// octets already held: .Read (some came), .Wait (none now), .Fallback (the
// transport cannot read here), or .Ended (the read failed or the peer ended:
// server_async_receive_error handled it).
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
			// The records already read fill the rest of the read, as one
			// pass of rustls' reader decrypts every whole record it holds.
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
		// Nothing is sent after a torn record. A KeyUpdate the peer requested
		// needs no answer: the write key never protects another record.
		s._key_update_pending, s._key_update_request = false, false
		server_async_emit(s, .Write, s._write_failure)
		return
	}

	keys := server_async_keys(s)
	// The peer reached its rekey bound: ask it once per key to update, before
	// it reaches the abort bound where its records are refused. A peer that sent
	// close_notify has no key left: its cleared one is not at the bound.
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

	// The KeyUpdate goes out at the record before the write key's bound
	// (above): a batch ends before it.
	records := SERVER_ASYNC_BATCH_RECORDS

	if limit := record_protection_limit(&keys.write); limit != 0 {
		records = int(min(u64(records), limit - 1 - keys.write.seq))
	}

	assert(records >= 1)

	count := min(records * MAX_PLAINTEXT_SIZE, len(s._write_buffer) - written)
	_ = server_async_send_data(s, s._write_buffer[written:written + count], s._write_deadline)
}

// Seals body into application data records, MAX_PLAINTEXT_SIZE octets each
// but the last, at consecutive sequence numbers into one buffer, and sends
// them as one write. A record that fails to seal fails the connection: none
// of the batch is sent, and no later record follows a missing one.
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
		// A handshake record's buffer, zeroed when it was sent.
		server_async_record_give(s, &s._tx_wire, 0)
	}

	body := body

	if records > 1 && !server_async_record_try(s, &s._tx_wire, size) {
		// No room for a batch (max_owned_bytes, the source's scope): one
		// record at a time, as a write always could.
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
