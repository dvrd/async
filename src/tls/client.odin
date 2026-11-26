package tls

import "core:crypto"
import "core:crypto/aead"
import "core:crypto/x509"
import "core:mem"
import trans "core:net"
import "core:os"
import "core:time"
import credential_store "credentials/store"

// Connection configuration and state

// Borrowed, immutable configuration. The name, roots, and certificates must
// outlive Conn. Use Root_Pool to load a platform PEM bundle; keep the pool alive.
Config :: struct {
	server_name:       string,
	root_cas:          []^x509.Certificate,
	// Zero uses ten seconds. Negative durations are invalid.
	// On wrapped transports this temporarily replaces, then clears deadlines.
	// A custom transport without deadline callbacks must bound its own I/O;
	// explicitly requesting a nonzero timeout requires callback support.
	handshake_timeout: time.Duration,
	// Ordered opaque names, borrowed and immutable through the full handshake
	// (including async completion). Zero offers preserve legacy behavior.
	alpn_protocols: []string,
	// Nil keeps a full handshake. Tickets are validated and discarded unless
	// remember_tickets stores one into this borrowed session and, when set,
	// into session_cache. The cache is caller-owned, bounded, and isolated by
	// server name. 0-RTT stays off unless early_data is set. Certificate checks
	// are unchanged when the server sends a certificate or does not select the PSK.
	session:          ^Session,
	session_cache:    ^Session_Cache,
	remember_tickets: bool,
	// Nil refuses early data. A policy is the only opt-in, and its allow
	// procedure must accept only replay-safe methods. It is borrowed for the
	// handshake and must not apply application effects itself.
	early_data: ^Early_Data_Policy,
	// Optional immutable identity store, borrowed through handshake completion.
	client_credentials: ^credential_store.Store,
	// Optional generation pinned by an origin pool, borrowed through handshake.
	client_credential_lease: ^credential_store.Lease,
	// The first flight and the answers accepted for it. The zero value keeps
	// the TLS_AES_128_GCM_SHA256/X25519 offer with the TLS 1.2 fallback.
	offer: Client_Offer,
	// Internal, for this package's tests and harnesses: Cipher_Suite and
	// Named_Group are private to the package, as upstream declares them.
	// Upstream offer only: restrict it to these suites (in this order) or to
	// these groups, each sent with its key share. Nil keeps upstream's lists.
	_cipher_suites: []Cipher_Suite,
	_groups: []Named_Group,
	// Debugging options that destroy security, as upstream's client_handshake
	// takes them: the certificate chain is parsed but not verified (the
	// CertificateVerify signature still is), and the traffic secrets are
	// written in NSS key log format to a file the connection then closes.
	unsafe_skip_verify: bool,
	unsafe_secret_logger: ^os.File,
	// An empty root_cas stays empty instead of loading the platform anchors:
	// verification then fails for want of an authority.
	no_system_roots: bool,
}

@(private)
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
	Invalid_Client_Credentials,
	Invalid_Offer,
}

Conn_Phase :: enum {
	Uninitialized,
	Handshake_Pending,
	Awaiting_Server_Hello,
	Hello_Retry_Received,
	Server_Hello_Received,
	Handshake_Keys_Ready,
	Server_Finished_Received, // Received, not yet verified/authenticated.
	Established,
	Failed,
	Closed,
}

// Caller-owned; do not copy or mutate an initialized Conn.
// A full handshake must succeed before application I/O is exposed.
Conn :: struct {
	transport:                    trans.Connection,
	// The asynchronous driver queues control writes instead of blocking.
	defer_key_updates:            bool,
	// Set by the Socket facade: the engine then accepts and refuses exactly
	// what upstream's client does (see socket.odin).
	upstream_client:              bool,
	// Socket facade only: the send direction ended with an alert, after
	// which upstream's sender is gone and close says nothing more.
	send_ended:                   bool,
	config:                       Config,
	phase:                        Conn_Phase,
	// Internal handshake material. Only the handshake message (no record
	// header) participates in transcript authentication.
	client_hello:                 [MAX_CLIENT_HELLO_SIZE]u8,
	client_hello_size:            int,
	// The ClientHello's legacy session id: random for the Upstream offer
	// (middlebox compatibility), empty for the Compatible offer. The server
	// must echo it.
	legacy_session_id:            [LEGACY_SESSION_ID_SIZE]u8,
	legacy_session_id_size:       int,
	// The Upstream offer's compatibility ChangeCipherSpec records.
	ccs_sent:                     bool,
	ccs_received:                 int,
	// The fatal alert of a failed handshake, until the driver writes it.
	alert_wire:                   [HANDSHAKE_ALERT_WIRE_SIZE]u8,
	alert_size:                   int,
	alert_staged:                 bool,
	// One private key per offered group, until ServerHello selects one.
	ephemeral:                    Ephemeral_Keys,
	client_hello_error:           Client_Hello_Send_Error,
	server_hello:                 [MAX_UPSTREAM_SERVER_HELLO_SIZE]u8,
	server_hello_size:            int,
	server_parameters:            Server_Hello,
	server_hello_error:           Server_Hello_Read_Error,
	// Upstream's schedule state: the stage secret, then the traffic secrets
	// of the negotiated suite. Record keys live in the protections below.
	keys:                         Handshake_Keys,
	secrets:                      Connection_Secrets,
	handshake_send:               Record_Protection,
	handshake_receive:            Record_Protection,
	handshake_keys_error:         Handshake_Keys_Error,
	handshake_record_error:       Handshake_Record_Read_Error,
	// Framing only; message semantics and peer authentication follow later.
	server_handshake_header:      [4]u8,
	server_handshake_header_used: int,
	server_handshake_remaining:   int,
	server_handshake_type:        u8,
	application:                  Application_State,
	handshake_error:              Handshake_Error,
	handshake_complete:           bool,
	// Owns the negotiated name; exposed only by authenticated connection_state.
	alpn_selected:                [MAX_ALPN_PROTOCOL_SIZE]u8,
	alpn_selected_size:           int,
	// Used only by dial; client may wrap any caller-supplied transport.
	tcp:                          trans.TCP_Connection,
	retry_transcript:             [MAX_RETRY_TRANSCRIPT_SIZE]u8,
	retry_transcript_size:        int,
	// Size of the message_hash prefix; the HelloRetryRequest follows it.
	retry_message_hash_size:      int,
	retry_client_hello:           [MAX_RETRY_CLIENT_HELLO_SIZE]u8,
	retry_client_hello_size:      int,
	// Owned only when the caller supplied no roots. Explicit roots are the
	// sole trust set for that connection.
	system_roots:                 ^Root_Pool,
	// Everything the connection allocates comes from here: given to `client`.
	allocator:                    mem.Allocator,
	tls12:                        TLS12_Client,
	psk_offered:                  bool,
	psk_selected:                 bool,
	// Borrowed from session or session_cache for this handshake. Not owned.
	offered_session:              ^Session,
 session_identity:[32]u8,
 session_roots_identity:[32]u8,
 session_identity_present,session_identity_valid:bool,
	early_offered:                bool,
	early_accepted:               bool,
	early_rejected:               bool,
	early_effect_done:            bool,
	resumption_master:            [MAX_TRANSCRIPT_HASH_SIZE]u8,
	have_resumption_master:       bool,
	// Through server Finished; a requested client flight is appended to it.
	server_finished_transcript:   Handshake_Transcript,
	have_server_finished_transcript: bool,
	// Through server Finished only: the application secrets' transcript.
	application_transcript:       Handshake_Transcript,
	// Digest through client Finished, for the resumption master secret.
	client_finished_hash:         [MAX_TRANSCRIPT_HASH_SIZE]u8,
	have_client_finished_hash:    bool,
	client_auth_requested: bool,
	client_auth_used: bool,
	client_auth_schemes: [32]u16,
	client_auth_scheme_count: int,
	// The certificate_request_context to echo. Only a Socket accepts one in
	// the handshake, as upstream's client does.
	client_auth_context: [255]u8,
	client_auth_context_size: int,
	client_auth_flight: []u8,
	client_auth_offset: int,
}

@(private)
engine_config_validate :: proc(config: Config) -> Client_Error {
 if config.client_credential_lease!=nil {
  if config.client_credentials==nil {return .Invalid_Client_Credentials}
  if _,e:=credential_store.lease_generation(config.client_credentials,config.client_credential_lease^);e.kind!=.None {return .Invalid_Client_Credentials}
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

	// A nil slice is omitted trust and fails before any dial. A non-nil empty
	// slice asks for platform anchors. Verification is never skipped.
	if raw_data(config.root_cas) == nil && !config_roots_optional(config) {
		return .Missing_Trust_Roots
	}
	for root in config.root_cas {
		if root == nil do return .Invalid_Trust_Root
	}
	if _, valid := alpn_protocols_size(config.alpn_protocols); !valid {return .Invalid_ALPN}
	if !config_offer_valid(config) {
		return .Invalid_Offer
	}
	return .None
}

// Like Go's tls.Client, wrapping performs no network I/O.
// Ownership of the transport transfers only on success. On failure the caller
// retains it. A closed Conn cannot be reinitialized accidentally.
@(private)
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
	// h3 is not a TCP record offer. Reject before any handshake write.
	if err := alpn_tcp_rejects_h3(settings.alpn_protocols); err != .None {
		system_roots_release_pool(roots, allocator)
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

// Whether the configuration may leave root_cas empty.
@(private)
config_roots_optional :: proc(config: Config) -> bool {
	return config.unsafe_skip_verify || config.no_system_roots
}

// Loads Darwin/Unix system anchors for a non-nil empty root list.
// A nil list is omitted trust. An explicit slice is not combined with the system store.
@(private)
client_trust :: proc(
	config: Config,
	allocator: mem.Allocator,
) -> (
	settings: Config,
	roots: ^Root_Pool,
	err: Client_Error,
) {
	settings = config
	if len(settings.root_cas) == 0 && !config_roots_optional(config) {
		if raw_data(settings.root_cas) == nil {
			return {}, nil, .Missing_Trust_Roots
		}
		allocated, allocation_error := new(Root_Pool, allocator)
		if allocation_error != nil || allocated == nil {
			return {}, nil, .Missing_Trust_Roots
		}
		loaded := engine_root_pool_load_system(allocated)
		if loaded.kind != .None || allocated.count == 0 {
			root_pool_destroy(allocated)
			free(allocated, allocator)
			return {}, nil, .Missing_Trust_Roots
		}
		settings.root_cas = allocated.roots[:allocated.count]
		roots = allocated
	}
	if validate_error := engine_config_validate(settings); validate_error != .None {
		system_roots_release_pool(roots, allocator)
		return {}, nil, validate_error
	}
	return settings, roots, .None
}

@(private)
system_roots_release_pool :: proc(pool: ^Root_Pool, allocator: mem.Allocator) {
	if pool == nil do return
	root_pool_destroy(pool)
	free(pool, allocator)
}

@(private)
system_roots_release :: proc(conn: ^Conn) {
	if conn == nil || conn.system_roots == nil do return
	// root_cas borrows the pool. Drop that view before the bytes are freed.
	conn.config.root_cas = nil
	pool := conn.system_roots
	conn.system_roots = nil
	system_roots_release_pool(pool, conn.allocator)
}

// Connection establishment and inspection

@(private)
Dial_Error_Kind :: enum {
	None,
	Invalid_State,
	Invalid_Config,
	TCP_Dial_Failed,
	Handshake_Failed,
}

@(private)
Dial_Error :: struct {
	kind:      Dial_Error_Kind,
	config:    Client_Error,
	network:   trans.Network_Error,
	handshake: Handshake_Error,
}

// Like Go's tls.Dial, this opens TCP and authenticates TLS before returning.
// An empty server_name is inferred from host. DNS/TCP connection establishment
// uses core:net's dial behavior; handshake_timeout bounds the TLS phase only.
// conn must stay at the same address until closed and must not be copied.
@(private)
engine_dial :: proc(
	conn: ^Conn,
	host: string,
	port: int,
	config: Config,
	allocator := context.allocator,
) -> Dial_Error {
	if conn == nil || conn.phase != .Uninitialized {
		return {kind = .Invalid_State}
	}

	settings := config
	if settings.server_name == "" {
		settings.server_name = host
	}

	if err := engine_config_validate(settings); err != .None {
		return {kind = .Invalid_Config, config = err}
	}
	// Before any TCP socket. QUIC's h3 token never enters this record stack.
	if err := alpn_tcp_rejects_h3(settings.alpn_protocols); err != .None {
		return {kind = .Invalid_Config, config = err}
	}

	socket, dial_err := trans.dial_tcp(host, port)
	if dial_err != nil {
		return {kind = .TCP_Dial_Failed, network = dial_err}
	}

	// client overwrites Conn, so install the socket after wrapping its stable
	// embedded adapter address. No transport I/O happens inside client.
	underlying := trans.tcp_connection(&conn.tcp)
	if err := engine_client(conn, underlying, settings, allocator); err != .None {
		trans.close(socket)
		return {kind = .Invalid_Config, config = err}
	}

	conn.tcp = {
		socket = socket,
	}
	if err := engine_handshake(conn); err.kind != .None {
		engine_close(conn)
		return {kind = .Handshake_Failed, handshake = err}
	}

	return {}
}

Connection_State :: struct {
	handshake_complete: bool,
	version:            u16,
	cipher_suite:       Cipher_Suite,
	server_name:        string,
	// Borrows fixed Conn storage until failure/close; empty before authentication
	// and when the server omits ALPN. Does not borrow the server flight.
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
	return {
		handshake_complete = conn.handshake_complete,
		resumed=conn.handshake_complete&&conn.psk_selected,
		version = conn.server_parameters.version,
		cipher_suite = conn.server_parameters.cipher_suite,
		server_name = conn.config.server_name,
		negotiated_protocol = protocol,
	}
}

// Connection deadlines

// Zero clears a deadline. Like read/write, callers must serialize these
// operations; this client does not yet support concurrent connection access.
@(private)
engine_set_read_deadline :: proc(conn: ^Conn, deadline: time.Time) -> trans.Network_Error {
	if conn == nil || conn.phase == .Uninitialized {
		return trans.Connection_Error.Invalid_Connection
	}

	if conn.phase == .Closed do return trans.Connection_Error.Closed

	return trans.set_read_deadline(conn.transport, deadline)
}

@(private)
engine_set_write_deadline :: proc(conn: ^Conn, deadline: time.Time) -> trans.Network_Error {
	if conn == nil || conn.phase == .Uninitialized {
		return trans.Connection_Error.Invalid_Connection
	}

	if conn.phase == .Closed do return trans.Connection_Error.Closed

	return trans.set_write_deadline(conn.transport, deadline)
}

@(private)
engine_set_deadline :: proc(conn: ^Conn, deadline: time.Time) -> trans.Network_Error {
	if conn == nil || conn.phase == .Uninitialized {
		return trans.Connection_Error.Invalid_Connection
	}

	if conn.phase == .Closed do return trans.Connection_Error.Closed

	return trans.set_deadline(conn.transport, deadline)
}

// Immediate connection shutdown

// Releases a connection without sending close_notify. Use after protocol/I/O
// failure when a graceful write cannot safely complete within a deadline.
@(private)
engine_abort :: proc(conn: ^Conn) -> IO_Error {
	if conn == nil || conn.phase == .Uninitialized {
		return {kind = .Invalid_State}
	}

	if conn.phase == .Closed do return {}

	conn.phase = .Closed
	alpn_clear(conn)
	application_clear(&conn.application)
	handshake_keys_clear(conn)
	if err := conn.transport.close(conn.transport.data); err != nil {
		return {kind = .Transport_Close_Failed, transport = err}
	}

	return {}
}


// Asynchronous connection operations

// Caller-owned until callback, which is always deferred. A zero deadline in
// async_handshake uses Config.handshake_timeout (ten seconds by default).
Async_Handshake_Operation :: struct {
	callback:  proc(op: ^Async_Handshake_Operation),
	user_data: rawptr,
	pending:   bool,
	err:       trans.Network_Error,
	result:    Handshake_Error,
}

// Owned by the executor's thread. Do not copy; retain at a stable address until
// async close completes. Config and trust roots borrow caller storage. The
// executor, transport and allocator must outlive all callbacks. Complete the
// explicit handshake before submitting application reads or writes.
Async_Conn :: struct {
	protocol:                                                          Conn,
	transport:                                                         trans.Async_Connection,
	executor:                                                          trans.Async_Executor,
	allocator:                                                         mem.Allocator,
	initialized, queued, closing, transport_closing, transport_closed: bool,
	// Set by abandon: nothing is scheduled, submitted or called back any more.
	abandoned:                                                         bool,
	notify_allowed, notify_sent:                                       bool,
	// Ends both directions: a read-side, protocol or handshake failure.
	failure:                                                           trans.Network_Error,
	// Ends only the send direction: an application record failed or was torn
	// after the handshake. TLS 1.3 keys each direction separately, so the
	// receive side still works; nothing is sent again (see async_write_terminal).
	write_failure:                                                     trans.Network_Error,
	// The first failure of either kind.
	io_error:                                                          IO_Error,
	close_error:                                                       trans.Network_Error,
	handshake_op:                                                      ^Async_Handshake_Operation,
	handshake_deadline:                                                time.Time,
	flight:                                                            []u8,
	flight_used:                                                       int,
	hello:                                                             [MAX_SERVER_HELLO_MESSAGE_SIZE]u8,
	hello_used, ignored_ccs:                                           int,
	finishing:                                                         bool,
	read_op, write_op, close_op:                                       ^trans.Async_Operation,
	read_buffer, write_buffer:                                         []u8,
	read_deadline, write_deadline:                                     time.Time,
	read_cancel, write_cancel:                                         bool,
	rx, tx, shutdown:                                                  trans.Async_Operation,
	rx_wire:                                                           [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8,
	rx_plain:                                                          [MAX_CIPHERTEXT_SIZE]u8,
	rx_used, rx_expected:                                              int,
	rx_error:                                                          trans.Network_Error,
	tx_wire:                                                           [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8,
	tx_size, tx_plain_count:                                           int,
	tx_kind:                                                           Async_Send_Kind,
	tx_done:                                                           bool,
}

// Shares the authenticated state view without exposing the async driver's
// embedded protocol or borrowing its transient server-flight allocation.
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

// Wraps without I/O. Success transfers transport ownership; failure leaves it
// with the caller. Roots and allocator are explicit, as in the blocking client.
@(private)
engine_async_client :: proc(
	conn: ^Async_Conn,
	underlying: trans.Async_Connection,
	executor: trans.Async_Executor,
	config: Config,
	allocator := context.allocator,
) -> Client_Error {
	if conn == nil do return .Nil_Connection
	if conn.initialized do return .Already_Initialized
	if underlying.submit == nil || underlying.cancel == nil || executor.schedule == nil do return .Invalid_Transport
	settings, roots, trust_error := client_trust(config, allocator)
	if trust_error != .None do return trust_error
	if err := alpn_tcp_rejects_h3(settings.alpn_protocols); err != .None {
		system_roots_release_pool(roots, allocator)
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

// The handshake occupies its own operation. Read/write submissions are rejected
// until it succeeds. Cancellation is terminal for a partially exchanged handshake.
@(private)
engine_async_handshake :: proc(
	conn: ^Async_Conn,
	op: ^Async_Handshake_Operation,
	deadline := time.Time{},
) -> trans.Network_Error {
	if conn == nil || !conn.initialized do return trans.Connection_Error.Invalid_Connection
	if op == nil || op.callback == nil do return trans.Connection_Error.Invalid_Operation
	if conn.closing || conn.transport_closed do return trans.Connection_Error.Closed
	if op.pending || conn.handshake_op != nil do return trans.Connection_Error.Operation_Pending
	if conn.protocol.phase != .Handshake_Pending && conn.protocol.phase != .Established do return trans.Connection_Error.Protocol_Failed
	op.pending, op.err, op.result = true, {}, {}
	conn.handshake_op = op
	timeout := conn.protocol.config.handshake_timeout
	if timeout == 0 do timeout = 10 * time.Second
	conn.handshake_deadline = time.time_add(time.now(), timeout)
	if deadline != (time.Time{}) && time.diff(deadline, conn.handshake_deadline) > 0 do conn.handshake_deadline = deadline
	async_queue(conn)
	return {}
}

@(private)
engine_async_cancel_handshake :: proc(conn: ^Async_Conn) -> trans.Network_Error {
	if conn == nil || !conn.initialized do return trans.Connection_Error.Invalid_Connection
	if conn.handshake_op == nil || conn.protocol.phase == .Established do return {}
	async_terminal(conn, trans.Connection_Error.Cancelled, {})
	return {}
}

// Exposes the same application byte-stream contract as asynchronous TCP.
// Handshake/authentication errors remain available in async_failure.
async_connection :: proc(conn: ^Async_Conn) -> trans.Async_Connection {
	if conn == nil || !conn.initialized do return {}
	return {data = conn, submit = async_submit, cancel = async_cancel}
}

@(private)
engine_async_failure :: proc(conn: ^Async_Conn) -> IO_Error {
	if conn == nil do return {kind = .Invalid_State}
	return conn.io_error
}

@(private)
async_submit :: proc(
	data: rawptr,
	op: ^trans.Async_Operation,
	kind: trans.Async_Operation_Kind,
	buffer: []u8,
	tick: time.Tick,
) -> trans.Network_Error {
	conn := cast(^Async_Conn)data
	deadline := deadline_time(tick)
	// A failure is reported to later reads and writes even once the transport
	// has closed: a read that took the last buffered plaintext learns why here.
	if kind != .Close && !conn.closing && conn.failure != nil do return conn.failure
	if conn.closing || conn.transport_closed && kind != .Close do return trans.Connection_Error.Closed
	if kind != .Close {
		// Reads go on after a write failure; writes never do.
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
		// An interrupted TLS write can leave a partial record on the wire.
		// Only idle, healthy writers can safely send close_notify.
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

@(private)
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

@(private)
async_queue :: proc(conn: ^Async_Conn) {
	if !conn.queued {
		conn.queued = true
		conn.executor.schedule(conn.executor.data, async_pump, conn)
	}
}

@(private)
async_pump :: proc(data: rawptr) {
	conn := cast(^Async_Conn)data
	if conn.abandoned do return
	conn.queued = false
	if conn.tx_done {
		conn.tx_done = false
		async_send_process(conn)
	}
	// A write failure alone leaves the connection to the application drive,
	// which keeps reading and completes the failed write.
	if conn.closing || conn.failure != nil {
		async_shutdown_drive(conn)
		return // close callback can free conn
	}
	if conn.protocol.phase != .Established {
		if conn.handshake_op != nil do async_handshake_drive(conn)
	} else {
		if conn.handshake_op != nil do async_handshake_complete(conn, {})
		if !conn.closing && conn.failure == nil do async_application_drive(conn)
	}
}

@(private)
async_terminal :: proc(conn: ^Async_Conn, error: trans.Network_Error, details: IO_Error) {
	if conn.failure == nil {
		conn.failure = error
		if conn.write_failure == nil do conn.io_error = details
		if conn.handshake_op != nil && conn.protocol.handshake_error.kind == .None {
			conn.protocol.handshake_error = {
				kind      = .Server_Flight_Read_Failed,
				transport = error,
			}
		}
		conn.protocol.phase = .Failed
		alpn_clear(&conn.protocol)
		crypto.zero_explicit(&conn.protocol.resumption_master, size_of(conn.protocol.resumption_master))
		conn.protocol.have_resumption_master = false
		crypto.zero_explicit(&conn.protocol.server_finished_transcript, size_of(conn.protocol.server_finished_transcript))
		conn.protocol.have_server_finished_transcript = false
	}
	async_queue(conn)
}

// An outgoing application record failed after the handshake, possibly with
// part of it on the wire. The send direction is corrupt: nothing is sent
// again, not close_notify, not a KeyUpdate. The receive direction has its own
// key and sequence number and keeps delivering plaintext until the peer
// closes, a read fails or the caller closes. The phase stays Established, and
// the application drive completes the pending write with this error.
@(private)
async_write_terminal :: proc(conn: ^Async_Conn, error: trans.Network_Error, details: IO_Error) {
	if conn.failure == nil && conn.write_failure == nil {
		conn.write_failure = error
		conn.io_error = details
	}
	conn.notify_allowed = false
	async_queue(conn)
}

@(private)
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

@(private)
async_handshake_complete :: proc(conn: ^Async_Conn, error: trans.Network_Error) {
	op := conn.handshake_op
	if op == nil do return
	conn.handshake_op = nil
	op.pending, op.err, op.result = false, error, conn.protocol.handshake_error
	op.callback(op)
}

@(private)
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
	// Plaintext decrypted before the failure goes to the reader first; the
	// next read gets the failure from async_submit.
	inbound := &conn.protocol.application
	if !conn.closing && conn.read_op != nil && len(conn.read_buffer) > 0 && inbound.inbound_at < inbound.inbound_size {
		n := copy(conn.read_buffer, inbound.inbound[inbound.inbound_at:inbound.inbound_size])
		inbound.inbound_at += n
		conn.read_op.result.count = n
		async_emit(conn, .Read, {})
	}
	async_emit(conn, .Read, error)
	async_emit(conn, .Write, error)
	if conn.closing && conn.notify_allowed && !conn.notify_sent && conn.failure == nil && conn.write_failure == nil {
		size, seal_error := engine_record_seal(
			&conn.protocol.application.send,
			conn.tx_wire[:],
			.Alert,
			[]u8{1, 0},
		)
		conn.notify_allowed = false
		if seal_error == .None {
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
		// conn and op may have been freed by callback.
	}
}

// Erases the keys and buffers and frees what the connection allocated.
@(private)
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

// The cleanup of a completed close, without the close: see server_async_abandon.
// Accepted operations are dropped with pending cleared and no callback runs.
// closing then makes every later operation, close included, return Closed, and
// queued keeps the dead executor from being asked to run the pump again.
@(private)
engine_async_abandon :: proc(conn: ^Async_Conn) {
	if conn == nil || !conn.initialized || conn.abandoned do return
	conn.abandoned = true
	async_cleanup(conn)
	closed := trans.Network_Error(trans.Connection_Error.Closed)

	if op := conn.handshake_op; op != nil {
		op.pending, op.err = false, closed
		conn.handshake_op = nil
	}

	for slot in ([3]^^trans.Async_Operation{&conn.read_op, &conn.write_op, &conn.close_op}) {
		if op := slot^; op != nil {
			op.pending, op._owner, op.result = false, nil, {err = closed}
			slot^ = nil
		}
	}

	for op in ([3]^trans.Async_Operation{&conn.rx, &conn.tx, &conn.shutdown}) {
		op.pending, op._owner, op._backend = false, nil, nil
	}

	conn.read_buffer, conn.write_buffer = nil, nil
	conn.closing, conn.transport_closing, conn.transport_closed = true, true, true
	conn.queued, conn.tx_done, conn.notify_allowed = true, false, false
	conn.protocol.phase = .Closed
	if conn.failure == nil do conn.failure = closed
}

@(private)
async_shutdown_done :: proc(op: ^trans.Async_Operation) {
	conn := cast(^Async_Conn)op.user_data
	conn.transport_closed = true
	if conn.close_error == nil do conn.close_error = op.result.err
	async_queue(conn)
}

// Bounds memory and processing for peers that never produce application data.
MAX_NEW_SESSION_TICKET_BODY_SIZE :: 4 + 4 + 1 + 255 + 2 + 65535 + 2 + 65534
@(private)
MAX_NON_APPLICATION_RECORDS :: 1024
// Upstream's client gives up a recv after this many records without data.
@(private)
UPSTREAM_MAX_USELESS_RECORDS :: 16
@(private)
NEW_SESSION_TICKET_TYPE :: cast(u8)4

@(private)
IO_Error_Kind :: enum {
	None,
	EOF,
	Closed,
	Invalid_State,
	Handshake_Failed,
	Transport_Read_Failed,
	Transport_Write_Failed,
	Transport_Close_Failed,
	Unexpected_EOF,
	Invalid_Record,
	Encryption_Failed,
	Decryption_Failed,
	Unexpected_Content_Type,
	Peer_Alert,
	Interleaved_Record,
	Record_Boundary_Violation,
	Invalid_Post_Handshake,
	Post_Handshake_Oversized,
	No_Progress,
}

@(private)
IO_Error :: struct {
	kind:                           IO_Error_Kind,
	handshake:                      Handshake_Error,
	transport:                      trans.Network_Error,
	protection:                     Record_Protection_Error,
	record:                         Record_Error,
	transferred:                    int,
	alert_level, alert_description: u8,
}

// Internal connection-owned state. Its fixed post-handshake buffer covers the
// protocol's largest NewSessionTicket, without attacker-controlled allocation.
// Reading and writing this connection concurrently is not supported yet.
Application_State :: struct {
	initialized:                                  bool,
	send, receive:                                Record_Protection,
	// Application traffic secrets of both directions (upstream's schedule
	// state); a KeyUpdate advances one of them and re-keys its protection.
	secrets:                                      Connection_Secrets,
	inbound:                                      [MAX_INNER_PLAINTEXT_SIZE]u8,
	inbound_at, inbound_size:                     int,
	post_handshake:                               [4 + MAX_NEW_SESSION_TICKET_BODY_SIZE]u8,
	post_used, post_expected:                     int,
	peer_closed:                                  bool,
	key_update_pending:                           bool,
	failure:                                      IO_Error,
	resumption_secret:                            [MAX_TRANSCRIPT_HASH_SIZE]u8,
	resumption_secret_size:                       int,
	have_resumption:                              bool,
}

application_init :: proc {
	application_init_schedule,
	application_init_secrets,
}

// Takes over the client's application traffic secrets and AEAD state from
// the schedule. A nonempty resumption_master allows tickets to be remembered.
@(private)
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
	// The key log moves with the secrets: later KeyUpdates are logged too,
	// and application_clear closes the file, as upstream's close does.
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

// TLS_AES_128_GCM_SHA256 application secrets by value, for peers that drive
// the pure codecs. The protections use the keys and IVs exactly as given; a
// later KeyUpdate derives from the traffic secrets.
@(private)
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
	schedule_load_secret(&state.secrets, .TLS_AES_128_GCM_SHA256, local.client_traffic_secret[:], true)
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

@(private)
application_clear :: proc(state: ^Application_State) {
	if state != nil {
		clear_connection_secrets(&state.secrets)
		crypto.zero_explicit(state, size_of(Application_State))
	}
}

// Reads stream bytes only after handshake authentication succeeds. A short
// destination retains the rest of the decrypted record for later calls. EOF
// means authenticated close_notify; a raw transport close is Unexpected_EOF.
@(private)
engine_read :: proc(conn: ^Conn, dst: []u8) -> (received: int, error: IO_Error) {
	if err := application_ensure(conn); err.kind != .None {
		return 0, err
	}

	if conn.tls12.negotiated do return tls12_application_read(conn, dst)

	received, error = application_read_records(conn, dst)
	if error.kind != .None && error.kind != .EOF {
		return 0, application_fail(conn, error)
	}
	return received, error
}

// The receive direction of an established TLS 1.3 connection: it touches
// only the receive protection, the inbound buffer and the server's traffic
// secret, so one thread may run it while another runs
// application_write_records. A failure is returned, not recorded: the caller
// owns the connection's terminal state. A KeyUpdate request is answered here
// unless conn.defer_key_updates leaves key_update_pending for the caller.
@(private)
application_read_records :: proc(conn: ^Conn, dst: []u8) -> (received: int, error: IO_Error) {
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
		return 0, {kind = .EOF}
	}

	limit := MAX_NON_APPLICATION_RECORDS
	if conn.upstream_client {
		limit = UPSTREAM_MAX_USELESS_RECORDS
	}

	for useless := 0; useless < limit; useless += 1 {
		content_type, content, record_err := application_record_read(conn)
		if record_err.kind != .None {
			return 0, record_err
		}

		if state.post_used > 0 && content_type != .Handshake {
			return 0, {kind = .Interleaved_Record}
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
			if alert_error := application_alert_apply(state, content); alert_error.kind != .None {
				return 0, alert_error
			}
		case .Handshake:
			if err := application_post_handshake(conn, content); err.kind != .None {
				return 0, err
			}

			// Upstream counts empty records and user_canceled, not KeyUpdates.
			if conn.upstream_client {
				useless -= 1
			}
		case:
			return 0, {kind = .Unexpected_Content_Type}
		}
	}
	return 0, {kind = .No_Progress}
}

@(private)
application_alert_read :: proc(conn: ^Conn, content: []u8) -> IO_Error {
	err := application_alert_apply(&conn.application, content)
	if err.kind == .Peer_Alert {
		return application_fail(conn, err)
	}
	return err
}

// close_notify ends the receive direction (EOF) and user_canceled is
// ignored; any other alert is the peer's fatal error, returned unrecorded.
@(private)
application_alert_apply :: proc(state: ^Application_State, content: []u8) -> IO_Error {
	switch content[1] {
	case 0:
		state.peer_closed = true
		record_protection_clear(&state.receive)
		crypto.zero_explicit(&state.secrets.server_secret, size_of(state.secrets.server_secret))
		return {kind = .EOF}
	case 90:
		return {}
	}
	return {kind = .Peer_Alert, alert_level = content[0], alert_description = content[1]}
}

// Splits application bytes into records of at most 16KiB. A partial transport
// write is terminal: its record cannot be retried under a reused nonce. The
// returned count includes only complete records successfully sent.
@(private)
engine_write :: proc(conn: ^Conn, src: []u8) -> (written: int, error: IO_Error) {
	if err := application_ensure(conn); err.kind != .None {
		return 0, err
	}
	if conn.tls12.negotiated do return tls12_application_write(conn, src)

	written, error = application_write_records(conn, src)
	if error.kind != .None {
		return written, application_fail(conn, error)
	}
	return written, {}
}

// The send direction of an established TLS 1.3 connection: it touches only
// the send protection and the client's traffic secret. A failure is
// returned, not recorded.
@(private)
application_write_records :: proc(conn: ^Conn, src: []u8) -> (written: int, error: IO_Error) {
	for written < len(src) {
		// Reserve the final allowed old-key record for KeyUpdate itself.
		if application_send_key_exhausted(&conn.application) {
			if err := application_send_key_update(conn); err.kind != .None {
				return written, err
			}
		}

		count := min(MAX_PLAINTEXT_SIZE, len(src) - written)
		if err := application_record_write(conn, .Application_Data, src[written:][:count]); err.kind != .None {
			return written, err
		}

		written += count
	}
	return written, {}
}

// Sends close_notify under the current application keys, then always closes
// the transport once and destroys key material. It does not wait for a reply.
@(private)
engine_close :: proc(conn: ^Conn) -> IO_Error {
	if conn == nil do return {kind = .Invalid_State}

	if conn.phase == .Closed do return {}

	if conn.phase == .Uninitialized {
		return {kind = .Invalid_State}
	}

	err: IO_Error
	if conn.phase == .Established && conn.application.initialized && !conn.send_ended {
		alert := [?]u8{1, 0}
		if conn.tls12.negotiated {
			err = tls12_application_close_notify(conn)
		} else {
			err = application_record_write(conn, .Alert, alert[:])
		}
	}

	conn.phase = .Closed
	alpn_clear(conn)
	application_clear(&conn.application)
	handshake_keys_clear(conn)
	transport_err := conn.transport.close(conn.transport.data)
	if err.kind == .None && transport_err != nil {
		err = {
			kind      = .Transport_Close_Failed,
			transport = transport_err,
		}
	}

	return err
}

@(private)
application_ensure :: proc(conn: ^Conn) -> IO_Error {
	if conn == nil do return {kind = .Invalid_State}

	if conn.phase == .Closed do return {kind = .Closed}

	if conn.phase == .Uninitialized {
		return {kind = .Invalid_State}
	}

	if conn.application.failure.kind != .None {
		return conn.application.failure
	}

	if conn.phase != .Established {
		if err := engine_handshake(conn); err.kind != .None {
			return application_fail(conn, {kind = .Handshake_Failed, handshake = err})
		}
	}

	if !conn.application.initialized {
		return {kind = .Invalid_State}
	}

	return {}
}

@(private)
application_record_write :: proc(
	conn: ^Conn,
	content_type: TLS_Content_Type,
	content: []u8,
) -> IO_Error {
	wire: [RECORD_HEADER_SIZE + MAX_INNER_PLAINTEXT_SIZE + GCM_TAG_SIZE]u8
	size, protection_err := engine_record_seal(&conn.application.send, wire[:], content_type, content)
	if protection_err != .None {
		return {kind = .Encryption_Failed, protection = protection_err}
	}

	written, transport_err := trans.write_all(conn.transport, wire[:size])
	if transport_err != nil {
		return {kind = .Transport_Write_Failed, transport = transport_err, transferred = written}
	}

	return {}
}

@(private)
application_record_read :: proc(conn: ^Conn) -> (TLS_Content_Type, []u8, IO_Error) {
	wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
	wire_size, wire_error := application_record_wire_read(conn, wire[:])
	if wire_error.kind != .None do return {}, nil, wire_error
	content_type, content, protection_err := engine_record_open(
		&conn.application.receive,
		conn.application.inbound[:],
		wire[:wire_size],
	)
	if protection_err != .None {
		return {}, nil, {kind = .Decryption_Failed, protection = protection_err}
	}

	return content_type, content, {}
}

@(private)
application_record_wire_read :: proc(conn: ^Conn, wire: []u8) -> (int, IO_Error) {
	header_count, header_err := trans.read_exact(conn.transport, wire[:RECORD_HEADER_SIZE])
	if header_err != nil {
		kind: IO_Error_Kind = .Transport_Read_Failed
		if header_err == trans.Connection_Error.Peer_Closed {
			kind = .Unexpected_EOF
		}

		return 0, {kind = kind, transport = header_err, transferred = header_count}
	}

	header_bytes: [RECORD_HEADER_SIZE]u8
	copy(header_bytes[:], wire[:RECORD_HEADER_SIZE])
	header, header_decode_err := record_header_decode(header_bytes)
	if header_decode_err != .None {
		return 0, {kind = .Invalid_Record, record = header_decode_err}
	}

	if header.content_type != .Application_Data {
		return 0, {kind = .Unexpected_Content_Type}
	}

	if cast(int)header.length > MAX_CIPHERTEXT_SIZE {
		return 0, {kind = .Invalid_Record, record = .Record_Oversized}
	}

	body_count, body_err := trans.read_exact(
		conn.transport,
		wire[RECORD_HEADER_SIZE:][:cast(int)header.length],
	)
	if body_err != nil {
		kind: IO_Error_Kind = .Transport_Read_Failed
		if body_err == trans.Connection_Error.Peer_Closed {
			kind = .Unexpected_EOF
		}

		return 0, {kind = kind, transport = body_err, transferred = body_count}
	}

	return RECORD_HEADER_SIZE + cast(int)header.length, {}
}

@(private)
application_post_handshake :: proc(conn: ^Conn, content: []u8) -> IO_Error {
	state := &conn.application

	// Upstream's client takes one whole KeyUpdate per handshake record.
	if conn.upstream_client && len(content) < 4 {
		return {kind = .Record_Boundary_Violation}
	}

	at := 0
	for at < len(content) {
		if state.post_used < 4 {
			count := min(4 - state.post_used, len(content) - at)
			copy(state.post_handshake[state.post_used:], content[at:][:count])
			state.post_used += count
			at += count
			if state.post_used < 4 do return {}

			if header_error := application_post_header_validate(state); header_error.kind != .None do return header_error

			// Upstream's client offers no resumption and takes a ticket for
			// a protocol error.
			if conn.upstream_client && state.post_handshake[0] != u8(Handshake_Type.Key_Update) {
				return {kind = .Invalid_Post_Handshake}
			}
		}

		count := min(state.post_expected - state.post_used, len(content) - at)
		copy(state.post_handshake[state.post_used:], content[at:][:count])
		state.post_used += count
		at += count
		if state.post_used < state.post_expected {
			if conn.upstream_client {
				return {kind = .Record_Boundary_Violation}
			}
			return {}
		}

		message := state.post_handshake[:state.post_expected]
		if message_error := application_post_message(conn, message, at == len(content)); message_error.kind != .None do return message_error

		crypto.zero_explicit(raw_data(message), len(message))
		state.post_used, state.post_expected = 0, 0
	}
	return {}
}

@(private)
application_post_message :: proc(conn: ^Conn, message: []u8, record_ended: bool) -> IO_Error {
	state := &conn.application
	if message[0] == cast(u8)Handshake_Type.Key_Update {
		if !record_ended {
			return {kind = .Record_Boundary_Violation}
		}

		if message[4] > u8(Key_Update_Request.Update_Requested) {
			return {kind = .Invalid_Post_Handshake}
		}

		update_connection_secret(&state.secrets, false)
		record_protection_init(&state.receive, &state.secrets.server_aead)
		if message[4] == u8(Key_Update_Request.Update_Requested) {
			// The async driver serializes this response with application writes.
			if conn.defer_key_updates {
				state.key_update_pending = true
				return {}
			}
			// Respond under the current send key, then install its successor.
			if err := application_send_key_update(conn); err.kind != .None {
				return err
			}
		}
	} else if !application_ticket_valid(message[4:]) {
		return {kind = .Invalid_Post_Handshake}
	} else if conn.config.remember_tickets && state.have_resumption {
		// Storage failure keeps the previous session. Default 0-RTT stays off.
		resumption_remember_ticket(conn, message)
	}

	return {}
}

@(private)
application_post_header_validate :: proc(state: ^Application_State) -> IO_Error {
	size := handshake_body_size(state.post_handshake[:4])
	message_type := state.post_handshake[0]
	if message_type != NEW_SESSION_TICKET_TYPE &&
	   message_type != cast(u8)Handshake_Type.Key_Update {
		return {kind = .Invalid_Post_Handshake}
	}

	if size > MAX_NEW_SESSION_TICKET_BODY_SIZE {
		return {kind = .Post_Handshake_Oversized}
	}

	if message_type == cast(u8)Handshake_Type.Key_Update && size != 1 {
		return {kind = .Invalid_Post_Handshake}
	}

	if message_type == NEW_SESSION_TICKET_TYPE && size < 13 {
		return {kind = .Invalid_Post_Handshake}
	}

	state.post_expected = size + 4
	return {}
}

@(private)
application_send_key_update :: proc(conn: ^Conn, update_requested := Key_Update_Request.Update_Not_Requested) -> IO_Error {
	response := [?]u8{cast(u8)Handshake_Type.Key_Update, 0, 0, 1, u8(update_requested)}
	if err := application_record_write(conn, .Handshake, response[:]); err.kind != .None {
		return err
	}

	application_rotate_send_key(conn)
	return {}
}

// Advances the client's send secret one generation (upstream's
// update_connection_secret) and installs its keys at sequence zero.
@(private)
application_rotate_send_key :: proc(conn: ^Conn) {
	state := &conn.application
	update_connection_secret(&state.secrets, true)
	record_protection_init(&state.send, &state.secrets.client_aead)
}

// True when the next record must be a KeyUpdate: the final record allowed
// under the current send key is reserved for it.
@(private)
application_send_key_exhausted :: proc(state: ^Application_State) -> bool {
	return state.send.seq >= record_protection_limit(&state.send) - 1
}

// Validate every nested vector. Tickets are stored only by session_remember.
// early_data is checked for shape here and never becomes a key.
@(private)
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
		} // early_data

		at += size
	}
	return true
}

@(private)
application_fail :: proc(conn: ^Conn, err: IO_Error) -> IO_Error {
	conn.phase = .Failed
	alpn_clear(conn)
	application_clear(&conn.application)
	conn.application.failure = err
	handshake_keys_clear(conn)
	return err
}


// Asynchronous application operations

@(private)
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
			// A transport timeout may win its cancellation race. Both errors
			// belong to this read; preserve only the partial record for retry.
			if conn.rx_error == trans.Connection_Error.Cancelled || conn.rx_error == trans.TCP_Recv_Error.Timeout do conn.rx_error = nil
			async_emit(conn, .Read, trans.Connection_Error.Cancelled)
		} else {
			header, ready := async_receive_record(conn, conn.read_deadline)
			if ready {
				if header.content_type != .Application_Data {
					async_terminal(
						conn,
						trans.Connection_Error.Protocol_Failed,
						{kind = .Unexpected_Content_Type},
					); return
				}
				content_type, content, err := engine_record_open(
					&state.receive,
					conn.rx_plain[:],
					conn.rx_wire[:conn.rx_expected],
				)
				if err != .None {
					async_terminal(
						conn,
						trans.Connection_Error.Protocol_Failed,
						{kind = .Decryption_Failed, protection = err},
					)
					return
				}
				if state.post_used > 0 && content_type != .Handshake {
					async_terminal(conn, trans.Connection_Error.Protocol_Failed, {kind = .Interleaved_Record})
					return
				}
				#partial switch content_type {
				case .Application_Data:
					state.inbound_size = copy(state.inbound[:], content)
					state.inbound_at = 0
				case .Alert:
					alert_error := application_alert_read(p, content)
					if alert_error.kind != .None && alert_error.kind != .EOF {
						async_terminal(conn, trans.Connection_Error.Protocol_Failed, alert_error)
						return
					}
				case .Handshake:
					if post_error := application_post_handshake(p, content);
					   post_error.kind != .None {
						async_terminal(conn, trans.Connection_Error.Protocol_Failed, post_error)
						return
					}
				case:
					async_terminal(
						conn,
						trans.Connection_Error.Protocol_Failed,
						{kind = .Unexpected_Content_Type},
					); return
				}
				async_record_consumed(conn)
				async_queue(conn)
			}
		}
	}
	if conn.closing || conn.failure != nil || conn.tx.pending || conn.tx_done do return
	if conn.write_failure != nil {
		// Nothing is sent after a torn record. A KeyUpdate the peer requested
		// needs no answer: our send key never protects another record.
		state.key_update_pending = false
		async_emit(conn, .Write, conn.write_failure)
		return
	}
	if state.key_update_pending ||
	   conn.write_op != nil && application_send_key_exhausted(state) {
		size, err := engine_record_seal(&state.send, conn.tx_wire[:], .Handshake, []u8{24, 0, 0, 1, 0})
		if err != .None {
			async_terminal(
				conn,
				trans.Connection_Error.Protocol_Failed,
				{kind = .Encryption_Failed, protection = err},
			)
			return
		}
		state.key_update_pending = false
		deadline := time.time_add(time.now(), time.Second)
		if conn.write_op != nil && conn.write_deadline != (time.Time{}) do deadline = conn.write_deadline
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
	if err != .None {
		async_terminal(
			conn,
			trans.Connection_Error.Protocol_Failed,
			{kind = .Encryption_Failed, protection = err},
		)
		return
	}
	conn.tx_plain_count = count
	async_send_start(conn, .Data, size, conn.write_deadline)
}

// Opaque local TLS state, not transport health or permission to free an owner.
// Closed includes closing/failed owners whose callbacks may still be pending.
Async_Idle_State :: enum {
	Ready,
	Busy,
	Buffered,
	Closed,
	Invalid,
}

// Call only on this Async_Conn's executor owner thread, serialized with its
// calls/callbacks. Async_Conn has no thread identity to check here. This reads
// fixed state only: no I/O, allocation, scheduling, key validation mutation or
// connection changes. Ready says nothing about bytes in the native receive
// queue, an external executor's unrelated work or a future peer closure.
//
// Precedence: nil/uninitialized Invalid; terminal/closing Closed; invalid local
// shape Invalid; handshake/accepted operation or queued work Busy; residual
// receive/control/output state Buffered; otherwise authenticated local Ready.
async_idle_state :: proc(conn: ^Async_Conn) -> Async_Idle_State {
	if conn == nil || !conn.initialized {
		return .Invalid
	}
	p := &conn.protocol
	state := &p.application
	if conn.closing ||
	   conn.transport_closing ||
	   conn.transport_closed ||
	   p.phase == .Closed ||
	   p.phase == .Failed ||
	   state.peer_closed ||
	   conn.notify_sent ||
	   conn.failure != nil ||
	   conn.write_failure != nil ||
	   conn.io_error.kind != .None ||
	   conn.close_error != nil ||
	   p.handshake_error.kind != .None ||
	   state.failure.kind != .None ||
	   state.send.failure != .None ||
	   state.receive.failure != .None {
		return .Closed
	}
	if conn.transport.submit == nil ||
	   conn.transport.cancel == nil ||
	   conn.executor.schedule == nil ||
	   state.inbound_at < 0 ||
	   state.inbound_size < state.inbound_at ||
	   state.inbound_size > len(state.inbound) ||
	   state.post_used < 0 ||
	   state.post_used > len(state.post_handshake) ||
	   state.post_expected < 0 ||
	   state.post_expected > len(state.post_handshake) ||
	   conn.rx_used < 0 ||
	   conn.rx_used > len(conn.rx_wire) ||
	   conn.rx_expected < 0 ||
	   conn.rx_expected > len(conn.rx_wire) ||
	   conn.tx_size < 0 ||
	   conn.tx_size > len(conn.tx_wire) ||
	   conn.tx_plain_count < 0 ||
	   conn.tx_plain_count > MAX_PLAINTEXT_SIZE ||
	   conn.hello_used < 0 ||
	   conn.hello_used > len(conn.hello) ||
	   conn.flight_used < 0 ||
	   p.server_handshake_header_used < 0 ||
	   p.server_handshake_header_used > len(p.server_handshake_header) ||
	   p.server_handshake_remaining < 0 {
		return .Invalid
	}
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
	if !p.handshake_complete || !state.initialized || !state.send.initialized || !state.receive.initialized {
		return .Invalid
	}
	// These directions cannot process another old-key record. Do not invoke
	// protection_state_validate: its key-usage failure path mutates the owner.
	if state.send.seq >= record_protection_limit(&state.send) ||
	   state.receive.seq >= record_receive_limit(&state.receive) {
		return .Closed
	}
	if conn.handshake_op != nil ||
	   conn.read_op != nil ||
	   conn.write_op != nil ||
	   conn.close_op != nil ||
	   conn.rx.pending ||
	   conn.tx.pending ||
	   conn.shutdown.pending ||
	   conn.queued ||
	   conn.tx_done {
		return .Busy
	}
	if state.inbound_at != state.inbound_size ||
	   state.post_used != 0 ||
	   state.post_expected != 0 ||
	   state.key_update_pending ||
	   application_send_key_exhausted(state) ||
	   conn.rx_used != 0 ||
	   conn.rx_expected != 0 ||
	   conn.rx_error != nil ||
	   conn.tx_kind != .None ||
	   conn.notify_allowed ||
	   raw_data(conn.read_buffer) != nil ||
	   raw_data(conn.write_buffer) != nil ||
	   raw_data(conn.flight) != nil ||
	   conn.hello_used != 0 ||
	   p.server_handshake_header_used != 0 ||
	   p.server_handshake_remaining != 0 ||
	   p.handshake_send.initialized ||
	   p.handshake_receive.initialized {
		return .Buffered
	}
	// Handshake transcript/material and completed-record arrays retain HISTORY:
	// finishing remains true, flight_used survives freeing flight, tx_size and
	// tx_plain_count survive processing tx_kind=None. Deadlines/cancel flags,
	// raw op results and equal inbound_at/inbound_size are likewise historical.
	// None of those bytes/counters is an outstanding input/output owner.
	return .Ready
}
