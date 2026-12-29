package tls

import "base:runtime"
import "core:crypto"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:io"
import "core:mem"
import "core:net"
import "core:os"
import "core:sync"
import "core:time"

#assert(
	crypto.HAS_RAND_BYTES,
	"tls: signatures, key shares, session tickets and hello randoms need a random source",
)

Error :: union #shared_nil {
	runtime.Allocator_Error,
	io.Error,
	net.TCP_Send_Error,
	net.TCP_Recv_Error,
	net.Dial_Error,

	General_Error,
	Protocol_Error,

	Client_Error,
	Hello_Error,
	Record_Error,
	Handshake_Error,
	Authentication_Error,
	Cert_Pool_Error,
	Server_Handshake_Error,
	IO_Error,
	Certificate_Error,

	net.Network_Error,
	os.Error,
	x509.Error,
	pem.Error,
}

Hello_Error :: enum {
	None,

	Invalid_Retry,

	Invalid_Compatibility_Record,
	Server_Hello_Unaligned,
	Server_Hello_Unreadable,
	Invalid_Key_Share,

	Not_A_Server_Hello,
	Invalid_Legacy_Version,
	Session_ID_Mismatch,
	Unoffered_Cipher,
	Invalid_Compression,
	Extension_Length_Mismatch,
	Repeated_Extension,
	Unsolicited_Extension,
	Missing_Supported_Versions,
	Unsupported_TLS_Version,
	Missing_Key_Share,
	Unoffered_Group,
	Invalid_Key_Share_Length,
	Hello_Retry_Unsupported,
	Invalid_Hello_Retry_Request,
	Missing_Retry_Cookie,
	Invalid_Retry_Cookie,
	Retry_Cookie_Oversized,
	Invalid_Retry_Group,
	Repeated_Hello_Retry,
	Invalid_Retry_Client_Hello,
	Key_Share_Size_Mismatch,
}

Record_Error :: enum {
	None,

	Unknown_Content_Type,
	Unexpected_Content_Type,
	Record_Oversized,
	Empty_Handshake,
	Invalid_Alert_Length,
	Invalid_Change_Cipher_Spec_Length,
	Invalid_Header,

	Unprotected_Alert,
	Invalid_Change_Cipher_Spec,
	Flight_Change_Cipher_Spec_Length,
	Too_Many_Change_Cipher_Specs,
	Interleaved_Record,
	Record_Boundary_Violation,

	Key_Usage_Limit,
	Overlapping_Buffers,
	Header_Incomplete,
	Unexpected_Outer_Content_Type,
	Invalid_Record_Version,
	Record_Length_Mismatch,
	Ciphertext_Too_Short,
	Ciphertext_Oversized,
	Inner_Plaintext_Oversized,
	Tag_Mismatch,
	Missing_Content_Type,
	Unexpected_Inner_Content_Type,
	Empty_Inner_Handshake,
	Invalid_Inner_Alert_Length,
	No_Read_Keys,
	Plaintext_HTTP,

	Seal_Failed,
}

Handshake_Error :: enum {
	None,

	Key_Derivation_Failed,
	Server_Flight_Oversized,
	Unexpected_Handshake_Message,
	Malformed_Message,
	Extensions_Overrun,
	Unexpected_Extension,
	Client_Authentication_Unsupported,
	Authentication_Failed,
	Unoffered_ALPN,
	Early_Data_Disabled,

	Truncated,
	Length_Mismatch,
	Message_Oversized,

	Invalid_Shared_Secret,
	Invalid_Client_Hello,
	Invalid_Server_Hello,
	Invalid_Secret_Length,
	Invalid_Label_Length,
	Context_Oversized,
	Output_Oversized,

	Invalid_Finished_Length,
	Not_A_Finished,
	Verification_Failed,

	Transcript_Mismatch,
	Parameters_Missing,
	Parameters_Oversized,
	Unsupported_By_QUIC,
}

Authentication_Error :: enum {
	None,

	Certificate_Verify_Length_Mismatch,
	Unexpected_Handshake_Type,
	Invalid_Certificate_Context,
	Empty_Certificate_List,
	Too_Many_Certificates,
	Empty_Certificate,
	Unsupported_Certificate_Extension,
	Invalid_Certificate_Usage,
	Unsupported_Signature_Scheme,
	Signature_Key_Mismatch,
	Invalid_Public_Key,
	Invalid_Signature,

	Unsupported_Curve,
	Unoffered_Curve,
	Invalid_Point,
	Unsupported_Signature,
	Unoffered_Signature,
	Invalid_Certificates,
	Cipher_Key_Mismatch,
}

Cert_Pool_Error :: enum {
	None,
	Bundle_Oversized,
	Invalid_Certificate,
	Certificate_Limit,
}

Server_Handshake_Error :: enum {
	None,
	Invalid_Owner,
	Invalid_Event,
	Wrong_Level,
	Unsupported_Offer,
	Allocation_Refused,
	Event_Identity_Exhausted,
	Client_Authentication_Failed,
	Binder_Failed,
	Finished_Failed,
	No_Common_Protocol,
}

IO_Error :: enum {
	None,
	Handshake_Timeout,
	Invalid_Post_Handshake,
	Post_Handshake_Oversized,
}

Protocol_Error :: enum {
	None = 0,

	Close_Notify,
	Unexpected_Message,
	Bad_Record_Mac,
	Record_Overflow,
	Handshake_Failure,
	Bad_Certificate,
	Unsupported_Certificate,
	Certificate_Revoked,
	Certificate_Expired,
	Certificate_Unknown,
	Illegal_Parameter,
	Unknown_Ca,
	Access_Denied,
	Decode_Error,
	Decrypt_Error,
	Protocol_Version,
	Insufficient_Security,
	Internal_Error,
	Inappropriate_Fallback,
	User_Canceled,
	Missing_Extension,
	Unsupported_Extension,
	Unrecognized_Name,
	Bad_Certificate_Status_Response,
	Unknown_Psk_Identity,
	Certificate_Required,
	General_Error,
	No_Application_Protocol,
}

General_Error :: enum {
	None,
	Nonblocking_Socket,
	Invalid_SNI_Hostname,
	Failed_Key_Share_Generation,

	Invalid_State,
	Destination_Undersized,
	Invalid_Input,
	Invalid_Config,
	Invalid_Trust_Roots,
	Name_Resolution_Failed,
	Cancelled,
	Deadline_Unsupported,
	Limit_Exceeded,
	Clock_Unavailable,
	Early_Data_Rejected,
	Address_Refused,
}

Socket :: struct {
	fd:            net.TCP_Socket,
	cipher_suite:  Cipher_Suite,
	alpn_protocol: Alpn_Protocols,

	_state: Socket_State,
}

Socket_State :: struct {
	err:      Error,
	err_lock: sync.Benaphore,

	conn: ^Conn,

	rx_closed:  bool,
	handshaked: bool,
	closed:     bool,
	closing:    bool,
	key_update_owed: bool,
	peer_key_update_owed:  bool,
	peer_key_update_asked: bool,
	peer_key_update_gen:   u64,
	rx_dead: bool,
	tx_dead: bool,

	read_deadline:        time.Time,
	write_deadline:       time.Time,
	read_timeout_caller:  time.Duration,
	write_timeout_caller: time.Duration,

	tx_lock: sync.Mutex,
	rx_lock: sync.Mutex,

	allocator: runtime.Allocator,
}

Stream :: io.Stream

close :: proc{ socket_close, conn_close }

socket_close :: proc(socket: ^Socket, max_close_wait := 100 * time.Millisecond) {
	if sync.atomic_exchange(&socket._state.closed, true) {
		return
	}

	orig_err := socket_error(socket)

	switch orig_err {
	case nil:
		orig_err = io.Error.Closed
	case io.Error.Closed:
		return
	}

	if !socket._state.handshaked {
		net.close(socket.fd)

		socket.fd = net.TCP_Socket{}

		socket_set_error(socket, orig_err)
		return
	}

	socket_engine_close(socket, max_close_wait)

	socket.fd = net.TCP_Socket{}
	socket._state.handshaked = false

	socket_set_error(socket, orig_err)
}

@(require_results)
send :: proc(socket: ^Socket, buf: []byte) -> (n: int, err: Error) {
	if !socket._state.handshaked {
		return 0, io.Error.Closed
	}

	if err = socket_error(socket); err != nil {
		return
	}

	if len(buf) == 0 {
		return
	}

	return socket_engine_send(socket, buf)
}

@(require_results)
recv :: proc(socket: ^Socket, buf: []byte) -> (n: int, err: Error) {
	if !socket._state.handshaked {
		return 0, io.Error.Closed
	}

	if err = socket_error(socket); err != nil {
		return
	}

	if socket._state.rx_closed == true {
		return 0, Protocol_Error.Close_Notify
	}

	l := len(buf)

	if l == 0 {
		return 0, nil
	}

	n, err = socket_engine_recv(socket, buf)
	if err == Protocol_Error.Close_Notify {
		socket._state.rx_closed = true
	}

	return
}

@(require_results)
socket_error :: proc(socket: ^Socket) -> (err: Error) {
	if sync.guard(&socket._state.err_lock) {
		err = socket._state.err
	}

	return
}

@(require_results)
to_stream :: proc(socket: ^Socket) -> Stream {
	return Stream{
		procedure = stream_proc,
		data = socket,
	}
}

socket_set_error :: proc(socket: ^Socket, err: Error) -> Error {
	if sync.guard(&socket._state.err_lock) {
		if socket._state.err == nil {
			socket._state.err = err
		}
	}

	return err
}

stream_proc :: proc(
	stream_data: rawptr,
	mode:        io.Stream_Mode,
	p:           []u8,
	offset:      i64,
	whence:      io.Seek_From,
) -> (n: i64, err: io.Error) {
	socket := (^Socket)(stream_data)

	#partial switch mode {
	case .Read:
		n_, tls_err := recv(socket, p)

		return i64(n_), to_io_error(tls_err, true)
	case .Write:
		n_, tls_err := send(socket, p)

		return i64(n_), to_io_error(tls_err, false)
	case .Flush:
		return 0, nil
	case .Close, .Destroy:
		socket_close(socket)
		return 0, nil
	case .Query:
		return io.query_utility({ .Read, .Write, .Flush, .Close, .Destroy, .Query })
	}

	return 0, .Unsupported
}

to_io_error :: proc(err: Error, is_read: bool) -> io.Error {
	if err == nil {
		return nil
	}

	#partial switch err_ in err {
	case io.Error:
		return err_
	case net.TCP_Send_Error:
		#partial switch err_ {
		case .Not_Connected:
			return .Closed
		case .Connection_Closed:
			return .Unexpected_EOF
		}
	case net.TCP_Recv_Error:
		#partial switch err_ {
		case .Not_Connected:
			return .Closed
		case .Connection_Closed:
			return .Unexpected_EOF
		}
	case Protocol_Error:
		if err_ == .Close_Notify && is_read {
			return .EOF
		}
	case runtime.Allocator_Error:
	case General_Error:
	}

	return .Unknown
}

SNI_MAX_HOSTNAME_SIZE :: 253

Alpn_Protocols :: enum {
	None,
	Http_0_9,
	Http_1_0,
	Http_1_1,
	Spdy_1,
	Spdy_2,
	Spdy_3,
	Turn,
	Stun,
	Http_2,
	Webrtc,
	Confidential_Webrtc,
	Ftp,
	Imap,
	Pop3,
	Managesieve,
	Coap_Tls,
	Coap_Dtls,
	Xmpp_Client,
	Xmpp_Server,
	Acme_Tls_1,
	Mqtt,
	Dot,
	Ntske_1,
	Sunrpc,
	Http_3,
	Smb2,
	Irc,
	Nntp_Reading,
	Nntp_Transit,
	Doq,
	Sip,
	Tds_8_0,
	Dicom,
	Postgresql,
	Radius_1_0,
	Radius_1_1,
	Npmp_Control,
	Npmp_Data,
	N_Pamp,
	Eoq,
	Snif_Over_Quic,
}

@(require_results)
config_validate :: proc(config: Config) -> Error {
	return client_error(engine_config_validate(config))
}

@(require_results)
client :: proc(
	conn: ^Conn,
	underlying: net.Connection,
	config: Config,
	allocator := context.allocator,
) -> Error {
	return client_error(engine_client(conn, underlying, config, allocator))
}

@(require_results)
dial :: proc(
	conn: ^Conn,
	host: string,
	port: int,
	config: Config,
	allocator := context.allocator,
) -> Error {
	failure := engine_dial(conn, host, port, config, allocator)

	if failure != nil && conn != nil && failure == conn.handshake_error {
		return handshake_error(failure)
	}

	if cause, refused := failure.(Client_Error); refused {
		return client_error(cause)
	}

	return failure
}

Address_Policy :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool

@(require_results)
dial_until :: proc(
	conn: ^Conn,
	host: string,
	port: int,
	config: Config,
	deadline: time.Time,
	policy: Address_Policy,
	user: rawptr,
	allocator := context.allocator,
) -> Error {
	if conn == nil || conn.phase != .Uninitialized {
		return General_Error.Invalid_State
	}

	settings := config

	if settings.server_name == "" {
		settings.server_name = host
	}

	if failure := engine_config_validate(settings); failure != .None {
		return client_error(failure)
	}

	if failure := alpn_tcp_rejects_h3(settings.next_protos); failure != .None {
		return client_error(failure)
	}

	if settings.handshake_timeout < 0 {
		return General_Error.Invalid_Config
	}

	endpoints, resolve_error := net.resolve_endpoints_until(
		host,
		port,
		deadline,
		allocator = allocator,
	)

	if resolve_error != nil {
		return dial_network_error(resolve_error)
	}

	if policy != nil && !policy(host, endpoints.items[:endpoints.count], user) {
		return General_Error.Address_Refused
	}

	socket, dial_error := net.dial_tcp_candidates_until(endpoints, deadline)

	if dial_error != nil {
		return dial_network_error(dial_error)
	}

	underlying := tcp_transport(&conn.tcp)

	if failure := engine_client(conn, underlying, settings, allocator); failure != .None {
		net.close(socket)
		return client_error(failure)
	}

	conn.tcp = {
		socket = socket,
	}

	if failure := engine_handshake_until(conn, deadline); failure != nil {
		engine_close(conn)
		return handshake_error(failure)
	}

	return nil
}

@(require_results)
dial_network_error :: proc(failure: net.Network_Error) -> Error {
	#partial switch cause in failure {
	case net.Dial_Error:
		return cause
	case net.DNS_Error:
		if cause == .Timeout {
			return net.Dial_Error.Timeout
		}
	}

	return General_Error.Name_Resolution_Failed
}

@(require_results)
handshake :: proc(conn: ^Conn) -> Error {
	return handshake_error(engine_handshake(conn))
}

@(require_results)
handshake_until :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return handshake_error(engine_handshake_until(conn, deadline))
}

@(require_results)
read :: proc(conn: ^Conn, dst: []u8) -> (received: int, err: Error) {
	failure: Error
	received, failure = engine_read(conn, dst)
	if failure == nil {
		return
	}

	if conn != nil && failure == conn.handshake_error {
		err = handshake_error(failure)
	} else {
		err = failed(socket_recv_error(conn, failure))
	}

	return
}

@(require_results)
write :: proc(conn: ^Conn, src: []u8) -> (written: int, err: Error) {
	failure: Error
	written, failure = engine_write(conn, src)
	if failure != nil && conn != nil && failure == conn.handshake_error {
		return written, failed(socket_handshake_error(failure))
	}

	return written, io_error(failure)
}

conn_close :: proc(conn: ^Conn) -> Error {
	return io_error(engine_close(conn))
}

abort :: proc(conn: ^Conn) -> Error {
	return io_error(engine_abort(conn))
}

@(require_results)
set_read_deadline :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return transport_error(engine_set_read_deadline(conn, deadline))
}

@(require_results)
set_write_deadline :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return transport_error(engine_set_write_deadline(conn, deadline))
}

@(require_results)
set_deadline :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return transport_error(engine_set_deadline(conn, deadline))
}

@(require_results)
conn_error :: proc(conn: ^Conn) -> Error {
	if conn == nil {
		return General_Error.Invalid_State
	}

	if conn.handshake_error != nil {
		return handshake_error(conn.handshake_error)
	}

	return io_error(conn.application.failure)
}

@(require_results)
handshake_error :: proc(failure: Error) -> Error {
	if failure == nil {
		return nil
	}

	if failure == .Unexpected_Extension {
		return Protocol_Error.Unsupported_Extension
	}

	return failed(socket_handshake_error(failure))
}

@(require_results)
io_error :: proc(failure: Error) -> Error {
	if failure == nil {
		return nil
	}

	return failed(socket_io_error(failure))
}

@(require_results)
failed :: proc(err: Error) -> Error {
	if err == nil {
		return Protocol_Error.Internal_Error
	}

	return err
}

@(require_results)
client_error :: proc(failure: Client_Error) -> Error {
	switch failure {
	case .None:
		return nil
	case .Nil_Connection, .Already_Initialized, .Invalid_Transport:
		return General_Error.Invalid_State
	case .Missing_Server_Name, .Invalid_Server_Name:
		return General_Error.Invalid_SNI_Hostname
	case .Missing_Trust_Roots, .Invalid_Trust_Root:
		return General_Error.Invalid_Trust_Roots
	case .Invalid_Timeout, .Invalid_ALPN, .Invalid_Client_Certificate, .Invalid_Offer:
		return General_Error.Invalid_Config
	}

	return General_Error.Invalid_Config
}

@(require_results)
transport_error :: proc(failure: net.Network_Error) -> Error {
	if failure == nil {
		return nil
	}

	#partial switch e in failure {
	case net.Connection_Error:
		#partial switch e {
		case .Cancelled:
			return General_Error.Cancelled
		case .Deadline_Unsupported:
			return General_Error.Deadline_Unsupported
		case .Invalid_Connection, .Invalid_Count, .Invalid_Operation, .Operation_Pending:
			return General_Error.Invalid_State
		}
	case net.Socket_Option_Error:
		return General_Error.Deadline_Unsupported
	}

	return failed(socket_transport_error(failure))
}

@(require_results)
async_client :: proc(
	conn: ^Async_Conn,
	underlying: net.Async_Connection,
	executor: net.Async_Executor,
	config: Config,
	allocator := context.allocator,
) -> Error {
	return client_error(engine_async_client(conn, underlying, executor, config, allocator))
}

@(require_results)
async_handshake :: proc(
	conn: ^Async_Conn,
	op: ^Async_Handshake_Operation,
	deadline := time.Time{},
) -> Error {
	return transport_error(engine_async_handshake(conn, op, deadline))
}

@(require_results)
async_cancel_handshake :: proc(conn: ^Async_Conn) -> Error {
	return transport_error(engine_async_cancel_handshake(conn))
}

@(require_results)
async_failure :: proc(conn: ^Async_Conn) -> Error {
	failure := engine_async_failure(conn)

	if failure != nil && conn != nil && failure == conn.protocol.handshake_error {
		return failed(socket_handshake_error(failure))
	}

	return io_error(failure)
}

@(require_results)
server_async_server :: proc(
	s: ^Server_Async_Conn,
	transport: net.Async_Connection,
	executor: net.Async_Executor,
	source: Server_Async_Config,
	allocator: mem.Allocator,
) -> Error {
	return server_async_init_error(
		engine_server_async_server(s, transport, executor, source, allocator),
	)
}

@(require_results)
server_async_handshake :: proc(
	s: ^Server_Async_Conn,
	op: ^Server_Async_Handshake_Operation,
	deadline := time.Time{},
) -> Error {
	return transport_error(engine_server_async_handshake(s, op, deadline))
}

@(require_results)
server_async_cancel_handshake :: proc(s: ^Server_Async_Conn) -> Error {
	return transport_error(engine_server_async_cancel_handshake(s))
}

@(require_results)
server_async_key_update :: proc(s: ^Server_Async_Conn, request_peer := false) -> Error {
	return transport_error(engine_server_async_key_update(s, request_peer))
}

@(require_results)
server_async_failure :: proc(s: ^Server_Async_Conn) -> Error {
	return server_async_failure_error(engine_server_async_failure(s))
}

server_async_abandon :: proc(s: ^Server_Async_Conn) {
	engine_server_async_abandon(s)
}

async_abandon :: proc(conn: ^Async_Conn) {
	engine_async_abandon(conn)
}

@(require_results)
async_handshake_error :: proc(op: ^Async_Handshake_Operation) -> Error {
	if op.result != nil {
		return handshake_error(op.result)
	}

	return transport_error(op.err)
}

@(require_results)
server_async_handshake_error :: proc(op: ^Server_Async_Handshake_Operation) -> Error {
	if op.result != nil {
		return server_async_failure_error(op.result)
	}

	return transport_error(op.err)
}

@(require_results)
server_async_init_error :: proc(failure: Server_Async_Init_Error) -> Error {
	switch failure {
	case .None:
		return nil
	case .Invalid_Owner, .Invalid_State, .Invalid_Transport:
		return General_Error.Invalid_State
	case .Invalid_Config:
		return General_Error.Invalid_Config
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
server_async_failure_error :: proc(failure: Error) -> Error {
	#partial switch cause in failure {
	case nil:
		return nil
	case net.Network_Error:
		return failed(transport_error(cause))
	case Protocol_Error:
		return failure
	}

	switch failure {
	case .Handshake_Timeout:
		return failure
	case .Invalid_Post_Handshake:
		return Protocol_Error.Decode_Error
	case .Record_Oversized, .Ciphertext_Oversized, .Inner_Plaintext_Oversized:
		return Protocol_Error.Record_Overflow
	case .Unknown_Content_Type, .Unexpected_Content_Type, .Empty_Handshake, .Invalid_Alert_Length,
	     .Invalid_Change_Cipher_Spec_Length, .Plaintext_HTTP:
		return Protocol_Error.Unexpected_Message
	}

	if _, record := failure.(Record_Error); record {
		return Protocol_Error.Bad_Record_Mac
	}

	return failed(server_handshake_error(failure))
}
