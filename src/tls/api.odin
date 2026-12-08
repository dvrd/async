/*
Transport Layer Security protocol.

See:
- [[ https://www.rfc-editor.org/rfc/rfc9846 ]]
*/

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
import async_runtime "shared:async/runtime"

#assert(
	crypto.HAS_RAND_BYTES,
	"tls: signatures, key shares, session tickets and hello randoms need a random source",
)

// Error is the common error returned from all TLS calls.
//
// A cause has one name in the package: each enum below is one area, and no
// member name appears in two of them, so `err == .Invalid_State` needs no
// enum. (A name a library's enum also has, such as `.Closed` or `.Malformed`,
// still does.)
//
// The procedures of this file, of the Socket and of the other public
// interfaces return the error as upstream's client names it, which is one of
// the first seven variants. The engine procedures under them (`engine_*` and
// the steps they run) return the cause as they found it: any variant.
Error :: union #shared_nil {
	runtime.Allocator_Error,
	io.Error,
	net.TCP_Send_Error,
	net.TCP_Recv_Error,
	net.Dial_Error,

	General_Error,
	Protocol_Error,

	// The engine's areas.
	Client_Error,
	Hello_Error,
	Record_Error,
	Handshake_Error,
	Authentication_Error,
	Cert_Pool_Error,
	Server_Handshake_Error,
	IO_Error,
	// A Certificate: a chain or key that could not be loaded or used, or a
	// refused call.
	Certificate_Error,

	// The causes of the libraries under the engine.
	net.Network_Error,
	os.Error,
	x509.Error,
	pem.Error,
}

// Hello_Error is a ClientHello that was not sent, or a ServerHello or
// HelloRetryRequest that was not accepted.
Hello_Error :: enum {
	None,

	// The ClientHello prepared for a HelloRetryRequest cannot be sent.
	Invalid_Retry,

	// A ChangeCipherSpec before the ServerHello that is not the one byte 1.
	Invalid_Compatibility_Record,
	// The ServerHello does not end where its record ends.
	Server_Hello_Unaligned,
	// The message could not be told from a ServerHello at all.
	Server_Hello_Unreadable,
	Invalid_Key_Share,

	// The message is not a ServerHello.
	Not_A_Server_Hello,
	Invalid_Legacy_Version,
	Session_ID_Mismatch,
	Unoffered_Cipher,
	Invalid_Compression,
	Extension_Length_Mismatch,
	Repeated_Extension,
	// An extension the ClientHello did not offer.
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
	// The share is well framed but not the size its group requires.
	Key_Share_Size_Mismatch,
}

// Record_Error is a record that was not read, opened or sealed.
Record_Error :: enum {
	None,

	// The header of a record.
	Unknown_Content_Type,
	Unexpected_Content_Type,
	Record_Oversized,
	Empty_Handshake,
	Invalid_Alert_Length,
	Invalid_Change_Cipher_Spec_Length,
	// The length of a TLS 1.2 protected record is out of range, or an
	// unprotected handshake record of a TLS 1.2 flight has no content.
	Invalid_Header,

	// The records of the server's protected flight.
	// An unprotected alert record where a protected record was due.
	Unprotected_Alert,
	// A ChangeCipherSpec inside the flight that is not the byte 1.
	Invalid_Change_Cipher_Spec,
	// A ChangeCipherSpec inside the flight that is not one byte long.
	Flight_Change_Cipher_Spec_Length,
	Too_Many_Change_Cipher_Specs,
	Interleaved_Record,
	Record_Boundary_Violation,

	// Opening a protected record (and, for the first two, sealing one).
	Key_Usage_Limit,
	Overlapping_Buffers,
	Header_Incomplete,
	Unexpected_Outer_Content_Type,
	Invalid_Record_Version,
	Record_Length_Mismatch,
	Ciphertext_Too_Short,
	Ciphertext_Oversized,
	Inner_Plaintext_Oversized,
	// The record does not authenticate under the key.
	Tag_Mismatch,
	Missing_Content_Type,
	Unexpected_Inner_Content_Type,
	Empty_Inner_Handshake,
	Invalid_Inner_Alert_Length,
	// A protected record arrived before the server has keys to read it.
	No_Read_Keys,
	// The first bytes a server read are not a record but a plaintext HTTP
	// request: a method and a space where the ClientHello was due (Go's
	// RecordHeaderError with Conn set). The server answers it with a 400 in
	// place of an alert.
	Plaintext_HTTP,

	// A record of this side could not be sealed. engine_record_seal names
	// the cause to its caller; a failed handshake or transfer says only this.
	Seal_Failed,
}

// Handshake_Error is a handshake that failed for a cause of the handshake
// itself: its messages, its key schedule, its Finished, and the QUIC form of
// them.
Handshake_Error :: enum {
	None,

	// A step failed without a cause of its own: keys that could not be
	// installed, an ECDHE share that could not be made or used (TLS 1.2).
	Key_Derivation_Failed,
	Server_Flight_Oversized,
	Unexpected_Handshake_Message,
	Malformed_Message,
	// Socket facade only: an extension of EncryptedExtensions overran the
	// message, which upstream's client answers with an unprotected alert.
	Extensions_Overrun,
	// An extension of EncryptedExtensions the client did not ask for.
	Unexpected_Extension,
	Client_Authentication_Unsupported,
	// The peer or the local credential failed authentication and the step
	// named no cause.
	Authentication_Failed,
	// The server selected a protocol the client did not offer.
	Unoffered_ALPN,
	Early_Data_Disabled,

	// The framing of a handshake message.
	Truncated,
	Length_Mismatch,
	Message_Oversized,

	// The key schedule.
	Invalid_Shared_Secret,
	Invalid_Client_Hello,
	Invalid_Server_Hello,
	Invalid_Secret_Length,
	Invalid_Label_Length,
	Context_Oversized,
	Output_Oversized,

	// Finished.
	Invalid_Finished_Length,
	// The message is not a Finished.
	Not_A_Finished,
	Verification_Failed,

	// QUIC.
	Transcript_Mismatch,
	Parameters_Missing,
	Parameters_Oversized,
	// A ServerHello that QUIC does not take.
	Unsupported_By_QUIC,
}

// Authentication_Error is a peer that was not authenticated: its Certificate,
// its CertificateVerify, or the ServerKeyExchange of TLS 1.2. A certificate
// that did not parse and a chain that did not verify are x509.Error.
Authentication_Error :: enum {
	None,

	// The lengths inside a CertificateVerify disagree.
	Certificate_Verify_Length_Mismatch,
	// The message is not the Certificate, CertificateVerify or
	// ServerKeyExchange that was due.
	Unexpected_Handshake_Type,
	Invalid_Certificate_Context,
	Empty_Certificate_List,
	Too_Many_Certificates,
	// An empty certificate entry.
	Empty_Certificate,
	Unsupported_Certificate_Extension,
	// The leaf may not be used to sign.
	Invalid_Certificate_Usage,
	Unsupported_Signature_Scheme,
	Signature_Key_Mismatch,
	Invalid_Public_Key,
	Invalid_Signature,

	// ServerKeyExchange (TLS 1.2).
	Unsupported_Curve,
	Unoffered_Curve,
	Invalid_Point,
	Unsupported_Signature,
	Unoffered_Signature,
	// No usable certificate chain was given.
	Invalid_Certificates,
	Cipher_Key_Mismatch,
}

// Cert_Pool_Error is a bound of a Cert_Pool. The other failures of a load
// are their own package's: os.Error the file or directory, pem.Error the
// bundle and x509.Error a certificate. A bundle that holds no certificate is
// no error: the cert_pool_* procedures say whether they added any, as Go's
// AppendCertsFromPEM does.
Cert_Pool_Error :: enum {
	None,
	// A bundle over MAX_ROOT_BUNDLE_SIZE.
	Bundle_Oversized,
	// A system certificate whose DER is empty or over 64 KiB.
	Invalid_Certificate,
	// More than MAX_ROOT_CERTIFICATES certificates.
	Certificate_Limit,
}

// Server_Handshake_Error is a server handshake that failed.
Server_Handshake_Error :: enum {
	None,
	Invalid_Owner,
	Invalid_Event,
	Wrong_Level,
	// The client offered nothing the server can accept.
	Unsupported_Offer,
	// The allocator of the handshake refused a grant.
	Allocation_Refused,
	// The handshake ran out of event identities.
	Event_Identity_Exhausted,
	// No longer returned: a client that does not authenticate fails with
	// the cause, an Authentication_Error (Empty_Certificate_List,
	// Unexpected_Handshake_Type, Invalid_Signature, ...) or the x509.Error
	// of its chain.
	Client_Authentication_Failed,
	Binder_Failed,
	Finished_Failed,
	// The client offered no protocol the server speaks.
	No_Common_Protocol,
}

// IO_Error is a connection that failed after or around its handshake.
IO_Error :: enum {
	None,
	// The handshake deadline of a Server_Async_Conn passed.
	Handshake_Timeout,
	Invalid_Post_Handshake,
	Post_Handshake_Oversized,
}

// Protocol_Error is errors translated from TLS protocol layer alerts.
Protocol_Error :: enum {
	None = 0,

	// Alerts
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

// General_Error are errors related to the implementation.
General_Error :: enum {
	None,
	Nonblocking_Socket,
	Invalid_SNI_Hostname,
	Failed_Key_Share_Generation,

	// The connection is not in a state that allows the call.
	Invalid_State,
	// A buffer the caller gave is too small for what goes into it.
	Destination_Undersized,
	// An argument of the call is missing or malformed.
	Invalid_Input,
	// A setting in the Config is missing, malformed or contradicts another.
	Invalid_Config,
	// No trust roots were given, or one of them could not be used.
	Invalid_Trust_Roots,
	// The host name could not be resolved to an address.
	Name_Resolution_Failed,
	// The operation was cancelled before it completed.
	Cancelled,
	// The transport under the connection has no deadlines.
	Deadline_Unsupported,
	// A configured bound on memory, size or count was reached.
	Limit_Exceeded,
	// The system could not supply random bytes.
	// The clock could not be read, or ran backwards.
	Clock_Unavailable,
	// Early data was refused: replayed, expired or not allowed here.
	Early_Data_Rejected,
	// dial_until's address policy refused the resolved addresses.
	Address_Refused,
}

// Socket is a TLS socket.  It MUST NOT be copied as the internal state
// contains thread synchronization primitives.
Socket :: struct {
	fd:            net.TCP_Socket,
	cipher_suite:  Cipher_Suite,
	alpn_protocol: Alpn_Protocols,

	_state: Socket_State,
}

Socket_State :: struct {
	err:      Error,
	err_lock: sync.Benaphore,

	// The client engine behind the socket, owned from a successful
	// handshake until close.
	conn: ^Conn,

	rx_closed:  bool,
	handshaked: bool,
	// Set by the first socket_close; every later one returns at once.
	closed:     bool,
	// Set by close before it shuts the connection down: what a blocked
	// send or recv then fails with is the close, not an error.
	closing:    bool,
	// The peer asked for new keys in the send direction: recv notes
	// it here, and the sender answers before its next record.
	key_update_owed: bool,
	// The peer has used its key for too long without replacing it: recv
	// notes it here, once for each generation of that key, and the sender
	// asks the peer to rekey.
	peer_key_update_owed:  bool,
	peer_key_update_asked: bool,
	peer_key_update_gen:   u64,
	// A direction that ended without an error to report: its calls
	// fail with `io.Error.Unknown`.
	rx_dead: bool,
	tx_dead: bool,

	// send and recv may be called from two threads at once: each
	// direction of the engine is serialized by its own lock.
	tx_lock: sync.Mutex,
	rx_lock: sync.Mutex,

	allocator: runtime.Allocator,
}

// Stream is a handshaked Socket wrapped in an `io.Stream`.
Stream :: io.Stream

// close closes a Socket (`socket_close`) or a Conn (`conn_close`).
close :: proc{ socket_close, conn_close }

// close will close a Socket, and release related resources.  This will
// also close the underlying TCP socket.
//
// Warning: Once a Socket is successfully initialized, close MUST be
// called to free resources and sanitize secrets.
socket_close :: proc(socket: ^Socket, max_close_wait := 100 * time.Millisecond) {
	// Only the first close closes the descriptor: a later one finds fd
	// zeroed, and net.close on it would close the process's stdin.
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

	// Wait for send/recv calls on other threads to leave the engine,
	// then close it: Close_Notify, and the TCP socket.
	socket_engine_close(socket, max_close_wait)

	socket.fd = net.TCP_Socket{}
	socket._state.handshaked = false

	// Restore the original error, or set it to Closed.
	socket_set_error(socket, orig_err)
}

// send transmits data over an established connection, and returns the
// number of bytes sent and an error if any.
//
// Note: Errors should be treated as fatal, and close should be called
// on the connection.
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

// recv receives data from an established Socket into the provided buffer,
// returning the actual number of bytes received and an error if any.
//
// Notes: Partial reads are to be expected, so `n` MUST be checked.
// An error of `Protocol_Error.Close_Notify` indicates that the peer will
// not send anymore data, however it still is possible to send data to
// the peer.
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

// socket_error returns the error status of a Socket.
@(require_results)
socket_error :: proc(socket: ^Socket) -> (err: Error) {
	if sync.guard(&socket._state.err_lock) {
		err = socket._state.err
	}

	return
}

// to_stream wraps a handshaked Socket in a Stream.
//
// The caller MUST call `io.close` or `io.destroy` to clean up
// resources (or `close` the original socket).
@(require_results)
to_stream :: proc(socket: ^Socket) -> Stream {
	return Stream{
		procedure = stream_proc,
		data = socket,
	}
}

socket_set_error :: proc(socket: ^Socket, err: Error) -> Error {
	if sync.guard(&socket._state.err_lock) {
		// Preserve the exiting error.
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

	// Best-effort conversion of the various errors to match
	// `io.Stream` semantics.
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

// Maximum length of a SNI host name based on DNS limits.
SNI_MAX_HOSTNAME_SIZE :: 253

// ALPN protocols (subset)
//
// See: https://www.iana.org/assignments/tls-extensiontype-values
Alpn_Protocols :: enum {
	None,                // Invalid
	Http_0_9,            // "http/0.9"
	Http_1_0,            // "http/1.0"
	Http_1_1,            // "http/1.1"
	Spdy_1,              // "spdy/1"
	Spdy_2,              // "spdy/2"
	Spdy_3,              // "spdy/3"
	Turn,                // "stun.turn"
	Stun,                // "stun.nat-discovery"
	Http_2,              // "h2"
	// Http_2_Tcp,       // "h2c" (Not valid for TLS ALPN)
	Webrtc,              // "webrtc"
	Confidential_Webrtc, // "c-webrtc"
	Ftp,                 // "ftp"
	Imap,                // "imap"
	Pop3,                // "pop3"
	Managesieve,         // "managesieve"
	Coap_Tls,            // "coap"
	Coap_Dtls,           // "co"
	Xmpp_Client,         // "xmpp-client"
	Xmpp_Server,         // "xmpp-server"
	Acme_Tls_1,          // "acme-tls/1"
	Mqtt,                // "mqtt"
	Dot,                 // "dot" (DNS-over-TLS)
	Ntske_1,             // "ntske/1"
	Sunrpc,              // "sunrpc"
	Http_3,              // "h3"
	Smb2,                // "smb"
	Irc,                 // "irc"
	Nntp_Reading,        // "nntp"
	Nntp_Transit,        // "nnsp"
	Doq,                 // "doq"
	Sip,                 // "sip/2"
	Tds_8_0,             // "tds/8.0"
	Dicom,               // "dicom"
	Postgresql,          // "postgresql"
	Radius_1_0,          // "radius/1.0"
	Radius_1_1,          // "radius/1.1"
	Npmp_Control,        // "netperfmeter/control"
	Npmp_Data,           // "netperfmeter/data"
	N_Pamp,              // "n-pamp/2"
	Eoq,                 // "EoQ"
	Snif_Over_Quic,      // "snifq/1"
}

/*
The client connection, `Conn`, behind the same `Error` as `Socket`.

A `Conn` runs the handshake and the record layer on the caller's thread over
any `net.Connection`, where a `Socket` is tied to a TCP socket. Like a Socket
it reports every failure as one `Error`: a `Protocol_Error` for an alert or a
violation of the protocol, a `General_Error` for a local condition, and the
transport's or the allocator's own error otherwise. An error from the handshake
or from `read` and `write` is fatal: close the connection.
*/

// config_validate reports whether a Config can start a connection.
@(require_results)
config_validate :: proc(config: Config) -> Error {
	return client_error(engine_config_validate(config))
}

// client prepares `conn` to speak TLS over `underlying`. No bytes are
// exchanged until `handshake`.
@(require_results)
client :: proc(
	conn: ^Conn,
	underlying: net.Connection,
	config: Config,
	allocator := context.allocator,
) -> Error {
	return client_error(engine_client(conn, underlying, config, allocator))
}

// dial connects to `host`:`port` over TCP and completes the handshake.
@(require_results)
dial :: proc(
	conn: ^Conn,
	host: string,
	port: int,
	config: Config,
	allocator := context.allocator,
) -> Error {
	failure := engine_dial(conn, host, port, config, allocator)
	// A handshake that failed left its error in conn; before it, the errors
	// are the state of conn, its Config and the TCP connection.
	if failure != nil && conn != nil && failure == conn.handshake_error {
		return handshake_error(failure)
	}

	if cause, refused := failure.(Client_Error); refused {
		return client_error(cause)
	}

	return failure
}

// Address_Policy decides whether a dial may connect to the addresses `host`
// resolved to. Returning false refuses every address; `user` is the caller's.
Address_Policy :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool

// dial_until is `dial` with one absolute deadline over name resolution, TCP
// connect and the handshake, and an address policy that sees the resolved
// addresses before any connect. A nil policy allows all; a refusal is
// General_Error.Address_Refused. The zero time is no deadline. Reaching the
// deadline before the handshake starts is net.Dial_Error.Timeout.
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

	// Before any socket, as engine_dial: h3 never enters this record stack.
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

	if !dial_close_on_exec(socket) {
		return net.Dial_Error.Unknown
	}

	// client overwrites Conn, so the socket goes in after wrapping the stable
	// embedded adapter, as engine_dial does.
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

// Marks a socket a dial opened close-on-exec, as the runtime marks its own:
// core:net leaves the flag clear on Darwin, and a child process started with
// exec would inherit the connection. A failure closes the socket.
@(require_results)
dial_close_on_exec :: proc(socket: net.TCP_Socket) -> bool {
	if async_runtime.set_close_on_exec(socket) != nil {
		net.close(socket)
		return false
	}

	return true
}

// A resolution or connect failure of dial_until. Every timeout is the dial's.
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

// handshake completes the handshake. It blocks on the transport.
@(require_results)
handshake :: proc(conn: ^Conn) -> Error {
	return handshake_error(engine_handshake(conn))
}

// handshake_until is `handshake` with an absolute deadline for the whole of it.
// On an established Conn it returns nil and does nothing.
@(require_results)
handshake_until :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return handshake_error(engine_handshake_until(conn, deadline))
}

// read receives application data, and returns the number of bytes read and
// an error if any.
//
// Notes: Partial reads are to be expected, so `received` MUST be checked.
// An error of `Protocol_Error.Close_Notify` indicates that the peer will
// not send anymore data.
@(require_results)
read :: proc(conn: ^Conn, dst: []u8) -> (received: int, err: Error) {
	failure: Error
	received, failure = engine_read(conn, dst)
	if failure == nil {
		return
	}

	if conn != nil && failure == conn.handshake_error {
		// The transfer ran the handshake, and it failed.
		err = handshake_error(failure)
	} else {
		err = failed(socket_recv_error(conn, failure))
	}

	return
}

// write transmits application data, and returns the number of bytes written
// and an error if any.
@(require_results)
write :: proc(conn: ^Conn, src: []u8) -> (written: int, err: Error) {
	failure: Error
	written, failure = engine_write(conn, src)
	if failure != nil && conn != nil && failure == conn.handshake_error {
		// The transfer ran the handshake, and it failed.
		return written, failed(socket_handshake_error(failure))
	}

	return written, io_error(failure)
}

// conn_close sends close_notify and closes the transport.
conn_close :: proc(conn: ^Conn) -> Error {
	return io_error(engine_close(conn))
}

// abort closes the transport without telling the peer.
abort :: proc(conn: ^Conn) -> Error {
	return io_error(engine_abort(conn))
}

// set_read_deadline bounds every later read by an absolute time. The zero
// time removes the bound.
@(require_results)
set_read_deadline :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return transport_error(engine_set_read_deadline(conn, deadline))
}

// set_write_deadline is `set_read_deadline` for writes.
@(require_results)
set_write_deadline :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return transport_error(engine_set_write_deadline(conn, deadline))
}

// set_deadline sets both the read and the write deadline.
@(require_results)
set_deadline :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	return transport_error(engine_set_deadline(conn, deadline))
}

// conn_error returns the error status of a Conn: the failure that ended it,
// or nil.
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

// A handshake failure as a Conn reports it. A Socket names an extension the
// client did not ask for the way upstream's client does, as an illegal
// parameter; everywhere else it is the alert RFC 8446 gives it.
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

// A failure as a Conn reports it from `read`, `write` and `conn_close`.
@(require_results)
io_error :: proc(failure: Error) -> Error {
	if failure == nil {
		return nil
	}

	return failed(socket_io_error(failure))
}

// A failure is never reported as no error: where its cause was not recorded,
// it is an internal error.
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

// A transport failure outside the handshake and the record layer.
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
		// A deadline the transport could not set.
		return General_Error.Deadline_Unsupported
	}

	return failed(socket_transport_error(failure))
}

/*
The non-blocking client and server behind the package's `Error`.

An `Async_Conn` and a `Server_Async_Conn` never block: they run on the caller's
executor over a `net.Async_Connection`, and each operation completes through
its callback.
*/

// async_client prepares `conn` to speak TLS over a non-blocking transport.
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

// async_handshake starts the handshake; `op` completes on the executor.
@(require_results)
async_handshake :: proc(
	conn: ^Async_Conn,
	op: ^Async_Handshake_Operation,
	deadline := time.Time{},
) -> Error {
	return transport_error(engine_async_handshake(conn, op, deadline))
}

// async_cancel_handshake cancels a handshake in progress.
@(require_results)
async_cancel_handshake :: proc(conn: ^Async_Conn) -> Error {
	return transport_error(engine_async_cancel_handshake(conn))
}

// async_failure returns the error status of an Async_Conn.
@(require_results)
async_failure :: proc(conn: ^Async_Conn) -> Error {
	failure := engine_async_failure(conn)

	if failure != nil && conn != nil && failure == conn.protocol.handshake_error {
		// The connection failed as its handshake did.
		return failed(socket_handshake_error(failure))
	}

	return io_error(failure)
}

// server_async_server prepares `s` to accept TLS over a non-blocking transport.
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

// server_async_handshake starts the handshake; `op` completes on the executor.
@(require_results)
server_async_handshake :: proc(
	s: ^Server_Async_Conn,
	op: ^Server_Async_Handshake_Operation,
	deadline := time.Time{},
) -> Error {
	return transport_error(engine_server_async_handshake(s, op, deadline))
}

// server_async_cancel_handshake cancels a handshake in progress.
@(require_results)
server_async_cancel_handshake :: proc(s: ^Server_Async_Conn) -> Error {
	return transport_error(engine_server_async_cancel_handshake(s))
}

// server_async_key_update rekeys the sending direction, and asks the peer to rekey when
// `request_peer` is set.
@(require_results)
server_async_key_update :: proc(s: ^Server_Async_Conn, request_peer := false) -> Error {
	return transport_error(engine_server_async_key_update(s, request_peer))
}

// server_async_failure returns the error status of a Server_Async_Conn.
@(require_results)
server_async_failure :: proc(s: ^Server_Async_Conn) -> Error {
	return server_async_failure_error(engine_server_async_failure(s))
}

/*
server_async_abandon releases a connection that can no longer be closed.

A close completes through the transport and the executor. When they have failed
and will deliver no further callback, the close callback never arrives and the
connection would keep its buffers and its traffic keys. This erases and frees
everything the connection owns, as a completed close does, without the
transport: nothing is sent and the transport is not closed.

No callback runs, now or later. Operations the connection had accepted are
dropped with `pending` cleared; their storage and the connection itself may be
freed when this returns. Every later operation, close included, is refused.

Call it on the executor's thread, and only once the transport and the executor
are certain not to call back: a late callback would use a connection that the
caller has freed. A connection that can still close must be closed instead.
Calling it again, or after a completed close, does nothing more.
*/
server_async_abandon :: proc(s: ^Server_Async_Conn) {
	engine_server_async_abandon(s)
}

// async_abandon is `server_async_abandon` for a client.
async_abandon :: proc(conn: ^Async_Conn) {
	engine_async_abandon(conn)
}

// async_handshake_error returns how a completed handshake operation ended:
// nil, or the error. Read it in the operation's callback.
@(require_results)
async_handshake_error :: proc(op: ^Async_Handshake_Operation) -> Error {
	if op.result != nil {
		return handshake_error(op.result)
	}

	return transport_error(op.err)
}

// server_async_handshake_error is `async_handshake_error` for a server.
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
		// Peer_Closed, an end of stream without close_notify, is
		// net.TCP_Recv_Error.Connection_Closed.
		return failed(transport_error(cause))
	case Protocol_Error:
		// The alert the peer sent.
		return failure
	}

	switch failure {
	case .Handshake_Timeout:
		// The deadline passed: the caller's is_timeout tells it apart from
		// the server's own failures.
		return failure
	case .Invalid_Post_Handshake:
		return Protocol_Error.Decode_Error
	case .Record_Oversized, .Ciphertext_Oversized, .Inner_Plaintext_Oversized:
		return Protocol_Error.Record_Overflow
	case .Unknown_Content_Type, .Unexpected_Content_Type, .Empty_Handshake, .Invalid_Alert_Length,
	     .Invalid_Change_Cipher_Spec_Length, .Plaintext_HTTP:
		return Protocol_Error.Unexpected_Message
	}

	// Any other record could not be opened or sealed.
	if _, record := failure.(Record_Error); record {
		return Protocol_Error.Bad_Record_Mac
	}

	return failed(server_handshake_error(failure))
}
