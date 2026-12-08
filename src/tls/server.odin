package tls

import "base:runtime"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/ecdh"
import "core:crypto/hash"
import "core:crypto/mlkem"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:io"
import "core:mem"
import "core:net"
import "core:sync"
import "core:time"

/*
The server handshake behind the package's `Error`.

A `Server_Handshake` does no I/O. The caller feeds it the bytes the peer sent
and takes events from it: bytes to send, traffic secrets, the client's offer to
answer, completion. That one engine serves TLS over TCP and QUIC alike.
*/

// server_handshake_init prepares a server handshake that owns its memory through `allocator`.
@(require_results)
server_handshake_init :: proc(
	owner: ^Server_Handshake,
	config: Server_Handshake_Config,
	allocator: mem.Allocator,
) -> Error {
	return server_handshake_error(engine_server_handshake_init(owner, config, allocator))
}

// server_handshake_feed gives the handshake bytes the peer sent at `level`, and returns how many it
// took.
@(require_results)
server_handshake_feed :: proc(
	owner: ^Server_Handshake,
	level: Server_Handshake_Level,
	input: []u8,
) -> (int, Server_Handshake_Status, Error) {
	r0, r1, failure := engine_server_handshake_feed(owner, level, input)

	return r0, r1, server_handshake_error(failure)
}

// server_handshake_peek returns the next event without removing it.
@(require_results)
server_handshake_peek :: proc(owner: ^Server_Handshake) -> (Server_Handshake_Event, Error) {
	r0, failure := engine_server_handshake_peek(owner)

	return r0, server_handshake_error(failure)
}

// server_handshake_accept removes the event `id` once the caller has acted on it.
@(require_results)
server_handshake_accept :: proc(owner: ^Server_Handshake, id: u64) -> Error {
	return server_handshake_error(engine_server_handshake_accept(owner, id))
}

// server_handshake_abort ends the handshake and wipes its secrets.
server_handshake_abort :: proc(owner: ^Server_Handshake) -> Error {
	return server_handshake_error(engine_server_handshake_abort(owner))
}

// server_handshake_destroy releases everything the handshake owns.
server_handshake_destroy :: proc(owner: ^Server_Handshake) -> Error {
	return server_handshake_error(engine_server_handshake_destroy(owner))
}

// server_handshake_stats reports what the handshake has allocated.
@(require_results)
server_handshake_stats :: proc(owner: ^Server_Handshake) -> (Server_Handshake_Stats, Error) {
	r0, failure := engine_server_handshake_stats(owner)

	return r0, server_handshake_error(failure)
}

// server_handshake_select_parameters answers the Peer_Parameters event `id` with the caller's
// choice.
@(require_results)
server_handshake_select_parameters :: proc(
	owner: ^Server_Handshake,
	id: u64,
	config: Server_Handshake_Parameters_Config,
) -> Error {
	return server_handshake_error(engine_server_handshake_select_parameters(owner, id, config))
}

// server_handshake_parameters returns what the client offered, while its Peer_Parameters event is
// pending.
@(require_results)
server_handshake_parameters :: proc(
	owner: ^Server_Handshake,
) -> (Server_Handshake_Parameters, Error) {
	r0, failure := engine_server_handshake_parameters(owner)

	return r0, server_handshake_error(failure)
}

// server_handshake_start_flight signs and queues the server's flight with the
// current generation of `cert` (server_handshake_select_certificate chooses it
// among several).
@(require_results)
server_handshake_start_flight :: proc(
	owner: ^Server_Handshake,
	cert: ^Certificate,
	now: time.Time,
) -> Error {
	return server_handshake_error(engine_server_handshake_start_flight(owner, cert, now))
}

// server_handshake_select_certificate chooses the certificate to answer the
// ClientHello of the pending flight with, as Go's Config.getCertificate:
// get_certificate's choice when it is set (with certificates empty or the
// client naming a server); otherwise the only certificate, or the first that
// client_hello_supports_certificate accepts (its leaf names the server the
// client asked for and its key signs with a scheme the client offers); when
// none does, the first whose leaf names the server, else the first. Nil when
// there is none to serve: start_flight then fails with
// Certificate_Error.No_Certificates.
@(require_results)
server_handshake_select_certificate :: proc(
	owner: ^Server_Handshake,
	certificates: []^Certificate,
	get_certificate: Get_Certificate,
	get_certificate_user: rawptr,
) -> ^Certificate {
	if !server_handshake_valid(owner) {
		return nil
	}

	hello: Client_Hello_Info
	server_client_hello_info(owner, &hello)
	return certificate_select(certificates, get_certificate, get_certificate_user, &hello)
}

// server_ticket_keys_init creates the first ticket key. The library never rotates it: call
// server_ticket_keys_rotate on a timer, at least once per max_lifetime (Go rotates daily), or every
// ticket stays decryptable with one key for the life of the process (RFC 5077 section 5.5).
@(require_results)
server_ticket_keys_init :: proc(
	keys: ^Server_Ticket_Keys,
	max_lifetime: time.Duration = 24 * time.Hour,
) -> Error {
	return ticket_error(engine_server_ticket_keys_init(keys, max_lifetime))
}

// server_ticket_keys_rotate replaces the ticket key, keeping the previous one for max_lifetime for
// tickets already issued; a second rotation within that time revokes the older one. The host calls
// it; nothing in the library does.
@(require_results)
server_ticket_keys_rotate :: proc(keys: ^Server_Ticket_Keys, now: time.Time) -> Error {
	return ticket_error(engine_server_ticket_keys_rotate(keys, now))
}

// anti_replay_init allocates the record of early data already accepted.
@(require_results)
anti_replay_init :: proc(
	owner: ^Anti_Replay,
	capacity: int = 1024,
	allocator: mem.Allocator = context.allocator,
) -> Error {
	return anti_replay_error(engine_anti_replay_init(owner, capacity, allocator))
}

// The alert for a ClientHello version or compression the server refuses, and
// for a client that did not authenticate (RFC 8446 section 6.2): an empty
// Certificate under Require_And_Verify_Client_Cert is certificate_required
// (section 4.4.2.4), a chain is answered as the client's own chain errors
// are (socket_chain_error), a CertificateVerify that does not verify is
// decrypt_error, and a message other than the one due unexpected_message.
// ok is false for any other failure.
@(require_results)
server_peer_failure_alert :: proc(failure: Error) -> (alert: Alert_Description, ok: bool) {
	if cause, chain := failure.(x509.Error); chain {
		return error_to_alert(socket_chain_error(cause)), true
	}

	#partial switch cause in failure {
	case Hello_Error:
		#partial switch cause {
		case .Unsupported_TLS_Version:
			return .Protocol_Version, true
		case .Invalid_Compression:
			return .Illegal_Parameter, true
		}
	case Handshake_Error:
		#partial switch cause {
		case .Truncated, .Length_Mismatch, .Message_Oversized:
			// A client Certificate whose lengths disagree.
			return .Decode_Error, true
		}
	case Authentication_Error:
		#partial switch cause {
		case .Empty_Certificate_List:
			return .Certificate_Required, true
		case .Unexpected_Handshake_Type:
			return .Unexpected_Message, true
		case .Certificate_Verify_Length_Mismatch, .Too_Many_Certificates:
			return .Decode_Error, true
		case .Unsupported_Signature_Scheme, .Invalid_Certificate_Context,
			.Unsupported_Certificate_Extension:
			return .Illegal_Parameter, true
		case .Invalid_Signature, .Signature_Key_Mismatch, .Invalid_Public_Key:
			return .Decrypt_Error, true
		case:
			return .Bad_Certificate, true
		}
	}

	return .Internal_Error, false
}

@(require_results)
server_handshake_error :: proc(failure: Error) -> Error {
	if alert, ok := server_peer_failure_alert(failure); ok {
		return alert_to_error(.Fatal, alert)
	}

	// Invalid_State, Invalid_Config, Limit_Exceeded and Cancelled are the
	// facade's already, and so is what the
	// Certificate refused.
	#partial switch _ in failure {
	case General_Error, Certificate_Error, runtime.Allocator_Error:
		return failure
	}

	switch failure {
	case nil:
		return nil
	case .Invalid_Owner, .Invalid_Event, .Wrong_Level:
		return General_Error.Invalid_State
	case .Malformed_Message:
		return Protocol_Error.Decode_Error
	case .Unsupported_Offer:
		return Protocol_Error.Handshake_Failure
	case .Event_Identity_Exhausted:
		return General_Error.Limit_Exceeded
	case .Allocation_Refused:
		return runtime.Allocator_Error.Out_Of_Memory
	case .Client_Authentication_Failed:
		return Protocol_Error.Bad_Certificate
	case .Binder_Failed, .Finished_Failed:
		return Protocol_Error.Decrypt_Error
	case .No_Common_Protocol:
		return Protocol_Error.No_Application_Protocol
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
ticket_error :: proc(failure: Server_Ticket_Error) -> Error {
	switch failure {
	case .None:
		return nil
	case .Invalid:
		return General_Error.Invalid_Config
	case .Closed:
		return io.Error.Closed
	case .Clock:
		return General_Error.Clock_Unavailable
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
anti_replay_error :: proc(failure: Anti_Replay_Error) -> Error {
	switch failure {
	case .None:
		return nil
	case .Invalid:
		return General_Error.Invalid_Config
	case .Closed:
		return io.Error.Closed
	case .Capacity:
		return General_Error.Limit_Exceeded
	case .Replayed, .Expired:
		return General_Error.Early_Data_Rejected
	case .Clock:
		return General_Error.Clock_Unavailable
	case .Allocation:
		return runtime.Allocator_Error.Out_Of_Memory
	}

	return Protocol_Error.Internal_Error
}

SERVER_HANDSHAKE_OUTPUT_CAP :: 2048

Server_Handshake_Level :: enum {
	Initial,
	Handshake,
	Application,
}

Server_Handshake_Direction :: enum {
	Read,
	Write,
} 	// Relative to the local server.

Server_Handshake_Event_Kind :: enum {
	None,
	Handshake_Bytes,
	Traffic_Secret,
	Peer_Parameters,
	Early_Traffic_Secret,
	Complete,
	Fatal,
}

Server_Handshake_Status :: enum {
	Need_Input,
	Need_Event_Drain,
	Await_Flight,
	Await_Client_Finished,
	Terminal,
	Invalid_Owner,
}

Server_Handshake_Config :: struct {
	max_client_hello_bytes: int,
	max_extensions:         int,
	client_auth:            ^Client_Auth_Config,
	tickets:                ^Server_Ticket_Config,
	// Suites and groups the engine may select. The zero value takes any of
	// the three TLS 1.3 suites over X25519 or P-256 (TLS_AES_128_GCM_SHA256
	// alone for a QUIC ClientHello).
	offer:                  Server_Offer,
	// The curves the engine's key exchange selects from, in its order of
	// preference, in place of the offer's groups; empty takes the offer's.
	// A curve the client listed without a share costs a HelloRetryRequest.
	curve_preferences:      []ecdh.Curve,
}

SERVER_HANDSHAKE_DEFAULT_CONFIG :: Server_Handshake_Config {
	SERVER_CLIENT_HELLO_MAX_WIRE,
	SERVER_CLIENT_HELLO_MAX_ENTRIES,
	nil,
	nil,
	.Compatible,
	nil,
}

// All fields are tentative offers, never authenticated negotiated parameters.
Server_Handshake_Peer_Parameters :: struct {
	server_name, alpn_offers, quic_transport_parameters: []u8,
	has_quic_transport_parameters:                       bool,
}

// The most ALPN protocols and signature schemes a Client_Hello_Info lists; a
// ClientHello that offers more is described by the first ones.
CLIENT_HELLO_INFO_MAX_PROTOS :: 32
CLIENT_HELLO_INFO_MAX_SCHEMES :: 64

// Client_Hello_Info is the ClientHello a server answers, as Go's
// tls.ClientHelloInfo. Its slices borrow the handshake and the value itself:
// read them during the call it is passed to.
Client_Hello_Info :: struct {
	// The server the client asked for (SNI); "" when it named none.
	server_name:               string,
	// The ALPN protocols the client offered, in its order.
	supported_protos:          []string,
	// The signature schemes the client accepts, as TLS code points.
	signature_schemes:         []u16,
	// The client's QUIC transport parameters, undecoded; nil over TCP.
	quic_transport_parameters: []u8,
	_protos:                   [CLIENT_HELLO_INFO_MAX_PROTOS]string,
	_schemes:                  [CLIENT_HELLO_INFO_MAX_SCHEMES]u16,
}

// Get_Certificate chooses the certificate a server answers a ClientHello with,
// as Go's Config.GetCertificate. Returning nil falls back to the configured
// certificates, and fails the handshake with Certificate_Error.No_Certificates
// when there are none. user is the config's get_certificate_user. It runs on
// the handshake's thread and must not block.
Get_Certificate :: proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate

// Fills hello from the ClientHello the handshake is answering.
server_client_hello_info :: proc(owner: ^Server_Handshake, hello: ^Client_Hello_Info) {
	view := &owner._hello
	hello^ = {
		server_name = string(view.server_name),
	}

	if view.has_quic_transport_parameters {
		hello.quic_transport_parameters = view.quic_transport_parameters
	}

	protos := 0

	for at := 0; at < len(view.alpn_protocols) && protos < CLIENT_HELLO_INFO_MAX_PROTOS; {
		n := int(view.alpn_protocols[at])
		at += 1
		if n > len(view.alpn_protocols) - at {
			break
		}

		hello._protos[protos] = string(view.alpn_protocols[at:at + n])
		protos += 1
		at += n
	}

	hello.supported_protos = hello._protos[:protos]
	schemes := 0

	for at := 0;
	    at + 1 < len(view.signature_algorithms) && schemes < CLIENT_HELLO_INFO_MAX_SCHEMES;
	    at += 2 {
		hello._schemes[schemes] = hello_u16(view.signature_algorithms, at)
		schemes += 1
	}

	hello.signature_schemes = hello._schemes[:schemes]
}

// Go's Config.getCertificate: get_certificate's choice when it makes one, the
// only certificate, else the first the client can use
// (client_hello_supports_certificate). When none is, the first whose leaf
// names the server, else the first: its handshake then fails on what the
// client cannot verify.
certificate_select :: proc(
	certificates: []^Certificate,
	get_certificate: Get_Certificate,
	user: rawptr,
	hello: ^Client_Hello_Info,
) -> ^Certificate {
	if get_certificate != nil && (len(certificates) == 0 || len(hello.server_name) > 0) {
		if cert := get_certificate(hello, user); cert != nil {
			return cert
		}
	}

	if len(certificates) == 0 {
		return nil
	}

	if len(certificates) == 1 {
		return certificates[0]
	}

	for cert in certificates {
		if client_hello_supports_certificate(hello, cert) {
			return cert
		}
	}

	if len(hello.server_name) > 0 {
		for cert in certificates {
			if certificate_names(cert, hello.server_name) {
				return cert
			}
		}
	}

	return certificates[0]
}

// client_hello_supports_certificate reports whether cert can answer hello, as
// Go's ClientHelloInfo.SupportsCertificate: its current leaf names the server
// the client asked for (when it named one), and the client's
// signature_algorithms list the scheme its key signs CertificateVerify with
// (RFC 8446 section 4.4.2.2). As in Go, signature_algorithms_cert and the
// signatures on the chain are not checked: the client's verification decides
// those. A Get_Certificate callback can use it to choose among its own.
client_hello_supports_certificate :: proc(hello: ^Client_Hello_Info, cert: ^Certificate) -> bool {
	if hello == nil || cert == nil {
		return false
	}

	lease, credential, error := certificate_pin(cert)

	if error != nil {
		return false
	}

	defer _ = certificate_release(cert, &lease)
	scheme := credential_signature_scheme(credential)

	if scheme == .None {
		return false
	}

	offered := false

	for s in hello.signature_schemes {
		if s == u16(scheme) {
			offered = true
			break
		}
	}

	if !offered {
		return false
	}

	if len(hello.server_name) > 0 {
		leaf := &(cast(^Credential_Owner)credential).certs[0]

		return x509.verify_hostname(leaf, hello.server_name) == .None
	}

	return true
}

// Whether the current leaf of cert names host (its SAN, RFC 6125).
certificate_names :: proc(cert: ^Certificate, host: string) -> bool {
	lease, credential, error := certificate_pin(cert)

	if error != nil {
		return false
	}

	defer _ = certificate_release(cert, &lease)
	leaf := &(cast(^Credential_Owner)credential).certs[0]

	return x509.verify_hostname(leaf, host) == .None
}

// Payloads borrow immutable owner/pinned credential storage until accept,
// abort or destroy. A copied event is still a borrow, not an ownership transfer.
Server_Handshake_Event :: struct {
	id:            u64,
	kind:          Server_Handshake_Event_Kind,
	level:         Server_Handshake_Level,
	direction:     Server_Handshake_Direction,
	cipher:        Cipher_Suite,
	bytes, secret: []u8,
	peer:          Server_Handshake_Peer_Parameters,
	error:         Error,
}

Server_Handshake_Stats :: struct {
	requested_bytes, peak_bytes, live_bytes: int,
	allocation_attempts:                     int,
}

Server_Handshake_Phase :: enum {
	Uninitialized,
	Client_Hello,
	Retry_Client_Hello,
	Await_Flight,
	Await_Client_Finished,
	Complete,
	Failed,
	Aborted,
	Destroyed,
}

// Initialize zeroed storage once, at its final address. No copies, concurrent
// calls, reentry or field mutation. Destroy does not make storage reusable:
// identities must never alias a previous borrow in the same owner lifetime.
Server_Handshake :: struct {
	_self:                    ^Server_Handshake,
	_phase:                   Server_Handshake_Phase,
	_allocator:               mem.Allocator,
	_config:                  Server_Handshake_Config,
	_stats:                   Server_Handshake_Stats,
	_header:                  [4]u8,
	_received, _message_size: int,
	_input, _output:          []u8,
	_hello:                   Server_Client_Hello_View,
	_selection:               Server_Client_Hello_Selection,
	_transcript:              Handshake_Transcript,
	_secret:                  [MAX_TRANSCRIPT_HASH_SIZE]u8,
	_event:                   Server_Handshake_Event,
	_next_id:                 u64,
	_error:                   Error,
	_flight:                  Server_Flight,
	_parameters:              Server_Parameters,
	_client_auth:             ^Server_Client_Auth,
	_peer_identity:           Peer_Identity,
	_peer_expires:            i64,
	_resumption:              ^Server_Resumption,
	_resumed:                 bool,
	_retried:                 bool,
	_binder_transcript:       Handshake_Transcript,
}

engine_server_handshake_init :: proc(
	owner: ^Server_Handshake,
	config: Server_Handshake_Config,
	allocator: mem.Allocator,
) -> Error {
	if owner == nil {
		return .Invalid_Owner
	}

	if owner._self != nil || owner._phase != .Uninitialized {
		return .Invalid_State
	}

	if !server_ticket_config_valid(config.tickets) { return .Invalid_Config }
	if !client_auth_config_valid(config.client_auth) { return .Invalid_Config }
	if allocator.procedure == nil { return .Invalid_Config }
	if config.max_client_hello_bytes < 45 { return .Invalid_Config }
	if config.max_client_hello_bytes > SERVER_CLIENT_HELLO_MAX_WIRE { return .Invalid_Config }
	if config.max_extensions < 1 { return .Invalid_Config }
	if config.max_extensions > SERVER_CLIENT_HELLO_MAX_ENTRIES { return .Invalid_Config }

	owner._self = owner
	owner._allocator, owner._config, owner._phase = allocator, config, .Client_Hello
	transcript_init(&owner._transcript)
	return nil
}

server_handshake_valid :: proc(owner: ^Server_Handshake) -> bool {
	return owner != nil && owner._self == owner
}

server_handshake_wipe_free :: proc(owner: ^Server_Handshake, grant: []u8, alignment: int = 1) {
	if raw_data(grant) == nil {
		return
	}

	crypto.zero_explicit(raw_data(grant), len(grant))
	_, _ = owner._allocator.procedure(
		owner._allocator.data,
		.Free,
		0,
		alignment,
		raw_data(grant),
		len(grant),
	)
}

server_handshake_allocate :: proc(
	owner: ^Server_Handshake,
	size: int,
	alignment: int = 1,
) -> ([]u8, bool) {
	owner._stats.allocation_attempts += 1
	owner._stats.requested_bytes += size
	grant, error := owner._allocator.procedure(
		owner._allocator.data,
		.Alloc,
		size,
		alignment,
		nil,
		0,
	)
	// Reject unusual grants, but erase/free their full reported extent, even
	// when the allocator returns storage together with an error.
	if error != nil || len(grant) != size || raw_data(grant) == nil {
		server_handshake_wipe_free(owner, grant, alignment)
		return nil, false
	}

	for &b in grant { b = 0 }
	owner._stats.live_bytes += size
	owner._stats.peak_bytes = max(owner._stats.peak_bytes, owner._stats.live_bytes)
	return grant, true
}

server_handshake_release_input :: proc(owner: ^Server_Handshake) {
	owner._hello, owner._selection = {}, {}
	owner._stats.live_bytes -= len(owner._input)
	server_handshake_wipe_free(owner, owner._input)
	owner._input = nil
	crypto.zero_explicit(&owner._header, size_of(owner._header))
	owner._received, owner._message_size = 0, 0
}

server_handshake_clear_event :: proc(owner: ^Server_Handshake) {
	crypto.zero_explicit(&owner._secret, size_of(owner._secret))
	if len(owner._output) > 0 {
		crypto.zero_explicit(raw_data(owner._output), len(owner._output))
	}

	owner._event = {}
}

server_handshake_cleanup :: proc(owner: ^Server_Handshake, keep_parameters := false) {
	if !keep_parameters {
		server_resumption_clear(owner)
		server_parameters_clear(owner)
		owner._peer_identity = {}
		owner._resumed = false
		owner._peer_expires = 0
	}

	server_handshake_clear_event(owner)
	server_client_auth_clear(owner)
	server_flight_cleanup(owner)
	server_handshake_release_input(owner)
	owner._stats.live_bytes -= len(owner._output)
	server_handshake_wipe_free(owner, owner._output)
	owner._output = nil
	crypto.zero_explicit(&owner._transcript, size_of(owner._transcript))
}

server_handshake_id :: proc(owner: ^Server_Handshake) -> bool {
	if owner._next_id == max(u64) {
		return false
	}

	owner._next_id += 1
	return true
}

server_handshake_fail :: proc(owner: ^Server_Handshake, error: Error) {
	// A producer may already have published failure. Preserve that borrow/ID.
	if owner._phase == .Failed {
		return
	}

	server_handshake_cleanup(owner)
	owner._phase, owner._error = .Failed, error
	if server_handshake_id(owner) {
		owner._event = {
			id    = owner._next_id,
			kind  = .Fatal,
			error = error,
		}
	}
}

// Input borrows end on return. Only consumed bytes have transferred; resubmit
// the untouched suffix. Finished input must contain Handshake-level bytes only.
engine_server_handshake_feed :: proc(
	owner: ^Server_Handshake,
	level: Server_Handshake_Level,
	input: []u8,
) -> (
	consumed: int,
	status: Server_Handshake_Status,
	error: Error,
) {
	if !server_handshake_valid(owner) {
		return 0, .Invalid_Owner, .Invalid_Owner
	}

	if owner._phase == .Failed || owner._phase == .Aborted || owner._phase == .Destroyed {
		return 0, .Terminal, owner._error
	}

	if owner._phase == .Complete {
		return 0, .Terminal, .Invalid_State if len(input) > 0 else nil
	}

	if owner._event.kind != .None {
		return 0, .Need_Event_Drain, nil
	}

	if owner._phase == .Await_Client_Finished {
		if !owner._resumed &&
		   owner._config.client_auth != nil &&
		   owner._config.client_auth.client_auth != .No_Client_Cert {
			return server_client_auth_feed(owner, level, input)
		}

		return server_handshake_finished_feed(owner, level, input)
	}

	if owner._phase == .Await_Flight {
		return 0, .Await_Flight, nil
	}

	if level != .Initial {
		server_handshake_fail(owner, .Wrong_Level)
		return 0, .Terminal, .Wrong_Level
	}

	for owner._received < 4 && consumed < len(input) {
		owner._header[owner._received] = input[consumed]
		owner._received += 1
		consumed += 1
		// Wrong message type is known immediately; do not consume its body.
		if owner._header[0] != u8(Handshake_Type.Client_Hello) {
			server_handshake_fail(owner, .Malformed_Message)
			return consumed, .Terminal, .Malformed_Message
		}
	}

	if owner._received < 4 {
		return consumed, .Need_Input, nil
	}

	if owner._message_size == 0 {
		limits := Server_Client_Hello_Limits{
			owner._config.max_client_hello_bytes,
			owner._config.max_extensions,
		}

		size, probe := server_client_hello_size(owner._header[:], limits)

		if probe != .None || size < 45 {
			e: Error = .Malformed_Message
			if probe == .Limit {
				e = .Limit_Exceeded
			}

			server_handshake_fail(owner, e)
			return consumed, .Terminal, e
		}

		grant, ok := server_handshake_allocate(owner, size)

		if !ok {
			server_handshake_fail(owner, .Allocation_Refused)
			return consumed, .Terminal, .Allocation_Refused
		}

		owner._input, owner._message_size = grant, size
		copy(owner._input, owner._header[:])
	}

	n := min(len(input) - consumed, owner._message_size - owner._received)
	copy(owner._input[owner._received:], input[consumed:consumed + n])
	consumed += n
	owner._received += n
	if owner._received < owner._message_size {
		return consumed, .Need_Input, nil
	}

	hello, decoded := server_client_hello_decode(
		owner._input,
		{ owner._config.max_client_hello_bytes, owner._config.max_extensions },
	)
	selection: Server_Client_Hello_Selection
	if decoded == .None {
		// Tickets carry SHA-256 PSKs, so a ticket-issuing server keeps to the
		// SHA-256 suites.
		selection, decoded = server_client_hello_negotiate(
			hello,
			owner._config.offer,
			owner._config.tickets != nil,
			owner._config.curve_preferences,
		)
	}

	retry := owner._phase == .Retry_Client_Hello

	if retry {
		if decoded != .None ||
		   selection.group != owner._selection.group ||
		   selection.cipher != owner._selection.cipher ||
		   !server_retry_invariants(owner._hello, hello, owner._selection.group) {
			server_handshake_fail(owner, .Malformed_Message)
			return consumed, .Terminal, .Malformed_Message
		}

		server_retry_clear(owner)
	}

	if decoded != .None && decoded != .Retry_Required {
		e: Error = .Unsupported_Offer
		if decoded == .Malformed {
			e = .Malformed_Message
		}

		if decoded == .Limit {
			e = .Limit_Exceeded
		}

		if decoded == .Unsupported_Version {
			e = Hello_Error.Unsupported_TLS_Version
		}

		if decoded == .Invalid_Compression {
			e = Hello_Error.Invalid_Compression
		}

		server_handshake_fail(owner, e)
		return consumed, .Terminal, e
	}

	owner._hello, owner._selection = hello, selection
	owner._binder_transcript = owner._transcript
	if !retry {
		// The transcript is empty until the first ClientHello names the suite.
		transcript_init(&owner._transcript, CIPHER_SUITE_HASH[selection.cipher])
	}

	transcript_update(&owner._transcript, owner._input)
	owner._phase = .Await_Flight
	if decoded == .Retry_Required {
		owner._retried = true
		e := server_retry_begin(owner)

		if e != nil {
			server_handshake_fail(owner, e)
			return consumed, .Terminal, e
		}

		return consumed, .Need_Event_Drain, nil
	}

	if !server_handshake_id(owner) {
		server_handshake_fail(owner, .Event_Identity_Exhausted)
		return consumed, .Terminal, .Event_Identity_Exhausted
	}

	owner._event = {
		id   = owner._next_id,
		kind = .Peer_Parameters,
		peer = {
			hello.server_name,
			hello.alpn_protocols,
			hello.quic_transport_parameters,
			hello.has_quic_transport_parameters,
		},
	}

	return consumed, .Need_Event_Drain, nil
}

engine_server_handshake_peek :: proc(owner: ^Server_Handshake) -> (Server_Handshake_Event, Error) {
	if !server_handshake_valid(owner) {
		return {}, .Invalid_Owner
	}

	if owner._event.kind == .None && owner._flight.stage != .None {
		e := server_flight_next(owner)

		if e != nil {
			server_handshake_fail(owner, e)
		}
	}

	return owner._event, nil
}

engine_server_handshake_accept :: proc(owner: ^Server_Handshake, id: u64) -> Error {
	if !server_handshake_valid(owner) {
		return .Invalid_Owner
	}

	if id == 0 || owner._event.kind == .None || id != owner._event.id {
		return .Invalid_Event
	}

	if owner._event.kind == .Complete {
		server_resumption_clear(owner)
		server_parameters_clear(owner)
	}

	ticket := owner._event.kind == .Handshake_Bytes && owner._event.level == .Application

	if owner._event.kind == .Early_Traffic_Secret && owner._resumption != nil {
		crypto.zero_explicit(
			&owner._resumption.early_secret,
			size_of(owner._resumption.early_secret),
		)
	}

	retry := server_retry_active(owner) && owner._event.kind == .Handshake_Bytes

	if owner._event.kind == .Handshake_Bytes && owner._event.level != .Application {
		transcript_update(&owner._transcript, owner._event.bytes)
	}

	server_handshake_clear_event(owner)
	if ticket {
		if !server_handshake_id(owner) {
			server_handshake_fail(owner, .Event_Identity_Exhausted)
			return .Event_Identity_Exhausted
		}

		owner._event = {
			id   = owner._next_id,
			kind = .Complete,
		}
	}

	if retry {
		owner._phase = .Retry_Client_Hello
	}

	if owner._flight.stage == .End {
		_ = server_flight_next(owner)
	}

	return nil
}

// No alert callback or network close: the transport owns those decisions.
engine_server_handshake_abort :: proc(owner: ^Server_Handshake) -> Error {
	if !server_handshake_valid(owner) {
		return .Invalid_Owner
	}

	if owner._phase == .Aborted || owner._phase == .Destroyed {
		return nil
	}

	server_handshake_cleanup(owner)
	if owner._error == nil {
		owner._error = General_Error.Cancelled
	}

	owner._phase = .Aborted
	return nil
}

engine_server_handshake_destroy :: proc(owner: ^Server_Handshake) -> Error {
	if !server_handshake_valid(owner) {
		return .Invalid_Owner
	}

	if owner._phase == .Destroyed {
		return nil
	}

	server_handshake_cleanup(owner)
	owner._allocator, owner._config = {}, {}
	owner._phase = .Destroyed
	return nil
}

engine_server_handshake_stats :: proc(owner: ^Server_Handshake) -> (Server_Handshake_Stats, Error) {
	if !server_handshake_valid(owner) {
		return {}, .Invalid_Owner
	}

	return owner._stats, nil
}

// Internal producer seam for server flight fragments. No public caller can
// manufacture success or install keys through the event consumer interface.
// A borrowed DER chunk must remain pinned by its producer through acceptance
// or cleanup. The flight producer owns that pin.
server_handshake_publish :: proc(
	owner: ^Server_Handshake,
	source: Server_Handshake_Event,
	borrow_bytes := false,
) -> Error {
	event := source

	if !server_handshake_valid(owner) {
		return .Invalid_Owner
	}

	if owner._phase != .Await_Flight || owner._event.kind != .None {
		return .Invalid_State
	}

	#partial switch event.kind {
	case .Handshake_Bytes:
		if len(event.bytes) == 0 { return .Invalid_Event }
		if len(event.bytes) > SERVER_HANDSHAKE_OUTPUT_CAP { return .Invalid_Event }
		if event.level == .Application { return .Invalid_Event }

		if !borrow_bytes {
			if len(owner._output) == 0 {
				grant, ok := server_handshake_allocate(owner, SERVER_HANDSHAKE_OUTPUT_CAP)

				if !ok {
					server_handshake_fail(owner, .Allocation_Refused)
					return .Allocation_Refused
				}

				owner._output = grant
			}

			copy(owner._output, event.bytes)
			event.bytes = owner._output[:len(event.bytes)]
		}
	case .Traffic_Secret:
		if event.level == .Initial { return .Invalid_Event }
		if !cipher_suite_known(event.cipher) { return .Invalid_Event }

		if len(event.secret) != hash.DIGEST_SIZES[CIPHER_SUITE_HASH[event.cipher]] {
			return .Invalid_Event
		}

		size := copy(owner._secret[:], event.secret)
		event.secret = owner._secret[:size]
	case .Complete:
		return .Invalid_Event // Only Finished verification can publish success.
	case:
		return .Invalid_Event
	}

	if !server_handshake_id(owner) {
		server_handshake_fail(owner, .Event_Identity_Exhausted)
		return .Event_Identity_Exhausted
	}

	// Rebuild the payload so unrelated caller-provided slices cannot escape.
	#partial switch event.kind {
	case .Handshake_Bytes:
		owner._event = {
			kind  = event.kind,
			level = event.level,
			bytes = event.bytes,
		}
	case .Traffic_Secret:
		owner._event = {
			kind      = event.kind,
			level     = event.level,
			direction = event.direction,
			cipher    = event.cipher,
			secret    = event.secret,
		}
	}

	owner._event.id = owner._next_id
	return nil
}

// Pure, allocation-free server-side ClientHello inspection (RFC 8446 4.1.2,
// 4.2). Every slice borrows wire, including successful negotiation results.
// The caller must keep wire immutable and alive until all views are discarded.
// These local ceilings are deliberately below some legal TLS wire maxima.
SERVER_CLIENT_HELLO_MAX_WIRE :: 65536
SERVER_CLIENT_HELLO_MAX_ENTRIES :: 128

Server_Hello_Codec_Status :: enum {
	None,
	Need_Input, // Only the header probe can return this.
	Malformed,
	Unsupported,
	Limit,
	Retry_Required, // Selected group offered without a share; owner may send one HRR.
	// No TLS 1.3 in supported_versions, or a legacy_version of SSL 3.0 or
	// lower (RFC 8446 appendix D): protocol_version.
	Unsupported_Version,
	// Compression methods other than the one null method (section 4.1.2):
	// illegal_parameter.
	Invalid_Compression,
}

Server_Client_Hello_Limits :: struct {
	max_wire_bytes: int,
	max_extensions: int,
}

Server_Client_Hello_View :: struct {
	wire, random, session_id: []u8,
	cipher_suites, versions, groups: []u8, // Big-endian u16 lists, no vector prefix.
	signature_algorithms, signature_algorithms_cert: []u8,
	key_shares: []u8, // KeyShareEntry list, no vector prefix.
	server_name, alpn_protocols: []u8, // host_name bytes; raw length-prefixed ALPN list.
	psk_identities, psk_binders, psk_modes: []u8,
	quic_transport_parameters: []u8,
	has_key_share, has_psk, early_data, has_quic_transport_parameters: bool,
}

Server_Client_Hello_Selection :: struct {
	version: u16,
	cipher: Cipher_Suite,
	group: Named_Group,
	signature: Signature_Scheme,
	peer_key_share: []u8,
}

// Inspect a complete or partial four-byte header without retaining it. A
// coalesced suffix is allowed here; decode requires exactly one full message.
server_client_hello_size :: proc(
	prefix: []u8,
	limits := Server_Client_Hello_Limits{
		SERVER_CLIENT_HELLO_MAX_WIRE,
		SERVER_CLIENT_HELLO_MAX_ENTRIES,
	},
) -> (int, Server_Hello_Codec_Status) {
	if limits.max_wire_bytes < 4 { return 0, .Limit }
	if limits.max_wire_bytes > SERVER_CLIENT_HELLO_MAX_WIRE { return 0, .Limit }
	if limits.max_extensions < 1 { return 0, .Limit }
	if limits.max_extensions > SERVER_CLIENT_HELLO_MAX_ENTRIES { return 0, .Limit }
	if len(prefix) > 0 && prefix[0] != u8(Handshake_Type.Client_Hello) { return 0, .Malformed }
	if len(prefix) < 4 { return 0, .Need_Input }

	size := 4 + handshake_body_size(prefix)

	if size > limits.max_wire_bytes { return 0, .Limit }

	return size, .None
}

server_hello_vector :: proc(data: []u8, prefix: int, minimum: int, multiple: int) -> ([]u8, bool) {
	if len(data) < prefix { return nil, false }

	size := int(data[0])

	if prefix == 2 { size = int(hello_u16(data, 0)) }
	if size != len(data)-prefix || size < minimum || size % multiple != 0 { return nil, false }

	return data[prefix:], true
}

server_hello_offer_contains :: proc(offers: []u8, value: u16) -> bool {
	if len(offers)%2 != 0 { return false }

	for at := 0; at < len(offers); at += 2 {
		if hello_u16(offers, at) == value { return true }
	}

	return false
}

server_client_hello_decode :: proc(
	wire: []u8,
	limits := Server_Client_Hello_Limits{
		SERVER_CLIENT_HELLO_MAX_WIRE,
		SERVER_CLIENT_HELLO_MAX_ENTRIES,
	},
) -> (hello: Server_Client_Hello_View, status: Server_Hello_Codec_Status) {
	size, probe := server_client_hello_size(wire, limits)

	if probe == .Need_Input {return {}, .Malformed}
	if probe != .None {return {}, probe}
	if len(wire) != size || size < 45 {return {}, .Malformed}
	// legacy_version is not negotiated on when supported_versions is present
	// (RFC 8446 section 4.2.1); SSL 3.0 and lower are refused outright
	// (appendix D.5), and without TLS 1.3 in supported_versions any value
	// is (appendix D.2).
	if hello_u16(wire, 4) <= 0x0300 {return {}, .Unsupported_Version}
	hello.wire, hello.random = wire, wire[6:38]
	at := 39
	session_size := int(wire[38])

	if session_size > 32 || session_size > len(wire)-at {return {}, .Malformed}
	hello.session_id = wire[at:at+session_size]
	at += session_size
	if len(wire)-at < 2 {return {}, .Malformed}
	cipher_size := int(hello_u16(wire, at)); at += 2

	if cipher_size < 2 || cipher_size%2 != 0 || cipher_size > len(wire)-at {return {}, .Malformed}
	hello.cipher_suites = wire[at:at+cipher_size]; at += cipher_size
	if len(wire)-at < 1 {return {}, .Malformed}
	compression_size := int(wire[at]); at += 1

	if compression_size < 1 || compression_size > len(wire)-at {return {}, .Malformed}
	// Judged once the version is known: a TLS 1.2 ClientHello is refused
	// for its version first.
	compression_null := compression_size == 1 && wire[at] == 0
	at += compression_size
	if len(wire)-at < 2 {return {}, .Malformed}
	extension_size := int(hello_u16(wire, at)); at += 2

	if extension_size != len(wire)-at {return {}, .Malformed}
	extension_start := at
	count := 0

	for at < len(wire) {
		count += 1
		if count > limits.max_extensions {return {}, .Limit}
		if len(wire)-at < 4 {return {}, .Malformed}
		kind := hello_u16(wire, at)
		data_size := int(hello_u16(wire, at+2))
		// Rescan only previously validated entries. The hard count bound keeps
		// duplicate detection independent of attacker-selected wire lengths.
		for previous := extension_start; previous < at; {
			if hello_u16(wire, previous) == kind {return {}, .Malformed}
			previous += 4 + int(hello_u16(wire, previous+2))
		}

		at += 4
		if data_size > len(wire)-at {return {}, .Malformed}
		data := wire[at:at+data_size]; at += data_size
		valid := true

		switch kind {
		case 44: return {}, .Malformed // No stateful cookie was requested in this profile.
		case 21:
			for b in data {if b != 0 {return {}, .Malformed}}
		case 43: hello.versions, valid = server_hello_vector(data, 1, 2, 2)
		case 10:
			hello.groups, valid = server_hello_vector(data, 2, 2, 2)
			if valid {
				if len(hello.groups)/2 > SERVER_CLIENT_HELLO_MAX_ENTRIES {return {}, .Limit}
				for i := 0; i < len(hello.groups); i += 2 {
					if server_hello_offer_contains(hello.groups[:i], hello_u16(hello.groups,i)) {
						return {}, .Malformed
					}
				}
			}
		case 13: hello.signature_algorithms, valid = server_hello_vector(data, 2, 2, 2)
		case 50: hello.signature_algorithms_cert, valid = server_hello_vector(data, 2, 2, 2)
		case 51:
			hello.has_key_share = true
			hello.key_shares, valid = server_hello_vector(data, 2, 0, 1)
		case 0:
			list, ok := server_hello_vector(data, 2, 1, 1)

			if !ok {return {}, .Malformed}
			name_count := 0

			for n := 0; n < len(list); {
				name_count += 1
				if name_count > SERVER_CLIENT_HELLO_MAX_ENTRIES {return {}, .Limit}
				if len(list)-n < 3 {return {}, .Malformed}
				name_kind := list[n]

				for p := 0; p < n; {
					if list[p] == name_kind {return {}, .Malformed}
					p += 3 + int(hello_u16(list,p+1))
				}

				length := int(hello_u16(list,n+1)); n += 3

				if length == 0 || length > len(list)-n {return {}, .Malformed}
				if name_kind == 0 {
					// RFC 6066 section 3 forbids a client to send an IP
					// literal and wants an ASCII DNS name. A name that breaks
					// those rules is read as no SNI rather than refused: the
					// default certificate answers and the host sees no name,
					// as Go and BoringSSL do. Only the framing is an error.
					if server_hello_dns_name_valid(list[n:n+length]) {
						hello.server_name = list[n:n+length]
					}
				}

				n += length
			}
		case 16:
			hello.alpn_protocols, valid = server_hello_vector(data, 2, 2, 1)
			if valid {
				protocol_count := 0

				for n := 0; n < len(hello.alpn_protocols); {
					protocol_count += 1
					if protocol_count > SERVER_CLIENT_HELLO_MAX_ENTRIES {return {}, .Limit}
					start := n
					length := int(hello.alpn_protocols[n]); n += 1

					if length == 0 || length > len(hello.alpn_protocols)-n {return {}, .Malformed}
					for previous := 0; previous < start; {
						p := int(hello.alpn_protocols[previous]); previous += 1

						if string(hello.alpn_protocols[previous:previous+p]) ==
						   string(hello.alpn_protocols[n:n+length]) {
							return {}, .Malformed
						}

						previous += p
					}

					n += length
				}
			}
		case 41:
			hello.has_psk = true
			if at != len(wire) {return {}, .Malformed} // MUST be the last extension.
			if len(data) < 2 {return {}, .Malformed}
			identities_size := int(hello_u16(data,0))

			if identities_size < 7 || identities_size > len(data)-2 {return {}, .Malformed}
			hello.psk_identities = data[2:2+identities_size]
			hello.psk_binders, valid = server_hello_vector(data[2+identities_size:], 2, 33, 1)
			if valid && !server_hello_psk_valid(hello.psk_identities, hello.psk_binders) {
				return {}, .Malformed
			}
		case 45: hello.psk_modes, valid = server_hello_vector(data, 1, 1, 1)
		case 42:
			hello.early_data = true
			valid = len(data) == 0
		case 57:
			hello.has_quic_transport_parameters = true
			hello.quic_transport_parameters = data // Binding validates opaque values/mode.
		case: // Unknown and GREASE extensions are ignored after framing checks.
		}

		if !valid {return {}, .Malformed}
	}

	// Before the checks of a TLS 1.3 offer, which a TLS 1.2 ClientHello
	// (supported_groups without key_share, say) would fail as malformed.
	if !server_hello_offer_contains(hello.versions, VERSION_TLS_1_3) {
		return {}, .Unsupported_Version
	}

	if !compression_null {return {}, .Invalid_Compression}
	if hello.has_psk && len(hello.psk_modes) == 0 || hello.early_data && !hello.has_psk {
		return {}, .Malformed
	}

	// RFC 8446 4.2.8: key_share requires supported_groups; each entry must
	// occur in supported_groups in the same relative order, without repeats.
	if hello.has_key_share != (len(hello.groups) > 0) {return {}, .Malformed}
	if !hello.has_psk && (len(hello.signature_algorithms) == 0 || len(hello.groups) == 0) {
		return {}, .Malformed
	}

	group_cursor, share_count := 0, 0

	for n := 0; n < len(hello.key_shares); {
		share_count += 1
		if share_count > SERVER_CLIENT_HELLO_MAX_ENTRIES {return {}, .Limit}
		if len(hello.key_shares)-n < 4 {return {}, .Malformed}
		group := hello_u16(hello.key_shares,n)
		length := int(hello_u16(hello.key_shares,n+2)); n += 4

		if length == 0 || length > len(hello.key_shares)-n {return {}, .Malformed}
		if group == u16(Named_Group.X25519) && length != 32 {return {}, .Malformed}
		if group == u16(Named_Group.Secp256r1) && (length != 65 || hello.key_shares[n] != 4) {
			return {}, .Malformed
		}

		for group_cursor < len(hello.groups) && hello_u16(hello.groups,group_cursor) != group {
			group_cursor += 2
		}

		if group_cursor == len(hello.groups) {return {}, .Malformed}
		group_cursor += 2
		n += length
	}

	return hello, .None
}

server_hello_dns_name_valid :: proc(name: []u8) -> bool {
	if len(name) == 0 || len(name) > MAX_SERVER_NAME_SIZE || name[len(name)-1] == '.' {
		return false
	}

	_, ip := net.parse_ip4_address(string(name))

	if ip { return false }

	label := 0

	for c, i in name {
		if c == '.' {
			if label == 0 || name[i-1] == '-' { return false }

			label = 0
			continue
		}

		if !(
			c >= 'a' && c <= 'z' ||
				c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' ||
				c == '-' ||
				c == '_'
		) {
			return false
		}

		if label == 0 && c == '-' { return false }

		label += 1
		if label > 63 { return false }
	}

	return label > 0 && name[len(name)-1] != '-'
}

server_hello_psk_valid :: proc(identities, binders: []u8) -> bool {
	identity_count, binder_count := 0, 0

	for n := 0; n < len(identities); {
		if len(identities)-n < 2 { return false }

		length := int(hello_u16(identities,n)); n += 2

		if length == 0 || length > len(identities)-n || len(identities)-n-length < 4 {
			return false
		}

		n += length+4
		identity_count += 1
	}

	for n := 0; n < len(binders); {
		length := int(binders[n]); n += 1

		if length < 32 || length > len(binders)-n { return false }

		n += length
		binder_count += 1
	}

	return identity_count > 0 && identity_count == binder_count
}

// Conservative full-handshake offer selection only. It neither authenticates
// keys nor admits a certificate chain: start_flight checks the key's
// CertificateVerify scheme, and sends the chain whatever
// signature_algorithms_cert names (RFC 8446 section 4.4.2.2, as Go).
// No PSK, 0-RTT, ALPN selection, QUIC binding, or HRR state is implemented here.
server_client_hello_negotiate :: proc(
	hello: Server_Client_Hello_View,
	offer: Server_Offer = .Compatible,
	sha256_only: bool = false,
	preferred: []ecdh.Curve = nil,
) -> (
	Server_Client_Hello_Selection,
	Server_Hello_Codec_Status,
) {
	if !server_hello_offer_contains(hello.versions, VERSION_TLS_1_3) {
		return {}, .Unsupported
	}

	cipher, cipher_found := server_negotiate_cipher(hello, offer, sha256_only)

	if !cipher_found {
		return {}, .Unsupported
	}

	// A Certificate signs with RSA-PSS-SHA256 or ECDSA-P256-SHA256.
	pss := server_hello_offer_contains(
		hello.signature_algorithms,
		u16(Signature_Scheme.Rsa_Pss_Rsae_Sha256),
	)
	ecdsa := server_hello_offer_contains(
		hello.signature_algorithms,
		u16(Signature_Scheme.Ecdsa_Secp256r1_Sha256),
	)

	if !hello.has_psk && !pss && !ecdsa {
		return {}, .Unsupported
	}

	signature := Signature_Scheme.Rsa_Pss_Rsae_Sha256

	if !pss {
		signature = .Ecdsa_Secp256r1_Sha256
	}

	selection := Server_Client_Hello_Selection{
		version = VERSION_TLS_1_3,
		cipher = cipher,
		signature = signature,
	}

	// Prefer, in server order, a group the client already sent a share for;
	// otherwise the first common group, which costs one HelloRetryRequest.
	// The Compatible offer keeps its strict order: X25519, then P-256.
	groups := server_offer_groups(offer)
	preferred_groups: [len(ecdh.Curve)]Named_Group
	if len(preferred) > 0 {
		count := 0

		for curve in preferred {
			group := server_curve_group(curve)

			if group != .Unallocated_RESERVED &&
			   !named_group_offered(preferred_groups[:count], group) {
				preferred_groups[count] = group
				count += 1
			}
		}

		groups = preferred_groups[:count]
	}

	listed := Named_Group.Unallocated_RESERVED

	for group in groups {
		if !server_hello_offer_contains(hello.groups, u16(group)) {
			continue
		}

		if listed == .Unallocated_RESERVED {
			listed = group
		}

		if offer == .Compatible && group != listed {
			break
		}

		share, status := server_key_share_find(hello.key_shares, group)

		if status == .Malformed {
			return {}, .Malformed
		}

		if status == .None {
			selection.group = group
			selection.peer_key_share = share
			return selection, .None
		}
	}

	if listed == .Unallocated_RESERVED {
		return {}, .Unsupported
	}

	selection.group = listed
	return selection, .Retry_Required
}

// The first suite of the client's list this offer selects. sha256_only keeps
// the suites whose PSKs the ticket format can carry.
server_negotiate_cipher :: proc(
	hello: Server_Client_Hello_View,
	offer: Server_Offer,
	sha256_only: bool,
) -> (
	Cipher_Suite,
	bool,
) {
	suites := server_offer_cipher_suites(offer)
	// RFC 8446 section 9.1: AES-256-GCM and ChaCha20-Poly1305 SHOULD be
	// implemented. Over TCP the Compatible offer takes any of the three; a
	// QUIC ClientHello, which always carries quic_transport_parameters (RFC
	// 9001 section 8.2), keeps AES-128-GCM, the suite of the packet keys.
	if offer == .Compatible && !hello.has_quic_transport_parameters {
		suites = CIPHER_SUITES
	}

	for at := 0; at + 1 < len(hello.cipher_suites); at += 2 {
		suite := Cipher_Suite(hello_u16(hello.cipher_suites, at))

		if !cipher_suite_offered(suites, suite) {
			continue
		}

		if sha256_only && CIPHER_SUITE_HASH[suite] != .SHA256 {
			continue
		}

		return suite, true
	}

	return {}, false
}

// The client's share for group. Retry_Required when it sent none; Malformed
// when the list is damaged or the share has the wrong shape for its group.
server_key_share_find :: proc(
	key_shares: []u8,
	group: Named_Group,
) -> ([]u8, Server_Hello_Codec_Status) {
	for n := 0; n < len(key_shares); {
		if len(key_shares) - n < 4 {
			return nil, .Malformed
		}

		entry := hello_u16(key_shares, n)
		length := int(hello_u16(key_shares, n + 2))
		n += 4
		if length > len(key_shares) - n {
			return nil, .Malformed
		}

		if entry == u16(group) {
			share := key_shares[n:n + length]
			uncompressed :=
				group != .Secp256r1 && group != .Secp384r1 ||
				length > 0 && share[0] == 4

			if length != named_group_share_size(group, false) || !uncompressed {
				return nil, .Malformed
			}

			return share, .None
		}

		n += length
	}

	return nil, .Retry_Required
}

// Local policy ceilings, not RFC transport-parameter limits. Both peer and
// server parameter blobs are opaque: only the QUIC binding knows their meaning.
SERVER_QUIC_PARAMETERS_CAP :: 1024

Server_Handshake_Mode :: enum {
	TCP,
	QUIC,
}

Server_Handshake_Parameters_Config :: struct {
	mode:                      Server_Handshake_Mode,
	next_protos:               []string, // Server preference; copied selection only.
	require_alpn:              bool,
	quic_transport_parameters: []u8,
}

Server_Handshake_Parameters :: struct {
	mode:                        Server_Handshake_Mode,
	alpn, peer_quic, local_quic: []u8,
	authenticated:               bool,
}

Server_Parameters :: struct {
	storage:  []u8,
	value:    Server_Handshake_Parameters,
	selected: bool,
}

// Acknowledge the current Peer_Parameters event and choose its response. In
// QUIC mode this call is the binding's explicit acceptance hook: it MUST first
// validate peer transport-parameter semantics and its own local parameters.
// Configuration is borrowed for this call only. API/config errors preserve the
// pending event; protocol/resource rejection terminates and revokes all borrows.
engine_server_handshake_select_parameters :: proc(
	owner: ^Server_Handshake,
	id: u64,
	config: Server_Handshake_Parameters_Config,
) -> Error {
	if !server_handshake_valid(owner) {
		return .Invalid_Owner
	}

	if owner._phase != .Await_Flight { return .Invalid_State }
	if owner._event.kind != .Peer_Parameters { return .Invalid_State }
	if owner._parameters.selected { return .Invalid_State }

	if id == 0 || id != owner._event.id {
		return .Invalid_Event
	}

	e := server_parameters_select(owner, config)

	if e == .Invalid_Config {
		return e
	}

	if e != nil {
		server_handshake_fail(owner, e)
		return e
	}

	return engine_server_handshake_accept(owner, id)
}

// Borrowed final selections, tentative until Finished verification. Even an
// authenticated value does not permit application delivery until Complete is
// accepted. Copy durable values before accepting Complete; all borrows end then,
// or on failure/abort/destroy. This query never exposes the raw offer as selected.
engine_server_handshake_parameters :: proc(
	owner: ^Server_Handshake,
) -> (
	Server_Handshake_Parameters,
	Error,
) {
	if !server_handshake_valid(owner) {
		return {}, .Invalid_Owner
	}

	if !owner._parameters.selected {
		return {}, .Invalid_State
	}

	value := owner._parameters.value
	value.authenticated = owner._phase == .Complete
	return value, nil
}

server_parameters_select :: proc(
	owner: ^Server_Handshake,
	config: Server_Handshake_Parameters_Config,
) -> Error {
	_, valid := alpn_protocols_size(config.next_protos)

	if !valid { return .Invalid_Config }
	if (config.mode != .TCP && config.mode != .QUIC) { return .Invalid_Config }

	if (config.require_alpn || config.mode == .QUIC) && len(config.next_protos) == 0 {
		return .Invalid_Config
	}

	if len(config.quic_transport_parameters) > SERVER_QUIC_PARAMETERS_CAP { return .Invalid_Config }
	if config.mode == .TCP && len(config.quic_transport_parameters) != 0 { return .Invalid_Config }

	for name, i in config.next_protos {
		for previous in config.next_protos[:i] {
			if name == previous {
				return .Invalid_Config
			}
		}
	}

	hello := &owner._hello

	if config.mode == .TCP && hello.has_quic_transport_parameters {
		return .Unsupported_Offer
	}

	if config.mode == .QUIC {
		if !hello.has_quic_transport_parameters || len(hello.session_id) != 0 {
			return .Malformed_Message
		}

		if len(hello.quic_transport_parameters) > SERVER_QUIC_PARAMETERS_CAP {
			return .Limit_Exceeded
		}
	}

	selected: []u8
	for name in config.next_protos {
		for at := 0; at < len(hello.alpn_protocols); {
			n := int(hello.alpn_protocols[at])
			at += 1
			if string(hello.alpn_protocols[at:at + n]) == name {
				selected = hello.alpn_protocols[at:at + n]
				break
			}

			at += n
		}

		if len(selected) > 0 {
			break
		}
	}

	// An ALPN-capable server fails when both sides offered lists but cannot
	// agree (RFC7301 3.2). Optional permits absent offers, not failed overlap.
	if len(selected) == 0 &&
	   (config.require_alpn ||
			   config.mode == .QUIC ||
			   len(config.next_protos) > 0 && len(hello.alpn_protocols) > 0) {
		return .No_Common_Protocol
	}

	size := len(selected)

	if config.mode == .QUIC {
		size += len(hello.quic_transport_parameters) + len(config.quic_transport_parameters)
	}

	storage: []u8
	if size > 0 {
		grant, ok := server_handshake_allocate(owner, size)

		if !ok {
			return .Allocation_Refused
		}

		storage = grant
	}

	p := &owner._parameters
	p.storage, p.selected, p.value.mode = storage, true, config.mode
	copy(storage, selected)
	p.value.alpn = storage[:len(selected)]
	if config.mode == .QUIC {
		at := len(selected)
		end := at + len(hello.quic_transport_parameters)
		copy(storage[at:end], hello.quic_transport_parameters)
		p.value.peer_quic = storage[at:end]
		copy(storage[end:], config.quic_transport_parameters)
		p.value.local_quic = storage[end:]
	}

	return nil
}

server_parameters_clear :: proc(owner: ^Server_Handshake) {
	owner._stats.live_bytes -= len(owner._parameters.storage)
	server_handshake_wipe_free(owner, owner._parameters.storage)
	owner._parameters = {}
}

// Bounded by 6 + (4+2+1+255) + (4+1024) = 1296 bytes, below scratch.
server_parameters_extensions :: proc(owner: ^Server_Handshake) -> Error {
	wire: [1300]u8
	at := 6
	p := &owner._parameters.value

	if len(p.alpn) > 0 {
		hello_put_u16(wire[:], &at, 16)
		hello_put_u16(wire[:], &at, u16(3 + len(p.alpn)))
		hello_put_u16(wire[:], &at, u16(1 + len(p.alpn)))
		wire[at] = u8(len(p.alpn))
		at += 1
		copy(wire[at:], p.alpn)
		at += len(p.alpn)
	}

	if p.mode == .QUIC {
		hello_put_u16(wire[:], &at, 57)
		hello_put_u16(wire[:], &at, u16(len(p.local_quic)))
		copy(wire[at:], p.local_quic)
		at += len(p.local_quic)
	}

	if server_handshake_early_accepted(owner) {
		hello_put_u16(wire[:], &at, 42)
		hello_put_u16(wire[:], &at, 0)
	}

	wire[0] = 8
	server_flight_put24(wire[1:4], at - 4)
	wire[4], wire[5] = u8((at - 6) >> 8), u8(at - 6)
	return server_flight_bytes(owner, mem.slice_ptr(cast(^u8)(cast(rawptr)&wire), at))
}

// Reuses application-secret storage before any flight/credentials exist. The
// first hello stays immutable while the second is assembled in ordinary input.
Server_Retry :: struct {
	first_hello: []u8,
}

server_retry_active :: proc(owner: ^Server_Handshake) -> bool {
	return owner._flight.stage == .Retry_Wait
}

server_retry_clear :: proc(owner: ^Server_Handshake) {
	grant := owner._flight.retry.first_hello
	owner._stats.live_bytes -= len(grant)
	server_handshake_wipe_free(owner, grant)
	crypto.zero_explicit(&owner._flight.transient, size_of(owner._flight.transient))
	owner._flight.stage = .None
}

// No cookie is emitted: this is a stateful single key-share retry. The cookie
// budget is zero; unsolicited cookies are rejected by the hello decoder.
server_retry_begin :: proc(owner: ^Server_Handshake) -> Error {
	owner._flight.stage = .Retry_Wait
	owner._flight.retry.first_hello = owner._input
	owner._input = nil
	owner._received, owner._message_size = 0, 0
	crypto.zero_explicit(&owner._header, size_of(owner._header))
	transcript_retry(&owner._transcript)
	wire: [88]u8
	at := 4
	hello_put_u16(wire[:], &at, 0x0303)
	for b, i in HELLO_RETRY_REQUEST_RANDOM { wire[at + i] = b }; at += 32
	session := owner._hello.session_id
	wire[at] = u8(len(session))
	at += 1
	copy(wire[at:], session)
	at += len(session)
	hello_put_u16(wire[:], &at, u16(owner._selection.cipher))
	wire[at] = 0
	at += 1
	hello_put_u16(wire[:], &at, 12)
	hello_put_u16(wire[:], &at, 43)
	hello_put_u16(wire[:], &at, 2)
	hello_put_u16(wire[:], &at, 0x0304)
	hello_put_u16(wire[:], &at, 51)
	hello_put_u16(wire[:], &at, 2)
	hello_put_u16(wire[:], &at, u16(owner._selection.group))
	wire[0] = 2
	server_flight_put24(wire[1:4], at - 4)
	return server_flight_bytes(owner, mem.slice_ptr(cast(^u8)(cast(rawptr)&wire), at), true)
}

server_retry_extensions_at :: proc(hello: Server_Client_Hello_View) -> int {
	at := 39 + len(hello.session_id)
	at += 2 + int(hello_u16(hello.wire, at))
	at += 1 + int(hello.wire[at])
	return at + 2
}

// Both inputs have already passed the bounded codec. Unknown extensions and
// ordering must stay identical too. Only key_share, PSK update, early_data
// removal and zero padding are exceptions to exact equality.
server_retry_invariants :: proc(
	first,
	second: Server_Client_Hello_View,
	group: Named_Group,
) -> bool {
	if second.early_data { return false }
	if len(second.key_shares) < 4 { return false }
	if hello_u16(second.key_shares, 0) != u16(group) { return false }
	if int(hello_u16(second.key_shares, 2)) != len(second.key_shares) - 4 { return false }

	a, b := server_retry_extensions_at(first), server_retry_extensions_at(second)

	if string(first.wire[4:a - 2]) != string(second.wire[4:b - 2]) {
		return false
	}

	for {
		for a < len(first.wire) {
			kind := hello_u16(first.wire, a)

			if kind != 51 && kind != 41 && kind != 42 && kind != 21 {
				break
			}

			a += 4 + int(hello_u16(first.wire, a + 2))
		}

		for b < len(second.wire) {
			kind := hello_u16(second.wire, b)

			if kind != 51 && kind != 41 && kind != 21 {
				break
			}

			b += 4 + int(hello_u16(second.wire, b + 2))
		}

		if a == len(first.wire) || b == len(second.wire) {
			if a != len(first.wire) || b != len(second.wire) {
				return false
			}

			break
		}

		n := 4 + int(hello_u16(first.wire, a + 2))
		m := 4 + int(hello_u16(second.wire, b + 2))

		if n != m || string(first.wire[a:a + n]) != string(second.wire[b:b + m]) {
			return false
		}

		a += n
		b += m
	}

	return server_retry_psk_invariants(first, second)
}

// We never select PSK. The client may update ages/binder values and remove
// identities incompatible with SHA256 (binder size !=32), retaining order and
// unchanged identity bytes/compatible binder sizes. No PSK may be added.
server_retry_psk_invariants :: proc(first, second: Server_Client_Hello_View) -> bool {
	a, b, ab, bb := 0, 0, 0, 0

	for a < len(first.psk_identities) {
		n := int(hello_u16(first.psk_identities, a))
		a += 2
		binder := int(first.psk_binders[ab])
		ab += 1 + binder
		if b < len(second.psk_identities) {
			m := int(hello_u16(second.psk_identities, b))

			if n == m &&
			   string(first.psk_identities[a:a + n]) ==
			       string(second.psk_identities[b + 2:b + 2 + m]) {
				if int(second.psk_binders[bb]) != binder {
					return false
				}

				b += 2 + m + 4
				bb += 1 + binder
				a += n + 4
				continue
			}
		}

		if binder == 32 {
			return false
		}

		a += n + 4
	}

	return b == len(second.psk_identities)
}

Server_Flight_Stage :: enum {
	None,
	Retry_Wait,
	Hello,
	Handshake_Write,
	Handshake_Read,
	Extensions,
	Certificate_Request,
	Certificate_Header,
	Certificate_Entry,
	Certificate_DER,
	Certificate_Extensions,
	Verify,
	Finished,
	Application_Write,
	Application_Read,
	End,
}

Server_Flight :: struct {
	stage:                                   Server_Flight_Stage,
	// The Certificate served and the lease pinning its generation for the
	// flight. Every use looks the generation up through the lease.
	certificate:                             ^Certificate,
	lease:                                   Certificate_Lease,
	count, index, offset, certificate_bytes: int,
	// The negotiated suite; the hello views are released after ServerHello.
	cipher:                                  Cipher_Suite,
	// Upstream's schedule stage: handshake secret, then master secret.
	keys:                                    Handshake_Keys,
	// Sized by the suite's hash. The client secret stays through its Finished.
	client_handshake_secret:                 [MAX_TRANSCRIPT_HASH_SIZE]u8,
	server_handshake_secret:                 [MAX_TRANSCRIPT_HASH_SIZE]u8,
	using transient:                         struct #raw_union {
		application: Server_Application_Secrets,
		retry:       Server_Retry,
	},
}

Server_Application_Secrets :: struct {
	client_traffic_secret: [MAX_TRANSCRIPT_HASH_SIZE]u8,
	server_traffic_secret: [MAX_TRANSCRIPT_HASH_SIZE]u8,
}

// Bytes of one traffic secret of the flight's suite.
server_flight_secret_size :: proc(f: ^Server_Flight) -> int {
	return hash.DIGEST_SIZES[CIPHER_SUITE_HASH[f.cipher]]
}

// Explicit admission, after accepting tentative Peer_Parameters. The host keeps
// cert alive until destroy/abort. Pins its current generation, which a later
// certificate_replace or certificate_close does not change. Parameters are
// explicitly selected, or default to optional TCP/no ALPN.
engine_server_handshake_start_flight :: proc(
	owner: ^Server_Handshake,
	cert: ^Certificate,
	now: time.Time,
) -> Error {
	if !server_handshake_valid(owner) {
		return .Invalid_Owner
	}

	if owner._phase != .Await_Flight || owner._event.kind != .None || owner._flight.stage != .None {
		return .Invalid_State
	}

	if !owner._parameters.selected {
		e := server_parameters_select(owner, {})

		if e != nil {
			server_handshake_fail(owner, e)
			return e
		}
	}

	if cert == nil {
		server_handshake_fail(owner, Certificate_Error.No_Certificates)
		return Certificate_Error.No_Certificates
	}

	lease, credential, error := certificate_pin(cert)

	if error != nil {
		server_handshake_fail(owner, error)
		return error
	}

	owner._flight.certificate, owner._flight.lease = cert, lease
	if le := credential_check_server_leaf(credential, now); le != nil {
		server_handshake_fail(owner, le)
		return le
	}

	if re := server_resumption_prepare(owner, now); re != nil {
		server_handshake_fail(owner, re)
		return re
	}

	if owner._resumed {
		owner._flight.stage = .Hello
		return nil
	}

	scheme := credential_signature_scheme(credential)

	if scheme == .None {
		// A key no scheme of TLS 1.3 signs with.
		server_handshake_fail(owner, Certificate_Error.Unsupported_Key)
		return Certificate_Error.Unsupported_Key
	}

	if !server_hello_offer_contains(owner._hello.signature_algorithms, u16(scheme)) {
		server_handshake_fail(owner, .Unsupported_Offer)
		return .Unsupported_Offer
	}

	owner._selection.signature = cast(Signature_Scheme)u16(scheme)
	// The chain is sent whatever signature_algorithms_cert names, as Go's
	// crypto/tls sends it: RFC 8446 section 4.4.2.2 has a server that cannot
	// match the client's list send a chain of its choice, and the client's
	// verification decides. Only the CertificateVerify scheme above is bound
	// to the client's offer.
	count := credential_certificate_count(credential)

	if count < 1 || count > 16 {
		// A chain that is empty or longer than a Certificate message takes.
		server_handshake_fail(owner, Certificate_Error.Input_Limit)
		return Certificate_Error.Input_Limit
	}

	total := 0

	for index in 0 ..< count {
		der, de := credential_certificate_der(credential, index)

		if de != nil {
			server_handshake_fail(owner, de)
			return de
		}

		if len(der) == 0 || len(der) > 0xffffff - 5 || total > 0xffffff - 4 - 5 - len(der) {
			server_handshake_fail(owner, .Limit_Exceeded)
			return .Limit_Exceeded
		}

		total += 5 + len(der)
	}

	owner._flight.count, owner._flight.certificate_bytes = count, total
	owner._flight.stage = .Hello
	return nil
}

server_flight_cleanup :: proc(owner: ^Server_Handshake) {
	if server_retry_active(owner) {
		server_retry_clear(owner)
	}

	if owner._flight.certificate != nil {
		_ = certificate_release(owner._flight.certificate, &owner._flight.lease)
	}

	crypto.zero_explicit(&owner._flight, size_of(owner._flight))
}

server_flight_put24 :: proc(dst: []u8, value: int) {
	dst[0], dst[1], dst[2] = u8(value >> 16), u8(value >> 8), u8(value)
}

// Explicit pointer views at stack-backed call sites preserve the copy contract:
// publish uses borrow_bytes=false and copies bytes before returning.
server_flight_bytes :: proc(owner: ^Server_Handshake, bytes: []u8, initial := false) -> Error {
	return server_handshake_publish(
		owner,
		{ kind = .Handshake_Bytes, level = .Initial if initial else .Handshake, bytes = bytes },
	)
}

server_flight_secret :: proc(
	owner: ^Server_Handshake,
	secret: []u8,
	direction: Server_Handshake_Direction,
	application := false,
) -> Error {
	return server_handshake_publish(
		owner,
		{
			kind = .Traffic_Secret,
			level = .Application if application else .Handshake,
			direction = direction,
			cipher = owner._flight.cipher,
			secret = secret,
		},
	)
}

// Called only with no outstanding borrow. State advances when publishing; the
// next stage cannot execute until that entire event was accepted. Hashing occurs
// exactly once in accept, so SH/CV/Finished snapshots include accepted bytes only.
server_flight_next :: proc(owner: ^Server_Handshake) -> Error {
	f := &owner._flight

	if owner._resumption != nil &&
	   owner._resumption.early_accepted &&
	   !owner._resumption.early_event_sent {
		state := owner._resumption

		if !server_handshake_id(owner) {
			return .Event_Identity_Exhausted
		}

		state.early_event_sent = true
		owner._event = {
			id        = owner._next_id,
			kind      = .Early_Traffic_Secret,
			level     = .Application,
			direction = .Read,
			// 0-RTT is accepted only under the ticket's own suite.
			cipher    = Cipher_Suite(state.claims.cipher),
			secret    = state.early_secret[:],
		}

		return nil
	}

	switch f.stage {
	case .None, .Retry_Wait:
		return nil
	case .Hello:
		private: ecdh.Private_Key
		defer ecdh.private_key_clear(&private)

		generated := ecdh.private_key_generate(
			&private,
			server_flight_curve(owner._selection.group),
		)
		ensure(generated, "tls: a key share cannot fail to generate")

		random: [32]u8
		crypto.rand_bytes(random[:])
		return server_flight_prepare_ecdh(owner, &private, random)
	case .Handshake_Write:
		f.stage = .Handshake_Read
		return server_flight_secret(
			owner,
			f.server_handshake_secret[:server_flight_secret_size(f)],
			.Write,
		)
	case .Handshake_Read:
		f.stage = .Extensions
		return server_flight_secret(
			owner,
			f.client_handshake_secret[:server_flight_secret_size(f)],
			.Read,
		)
	case .Extensions:
		f.stage = .Finished if owner._resumed else .Certificate_Request
		return server_parameters_extensions(owner)
	case .Certificate_Request:
		f.stage = .Certificate_Header
		if owner._config.client_auth == nil { return server_flight_next(owner) }

		if owner._config.client_auth.client_auth == .No_Client_Cert {
			return server_flight_next(owner)
		}

		wire := SERVER_CERTIFICATE_REQUEST

		return server_flight_bytes(owner, mem.slice_ptr(cast(^u8)(cast(rawptr)&wire), len(wire)))
	case .Certificate_Header:
		header: [8]u8
		header[0] = 11
		server_flight_put24(header[1:4], 4 + f.certificate_bytes)
		server_flight_put24(header[5:8], f.certificate_bytes)
		f.stage = .Certificate_Entry
		return server_flight_bytes(
			owner,
			mem.slice_ptr(cast(^u8)(cast(rawptr)&header), len(header)),
		)
	case .Certificate_Entry:
		credential, be := certificate_borrow(f.certificate, f.lease)

		if be != nil {
			return be
		}

		der, e := credential_certificate_der(credential, f.index)

		if e != nil {
			return e
		}

		header: [3]u8
		server_flight_put24(header[:], len(der))
		f.offset = 0
		f.stage = .Certificate_DER
		return server_flight_bytes(
			owner,
			mem.slice_ptr(cast(^u8)(cast(rawptr)&header), len(header)),
		)
	case .Certificate_DER:
		credential, be := certificate_borrow(f.certificate, f.lease)

		if be != nil {
			return be
		}

		der, e := credential_certificate_der(credential, f.index)

		if e != nil {
			return e
		}

		end := min(len(der), f.offset + SERVER_HANDSHAKE_OUTPUT_CAP)
		chunk := der[f.offset:end]
		f.offset = end
		if end == len(der) {
			f.stage = .Certificate_Extensions
		}

		return server_handshake_publish(
			owner,
			{ kind = .Handshake_Bytes, level = .Handshake, bytes = chunk },
			true,
		)
	case .Certificate_Extensions:
		f.index += 1
		f.stage = .Verify if f.index == f.count else .Certificate_Entry
		wire: [2]u8
		return server_flight_bytes(owner, mem.slice_ptr(cast(^u8)(cast(rawptr)&wire), len(wire)))
	case .Verify:
		wire: [520]u8
		defer crypto.zero_explicit(&wire, size_of(wire))

		digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		signed_storage: [MAX_CERTIFICATE_VERIFY_INPUT_SIZE]u8
		digest := transcript_hash(&owner._transcript, digest_storage[:])
		signed := certificate_verify_content(signed_storage[:], digest, true)
		// Hello views/selection were erased after ServerHello. The live lease
		// pins the same admitted generation even after certificate_replace.
		credential, be := certificate_borrow(f.certificate, f.lease)

		if be != nil {
			return be
		}

		scheme := credential_signature_scheme(credential)
		n, e := credential_sign_sha256(credential, scheme, signed, wire[8:])

		if e != nil {
			return e
		}

		wire[0] = 15
		server_flight_put24(wire[1:4], 4 + n)
		wire[4], wire[5], wire[6], wire[7] = u8(u16(scheme) >> 8), u8(scheme), u8(n >> 8), u8(n)
		f.stage = .Finished
		return server_flight_bytes(owner, mem.slice_ptr(cast(^u8)(cast(rawptr)&wire), 8 + n))
	case .Finished:
		wire: [MAX_FINISHED_MESSAGE_SIZE]u8
		defer crypto.zero_explicit(&wire, size_of(wire))

		size := server_flight_secret_size(f)
		digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		digest := transcript_hash(&owner._transcript, digest_storage[:])
		finished_header_encode(wire[:], size)
		schedule_finished_mac(
			f.keys.hash,
			f.server_handshake_secret[:size],
			digest,
			wire[4:4 + size],
		)

		f.stage = .Application_Write
		return server_flight_bytes(owner, mem.slice_ptr(cast(^u8)(cast(rawptr)&wire), 4 + size))
	case .Application_Write:
		// Upstream's schedule step to the master secret (zero IKM), then the
		// application traffic secrets over the transcript through server Finished.
		size := server_flight_secret_size(f)
		zeroes: [MAX_TRANSCRIPT_HASH_SIZE]u8
		digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		digest := transcript_hash(&owner._transcript, digest_storage[:])

		update_handshake_keys(&f.keys, zeroes[:size])
		schedule_derive_secret(
			&f.keys,
			"c ap traffic",
			digest,
			f.application.client_traffic_secret[:size],
		)
		schedule_derive_secret(
			&f.keys,
			"s ap traffic",
			digest,
			f.application.server_traffic_secret[:size],
		)
		if owner._resumption != nil {
			copy(owner._resumption.master[:], schedule_secret(&f.keys))
		}

		clear_handshake_keys(&f.keys)
		crypto.zero_explicit(&f.server_handshake_secret, size_of(f.server_handshake_secret))
		f.stage = .Application_Read
		return server_flight_secret(owner, f.application.server_traffic_secret[:size], .Write, true)
	case .Application_Read:
		f.stage = .End
		return server_flight_secret(
			owner,
			f.application.client_traffic_secret[:server_flight_secret_size(f)],
			.Read,
			true,
		)
	case .End:
		// The flight is signed and tickets are bound to the credential, so the
		// lease is no longer needed; holding it until Finished would let clients
		// that never finish exhaust the store.
		if owner._flight.certificate != nil {
			_ = certificate_release(owner._flight.certificate, &owner._flight.lease)
			owner._flight.certificate = nil
		}

		crypto.zero_explicit(&f.application, size_of(f.application))
		f.stage = .None
		owner._phase = .Await_Client_Finished
		return nil
	}

	unreachable()
}

// Keep the X25519 wrapper used by deterministic fixtures.
server_flight_hello :: proc(dst: []u8, session: []u8, public, random: [32]u8) -> int {
	pub := public

	return server_flight_group_hello(dst, session, .X25519, pub[:], random)
}

server_flight_group_hello :: proc(
	dst: []u8,
	session: []u8,
	group: Named_Group,
	public: []u8,
	random: [32]u8,
	cipher: Cipher_Suite = .TLS_AES_128_GCM_SHA256,
) -> int {
	at := 4
	hello_put_u16(dst, &at, 0x0303)
	for b, i in random { dst[at + i] = b }; at += 32
	dst[at] = u8(len(session))
	at += 1
	copy(dst[at:], session)
	at += len(session)
	hello_put_u16(dst, &at, u16(cipher))
	dst[at] = 0
	at += 1
	hello_put_u16(dst, &at, u16(14 + len(public)))
	hello_put_u16(dst, &at, 43)
	hello_put_u16(dst, &at, 2)
	hello_put_u16(dst, &at, 0x0304)
	hello_put_u16(dst, &at, 51)
	hello_put_u16(dst, &at, u16(4 + len(public)))
	hello_put_u16(dst, &at, u16(group))
	hello_put_u16(dst, &at, u16(len(public)))
	copy(dst[at:], public)
	at += len(public)
	dst[0] = 2
	server_flight_put24(dst[1:4], at - 4)
	return at
}

server_flight_curve :: proc(group: Named_Group) -> ecdh.Curve {
	#partial switch group {
	case .X448:
		return .X448
	case .Secp256r1:
		return .SECP256R1
	case .Secp384r1:
		return .SECP384R1
	}

	// X25519, and the classical half of X25519MLKEM768.
	return .X25519
}

// The group of a curve of Server_Handshake_Config.curve_preferences.
server_curve_group :: proc(curve: ecdh.Curve) -> Named_Group {
	switch curve {
	case .Invalid:
	case .SECP256R1:
		return .Secp256r1
	case .SECP384R1:
		return .Secp384r1
	case .X25519:
		return .X25519
	case .X448:
		return .X448
	}

	return .Unallocated_RESERVED
}

// Private deterministic seam; production uses OS-generated keys through the
// pointer API, never a by-value ECDH union or a persistent per-owner key.
server_flight_prepare_hello :: proc(
	owner: ^Server_Handshake,
	private_key,
	random: [32]u8,
) -> Error {
	private: ecdh.Private_Key
	defer ecdh.private_key_clear(&private)

	key := private_key
	defer crypto.zero_explicit(&key, size_of(key))

	if !ecdh.private_key_set_bytes(&private, server_flight_curve(owner._selection.group), key[:]) {
		return .Malformed_Message
	}

	return server_flight_prepare_ecdh(owner, &private, random)
}

// The server's half of the key exchange for the selected group: its share
// into share_dst and the shared secret into secret_dst. X25519MLKEM768
// encapsulates to the client's ML-KEM key and adds X25519 with private
// (RFC 8446 section 4.2.8; the hybrid concatenates KEM then ECDH).
server_flight_key_exchange :: proc(
	group: Named_Group,
	private: ^ecdh.Private_Key,
	peer_share: []u8,
	share_dst, secret_dst: []u8,
) -> (
	share: []u8,
	secret: []u8,
	ok: bool,
) {
	share = share_dst[:named_group_share_size(group, true)]
	curve := server_flight_curve(group)
	classical_peer, classical_share := peer_share, share
	classical_secret := secret_dst[:ecdh.SHARED_SECRET_SIZES[curve]]
	secret = classical_secret

	if group == .X25519MLKEM768 {
		kem_key_size := mlkem.ENCAPSULATION_KEY_SIZES[.ML_KEM_768]
		kem_ciphertext_size := mlkem.CIPHERTEXT_SIZES[.ML_KEM_768]
		secret = secret_dst[:mlkem.SHARED_SECRET_SIZE + len(classical_secret)]
		classical_secret = secret[mlkem.SHARED_SECRET_SIZE:]
		classical_peer = peer_share[kem_key_size:]
		classical_share = share[kem_ciphertext_size:]

		if !mlkem.encaps(
			.ML_KEM_768,
			peer_share[:kem_key_size],
			secret[:mlkem.SHARED_SECRET_SIZE],
			share[:kem_ciphertext_size],
		) {
			return nil, nil, false
		}
	}

	peer: ecdh.Public_Key
	defer ecdh.public_key_clear(&peer)

	if !ecdh.public_key_set_bytes(&peer, curve, classical_peer) { return nil, nil, false }
	if !ecdh.ecdh(private, &peer, classical_secret) { return nil, nil, false }

	ecdh.private_key_public_bytes(private, classical_share)
	return share, secret, true
}

// Emits ServerHello for the selected suite and group, then runs upstream's
// schedule to the handshake traffic secrets over the transcript through it.
server_flight_prepare_ecdh :: proc(
	owner: ^Server_Handshake,
	private: ^ecdh.Private_Key,
	random: [32]u8,
) -> Error {
	f := &owner._flight
	group, cipher := owner._selection.group, owner._selection.cipher
	algorithm := CIPHER_SUITE_HASH[cipher]
	size := hash.DIGEST_SIZES[algorithm]

	shared_storage: [mlkem.SHARED_SECRET_SIZE + 56]u8
	defer crypto.zero_explicit(&shared_storage, size_of(shared_storage))

	share_storage: [MAX_KEY_SHARE_SIZE]u8
	share, shared, agreed := server_flight_key_exchange(
		group,
		private,
		owner._selection.peer_key_share,
		share_storage[:],
		shared_storage[:],
	)
	if !agreed {
		return .Malformed_Message
	}

	// Header, version, random, session, suite, compression, extension length,
	// supported_versions, key_share and the optional pre_shared_key.
	wire: [44 + 32 + 6 + 8 + MAX_KEY_SHARE_SIZE + 6]u8
	n := server_flight_group_hello(wire[:], owner._hello.session_id, group, share, random, cipher)

	if owner._resumed {
		at := n
		hello_put_u16(wire[:], &at, 41)
		hello_put_u16(wire[:], &at, 2)
		hello_put_u16(wire[:], &at, owner._resumption.selected_index)
		ext_at := 42 + len(owner._hello.session_id)
		retry_put_u16(wire[:], ext_at, u16(at - ext_at - 2))
		n = at
		server_flight_put24(wire[1:4], n - 4)
	}

	staged := owner._transcript
	transcript_update(&staged, wire[:n])
	digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
	digest := transcript_hash(&staged, digest_storage[:])

	psk: []u8
	if owner._resumed {
		psk = owner._resumption.claims.psk[:]
	}

	schedule_init(&f.keys, algorithm, psk)
	update_handshake_keys(&f.keys, shared)
	schedule_derive_secret(&f.keys, "c hs traffic", digest, f.client_handshake_secret[:size])
	schedule_derive_secret(&f.keys, "s hs traffic", digest, f.server_handshake_secret[:size])
	f.cipher = cipher

	// Publishing copies the bytes into the owner before this frame returns.
	if e := server_flight_bytes(owner, mem.slice_ptr(cast(^u8)(cast(rawptr)&wire), n), true);
	   e != nil {
		return e
	}

	server_handshake_release_input(owner)
	f.stage = .Handshake_Write
	return nil
}

// Reuse the now unborrowed output grant for at most 36 input bytes. No new
// allocation or persistent owner storage is needed after draining the flight.
server_handshake_finished_feed :: proc(
	owner: ^Server_Handshake,
	level: Server_Handshake_Level,
	input: []u8,
) -> (
	consumed: int,
	status: Server_Handshake_Status,
	error: Error,
) {
	if level != .Handshake {
		server_handshake_fail(owner, .Wrong_Level)
		return 0, .Terminal, .Wrong_Level
	}

	algorithm := CIPHER_SUITE_HASH[owner._flight.cipher]
	digest_size := hash.DIGEST_SIZES[algorithm]
	finished_size := 4 + digest_size

	if len(owner._output) < finished_size {
		server_handshake_fail(owner, .Invalid_State)
		return 0, .Terminal, .Invalid_State
	}

	for owner._received < 4 && consumed < len(input) {
		owner._header[owner._received] = input[consumed]
		owner._received += 1
		consumed += 1
		if owner._header[0] != u8(Handshake_Type.Finished) {
			server_handshake_fail(owner, .Malformed_Message)
			return consumed, .Terminal, .Malformed_Message
		}
	}

	if owner._received < 4 {
		return consumed, .Need_Input, nil
	}

	if owner._header[1] != 0 || owner._header[2] != 0 || int(owner._header[3]) != digest_size {
		server_handshake_fail(owner, .Malformed_Message)
		return consumed, .Terminal, .Malformed_Message
	}

	copy(owner._output[:4], owner._header[:])
	n := min(len(input) - consumed, finished_size - owner._received)
	copy(owner._output[owner._received:finished_size], input[consumed:consumed + n])
	owner._received += n
	consumed += n
	if owner._received < finished_size {
		return consumed, .Need_Input, nil
	}

	if !server_finished_matches(owner, owner._output[4:finished_size]) {
		server_handshake_fail(owner, .Finished_Failed)
		return consumed, .Terminal, .Finished_Failed
	}

	// The binding supplies a single encryption level per call. A coalesced
	// suffix is still old-level data, never application data to silently drop.
	if consumed != len(input) {
		server_handshake_fail(owner, .Malformed_Message)
		return consumed, .Terminal, .Malformed_Message
	}

	if owner._resumed {
		owner._peer_identity = {
			authenticated      = owner._resumption.claims.authenticated,
			certificate_sha256 = owner._resumption.claims.peer,
		}

		owner._peer_expires = owner._resumption.claims.peer_expires
	}

	ticket := server_resumption_issue(owner, owner._output[:finished_size])
	// Final authenticated transcript has been consumed by ticket derivation. Wipe handshake
	// transients before Complete; keep selected parameters until its acceptance.
	server_handshake_cleanup(owner, true)
	if !server_handshake_id(owner) {
		server_handshake_fail(owner, .Event_Identity_Exhausted)
		return consumed, .Terminal, .Event_Identity_Exhausted
	}

	owner._phase = .Complete
	owner._event = {
		id   = owner._next_id,
		kind = .Complete,
	}

	if ticket {
		owner._event = {
			id    = owner._next_id,
			kind  = .Handshake_Bytes,
			level = .Application,
			bytes = owner._resumption.wire[:owner._resumption.wire_size],
		}
	}

	return consumed, .Need_Event_Drain, nil
}

// Constant-time check of the client's verify_data against the MAC of the
// client handshake traffic secret over the transcript through server Finished
// and any client authentication flight.
server_finished_matches :: proc(owner: ^Server_Handshake, verify_data: []u8) -> bool {
	algorithm := CIPHER_SUITE_HASH[owner._flight.cipher]
	digest_size := hash.DIGEST_SIZES[algorithm]

	digest_storage, expected_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
	defer crypto.zero_explicit(&expected_storage, size_of(expected_storage))

	digest := transcript_hash(&owner._transcript, digest_storage[:])
	expected := expected_storage[:digest_size]
	schedule_finished_mac(
		algorithm,
		owner._flight.client_handshake_secret[:digest_size],
		digest,
		expected,
	)
	return crypto.compare_constant_time(verify_data, expected) == 1
}

Server_Client_Auth_Stage :: enum {
	Certificate,
	Verify,
	Finished,
}

Server_Client_Auth :: struct {
	stage:       Server_Client_Auth_Stage,
	certificate: []u8,
	certs:       Server_Certificates,
}

server_handshake_peer_identity :: proc(owner: ^Server_Handshake) -> Peer_Identity {
	if !server_handshake_valid(owner) || owner._phase != .Complete {
		return {}
	}

	return owner._peer_identity
}

server_client_auth_clear :: proc(owner: ^Server_Handshake) {
	if owner._client_auth == nil {
		return
	}

	state := owner._client_auth
	server_certificates_destroy(&state.certs, owner._allocator)
	if raw_data(state.certificate) != nil {
		owner._stats.live_bytes -= len(state.certificate)
		server_handshake_wipe_free(owner, state.certificate)
	}

	owner._stats.live_bytes -= size_of(Server_Client_Auth)
	server_handshake_wipe_free(
		owner,
		mem.byte_slice(state, size_of(Server_Client_Auth)),
		align_of(Server_Client_Auth),
	)
	owner._client_auth = nil
}

server_client_auth_verify_chain :: proc(owner: ^Server_Handshake, message: []u8) -> Error {
	auth := owner._client_auth
	certs, e := engine_server_certificates_parse(message, owner._allocator)

	if e != nil {
		return e
	}

	auth.certs = certs
	leaf := &auth.certs.chain[0]
	owner._peer_expires = time.to_unix_seconds(leaf.not_after)
	if leaf.has_key_usage && .Digital_Signature not_in leaf.key_usage {
		return Authentication_Error.Invalid_Certificate_Usage
	}

	inter: [MAX_SERVER_CERTIFICATES - 1]^x509.Certificate
	for i in 1 ..< certs.count { inter[i - 1] = &auth.certs.chain[i] }
	now := owner._config.client_auth.current_time

	if now == (time.Time{}) {
		now = time.now()
	}

	for i in 1 ..< auth.certs.count {
		owner._peer_expires = min(
			owner._peer_expires,
			time.to_unix_seconds(auth.certs.chain[i].not_after),
		)
	}

	chain, ce := x509.verify_chain(
		leaf,
		{
			roots = owner._config.client_auth.client_cas,
			intermediates = inter[:certs.count - 1],
			current_time = now,
			required_eku = x509.EKU_Bit.Client_Auth,
		},
		owner._allocator,
	)
	if ce != .None {
		return ce
	}

	delete(chain, owner._allocator)
	return nil
}

// The schemes a client's CertificateVerify may use: every TLS 1.3 scheme
// authentication_signature_check verifies (RSASSA-PKCS1-v1_5 is for
// certificates only, RFC 8446 section 4.4.3). The certificates of its chain
// may also be signed with PKCS#1 v1.5, which signature_algorithms_cert adds
// (section 4.2.3), as Go's server lists them.
@(rodata)
SERVER_CLIENT_VERIFY_SCHEMES := []Signature_Scheme {
	.Ecdsa_Secp256r1_Sha256,
	.Ecdsa_Secp384r1_Sha384,
	.Rsa_Pss_Rsae_Sha256,
	.Rsa_Pss_Rsae_Sha384,
	.Rsa_Pss_Rsae_Sha512,
	.Ed25519,
}

// CertificateRequest (RFC 8446 section 4.3.2): an empty context,
// signature_algorithms with SERVER_CLIENT_VERIFY_SCHEMES and
// signature_algorithms_cert with those and rsa_pkcs1_sha256/384/512. A
// client whose key signs with any of them can answer; with only the first
// three, one with a P-384 or a PSS-SHA384 key had nothing to send.
SERVER_CERTIFICATE_REQUEST :: [?]u8 {
	13, 0, 0, 45, // CertificateRequest, 45 bytes.
	0, // certificate_request_context
	0, 42, // extensions
	0, 13, 0, 14, 0, 12, 4, 3, 5, 3, 8, 4, 8, 5, 8, 6, 8, 7,
	0, 50, 0, 20, 0, 18, 4, 3, 5, 3, 8, 4, 8, 5, 8, 6, 8, 7, 4, 1, 5, 1, 6, 1,
}

server_client_auth_verify_signature :: proc(owner: ^Server_Handshake, message: []u8) -> Error {
	if len(message) < 8 || message[0] != 15 || handshake_body_size(message) + 4 != len(message) {
		return Authentication_Error.Certificate_Verify_Length_Mismatch
	}

	n := int(authentication_u16(message, 6))

	if n == 0 || n != len(message) - 8 {
		return Authentication_Error.Certificate_Verify_Length_Mismatch
	}

	scheme := Signature_Scheme(authentication_u16(message, 4))

	if !signature_scheme_offered(SERVER_CLIENT_VERIFY_SCHEMES, scheme) {
		// Not one the CertificateRequest listed.
		return Authentication_Error.Unsupported_Signature_Scheme
	}

	digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
	signed_storage: [MAX_CERTIFICATE_VERIFY_INPUT_SIZE]u8
	signed := certificate_verify_content(
		signed_storage[:],
		transcript_hash(&owner._transcript, digest_storage[:]),
		false,
	)
	valid, e := authentication_signature_check(
		&owner._client_auth.certs.chain[0],
		scheme,
		signed,
		message[8:],
	)

	if e != nil {
		return e
	}

	if !valid {
		return Authentication_Error.Invalid_Signature
	}

	return nil
}

server_client_auth_feed :: proc(
	owner: ^Server_Handshake,
	level: Server_Handshake_Level,
	input: []u8,
) -> (
	consumed: int,
	status: Server_Handshake_Status,
	error: Error,
) {
	if level != .Handshake {
		server_handshake_fail(owner, .Wrong_Level)
		return 0, .Terminal, .Wrong_Level
	}

	if owner._client_auth == nil {
		grant, ok := server_handshake_allocate(
			owner,
			size_of(Server_Client_Auth),
			align_of(Server_Client_Auth),
		)

		if !ok {
			server_handshake_fail(owner, .Allocation_Refused)
			return 0, .Terminal, .Allocation_Refused
		}

		owner._client_auth = cast(^Server_Client_Auth)raw_data(grant)
	}

	auth := owner._client_auth

	for {
		if auth.stage == .Finished {
			n, s, e := server_handshake_finished_feed(owner, level, input[consumed:])

			return consumed + n, s, e
		}

		expected := u8(11) if auth.stage == .Certificate else u8(15)

		for owner._received < 4 && consumed < len(input) {
			owner._header[owner._received] = input[consumed]
			owner._received += 1
			consumed += 1
			if owner._header[0] != expected {
				server_handshake_fail(owner, Authentication_Error.Unexpected_Handshake_Type)
				return consumed, .Terminal, Authentication_Error.Unexpected_Handshake_Type
			}
		}

		if owner._received < 4 {
			return consumed, .Need_Input, nil
		}

		if owner._message_size == 0 {
			size := 4 + authentication_u24(owner._header[:], 1)
			cap :=
				MAX_CERTIFICATE_MESSAGE_SIZE if auth.stage == .Certificate else
				SERVER_HANDSHAKE_OUTPUT_CAP

			if size < 8 {
				// A Certificate or CertificateVerify body under four bytes is
				// the peer's malformed message (decode_error), not a limit of
				// this server's.
				server_handshake_fail(owner, .Malformed_Message)
				return consumed, .Terminal, .Malformed_Message
			}

			if size > cap {
				server_handshake_fail(owner, .Limit_Exceeded)
				return consumed, .Terminal, .Limit_Exceeded
			}

			if auth.stage == .Certificate {
				grant, ok := server_handshake_allocate(owner, size)

				if !ok {
					server_handshake_fail(owner, .Allocation_Refused)
					return consumed, .Terminal, .Allocation_Refused
				}

				auth.certificate = grant
			}

			owner._message_size = size
			target := auth.certificate if auth.stage == .Certificate else owner._output
			copy(target[:4], owner._header[:])
		}

		target := auth.certificate if auth.stage == .Certificate else owner._output
		n := min(len(input) - consumed, owner._message_size - owner._received)
		copy(target[owner._received:], input[consumed:consumed + n])
		owner._received += n
		consumed += n
		if owner._received < owner._message_size {
			return consumed, .Need_Input, nil
		}

		message := target[:owner._message_size]

		if auth.stage == .Certificate {
			empty := len(message) == 8 && message[4] == 0 && authentication_u24(message, 5) == 0

			if empty {
				if owner._config.client_auth.client_auth == .Require_And_Verify_Client_Cert {
					// certificate_required (RFC 8446 section 4.4.2.4), as Go's
					// crypto/tls answers it.
					server_handshake_fail(owner, Authentication_Error.Empty_Certificate_List)
					return consumed, .Terminal, Authentication_Error.Empty_Certificate_List
				}

				auth.stage = .Finished
			} else {
				if ce := server_client_auth_verify_chain(owner, message); ce != nil {
					server_handshake_fail(owner, ce)
					return consumed, .Terminal, ce
				}

				auth.stage = .Verify
			}

		} else {
			if se := server_client_auth_verify_signature(owner, message); se != nil {
				server_handshake_fail(owner, se)
				return consumed, .Terminal, se
			}

			digest: sha2.Context_256
			sha2.init_256(&digest)
			sha2.update(&digest, auth.certs.chain[0].raw)
			sha2.final(&digest, owner._peer_identity.certificate_sha256[:])
			owner._peer_identity.authenticated = true
			auth.stage = .Finished
		}

		transcript_update(&owner._transcript, message)
		owner._header = {}
		owner._received = 0
		owner._message_size = 0
		if consumed == len(input) {
			return consumed, .Need_Input, nil
		}
	}
}

Server_Resumption :: struct {
	claims:                           Server_Ticket_Claims,
	master:                           [32]u8,
	selected:                         bool,
	selected_index:                   u16,
	wire:                             [512]u8,
	wire_size:                        int,
	early_accepted, early_event_sent: bool,
	early_secret:                     [32]u8,
	// The handshake's clock (start_flight's now): tickets are opened and
	// issued at the one time the caller gave, never at another clock's.
	now:                              time.Time,
}

server_handshake_resumed :: proc(owner: ^Server_Handshake) -> bool {
	return server_handshake_valid(owner) && owner._phase == .Complete && owner._resumed
}

server_resumption_clear :: proc(owner: ^Server_Handshake) {
	if owner._resumption == nil {
		return
	}

	owner._stats.live_bytes -= size_of(Server_Resumption)
	server_handshake_wipe_free(
		owner,
		mem.byte_slice(owner._resumption, size_of(Server_Resumption)),
		align_of(Server_Resumption),
	); owner._resumption = nil
}

server_resumption_policy :: proc(owner: ^Server_Handshake) -> (out: [32]u8) {
	h: sha2.Context_256
	sha2.init_256(&h)
	policy := owner._config.client_auth
	mode: u8
	if policy != nil {
		mode = u8(policy.client_auth)
	}

	sha2.update(&h, mem.byte_slice(&mode, 1))
	if policy != nil && policy.client_auth != .No_Client_Cert {
		for root in policy.client_cas { sha2.update(&h, root.raw) }
	}

	sha2.final(&h, out[:])
	return
}

server_resumption_prepare :: proc(owner: ^Server_Handshake, now: time.Time) -> Error {
	config := owner._config.tickets

	if config == nil {
		return nil
	}

	// Tickets carry SHA-256 PSKs: no resumption state for another hash.
	if CIPHER_SUITE_HASH[owner._selection.cipher] != .SHA256 {
		return nil
	}

	// RFC 8446 section 4.2.9: a ticket is usable only in a mode the client
	// advertised, and this server's tickets resume with psk_dhe_ke alone. A
	// client that listed no psk_key_exchange_modes, or psk_ke only, gets no
	// NewSessionTicket (the section's SHOULD NOT), as Go's server sends none.
	if !server_psk_dhe_offered(owner._hello.psk_modes) {
		return nil
	}

	grant, ok := server_handshake_allocate(
		owner,
		size_of(Server_Resumption),
		align_of(Server_Resumption),
	)

	if !ok {
		return .Allocation_Refused
	}

	state := cast(^Server_Resumption)raw_data(grant)
	owner._resumption = state
	state.now = now
	state.claims.sni = ticket_hash(owner._hello.server_name)
	state.claims.alpn = ticket_hash(owner._parameters.value.alpn)
	state.claims.policy = server_resumption_policy(owner)
	state.claims.policy_epoch = config.policy_epoch
	// The selection is released with the ClientHello: the claim keeps it.
	state.claims.cipher = u16(owner._selection.cipher)
	credential, be := certificate_borrow(owner._flight.certificate, owner._flight.lease)

	if be != nil {
		return be
	}

	fingerprint, fe := credential_fingerprint(credential)

	if fe != nil {
		return fe
	}

	state.claims.credential = fingerprint
	generation, ge := certificate_lease_generation(owner._flight.certificate, owner._flight.lease)

	if ge != nil {
		return ge
	}

	state.claims.generation = generation
	if !owner._hello.has_psk {
		return nil
	}

	identities := owner._hello.psk_identities
	binders := owner._hello.psk_binders
	// The codec validated both vectors. Hash the exact CH through identities,
	// omitting the binder vector's length and contents (RFC8446 section4.2.11.2).
	truncated := owner._hello.wire[:len(owner._hello.wire) - 2 - len(binders)]
	transcript := owner._binder_transcript
	transcript_update(&transcript, truncated)
	hash := transcript_snapshot(&transcript)
	at, binder_at, index := 0, 0, 0

	for at < len(identities) {
		n := int(hello_u16(identities, at))
		at += 2
		ticket := identities[at:at + n]
		at += n
		age :=
			u32(identities[at]) << 24 |
			u32(identities[at + 1]) << 16 |
			u32(identities[at + 2]) << 8 |
			u32(identities[at + 3])
			at += 4
			_ = age
		binder_n := int(binders[binder_at])
		binder_at += 1
		binder := binders[binder_at:binder_at + binder_n]
		binder_at += binder_n
		index += 1
		if len(ticket) != TICKET_WIRE_SIZE || binder_n != 32 {
			continue
		}

		opened: Server_Ticket_Claims
		defer crypto.zero_explicit(&opened, size_of(opened))
		// Decryption uses a fixed-size copy: caller ClientHello remains immutable.
		copy_ticket: [TICKET_WIRE_SIZE]u8
		copy(copy_ticket[:], ticket)
		if !server_ticket_crypt(config, &opened, copy_ticket[:], false, now) {
			continue
		}

		if opened.sni != state.claims.sni { continue }
		if opened.alpn != state.claims.alpn { continue }
		if opened.credential != state.claims.credential { continue }
		if opened.generation != generation { continue }
		if opened.policy != state.claims.policy { continue }
		if opened.policy_epoch != state.claims.policy_epoch { continue }

		if owner._config.client_auth != nil &&
		   owner._config.client_auth.client_auth == .Require_And_Verify_Client_Cert &&
		   !opened.authenticated {
			continue
		}

		key := resumption_binder_key(opened.psk)
		expected := finished_verify_data(key, hash)
		crypto.zero_explicit(&key, size_of(key))
		valid := crypto.compare_constant_time(binder, expected[:]) == 1
		crypto.zero_explicit(&expected, size_of(expected))
		if !valid {
			return .Binder_Failed
		}

		state.claims.psk = opened.psk
		state.claims.authenticated = opened.authenticated
		state.claims.peer = opened.peer
		state.claims.peer_expires = opened.peer_expires
		state.selected = true
		state.selected_index = u16(index - 1)
		owner._resumed = true
		early := config.early_data

		if owner._hello.early_data &&
		   index == 1 &&
		   early != nil &&
		   opened.early_capable &&
		   // RFC 8446 section 4.2.10: the suite of the PSK's connection.
		   opened.cipher == state.claims.cipher &&
		   owner._parameters.value.mode == .QUIC &&
		   !owner._retried {
			sec := time.to_unix_seconds(now)
			actual_age := (sec - opened.issued) * 1000
			reported_age := i64(age - opened.age_add)
			max_age := i64(early.max_age / time.Millisecond)

			if actual_age >= 0 &&
			   actual_age <= max_age &&
			   abs(actual_age - reported_age) <= 10000 &&
			   early.compatible(opened.early_context[:opened.early_context_len], early.profile) &&
			   anti_replay_reserve(
				   early.replay,
				   ticket_hash(ticket),
				   opened.issued + i64(early.max_age / time.Second) + 11,
				   sec,
			   ) ==
				   .None {
				state.early_accepted = true
				early_psk: Session
				early_psk.usable = true
				early_psk.psk = opened.psk
				secret, available := session_early_secret(&early_psk)
				crypto.zero_explicit(&early_psk, size_of(early_psk))
				if available {
					early_hash := quic_hash(owner._hello.wire)
					schedule_expand(
						.SHA256,
						secret[:],
						"c e traffic",
						early_hash[:],
						state.early_secret[:],
					)
				}

				crypto.zero_explicit(&secret, size_of(secret))
			}
		}

		return nil
	}

	return nil
}

// Whether the client's psk_key_exchange_modes lists psk_dhe_ke.
server_psk_dhe_offered :: proc(modes: []u8) -> bool {
	for mode in modes {
		if mode == PSK_DHE_KE {
			return true
		}
	}

	return false
}

server_resumption_issue :: proc(owner: ^Server_Handshake, finished: []u8) -> bool {
	state := owner._resumption

	if state == nil {
		return false
	}

	transcript_update(&owner._transcript, finished)
	hash := transcript_snapshot(&owner._transcript)
	master: [32]u8
	schedule_expand(.SHA256, state.master[:], "res master", hash[:], master[:])
	defer crypto.zero_explicit(&master, size_of(master))
	nonce: [16]u8
	crypto.rand_bytes(nonce[:])
	state.claims.psk = session_psk(master, nonce[:])
	now := state.now
	state.claims.issued = time.to_unix_seconds(now)
	lifetime := u32(owner._config.tickets.lifetime / time.Second)
	state.claims.expires = state.claims.issued + i64(lifetime)
	state.claims.authenticated = owner._peer_identity.authenticated
	state.claims.peer = owner._peer_identity.certificate_sha256
	state.claims.peer_expires = owner._peer_expires
	// age_add is independent fresh entropy; it need not be recovered to reject0RTT.
	add: [4]u8
	crypto.rand_bytes(add[:])
	state.claims.age_add = u32(add[0]) << 24 | u32(add[1]) << 16 | u32(add[2]) << 8 | u32(add[3])
	early := owner._config.tickets.early_data
	state.claims.early_capable = early != nil && owner._parameters.value.mode == .QUIC
	if state.claims.early_capable {
		state.claims.early_context_len = copy(state.claims.early_context[:], early.profile)
	}

	wire := state.wire[:]
	wire[0] = 4
	extra := 8 if state.claims.early_capable else 0
	server_flight_put24(wire[1:4], 4 + 4 + 1 + len(nonce) + 2 + TICKET_WIRE_SIZE + 2 + extra)
	at := 4
	wire[at], wire[at + 1], wire[at + 2], wire[at + 3] =
		u8(lifetime >> 24), u8(lifetime >> 16), u8(lifetime >> 8), u8(lifetime)
		at += 4
	copy(wire[at:], add[:])
	at += 4
	wire[at] = u8(len(nonce))
	at += 1
	copy(wire[at:], nonce[:])
	at += len(nonce)
	wire[at], wire[at + 1] = u8(TICKET_WIRE_SIZE >> 8), u8(TICKET_WIRE_SIZE & 255)
	at += 2
	if !server_ticket_crypt(
		owner._config.tickets,
		&state.claims,
		wire[at:at + TICKET_WIRE_SIZE],
		true,
		now,
	) {
		return false
	}

	at += TICKET_WIRE_SIZE
	wire[at], wire[at + 1] = 0, u8(extra)
	at += 2
	if extra > 0 {
		wire[at], wire[at + 1], wire[at + 2], wire[at + 3] = 0, 42, 0, 4
		at += 4
		for i in 0 ..< 4 { wire[at + i] = 255 }; at += 4
	}

	state.wire_size = at
	crypto.zero_explicit(&state.master, size_of(state.master))
	crypto.zero_explicit(&state.claims.psk, size_of(state.claims.psk))
	return true
}

// Explicitly provisional: proof is the resumed ticket binder, not new Finished.
server_handshake_early_accepted :: proc(owner: ^Server_Handshake) -> bool {
	return server_handshake_valid(owner) &&
		owner._resumption != nil &&
		owner._resumption.early_accepted
}

server_handshake_early_identity :: proc(owner: ^Server_Handshake) -> Peer_Identity {
	if !server_handshake_early_accepted(owner) {
		return {}
	}

	return {
		authenticated = owner._resumption.claims.authenticated,
		certificate_sha256 = owner._resumption.claims.peer,
	}
}

SERVER_TICKET_MAX_LIFETIME :: 7 * 24 * time.Hour

Server_Ticket_Error :: enum {
	None,
	Invalid,
	Closed,
	Clock,
}

Server_Ticket_Key :: struct {
	valid:   bool,
	id:      u64,
	secret:  [32]u8,
	expires: i64,
}

// Stable caller-owned keyring; keep alive through every configured connection. The caller rotates
// it (server_ticket_keys_rotate). Concurrent issue/open/rotation are serialized; no per-ticket
// cache is retained.
Server_Ticket_Keys :: struct {
	_mutex:                sync.Mutex,
	_initialized, _closed: bool,
	_current, _previous:   Server_Ticket_Key,
	_max_age, _last_now:   i64,
}

Server_Ticket_Config :: struct {
	keys:         ^Server_Ticket_Keys,
	lifetime:     time.Duration,
	policy_epoch: u64,
	early_data:   ^Server_Early_Data_Config,
}

engine_server_ticket_keys_init :: proc(
	keys: ^Server_Ticket_Keys,
	max_lifetime: time.Duration = 24 * time.Hour,
) -> Server_Ticket_Error {
	if keys == nil || max_lifetime < time.Second || max_lifetime > SERVER_TICKET_MAX_LIFETIME {
		return .Invalid
	}

	sync.mutex_lock(&keys._mutex)
	defer sync.mutex_unlock(&keys._mutex)
	if keys._initialized {
		return .Invalid
	}

	keys._initialized = true
	keys._max_age = i64(max_lifetime / time.Second)
	keys._current.valid = true
	keys._current.id = 1
	crypto.rand_bytes(keys._current.secret[:])
	// The first ticket or rotation sets the clock: the keys read none of
	// their own, so a caller's fixed current_time is the only time they see.
	keys._last_now = min(i64)
	return .None
}

// Retain at most one previous key for max_lifetime. A second rotation revokes
// older tickets immediately. Secret keys are always freshly generated.
engine_server_ticket_keys_rotate :: proc(
	keys: ^Server_Ticket_Keys,
	now: time.Time,
) -> Server_Ticket_Error {
	if keys == nil {
		return .Invalid
	}

	sync.mutex_lock(&keys._mutex)
	defer sync.mutex_unlock(&keys._mutex)
	if !keys._initialized || keys._closed {
		return .Closed
	}

	sec := time.to_unix_seconds(now)

	if !server_ticket_clock_advance(keys, sec) || keys._current.id == max(u64) {
		return .Clock
	}

	sec = keys._last_now
	crypto.zero_explicit(&keys._previous, size_of(keys._previous))
	keys._previous = keys._current
	keys._previous.expires = sec + keys._max_age
	keys._current = {
		valid = true,
		id    = keys._previous.id + 1,
	}

	crypto.rand_bytes(keys._current.secret[:])
	return .None
}

// How far a time may run behind the latest the keys have seen: two
// handshakes that read the clock in one order and take the lock in the
// other, or a small step of the system clock. Further back is a clock that
// ran backwards, which could reopen expired tickets, and is refused.
SERVER_TICKET_CLOCK_SKEW :: i64(60)

// Called under keys._mutex. Moves the keys' clock to sec unless sec is
// further than the skew behind it; the clock itself never runs backwards.
server_ticket_clock_advance :: proc(keys: ^Server_Ticket_Keys, sec: i64) -> bool {
	if sec > max(i64) - keys._max_age {
		return false
	}

	if keys._last_now != min(i64) && sec < keys._last_now - SERVER_TICKET_CLOCK_SKEW {
		return false
	}

	keys._last_now = max(keys._last_now, sec)
	return true
}

server_ticket_keys_close :: proc(keys: ^Server_Ticket_Keys) {
	if keys == nil {
		return
	}

	sync.mutex_lock(&keys._mutex)
	defer sync.mutex_unlock(&keys._mutex)
	crypto.zero_explicit(&keys._current, size_of(keys._current))
	crypto.zero_explicit(&keys._previous, size_of(keys._previous))
	keys._closed = true
}

server_ticket_config_valid :: proc(config: ^Server_Ticket_Config) -> bool {
	if config == nil {
		return true
	}

	if !server_early_data_config_valid(config.early_data) { return false }
	if config.keys == nil { return false }
	if config.lifetime < time.Second { return false }
	if config.lifetime > SERVER_TICKET_MAX_LIFETIME { return false }

	keys := config.keys
	sync.mutex_lock(&keys._mutex)
	defer sync.mutex_unlock(&keys._mutex)
	return keys._initialized && !keys._closed && i64(config.lifetime / time.Second) <= keys._max_age
}

TICKET_PLAIN_SIZE :: 8 * 5 + 32 * 6 + 1 + 4 + 2 + SERVER_EARLY_CONTEXT_MAX + 1 + 2

TICKET_WIRE_SIZE :: 8 + 12 + TICKET_PLAIN_SIZE + 16

// A ticket of another size (one sealed before the cipher suite was a claim)
// is skipped unopened. The NewSessionTicket fits Server_Resumption.wire.
#assert(4 + 4 + 4 + 1 + 16 + 2 + TICKET_WIRE_SIZE + 2 + 8 <= 512)

Server_Ticket_Claims :: struct {
	issued, expires, peer_expires:            i64,
	generation, policy_epoch:                 u64,
	psk, sni, alpn, credential, policy, peer: [32]u8,
	authenticated:                            bool,
	age_add:                                  u32,
	early_context:                            [SERVER_EARLY_CONTEXT_MAX]u8,
	early_context_len:                        int,
	early_capable:                            bool,
	// The cipher suite of the connection that issued the ticket.
	cipher:                                   u16,
}

ticket_put64 :: proc(out: []u8, n: u64) {for i in 0 ..< 8 { out[i] = u8(n >> u64(56 - 8 * i)) }}

ticket_get64 :: proc(input: []u8) -> (n: u64) {for b in input[:8] { n = (n << 8) | u64(b) }; return}

ticket_hash :: proc(input: []u8) -> (out: [32]u8) {
	h: sha2.Context_256
	sha2.init_256(&h)
	sha2.update(&h, input)
	sha2.final(&h, out[:])
	return
}

server_ticket_crypt :: proc(
	config: ^Server_Ticket_Config,
	claims: ^Server_Ticket_Claims,
	wire: []u8,
	seal: bool,
	now: time.Time,
) -> bool {
	if config == nil || len(wire) != TICKET_WIRE_SIZE {
		return false
	}

	key: Server_Ticket_Key
	defer crypto.zero_explicit(&key, size_of(key))
	keys := config.keys
	sec := time.to_unix_seconds(now)
	sync.mutex_lock(&keys._mutex)
	if !keys._initialized || keys._closed || !server_ticket_clock_advance(keys, sec) {
		sync.mutex_unlock(&keys._mutex)
		return false
	}

	if seal {
		key = keys._current
	} else {
		id := ticket_get64(wire)

		if keys._current.valid && keys._current.id == id {
			key = keys._current
		}

		if keys._previous.valid && keys._previous.id == id && sec < keys._previous.expires {
			key = keys._previous
		}
	}

	sync.mutex_unlock(&keys._mutex)
	if !key.valid {
		return false
	}

	plain: [TICKET_PLAIN_SIZE]u8
	defer crypto.zero_explicit(&plain, size_of(plain))
	cipher: aes.Context_GCM
	defer crypto.zero_explicit(&cipher, size_of(cipher))
	aes.init_gcm(&cipher, key.secret[:])
	if seal {
		ticket_put64(wire, key.id)
		crypto.rand_bytes(wire[8:20])
		ticket_put64(plain[:], u64(claims.issued))
		ticket_put64(plain[8:], u64(claims.expires))
		ticket_put64(plain[16:], u64(claims.peer_expires))
		ticket_put64(plain[24:], claims.generation)
		ticket_put64(plain[32:], claims.policy_epoch)
		at := 40

		for bytes in (
			[]^[32]u8{
				&claims.psk,
				&claims.sni,
				&claims.alpn,
				&claims.credential,
				&claims.policy,
				&claims.peer,
			}

		) {
			copy(plain[at:], bytes[:])
			at += 32
		}

		plain[at] = 1 if claims.authenticated else 0
		at += 1
		plain[at], plain[at + 1], plain[at + 2], plain[at + 3] =
			u8(
				claims.age_add >> 24,
			), u8(claims.age_add >> 16), u8(claims.age_add >> 8), u8(claims.age_add)
			at += 4
		plain[at], plain[at + 1] = u8(
			claims.early_context_len >> 8,
		), u8(claims.early_context_len & 255)
		at += 2
		copy(plain[at:], claims.early_context[:])
		at += SERVER_EARLY_CONTEXT_MAX
		plain[at] = 1 if claims.early_capable else 0
		at += 1
		plain[at], plain[at + 1] = u8(claims.cipher >> 8), u8(claims.cipher)
		aes.seal_gcm(
			&cipher,
			wire[20:20 + TICKET_PLAIN_SIZE],
			wire[20 + TICKET_PLAIN_SIZE:],
			wire[8:20],
			wire[:20],
			plain[:],
		); return true
	}

	if !aes.open_gcm(
		&cipher,
		plain[:],
		wire[8:20],
		wire[:20],
		wire[20:20 + TICKET_PLAIN_SIZE],
		wire[20 + TICKET_PLAIN_SIZE:],
	) {
		return false
	}

	claims.issued = i64(ticket_get64(plain[:]))
	claims.expires = i64(ticket_get64(plain[8:]))
	claims.peer_expires = i64(ticket_get64(plain[16:]))
	claims.generation = ticket_get64(plain[24:])
	claims.policy_epoch = ticket_get64(plain[32:])
	at := 40

	for dst in (
		[]^[32]u8{
			&claims.psk,
			&claims.sni,
			&claims.alpn,
			&claims.credential,
			&claims.policy,
			&claims.peer,
		}

	) {
		copy(dst[:], plain[at:at + 32])
		at += 32
	}

	claims.authenticated = plain[at] == 1
	at += 1
	claims.age_add =
		u32(plain[at]) << 24 |
		u32(plain[at + 1]) << 16 |
		u32(plain[at + 2]) << 8 |
		u32(plain[at + 3])
	at += 4
	claims.early_context_len = int(plain[at]) << 8 | int(plain[at + 1])
	at += 2
	if claims.early_context_len > SERVER_EARLY_CONTEXT_MAX {
		return false
	}

	copy(claims.early_context[:], plain[at:at + SERVER_EARLY_CONTEXT_MAX])
	at += SERVER_EARLY_CONTEXT_MAX
	claims.early_capable = plain[at] == 1
	at += 1
	claims.cipher = u16(plain[at]) << 8 | u16(plain[at + 1])
	// A ticket issued by a handshake whose clock read up to the skew later.
	return claims.issued <= sec + SERVER_TICKET_CLOCK_SKEW &&
		sec < claims.expires &&
		claims.expires - claims.issued <= keys._max_age &&
		(!claims.authenticated || sec < claims.peer_expires)
}
