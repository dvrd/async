package tls

import "core:bytes"
import "core:crypto"
import "core:crypto/ecdh"
import "core:crypto/hash"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:io"
import "core:mem"
import "core:time"

/*
What a QUIC transport needs of TLS, behind the package's `Error`: the packet
keys of each level, and the pieces of the handshake that QUIC carries in its own
CRYPTO frames in place of records.
*/

// quic_handshake_secrets derives the Handshake packet keys from the hellos.
@(require_results)
quic_handshake_secrets :: proc(
	shared_secret: [32]u8,
	client_hello,
	server_hello,
	local_parameters: []u8,
	session: ^Session = nil,
	early_allowed: bool = false,
	retry: Quic_Hello_Retry = {},
) -> (Quic_Handshake_Keys, Error) {
	r0, failure := engine_quic_handshake_secrets(
		shared_secret,
		client_hello,
		server_hello,
		local_parameters,
		session,
		early_allowed,
		retry,
	)

	return r0, quic_secret_error(failure)
}

// quic_application_secrets authenticates the server's flight and derives the
// 1-RTT packet keys, for a full handshake without a HelloRetryRequest: the
// flight must be EncryptedExtensions, Certificate, CertificateVerify and
// Finished, and the transcript starts at client_hello. A handshake that went
// through a retry (quic_hello_retry), that resumed a session or whose server
// sent a CertificateRequest takes quic_application_secrets_mutual, which
// accepts retry_transcript, session and certificates; this variant has no
// way to pass them and fails such a flight (decrypt_error for a retried
// one, whose transcript it cannot know).
@(require_results)
quic_application_secrets :: proc(
	handshake_secret: [32]u8,
	client_hello,
	server_hello,
	handshake_messages: []u8,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	local_parameters,
	peer_parameters: []u8,
) -> (Quic_Application_Keys, [FINISHED_MESSAGE_SIZE]u8, Error) {
	r0, r1, failure := engine_quic_application_secrets(
		handshake_secret,
		client_hello,
		server_hello,
		handshake_messages,
		server_name,
		roots,
		now,
		local_parameters,
		peer_parameters,
	)

	return r0, r1, quic_secret_error(failure)
}

// quic_application_secrets_mutual is `quic_application_secrets` for a server that asks for a client
// certificate.
@(require_results)
quic_application_secrets_mutual :: proc(
	handshake_secret: [32]u8,
	client_hello,
	server_hello,
	handshake_messages: []u8,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	local_parameters,
	peer_parameters: []u8,
	certificates: []^Certificate,
	allocator: mem.Allocator,
	get_client_certificate: Get_Client_Certificate = nil,
	get_client_certificate_user: rawptr = nil,
	session: ^Session = nil,
	early_allowed: bool = false,
	retry_transcript: []u8 = nil,
) -> (Quic_Application_Keys, []u8, Error) {
	r0, r1, failure := engine_quic_application_secrets_mutual(
		handshake_secret,
		client_hello,
		server_hello,
		handshake_messages,
		server_name,
		roots,
		now,
		local_parameters,
		peer_parameters,
		certificates,
		allocator,
		get_client_certificate,
		get_client_certificate_user,
		session,
		early_allowed,
		retry_transcript,
	)

	return r0, r1, quic_secret_error(failure)
}

// quic_early_packet_keys derives the 0-RTT packet keys of a resumed session.
@(require_results)
quic_early_packet_keys :: proc(
	early_secret: [32]u8,
	policy: ^Early_Data_Policy = nil,
	client_hello: []u8 = nil,
) -> (Quic_Direction_Keys, Error) {
	r0, failure := engine_quic_early_packet_keys(early_secret, policy, client_hello)

	return r0, quic_secret_error(failure)
}

// quic_packet_keys_derive derives the packet keys of one direction from its traffic secret.
@(require_results)
quic_packet_keys_derive :: proc(
	traffic_secret: [32]u8,
	level: Quic_Secret_Level,
) -> (Quic_Direction_Keys, Error) {
	r0, failure := engine_quic_packet_keys_derive(traffic_secret, level)

	return r0, quic_secret_error(failure)
}

// quic_client_hello_offer adds a session's resumption offer to a ClientHello.
@(require_results)
quic_client_hello_offer :: proc(
	dst: []u8,
	hello_len: int,
	session: ^Session,
	scope: Quic_Session_Scope,
	now: time.Time,
	early: bool = false,
) -> (int, Error) {
	r0, failure := engine_quic_client_hello_offer(dst, hello_len, session, scope, now, early)

	return r0, quic_secret_error(failure)
}

// What a HelloRetryRequest changed in a QUIC client's handshake, for the key
// derivation after it (RFC 8446 sections 4.1.4 and 4.4.1).
Quic_Hello_Retry :: struct {
	// The transcript before the second ClientHello: message_hash of the
	// first, then the HelloRetryRequest, as quic_client_hello_retry wrote it.
	transcript:    []u8,
	// The key agreement's secret over the group the retry asked for. It
	// replaces shared_secret, which holds only 32 bytes (P-384's is 48).
	shared_secret: []u8,
}

// quic_hello_retry tells a HelloRetryRequest from a ServerHello in the first
// message of the server's Initial flight and checks it against first, the
// client's first ClientHello: the suite must be one first offered, and the
// group it asks a share for one first listed without a share. curve is that
// group's, or Invalid for a retry that carries only a cookie.
@(require_results)
quic_hello_retry :: proc(first, message: []u8) -> (retry: bool, curve: ecdh.Curve, err: Error) {
	r0, group, failure := engine_quic_hello_retry(first, message)

	if failure != nil || group == .Unallocated_RESERVED {
		return r0, .Invalid, quic_server_hello_error(failure)
	}

	return r0, server_flight_curve(group), nil
}

// quic_client_hello_retry writes the second ClientHello of a QUIC client to
// dst: first with share, the client's new share of the group the retry asked
// for, as its only key share, the retry's cookie, no early_data, and for a
// resumption offer a fresh ticket age and binder (RFC 8446 section 4.1.2). It
// writes the transcript before that ClientHello to transcript: at least
// MAX_MESSAGE_HASH_SIZE bytes more than the retry. share is nil when the
// retry asks for no group.
@(require_results)
quic_client_hello_retry :: proc(
	dst, transcript, first, retry, share: []u8,
	session: ^Session = nil,
	now: time.Time = {},
) -> (hello_size, transcript_size: int, err: Error) {
	r0, r1, failure := engine_quic_client_hello_retry(
		dst,
		transcript,
		first,
		retry,
		share,
		session,
		now,
	)

	return r0, r1, quic_server_hello_error(failure)
}

// quic_session_remember stores a NewSessionTicket for a later resumption.
@(require_results)
quic_session_remember :: proc(
	session: ^Session,
	master: [32]u8,
	message: []u8,
	scope: Quic_Session_Scope,
	now: time.Time,
) -> Error {
	return quic_secret_error(engine_quic_session_remember(session, master, message, scope, now))
}

// hkdf_expand_label is HKDF-Expand-Label of RFC 8446, section 7.1.
@(require_results)
hkdf_expand_label :: proc(
	secret: []u8,
	label: string,
	label_context: []u8,
	dst: []u8,
	algorithm: hash.Algorithm = .SHA256,
) -> Error {
	return key_schedule_error(
		engine_hkdf_expand_label(secret, label, label_context, dst, algorithm),
	)
}

// finished_verify checks a Finished message against the transcript.
@(require_results)
finished_verify :: proc(message: []u8, traffic_secret: [32]u8, transcript_hash: [32]u8) -> Error {
	return finished_error(engine_finished_verify(message, traffic_secret, transcript_hash))
}

// server_hello_decode parses a ServerHello. After a HelloRetryRequest,
// retry_transcript is the transcript quic_client_hello_retry wrote: the hello
// must then select the group the retry asked for.
@(require_results)
server_hello_decode :: proc(
	wire: []u8,
	allow_psk: bool = false,
	retry_transcript: []u8 = nil,
) -> (Server_Hello, Error) {
	r0, failure := quic_server_hello_decode(wire, allow_psk, retry_transcript)

	return r0, quic_server_hello_error(failure)
}

// client_hello_encode writes a ClientHello into `dst`.
@(require_results)
client_hello_encode :: proc(dst: []u8, hello: Client_Hello) -> (int, Error) {
	r0, failure := engine_client_hello_encode(dst, hello)

	return r0, client_hello_encode_error(failure)
}

// client_hello_prepare builds the ClientHello of `conn` without sending it.
@(require_results)
client_hello_prepare :: proc(conn: ^Conn) -> Error {
	return client_hello_send_error(engine_client_hello_prepare(conn))
}

// server_certificates_parse parses a Certificate message.
@(require_results)
server_certificates_parse :: proc(
	message: []u8,
	allocator := context.allocator,
) -> (Server_Certificates, Error) {
	r0, failure := engine_server_certificates_parse(message, allocator)

	return r0, authentication_error(failure)
}

// verify_server_certificates verifies a parsed chain for `server_name` against `roots`.
@(require_results)
verify_server_certificates :: proc(
	certs: ^Server_Certificates,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	allocator := context.allocator,
) -> Error {
	return authentication_error(
		engine_verify_server_certificates(certs, server_name, roots, now, allocator),
	)
}

// verify_server_certificate_signature checks a CertificateVerify message against the transcript.
@(require_results)
verify_server_certificate_signature :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	transcript_hash: [32]u8,
) -> Error {
	return authentication_error(
		engine_verify_server_certificate_signature(certs, message, transcript_hash),
	)
}

// handshake_server_flight_verify authenticates the server's flight for `conn`.
@(require_results)
handshake_server_flight_verify :: proc(conn: ^Conn, flight: []u8) -> Error {
	return handshake_error(engine_handshake_server_flight_verify(conn, flight))
}

// encrypted_extensions_validate checks an EncryptedExtensions message.
@(require_results)
encrypted_extensions_validate :: proc(message: []u8, server_name: string) -> Error {
	return handshake_error(engine_encrypted_extensions_validate(message, server_name))
}

// record_open decrypts one record.
@(require_results)
record_open :: proc(
	state: ^Record_Protection,
	dst: []u8,
	wire: []u8,
) -> (TLS_Content_Type, []u8, Error) {
	r0, r1, failure := engine_record_open(state, dst, wire)

	return r0, r1, record_protection_error(failure)
}

// record_seal encrypts one record.
@(require_results)
record_seal :: proc(
	state: ^Record_Protection,
	dst: []u8,
	content_type: TLS_Content_Type,
	body: []u8,
) -> (int, Error) {
	r0, failure := engine_record_seal(state, dst, content_type, body)

	return r0, record_protection_error(failure)
}

// alpn_transport_offers reports whether a list of protocols suits a transport.
@(require_results)
alpn_transport_offers :: proc(transport: ALPN_Transport, protocols: []string) -> Error {
	return client_error(engine_alpn_transport_offers(transport, protocols))
}

// quic_crypto_error is the QUIC error code that tells the peer why a TLS
// handshake failed with failure: CRYPTO_ERROR, 0x0100 plus the TLS alert
// (RFC 9001 section 4.8), sent in a CONNECTION_CLOSE of type 0x1c. A failure
// that names no alert is internal_error (0x0150).
@(require_results)
quic_crypto_error :: proc(failure: Error) -> u64 {
	mapped := failure
	#partial switch _ in failure {
	case Protocol_Error:
	case Server_Handshake_Error:
		mapped = server_handshake_error(failure)
	case:
		mapped = quic_secret_error(failure)
	}

	return 0x100 + u64(error_to_alert(mapped))
}

// The alert a QUIC client answers a refused ServerHello or HelloRetryRequest
// with, which RFC 9001 section 4.8 puts in the CRYPTO_ERROR the peer sees.
// RFC 8446 section 4.1.4 names illegal_parameter for a retry that would
// change nothing and unexpected_message for a second retry; section 4.2.8
// illegal_parameter for a key_share of a group not offered, one the hello
// already shared, or one other than the retry asked for. The Socket keeps
// upstream's table (socket_server_hello_error) for everything else.
@(require_results)
quic_server_hello_error :: proc(failure: Error) -> Error {
	switch failure {
	case .Missing_Retry_Cookie, .Invalid_Retry_Group, .Unoffered_Group, .Key_Share_Size_Mismatch:
		return Protocol_Error.Illegal_Parameter
	case .Hello_Retry_Unsupported, .Repeated_Hello_Retry:
		return Protocol_Error.Unexpected_Message
	}

	return socket_server_hello_error(failure)
}

@(require_results)
quic_secret_error :: proc(failure: Error) -> Error {
	#partial switch _ in failure {
	case nil:
		return nil
	case Protocol_Error:
		return failure
	case Authentication_Error, x509.Error:
		return failed(socket_authentication_error(failure))
	case mem.Allocator_Error:
		// The allocator's own cause (docs/errors.md), not a key schedule's.
		return failure
	}

	switch failure {
	case .Invalid_Input, .Invalid_ALPN:
		return General_Error.Invalid_Config
	case .Early_Data_Disabled:
		return General_Error.Early_Data_Rejected
	case .Transcript_Mismatch:
		return Protocol_Error.Illegal_Parameter
	case .Parameters_Missing:
		return Protocol_Error.Missing_Extension
	case .Parameters_Oversized:
		return General_Error.Limit_Exceeded
	case .Missing_Retry_Cookie, .Invalid_Retry_Group, .Unoffered_Group, .Key_Share_Size_Mismatch,
	     .Hello_Retry_Unsupported, .Repeated_Hello_Retry:
		// RFC 8446 sections 4.1.4 and 4.2.8 (quic_server_hello_error).
		return quic_server_hello_error(failure)
	case .Unsupported_By_QUIC, .Unsolicited_Extension:
		// QUIC takes no extension it did not offer, and this flight shape only.
		return Protocol_Error.Handshake_Failure
	case .Malformed_Message, .Truncated, .Length_Mismatch, .Message_Oversized:
		return Protocol_Error.Decode_Error
	case .Invalid_Finished_Length, .Not_A_Finished, .Verification_Failed:
		return Protocol_Error.Decrypt_Error
	case .Invalid_Trust_Roots, .Invalid_SNI_Hostname:
		return failed(socket_authentication_error(failure))
	}

	// Any other ServerHello that was refused is malformed.
	if _, hello := failure.(Hello_Error); hello {
		return Protocol_Error.Decode_Error
	}

	// The key schedule, and a step without a cause of its own.
	return Protocol_Error.Internal_Error
}

@(require_results)
key_schedule_error :: proc(failure: Error) -> Error {
	if failure == nil {
		return nil
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
finished_error :: proc(failure: Error) -> Error {
	switch failure {
	case nil:
		return nil
	case .Not_A_Finished:
		return Protocol_Error.Unexpected_Message
	case .Verification_Failed:
		return Protocol_Error.Decrypt_Error
	case .Destination_Undersized:
		return io.Error.Short_Buffer
	case .Invalid_Finished_Length:
		return Protocol_Error.Decode_Error
	}

	return Protocol_Error.Internal_Error
}

@(require_results)
client_hello_encode_error :: proc(failure: Error) -> Error {
	switch failure {
	case nil:
		return nil
	case .Invalid_Server_Name:
		return General_Error.Invalid_SNI_Hostname
	case .Destination_Undersized:
		return io.Error.Short_Buffer
	}

	return General_Error.Invalid_Config
}

// The Socket's mappers are written for failures; these also take none.
@(require_results)
client_hello_send_error :: proc(failure: Error) -> Error {
	if failure == nil {
		return nil
	}

	return socket_client_hello_error(failure)
}

@(require_results)
authentication_error :: proc(failure: Error) -> Error {
	if failure == nil {
		return nil
	}

	return socket_authentication_error(failure)
}

@(require_results)
record_protection_error :: proc(failure: Error) -> Error {
	if failure == nil {
		return nil
	}

	return socket_protection_error(failure, .Decode_Error)
}

// QUIC packet protection consumes TLS traffic secrets. It is not a TLS record
// and it does not change the TCP handshake. 0-RTT is not a level here.
Quic_Secret_Level :: enum {
	Handshake,
	Application,
}

// AES-128-GCM lengths only, matching the native TLS profile. Caller erases.
Quic_Direction_Keys :: struct {
	secret: [32]u8,
	key:    [16]u8,
	iv:     [12]u8,
	hp:     [16]u8,
}

Quic_Handshake_Keys :: struct {
	client, server:   Quic_Direction_Keys,
	handshake_secret: [32]u8,
}

Quic_Application_Keys :: struct {
	client, server:    Quic_Direction_Keys,
	resumption_master: [32]u8,
	early_accepted:    bool,
	// When the server's verified leaf expires: from its Certificate, or from
	// the resumed session. Give it to quic_session_remember in the scope.
	peer_not_after:    time.Time,
}

QUIC_EXTENSION_EARLY_DATA :: u16(42)

QUIC_EXTENSION_PARAMETERS :: u16(57)

quic_direction_keys_clear :: proc(keys: ^Quic_Direction_Keys) {
	if keys != nil {
		crypto.zero_explicit(keys, size_of(Quic_Direction_Keys))
	}
}

quic_handshake_keys_clear :: proc(keys: ^Quic_Handshake_Keys) {
	if keys != nil {
		crypto.zero_explicit(keys, size_of(Quic_Handshake_Keys))
	}
}

quic_application_keys_clear :: proc(keys: ^Quic_Application_Keys) {
	if keys != nil {
		crypto.zero_explicit(keys, size_of(Quic_Application_Keys))
	}
}

// RFC 9001 section 5.1. Level selects handshake versus application secrets.
// Early data is not a level here. quic_early_packet_keys derives it only when
// the caller passes a replay-safe policy and a ClientHello that offered it.
engine_quic_packet_keys_derive :: proc(
	traffic_secret: [32]u8,
	level: Quic_Secret_Level,
) -> (
	keys: Quic_Direction_Keys,
	err: Error,
) {
	secret := traffic_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	// Local, not the named result: the deferred wipe runs after the return copy.
	local: Quic_Direction_Keys
	defer quic_direction_keys_clear(&local)
	switch level {
	case .Handshake, .Application:
	}

	local.secret = secret
	schedule := quic_expand_aead(&local)

	if schedule != nil {
		return {}, schedule
	}

	return local, {}
}

// early_secret is HKDF-Extract(0, PSK), not the resumption PSK and not packet
// keys. A nil policy, or a ClientHello that did not offer early_data, refuses
// 0-RTT and produces no key bytes. The secret is erased either way.
engine_quic_early_packet_keys :: proc(
	early_secret: [32]u8,
	policy: ^Early_Data_Policy = nil,
	client_hello: []u8 = nil,
) -> (
	keys: Quic_Direction_Keys,
	err: Error,
) {
	secret := early_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	if policy == nil { return {}, .Early_Data_Disabled }
	if policy.allow == nil { return {}, .Early_Data_Disabled }
	if len(client_hello) == 0 { return {}, .Early_Data_Disabled }

	if resumption_extension_offset(client_hello, EXTENSION_EARLY_DATA) < 0 {
		return {}, .Early_Data_Disabled
	}

	if !schedule_message_valid(client_hello, .Client_Hello) {
		return {}, .Malformed_Message
	}

	local: Quic_Direction_Keys
	defer quic_direction_keys_clear(&local)
	hash := quic_hash(client_hello)
	defer crypto.zero_explicit(&hash, size_of(hash))
	schedule_expand(.SHA256, secret[:], "c e traffic", hash[:], local.secret[:])
	if schedule := quic_expand_aead(&local); schedule != nil {
		return {}, schedule
	}

	return local, {}
}

// Handshake keys from CH||SH. local_parameters must be the exact
// quic_transport_parameters extension payload inside client_hello.
// Certificate and Finished checks are not done here; these keys are unauthenticated.
engine_quic_handshake_secrets :: proc(
	shared_secret: [32]u8,
	client_hello, server_hello, local_parameters: []u8,
	session: ^Session = nil,
	early_allowed: bool = false,
	retry: Quic_Hello_Retry = {},
) -> (
	keys: Quic_Handshake_Keys,
	err: Error,
) {
	shared := shared_secret
	defer crypto.zero_explicit(&shared, size_of(shared))
	local: Quic_Handshake_Keys
	defer quic_handshake_keys_clear(&local)
	if len(local_parameters) > SERVER_QUIC_PARAMETERS_CAP {
		return {}, .Parameters_Oversized
	}

	if e := quic_client_hello_policy(client_hello, local_parameters, early_allowed); e != nil {
		return {}, e
	}

	hello, hello_error := quic_server_hello_decode(server_hello, session != nil, retry.transcript)
	defer crypto.zero_explicit(&hello, size_of(hello))
	if hello_error != nil {
		return {}, hello_error
	}

	psk: []u8
	if hello.psk_selected {
		if session == nil || !session.usable {
			return {}, .Invalid_Input
		}

		psk = session.psk[:]
	}

	agreed := shared[:]

	if retry.shared_secret != nil {
		agreed = retry.shared_secret
	}

	secrets, schedule := quic_handshake_secrets_derive(
		agreed,
		retry.transcript,
		client_hello,
		server_hello,
		psk,
	)
	defer crypto.zero_explicit(&secrets, size_of(secrets))
	if schedule != nil {
		return {}, schedule
	}

	local.handshake_secret = secrets.handshake_secret
	client, client_error := engine_quic_packet_keys_derive(
		secrets.client_traffic_secret,
		.Handshake,
	)
	defer quic_direction_keys_clear(&client)
	if client_error != nil {
		return {}, client_error
	}

	server, server_error := engine_quic_packet_keys_derive(
		secrets.server_traffic_secret,
		.Handshake,
	)
	defer quic_direction_keys_clear(&server)
	if server_error != nil {
		return {}, server_error
	}

	local.client = client
	local.server = server
	return local, {}
}

// Server authentication uses the existing certificate, signature and Finished
// checks. peer_parameters must equal the extension inside EncryptedExtensions.
// Success also returns the client Finished message (handshake keys, not 1-RTT).
engine_quic_application_secrets :: proc(
	handshake_secret: [32]u8,
	client_hello, server_hello, handshake_messages: []u8,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	local_parameters, peer_parameters: []u8,
	allocator := context.allocator,
) -> (
	keys: Quic_Application_Keys,
	client_finished: [FINISHED_MESSAGE_SIZE]u8,
	err: Error,
) {
	secret := handshake_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	local: Quic_Application_Keys
	finished_message: [FINISHED_MESSAGE_SIZE]u8
	defer quic_application_keys_clear(&local)
	defer crypto.zero_explicit(&finished_message, size_of(finished_message))
	if crypto.is_zero_constant_time(secret[:]) == 1 {
		return {}, {}, .Key_Derivation_Failed
	}

	if len(local_parameters) > SERVER_QUIC_PARAMETERS_CAP { return {}, {}, .Parameters_Oversized }
	if len(peer_parameters) > SERVER_QUIC_PARAMETERS_CAP { return {}, {}, .Parameters_Oversized }

	if e := quic_client_hello_policy(client_hello, local_parameters); e != nil {
		return {}, {}, e
	}

	messages: [4][]u8
	if !quic_split_messages(handshake_messages, messages[:]) {
		return {}, {}, .Malformed_Message
	}

	if messages[0][0] != u8(Handshake_Type.Encrypted_Extensions) {
		return {}, {}, .Unsupported_By_QUIC
	}

	if messages[1][0] != u8(Handshake_Type.Certificate) { return {}, {}, .Unsupported_By_QUIC }

	if messages[2][0] != u8(Handshake_Type.Certificate_Verify) {
		return {}, {}, .Unsupported_By_QUIC
	}

	if messages[3][0] != u8(Handshake_Type.Finished) { return {}, {}, .Unsupported_By_QUIC }

	if e := quic_encrypted_extensions_policy(messages[0], peer_parameters); e != nil {
		return {}, {}, e
	}

	certs, auth := engine_server_certificates_parse(messages[1], allocator)
	defer server_certificates_destroy(&certs, allocator)
	if auth != nil {
		return {}, {}, auth
	}

	auth = engine_verify_server_certificates(&certs, server_name, roots, now, allocator)
	if auth != nil {
		return {}, {}, auth
	}

	through_certificate := quic_hash(client_hello, server_hello, messages[0], messages[1])
	auth = engine_verify_server_certificate_signature(&certs, messages[2], through_certificate)
	crypto.zero_explicit(&through_certificate, size_of(through_certificate))
	if auth != nil {
		return {}, {}, auth
	}

	through_verify := quic_hash(client_hello, server_hello, messages[0], messages[1], messages[2])
	server_traffic := quic_server_traffic(secret, client_hello, server_hello)
	defer crypto.zero_explicit(&server_traffic, size_of(server_traffic))
	finished := engine_finished_verify(messages[3], server_traffic, through_verify)
	crypto.zero_explicit(&through_verify, size_of(through_verify))
	if finished != nil {
		return {}, {}, finished
	}

	through_server_finished := quic_hash(
		client_hello,
		server_hello,
		messages[0],
		messages[1],
		messages[2],
		messages[3],
	)
	defer crypto.zero_explicit(&through_server_finished, size_of(through_server_finished))
	client_traffic := quic_client_traffic(secret, client_hello, server_hello)
	defer crypto.zero_explicit(&client_traffic, size_of(client_traffic))
	n, finished_error := finished_encode(
		finished_message[:],
		client_traffic,
		through_server_finished,
	)

	if finished_error != nil || n != FINISHED_MESSAGE_SIZE {
		// A Finished of the wrong size without a cause of its own.
		if finished_error == nil do finished_error = .Invalid_Finished_Length
		return {}, {}, finished_error
	}

	application := application_secrets_derive(secret, through_server_finished)
	defer crypto.zero_explicit(&application, size_of(application))
	client, client_error := engine_quic_packet_keys_derive(
		application.client_traffic_secret,
		.Application,
	)
	defer quic_direction_keys_clear(&client)
	if client_error != nil {
		return {}, {}, client_error
	}

	server, server_error := engine_quic_packet_keys_derive(
		application.server_traffic_secret,
		.Application,
	)
	defer quic_direction_keys_clear(&server)
	if server_error != nil {
		return {}, {}, server_error
	}

	local.client = client
	local.server = server
	local.peer_not_after = certs.chain[0].not_after
	// The resumption master secret covers the transcript through the
	// client's Finished, which is the message this call just produced.
	through_client_finished := quic_hash(
		client_hello,
		server_hello,
		messages[0],
		messages[1],
		messages[2],
		messages[3],
		finished_message[:],
	)
	defer crypto.zero_explicit(&through_client_finished, size_of(through_client_finished))
	schedule_expand(
		.SHA256,
		application.master_secret[:],
		"res master",
		through_client_finished[:],
		local.resumption_master[:],
	)
	return local, finished_message, {}
}

quic_expand_aead :: proc(keys: ^Quic_Direction_Keys) -> Error {
	if e := engine_hkdf_expand_label(keys.secret[:], "quic key", nil, keys.key[:]); e != nil {
		return e
	}

	if e := engine_hkdf_expand_label(keys.secret[:], "quic iv", nil, keys.iv[:]); e != nil {
		return e
	}

	return engine_hkdf_expand_label(keys.secret[:], "quic hp", nil, keys.hp[:])
}

quic_server_traffic :: proc(
	handshake_secret: [32]u8,
	client_hello,
	server_hello: []u8,
	retry_transcript: []u8 = nil,
) -> [32]u8 {
	return quic_traffic(
		handshake_secret,
		"s hs traffic",
		client_hello,
		server_hello,
		retry_transcript,
	)
}

quic_client_traffic :: proc(
	handshake_secret: [32]u8,
	client_hello,
	server_hello: []u8,
	retry_transcript: []u8 = nil,
) -> [32]u8 {
	return quic_traffic(
		handshake_secret,
		"c hs traffic",
		client_hello,
		server_hello,
		retry_transcript,
	)
}

quic_traffic :: proc(
	handshake_secret: [32]u8,
	label: string,
	client_hello,
	server_hello: []u8,
	retry_transcript: []u8 = nil,
) -> [32]u8 {
	hash := quic_hash(retry_transcript, client_hello, server_hello)
	defer crypto.zero_explicit(&hash, size_of(hash))
	secret := handshake_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	out: [32]u8
	schedule_expand(.SHA256, secret[:], label, hash[:], out[:])
	return out
}

quic_hash :: proc(parts: ..[]u8) -> [32]u8 {
	t: sha2.Context_256
	sha2.init_256(&t)
	for part in parts {
		sha2.update(&t, part)
	}

	out: [32]u8
	sha2.final(&t, out[:])
	return out
}

quic_client_hello_policy :: proc(message, parameters: []u8, allow_early: bool = false) -> Error {
	at, end, e := quic_client_hello_extensions(message)

	if e != nil {
		return e
	}

	return quic_scan_extensions(message[at:end], parameters, true, allow_early)
}

quic_encrypted_extensions_policy :: proc(
	message,
	parameters: []u8,
	allow_early: bool = false,
) -> Error {
	if len(message) < 6 || message[0] != u8(Handshake_Type.Encrypted_Extensions) {
		return .Malformed_Message
	}

	if handshake_body_size(message) + 4 != len(message) {
		return .Malformed_Message
	}

	ext_len := int(hello_u16(message, 4))

	if ext_len != len(message) - 6 {
		return .Malformed_Message
	}

	return quic_scan_extensions(message[6:], parameters, false, allow_early)
}

quic_client_hello_extensions :: proc(message: []u8) -> (at, end: int, err: Error) {
	if len(message) < 4 || message[0] != u8(Handshake_Type.Client_Hello) {
		return 0, 0, .Malformed_Message
	}

	if handshake_body_size(message) + 4 != len(message) {
		return 0, 0, .Malformed_Message
	}

	at = 4
	if len(message) - at < 35 {
		return 0, 0, .Malformed_Message
	}

	at += 34 // legacy_version + random
	sid := int(message[at])
	at += 1
	if sid > len(message) - at {
		return 0, 0, .Malformed_Message
	}

	at += sid
	if len(message) - at < 2 {
		return 0, 0, .Malformed_Message
	}

	cs := int(hello_u16(message, at))
	at += 2
	if cs > len(message) - at {
		return 0, 0, .Malformed_Message
	}

	at += cs
	if len(message) - at < 1 {
		return 0, 0, .Malformed_Message
	}

	comp := int(message[at])
	at += 1
	if comp > len(message) - at {
		return 0, 0, .Malformed_Message
	}

	at += comp
	if len(message) - at < 2 {
		return 0, 0, .Malformed_Message
	}

	ext := int(hello_u16(message, at))
	at += 2
	if ext != len(message) - at {
		return 0, 0, .Malformed_Message
	}

	return at, len(message), {}
}

quic_scan_extensions :: proc(
	data,
	parameters: []u8,
	offer: bool,
	allow_early: bool = false,
) -> Error {
	seen: [32]u16
	seen_n := 0
	have_alpn, have_parameters := false, false
	at := 0

	for at < len(data) {
		if len(data) - at < 4 {
			return .Malformed_Message
		}

		kind := hello_u16(data, at)
		size := int(hello_u16(data, at + 2))
		at += 4
		if size > len(data) - at {
			return .Malformed_Message
		}

		if seen_n == len(seen) {
			return .Malformed_Message
		}

		for previous in seen[:seen_n] {
			if previous == kind {
				return .Malformed_Message
			}
		}

		seen[seen_n] = kind
		seen_n += 1
		payload := data[at:at + size]
		at += size
		switch kind {
		case QUIC_EXTENSION_EARLY_DATA:
			if !allow_early || size != 0 {
				return .Early_Data_Disabled
			}
		case QUIC_EXTENSION_PARAMETERS:
			if size > SERVER_QUIC_PARAMETERS_CAP {
				return .Parameters_Oversized
			}

			if len(payload) != len(parameters) { return .Transcript_Mismatch }

			if (len(payload) > 0 && crypto.compare_constant_time(payload, parameters) != 1) {
				return .Transcript_Mismatch
			}

			have_parameters = true
		case u16(Extension_Type.Application_Layer_Protocol_Negotiation):
			if refused := quic_alpn_exact_h3(payload, offer); refused != nil {
				// A server that did not choose h3 failed ALPN negotiation:
				// no_application_protocol (RFC 9001 section 8.1).
				if !offer && refused == .Invalid_ALPN {
					return Protocol_Error.No_Application_Protocol
				}

				return refused
			}

			have_alpn = true
		case:
			// A ClientHello's unknown extensions are ignored; the server's are not.
			if !offer && !quic_encrypted_extension_allowed(kind, payload) {
				return .Unsolicited_Extension
			}
		}
	}

	if !have_parameters {
		return .Parameters_Missing
	}

	if !have_alpn {
		return .Invalid_ALPN if offer else Protocol_Error.No_Application_Protocol
	}

	return {}
}

// What a server may put in EncryptedExtensions besides the transport
// parameters, ALPN and early_data, as encrypted_extensions_decode allows
// it over TCP: an empty server_name acknowledgement and a well-formed
// supported_groups (RFC 8446 section 4.2).
quic_encrypted_extension_allowed :: proc(kind: u16, payload: []u8) -> bool {
	switch kind {
	case u16(Extension_Type.Server_Name):
		return len(payload) == 0
	case u16(Extension_Type.Supported_Groups):
		return len(payload) >= 4 &&
			len(payload) % 2 == 0 &&
			int(hello_u16(payload, 0)) == len(payload) - 2
	}

	return false
}

quic_alpn_exact_h3 :: proc(payload: []u8, offer: bool) -> Error {
	if len(payload) < 2 {
		return .Malformed_Message
	}

	list := int(hello_u16(payload, 0))

	if list != len(payload) - 2 {
		return .Malformed_Message
	}

	names: [1]string
	count := 0
	at := 2

	for at < len(payload) {
		n := int(payload[at])
		at += 1
		if n == 0 || n > len(payload) - at {
			return .Malformed_Message
		}

		if count == len(names) {
			return .Invalid_ALPN
		}

		names[count] = string(payload[at:at + n])
		count += 1
		at += n
	}

	if at != len(payload) {
		return .Malformed_Message
	}

	if engine_alpn_transport_offers(.QUIC, names[:count]) != .None {
		return .Invalid_ALPN
	}

	if !offer && (count != 1 || names[0] != ALPN_H3) {
		return .Invalid_ALPN
	}

	return nil
}

quic_split_messages :: proc(src: []u8, dst: [][]u8) -> bool {
	at := 0

	for _, i in dst {
		if len(src) - at < 4 {
			return false
		}

		n := handshake_body_size(src[at:]) + 4

		if n < 4 || n > len(src) - at {
			return false
		}

		dst[i] = src[at:at + n]
		at += n
	}

	return at == len(src)
}

// Authenticates the complete QUIC server flight, including an optional initial
// CertificateRequest. Returns an allocator-owned client Certificate/Verify/
// Finished flight. Application keys still derive at server Finished; client
// Finished authenticates the additional client-authentication messages. No TLS
// records are produced. The caller must retain/retransmit every returned byte
// before declaring Finished sent, then erase/free it after handshake retirement.
engine_quic_application_secrets_mutual :: proc(
	handshake_secret: [32]u8,
	client_hello, server_hello, handshake_messages: []u8,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	local_parameters, peer_parameters: []u8,
	certificates: []^Certificate,
	allocator: mem.Allocator,
	get_client_certificate: Get_Client_Certificate = nil,
	get_client_certificate_user: rawptr = nil,
	session: ^Session = nil,
	early_allowed: bool = false,
	retry_transcript: []u8 = nil,
) -> (
	keys: Quic_Application_Keys,
	client_flight: []u8,
	err: Error,
) {
	secret := handshake_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	if crypto.is_zero_constant_time(secret[:]) == 1 {
		return {}, nil, .Key_Derivation_Failed
	}

	if len(local_parameters) > SERVER_QUIC_PARAMETERS_CAP { return {}, nil, .Parameters_Oversized }
	if len(peer_parameters) > SERVER_QUIC_PARAMETERS_CAP { return {}, nil, .Parameters_Oversized }

	if e := quic_client_hello_policy(client_hello, local_parameters, early_allowed); e != nil {
		return {}, nil, e
	}

	messages: [5][]u8
	count, at := 0, 0

	for at < len(handshake_messages) {
		if count == len(messages) || len(handshake_messages) - at < 4 {
			return {}, nil, .Malformed_Message
		}

		n := 4 + handshake_body_size(handshake_messages[at:])

		if n > len(handshake_messages) - at {
			return {}, nil, .Malformed_Message
		}

		messages[count] = handshake_messages[at:at + n]
		count += 1
		at += n
	}

	hello, hello_error := quic_server_hello_decode(server_hello, session != nil, retry_transcript)
	defer crypto.zero_explicit(&hello, size_of(hello))
	if hello_error != nil {
		return {}, nil, hello_error
	}

	resumed := hello.psk_selected && session != nil && session.usable

	if count < 2 || messages[0][0] != 8 || resumed && count != 2 || !resumed && count < 4 {
		return {}, nil, .Malformed_Message
	}

	if e := quic_encrypted_extensions_policy(messages[0], peer_parameters, early_allowed);
	   e != nil {
		return {}, nil, e
	}

	transcript: Handshake_Transcript
	transcript_init(&transcript)
	defer crypto.zero_explicit(&transcript, size_of(transcript))
	transcript_update(&transcript, retry_transcript)
	transcript_update(&transcript, client_hello)
	transcript_update(&transcript, server_hello)
	transcript_update(&transcript, messages[0])
	requested := count == 5
	cert_at := 1
	schemes: [32]u16
	scheme_count := 0
	peer_not_after: time.Time
	if resumed {
		// The resumed session vouches for the certificate it verified.
		peer_not_after = session.peer_not_after
	} else {
		if requested {
			request := messages[1]
			parsed, e := client_certificate_request_schemes(request)

			if e != nil {
				return {}, nil, .Malformed_Message
			}

			schemes = parsed.schemes
			scheme_count = parsed.count
			transcript_update(&transcript, request)
			cert_at = 2
		}

		if messages[cert_at][0] != 11 { return {}, nil, .Unsupported_By_QUIC }
		if messages[cert_at + 1][0] != 15 { return {}, nil, .Unsupported_By_QUIC }
		if messages[cert_at + 2][0] != 20 { return {}, nil, .Unsupported_By_QUIC }

		certs, ae := engine_server_certificates_parse(messages[cert_at], allocator)
		defer server_certificates_destroy(&certs, allocator)
		if ae != nil {
			return {}, nil, ae
		}

		if ae = engine_verify_server_certificates(&certs, server_name, roots, now, allocator);
		   ae != nil {
			return {}, nil, ae
		}

		peer_not_after = certs.chain[0].not_after
		transcript_update(&transcript, messages[cert_at])
		if ae = engine_verify_server_certificate_signature(
			&certs,
			messages[cert_at + 1],
			transcript_snapshot(&transcript),
		);
		   ae != nil {
			return {}, nil, ae
		}

		transcript_update(&transcript, messages[cert_at + 1])
	}

	finished_at := cert_at + 2

	if resumed {
		finished_at = 1
	}

	if messages[finished_at][0] != 20 {
		return {}, nil, .Malformed_Message
	}

	server_traffic := quic_server_traffic(secret, client_hello, server_hello, retry_transcript)
	defer crypto.zero_explicit(&server_traffic, size_of(server_traffic))
	if e := engine_finished_verify(
		messages[finished_at],
		server_traffic,
		transcript_snapshot(&transcript),
	);
	   e != nil {
		return {}, nil, e
	}

	transcript_update(&transcript, messages[finished_at])
	application := application_secrets_derive(secret, transcript_snapshot(&transcript))
	defer crypto.zero_explicit(&application, size_of(application))
	local: Quic_Application_Keys
	defer quic_application_keys_clear(&local)
	client, ce := engine_quic_packet_keys_derive(application.client_traffic_secret, .Application)
	defer quic_direction_keys_clear(&client)
	if ce != nil {
		return {}, nil, ce
	}

	server, se := engine_quic_packet_keys_derive(application.server_traffic_secret, .Application)
	defer quic_direction_keys_clear(&server)
	if se != nil {
		return {}, nil, se
	}

	local = {
		client         = client,
		server         = server,
		peer_not_after = peer_not_after,
	}

	auth: []u8
	if requested {
		wire, e := client_certificates_flight(
			certificates,
			get_client_certificate,
			get_client_certificate_user,
			schemes[:scheme_count],
			&transcript,
			allocator,
		)
		if e != nil {
			// The flight names a cause only for a leaf that may not sign.
			if _, is_authentication := e.(Authentication_Error); is_authentication {
				return {}, nil, e
			}

			return {}, nil, .Authentication_Failed
		}

		auth = wire
	}

	defer if raw_data(auth) != nil {
		crypto.zero_explicit(raw_data(auth), len(auth))
		delete(auth, allocator)
	}

	flight, e := make([]u8, len(auth) + FINISHED_MESSAGE_SIZE, allocator)

	if e != nil {
		return {}, nil, e
	}

	copy(flight, auth)
	client_traffic := quic_client_traffic(secret, client_hello, server_hello, retry_transcript)
	defer crypto.zero_explicit(&client_traffic, size_of(client_traffic))
	n, fe := finished_encode(flight[len(auth):], client_traffic, transcript_snapshot(&transcript))

	if fe != nil || n != FINISHED_MESSAGE_SIZE {
		crypto.zero_explicit(raw_data(flight), len(flight))
		delete(flight, allocator)
		// A Finished of the wrong size without a cause of its own.
		if fe == nil do fe = .Invalid_Finished_Length
		return {}, nil, fe
	}

	transcript_update(&transcript, flight[len(auth):])
	hash := transcript_snapshot(&transcript)
	schedule_expand(
		.SHA256,
		application.master_secret[:],
		"res master",
		hash[:],
		local.resumption_master[:],
	)
	local.early_accepted = quic_ee_has_early(messages[0])
	if local.early_accepted && !resumed {
		crypto.zero_explicit(raw_data(flight), len(flight))
		delete(flight, allocator)
		return {}, nil, .Malformed_Message
	}

	return local, flight, {}
}

quic_ee_has_early :: proc(message: []u8) -> bool {
	if len(message) < 6 {
		return false
	}

	at := 6

	for at + 4 <= len(message) {
		kind := hello_u16(message, at)
		n := int(hello_u16(message, at + 2))
		at += 4
		if n > len(message) - at {
			return false
		}

		if kind == 42 {
			return n == 0
		}

		at += n
	}

	return false
}

Quic_Session_Scope :: struct {
	server_name:                 string,
	roots:                       []^x509.Certificate,
	// The client's certificates and the callback choosing among them, as the
	// handshake was given them: sessions are scoped by them.
	certificates:                []^Certificate,
	get_client_certificate:      Get_Client_Certificate,
	get_client_certificate_user: rawptr,
	profile:                     []u8,
	local_profile:               []u8,
	port:                        u16,
	roots_identity:              [32]u8,
	has_roots_identity:          bool,
	// For quic_session_remember: when the server certificate the connection
	// verified expires (Quic_Application_Keys.peer_not_after). The session
	// is not offered after it; a scope without it remembers no session.
	peer_not_after:              time.Time,
}

quic_scope_identity :: proc(scope: Quic_Session_Scope) -> (identity: [32]u8, present, valid: bool) {
	return client_certificates_identity(
		scope.certificates,
		scope.get_client_certificate,
		scope.get_client_certificate_user,
	)
}

quic_scope_roots :: proc(scope: Quic_Session_Scope) -> [32]u8 {
	if scope.has_roots_identity {
		return scope.roots_identity
	}

	return quic_roots_identity(scope.roots)
}

// Snapshot by DER value while trust objects are alive. Pools and late ticket
// capture retain this digest, never a borrowed certificate pool.
quic_roots_identity :: proc(roots: []^x509.Certificate) -> (out: [32]u8) {
	if len(roots) == 0 {
		return
	}

	hash: sha2.Context_256
	sha2.init_256(&hash)
	for root in roots {
		if root != nil {
			sha2.update(&hash, root.raw)
		}
	}

	sha2.final(&hash, out[:])
	return
}

quic_session_scope_matches :: proc(
	session: ^Session,
	scope: Quic_Session_Scope,
	now: time.Time,
) -> bool {
	if !session_offerable(session, scope.server_name, now) { return false }
	if !session.is_quic { return false }
	if session.quic_port != scope.port { return false }
	if session.alpn_len != 2 { return false }
	if string(session.alpn[:2]) != "h3" { return false }
	if session.quic_profile_len < 0 { return false }
	if session.quic_profile_len > len(session.quic_profile) { return false }

	identity, present, valid := quic_scope_identity(scope)

	return valid &&
		session.has_client_identity == present &&
		(!present || identity == session.client_identity) &&
		session.roots_identity == quic_scope_roots(scope)
}

// Append after QUIC transport parameters; pre_shared_key remains the last
// extension. A nil session advertises psk_dhe_ke for later ticket issuance.
engine_quic_client_hello_offer :: proc(
	dst: []u8,
	hello_len: int,
	session: ^Session,
	scope: Quic_Session_Scope,
	now: time.Time,
	early: bool = false,
) -> (
	int,
	Error,
) {
	if hello_len < 0 || hello_len > len(dst) {
		return hello_len, .Invalid_Input
	}

	if session != nil {
		if !quic_session_scope_matches(session, scope, now) { return hello_len, .Invalid_Input }

		if early &&
		   (
		       !session.saw_early_data ||
		           session.early_data_max != max(u32) ||
		           session.quic_profile_len == 0
		   ) {
			return hello_len, .Invalid_Input
		}

		n, ok := resumption_client_hello_offer(dst, hello_len, session, now, early)

		if !ok {
			return hello_len, .Malformed_Message
		}

		return n, {}
	}

	layout, valid := client_hello_layout_decode(dst[:hello_len])

	if !valid || hello_len + 6 > len(dst) {
		return hello_len, .Malformed_Message
	}

	at := hello_len
	resumption_put_u16(dst, &at, 45)
	resumption_put_u16(dst, &at, 2)
	dst[at], dst[at + 1] = 1, PSK_DHE_KE
	at += 2
	retry_put_u24(dst, 1, at - 4)
	retry_put_u16(dst, layout.extensions_length_offset, u16(layout.extensions_size + 6))
	return at, {}
}

// Caller binds the authenticated peer's remembered transport+HTTP3 settings in
// profile. No 0RTT use is possible without this bounded authenticated context.
engine_quic_session_remember :: proc(
	session: ^Session,
	master: [32]u8,
	message: []u8,
	scope: Quic_Session_Scope,
	now: time.Time,
) -> Error {
	if len(scope.profile) > SERVER_EARLY_CONTEXT_MAX {
		return .Parameters_Oversized
	}

	next: Session
	if !session_remember(&next, master, message, scope.server_name, now) {
		return .Malformed_Message
	}

	if next.saw_early_data && next.early_data_max != max(u32) {
		session_clear(&next)
		return .Malformed_Message
	}

	identity, present, valid := quic_scope_identity(scope)

	if !valid || time.to_unix_nanoseconds(scope.peer_not_after) == 0 {
		session_clear(&next)
		return .Invalid_Input
	}

	next.is_quic = true
	next.peer_not_after = scope.peer_not_after
	next.quic_port = scope.port
	next.quic_local_profile = ticket_hash(scope.local_profile)
	next.alpn_len = 2
	copy(next.alpn[:], "h3")
	next.client_identity = identity
	next.has_client_identity = present
	next.roots_identity = quic_scope_roots(scope)
	next.quic_profile_len = copy(next.quic_profile[:], scope.profile)
	session_clear(session)
	session^ = next
	session_clear(&next)
	return {}
}

quic_session_early_scope_matches :: proc(
	session: ^Session,
	scope: Quic_Session_Scope,
	now: time.Time,
) -> bool {
	return quic_session_scope_matches(session, scope, now) &&
		session.quic_local_profile == ticket_hash(scope.local_profile) &&
		session.saw_early_data &&
		session.early_data_max == max(u32) &&
		session.quic_profile_len > 0
}

// The handshake traffic secrets over the transcript retry_transcript,
// client_hello, server_hello (RFC 8446 section 7.1), from a key agreement's
// secret of any group's size.
quic_handshake_secrets_derive :: proc(
	shared_secret, retry_transcript, client_hello, server_hello: []u8,
	psk: []u8 = nil,
) -> (
	secrets: Handshake_Secrets,
	err: Error,
) {
	if !schedule_message_valid(client_hello, .Client_Hello) {
		return {}, .Invalid_Client_Hello
	}

	if !schedule_message_valid(server_hello, .Server_Hello) {
		return {}, .Invalid_Server_Hello
	}

	if len(psk) != 0 && len(psk) != 32 {
		return {}, .Invalid_Secret_Length
	}

	if len(shared_secret) == 0 || crypto.is_zero_constant_time(shared_secret) == 1 {
		return {}, .Invalid_Shared_Secret
	}

	digest := quic_hash(retry_transcript, client_hello, server_hello)
	defer crypto.zero_explicit(&digest, size_of(digest))
	keys: Handshake_Keys
	defer clear_handshake_keys(&keys)
	schedule_init(&keys, .SHA256, psk)
	update_handshake_keys(&keys, shared_secret)
	copy(secrets.handshake_secret[:], schedule_secret(&keys))
	schedule_derive_secret(&keys, "c hs traffic", digest[:], secrets.client_traffic_secret[:])
	schedule_derive_secret(&keys, "s hs traffic", digest[:], secrets.server_traffic_secret[:])
	secrets.client_key, secrets.client_iv = traffic_key_iv(secrets.client_traffic_secret)
	secrets.server_key, secrets.server_iv = traffic_key_iv(secrets.server_traffic_secret)
	return secrets, nil
}

// The QUIC client's ServerHello: the one suite of the offer, and X25519, or
// after a retry the group the retry asked for (RFC 8446 section 4.1.4).
quic_server_hello_decode :: proc(
	wire: []u8,
	allow_psk: bool,
	retry_transcript: []u8,
) -> (Server_Hello, Error) {
	groups := COMPATIBLE_GROUPS

	if len(retry_transcript) > 0 {
		retry, valid := quic_retry_message(retry_transcript)

		if !valid {
			return {}, .Invalid_Retry
		}

		if group := hello_retry_group(retry); group != .Unallocated_RESERVED {
			groups = client_retry_group_slice(group)
		}
	}

	return server_hello_decode_offered(wire, COMPATIBLE_CIPHER_SUITES, groups, allow_psk)
}

// The HelloRetryRequest inside a retry transcript, after its message_hash.
quic_retry_message :: proc(transcript: []u8) -> ([]u8, bool) {
	if len(transcript) < 4 || transcript[0] != u8(Handshake_Type.Message_Hash) {
		return nil, false
	}

	at := 4 + handshake_body_size(transcript)

	if at + 4 > len(transcript) { return nil, false }
	if at + 4 + handshake_body_size(transcript[at:]) != len(transcript) { return nil, false }

	return transcript[at:], true
}

engine_quic_hello_retry :: proc(
	first,
	message: []u8,
) -> (retry: bool, group: Named_Group, err: Error) {
	if !hello_is_retry(message) {
		return false, .Unallocated_RESERVED, nil
	}

	retry_groups: [MAX_RETRY_GROUPS]Named_Group
	if _, e := hello_retry_request_decode(
		message,
		COMPATIBLE_CIPHER_SUITES,
		nil,
		client_hello_retry_groups(first, retry_groups[:]),
	); e != nil {
		return true, .Unallocated_RESERVED, e
	}

	return true, hello_retry_group(message), nil
}

// QUIC carries no middlebox compatibility mode (RFC 9001 section 8.4): the
// legacy session id is empty in both hellos and in the retry's echo.
engine_quic_client_hello_retry :: proc(
	dst, transcript, first, retry, share: []u8,
	session: ^Session,
	now: time.Time,
) -> (
	hello_size, transcript_size: int,
	err: Error,
) {
	layout, valid := client_hello_layout_decode(first)

	if !valid || layout.session_size != 0 || layout.has_cookie {
		return 0, 0, .Invalid_Retry_Client_Hello
	}

	retry_groups: [MAX_RETRY_GROUPS]Named_Group
	cookie, cookie_error := hello_retry_request_decode(
		retry,
		COMPATIBLE_CIPHER_SUITES,
		nil,
		client_hello_retry_groups(first, retry_groups[:]),
	)
	if cookie_error != nil {
		return 0, 0, cookie_error
	}

	if len(retry) > MAX_HELLO_RETRY_REQUEST_SIZE {
		return 0, 0, .Retry_Cookie_Oversized
	}

	if MAX_MESSAGE_HASH_SIZE + len(retry) > len(transcript) { return 0, 0, .Invalid_Retry }
	if bytes.alias(dst, first) { return 0, 0, .Invalid_Retry }
	if bytes.alias(dst, retry) { return 0, 0, .Invalid_Retry }

	// The share of the group asked for in place of the first key share.
	reshared: [MAX_CLIENT_HELLO_SIZE]u8
	defer crypto.zero_explicit(&reshared, size_of(reshared))
	base := first
	group := hello_retry_group(retry)

	if group != .Unallocated_RESERVED {
		if len(share) != named_group_share_size(group, false) {
			return 0, 0, .Invalid_Retry
		}

		n, replaced := client_hello_key_share_replace(reshared[:], first, layout, group, share)

		if !replaced {
			return 0, 0, .Invalid_Retry_Client_Hello
		}

		base = reshared[:n]
	}

	// No early data after a retry (RFC 8446 section 4.2.10).
	stripped: [MAX_CLIENT_HELLO_SIZE]u8
	defer crypto.zero_explicit(&stripped, size_of(stripped))
	if resumption_extension_offset(base, EXTENSION_EARLY_DATA) >= 0 {
		n, ok := resumption_strip_extension(stripped[:], base, EXTENSION_EARLY_DATA)

		if !ok {
			return 0, 0, .Invalid_Retry_Client_Hello
		}

		base = stripped[:n]
	}

	base_layout, base_valid := client_hello_layout_decode(base)

	if !base_valid {
		return 0, 0, .Invalid_Retry_Client_Hello
	}

	// The cookie goes before pre_shared_key, which stays last.
	psk_at := resumption_extension_offset(base, EXTENSION_PRE_SHARED_KEY)
	insert_at := len(base)

	if psk_at >= 0 {
		if psk_at != resumption_last_extension_offset(base) || session == nil || !session.usable {
			return 0, 0, .Invalid_Retry_Client_Hello
		}

		insert_at = psk_at
	}

	insert := 0 if len(cookie) == 0 else 6 + len(cookie)
	size := len(base) + insert

	if size > len(dst) || base_layout.extensions_size + insert > 65535 {
		return 0, 0, .Invalid_Retry
	}

	copy(dst, base[:insert_at])
	copy(dst[insert_at + insert:], base[insert_at:])
	if insert > 0 {
		retry_put_u16(dst, insert_at, RETRY_COOKIE_EXTENSION)
		retry_put_u16(dst, insert_at + 2, u16(2 + len(cookie)))
		retry_put_u16(dst, insert_at + 4, u16(len(cookie)))
		copy(dst[insert_at + 6:], cookie)
	}

	retry_put_u24(dst, 1, size - 4)
	retry_put_u16(
		dst,
		base_layout.extensions_length_offset,
		u16(base_layout.extensions_size + insert),
	)

	// message_hash replaces the first ClientHello (RFC 8446 section 4.4.1).
	digest := quic_hash(first)
	defer crypto.zero_explicit(&digest, size_of(digest))
	message := transcript_message_hash_encode(transcript, digest[:])
	copy(transcript[len(message):], retry)
	transcript_size = len(message) + len(retry)

	if psk_at >= 0 {
		// A fresh ticket age, and the binder over the retry transcript
		// (RFC 8446 section 4.2.11.2).
		at := psk_at + insert

		if size - at < 10 {
			return 0, 0, .Invalid_Retry_Client_Hello
		}

		age_at := at + 8 + int(hello_u16(dst, at + 6))

		if age_at + 4 > size - RESUMPTION_BINDERS_TAIL {
			return 0, 0, .Invalid_Retry_Client_Hello
		}

		age := session_obfuscated_age(session, now)
		dst[age_at] = u8(age >> 24)
		dst[age_at + 1] = u8(age >> 16)
		dst[age_at + 2] = u8(age >> 8)
		dst[age_at + 3] = u8(age)
		if !resumption_write_binder(
			dst[:size],
			session.psk,
			[][]u8{ transcript[:transcript_size] },
		) {
			return 0, 0, .Invalid_Retry_Client_Hello
		}
	}

	return size, transcript_size, nil
}
