package tls

import "core:crypto"
import "core:crypto/hash"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:io"
import "core:mem"
import "core:time"
import credential_store "credentials/store"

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
) -> (Quic_Handshake_Keys, Error) {
	r0, failure := engine_quic_handshake_secrets(shared_secret, client_hello, server_hello, local_parameters, session, early_allowed)
	return r0, quic_secret_error(failure)
}

// quic_application_secrets authenticates the server's flight and derives the 1-RTT packet keys.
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
	r0, r1, failure := engine_quic_application_secrets(handshake_secret, client_hello, server_hello, handshake_messages, server_name, roots, now, local_parameters, peer_parameters)
	return r0, r1, quic_secret_error(failure)
}

// quic_application_secrets_mutual is `quic_application_secrets` for a server that asks for a client certificate.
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
	identity: ^credential_store.Store,
	allocator: mem.Allocator,
	identity_lease: ^credential_store.Lease = nil,
	session: ^Session = nil,
	early_allowed: bool = false,
) -> (Quic_Application_Keys, []u8, Error) {
	r0, r1, failure := engine_quic_application_secrets_mutual(handshake_secret, client_hello, server_hello, handshake_messages, server_name, roots, now, local_parameters, peer_parameters, identity, allocator, identity_lease, session, early_allowed)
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
quic_packet_keys_derive :: proc(traffic_secret: [32]u8, level: Quic_Secret_Level) -> (Quic_Direction_Keys, Error) {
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
	return key_schedule_error(engine_hkdf_expand_label(secret, label, label_context, dst, algorithm))
}

// finished_verify checks a Finished message against the transcript.
@(require_results)
finished_verify :: proc(message: []u8, traffic_secret: [32]u8, transcript_hash: [32]u8) -> Error {
	return finished_error(engine_finished_verify(message, traffic_secret, transcript_hash))
}

// server_hello_decode parses a ServerHello.
@(require_results)
server_hello_decode :: proc(wire: []u8, allow_psk: bool = false) -> (Server_Hello, Error) {
	r0, failure := engine_server_hello_decode(wire, allow_psk)
	return r0, socket_server_hello_decode_error(failure)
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
server_certificates_parse :: proc(message: []u8, allocator := context.allocator) -> (Server_Certificates, Error) {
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
	return authentication_error(engine_verify_server_certificates(certs, server_name, roots, now, allocator))
}

// verify_server_certificate_signature checks a CertificateVerify message against the transcript.
@(require_results)
verify_server_certificate_signature :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	transcript_hash: [32]u8,
) -> Error {
	return authentication_error(engine_verify_server_certificate_signature(certs, message, transcript_hash))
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
record_open :: proc(state: ^Record_Protection, dst: []u8, wire: []u8) -> (TLS_Content_Type, []u8, Error) {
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

@(private, require_results)
quic_secret_error :: proc(failure: Quic_Secret_Error) -> Error {
	switch failure.kind {
	case .None:
		return nil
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
	case .Malformed:
		return Protocol_Error.Decode_Error
	case .Unsupported:
		return Protocol_Error.Handshake_Failure
	case .Authentication_Failed:
		return failed(socket_authentication_error(failure.authentication))
	case .Finished_Failed:
		return Protocol_Error.Decrypt_Error
	case .Derivation_Failed:
	}
	return Protocol_Error.Internal_Error
}

@(private, require_results)
key_schedule_error :: proc(failure: Key_Schedule_Error) -> Error {
	if failure == .None {
		return nil
	}
	return Protocol_Error.Internal_Error
}

@(private, require_results)
finished_error :: proc(failure: Finished_Error) -> Error {
	switch failure {
	case .None:
		return nil
	case .Unexpected_Handshake_Type:
		return Protocol_Error.Unexpected_Message
	case .Verification_Failed:
		return Protocol_Error.Decrypt_Error
	case .Destination_Undersized:
		return io.Error.Short_Buffer
	case .Invalid_Length:
		return Protocol_Error.Decode_Error
	}
	return Protocol_Error.Internal_Error
}

@(private, require_results)
client_hello_encode_error :: proc(failure: Client_Hello_Error) -> Error {
	#partial switch failure {
	case .None:
		return nil
	case .Invalid_Server_Name:
		return General_Error.Invalid_SNI_Hostname
	case .Destination_Undersized:
		return io.Error.Short_Buffer
	}
	return General_Error.Invalid_Config
}

// The Socket's mappers are written for failures; these also take none.
@(private, require_results)
client_hello_send_error :: proc(failure: Client_Hello_Send_Error) -> Error {
	if failure.kind == .None {
		return nil
	}
	return socket_client_hello_error(failure)
}

@(private, require_results)
authentication_error :: proc(failure: Authentication_Error) -> Error {
	if failure.kind == .None {
		return nil
	}
	return socket_authentication_error(failure)
}

@(private, require_results)
record_protection_error :: proc(failure: Record_Protection_Error) -> Error {
	if failure == .None {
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

@(private)
Quic_Secret_Kind :: enum {
	None,
	Invalid_Input,
	Early_Data_Disabled,
	Invalid_ALPN,
	Transcript_Mismatch,
	Parameters_Missing,
	Parameters_Oversized,
	Malformed,
	Unsupported,
	Derivation_Failed,
	Authentication_Failed,
	Finished_Failed,
}

@(private)
Quic_Secret_Error :: struct {
	kind:           Quic_Secret_Kind,
	authentication: Authentication_Error,
	schedule:       Key_Schedule_Error,
	hello:          Server_Hello_Error,
	finished:       Finished_Error,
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
}

@(private)
QUIC_EXTENSION_EARLY_DATA :: u16(42)

@(private)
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
@(private)
engine_quic_packet_keys_derive :: proc(
	traffic_secret: [32]u8,
	level: Quic_Secret_Level,
) -> (
	keys: Quic_Direction_Keys,
	err: Quic_Secret_Error,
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
	if schedule != .None {
		return {}, {kind = .Derivation_Failed, schedule = schedule}
	}
	return local, {}
}

// early_secret is HKDF-Extract(0, PSK), not the resumption PSK and not packet
// keys. A nil policy, or a ClientHello that did not offer early_data, refuses
// 0-RTT and produces no key bytes. The secret is erased either way.
@(private)
engine_quic_early_packet_keys :: proc(
	early_secret: [32]u8,
	policy: ^Early_Data_Policy = nil,
	client_hello: []u8 = nil,
) -> (
	keys: Quic_Direction_Keys,
	err: Quic_Secret_Error,
) {
	secret := early_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	if policy == nil ||
	   policy.allow == nil ||
	   len(client_hello) == 0 ||
	   resumption_extension_offset(client_hello, EXTENSION_EARLY_DATA) < 0 {
		return {}, {kind = .Early_Data_Disabled}
	}
	if !schedule_message_valid(client_hello, .Client_Hello) {
		return {}, {kind = .Malformed}
	}
	local: Quic_Direction_Keys
	defer quic_direction_keys_clear(&local)
	hash := quic_hash(client_hello)
	defer crypto.zero_explicit(&hash, size_of(hash))
	schedule_expand(.SHA256, secret[:], "c e traffic", hash[:], local.secret[:])
	if schedule := quic_expand_aead(&local); schedule != .None {
		return {}, {kind = .Derivation_Failed, schedule = schedule}
	}
	return local, {}
}

// Handshake keys from CH||SH. local_parameters must be the exact
// quic_transport_parameters extension payload inside client_hello.
// Certificate and Finished checks are not done here; these keys are unauthenticated.
@(private)
engine_quic_handshake_secrets :: proc(
	shared_secret: [32]u8,
	client_hello, server_hello, local_parameters: []u8,
	session: ^Session = nil,
	early_allowed: bool = false,
) -> (
	keys: Quic_Handshake_Keys,
	err: Quic_Secret_Error,
) {
	shared := shared_secret
	defer crypto.zero_explicit(&shared, size_of(shared))
	local: Quic_Handshake_Keys
	defer quic_handshake_keys_clear(&local)
	if len(local_parameters) > SERVER_QUIC_PARAMETERS_CAP {
		return {}, {kind = .Parameters_Oversized}
	}
	if e := quic_client_hello_policy(client_hello, local_parameters, early_allowed); e.kind != .None {
		return {}, e
	}
	hello, hello_error := engine_server_hello_decode(server_hello, session != nil)
	defer crypto.zero_explicit(&hello, size_of(hello))
	if hello_error != .None {
		kind: Quic_Secret_Kind = .Malformed
		if hello_error == .Hello_Retry_Unsupported || hello_error == .Unsupported_Extension {
			kind = .Unsupported
		}
		return {}, {kind = kind, hello = hello_error}
	}
	psk: []u8
	if hello.psk_selected {
		if session == nil || !session.usable {
			return {}, {kind = .Invalid_Input}
		}
		psk = session.psk[:]
	}
	secrets, schedule := handshake_secrets_derive(shared, client_hello, server_hello, nil, psk)
	defer crypto.zero_explicit(&secrets, size_of(secrets))
	if schedule != .None {
		return {}, {kind = .Derivation_Failed, schedule = schedule}
	}
	local.handshake_secret = secrets.handshake_secret
	client, client_error := engine_quic_packet_keys_derive(secrets.client_traffic_secret, .Handshake)
	defer quic_direction_keys_clear(&client)
	if client_error.kind != .None {
		return {}, client_error
	}
	server, server_error := engine_quic_packet_keys_derive(secrets.server_traffic_secret, .Handshake)
	defer quic_direction_keys_clear(&server)
	if server_error.kind != .None {
		return {}, server_error
	}
	local.client = client
	local.server = server
	return local, {}
}

// Server authentication uses the existing certificate, signature and Finished
// checks. peer_parameters must equal the extension inside EncryptedExtensions.
// Success also returns the client Finished message (handshake keys, not 1-RTT).
@(private)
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
	err: Quic_Secret_Error,
) {
	secret := handshake_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	local: Quic_Application_Keys
	finished_message: [FINISHED_MESSAGE_SIZE]u8
	defer quic_application_keys_clear(&local)
	defer crypto.zero_explicit(&finished_message, size_of(finished_message))
	if crypto.is_zero_constant_time(secret[:]) == 1 {
		return {}, {}, {kind = .Derivation_Failed}
	}
	if len(local_parameters) > SERVER_QUIC_PARAMETERS_CAP || len(peer_parameters) > SERVER_QUIC_PARAMETERS_CAP {
		return {}, {}, {kind = .Parameters_Oversized}
	}
	if e := quic_client_hello_policy(client_hello, local_parameters); e.kind != .None {
		return {}, {}, e
	}
	messages: [4][]u8
	if !quic_split_messages(handshake_messages, messages[:]) {
		return {}, {}, {kind = .Malformed}
	}
	if messages[0][0] != u8(Handshake_Type.Encrypted_Extensions) ||
	   messages[1][0] != u8(Handshake_Type.Certificate) ||
	   messages[2][0] != u8(Handshake_Type.Certificate_Verify) ||
	   messages[3][0] != u8(Handshake_Type.Finished) {
		return {}, {}, {kind = .Unsupported}
	}
	if e := quic_encrypted_extensions_policy(messages[0], peer_parameters); e.kind != .None {
		return {}, {}, e
	}
	certs, auth := engine_server_certificates_parse(messages[1], allocator)
	defer server_certificates_destroy(&certs, allocator)
	if auth.kind != .None {
		return {}, {}, {kind = .Authentication_Failed, authentication = auth}
	}
	auth = engine_verify_server_certificates(&certs, server_name, roots, now, allocator)
	if auth.kind != .None {
		return {}, {}, {kind = .Authentication_Failed, authentication = auth}
	}
	through_certificate := quic_hash(client_hello, server_hello, messages[0], messages[1])
	auth = engine_verify_server_certificate_signature(&certs, messages[2], through_certificate)
	crypto.zero_explicit(&through_certificate, size_of(through_certificate))
	if auth.kind != .None {
		return {}, {}, {kind = .Authentication_Failed, authentication = auth}
	}
	through_verify := quic_hash(client_hello, server_hello, messages[0], messages[1], messages[2])
	server_traffic := quic_server_traffic(secret, client_hello, server_hello)
	defer crypto.zero_explicit(&server_traffic, size_of(server_traffic))
	finished := engine_finished_verify(messages[3], server_traffic, through_verify)
	crypto.zero_explicit(&through_verify, size_of(through_verify))
	if finished != .None {
		return {}, {}, {kind = .Finished_Failed, finished = finished}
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
	n, finished_error := finished_encode(finished_message[:], client_traffic, through_server_finished)
	if finished_error != .None || n != FINISHED_MESSAGE_SIZE {
		return {}, {}, {kind = .Finished_Failed, finished = finished_error}
	}
	application := application_secrets_derive(secret, through_server_finished)
	defer crypto.zero_explicit(&application, size_of(application))
	client, client_error := engine_quic_packet_keys_derive(application.client_traffic_secret, .Application)
	defer quic_direction_keys_clear(&client)
	if client_error.kind != .None {
		return {}, {}, client_error
	}
	server, server_error := engine_quic_packet_keys_derive(application.server_traffic_secret, .Application)
	defer quic_direction_keys_clear(&server)
	if server_error.kind != .None {
		return {}, {}, server_error
	}
	local.client = client
	local.server = server
	return local, finished_message, {}
}

@(private)
quic_expand_aead :: proc(keys: ^Quic_Direction_Keys) -> Key_Schedule_Error {
	if e := engine_hkdf_expand_label(keys.secret[:], "quic key", nil, keys.key[:]); e != .None {
		return e
	}
	if e := engine_hkdf_expand_label(keys.secret[:], "quic iv", nil, keys.iv[:]); e != .None {
		return e
	}
	return engine_hkdf_expand_label(keys.secret[:], "quic hp", nil, keys.hp[:])
}

@(private)
quic_server_traffic :: proc(handshake_secret: [32]u8, client_hello, server_hello: []u8) -> [32]u8 {
	return quic_traffic(handshake_secret, "s hs traffic", client_hello, server_hello)
}

@(private)
quic_client_traffic :: proc(handshake_secret: [32]u8, client_hello, server_hello: []u8) -> [32]u8 {
	return quic_traffic(handshake_secret, "c hs traffic", client_hello, server_hello)
}

@(private)
quic_traffic :: proc(handshake_secret: [32]u8, label: string, client_hello, server_hello: []u8) -> [32]u8 {
	hash := quic_hash(client_hello, server_hello)
	defer crypto.zero_explicit(&hash, size_of(hash))
	secret := handshake_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	out: [32]u8
	schedule_expand(.SHA256, secret[:], label, hash[:], out[:])
	return out
}

@(private)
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

@(private)
quic_client_hello_policy :: proc(message, parameters: []u8, allow_early: bool = false) -> Quic_Secret_Error {
	at, end, e := quic_client_hello_extensions(message)
	if e.kind != .None {
		return e
	}
	return quic_scan_extensions(message[at:end], parameters, true, allow_early)
}

@(private)
quic_encrypted_extensions_policy :: proc(message, parameters: []u8, allow_early: bool = false) -> Quic_Secret_Error {
	if len(message) < 6 || message[0] != u8(Handshake_Type.Encrypted_Extensions) {
		return {kind = .Malformed}
	}
	if handshake_body_size(message) + 4 != len(message) {
		return {kind = .Malformed}
	}
	ext_len := int(hello_u16(message, 4))
	if ext_len != len(message) - 6 {
		return {kind = .Malformed}
	}
	return quic_scan_extensions(message[6:], parameters, false, allow_early)
}

@(private)
quic_client_hello_extensions :: proc(message: []u8) -> (at, end: int, err: Quic_Secret_Error) {
	if len(message) < 4 || message[0] != u8(Handshake_Type.Client_Hello) {
		return 0, 0, {kind = .Malformed}
	}
	if handshake_body_size(message) + 4 != len(message) {
		return 0, 0, {kind = .Malformed}
	}
	at = 4
	if len(message) - at < 35 {
		return 0, 0, {kind = .Malformed}
	}
	at += 34 // legacy_version + random
	sid := int(message[at])
	at += 1
	if sid > len(message) - at {
		return 0, 0, {kind = .Malformed}
	}
	at += sid
	if len(message) - at < 2 {
		return 0, 0, {kind = .Malformed}
	}
	cs := int(hello_u16(message, at))
	at += 2
	if cs > len(message) - at {
		return 0, 0, {kind = .Malformed}
	}
	at += cs
	if len(message) - at < 1 {
		return 0, 0, {kind = .Malformed}
	}
	comp := int(message[at])
	at += 1
	if comp > len(message) - at {
		return 0, 0, {kind = .Malformed}
	}
	at += comp
	if len(message) - at < 2 {
		return 0, 0, {kind = .Malformed}
	}
	ext := int(hello_u16(message, at))
	at += 2
	if ext != len(message) - at {
		return 0, 0, {kind = .Malformed}
	}
	return at, len(message), {}
}

@(private)
quic_scan_extensions :: proc(data, parameters: []u8, offer: bool, allow_early: bool = false) -> Quic_Secret_Error {
	seen: [32]u16
	seen_n := 0
	have_alpn, have_parameters := false, false
	at := 0
	for at < len(data) {
		if len(data) - at < 4 {
			return {kind = .Malformed}
		}
		kind := hello_u16(data, at)
		size := int(hello_u16(data, at + 2))
		at += 4
		if size > len(data) - at {
			return {kind = .Malformed}
		}
		if seen_n == len(seen) {
			return {kind = .Malformed}
		}
		for previous in seen[:seen_n] {
			if previous == kind {
				return {kind = .Malformed}
			}
		}
		seen[seen_n] = kind
		seen_n += 1
		payload := data[at:at + size]
		at += size
		switch kind {
		case QUIC_EXTENSION_EARLY_DATA:
			if !allow_early || size != 0 {
				return {kind = .Early_Data_Disabled}
			}
		case QUIC_EXTENSION_PARAMETERS:
			if size > SERVER_QUIC_PARAMETERS_CAP {
				return {kind = .Parameters_Oversized}
			}
			if len(payload) != len(parameters) ||
			   (len(payload) > 0 && crypto.compare_constant_time(payload, parameters) != 1) {
				return {kind = .Transcript_Mismatch}
			}
			have_parameters = true
		case u16(Extension_Type.Application_Layer_Protocol_Negotiation):
			if kind := quic_alpn_exact_h3(payload, offer); kind != .None {
				return {kind = kind}
			}
			have_alpn = true
		}
	}
	if !have_parameters {
		return {kind = .Parameters_Missing}
	}
	if !have_alpn {
		return {kind = .Invalid_ALPN}
	}
	return {}
}

@(private)
quic_alpn_exact_h3 :: proc(payload: []u8, offer: bool) -> Quic_Secret_Kind {
	if len(payload) < 2 {
		return .Malformed
	}
	list := int(hello_u16(payload, 0))
	if list != len(payload) - 2 {
		return .Malformed
	}
	names: [1]string
	count := 0
	at := 2
	for at < len(payload) {
		n := int(payload[at])
		at += 1
		if n == 0 || n > len(payload) - at {
			return .Malformed
		}
		if count == len(names) {
			return .Invalid_ALPN
		}
		names[count] = string(payload[at:at + n])
		count += 1
		at += n
	}
	if at != len(payload) {
		return .Malformed
	}
	if engine_alpn_transport_offers(.QUIC, names[:count]) != .None {
		return .Invalid_ALPN
	}
	if !offer && (count != 1 || names[0] != ALPN_H3) {
		return .Invalid_ALPN
	}
	return .None
}

@(private)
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
@(private)
engine_quic_application_secrets_mutual :: proc(
	handshake_secret: [32]u8,
	client_hello, server_hello, handshake_messages: []u8,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	local_parameters, peer_parameters: []u8,
	identity: ^credential_store.Store,
	allocator: mem.Allocator,
	identity_lease: ^credential_store.Lease = nil,
	session: ^Session = nil,
	early_allowed: bool = false,
) -> (
	keys: Quic_Application_Keys,
	client_flight: []u8,
	err: Quic_Secret_Error,
) {
	secret := handshake_secret
	defer crypto.zero_explicit(&secret, size_of(secret))
	if crypto.is_zero_constant_time(secret[:]) == 1 {
		return {}, nil, {kind = .Derivation_Failed}
	}
	if len(local_parameters) > SERVER_QUIC_PARAMETERS_CAP || len(peer_parameters) > SERVER_QUIC_PARAMETERS_CAP {
		return {}, nil, {kind = .Parameters_Oversized}
	}
	if e := quic_client_hello_policy(client_hello, local_parameters, early_allowed); e.kind != .None {
		return {}, nil, e
	}
	messages: [5][]u8
	count, at := 0, 0
	for at < len(handshake_messages) {
		if count == len(messages) || len(handshake_messages) - at < 4 {
			return {}, nil, {kind = .Malformed}
		}
		n := 4 + handshake_body_size(handshake_messages[at:])
		if n > len(handshake_messages) - at {
			return {}, nil, {kind = .Malformed}
		}
		messages[count] = handshake_messages[at:at + n]
		count += 1
		at += n
	}
	hello, hello_error := engine_server_hello_decode(server_hello, session != nil)
	defer crypto.zero_explicit(&hello, size_of(hello))
	if hello_error != .None {
		return {}, nil, {kind = .Malformed}
	}
	resumed := hello.psk_selected && session != nil && session.usable
	if count < 2 || messages[0][0] != 8 || resumed && count != 2 || !resumed && count < 4 {
		return {}, nil, {kind = .Malformed}
	}
	if e := quic_encrypted_extensions_policy(messages[0], peer_parameters, early_allowed); e.kind != .None {
		return {}, nil, e
	}
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	defer crypto.zero_explicit(&transcript, size_of(transcript))
	transcript_update(&transcript, client_hello)
	transcript_update(&transcript, server_hello)
	transcript_update(&transcript, messages[0])
	requested := count == 5
	cert_at := 1
	schemes: [32]u16
	scheme_count := 0
	if !resumed {
		if requested {
			request := messages[1]
			parsed, e := client_certificate_request_schemes(request)
			if e.kind != .None {
				return {}, nil, {kind = .Malformed}
			}
			schemes = parsed.schemes
			scheme_count = parsed.count
			transcript_update(&transcript, request)
			cert_at = 2
		}
		if messages[cert_at][0] != 11 || messages[cert_at + 1][0] != 15 || messages[cert_at + 2][0] != 20 {
			return {}, nil, {kind = .Unsupported}
		}
		certs, ae := engine_server_certificates_parse(messages[cert_at], allocator)
		defer server_certificates_destroy(&certs, allocator)
		if ae.kind != .None {
			return {}, nil, {kind = .Authentication_Failed, authentication = ae}
		}
		if ae = engine_verify_server_certificates(&certs, server_name, roots, now, allocator); ae.kind != .None {
			return {}, nil, {kind = .Authentication_Failed, authentication = ae}
		}
		transcript_update(&transcript, messages[cert_at])
		if ae = engine_verify_server_certificate_signature(&certs, messages[cert_at + 1], transcript_snapshot(&transcript));
		   ae.kind != .None {
			return {}, nil, {kind = .Authentication_Failed, authentication = ae}
		}
		transcript_update(&transcript, messages[cert_at + 1])
	}
	finished_at := cert_at + 2
	if resumed {
		finished_at = 1
	}
	if messages[finished_at][0] != 20 {
		return {}, nil, {kind = .Malformed}
	}
	server_traffic := quic_server_traffic(secret, client_hello, server_hello)
	defer crypto.zero_explicit(&server_traffic, size_of(server_traffic))
	if e := engine_finished_verify(messages[finished_at], server_traffic, transcript_snapshot(&transcript)); e != .None {
		return {}, nil, {kind = .Finished_Failed, finished = e}
	}
	transcript_update(&transcript, messages[finished_at])
	application := application_secrets_derive(secret, transcript_snapshot(&transcript))
	defer crypto.zero_explicit(&application, size_of(application))
	local: Quic_Application_Keys
	defer quic_application_keys_clear(&local)
	client, ce := engine_quic_packet_keys_derive(application.client_traffic_secret, .Application)
	defer quic_direction_keys_clear(&client)
	if ce.kind != .None {
		return {}, nil, ce
	}
	server, se := engine_quic_packet_keys_derive(application.server_traffic_secret, .Application)
	defer quic_direction_keys_clear(&server)
	if se.kind != .None {
		return {}, nil, se
	}
	local = {
		client = client,
		server = server,
	}
	auth: []u8
	if requested {
		wire, e := client_authentication_flight(
			identity,
			schemes[:scheme_count],
			&transcript,
			allocator,
			identity_lease,
		)
		if e.kind != .None {
			return {}, nil, {kind = .Authentication_Failed, authentication = e.authentication}
		}
		auth = wire
	}
	defer if raw_data(auth) != nil {
		crypto.zero_explicit(raw_data(auth), len(auth))
		delete(auth, allocator)
	}
	flight, e := make([]u8, len(auth) + FINISHED_MESSAGE_SIZE, allocator)
	if e != nil {
		return {}, nil, {kind = .Derivation_Failed}
	}
	copy(flight, auth)
	client_traffic := quic_client_traffic(secret, client_hello, server_hello)
	defer crypto.zero_explicit(&client_traffic, size_of(client_traffic))
	n, fe := finished_encode(flight[len(auth):], client_traffic, transcript_snapshot(&transcript))
	if fe != .None || n != FINISHED_MESSAGE_SIZE {
		crypto.zero_explicit(raw_data(flight), len(flight))
		delete(flight, allocator)
		return {}, nil, {kind = .Finished_Failed, finished = fe}
	}
	transcript_update(&transcript, flight[len(auth):])
	hash := transcript_snapshot(&transcript)
	schedule_expand(.SHA256, application.master_secret[:], "res master", hash[:], local.resumption_master[:])
	local.early_accepted = quic_ee_has_early(messages[0])
	if local.early_accepted && !resumed {
		crypto.zero_explicit(raw_data(flight), len(flight))
		delete(flight, allocator)
		return {}, nil, {kind = .Malformed}
	}
	return local, flight, {}
}

@(private)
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
	server_name:        string,
	roots:              []^x509.Certificate,
	identity:           ^credential_store.Store,
	identity_lease:     ^credential_store.Lease,
	profile:            []u8,
	local_profile:      []u8,
	port:               u16,
	roots_identity:     [32]u8,
	has_roots_identity: bool,
}

@(private)
quic_scope_identity :: proc(scope: Quic_Session_Scope) -> (identity: [32]u8, present, valid: bool) {
	if scope.identity == nil {
		return {}, false, scope.identity_lease == nil
	}
	lease: credential_store.Lease
	if scope.identity_lease != nil {
		lease = scope.identity_lease^
	} else {
		l, e := credential_store.acquire(scope.identity)
		if e.kind != .None {
			return {}, true, false
		}
		lease = l
		defer _ = credential_store.release(scope.identity, &lease)
		f, fe := credential_store.fingerprint(scope.identity, lease)
		return f, true, fe.kind == .None
	}
	f, fe := credential_store.fingerprint(scope.identity, lease)
	return f, true, fe.kind == .None
}

@(private)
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

quic_session_scope_matches :: proc(session: ^Session, scope: Quic_Session_Scope, now: time.Time) -> bool {
	if !session_offerable(session, scope.server_name, now) ||
	   !session.is_quic ||
	   session.quic_port != scope.port ||
	   session.alpn_len != 2 ||
	   string(session.alpn[:2]) != "h3" ||
	   session.quic_profile_len < 0 ||
	   session.quic_profile_len > len(session.quic_profile) {
		return false
	}
	identity, present, valid := quic_scope_identity(scope)
	return valid &&
		session.has_client_identity == present &&
		(!present || identity == session.client_identity) &&
		session.roots_identity == quic_scope_roots(scope)
}

// Append after QUIC transport parameters; pre_shared_key remains the last
// extension. A nil session advertises psk_dhe_ke for later ticket issuance.
@(private)
engine_quic_client_hello_offer :: proc(
	dst: []u8,
	hello_len: int,
	session: ^Session,
	scope: Quic_Session_Scope,
	now: time.Time,
	early: bool = false,
) -> (
	int,
	Quic_Secret_Error,
) {
	if hello_len < 0 || hello_len > len(dst) {
		return hello_len, {kind = .Invalid_Input}
	}
	if session != nil {
		if !quic_session_scope_matches(session, scope, now) ||
		   early && (!session.saw_early_data || session.early_data_max != max(u32) || session.quic_profile_len == 0) {
			return hello_len, {kind = .Invalid_Input}
		}
		n, ok := resumption_client_hello_offer(dst, hello_len, session, now, early)
		if !ok {
			return hello_len, {kind = .Malformed}
		}
		return n, {}
	}
	layout, valid := client_hello_layout_decode(dst[:hello_len])
	if !valid || hello_len + 6 > len(dst) {
		return hello_len, {kind = .Malformed}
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
@(private)
engine_quic_session_remember :: proc(
	session: ^Session,
	master: [32]u8,
	message: []u8,
	scope: Quic_Session_Scope,
	now: time.Time,
) -> Quic_Secret_Error {
	if len(scope.profile) > SERVER_EARLY_CONTEXT_MAX {
		return {kind = .Parameters_Oversized}
	}
	next: Session
	if !session_remember(&next, master, message, scope.server_name, now) {
		return {kind = .Malformed}
	}
	if next.saw_early_data && next.early_data_max != max(u32) {
		session_clear(&next)
		return {kind = .Malformed}
	}
	identity, present, valid := quic_scope_identity(scope)
	if !valid {
		session_clear(&next)
		return {kind = .Invalid_Input}
	}
	next.is_quic = true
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

quic_session_early_scope_matches :: proc(session: ^Session, scope: Quic_Session_Scope, now: time.Time) -> bool {
	return quic_session_scope_matches(session, scope, now) &&
		session.quic_local_profile == ticket_hash(scope.local_profile) &&
		session.saw_early_data &&
		session.early_data_max == max(u32) &&
		session.quic_profile_len > 0
}
