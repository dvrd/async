package tls

import "base:runtime"
import "core:bytes"
import "core:crypto"
import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/hash"
import "core:crypto/rsa"
import "core:crypto/x509"
import "core:mem"
import transport "core:net"
import "core:time"

// Authenticated handshake orchestration

MAX_SERVER_FLIGHT_SIZE :: 1 << 20

// Authenticate the server, verify Finished, then send our Finished before
// allowing application bytes. Repeated successful calls perform no I/O.
// Certificate authentication is unchanged. An offered session may resume with
// psk_dhe_ke. Early data is refused unless Config.early_data is set. That
// policy is not installed as 0-RTT keys on this path.
engine_handshake :: proc(conn: ^Conn) -> Error {
	return handshake_until_internal(conn, {})
}

// Authenticates within the earlier of the configured handshake budget and the
// caller's absolute deadline. Zero preserves handshake's existing behavior.
// Synchronous callbacks cannot be interrupted; expiry is checked on return.
// An established connection returns nil at once, whatever the deadline.
engine_handshake_until :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	if conn != nil && conn.phase == .Established do return {}

	effective := deadline
	// Preserve one effective absolute cutoff, including for callbacks which
	// return success after the earlier configured handshake budget elapsed.
	if conn != nil {
		effective = handshake_cutoff(conn.config.handshake_timeout, deadline, time.now())
	}

	error := handshake_until_internal(conn, effective)

	if error != nil { return error }

	return handshake_until_check(conn, effective)
}

handshake_until_internal :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	if conn == nil do return .Invalid_State

	if conn.phase == .Established do return {}

	if conn.phase == .Failed {
		if conn.handshake_error != nil {
			return conn.handshake_error
		}

		return .Invalid_State
	}

	if conn.phase != .Handshake_Pending {
		return .Invalid_State
	}

	// A verifying client needs the name the chain must carry: path
	// validation checks no name for an empty one. Go refuses the same
	// configuration ("either ServerName or InsecureSkipVerify must be
	// specified"). A Config passed validation with a name; a Socket takes its
	// host name as given, so this is where an empty one stops, before any I/O.
	if len(conn.config.server_name) == 0 && !conn.config.insecure_skip_verify {
		return handshake_fail(conn, .Invalid_SNI_Hostname)
	}

	deadlines_set, deadline_error := handshake_deadline_start_until(conn, deadline)

	if deadline_error != nil do return deadline_error

	defer {
		handshake_alert_flush(conn)
		if deadlines_set {
			transport.set_deadline(conn.transport, {})
		}
	}

	if error := handshake_until_check(conn, deadline); error != nil { return error }

	if hello_error := handshake_hello_exchange(conn); hello_error != nil {
		return hello_error
	}

	if conn.tls12.negotiated {
		return tls12_client_establish(conn)
	}

	// A stable bounded allocation keeps borrowed DER valid while parsing and
	// verifying the entire certificate chain. It is released before returning.
	flight_storage, allocation_error := make([]u8, MAX_SERVER_FLIGHT_SIZE, conn.allocator)

	if allocation_error != nil {
		return handshake_fail(conn, allocation_error)
	}

	defer delete(flight_storage, conn.allocator)
	if error := handshake_until_check(conn, deadline); error != nil { return error }

	flight, flight_error := handshake_server_flight_read(conn, flight_storage)

	if flight_error != nil do return flight_error
	if verify_error := engine_handshake_server_flight_verify(conn, flight); verify_error != nil {
		return verify_error
	}

	if error := handshake_until_check(conn, deadline); error != nil {
		return error
	}

	if finish_error := handshake_client_finished_send(conn); finish_error != nil {
		return finish_error
	}

	if error := handshake_until_check(conn, deadline); error != nil {
		return error
	}

	activation_error := handshake_application_activate(conn, deadlines_set)

	if activation_error == nil {
		deadlines_set = false
	}

	return activation_error
}

// The cutoff of a handshake that starts at now: the deadline, or now +
// timeout when timeout is set and ends sooner. Zero when deadline is zero.
handshake_cutoff :: proc(timeout: time.Duration, deadline, now: time.Time) -> time.Time {
	if deadline == (time.Time{}) {
		return deadline
	}

	if timeout > 0 && time.diff(now, deadline) > timeout {
		return time.time_add(now, timeout)
	}

	return deadline
}

handshake_deadline_start_until :: proc(conn: ^Conn, deadline: time.Time) -> (bool, Error) {
	deadlines_set := false

	if conn.transport.set_read_deadline != nil && conn.transport.set_write_deadline != nil {
		timeout := conn.config.handshake_timeout

		if timeout == 0 do timeout = 10 * time.Second

		now := time.now()
		selected := deadline

		if deadline == (time.Time{}) {
			// Only the legacy path establishes a relative deadline here.
			selected = time.time_add(now, timeout)
		} else if time.diff(now, deadline) <= 0 {
			return false, handshake_fail(
				conn,
				transport.Network_Error(transport.TCP_Recv_Error.Timeout),
			)
		}

		if err := transport.set_deadline(conn.transport, selected);
		   err != nil {
			transport.set_deadline(conn.transport, {})
			return false, handshake_fail(conn, err)
		}

		if deadline != (time.Time{}) && time.diff(time.now(), selected) <= 0 {
			transport.set_deadline(conn.transport, {})
			return false, handshake_fail(
				conn,
				transport.Network_Error(transport.TCP_Recv_Error.Timeout),
			)
		}

		deadlines_set = true
	} else if conn.config.handshake_timeout > 0 || deadline != (time.Time{}) {
		return false, handshake_fail(
			conn,
			transport.Network_Error(transport.Connection_Error.Deadline_Unsupported),
		)
	}

	return deadlines_set, {}
}

handshake_hello_exchange :: proc(conn: ^Conn) -> Error {
	if _, err := client_hello_send(conn); err != nil {
		return handshake_fail(conn, err)
	}

	if err := server_hello_read(conn); err != nil {
		return handshake_fail(conn, err)
	}

	if conn.phase == .Hello_Retry_Received {
		if _, err := client_hello_retry_send(conn); err != nil {
			return handshake_fail(conn, err)
		}

		if err := server_hello_read(conn); err != nil {
			return handshake_fail(conn, err)
		}
	}

	if conn.tls12.negotiated {
		return {}
	}

	if err := client_handshake_keys_init(conn); err != nil {
		return handshake_fail(conn, err)
	}

	return {}
}

handshake_server_flight_read :: proc(
	conn: ^Conn,
	flight_storage: []u8,
) -> (
	[]u8,
	Error,
) {
	storage: [MAX_CIPHERTEXT_SIZE]u8
	size := 0

	for conn.phase == .Handshake_Keys_Ready {
		content, err := handshake_record_read(conn, storage[:])

		if err != nil {
			return nil, handshake_fail(conn, err)
		}

		if len(content) > len(flight_storage) - size {
			return nil, handshake_fail(conn, .Server_Flight_Oversized)
		}

		copy(flight_storage[size:], content)
		size += len(content)
	}

	if conn.phase != .Server_Finished_Received {
		return nil, handshake_fail(conn, .Invalid_State)
	}

	return flight_storage[:size], {}
}

// Authenticates the complete server flight against the handshake secrets of
// conn. On success the transcript through server Finished is retained for the
// client's flight and for the application secrets.
engine_handshake_server_flight_verify :: proc(conn: ^Conn, flight: []u8) -> Error {
	transcript: Handshake_Transcript
	handshake_hello_transcript(conn, &transcript)

	at := 0
	encrypted_extensions, message_err := handshake_next_message(flight, &at, .Encrypted_Extensions)

	if message_err != nil {
		return handshake_fail(conn, message_err)
	}

	if conn.upstream_client {
		if check_error := socket_encrypted_extensions_check(
			encrypted_extensions,
			conn.config.server_name,
			conn.config.next_protos,
		);
		   check_error != nil {
			return handshake_fail(conn, check_error)
		}
	}

	allow_early :=
		conn.early_offered &&
		conn.config.early_data != nil &&
		conn.config.early_data.allow != nil
	selected, early_accepted, extension_error := encrypted_extensions_decode(
		encrypted_extensions,
		conn.config.server_name,
		conn.config.next_protos,
		allow_early,
	)
	if extension_error != nil {
		return handshake_fail(conn, extension_error)
	}

	// RFC 8446 section 4.2.10: a server accepts early data only with the
	// first PSK, whose key protects it.
	if early_accepted && !conn.psk_selected {
		return handshake_fail(conn, .Unsolicited_Extension)
	}

	transcript_update(&transcript, encrypted_extensions)

	// The ClientHello decided whether this handshake may resume: offered_session
	// is set exactly when it offered a PSK. A server that authenticates with
	// the PSK sends neither CertificateRequest nor Certificate (RFC 8446
	// sections 4.3.2 and 4.4.2).
	bound_session := conn.offered_session

	if conn.psk_selected && bound_session == nil {
		return handshake_fail(conn, .Unsolicited_Extension)
	}

	// RFC 8446 section 4.2.10: 0-RTT needs the ALPN of the ticket; a 1-RTT resumption may select
	// another.
	if early_accepted && string(selected) != string(bound_session.alpn[:bound_session.alpn_len]) {
		return handshake_fail(conn, .Malformed_Message)
	}

	if conn.psk_selected {
		if at >= len(flight) || flight[at] != u8(Handshake_Type.Finished) {
			return handshake_fail(conn, .Unexpected_Handshake_Message)
		}

		// The resumed session vouches for the certificate it verified.
		conn.peer_not_after = bound_session.peer_not_after
	} else {
		if at < len(flight) && flight[at] == u8(Handshake_Type.Certificate_Request) {
			request, e := handshake_next_message(flight, &at, .Certificate_Request)

			if e != nil {
				return handshake_fail(conn, e)
			}

			if conn.upstream_client {
				// Upstream answers any well-formed request with no certificate.
				if e = socket_certificate_request_check(request); e != nil {
					return handshake_fail(conn, e)
				}

				conn.client_auth_requested = true
				conn.client_auth_context_size = copy(
					conn.client_auth_context[:],
					request[5:][:request[4]],
				)
			} else if e = client_auth_request_decode(conn, request); e != nil {
				return handshake_fail(conn, e)
			}

			transcript_update(&transcript, request)
		}

		if cert_error := handshake_flight_certificates_verify(conn, flight, &at, &transcript);
		   cert_error != nil {
			return cert_error
		}
	}

	if finished_error := handshake_flight_finished_verify(conn, flight, &at, &transcript);
	   finished_error != nil {
		return finished_error
	}

	// The flight buffer is released by the async driver before Finished is sent.
	// Retain a bounded owned copy, still hidden until authentication completes.
	copy(conn.alpn_selected[:], selected)
	conn.alpn_selected_size = len(selected)
	conn.server_finished_transcript = transcript
	conn.application_transcript = transcript
	conn.have_server_finished_transcript = true
	if conn.early_offered {
		conn.early_accepted = early_accepted
		conn.early_rejected = !early_accepted
	}

	return {}
}

// Hash of the suite over message_hash/HRR (after a retry), ClientHello and
// ServerHello: the transcript the handshake traffic secrets are bound to.
handshake_hello_transcript :: proc(conn: ^Conn, transcript: ^Handshake_Transcript) {
	transcript_init(transcript, cipher_suite_hash(conn.server_parameters.cipher_suite))
	transcript_update(transcript, conn.retry_transcript[:conn.retry_transcript_size])
	transcript_update(transcript, handshake_effective_client_hello(conn))
	transcript_update(transcript, conn.server_hello[:conn.server_hello_size])
}

handshake_flight_certificates_verify :: proc(
	conn: ^Conn,
	flight: []u8,
	at: ^int,
	transcript: ^Handshake_Transcript,
) -> Error {
	certificate, certificate_message_err := handshake_next_message(flight, at, .Certificate)

	if certificate_message_err != nil {
		return handshake_fail(conn, certificate_message_err)
	}

	certs, auth_err := engine_server_certificates_parse(certificate, conn.allocator)

	if auth_err != nil {
		return handshake_fail(conn, auth_err)
	}

	defer server_certificates_destroy(&certs, conn.allocator)
	if !conn.config.insecure_skip_verify {
		// Upstream's client verifies the chain for the name exactly as given.
		err: Error
		if conn.upstream_client {
			if len(conn.config.server_name) == 0 {
				return handshake_fail(conn, .Invalid_SNI_Hostname)
			}

			if usage := leaf_signature_usage(&certs); usage != nil {
				err = usage
			} else {
				err = verify_server_chain(
					&certs,
					conn.config.server_name,
					conn.config.root_cas,
					time.now(),
					conn.allocator,
				)
			}

		} else {
			err = engine_verify_server_certificates(
				&certs,
				conn.config.server_name,
				conn.config.root_cas,
				time.now(),
				conn.allocator,
			)
		}

		if err != nil {
			return handshake_fail(conn, err)
		}
	}

	if certs.count > 0 {
		conn.peer_not_after = certs.chain[0].not_after
	}

	transcript_update(transcript, certificate)
	return handshake_flight_signature_verify(conn, &certs, flight, at, transcript)
}

handshake_flight_signature_verify :: proc(
	conn: ^Conn,
	certs: ^Server_Certificates,
	flight: []u8,
	at: ^int,
	transcript: ^Handshake_Transcript,
) -> Error {
	certificate_verify, verify_message_err := handshake_next_message(
		flight,
		at,
		.Certificate_Verify,
	)
	if verify_message_err != nil {
		return handshake_fail(conn, verify_message_err)
	}

	digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
	digest := transcript_hash(transcript, digest_storage[:])
	schemes := client_offer_signature_schemes(conn.config.offer)

	if err := verify_certificate_signature(certs, certificate_verify, digest, true, schemes);
	   err != nil {
		return handshake_fail(conn, err)
	}

	transcript_update(transcript, certificate_verify)
	return {}
}

handshake_flight_finished_verify :: proc(
	conn: ^Conn,
	flight: []u8,
	at: ^int,
	transcript: ^Handshake_Transcript,
) -> Error {
	finished_message, finished_message_err := handshake_next_message(flight, at, .Finished)

	if finished_message_err != nil {
		return handshake_fail(conn, finished_message_err)
	}

	if at^ != len(flight) {
		return handshake_fail(conn, .Unexpected_Handshake_Message)
	}

	if conn.secrets.hash == .Invalid {
		return handshake_fail(conn, .Invalid_State)
	}

	if len(finished_message) != 4 + hash.DIGEST_SIZES[conn.secrets.hash] {
		return handshake_fail(conn, .Invalid_Finished_Length)
	}

	if !verify_connection_finished(&conn.secrets, transcript, finished_message[4:], true) {
		return handshake_fail(conn, .Verification_Failed)
	}

	transcript_update(transcript, finished_message)
	return {}
}

// Seals the client Finished over the transcript through the server Finished
// and any client authentication flight. The digest through this Finished is
// kept for the resumption master secret.
handshake_client_finished_encode :: proc(
	conn: ^Conn,
	wire: []u8,
) -> (
	int,
	Error,
) {
	if !conn.have_server_finished_transcript {
		return 0, handshake_fail(conn, .Invalid_State)
	}

	storage: [MAX_FINISHED_MESSAGE_SIZE]u8
	defer crypto.zero_explicit(&storage, size_of(storage))

	digest_size := hash.DIGEST_SIZES[conn.secrets.hash]
	client_finished := storage[:4 + digest_size]
	finished_header_encode(client_finished, digest_size)
	derive_connection_finished(
		&conn.secrets,
		&conn.server_finished_transcript,
		client_finished[4:],
		true,
	)

	through_finished := conn.server_finished_transcript
	transcript_update(&through_finished, client_finished)
	transcript_hash(&through_finished, conn.client_finished_hash[:])
	conn.have_client_finished_hash = true

	written, protection_err := engine_record_seal(
		&conn.handshake_send,
		wire,
		.Handshake,
		client_finished,
	)
	if protection_err != nil {
		return 0, handshake_fail(
			conn,
			.Seal_Failed,
		)
	}

	return written, {}
}

// The client's EndOfEarlyData record (RFC 8446 section 4.5): owed once the
// server accepted 0-RTT, that is answered early_data in its
// EncryptedExtensions. It is sealed under the client early traffic key of the
// PSK and the first ClientHello, ends the early data and precedes every
// record under the handshake key. It is sealed at sequence 0 of a fresh
// protection, which is right only because this client sends no 0-RTT records
// over TCP: a path that sends them must seal EndOfEarlyData under the same
// protection, after them (RFC 8446 section 5.3). The
// message enters the transcript of the client's second flight and Finished,
// not the application secrets, which end at server Finished. QUIC never sends
// it (RFC 9001 section 8.3) and does not come here. Returns 0 when nothing is
// owed.
handshake_end_of_early_data_encode :: proc(conn: ^Conn, wire: []u8) -> (int, Error) {
	if !conn.early_accepted {
		return 0, nil
	}

	// Early data is only offered in the first ClientHello and is refused by
	// a retry, so the early secret binds that ClientHello.
	psk := handshake_selected_psk(conn, conn.psk_selected)

	if len(psk) != 32 { return 0, handshake_fail(conn, .Invalid_State) }
	if conn.retry_client_hello_size != 0 { return 0, handshake_fail(conn, .Invalid_State) }
	if !conn.have_server_finished_transcript { return 0, handshake_fail(conn, .Invalid_State) }

	bound: Session
	bound.usable = true
	copy(bound.psk[:], psk)
	early_secret, ok := session_early_secret(&bound)
	crypto.zero_explicit(&bound, size_of(bound))
	defer crypto.zero_explicit(&early_secret, size_of(early_secret))
	if !ok {
		return 0, handshake_fail(conn, .Invalid_State)
	}

	hello: Handshake_Transcript
	transcript_init(&hello)
	transcript_update(&hello, conn.client_hello[:conn.client_hello_size])
	hello_hash := transcript_snapshot(&hello)
	traffic: [32]u8
	defer crypto.zero_explicit(&traffic, size_of(traffic))
	schedule_expand(.SHA256, early_secret[:], "c e traffic", hello_hash[:], traffic[:])

	protection: Record_Protection
	defer record_protection_clear(&protection)
	record_protection_init(&protection, conn.server_parameters.cipher_suite, traffic[:])

	message := END_OF_EARLY_DATA_MESSAGE
	written, seal_error := engine_record_seal(&protection, wire, .Handshake, message[:])

	if seal_error != nil {
		return 0, handshake_fail(conn, .Seal_Failed)
	}

	transcript_update(&conn.server_finished_transcript, message[:])
	return written, nil
}

END_OF_EARLY_DATA_MESSAGE :: [4]u8{ u8(Handshake_Type.End_Of_Early_Data), 0, 0, 0 }

handshake_client_finished_send :: proc(conn: ^Conn) -> Error {
	wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
	early_end: [RECORD_HEADER_SIZE + 4 + 1 + GCM_TAG_SIZE]u8
	early_end_size, early_end_error := handshake_end_of_early_data_encode(conn, early_end[:])

	if early_end_error != nil {
		return early_end_error
	}

	if e := client_auth_prepare(conn); e != nil {
		return handshake_fail(conn, e)
	}

	if size := handshake_ccs_encode(conn, wire[:]); size > 0 {
		if _, write_error := transport.write_all(conn.transport, wire[:size]); write_error != nil {
			return handshake_fail(conn, write_error)
		}
	}

	if early_end_size > 0 {
		if _, write_error := transport.write_all(conn.transport, early_end[:early_end_size]);
		   write_error != nil {
			return handshake_fail(conn, write_error)
		}
	}

	for conn.client_auth_offset < len(conn.client_auth_flight) {
		at := conn.client_auth_offset
		end := min(len(conn.client_auth_flight), at + MAX_PLAINTEXT_SIZE)
		n, e := engine_record_seal(
			&conn.handshake_send,
			wire[:],
			.Handshake,
			conn.client_auth_flight[at:end],
		)

		if e != nil {
			return handshake_fail(conn, .Seal_Failed)
		}

		if _, write_error := transport.write_all(conn.transport, wire[:n]); write_error != nil {
			return handshake_fail(conn, write_error)
		}

		conn.client_auth_offset = end
	}

	written, err := handshake_client_finished_encode(conn, wire[:])

	if err != nil {
		return err
	}

	_, send_err := transport.write_all(conn.transport, wire[:written])

	if send_err != nil {
		return handshake_fail(conn, send_err)
	}

	return {}
}

// Switches to the application traffic secrets once the client Finished left
// under the handshake keys: upstream's finished_connection_secrets takes the
// schedule to the master secret over the transcript through server Finished.
handshake_application_activate :: proc(
	conn: ^Conn,
	deadlines_set: bool,
) -> Error {
	if !conn.have_server_finished_transcript {
		return handshake_fail(conn, .Invalid_State)
	}

	if deadlines_set {
		if err := transport.set_deadline(conn.transport, {}); err != nil {
			return handshake_fail(conn, err)
		}
	}

	finished_connection_secrets(&conn.secrets, &conn.keys, &conn.application_transcript)
	resumption_capture(conn)

	resumption_master: []u8
	if conn.have_resumption_master {
		resumption_master = conn.resumption_master[:hash.DIGEST_SIZES[conn.keys.hash]]
	}

	application_init(&conn.application, &conn.secrets, resumption_master)
	handshake_keys_clear(conn)
	conn.phase = .Established
	conn.handshake_complete = true
	return {}
}

handshake_sni_offered :: proc(server_name: string) -> bool {
	// The ClientHello encoders leave SNI out for an IP literal and for no name.
	return len(server_name) > 0 && transport.parse_address(server_name) == nil
}

handshake_fail :: proc(conn: ^Conn, err: Error) -> Error {
	handshake_alert_stage(conn, err)
	conn.phase = .Failed
	alpn_clear(conn)
	conn.handshake_error = err
	conn.offered_session = nil
	conn.early_offered = false
	conn.early_accepted = false
	conn.early_rejected = false
	conn.early_effect_done = false
	handshake_keys_clear(conn)
	application_clear(&conn.application)
	return err
}

// Size of a sealed or plaintext alert record: TLS 1.3 adds the inner
// content type and the tag, TLS 1.2 the explicit nonce and the tag.
HANDSHAKE_ALERT_WIRE_SIZE :: RECORD_HEADER_SIZE + 2 + max(1 + GCM_TAG_SIZE, TLS12_GCM_OVERHEAD)

// RFC 8446 section 6.2: "Whenever an implementation encounters a fatal error
// condition, it SHOULD send an appropriate fatal alert". The fatal alert of
// the first failure is sealed here, while the handshake keys still exist
// (plaintext before them, and under the TLS 1.2 keys once the client's
// ChangeCipherSpec went out), and the driver writes it out. Every offer
// does this, as Go's client does; an alert the peer sent is not answered.
handshake_alert_stage :: proc(conn: ^Conn, err: Error) {
	if conn.alert_staged {
		return
	}

	conn.alert_staged = true

	description, plaintext, send := socket_handshake_alert(err, conn.peer_alerted)

	if !send {
		return
	}

	content := [2]u8{ u8(alert_to_level(description)), u8(description) }

	if conn.handshake_send.initialized && !plaintext {
		size, seal_error := engine_record_seal(
			&conn.handshake_send,
			conn.alert_wire[:],
			.Alert,
			content[:],
		)

		if seal_error == nil {
			conn.alert_size = size
		}

		return
	}

	if conn.tls12.send.initialized {
		size, seal_error := tls12_record_seal(
			&conn.tls12.send,
			conn.alert_wire[:],
			.Alert,
			content[:],
		)

		if seal_error == nil {
			conn.alert_size = size
		}

		return
	}

	header := record_header_encode(
		{ content_type = .Alert, legacy_version = LEGACY_TLS_1_2, length = len(content) },
	)
	copy(conn.alert_wire[:], header[:])
	copy(conn.alert_wire[RECORD_HEADER_SIZE:], content[:])
	conn.alert_size = RECORD_HEADER_SIZE + len(content)
}

// Best effort: the handshake has already failed.
handshake_alert_flush :: proc(conn: ^Conn) {
	if conn.alert_size == 0 {
		return
	}

	transport.write_all(conn.transport, conn.alert_wire[:conn.alert_size])
	conn.alert_size = 0
}

// ChangeCipherSpec of middlebox compatibility mode (RFC 8446 appendix D.4),
// which a ClientHello with a legacy session id turns on: sent once,
// immediately before the client's encrypted flight.
CHANGE_CIPHER_SPEC_RECORD :: [RECORD_HEADER_SIZE + 1]u8{
	u8(TLS_Content_Type.Change_Cipher_Spec),
	3,
	3,
	0,
	1,
	1,
}

// Writes the compatibility ChangeCipherSpec to dst when the offer of conn
// owes one; returns the bytes written.
handshake_ccs_encode :: proc(conn: ^Conn, dst: []u8) -> int {
	if conn.legacy_session_id_size == 0 || conn.ccs_sent {
		return 0
	}

	conn.ccs_sent = true
	record := CHANGE_CIPHER_SPEC_RECORD

	return copy(dst, record[:])
}

// Upstream's client accepts no ChangeCipherSpec before the ServerHello and a
// single one after it; the engine otherwise tolerates
// MAX_IGNORED_CHANGE_CIPHER_SPECS over both points together.
handshake_ccs_refused :: proc(conn: ^Conn) -> bool {
	if !conn.upstream_client {
		return false
	}

	if conn.phase != .Handshake_Keys_Ready || conn.ccs_received > 0 {
		return true
	}

	conn.ccs_received += 1
	return false
}

handshake_next_message :: proc(
	flight: []u8,
	at: ^int,
	expected: Handshake_Type,
) -> (
	[]u8,
	Error,
) {
	if at^ > len(flight) - 4 {
		return nil, .Malformed_Message
	}

	kind := flight[at^]

	if kind == cast(u8)Handshake_Type.Certificate_Request && expected != .Certificate_Request {
		return nil, .Client_Authentication_Unsupported
	}

	if kind != cast(u8)expected {
		return nil, .Unexpected_Handshake_Message
	}

	size := 4 + handshake_body_size(flight[at^:])

	if size > len(flight) - at^ {
		return nil, .Malformed_Message
	}

	message := flight[at^:][:size]
	at^ += size
	return message, {}
}

// Legacy no-ALPN validation keeps its exported signature and rejects unsolicited
// protocol selections. The shared decoder also handles configured offers.
engine_encrypted_extensions_validate :: proc(message: []u8, server_name: string) -> Error {
	_, _, error := encrypted_extensions_decode(message, server_name, nil, false)

	return error
}

encrypted_extensions_decode :: proc(
	message: []u8,
	server_name: string,
	offers: []string,
	allow_early: bool,
) -> (
	selected: []u8,
	early_accepted: bool,
	error: Error,
) {
	if len(message) < 6 {
		return nil, false, .Malformed_Message
	}

	extensions_size := cast(int)message[4] << 8 | cast(int)message[5]

	if extensions_size != len(message) - 6 {
		return nil, false, .Malformed_Message
	}

	at := 6
	name_seen, groups_seen, alpn_seen, early_seen: bool
	for at < len(message) {
		if len(message) - at < 4 {
			return nil, false, .Malformed_Message
		}

		kind := cast(u16)message[at] << 8 | cast(u16)message[at + 1]
		size := cast(int)message[at + 2] << 8 | cast(int)message[at + 3]
		at += 4
		if size > len(message) - at {
			return nil, false, .Malformed_Message
		}

		switch kind {
		case cast(u16)Extension_Type.Server_Name:
			if name_seen || size != 0 || !handshake_sni_offered(server_name) {
				return nil, false, .Malformed_Message
			}

			name_seen = true
		case cast(u16)Extension_Type.Supported_Groups:
			if groups_seen || size < 4 || size % 2 != 0 {
				return nil, false, .Malformed_Message
			}

			list_size := cast(int)message[at] << 8 | cast(int)message[at + 1]

			if list_size != size - 2 {
				return nil, false, .Malformed_Message
			}

			groups_seen = true
		case cast(u16)Extension_Type.Application_Layer_Protocol_Negotiation:
			if alpn_seen { return nil, false, .Malformed_Message }

			alpn_seen = true
			selected, error = alpn_selection_decode(message[at:at + size], offers)
			if error != nil { return nil, false, error }
		case 42:
			if early_seen || size != 0 {
				return nil, false, .Malformed_Message
			}

			early_seen = true
			if !allow_early {
				return nil, false, .Early_Data_Disabled
			}
		case:
			return nil, false, .Unexpected_Extension
		}

		at += size
	}

	return selected, early_seen, {}
}

// Initial ClientHello exchange

// First step of the handshake, not a completed TLS connection. A successful
// call leaves the connection awaiting ServerHello. Errors are terminal and
// cached: retrying must never send a second or partially repeated ClientHello.
engine_client_hello_prepare :: proc(conn: ^Conn) -> Error {
	if conn == nil do return .Invalid_State

	if conn.phase == .Failed {
		if conn.client_hello_error != nil {
			return conn.client_hello_error
		}

		return .Invalid_State
	}

	if conn.phase != .Handshake_Pending {
		return .Invalid_State
	}

	hello := Client_Hello {
		server_name = conn.config.server_name,
		alpn_protocols = conn.config.next_protos,
	}

	crypto.rand_bytes(hello.random[:])
	conn.tls12.client_random = hello.random

	// Every hello carries a random legacy session id: middlebox
	// compatibility mode (RFC 8446 appendix D.4), as Go's client sends it.
	crypto.rand_bytes(conn.legacy_session_id[:])
	conn.legacy_session_id_size = len(conn.legacy_session_id)
	conn.retry_group = .Unallocated_RESERVED

	clear_ephemeral_keys(&conn.ephemeral)
	if !init_ephemeral_keys(&conn.ephemeral, config_groups(&conn.config)) {
		return client_hello_fail(conn, .Failed_Key_Share_Generation)
	}

	// One flight offers TLS 1.3 and the two TLS 1.2 AES-GCM suites. The
	// TLS 1.3-only encoder stays available for tests and is not this path.
	conn.psk_offered = false
	conn.psk_selected = false
	conn.offered_session = nil
	session_clear(&conn.offered)
	conn.peer_not_after = {}
	conn.early_offered = false
	conn.early_accepted = false
	conn.early_rejected = false
	conn.early_effect_done = false
	size, encode_err := client_hello_offer_encode(conn, &hello)

	if encode_err != nil {
		return client_hello_fail(conn, encode_err)
	}

	if chosen := session_resume_candidate(conn, time.now()); chosen != nil {
		// Opt-in is the policy. Resumption alone does not install 0-RTT keys.
		early := conn.config.early_data != nil && conn.config.early_data.allow != nil &&
			chosen.saw_early_data && chosen.early_data_max > 0
		bound, offered := resumption_client_hello_offer(
			conn.client_hello[:],
			size,
			chosen,
			time.now(),
			early,
		)

		if !offered {
			return client_hello_fail(conn, .Destination_Undersized)
		}

		size = bound
		conn.psk_offered = true
		if chosen != &conn.offered {
			conn.offered = chosen^
		}

		conn.offered_session = &conn.offered
		conn.early_offered = early
 } else if conn.config.remember_tickets {
  // Advertise psk_dhe_ke on the initial full handshake too; independent
  // servers otherwise correctly decline to issue any resumption tickets.
  layout,valid:=
	client_hello_layout_decode(conn.client_hello[:size]);if !valid||
	size+6>len(conn.client_hello) { return client_hello_fail(conn,.Destination_Undersized) }
  at:= size;resumption_put_u16(
	conn.client_hello[:],
	&at,
	EXTENSION_PSK_MODES,
);resumption_put_u16(conn.client_hello[:], &at,
	2);conn.client_hello[at],conn.client_hello[at+1]=1,PSK_DHE_KE;size=at+2
  retry_put_u24(
	conn.client_hello[:],
	1,
	size-4,
);retry_put_u16(conn.client_hello[:],layout.extensions_length_offset,u16(layout.extensions_size+6))
 }

 conn.client_hello_size = size

	return {}
}

// Encodes the first flight of the configured offer from the fresh ephemeral
// keys of conn.
client_hello_offer_encode :: proc(conn: ^Conn, hello: ^Client_Hello) -> (int, Error) {
	if conn.config.offer == .Upstream {
		return upstream_client_hello_encode(
			conn.client_hello[:],
			hello^,
			config_cipher_suites(&conn.config),
			&conn.ephemeral,
			handshake_session_id(conn),
			conn.upstream_client,
		)
	}

	client_key_share_bytes(&conn.ephemeral, .X25519, hello.x25519_public_key[:])
	return compatible_client_hello_encode(
		conn.client_hello[:],
		hello^,
		!conn.tls13_only,
		handshake_session_id(conn),
	)
}

// The legacy session id the ClientHello of conn carried.
handshake_session_id :: proc(conn: ^Conn) -> []u8 {
	return conn.legacy_session_id[:conn.legacy_session_id_size]
}

// The largest ServerHello the offer of conn can be answered with.
server_hello_cap :: proc(conn: ^Conn) -> int {
	if conn.config.offer == .Upstream {
		return MAX_UPSTREAM_SERVER_HELLO_SIZE
	}

	return MAX_COMPATIBLE_SERVER_HELLO_SIZE
}

// Reassembly storage for one ServerHello or HelloRetryRequest of the offer.
server_hello_storage_size :: proc(conn: ^Conn) -> int {
	return max(MAX_HELLO_RETRY_REQUEST_SIZE, server_hello_cap(conn))
}

// written counts the bytes of the record that reached the transport.
client_hello_send :: proc(conn: ^Conn) -> (written: int, error: Error) {
	if err := engine_client_hello_prepare(conn); err != nil do return 0, err
	size := conn.client_hello_size

	// Initial ClientHello may use legacy record version 0x0301. The inner
	// ClientHello uses 0x0303 and offers TLS 1.3, then TLS 1.2.
	header := record_header_encode(
		{ content_type = .Handshake, legacy_version = LEGACY_TLS_1_0, length = cast(u16)size },
	)
	wire: [RECORD_HEADER_SIZE + MAX_CLIENT_HELLO_SIZE]u8
	copy(wire[:RECORD_HEADER_SIZE], header[:])
	copy(wire[RECORD_HEADER_SIZE:], conn.client_hello[:size])
	write_err: transport.Network_Error
	written, write_err = transport.write_all(conn.transport, wire[:RECORD_HEADER_SIZE + size])
	if write_err != nil {
		return written, client_hello_fail(conn, write_err)
	}

	conn.phase = .Awaiting_Server_Hello
	return written, nil
}

client_hello_fail :: proc(conn: ^Conn, err: Error) -> Error {
	conn.phase = .Failed
	alpn_clear(conn)
	conn.client_hello_error = err
	conn.offered_session = nil
	conn.early_offered = false
	conn.early_accepted = false
	conn.early_rejected = false
	conn.early_effect_done = false
	clear_ephemeral_keys(&conn.ephemeral)
	return err
}

// ServerHello exchange

// Resource limit for compatibility records that make no handshake progress,
// counted over the whole handshake (Conn.ignored_ccs, Async_Conn.ignored_ccs):
// before the ServerHello and inside the flight together.
MAX_IGNORED_CHANGE_CIPHER_SPECS :: 16

// Reassembles exactly one ServerHello, retaining its handshake bytes for the
// transcript. It must end at a record boundary because encryption keys change
// immediately afterwards (RFC 8446 section 5.1). No encrypted bytes are read.
// Failure is terminal; close this connection. One bounded cookie-only retry
// can instead transition to Hello_Retry_Received without discarding the key.
server_hello_read :: proc(conn: ^Conn) -> Error {
	if conn == nil do return .Invalid_State

	if conn.phase == .Failed {
		if conn.server_hello_error != nil {
			return conn.server_hello_error
		}

		return .Invalid_State
	}

	if conn.phase != .Awaiting_Server_Hello {
		return .Invalid_State
	}

	storage: [MAX_SERVER_HELLO_MESSAGE_SIZE]u8
	message := storage[:server_hello_storage_size(conn)]
	received, read_error := server_hello_message_read(conn, message)

	if read_error != nil do return server_hello_fail(conn, read_error)
	if hello_is_retry(message[:received]) {
		return server_hello_retry_accept(conn, message[:received])
	}

	// Only the Compatible offer carries the TLS 1.2 suites.
	if conn.config.offer == .Compatible &&
	   !conn.tls13_only &&
	   tls12_server_hello_selected(message[:received]) {
		return tls12_server_hello_accept(conn, message[:received])
	}

	if conn.tls12.prefix != nil {
		return server_hello_fail(conn, .Server_Hello_Unaligned)
	}

	return server_hello_accept(conn, message[:received])
}

server_hello_message_append :: proc(
	message, body: []u8,
	received: ^int,
	cap: int = MAX_SERVER_HELLO_SIZE,
) -> (
	bool,
	Error,
) {
	if len(body) > len(message) - received^ {
		return false, .Message_Oversized
	}

	copy(message[received^:], body)
	received^ += len(body)
	if message[0] != cast(u8)Handshake_Type.Server_Hello {
		return false, .Not_A_Server_Hello
	}

	if received^ < 4 do return false, {}

	expected := 4 + handshake_body_size(message[:received^])

	if expected > len(message) {
		return false, .Message_Oversized
	}

	if received^ >= 38 &&
	   !hello_is_retry(message[:received^]) &&
	   expected > cap {
		return false, .Message_Oversized
	}

	if received^ > expected {
		return false, .Server_Hello_Unaligned
	}

	if received^ < expected do return false, {}

	return true, {}
}

server_hello_ccs_validate :: proc(body: []u8, ignored_ccs: ^int) -> Error {
	if body[0] != 1 {
		return .Invalid_Compatibility_Record
	}

	ignored_ccs^ += 1
	if ignored_ccs^ > MAX_IGNORED_CHANGE_CIPHER_SPECS {
		return .Too_Many_Change_Cipher_Specs
	}

	return {}
}

// TLS 1.3 still rejects a ServerHello that shares its record with later
// handshake bytes. TLS 1.2 keeps that tail for the certificate flight. The
// 90-byte cap applies once the suite is TLS 1.3; a retry may be larger.
server_hello_message_limit :: proc(
	message: []u8,
	received: int,
	cap: int = MAX_SERVER_HELLO_SIZE,
) -> (
	int,
	Error,
) {
	if received < 4 do return len(message), {}
	if received >= 39 && int(message[38]) > 32 {
		return 0, .Session_ID_Mismatch
	}

	limit := len(message)

	if received >= 38 && !hello_is_retry(message[:received]) {
		// Until the suite is read, either version's cap may apply.
		limit = max(TLS12_MAX_SERVER_HELLO_SIZE, cap)
		if cipher, ok := tls12_server_hello_cipher(message[:received]); ok &&
		   cipher != TLS12_ECDHE_RSA_AES128_GCM_SHA256 &&
		   cipher != TLS12_ECDHE_ECDSA_AES128_GCM_SHA256 {
			limit = cap
		} else if ok {
			limit = TLS12_MAX_SERVER_HELLO_SIZE
		}
	}

	expected := 4 + handshake_body_size(message)

	if expected > limit || expected > len(message) {
		return 0, .Message_Oversized
	}

	return expected, {}
}

server_hello_consume :: proc(
	message, body: []u8,
	received: ^int,
	cap: int = MAX_SERVER_HELLO_SIZE,
) -> (
	complete: bool,
	consumed: int,
	error: Error,
) {
	for consumed < len(body) {
		expected := len(message)

		if received^ >= 4 {
			var_expected, limit_error := server_hello_message_limit(message, received^, cap)

			if limit_error != nil do return false, consumed, limit_error
			expected = var_expected
			if received^ == expected do return true, consumed, {}
			if received^ > expected do return false, consumed, .Server_Hello_Unaligned
		}

		goal := 4

		if received^ >= 4 do goal = expected
		// Classify the suite before accepting a large body. HelloRetryRequest
		// is recognizable from its random, which sits in the first 38 bytes.
		if received^ < 38 && goal > 38 do goal = 38
		n := min(goal - received^, len(body) - consumed)

		if n <= 0 do return false, consumed, .Server_Hello_Unreadable
		copy(message[received^:], body[consumed:][:n])
		received^ += n
		consumed += n
	}

	if received^ >= 4 {
		expected, limit_error := server_hello_message_limit(message, received^, cap)

		if limit_error != nil do return false, consumed, limit_error
		if received^ == expected do return true, consumed, {}
	}

	return false, consumed, {}
}

server_hello_message_read :: proc(conn: ^Conn, message: []u8) -> (int, Error) {
	storage: [MAX_PLAINTEXT_SIZE]u8
	received: int
	for {
		header, body, _, err := record_read_plaintext(conn.transport, storage[:])

		if err != nil {
			return 0, err
		}

		if header.content_type != .Handshake && received > 0 {
			return 0, .Interleaved_Record
		}

		#partial switch header.content_type {
		case .Alert:
			conn.peer_alerted = true
			return 0, peer_alert_error(body[0], body[1])
		case .Change_Cipher_Spec:
			if handshake_ccs_refused(conn) {
				return 0, .Too_Many_Change_Cipher_Specs
			}

			if ccs_error := server_hello_ccs_validate(body, &conn.ignored_ccs);
			   ccs_error != nil {
				return 0, ccs_error
			}

			continue
		case .Handshake:
			complete, consumed, append_error := server_hello_consume(
				message,
				body,
				&received,
				server_hello_cap(conn),
			)

			if append_error != nil do return 0, append_error
			if !complete do continue
			if consumed < len(body) {
				if hello_is_retry(message[:received]) { return 0, .Server_Hello_Unaligned }

				if !tls12_server_hello_selected(message[:received]) {
					return 0, .Server_Hello_Unaligned
				}

				tail := body[consumed:]
				copied, allocation_error := make([]u8, len(tail), conn.allocator)

				if allocation_error != nil {
					return 0, .Message_Oversized
				}

				copy(copied, tail)
				conn.tls12.prefix = copied
			}
		}

		break
	}

	return received, {}
}

server_hello_retry_accept :: proc(conn: ^Conn, message: []u8) -> Error {
	// Upstream's client sends every key share and treats a retry as an error.
	if conn.upstream_client {
		return server_hello_fail(conn, .Hello_Retry_Unsupported)
	}

	if conn.retry_transcript_size != 0 {
		return server_hello_fail(
			conn,
			.Repeated_Hello_Retry,
		)
	}

	retry_groups: [MAX_RETRY_GROUPS]Named_Group
	cookie, cookie_error := hello_retry_request_decode(
		message,
		config_cipher_suites(&conn.config),
		handshake_session_id(conn),
		client_hello_retry_groups(conn.client_hello[:conn.client_hello_size], retry_groups[:]),
	)
	if cookie_error != nil {
		return server_hello_fail(conn, cookie_error)
	}

	if err := client_hello_retry_prepare(conn, message, cookie); err != nil {
		return server_hello_fail(conn, err)
	}

	conn.phase = .Hello_Retry_Received
	return {}
}

server_hello_accept :: proc(conn: ^Conn, message: []u8) -> Error {
	received := len(message)
	copy(conn.server_hello[:], message[:received])
	groups := config_groups(&conn.config)

	if conn.retry_group != .Unallocated_RESERVED {
		groups = client_retry_group_slice(conn.retry_group)
	}

	parameters, decode_err := server_hello_decode_offered(
		conn.server_hello[:received],
		config_cipher_suites(&conn.config),
		groups,
		conn.psk_offered,
		handshake_session_id(conn),
	)
	defer crypto.zero_explicit(&parameters, size_of(parameters))
	if decode_err != nil {
		return server_hello_fail(conn, decode_err)
	}

	algorithm := CIPHER_SUITE_HASH[parameters.cipher_suite]

	// RFC 8446 section 4.1.4: the ServerHello names the suite of the retry
	// itself, not merely one of the same hash (TLS_AES_128_GCM_SHA256 and
	// TLS_CHACHA20_POLY1305_SHA256 share SHA-256).
	if conn.retry_transcript_size != 0 &&
	parameters.cipher_suite !=
		client_hello_retry_suite(
			conn.retry_transcript[conn.retry_message_hash_size:conn.retry_transcript_size],
		) {
		return server_hello_fail(conn, .Unoffered_Cipher)
	}

	// Sessions hold SHA-256 PSKs: a PSK may only be selected with its hash.
	if parameters.psk_selected && algorithm != .SHA256 {
		return server_hello_fail(conn, .Unoffered_Cipher)
	}

	// Upstream's schedule from the early secret through the key exchange.
	// RFC 8446 section 7.4.2: a low-order or malformed share fails here.
	schedule_init(&conn.keys, algorithm, handshake_selected_psk(conn, parameters.psk_selected))
	agreed := update_handshake_keys_ephemeral(
		&conn.keys,
		&conn.ephemeral,
		parameters.group,
		parameters.key_share[:parameters.key_share_size],
	)
	clear_ephemeral_keys(&conn.ephemeral)
	if !agreed {
		return server_hello_fail(conn, .Invalid_Key_Share)
	}

	conn.server_hello_size = received
	conn.server_parameters = parameters
	conn.psk_selected = parameters.psk_selected
	conn.phase = .Server_Hello_Received
	return {}
}

// The PSK of the session the server selected, or nil when none was selected
// or its session is gone (key installation reports that).
handshake_selected_psk :: proc(conn: ^Conn, selected: bool) -> []u8 {
	if !selected {
		return nil
	}

	bound_session := conn.offered_session

	if bound_session == nil {
		bound_session = conn.config.session
	}

	if bound_session == nil || !bound_session.usable {
		return nil
	}

	return bound_session.psk[:]
}

server_hello_fail :: proc(conn: ^Conn, err: Error) -> Error {
	conn.phase = .Failed
	alpn_clear(conn)
	conn.server_hello_error = err
	clear_ephemeral_keys(&conn.ephemeral)
	clear_handshake_keys(&conn.keys)
	return err
}

// Handshake key installation and cleanup

// Install independent send/receive keys, each starting at sequence zero.
// This transition happens once; calling it again must never reset nonces.
// These keys encrypt the remaining handshake, not authenticated application I/O.
client_handshake_keys_init :: proc(conn: ^Conn) -> Error {
	if conn == nil do return .Key_Derivation_Failed

	if conn.phase == .Failed {
		if conn.handshake_keys_error != nil {
			return conn.handshake_keys_error
		}

		return .Key_Derivation_Failed
	}

	if conn.phase != .Server_Hello_Received {
		return .Key_Derivation_Failed
	}

	if conn.client_hello_size < 0 { return .Key_Derivation_Failed }
	if conn.client_hello_size > len(conn.client_hello) { return .Key_Derivation_Failed }
	if conn.server_hello_size < 0 { return .Key_Derivation_Failed }
	if conn.server_hello_size > len(conn.server_hello) { return .Key_Derivation_Failed }
	if conn.retry_client_hello_size < 0 { return .Key_Derivation_Failed }
	if conn.retry_client_hello_size > len(conn.retry_client_hello) { return .Key_Derivation_Failed }
	if conn.retry_transcript_size < 0 { return .Key_Derivation_Failed }
	if conn.retry_transcript_size > len(conn.retry_transcript) { return .Key_Derivation_Failed }

	// Handshake secrets only. 0-RTT packet keys are not installed here.
	if conn.psk_selected && handshake_selected_psk(conn, true) == nil {
		conn.phase = .Failed
		alpn_clear(conn)
		conn.offered_session = nil
		conn.handshake_keys_error = .Invalid_Secret_Length
		handshake_keys_clear(conn)
		return conn.handshake_keys_error
	}

	if err := client_handshake_schedule_check(conn); err != nil {
		conn.phase = .Failed
		alpn_clear(conn)
		conn.handshake_keys_error = err
		handshake_keys_clear(conn)
		return conn.handshake_keys_error
	}

	client_handshake_secrets_install(conn)
	conn.phase = .Handshake_Keys_Ready
	return {}
}

client_handshake_schedule_check :: proc(conn: ^Conn) -> Error {
	if !schedule_message_valid(handshake_effective_client_hello(conn), .Client_Hello) {
		return .Invalid_Client_Hello
	}

	if !schedule_message_valid(conn.server_hello[:conn.server_hello_size], .Server_Hello) {
		return .Invalid_Server_Hello
	}

	if !cipher_suite_known(conn.server_parameters.cipher_suite) {
		return .Invalid_Server_Hello
	}

	// ServerHello acceptance left the handshake secret of the suite's hash.
	if conn.keys.hash != CIPHER_SUITE_HASH[conn.server_parameters.cipher_suite] {
		return .Invalid_Shared_Secret
	}

	return nil
}

// Continues upstream's schedule from the handshake secret that ServerHello
// acceptance left in conn.keys: both handshake traffic secrets over the
// stored hello messages and their AEAD state, which move into the record
// protections.
client_handshake_secrets_install :: proc(conn: ^Conn) {
	suite := conn.server_parameters.cipher_suite

	transcript: Handshake_Transcript
	handshake_hello_transcript(conn, &transcript)
	// The key log names the connection by the ClientHello random.
	logger := conn.config.key_log_writer
	client_random: []u8
	if logger != nil {
		client_random = conn.client_hello[CLIENT_HELLO_RANDOM_OFFSET:][:RANDOM_SIZE]
	}

	init_connection_secrets(
		&conn.secrets,
		&conn.keys,
		&transcript,
		CIPHER_SUITE_AEAD[suite],
		true,
		conn.allocator,
		client_random,
		logger,
	)

	record_protection_init(&conn.handshake_send, &conn.secrets.client_aead)
	record_protection_init(&conn.handshake_receive, &conn.secrets.server_aead)
}

handshake_keys_clear :: proc(conn: ^Conn) {
 client_auth_clear(conn)
	conn.offered_session = nil
	session_clear(&conn.offered)
	clear_ephemeral_keys(&conn.ephemeral)
	clear_handshake_keys(&conn.keys)
	clear_connection_secrets(&conn.secrets)
	crypto.zero_explicit(&conn.resumption_master, size_of(conn.resumption_master))
	conn.have_resumption_master = false
	crypto.zero_explicit(&conn.server_finished_transcript, size_of(conn.server_finished_transcript))
	crypto.zero_explicit(&conn.application_transcript, size_of(conn.application_transcript))
	conn.have_server_finished_transcript = false
	crypto.zero_explicit(&conn.client_finished_hash, size_of(conn.client_finished_hash))
	conn.have_client_finished_hash = false
	record_protection_clear(&conn.handshake_send)
	record_protection_clear(&conn.handshake_receive)
	tls12_client_clear(conn)
	system_roots_release(conn)
}

handshake_effective_client_hello :: proc(conn: ^Conn) -> []u8 {
	if conn.retry_client_hello_size > 0 {
		return conn.retry_client_hello[:conn.retry_client_hello_size]
	}

	return conn.client_hello[:conn.client_hello_size]
}

// HelloRetryRequest handling

// Resource policy: accept retries with up to 1024 cookie bytes. The largest
// HelloRetryRequest the client takes is the fixed fields and a 32-byte
// legacy session id (44 + 32), supported_versions (6), a key_share naming a
// group (6) and the cookie extension: its header (4), the cookie's length (2)
// and the cookie.
MAX_RETRY_COOKIE_SIZE :: 1024
MAX_HELLO_RETRY_REQUEST_SIZE :: 44 + LEGACY_SESSION_ID_SIZE + 6 + 6 + 6 + MAX_RETRY_COOKIE_SIZE
MAX_RETRY_TRANSCRIPT_SIZE :: MAX_MESSAGE_HASH_SIZE + MAX_HELLO_RETRY_REQUEST_SIZE
MAX_RETRY_CLIENT_HELLO_SIZE :: MAX_CLIENT_HELLO_SIZE + 6 + MAX_RETRY_COOKIE_SIZE
// Reassembly storage for a ServerHello of any offer or a HelloRetryRequest.
MAX_SERVER_HELLO_MESSAGE_SIZE :: max(MAX_HELLO_RETRY_REQUEST_SIZE, MAX_UPSTREAM_SERVER_HELLO_SIZE)
RETRY_COOKIE_EXTENSION :: cast(u16)44

// RFC 8446 sections 4.1.4, 4.2.2, 4.2.8. Cookie bytes borrow wire. A
// key_share may name only one of retry_groups: the groups the ClientHello
// listed without a share (a group it shared, or one it never listed, is
// illegal_parameter). A retry must make a real change, so it carries a
// cookie, which may not be empty, or such a key_share, or both.
hello_retry_request_decode :: proc(
	wire: []u8,
	suites: []Cipher_Suite = COMPATIBLE_CIPHER_SUITES,
	session_id: []u8 = nil,
	retry_groups: []Named_Group = nil,
) -> (
	cookie: []u8,
	err: Error,
) {
	if len(wire) < 44 + len(session_id) {
		return nil, .Truncated
	}

	if wire[0] != cast(u8)Handshake_Type.Server_Hello {
		return nil, .Not_A_Server_Hello
	}

	if handshake_body_size(wire) + 4 != len(wire) {
		return nil, .Length_Mismatch
	}

	if retry_u16(wire, 4) != cast(u16)LEGACY_TLS_1_2 {
		return nil, .Invalid_Legacy_Version
	}

	if !hello_is_retry(wire) {
		return nil, .Invalid_Hello_Retry_Request
	}

	if !hello_session_echoed(wire, session_id) {
		return nil, .Session_ID_Mismatch
	}

	at := 39 + len(session_id)

	if !cipher_suite_offered(suites, Cipher_Suite(retry_u16(wire, at))) {
		return nil, .Unoffered_Cipher
	}

	if wire[at + 2] != 0 {
		return nil, .Invalid_Compression
	}

	if cast(int)retry_u16(wire, at + 3) != len(wire) - (at + 5) {
		return nil, .Extension_Length_Mismatch
	}

	return hello_retry_extensions_decode(wire, at + 5, retry_groups)
}

hello_retry_extensions_decode :: proc(
	wire: []u8,
	extensions_at: int = 44,
	retry_groups: []Named_Group = nil,
) -> (cookie: []u8, err: Error) {
	version_seen, cookie_seen, group_seen: bool
	at := extensions_at

	for at < len(wire) {
		if len(wire) - at < 4 do return nil, .Truncated

		kind, size := retry_u16(wire, at), cast(int)retry_u16(wire, at + 2)
		at += 4
		if size > len(wire) - at do return nil, .Truncated

		switch kind {
		case cast(u16)Extension_Type.Supported_Versions:
			if version_seen {
				return nil, .Repeated_Extension
			}

			version_seen = true
			if size != 2 {
				return nil, .Extension_Length_Mismatch
			}

			if retry_u16(wire, at) != VERSION_TLS_1_3 {
				return nil, .Unsupported_TLS_Version
			}
		case RETRY_COOKIE_EXTENSION:
			if cookie_seen {
				return nil, .Repeated_Extension
			}

			cookie_seen = true
			if size < 3 || cast(int)retry_u16(wire, at) != size - 2 {
				return nil, .Invalid_Retry_Cookie
			}

			if size - 2 > MAX_RETRY_COOKIE_SIZE {
				return nil, .Retry_Cookie_Oversized
			}

			cookie = wire[at + 2:at + size]
		case cast(u16)Extension_Type.Key_Share:
			if group_seen {
				return nil, .Repeated_Extension
			}

			group_seen = true
			if size != 2 || !named_group_offered(retry_groups, Named_Group(retry_u16(wire, at))) {
				return nil, .Invalid_Retry_Group
			}
		case:
			return nil, .Unsolicited_Extension
		}

		at += size
	}

	if !version_seen {
		return nil, .Missing_Supported_Versions
	}

	if !cookie_seen && !group_seen do return nil, .Missing_Retry_Cookie

	return cookie, nil
}

// The group the key_share of a decoded HelloRetryRequest names, or
// Unallocated_RESERVED when it has none.
hello_retry_group :: proc(wire: []u8) -> Named_Group {
	if len(wire) < 39 || len(wire) < 44 + int(wire[38]) {
		return .Unallocated_RESERVED
	}

	at := 44 + int(wire[38])

	for len(wire) - at >= 4 {
		kind, size := retry_u16(wire, at), int(retry_u16(wire, at + 2))
		at += 4
		if size > len(wire) - at {
			break
		}

		if kind == u16(Extension_Type.Key_Share) && size == 2 {
			return Named_Group(retry_u16(wire, at))
		}

		at += size
	}

	return .Unallocated_RESERVED
}

// The most groups a ClientHello lists without a share that a retry may name.
MAX_RETRY_GROUPS :: 8

// The groups a HelloRetryRequest may ask a share for: those the ClientHello
// hello lists in supported_groups and this package can share, without a
// share in its key_share (RFC 8446 section 4.1.4). The Compatible offer over
// TCP lists P-256 and P-384 beside its X25519 share; the Upstream offer
// shares every group it lists, so it has none. The result borrows dst.
client_hello_retry_groups :: proc(hello: []u8, dst: []Named_Group) -> []Named_Group {
	groups_at := resumption_extension_offset(hello, u16(Extension_Type.Supported_Groups))
	shares_at := resumption_extension_offset(hello, u16(Extension_Type.Key_Share))

	if groups_at < 0 || shares_at < 0 || len(hello) - groups_at < 6 || len(hello) - shares_at < 6 {
		return nil
	}

	groups_end := groups_at + 4 + int(hello_u16(hello, groups_at + 2))
	shares_end := shares_at + 4 + int(hello_u16(hello, shares_at + 2))

	if groups_end > len(hello) || shares_end > len(hello) {
		return nil
	}

	count := 0
	outer: for at := groups_at + 6; at + 2 <= groups_end && count < len(dst); at += 2 {
		group := Named_Group(hello_u16(hello, at))

		if client_retry_group_slice(group) == nil {
			continue
		}

		for share := shares_at + 6;
		    share + 4 <= shares_end;
		    share += 4 + int(hello_u16(hello, share + 2)) {
			if Named_Group(hello_u16(hello, share)) == group {
				continue outer
			}
		}

		dst[count] = group
		count += 1
	}

	return dst[:count]
}

// The group as a one-entry slice that outlives the call (the ephemeral keys
// keep it): a view of COMPATIBLE_GROUPS_LISTED.
client_retry_group_slice :: proc(group: Named_Group) -> []Named_Group {
	for listed, i in COMPATIBLE_GROUPS_LISTED {
		if listed == group {
			return COMPATIBLE_GROUPS_LISTED[i:i + 1]
		}
	}

	return nil
}

// Sending is separate from receiving so the full handshake can drive a clear
// Hello_Retry_Received -> Awaiting_Server_Hello transition. The original
// ClientHello and ephemeral key are retained; cookie retries reuse both.
client_hello_retry_send :: proc(conn: ^Conn) -> (written: int, error: Error) {
	if conn == nil do return 0, .Invalid_State

	if conn.phase == .Failed {
		if conn.client_hello_error != nil {
			return 0, conn.client_hello_error
		}

		return 0, .Invalid_State
	}

	if conn.phase != .Hello_Retry_Received {
		return 0, .Invalid_State
	}

	if conn.retry_client_hello_size < 47 { return 0, client_hello_fail(conn, .Invalid_Retry) }

	if conn.retry_client_hello_size > MAX_RETRY_CLIENT_HELLO_SIZE {
		return 0, client_hello_fail(conn, .Invalid_Retry)
	}

	if conn.retry_transcript_size < 36 { return 0, client_hello_fail(conn, .Invalid_Retry) }

	size := conn.retry_client_hello_size
	header := record_header_encode(
		{ content_type = .Handshake, legacy_version = LEGACY_TLS_1_2, length = cast(u16)size },
	)
	wire: [RECORD_HEADER_SIZE + MAX_RETRY_CLIENT_HELLO_SIZE]u8
	copy(wire[:RECORD_HEADER_SIZE], header[:])
	copy(wire[RECORD_HEADER_SIZE:], conn.retry_client_hello[:size])
	err: transport.Network_Error
	written, err = transport.write_all(conn.transport, wire[:RECORD_HEADER_SIZE + size])
	if err != nil {
		return written, client_hello_fail(conn, err)
	}

	conn.phase = .Awaiting_Server_Hello
	return written, nil
}

hello_is_retry :: proc(wire: []u8) -> bool {
	if len(wire) < 38 do return false

	for value, i in HELLO_RETRY_REQUEST_RANDOM {
		if wire[6 + i] != value do return false
	}

	return true
}

// Prepare CH2 and the transcript prefix atomically after validating HRR.
// RFC 8446 section 4.4.1 replaces CH1 with message_hash(Hash(CH1)). A retry
// that names a group gets a fresh share of it in place of the first
// key_share (section 4.1.2); a cookie is appended as its own extension.
client_hello_retry_prepare :: proc(conn: ^Conn, retry: []u8, cookie: []u8) -> Error {
	if conn == nil do return .Invalid_Retry_Client_Hello
	if conn.retry_transcript_size != 0 {
		return .Repeated_Hello_Retry
	}

	size := conn.client_hello_size

	if size < 47 || size > len(conn.client_hello) {
		return .Invalid_Retry_Client_Hello
	}

	first := conn.client_hello[:size]
	layout, valid := client_hello_layout_decode(first)

	if !valid || layout.session_size != conn.legacy_session_id_size || layout.has_cookie {
		return .Invalid_Retry_Client_Hello
	}

	group := hello_retry_group(retry)

	if len(cookie) > MAX_RETRY_COOKIE_SIZE || len(cookie) == 0 && group == .Unallocated_RESERVED {
		return .Invalid_Retry_Cookie
	}

	if len(retry) > MAX_HELLO_RETRY_REQUEST_SIZE {
		return .Retry_Cookie_Oversized
	}

	// The retry must name a suite this ClientHello offered.
	if !client_hello_layout_has_cipher(first, layout, u16(client_hello_retry_suite(retry))) {
		return .Invalid_Retry_Client_Hello
	}

	// The first ClientHello with the share of the group the retry asks for.
	reshared: [MAX_CLIENT_HELLO_SIZE]u8
	base := first

	if group != .Unallocated_RESERVED {
		groups := client_retry_group_slice(group)

		if groups == nil || !init_ephemeral_keys(&conn.ephemeral, groups) {
			return .Invalid_Retry_Client_Hello
		}

		share_storage: [MAX_KEY_SHARE_SIZE]u8
		share := client_key_share_bytes(&conn.ephemeral, group, share_storage[:])
		n, replaced := client_hello_key_share_replace(reshared[:], first, layout, group, share)

		if !replaced {
			return .Invalid_Retry_Client_Hello
		}

		base = reshared[:n]
		layout, valid = client_hello_layout_decode(base)
		if !valid {
			return .Invalid_Retry_Client_Hello
		}
	}

	insert := 0 if len(cookie) == 0 else 6 + len(cookie)
	new_size := len(base) + insert
	extensions_size := layout.extensions_size + insert

	if new_size > len(conn.retry_client_hello) { return .Invalid_Retry_Client_Hello }
	if extensions_size > 65535 { return .Invalid_Retry_Client_Hello }

	if MAX_MESSAGE_HASH_SIZE + len(retry) > len(conn.retry_transcript) {
		return .Invalid_Retry_Client_Hello
	}

	if !client_hello_retry_inputs_disjoint(conn, retry, cookie, new_size) {
		return .Invalid_Retry_Client_Hello
	}

	if resumption_extension_offset(first, EXTENSION_PRE_SHARED_KEY) >= 0 {
		if e := resumption_retry_prepare(conn, first, base, retry, cookie, layout); e != nil {
			return e
		}

		conn.retry_group = group
		return nil
	}

	copy(conn.retry_client_hello[:], base)
	if insert > 0 {
		at := len(base)
		retry_put_u24(conn.retry_client_hello[:], 1, new_size - 4)
		retry_put_u16(
			conn.retry_client_hello[:],
			layout.extensions_length_offset,
			u16(extensions_size),
		)
		retry_put_u16(conn.retry_client_hello[:], at, RETRY_COOKIE_EXTENSION)
		retry_put_u16(conn.retry_client_hello[:], at + 2, u16(2 + len(cookie)))
		retry_put_u16(conn.retry_client_hello[:], at + 4, u16(len(cookie)))
		copy(conn.retry_client_hello[at + 6:], cookie)
	}

	conn.retry_client_hello_size = new_size
	conn.retry_group = group

	client_hello_retry_transcript_prepare(conn, first, retry)
	return nil
}

// Copies hello to dst with its key_share extension replaced by one entry,
// share for group, fixing the extension and message lengths. False when
// hello has no key_share or dst is too small.
client_hello_key_share_replace :: proc(
	dst, hello: []u8,
	layout: Client_Hello_Layout,
	group: Named_Group,
	share: []u8,
) -> (int, bool) {
	at := layout.extensions_offset

	for len(hello) - at >= 4 {
		kind, size := hello_u16(hello, at), int(hello_u16(hello, at + 2))

		if kind != u16(Extension_Type.Key_Share) {
			at += 4 + size
			continue
		}

		entry := 4 + len(share)
		new_size := len(hello) - size + 2 + entry

		if new_size > len(dst) || layout.extensions_size - size + 2 + entry > 65535 {
			return 0, false
		}

		copy(dst, hello[:at])
		w := at
		hello_put_u16(dst, &w, u16(Extension_Type.Key_Share))
		hello_put_u16(dst, &w, u16(2 + entry))
		hello_put_u16(dst, &w, u16(entry))
		hello_put_u16(dst, &w, u16(group))
		hello_put_u16(dst, &w, u16(len(share)))
		w += copy(dst[w:], share)
		w += copy(dst[w:], hello[at + 4 + size:])
		retry_put_u24(dst, 1, w - 4)
		retry_put_u16(
			dst,
			layout.extensions_length_offset,
			u16(layout.extensions_size - size + 2 + entry),
		)
		return w, true
	}

	return 0, false
}

// The suite a decoded retry names, after its legacy session id echo. A retry
// too short to name one counts as TLS_AES_128_GCM_SHA256, the suite of every
// offer, so this step stays total; the retry decoder rejects such input.
client_hello_retry_suite :: proc(retry: []u8) -> Cipher_Suite {
	if len(retry) < 39 || len(retry) < 41 + int(retry[38]) {
		return .TLS_AES_128_GCM_SHA256
	}

	return Cipher_Suite(retry_u16(retry, 39 + int(retry[38])))
}

// The hash of message_hash is the hash of the suite the retry names.
client_hello_retry_hash :: proc(retry: []u8) -> hash.Algorithm {
	return cipher_suite_hash(client_hello_retry_suite(retry))
}

cipher_suite_known :: proc(suite: Cipher_Suite) -> bool {
	return suite >= min(Cipher_Suite) && suite <= max(Cipher_Suite)
}

// Transcript hash of suite. A value that names no TLS 1.3 suite (nothing
// negotiated yet) maps to SHA-256 so callers stay total.
cipher_suite_hash :: proc(suite: Cipher_Suite) -> hash.Algorithm {
	if !cipher_suite_known(suite) {
		return .SHA256
	}

	return CIPHER_SUITE_HASH[suite]
}

client_hello_retry_transcript_prepare :: proc(conn: ^Conn, first, retry: []u8) {
	t: Handshake_Transcript
	transcript_init(&t, client_hello_retry_hash(retry))
	transcript_update(&t, first)

	digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
	digest := transcript_hash(&t, digest_storage[:])
	message := transcript_message_hash_encode(conn.retry_transcript[:], digest)
	copy(conn.retry_transcript[len(message):], retry)
	conn.retry_message_hash_size = len(message)
	conn.retry_transcript_size = len(message) + len(retry)
}

retry_u16 :: proc(data: []u8, at: int) -> u16 {
	return cast(u16)data[at] << 8 | cast(u16)data[at + 1]
}

retry_put_u16 :: proc(data: []u8, at: int, value: u16) {
	data[at], data[at + 1] = cast(u8)(value >> 8), cast(u8)value
}

retry_put_u24 :: proc(data: []u8, at, value: int) {
	data[at], data[at + 1], data[at + 2] =
		cast(u8)(value >> 16), cast(u8)(value >> 8), cast(u8)value
}

// Encrypted handshake records and message boundaries

// Reads and authenticates one encrypted handshake record. Returned bytes
// borrow dst and may contain multiple handshake messages or a message fragment.
// Their certificate and Finished authentication is handled by later stages.
// Undersized buffers consume nothing; all other operational failures are
// terminal and cached. The caller still owns closing the failed connection.
handshake_record_read :: proc(
	conn: ^Conn,
	dst: []u8,
) -> (
	body: []u8,
	err: Error,
) {
	if conn == nil do return nil, .Invalid_State

	if conn.phase == .Failed {
		if conn.handshake_record_error != nil {
			return nil, conn.handshake_record_error
		}

		return nil, .Invalid_State
	}

	if conn.phase != .Handshake_Keys_Ready {
		return nil, .Invalid_State
	}

	if len(dst) < MAX_CIPHERTEXT_SIZE {
		return nil, .Destination_Undersized
	}

	wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
	for {
		header, _, wire_error := handshake_record_wire_read(conn, wire[:])

		if wire_error != nil do return handshake_record_fail(conn, wire_error)

		if header.content_type == .Change_Cipher_Spec {
			if handshake_ccs_refused(conn) {
				return handshake_record_fail(conn, .Too_Many_Change_Cipher_Specs)
			}

			if wire[RECORD_HEADER_SIZE] != 1 {
				return handshake_record_fail(conn, .Invalid_Change_Cipher_Spec)
			}

			conn.ignored_ccs += 1
			if conn.ignored_ccs > MAX_IGNORED_CHANGE_CIPHER_SPECS {
				return handshake_record_fail(conn, .Too_Many_Change_Cipher_Specs)
			}

			continue
		}

		return handshake_record_decrypt(conn, dst, wire[:], header)
	}
}

handshake_record_header_validate :: proc(
	conn: ^Conn,
	header: Record_Header,
) -> Error {
	if header.content_type == .Change_Cipher_Spec {
		if conn.server_handshake_header_used > 0 || conn.server_handshake_remaining > 0 {
			return .Interleaved_Record
		}

		if header.length != 1 {
			return .Flight_Change_Cipher_Spec_Length
		}

	} else if header.content_type != .Application_Data {
		if header.content_type == .Alert {
			return .Unprotected_Alert
		}

		return .Unexpected_Content_Type
	}

	if cast(int)header.length > MAX_CIPHERTEXT_SIZE {
		return .Record_Oversized
	}

	return {}
}

// received counts the bytes of the record taken from the transport, header
// included, whether or not the read completed.
handshake_record_wire_read :: proc(
	conn: ^Conn,
	wire: []u8,
) -> (
	header: Record_Header,
	received: int,
	error: Error,
) {
	header_err: transport.Network_Error
	received, header_err = transport.read_exact(conn.transport, wire[:RECORD_HEADER_SIZE])
	if header_err != nil {
		return {}, received, header_err
	}

	header_bytes: [RECORD_HEADER_SIZE]u8
	copy(header_bytes[:], wire[:RECORD_HEADER_SIZE])
	decoded, decode_err := record_header_decode(header_bytes)

	if decode_err != nil {
		return {}, received, decode_err
	}

	if validation_error := handshake_record_header_validate(conn, decoded);
	   validation_error != nil {
		return {}, received, validation_error
	}

	body_count, body_err := transport.read_exact(
		conn.transport,
		wire[RECORD_HEADER_SIZE:][:cast(int)decoded.length],
	)
	received += body_count
	if body_err != nil {
		return {}, received, body_err
	}

	return decoded, received, nil
}

handshake_record_decrypt :: proc(
	conn: ^Conn,
	dst, wire: []u8,
	header: Record_Header,
) -> (
	[]u8,
	Error,
) {
	content_type, content, protection_err := engine_record_open(
		&conn.handshake_receive,
		dst,
		wire[:RECORD_HEADER_SIZE + cast(int)header.length],
	)
	if protection_err != nil {
		return handshake_record_fail(
			conn,
			protection_err,
		)
	}

	if content_type == .Alert {
		alert: Error = peer_alert_error(content[0], content[1])
		conn.peer_alerted = true
		crypto.zero_explicit(raw_data(content), len(content))
		return handshake_record_fail(conn, alert)
	}

	if content_type != .Handshake {
		crypto.zero_explicit(raw_data(content), len(content))
		return handshake_record_fail(conn, .Unexpected_Content_Type)
	}

	if !handshake_record_track(conn, content) {
		crypto.zero_explicit(raw_data(content), len(content))
		return handshake_record_fail(conn, .Record_Boundary_Violation)
	}

	return content, {}
}

// Track message boundaries without buffering certificate-sized messages. This
// keeps compatibility records out of fragmented messages, and ensures messages
// that precede a key change finish at the end of their record (RFC 8446 5.1).
handshake_record_track :: proc(conn: ^Conn, content: []u8) -> bool {
	at := 0

	for at < len(content) {
		if conn.server_handshake_remaining > 0 {
			count := min(conn.server_handshake_remaining, len(content) - at)
			conn.server_handshake_remaining -= count
			at += count
			if conn.server_handshake_remaining > 0 {
				return true
			}

			if conn.server_handshake_type == cast(u8)Handshake_Type.Finished ||
			   conn.server_handshake_type == cast(u8)Handshake_Type.Key_Update {
				if at != len(content) do return false
			}

			if conn.server_handshake_type == cast(u8)Handshake_Type.Finished {
				conn.phase = .Server_Finished_Received
			}

			continue
		}

		count := min(4 - conn.server_handshake_header_used, len(content) - at)
		copy(
			conn.server_handshake_header[conn.server_handshake_header_used:],
			content[at:][:count],
		)
		conn.server_handshake_header_used += count
		at += count
		if conn.server_handshake_header_used < 4 {
			return true
		}

		conn.server_handshake_type = conn.server_handshake_header[0]
		conn.server_handshake_remaining = handshake_body_size(conn.server_handshake_header[:])
		conn.server_handshake_header_used = 0
		if conn.server_handshake_remaining == 0 &&
		   (conn.server_handshake_type == cast(u8)Handshake_Type.Finished ||
				   conn.server_handshake_type == cast(u8)Handshake_Type.Key_Update) &&
		   at != len(content) {
			return false
		}

		if conn.server_handshake_remaining == 0 &&
		   conn.server_handshake_type == cast(u8)Handshake_Type.Finished {
			conn.phase = .Server_Finished_Received
		}
	}

	return true
}

handshake_record_fail :: proc(
	conn: ^Conn,
	err: Error,
) -> (
	[]u8,
	Error,
) {
	handshake_alert_stage(conn, err)
	conn.phase = .Failed
	alpn_clear(conn)
	conn.handshake_record_error = err
	handshake_keys_clear(conn)
	return nil, err
}

// Asynchronous handshake operations

async_handshake_fail :: proc(conn: ^Async_Conn, error: Error) {
	async_handshake_alert_send(conn, error)
	conn.protocol.handshake_error = error
	// The connection fails as the handshake did: the same error in both
	// places is how the facade tells.
	async_terminal(conn, transport.Connection_Error.Protocol_Failed, error)
}

// Starts the fatal alert of a failed handshake (handshake_alert_stage),
// unless a send is under way; the shutdown waits for it before closing.
async_handshake_alert_send :: proc(conn: ^Async_Conn, error: Error) {
	p := &conn.protocol
	handshake_alert_stage(p, error)
	if p.alert_size > 0 && !conn.tx.pending && !conn.tx_done {
		size := copy(conn.tx_wire[:], p.alert_wire[:p.alert_size])
		p.alert_size = 0
		async_send_start(conn, .Alert, size, conn.handshake_deadline)
	}
}

async_hello_send :: proc(conn: ^Async_Conn, retry: bool) {
	message := conn.protocol.client_hello[:conn.protocol.client_hello_size]
	version := LEGACY_TLS_1_0
	kind := Async_Send_Kind.Hello

	if retry {
		message = conn.protocol.retry_client_hello[:conn.protocol.retry_client_hello_size]
		version, kind = LEGACY_TLS_1_2, .Retry
	}

	header := record_header_encode(
		{ content_type = .Handshake, legacy_version = version, length = u16(len(message)) },
	)
	copy(conn.tx_wire[:], header[:])
	copy(conn.tx_wire[RECORD_HEADER_SIZE:], message)
	async_send_start(conn, kind, RECORD_HEADER_SIZE + len(message), conn.handshake_deadline)
}

async_handshake_drive :: proc(conn: ^Async_Conn) {
	if conn.tx.pending || conn.tx_done do return
	p := &conn.protocol

	if p.phase == .Handshake_Pending {
		if err := engine_client_hello_prepare(p); err != nil {
			async_handshake_fail(conn, err); return
		}

		async_hello_send(conn, false)
		return
	}

	if p.phase == .Hello_Retry_Received {
		async_hello_send(conn, true)
		return
	}

	if p.phase == .Server_Finished_Received {
		if !conn.finishing {
			if err := engine_handshake_server_flight_verify(p, conn.flight[:conn.flight_used]);
			   err != nil {
				async_handshake_fail(conn, err)
				return
			}

			// EndOfEarlyData goes out first, after the compatibility
			// ChangeCipherSpec, and enters the transcript the client
			// authentication flight signs.
			early_end := 0

			if p.early_accepted {
				prefix := handshake_ccs_encode(p, conn.tx_wire[:])
				size, early_end_error := handshake_end_of_early_data_encode(
					p,
					conn.tx_wire[prefix:],
				)

				if early_end_error != nil {
					async_handshake_fail(conn, early_end_error)
					return
				}

				early_end = prefix + size
			}

			if e := client_auth_prepare(p); e != nil {
				async_handshake_fail(conn, e)
				return
			}

			crypto.zero_explicit(raw_data(conn.flight), len(conn.flight))
			delete(conn.flight, conn.allocator)
			conn.flight = nil
			conn.finishing = true
			if early_end > 0 {
				async_send_start(conn, .Client_Auth, early_end, conn.handshake_deadline)
				return
			}
		}

		if p.client_auth_offset < len(p.client_auth_flight) {
			at := p.client_auth_offset
			end := min(len(p.client_auth_flight), at + MAX_PLAINTEXT_SIZE)
			prefix := handshake_ccs_encode(p, conn.tx_wire[:])
			n, e := engine_record_seal(
				&p.handshake_send,
				conn.tx_wire[prefix:],
				.Handshake,
				p.client_auth_flight[at:end],
			)

			if e != nil {
				async_handshake_fail(conn, .Seal_Failed)
				return
			}

			p.client_auth_offset = end
			async_send_start(conn, .Client_Auth, prefix + n, conn.handshake_deadline)
			return
		}

		prefix := handshake_ccs_encode(p, conn.tx_wire[:])
		size, e := handshake_client_finished_encode(p, conn.tx_wire[prefix:])

		if e != nil {
			async_handshake_fail(conn, e)
			return
		}

		async_send_start(conn, .Finished, prefix + size, conn.handshake_deadline)
		return
	}

	if p.phase != .Awaiting_Server_Hello && p.phase != .Handshake_Keys_Ready {
		async_handshake_fail(conn, .Invalid_State); return
	}

	header, ready := async_receive_record(conn, conn.handshake_deadline)

	if !ready do return
	body := conn.rx_wire[RECORD_HEADER_SIZE:conn.rx_expected]

	if p.phase == .Awaiting_Server_Hello {
		if err := record_header_validate_plaintext(header); err != nil {
			async_handshake_fail(conn, err); return
		}

		if header.content_type != .Handshake && conn.hello_used > 0 {
			async_handshake_fail(conn, .Interleaved_Record); return
		}

		#partial switch header.content_type {
		case .Change_Cipher_Spec:
			if handshake_ccs_refused(p) {
				async_handshake_fail(conn, .Too_Many_Change_Cipher_Specs)
				return
			}

			if err := server_hello_ccs_validate(body, &conn.ignored_ccs); err != nil {
				async_handshake_fail(conn, err)
				return
			}
		case .Alert:
			p.peer_alerted = true
			async_handshake_fail(conn, peer_alert_error(body[0], body[1])); return
		case .Handshake:
			complete, append_error := server_hello_message_append(
				conn.hello[:server_hello_storage_size(p)],
				body,
				&conn.hello_used,
				server_hello_cap(p),
			)
			if append_error != nil {
				async_handshake_fail(
					conn,
					append_error,
				)
				return
			}

			if complete {
				message := conn.hello[:conn.hello_used]
				err :=
					server_hello_retry_accept(p, message) if \
						hello_is_retry(message) else \
						server_hello_accept(p, message)
				if err != nil {
					async_handshake_fail(conn, err)
					return
				}

				conn.hello_used = 0
				if p.phase == .Server_Hello_Received {
					if key_error := client_handshake_keys_init(p); key_error != nil {
						async_handshake_fail(
							conn,
							key_error,
						)
						return
					}

					allocation_error: mem.Allocator_Error
					conn.flight, allocation_error = make([]u8, 4096, conn.allocator)
					if allocation_error != nil {
						async_handshake_fail(
							conn,
							allocation_error,
						)
						return
					}
				}
			}
		}

	} else {
		if err := handshake_record_header_validate(p, header); err != nil {
			async_handshake_fail(conn, err)
			return
		}

		if header.content_type == .Change_Cipher_Spec {
			if handshake_ccs_refused(p) {
				async_handshake_fail(conn, .Too_Many_Change_Cipher_Specs)
				return
			}

			if err := server_hello_ccs_validate(body, &conn.ignored_ccs); err != nil {
				async_handshake_fail(conn, err)
				return
			}

		} else {
			content, err := handshake_record_decrypt(
				p,
				conn.rx_plain[:],
				conn.rx_wire[:conn.rx_expected],
				header,
			)
			if err != nil {
				async_handshake_fail(conn, err)
				return
			}

			needed := conn.flight_used + len(content)

			if needed > MAX_SERVER_FLIGHT_SIZE {
				async_handshake_fail(conn, .Server_Flight_Oversized)
				return
			}

			if needed > len(conn.flight) {
				storage, allocation_error := make(
					[]u8,
					min(MAX_SERVER_FLIGHT_SIZE, max(needed, 2 * len(conn.flight))),
					conn.allocator,
				)
				if allocation_error != nil {
					async_handshake_fail(
						conn,
						allocation_error,
					)
					return
				}

				copy(storage, conn.flight[:conn.flight_used])
				crypto.zero_explicit(raw_data(conn.flight), len(conn.flight))
				delete(conn.flight, conn.allocator)
				conn.flight = storage
			}

			copy(conn.flight[conn.flight_used:], content)
			conn.flight_used += len(content)
		}
	}

	async_record_consumed(conn)
	async_queue(conn)
}

handshake_until_check :: proc(conn: ^Conn, deadline: time.Time) -> Error {
	if deadline != (time.Time{}) && time.diff(time.now(), deadline) <= 0 {
		conn.handshake_complete = false
		return handshake_fail(conn, transport.Network_Error(transport.TCP_Recv_Error.Timeout))
	}

	return {}
}

MAX_SERVER_CERTIFICATES :: 16
MAX_CERTIFICATE_MESSAGE_SIZE :: 1 << 20
SERVER_CERTIFICATE_VERIFY_CONTEXT :: "TLS 1.3, server CertificateVerify"

// Owns the parsed certificates' allocated tables, but borrows their DER from
// the Certificate handshake message. Keep that message alive and unchanged
// until this value is destroyed. Do not copy an owning value after parsing.
Server_Certificates :: struct {
	chain: [MAX_SERVER_CERTIFICATES]x509.Certificate,
	count: int,
}

// RFC 8446 section 4.4.2, X.509 server authentication. Our ClientHello offers
// no CertificateEntry extensions, so any nonempty entry extensions are an
// unsolicited extension. Failure releases all partially parsed certificates.
engine_server_certificates_parse :: proc(
	message: []u8,
	allocator := context.allocator,
) -> (
	Server_Certificates,
	Error,
) {
	certs: Server_Certificates
	err := authentication_certificates_parse_into(&certs, message, allocator)

	if err != nil {
		server_certificates_destroy(&certs, allocator)
	}

	return certs, err
}

server_certificates_destroy :: proc(certs: ^Server_Certificates, allocator := context.allocator) {
	if certs == nil do return

	for i in 0 ..< certs.count do x509.destroy(&certs.chain[i], allocator)
	certs^ = {}
}

engine_verify_server_certificates :: proc(
	certs: ^Server_Certificates,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	allocator := context.allocator,
) -> Error {
	if certs == nil || certs.count < 1 || certs.count > MAX_SERVER_CERTIFICATES {
		return .Empty_Certificate_List
	}

	if !server_name_valid(server_name) {
		return .Invalid_SNI_Hostname
	}

	if len(roots) == 0 {
		return .Invalid_Trust_Roots
	}

	for root in roots {
		if root == nil {
			return .Invalid_Trust_Roots
		}
	}

	if usage := leaf_signature_usage(certs); usage != nil {
		return usage
	}

	return verify_server_chain(certs, server_name, roots, now, allocator)
}

leaf_signature_usage :: proc(certs: ^Server_Certificates) -> Error {
	if certs == nil || certs.count < 1 {
		return nil
	}

	leaf := &certs.chain[0]

	if leaf.has_key_usage && .Digital_Signature not_in leaf.key_usage {
		return x509.Error.Incompatible_Usage
	}

	return nil
}

// Path validation alone: the leaf chains to one of roots through the other
// certificates of the message, is valid at now, allows server authentication
// and names server_name (x509.verify_chain decides what an empty name or an
// IP address means). certs holds at least the leaf.
verify_server_chain :: proc(
	certs: ^Server_Certificates,
	server_name: string,
	roots: []^x509.Certificate,
	now: time.Time,
	allocator := context.allocator,
) -> Error {
	leaf := &certs.chain[0]

	intermediates: [MAX_SERVER_CERTIFICATES - 1]^x509.Certificate
	for i in 1 ..< certs.count do intermediates[i - 1] = &certs.chain[i]
	chain, err := x509.verify_chain(
		leaf,
		{
			roots = roots,
			intermediates = intermediates[:certs.count - 1],
			current_time = now,
			dns_name = server_name,
			required_eku = x509.EKU_Bit.Server_Auth,
		},
		allocator,
	)
	if err != .None {
		return err
	}

	delete(chain, allocator)
	return {}
}

// Checks proof of possession, independently of path validation above. The
// transcript hash must cover ClientHello through Certificate (inclusive),
// excluding CertificateVerify itself. RFC 8446 section 4.4.3.
engine_verify_server_certificate_signature :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	transcript_hash: [32]u8,
) -> Error {
	digest := transcript_hash

	return verify_certificate_signature(certs, message, digest[:], true)
}

// CertificateVerify of either role over a transcript digest of the suite's
// hash. server names the signer.
verify_certificate_signature :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	transcript_digest: []u8,
	server: bool,
	schemes: []Signature_Scheme = COMPATIBLE_SIGNATURE_SCHEMES,
) -> Error {
	if certs == nil || certs.count < 1 || certs.count > MAX_SERVER_CERTIFICATES {
		return .Empty_Certificate_List
	}

	if len(message) < 8 do return .Truncated

	if message[0] != cast(u8)Handshake_Type.Certificate_Verify {
		return .Unexpected_Handshake_Type
	}

	if handshake_body_size(message) + 4 != len(message) {
		return .Certificate_Verify_Length_Mismatch
	}

	scheme := cast(Signature_Scheme)authentication_u16(message, 4)
	signature_size := cast(int)authentication_u16(message, 6)

	if signature_size != len(message) - 8 {
		return .Certificate_Verify_Length_Mismatch
	}

	if signature_size == 0 {
		return .Invalid_Signature
	}

	// Only a scheme the verifier offered may sign (RFC 8446 section 4.4.3),
	// and never PKCS#1 v1.5 or SHA-1, which signature_algorithms may list
	// for certificate signatures only.
	if !signature_scheme_offered(schemes, scheme) || !certificate_verify_scheme_allowed(scheme) {
		return .Unsupported_Signature_Scheme
	}

	signature := message[8:]
	signed_storage: [MAX_CERTIFICATE_VERIFY_INPUT_SIZE]u8
	signed := certificate_verify_content(signed_storage[:], transcript_digest, server)
	valid, signature_error := authentication_signature_check(
		&certs.chain[0],
		scheme,
		signed,
		signature,
	)
	if signature_error != nil do return signature_error
	if !valid {
		return .Invalid_Signature
	}

	return {}
}

// Whether scheme may sign a TLS 1.3 CertificateVerify: RFC 8446 section
// 4.4.3 requires RSASSA-PSS for RSA keys whatever signature_algorithms lists,
// and section 4.2.3 rules out SHA-1. Go and BoringSSL refuse the same.
certificate_verify_scheme_allowed :: proc(scheme: Signature_Scheme) -> bool {
	#partial switch scheme {
	case .Rsa_Pkcs1_Sha256, .Rsa_Pkcs1_Sha384, .Rsa_Pkcs1_Sha512, .Rsa_Pkcs1_Sha1, .Ecdsa_Sha1:
		return false
	}

	return true
}

// Verifies signature over signed with the leaf's key under scheme: every
// scheme of upstream's SIGNATURE_SCHEMES, through upstream's scheme tables.
// The caller has already restricted scheme to the ones it offered.
authentication_signature_check :: proc(
	leaf: ^x509.Certificate,
	scheme: Signature_Scheme,
	signed, signature: []u8,
) -> (
	bool,
	Error,
) {
	if !signature_scheme_offered(SIGNATURE_SCHEMES, scheme) {
		return false, .Unsupported_Signature_Scheme
	}

	key_type := SIGNATURE_SCHEME_TO_X509_PUBLIC_KEY[scheme]

	if key_type != leaf.public_key_algorithm {
		return false, .Signature_Key_Mismatch
	}

	algorithm := SIGNATURE_SCHEME_HASH[scheme]
	valid: bool
	#partial switch key_type {
	case .Ed25519:
		pub: ed25519.Public_Key
		if !ed25519.public_key_set_bytes(&pub, leaf.ec_point) {
			return false, .Invalid_Public_Key
		}

		defer ed25519.public_key_clear(&pub)
		valid = ed25519.verify(&pub, signed, signature)
	case .ECDSA_P256, .ECDSA_P384:
		curve := ecdsa.Curve.SECP256R1

		if key_type == .ECDSA_P384 {
			curve = .SECP384R1
		}

		pub: ecdsa.Public_Key
		if !ecdsa.public_key_set_bytes(&pub, curve, leaf.ec_point) {
			return false, .Invalid_Public_Key
		}

		defer ecdsa.public_key_clear(&pub)
		valid = ecdsa.verify_asn1(&pub, algorithm, signed, signature)
	case .RSA:
		if !authentication_rsa_modulus_allowed(leaf.rsa_n) {
			return false, .Invalid_Public_Key
		}

		pub: rsa.Public_Key
		if !rsa.public_key_set_bytes(&pub, leaf.rsa_n, leaf.rsa_e) {
			return false, .Invalid_Public_Key
		}

		defer rsa.public_key_clear(&pub)
		if signature_scheme_is_pkcs1(scheme) {
			valid = rsa.verify_pkcs1(&pub, algorithm, signed, signature)
		} else {
			// TLS requires MGF1 with the same hash and a digest-sized salt.
			valid = rsa.verify_pss(
				&pub,
				algorithm,
				hash.DIGEST_SIZES[algorithm],
				signed,
				signature,
				mgf1_algo = algorithm,
			)
		}
	case:
		return false, .Unsupported_Signature_Scheme
	}

	return valid, {}
}

// RFC 9325 section 4.5: RSA authentication takes a modulus of 2048 bits
// or more, and no more than the fork's rsa package verifies.
authentication_rsa_modulus_allowed :: proc(n: []u8) -> bool {
	modulus := bytes.trim_left(n, []u8{ 0 })

	if len(modulus) < 256 do return false
	if len(modulus) > rsa.MODULUS_MAX_SIZE / 8 do return false

	return len(modulus) > 256 || modulus[0] >= 0x80
}

signature_scheme_is_pkcs1 :: proc(scheme: Signature_Scheme) -> bool {
	return scheme == .Rsa_Pkcs1_Sha256 || scheme == .Rsa_Pkcs1_Sha384 || scheme == .Rsa_Pkcs1_Sha512
}

authentication_certificates_parse_into :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	allocator: runtime.Allocator,
) -> Error {
	if len(message) > MAX_CERTIFICATE_MESSAGE_SIZE {
		return .Message_Oversized
	}

	if len(message) < 8 do return .Truncated

	if message[0] != cast(u8)Handshake_Type.Certificate {
		return .Unexpected_Handshake_Type
	}

	if handshake_body_size(message) + 4 != len(message) {
		return .Length_Mismatch
	}

	if message[4] != 0 {
		return .Invalid_Certificate_Context
	}

	list_size := authentication_u24(message, 5)

	if list_size != len(message) - 8 {
		return .Length_Mismatch
	}

	if list_size == 0 {
		return .Empty_Certificate_List
	}

	return authentication_certificate_entries_parse(certs, message, allocator)
}

authentication_certificate_entries_parse :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	allocator: runtime.Allocator,
) -> Error {
	at := 8

	for at < len(message) {
		if certs.count == MAX_SERVER_CERTIFICATES {
			return .Too_Many_Certificates
		}

		if len(message) - at < 5 {
			return .Truncated
		}

		certificate_size := authentication_u24(message, at)
		at += 3
		if certificate_size == 0 {
			return .Empty_Certificate
		}

		if certificate_size > len(message) - at - 2 {
			return .Truncated
		}

		der := message[at:at + certificate_size]
		at += certificate_size
		extensions_size := cast(int)authentication_u16(message, at)
		at += 2
		if extensions_size > len(message) - at {
			return .Truncated
		}

		if extensions_size != 0 {
			return .Unsupported_Certificate_Extension
		}

		cert, err := x509.parse(der, allocator)

		if err != .None {
			return err
		}

		certs.chain[certs.count] = cert
		certs.count += 1
	}

	return {}
}

authentication_u16 :: proc(data: []u8, at: int) -> u16 {
	return cast(u16)data[at] << 8 | cast(u16)data[at + 1]
}

authentication_u24 :: proc(data: []u8, at: int) -> int {
	return cast(int)data[at] << 16 | cast(int)data[at + 1] << 8 | cast(int)data[at + 2]
}

// Client_Auth_Type is what a server asks of the client's certificate, as Go's
// tls.ClientAuthType. Go's RequestClientCert and RequireAnyClientCert, which
// accept a certificate without verifying it, are not offered.
Client_Auth_Type :: enum {
	// No certificate is asked for (Go's NoClientCert).
	No_Client_Cert,
	// A certificate is asked for; the client may send none, but one it sends
	// must verify against client_cas (Go's VerifyClientCertIfGiven).
	Verify_Client_Cert_If_Given,
	// The client must send a certificate that verifies against client_cas
	// (Go's RequireAndVerifyClientCert).
	Require_And_Verify_Client_Cert,
}

// A server's client certificate policy: Go's Config.ClientAuth, ClientCAs and
// Time. Borrow the roots and the policy until the handshake finishes.
Client_Auth_Config :: struct {
	client_auth:  Client_Auth_Type,
	// The roots a client certificate must chain to. Required unless
	// client_auth is No_Client_Cert.
	client_cas:   []^x509.Certificate,
	// The time certificates are checked at (Go's Time, a clock where this is
	// an instant). Zero is the clock at the check.
	current_time: time.Time,
}

Peer_Identity :: struct {
	authenticated:      bool,
	certificate_sha256: [32]u8,
}

client_auth_config_valid :: proc(config: ^Client_Auth_Config) -> bool {
	if config == nil || config.client_auth == .No_Client_Cert {
		return true
	}

	if config.client_auth != .Verify_Client_Cert_If_Given &&
	   config.client_auth != .Require_And_Verify_Client_Cert {
		return false
	}

	if len(config.client_cas) == 0 { return false }

	for root in config.client_cas {
		if root == nil {
			return false
		}
	}

	return true
}

Client_Certificate_Request :: struct {
	schemes: [32]u16,
	count:   int,
}

client_certificate_request_schemes :: proc(message: []u8) -> (Client_Certificate_Request, Error) {
	request: Client_Certificate_Request
	if len(message) < 11 { return {}, .Malformed_Message }
	if message[0] != 13 { return {}, .Malformed_Message }
	if handshake_body_size(message) + 4 != len(message) { return {}, .Malformed_Message }
	if message[4] != 0 { return {}, .Malformed_Message }

	if int(authentication_u16(message, 5)) != len(message) - 7 {
		return {}, .Malformed_Message
	}

	at := 7
	have := false
	seen: [64]u16
	seen_n := 0

	for at < len(message) {
		if len(message) - at < 4 || seen_n == len(seen) {
			return {}, .Malformed_Message
		}

		typ := authentication_u16(message, at)
		n := int(authentication_u16(message, at + 2))
		at += 4
		if n > len(message) - at {
			return {}, .Malformed_Message
		}

		for prior in seen[:seen_n] {
			if prior == typ {
				return {}, .Malformed_Message
			}
		}

		seen[seen_n] = typ
		seen_n += 1
		if typ == 13 {
			if n < 4 || n & 1 != 0 || int(authentication_u16(message, at)) != n - 2 {
				return {}, .Malformed_Message
			}

			request.count = certificate_request_schemes_keep(
				&request.schemes,
				message[at + 2:at + n],
			)
			have = true
		}

		at += n
	}

	if !have {
		return {}, .Malformed_Message
	}

	return request, {}
}

// Keeps at most len(kept) of the schemes of a signature_algorithms list (two
// bytes each): the ones this client signs with first, in the server's order,
// then the others while room remains. A longer list is legal (RFC 8446
// section 4.2.3 allows up to 2^15-1 schemes); the overflow is dropped rather
// than the request refused. Returns how many were kept.
certificate_request_schemes_keep :: proc(kept: ^[32]u16, list: []u8) -> int {
	count := 0

	for supported in ([]bool{ true, false }) {
		for i := 0; i + 1 < len(list) && count < len(kept); i += 2 {
			scheme := authentication_u16(list, i)

			if signature_scheme_offered(SIGNATURE_SCHEMES, Signature_Scheme(scheme)) == supported {
				kept[count] = scheme
				count += 1
			}
		}
	}

	return count
}

client_auth_request_decode :: proc(conn: ^Conn, message: []u8) -> Error {
	request, e := client_certificate_request_schemes(message)

	if e != nil {
		return e
	}

	conn.client_auth_schemes = request.schemes
	conn.client_auth_scheme_count = request.count
	conn.client_auth_requested = true
	return {}
}

// Certificate_Request_Info is what a server asked for when it requested a
// client certificate, as Go's tls.CertificateRequestInfo.
Certificate_Request_Info :: struct {
	// The signature schemes the server accepts, as their TLS code points
	// (RFC 8446 section 4.2.3). Borrowed for the call.
	signature_schemes: []u16,
}

// Get_Client_Certificate chooses the certificate a client sends, as Go's
// Config.GetClientCertificate. Nil sends none. user is the config's
// get_client_certificate_user. It runs on the handshake's thread and must not
// block.
Get_Client_Certificate :: proc(info: ^Certificate_Request_Info, user: rawptr) -> ^Certificate

// The certificate a client sends for a CertificateRequest offering schemes, as
// Go's getClientCertificate: the callback's choice, else the first certificate
// whose key signs with a scheme the server accepts, else none. The chosen
// generation is pinned until the caller releases the lease.
client_certificate_pin :: proc(
	certificates: []^Certificate,
	get_client_certificate: Get_Client_Certificate,
	user: rawptr,
	schemes: []u16,
) -> (
	cert: ^Certificate,
	lease: Certificate_Lease,
	credential: ^Credential,
	err: Error,
) {
	if get_client_certificate != nil {
		info := Certificate_Request_Info {
			signature_schemes = schemes,
		}

		cert = get_client_certificate(&info, user)
		if cert == nil {
			return
		}

		lease, credential, err = certificate_pin(cert)
		if err != nil {
			return nil, {}, nil, err
		}

		return
	}

	for candidate in certificates {
		l, c, e := certificate_pin(candidate)

		if e != nil {
			continue
		}

		scheme := u16(credential_signature_scheme(c))

		for offered in schemes {
			if offered == scheme {
				return candidate, l, c, nil
			}
		}

		_ = certificate_release(candidate, &l)
	}

	return
}

// Produce the client's Certificate and CertificateVerify flight, excluding
// Finished, for the certificate client_certificate_pin chose. The transcript
// already includes the authenticated server Finished. The result is owned by
// allocator and borrows no key or DER.
client_certificates_flight :: proc(
	certificates: []^Certificate,
	get_client_certificate: Get_Client_Certificate,
	user: rawptr,
	schemes: []u16,
	transcript: ^Handshake_Transcript,
	allocator: mem.Allocator,
	request_context: []u8 = nil,
) -> (
	[]u8,
	Error,
) {
	cert, lease, credential, e := client_certificate_pin(
		certificates,
		get_client_certificate,
		user,
		schemes,
	)

	if e != nil {
		return nil, .Authentication_Failed
	}

	defer if cert != nil {
		_ = certificate_release(cert, &lease)
	}

	return client_authentication_flight(credential, schemes, transcript, allocator, request_context)
}

// The flight for one pinned generation, or an empty Certificate for nil.
client_authentication_flight :: proc(
	credential: ^Credential,
	schemes: []u16,
	transcript: ^Handshake_Transcript,
	allocator: mem.Allocator,
	request_context: []u8 = nil,
) -> (
	[]u8,
	Error,
) {
	if len(request_context) > 255 {
		return nil, .Malformed_Message
	}

	count, total := 0, 0
	scheme: u16
	if credential != nil {
		if credential_check_client_leaf(credential, time.now()) != nil {
			return nil, .Invalid_Certificate_Usage
		}

		selected := credential_signature_scheme(credential)

		for offered in schemes {
			if offered == u16(selected) {
				scheme = offered
				break
			}
		}

		if scheme != 0 {
			count = credential_certificate_count(credential)
			for i in 0 ..< count {
				der, der_error := credential_certificate_der(credential, i)

				if der_error != nil || len(der) > MAX_CERTIFICATE_MESSAGE_SIZE - total - 5 {
					return nil, .Server_Flight_Oversized
				}

				total += 5 + len(der)
			}
		}
	}

	head := 8 + len(request_context)
	size := head + total

	if count > 0 {
		size += 520
	}

	flight, ae := make([]u8, size, allocator)

	if ae != nil {
		return nil, ae
	}

	success := false
	defer if !success {
		crypto.zero_explicit(raw_data(flight), len(flight))
		delete(flight, allocator)
	}

	flight[0] = 11
	server_flight_put24(flight[1:4], head - 4 + total)
	flight[4] = u8(len(request_context))
	copy(flight[5:], request_context)
	server_flight_put24(flight[head - 3:head], total)
	at := head

	for i in 0 ..< count {
		der, e := credential_certificate_der(credential, i)

		if e != nil {
			return nil, .Authentication_Failed
		}

		server_flight_put24(flight[at:at + 3], len(der))
		at += 3
		at += copy(flight[at:], der)
		at += 2
	}

	transcript_update(transcript, flight[:at])
	if count > 0 {
		digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		signed_storage: [MAX_CERTIFICATE_VERIFY_INPUT_SIZE]u8
		signed := certificate_verify_content(
			signed_storage[:],
			transcript_hash(transcript, digest_storage[:]),
			false,
		)
		selected := credential_signature_scheme(credential)
		n, e := credential_sign_sha256(credential, selected, signed, flight[at + 8:])

		if e != nil {
			return nil, .Authentication_Failed
		}

		flight[at] = 15
		server_flight_put24(flight[at + 1:at + 4], 4 + n)
		flight[at + 4], flight[at + 5], flight[at + 6], flight[at + 7] = u8(
			scheme >> 8,
		), u8(scheme), u8(n >> 8), u8(n)
		transcript_update(transcript, flight[at:at + 8 + n])
		at += 8 + n
	}

	// Preserve the full allocation extent for correct custom allocator release.
	out, copy_error := make([]u8, at, allocator)

	if copy_error != nil {
		return nil, copy_error
	}

	copy(out, flight[:at])
	crypto.zero_explicit(raw_data(flight), len(flight))
	delete(flight, allocator)
	success = true
	return out, {}
}

client_auth_prepare :: proc(conn: ^Conn) -> Error {
	if !conn.client_auth_requested {
		return {}
	}

	conn.client_auth_used = true
	if raw_data(conn.client_auth_flight) != nil {
		return {}
	}

	flight, e := client_certificates_flight(
		conn.config.certificates,
		conn.config.get_client_certificate,
		conn.config.get_client_certificate_user,
		conn.client_auth_schemes[:conn.client_auth_scheme_count],
		&conn.server_finished_transcript,
		conn.allocator,
		conn.client_auth_context[:conn.client_auth_context_size],
	)
	if e != nil {
		return e
	}

	if client_certificates_single(conn.config.certificates, conn.config.get_client_certificate) {
		// The session is scoped by the leaf actually sent.
		first := 8 + conn.client_auth_context_size

		if len(flight) > first + 5 && flight[0] == 11 {
			n := authentication_u24(flight, first)

			if n > 0 && n <= len(flight) - first - 3 {
				conn.session_identity = ticket_hash(flight[first + 3:first + 3 + n])
				conn.session_identity_present = true
				conn.session_identity_valid = true
			}
		}

	} else {
		identity, present, valid := client_certificates_identity(
			conn.config.certificates,
			conn.config.get_client_certificate,
			conn.config.get_client_certificate_user,
		)
		conn.session_identity = identity
		conn.session_identity_present = present
		conn.session_identity_valid = valid
	}

	conn.client_auth_flight = flight
	return {}
}

client_auth_clear :: proc(conn: ^Conn) {
	if raw_data(conn.client_auth_flight) != nil {
		crypto.zero_explicit(raw_data(conn.client_auth_flight), len(conn.client_auth_flight))
		delete(conn.client_auth_flight, conn.allocator)
	}

	conn.client_auth_flight = nil
	conn.client_auth_offset = 0
	conn.client_auth_requested = false
	conn.client_auth_scheme_count = 0
	crypto.zero_explicit(&conn.client_auth_schemes, size_of(conn.client_auth_schemes))
}
