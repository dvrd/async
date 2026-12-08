package tls

import "core:bytes"
import "core:crypto"
import "core:crypto/aes"
import "core:crypto/ecdh"
import "core:crypto/ecdsa"
import "core:crypto/hmac"
import "core:crypto/rsa"
import "core:crypto/x509"
import "core:io"
import transport "core:net"
import "core:time"

// One fresh ECDHE handshake for the two AES-128-GCM suites. No tickets,
// resumption, renegotiation, or second connection. Certificate and hostname
// checks are the existing TLS 1.3 verifier.
TLS12_Client :: struct {
	negotiated:        bool,
	cipher:            u16,
	client_random:     [32]u8,
	server_random:     [32]u8,
	server_hello:      [TLS12_MAX_SERVER_HELLO_SIZE]u8,
	server_hello_size: int,
	send, receive:     TLS12_Record_Protection,
	// Handshake bytes that shared the ServerHello record. Owned until the
	// flight is consumed or the handshake is abandoned.
	prefix:            []u8,
}

// Certificate chains in the compatibility probes fit well under this. A larger
// message is refused instead of growing the flight without a bound.
TLS12_FLIGHT_STORAGE :: 256 * 1024

tls12_client_clear :: proc(conn: ^Conn) {
	if conn == nil do return
	tls12_prefix_release(conn)
	crypto.zero_explicit(&conn.tls12, size_of(conn.tls12))
}

tls12_prefix_release :: proc(conn: ^Conn) {
	if conn == nil || conn.tls12.prefix == nil do return
	delete(conn.tls12.prefix, conn.allocator)
	conn.tls12.prefix = nil
}

tls12_server_hello_selected :: proc(message: []u8) -> bool {
	cipher, ok := tls12_server_hello_cipher(message)

	return ok &&
		(
			cipher == TLS12_ECDHE_RSA_AES128_GCM_SHA256 ||
				cipher == TLS12_ECDHE_ECDSA_AES128_GCM_SHA256
		)
}

tls12_server_hello_cipher :: proc(message: []u8) -> (u16, bool) {
	if len(message) < 39 do return 0, false
	session := int(message[38])

	if session > 32 do return 0, false
	at := 39 + session

	if len(message) < at + 2 do return 0, false
	return hello_u16(message, at), true
}

tls12_server_hello_accept :: proc(conn: ^Conn, message: []u8) -> Error {
	// RFC 8446 section 4.1.4: the ServerHello after a HelloRetryRequest
	// negotiates the version the retry did, TLS 1.3.
	if conn.retry_transcript_size != 0 {
		return server_hello_fail(conn, .Unsupported_TLS_Version)
	}

	if len(message) > len(conn.tls12.server_hello) {
		return server_hello_fail(conn, .Message_Oversized)
	}

	copy(conn.tls12.server_hello[:], message)
	conn.tls12.server_hello_size = len(message)
	offer := TLS12_Client_Hello {
		server_name    = conn.config.server_name,
		random         = conn.tls12.client_random,
		alpn_protocols = conn.config.next_protos,
		session_id     = conn.legacy_session_id[:conn.legacy_session_id_size],
	}

	hello, decode_error := tls12_server_hello_decode(
		conn.tls12.server_hello[:len(message)],
		offer,
		true,
	)

	if decode_error != .None {
		return server_hello_fail(conn, tls12_hello_error_map(decode_error))
	}

	if len(hello.alpn_selected) > len(conn.alpn_selected) {
		return server_hello_fail(conn, .Unsolicited_Extension)
	}

	copy(conn.alpn_selected[:], hello.alpn_selected)
	conn.alpn_selected_size = len(hello.alpn_selected)
	conn.tls12.server_random = hello.random
	conn.tls12.cipher = hello.cipher_suite
	conn.tls12.negotiated = true
	// RFC 8446 section 4.2.10: a server that ignored early_data and answered
	// with an ordinary 1-RTT handshake rejected the early data; one that
	// negotiated TLS 1.2 ignored every TLS 1.3 extension. The caller's
	// fallback effect then runs as after any rejection.
	if conn.early_offered {
		conn.early_rejected = true
	}

	conn.phase = .Server_Hello_Received
	return {}
}

// The negotiated parameters of a TLS 1.2 connection. Cipher_Suite holds
// the TLS 1.3 suites and its tables are indexed by every member, so the
// TLS 1.2 suite stays in conn.tls12.cipher (Connection_State.tls12_cipher_suite)
// and cipher_suite is left zero.
tls12_server_parameters :: proc(conn: ^Conn) -> Server_Hello {
	return { random = conn.tls12.server_random, version = TLS12_VERSION }
}

tls12_hello_error_map :: proc(err: TLS12_Hello_Error) -> Error {
	switch err {
	case .None:
		return nil
	case .Truncated:
		return .Truncated
	case .Length_Mismatch:
		return .Length_Mismatch
	case .Unexpected_Message:
		return .Not_A_Server_Hello
	case .Unsupported_Version, .Downgrade_Detected:
		return .Unsupported_TLS_Version
	case .Invalid_Session_ID:
		return .Session_ID_Mismatch
	case .Unoffered_Cipher:
		return .Unoffered_Cipher
	case .Invalid_Compression:
		return .Invalid_Compression
	case .Duplicate_Extension:
		return .Repeated_Extension
	case .Unsupported_Extension, .Invalid_Extension, .Missing_Extended_Master_Secret,
	     .Missing_Secure_Renegotiation, .Invalid_ALPN, .Invalid_Server_Name,
	     .Destination_Undersized:
		return .Unsolicited_Extension
	}

	return .Unsolicited_Extension
}

tls12_client_establish :: proc(conn: ^Conn) -> Error {
	if conn == nil || !conn.tls12.negotiated || conn.phase != .Server_Hello_Received {
		return handshake_fail(conn, .Invalid_State)
	}

	storage, allocation_error := make([]u8, TLS12_FLIGHT_STORAGE, conn.allocator)

	if allocation_error != nil {
		return handshake_fail(conn, allocation_error)
	}

	defer delete(storage, conn.allocator)
	framer, framer_error := tls12_framing_init(storage)

	if framer_error != .None {
		return handshake_fail(conn, .Invalid_State)
	}

	transcript: Handshake_Transcript
	transcript_init(&transcript)
	transcript_update(&transcript, handshake_effective_client_hello(conn))
	transcript_update(&transcript, conn.tls12.server_hello[:conn.tls12.server_hello_size])

	pending := conn.tls12.prefix
	scratch: [MAX_PLAINTEXT_SIZE]u8
	certificate, certificate_error := tls12_take_handshake(
		conn,
		&framer,
		&pending,
		scratch[:],
		u8(Handshake_Type.Certificate),
	)

	if certificate_error != nil do return certificate_error
	defer delete(certificate, conn.allocator)
	transcript_update(&transcript, certificate)

	exchange, exchange_error := tls12_take_handshake(
		conn,
		&framer,
		&pending,
		scratch[:],
		TLS12_SERVER_KEY_EXCHANGE_TYPE,
	)

	if exchange_error != nil do return exchange_error
	defer delete(exchange, conn.allocator)
	transcript_update(&transcript, exchange)

	done, done_error := tls12_take_handshake(conn, &framer, &pending, scratch[:], 14)

	if done_error != nil do return done_error
	defer delete(done, conn.allocator)
	if len(done) != 4 || handshake_body_size(done) != 0 {
		return handshake_fail(conn, .Malformed_Message)
	}

	transcript_update(&transcript, done)
	if len(pending) != 0 {
		return handshake_fail(conn, .Unexpected_Handshake_Message)
	}

	certs, parse_error := tls12_server_certificates_parse(certificate, conn.allocator)

	if parse_error != nil {
		return handshake_fail(conn, parse_error)
	}

	defer server_certificates_destroy(&certs, conn.allocator)
	// What the dual hello's supported_groups and signature_algorithms offer a
	// TLS 1.2 server (Ed25519 is TLS 1.3's alone here).
	groups := COMPATIBLE_GROUPS_LISTED
	schemes := TLS12_SIGNATURE_SCHEMES
	view, authenticated := tls12_authenticate_server_key_exchange(
		&certs,
		exchange,
		conn.config,
		conn.tls12.client_random,
		conn.tls12.server_random,
		conn.tls12.cipher,
		groups,
		schemes,
		time.now(),
		conn.allocator,
	)
	if authenticated != nil {
		// The chain, the leaf's key and the signature keep their cause. A
		// ServerKeyExchange refused for its own syntax or parameters has no
		// name of upstream's: it is an authentication that failed.
		_, chain := authenticated.(x509.Error)

		switch authenticated {
		case .Invalid_SNI_Hostname, .Invalid_Trust_Roots, .Empty_Certificate_List,
			.Invalid_Certificate_Usage,
		.Invalid_Public_Key, .Invalid_Signature, .Unsupported_Signature_Scheme,
			.Signature_Key_Mismatch:
			chain = true
		}

		if chain {
			return handshake_fail(conn, authenticated)
		}

		return handshake_fail(conn, .Authentication_Failed)
	}

	curve: ecdh.Curve
	point_len: int
	if view.group == .X25519 {
		curve, point_len = .X25519, 32
	} else if view.group == .Secp256r1 {
		curve, point_len = .SECP256R1, 65
	} else if view.group == .Secp384r1 {
		curve, point_len = .SECP384R1, 97
	} else {
		return handshake_fail(conn, .Authentication_Failed)
	}

	private: ecdh.Private_Key
	defer ecdh.private_key_clear(&private)
	if !ecdh.private_key_generate(&private, curve) {
		return handshake_fail(conn, .Key_Derivation_Failed)
	}

	public_point: [97]u8
	ecdh.private_key_public_bytes(&private, public_point[:point_len])
	peer: ecdh.Public_Key
	defer ecdh.public_key_clear(&peer)
	if !ecdh.public_key_set_bytes(&peer, curve, view.public_key) {
		return handshake_fail(conn, .Authentication_Failed)
	}

	// The x-coordinate: 32 bytes for X25519 and P-256, 48 for P-384.
	premaster_storage: [48]u8
	defer crypto.zero_explicit(&premaster_storage, size_of(premaster_storage))
	premaster := premaster_storage[:ecdh.SHARED_SECRET_SIZES[curve]]

	if !ecdh.ecdh(&private, &peer, premaster) {
		return handshake_fail(conn, .Key_Derivation_Failed)
	}

	cke: [4 + 1 + 97]u8
	body_len := 1 + point_len
	cke[0] = 16
	cke[1], cke[2], cke[3] = 0, 0, u8(body_len)
	cke[4] = u8(point_len)
	copy(cke[5:], public_point[:point_len])
	cke_size := 5 + point_len
	transcript_update(&transcript, cke[:cke_size])
	client_hash := transcript_snapshot(&transcript)
	master, schedule_error := tls12_extended_master_secret(premaster, client_hash)
	defer crypto.zero_explicit(&master, size_of(master))
	if schedule_error != .None {
		return handshake_fail(conn, .Key_Derivation_Failed)
	}

	keys := tls12_key_block(master, conn.tls12.client_random, conn.tls12.server_random)
	defer tls12_key_block_clear(&keys)
	tls12_record_protection_init(&conn.tls12.send, keys.client_key, keys.client_iv)
	tls12_record_protection_init(&conn.tls12.receive, keys.server_key, keys.server_iv)

	if send_error := tls12_send_plaintext(conn, .Handshake, cke[:cke_size]); send_error != nil {
		return send_error
	}

	ccs := [?]u8{ 1 }

	if send_error := tls12_send_plaintext(conn, .Change_Cipher_Spec, ccs[:]); send_error != nil {
		return send_error
	}

	finished: [TLS12_FINISHED_MESSAGE_SIZE]u8
	finished_size, finished_error := tls12_finished_encode(finished[:], master, client_hash, false)

	if finished_error != nil {
		return handshake_fail(conn, finished_error)
	}

	if send_error := tls12_send_encrypted(conn, .Handshake, finished[:finished_size]);
	   send_error != nil {
		return send_error
	}

	transcript_update(&transcript, finished[:finished_size])
	server_hash := transcript_snapshot(&transcript)

	if ccs_error := tls12_expect_server_ccs(conn, scratch[:]); ccs_error != nil {
		return ccs_error
	}

	content, peer_finished, _, open_error := tls12_read_encrypted(conn)

	if open_error != nil do return open_error
	if content == .Alert {
		return tls12_encrypted_alert(conn, peer_finished)
	}

	if content != .Handshake {
		return handshake_fail(conn, .Unexpected_Handshake_Message)
	}

	if verified := tls12_finished_verify(peer_finished, master, server_hash, true);
	   verified != nil {
		return handshake_fail(conn, verified)
	}

	conn.server_parameters = tls12_server_parameters(conn)
	clear_ephemeral_keys(&conn.ephemeral)
	tls12_prefix_release(conn)
	conn.application.initialized = true
	conn.phase = .Established
	conn.handshake_complete = true
	return {}
}

tls12_take_handshake :: proc(
	conn: ^Conn,
	framer: ^TLS12_Handshake_Framer,
	pending: ^[]u8,
	scratch: []u8,
	expected: u8,
) -> (
	[]u8,
	Error,
) {
	message, read_error := tls12_next_handshake(conn, framer, pending, scratch)

	if read_error != nil do return nil, read_error
	kind := message[0]

	if kind == u8(Handshake_Type.Certificate_Request) {
		return nil, handshake_fail(conn, .Client_Authentication_Unsupported)
	}

	if kind != expected {
		return nil, handshake_fail(conn, .Unexpected_Handshake_Message)
	}

	copied, allocation_error := make([]u8, len(message), conn.allocator)

	if allocation_error != nil {
		return nil, handshake_fail(conn, allocation_error)
	}

	copy(copied, message)
	if tls12_framing_next(framer) != .None {
		delete(copied, conn.allocator)
		return nil, handshake_fail(conn, .Invalid_State)
	}

	return copied, {}
}

tls12_next_handshake :: proc(
	conn: ^Conn,
	framer: ^TLS12_Handshake_Framer,
	pending: ^[]u8,
	scratch: []u8,
) -> (
	[]u8,
	Error,
) {
	for {
		if len(pending^) > 0 {
			consumed, message, frame_error := tls12_framing_push(framer, pending^)

			if frame_error == .Message_Oversized {
				return nil, handshake_fail(conn, .Server_Flight_Oversized)
			}

			if frame_error != .None {
				return nil, handshake_fail(conn, .Malformed_Message)
			}

			if consumed > len(pending^) {
				return nil, handshake_fail(conn, .Invalid_State)
			}

			pending^ = pending^[consumed:]
			if message != nil do return message, {}
			if consumed == 0 {
				return nil, handshake_fail(conn, .Malformed_Message)
			}

			continue
		}

		header, body, _, read_error := record_read_plaintext(conn.transport, scratch)

		if read_error != nil {
			return nil, tls12_plaintext_fail(conn, read_error)
		}

		switch header.content_type {
		case .Alert:
			conn.peer_alerted = true
			return nil, handshake_fail(conn, peer_alert_error(body[0], body[1]))
		case .Handshake:
			pending^ = body
		case .Change_Cipher_Spec, .Application_Data, .Invalid:
			return nil, handshake_fail(conn, .Unexpected_Handshake_Message)
		}
	}
}

tls12_plaintext_fail :: proc(conn: ^Conn, err: Error) -> Error {
	// Inside a flight a handshake record without content is a refused header
	// like any other.
	if err == .Empty_Handshake {
		return handshake_fail(conn, .Invalid_Header)
	}

	return handshake_fail(conn, err)
}

tls12_send_plaintext :: proc(conn: ^Conn, content: TLS_Content_Type, body: []u8) -> Error {
	if len(body) > 256 {
		return handshake_fail(conn, .Invalid_State)
	}

	header := record_header_encode(
		{ content_type = content, legacy_version = LEGACY_TLS_1_2, length = u16(len(body)) },
	)
	wire: [5 + 256]u8
	copy(wire[:], header[:])
	copy(wire[RECORD_HEADER_SIZE:], body)
	_, write_error := transport.write_all(conn.transport, wire[:RECORD_HEADER_SIZE + len(body)])

	if write_error != nil {
		return handshake_fail(conn, write_error)
	}

	return {}
}

tls12_send_encrypted :: proc(conn: ^Conn, content: TLS_Content_Type, body: []u8) -> Error {
	wire: [RECORD_HEADER_SIZE + 256]u8
	written, protection_error := tls12_record_seal(&conn.tls12.send, wire[:], content, body)

	if protection_error != nil {
		return handshake_fail(conn, .Seal_Failed)
	}

	_, write_error := transport.write_all(conn.transport, wire[:written])

	if write_error != nil {
		return handshake_fail(conn, write_error)
	}

	return {}
}

tls12_expect_server_ccs :: proc(conn: ^Conn, scratch: []u8) -> Error {
	header, body, _, read_error := record_read_plaintext(conn.transport, scratch)

	if read_error != nil do return tls12_plaintext_fail(conn, read_error)
	if header.content_type == .Alert {
		conn.peer_alerted = true
		return handshake_fail(conn, peer_alert_error(body[0], body[1]))
	}

	if header.content_type != .Change_Cipher_Spec || len(body) != 1 || body[0] != 1 {
		return handshake_fail(conn, .Unexpected_Handshake_Message)
	}

	return {}
}

// received counts the bytes of the record taken from the transport, header
// included, whether or not the read completed.
tls12_read_encrypted :: proc(
	conn: ^Conn,
) -> (content: TLS_Content_Type, body: []u8, received: int, error: Error) {
	wire: [RECORD_HEADER_SIZE + TLS12_MAX_CIPHERTEXT_SIZE]u8
	header_error: transport.Network_Error
	received, header_error = transport.read_exact(conn.transport, wire[:RECORD_HEADER_SIZE])
	if header_error != nil {
		return {}, nil, received, handshake_fail(conn, header_error)
	}

	cipher_size := int(wire[3]) << 8 | int(wire[4])

	if cipher_size < TLS12_GCM_OVERHEAD || cipher_size > TLS12_MAX_CIPHERTEXT_SIZE {
		return {}, nil, received, handshake_fail(conn, .Invalid_Header)
	}

	body_count, body_error := transport.read_exact(
		conn.transport,
		wire[RECORD_HEADER_SIZE:][:cipher_size],
	)
	received += body_count
	if body_error != nil {
		return {}, nil, received, handshake_fail(conn, body_error)
	}

	plain: [MAX_PLAINTEXT_SIZE]u8
	opened: []u8
	protection_error: Error
	content, opened, protection_error = tls12_record_open(
		&conn.tls12.receive,
		plain[:],
		wire[:RECORD_HEADER_SIZE + cipher_size],
	)
	if protection_error != nil {
		return {}, nil, received, handshake_fail(conn, protection_error)
	}

	// The returned view must outlive this frame. Finished is at most 16 bytes
	// and is verified before return; copy it into the connection inbound buffer.
	if len(opened) > len(conn.application.inbound) {
		return {}, nil, received, handshake_fail(conn, .Server_Flight_Oversized)
	}

	copy(conn.application.inbound[:], opened)
	return content, conn.application.inbound[:len(opened)], received, nil
}

tls12_encrypted_alert :: proc(conn: ^Conn, body: []u8) -> Error {
	if len(body) < 2 {
		return handshake_fail(conn, .Malformed_Message)
	}

	conn.peer_alerted = true
	return handshake_fail(conn, peer_alert_error(body[0], body[1]))
}

tls12_application_read :: proc(conn: ^Conn, dst: []u8) -> (int, Error) {
	if err := application_ensure(conn); err != nil do return 0, err
	if len(dst) == 0 do return 0, {}
	state := &conn.application

	if state.inbound_at < state.inbound_size {
		count := copy(dst, state.inbound[state.inbound_at:state.inbound_size])
		state.inbound_at += count
		return count, {}
	}

	if state.peer_closed do return 0, .Close_Notify
	for _ in 0 ..< MAX_NON_APPLICATION_RECORDS {
		content, payload, _, read_error := tls12_application_record_read(conn)

		if read_error != nil do return 0, application_fail(conn, read_error)
		switch content {
		case .Application_Data:
			if len(payload) == 0 do continue
			state.inbound_at = copy(dst, payload)
			state.inbound_size = len(payload)
			return state.inbound_at, {}
		case .Alert:
			if len(payload) != 2 {
				return 0, application_fail(conn, .Invalid_Alert_Length)
			}

			if payload[1] == 0 {
				state.peer_closed = true
				tls12_record_protection_clear(&conn.tls12.receive)
				return 0, .Close_Notify
			}

			// RFC 5246 section 7.2.2: user_canceled is generally a warning,
			// followed by close_notify; TLS 1.3 ignores it too.
			if payload[0] == u8(Alert_Level.Warning) &&
			   payload[1] == u8(Alert_Description.User_Canceled) {
				continue
			}

			return 0, application_fail(conn, peer_alert_error(payload[0], payload[1]))
		case .Handshake:
			// RFC 5246 section 7.4.1.1: a HelloRequest (type 0, empty body)
			// asks the client to renegotiate, which it never does; the
			// message MAY be ignored, and is. Any other handshake message
			// after the handshake is invalid.
			if len(payload) == 4 &&
			   payload[0] == 0 &&
			   payload[1] == 0 &&
			   payload[2] == 0 &&
			   payload[3] == 0 {
				continue
			}

			return 0, application_fail(conn, .Invalid_Post_Handshake)
		case .Change_Cipher_Spec, .Invalid:
			return 0, application_fail(conn, .Unexpected_Content_Type)
		}
	}

	return 0, application_fail(conn, io.Error.No_Progress)
}

tls12_application_write :: proc(conn: ^Conn, src: []u8) -> (written: int, error: Error) {
	if err := application_ensure(conn); err != nil do return 0, err
	for written < len(src) {
		if conn.tls12.send.sequence >= TLS12_MAX_RECORDS_PER_KEY {
			return written, application_fail(conn, .Key_Usage_Limit)
		}

		count := min(MAX_PLAINTEXT_SIZE, len(src) - written)

		if _, err := tls12_application_record_write(conn, .Application_Data, src[written:][:count]);
		   err != nil {
			return written, application_fail(conn, err)
		}

		written += count
	}

	return written, {}
}

tls12_application_close_notify :: proc(conn: ^Conn) -> Error {
	alert := [?]u8{ 1, 0 }
	_, err := tls12_application_record_write(conn, .Alert, alert[:])

	return err
}

tls12_application_record_write :: proc(
	conn: ^Conn,
	content: TLS_Content_Type,
	payload: []u8,
) -> (written: int, error: Error) {
	wire: [RECORD_HEADER_SIZE + TLS12_MAX_CIPHERTEXT_SIZE]u8
	size, protection_error := tls12_record_seal(&conn.tls12.send, wire[:], content, payload)

	if protection_error != nil {
		return 0, .Seal_Failed
	}

	transport_error: transport.Network_Error
	written, transport_error = transport.write_all(conn.transport, wire[:size])
	if transport_error != nil {
		return written, transport_error
	}

	return written, nil
}

// received counts the bytes of the record taken from the transport, header
// included, whether or not the read completed. A transport error of
// Peer_Closed is an end of stream without close_notify.
tls12_application_record_read :: proc(
	conn: ^Conn,
) -> (content: TLS_Content_Type, payload: []u8, received: int, error: Error) {
	wire: [RECORD_HEADER_SIZE + TLS12_MAX_CIPHERTEXT_SIZE]u8
	header_error: transport.Network_Error
	received, header_error = transport.read_exact(conn.transport, wire[:RECORD_HEADER_SIZE])
	if header_error != nil {
		return {}, nil, received, header_error
	}

	if wire[1] != 3 || wire[2] != 3 {
		return {}, nil, received, .Unexpected_Content_Type
	}

	cipher_size := int(wire[3]) << 8 | int(wire[4])

	if cipher_size < TLS12_GCM_OVERHEAD || cipher_size > TLS12_MAX_CIPHERTEXT_SIZE {
		return {}, nil, received, .Record_Oversized
	}

	body_count, body_error := transport.read_exact(
		conn.transport,
		wire[RECORD_HEADER_SIZE:][:cipher_size],
	)
	received += body_count
	if body_error != nil {
		return {}, nil, received, body_error
	}

	protection_error: Error
	content, payload, protection_error = tls12_record_open(
		&conn.tls12.receive,
		conn.application.inbound[:],
		wire[:RECORD_HEADER_SIZE + cipher_size],
	)
	if protection_error != nil {
		return {}, nil, received, protection_error
	}

	return content, payload, received, nil
}

// TLS 1.2 hello codec. The live client offers these suites on the same
// connection as TLS 1.3; this encoder itself stays TLS 1.2-only for tests.
TLS12_VERSION :: u16(0x0303)

// The TLS 1.2 suites of the fallback profile. Cipher_Suite holds the TLS 1.3
// suites only, and its tables are indexed by every member, so these stay in
// their own enumeration.
Tls12_Cipher_Suite :: enum u16 {
	TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xc02b,
	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   = 0xc02f,
}

TLS12_ECDHE_RSA_AES128_GCM_SHA256 :: u16(Tls12_Cipher_Suite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
TLS12_ECDHE_ECDSA_AES128_GCM_SHA256 :: u16(
	Tls12_Cipher_Suite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
)
TLS12_MAX_SERVER_HELLO_SIZE :: 1024

TLS12_Client_Hello :: struct {
	server_name:    string,
	random:         [32]u8,
	alpn_protocols: []string,
	session_id:     []u8,
}

TLS12_Server_Hello :: struct {
	random:                 [32]u8,
	cipher_suite:           u16,
	// Borrowed from the wire; this profile does not resume sessions.
	session_id:             []u8,
	alpn_selected:          []u8,
	extended_master_secret: bool,
	secure_renegotiation:   bool,
}

TLS12_Hello_Error :: enum {
	None,
	Invalid_Server_Name,
	Invalid_ALPN,
	Destination_Undersized,
	Truncated,
	Length_Mismatch,
	Unexpected_Message,
	Unsupported_Version,
	Invalid_Session_ID,
	Unoffered_Cipher,
	Invalid_Compression,
	Duplicate_Extension,
	Unsupported_Extension,
	Invalid_Extension,
	Missing_Extended_Master_Secret,
	Missing_Secure_Renegotiation,
	Downgrade_Detected,
}

// Validates complete handshake framing and exactly the offered extensions.
// tls13_offered enables RFC8446 downgrade-sentinel enforcement for a future
// dual-version offer; do not retry a failed TLS1.3 connection as TLS1.2.
tls12_server_hello_decode :: proc(
	wire: []u8,
	offer: TLS12_Client_Hello,
	tls13_offered := false,
) -> (
	hello: TLS12_Server_Hello,
	error: TLS12_Hello_Error,
) {
	if !server_name_valid(offer.server_name) {
		return {}, .Invalid_Server_Name
	}

	if _, valid := alpn_protocols_size(offer.alpn_protocols); !valid {
		return {}, .Invalid_ALPN
	}

	if len(wire) < 4 {
		return {}, .Truncated
	}

	if wire[0] != 2 {
		return {}, .Unexpected_Message
	}

	if handshake_body_size(wire) + 4 != len(wire) {
		return {}, .Length_Mismatch
	}

	if len(wire) < 42 || len(wire) > TLS12_MAX_SERVER_HELLO_SIZE {
		return {}, .Truncated
	}

	if hello_u16(wire, 4) != TLS12_VERSION {
		return {}, .Unsupported_Version
	}

	copy(hello.random[:], wire[6:38])
	if tls13_offered &&
	   (string(hello.random[24:]) == "DOWNGRD\x01" || string(hello.random[24:]) == "DOWNGRD\x00") {
		return {}, .Downgrade_Detected
	}

	session_size := int(wire[38])
	at := 39

	if session_size > 32 {
		return {}, .Invalid_Session_ID
	}

	if len(wire) - at < session_size + 5 {
		return {}, .Truncated
	}

	hello.session_id = wire[at:at + session_size]
	// The client never resumes a 1.2 session: an echo of the random id it
	// sent for TLS 1.3 compatibility is a server that is not talking to it
	// (Go's client refuses it with illegal_parameter).
	if session_size > 0 && string(hello.session_id) == string(offer.session_id) {
		return {}, .Invalid_Session_ID
	}

	at += session_size
	hello.cipher_suite = hello_u16(wire, at)
	at += 2
	if hello.cipher_suite != TLS12_ECDHE_RSA_AES128_GCM_SHA256 &&
	   hello.cipher_suite != TLS12_ECDHE_ECDSA_AES128_GCM_SHA256 {
		return {}, .Unoffered_Cipher
	}

	if wire[at] != 0 {
		return {}, .Invalid_Compression
	}

	at += 1
	extension_size := int(hello_u16(wire, at))
	at += 2
	if extension_size != len(wire) - at {
		return {}, .Length_Mismatch
	}

	seen: u8
	for at < len(wire) {
		if len(wire) - at < 4 {
			return {}, .Truncated
		}

		kind := hello_u16(wire, at)
		size := int(hello_u16(wire, at + 2))
		at += 4
		if size > len(wire) - at {
			return {}, .Truncated
		}

		data := wire[at:at + size]
		at += size
		bit: u8
		switch kind {
		case 0:
			bit = 1
		case 11:
			bit = 2
		case 16:
			bit = 4
		case 23:
			bit = 8
		case 0xff01:
			bit = 16
		case:
			return {}, .Unsupported_Extension
		}

		if seen & bit != 0 {
			return {}, .Duplicate_Extension
		}

		seen |= bit
		switch kind {
		case 0:
			if len(data) != 0 || transport.parse_address(offer.server_name) != nil {
				return {}, .Invalid_Extension
			}
		case 11:
			// RFC8422 5.2: server capabilities may include formats not in
			// our offer; we still send/accept only uncompressed EC points.
			if len(data) < 2 || int(data[0]) != len(data) - 1 {
				return {}, .Invalid_Extension
			}

			uncompressed := false

			for format in data[1:] {
				if format == 0 {
					uncompressed = true
				}
			}

			if !uncompressed {
				return {}, .Invalid_Extension
			}
		case 16:
			selected, status := alpn_selection_decode(data, offer.alpn_protocols)

			if status != nil {
				return {}, .Invalid_ALPN
			}

			hello.alpn_selected = selected
		case 23:
			if len(data) != 0 {
				return {}, .Invalid_Extension
			}

			hello.extended_master_secret = true
		case 0xff01:
			if len(data) != 1 || data[0] != 0 {
				return {}, .Invalid_Extension
			}

			hello.secure_renegotiation = true
		}
	}

	if !hello.extended_master_secret {
		return {}, .Missing_Extended_Master_Secret
	}

	if !hello.secure_renegotiation {
		return {}, .Missing_Secure_Renegotiation
	}

	return hello, .None
}

TLS12_Framing_Error :: enum {
	None,
	Invalid_State,
	Message_Oversized,
	Overlapping_Buffers,
}

// Single-writer framing cursor over caller-owned storage. Input is copied and
// never retained; returned complete messages borrow storage until next/reset.
// It frames handshake messages, not TLS records or authenticated protocol order.
TLS12_Handshake_Framer :: struct {
	storage:        []u8,
	used, expected: int,
	failure:        TLS12_Framing_Error,
}

tls12_framing_init :: proc(storage: []u8) -> (TLS12_Handshake_Framer, TLS12_Framing_Error) {
	if len(storage) < 4 || len(storage) > MAX_CERTIFICATE_MESSAGE_SIZE {
		return {}, .Invalid_State
	}

	return { storage = storage }, .None
}

// Consumes no more than one message, leaving coalesced record tails with the
// caller. Empty message means more input is needed. A zero-body message still
// returns its four-byte handshake header. An oversized advertised body poisons
// the cursor after consuming its header; no body is copied or allocated.
// Alias/local state errors consume/write nothing. Ownership, record types and
// the per-operation deadline remain the connection driver's responsibility.
tls12_framing_push :: proc(
	state: ^TLS12_Handshake_Framer,
	input: []u8,
) -> (
	consumed: int,
	message: []u8,
	error: TLS12_Framing_Error,
) {
	if state == nil || len(state.storage) < 4 || len(state.storage) > MAX_CERTIFICATE_MESSAGE_SIZE {
		return 0, nil, .Invalid_State
	}

	if state.failure != .None {
		return 0, nil, state.failure
	}

	if state.used < 0 { return 0, nil, .Invalid_State }
	if state.used > len(state.storage) { return 0, nil, .Invalid_State }
	if state.expected < 0 { return 0, nil, .Invalid_State }
	if state.expected > len(state.storage) { return 0, nil, .Invalid_State }

	if state.expected != 0 &&
	   (state.expected < 4 || state.used < 4 || state.used > state.expected) {
		return 0, nil, .Invalid_State
	}

	if state.expected == 0 && state.used >= 4 { return 0, nil, .Invalid_State }

	if bytes.alias(input, state.storage) {
		return 0, nil, .Overlapping_Buffers
	}

	if state.expected > 0 && state.used == state.expected {
		return 0, state.storage[:state.used], .None
	}

	if state.used < 4 {
		n := min(4 - state.used, len(input))
		copy(state.storage[state.used:state.used + n], input[:n])
		state.used += n
		consumed += n
		if state.used < 4 {
			return consumed, nil, .None
		}

		size := 4 + handshake_body_size(state.storage[:4])

		if size > len(state.storage) {
			state.failure = .Message_Oversized
			return consumed, nil, state.failure
		}

		state.expected = size
	}

	n := min(state.expected - state.used, len(input) - consumed)
	copy(state.storage[state.used:state.used + n], input[consumed:consumed + n])
	state.used += n
	consumed += n
	if state.used == state.expected {
		message = state.storage[:state.used]
	}

	return consumed, message, .None
}

// Reset only a complete accepted message. The owner must first discard all
// borrowed message views. A failed/partial cursor requires explicit reinit or
// teardown rather than silently forgetting consumed protocol bytes.
tls12_framing_next :: proc(state: ^TLS12_Handshake_Framer) -> TLS12_Framing_Error {
	if state == nil { return .Invalid_State }
	if len(state.storage) < 4 { return .Invalid_State }
	if len(state.storage) > MAX_CERTIFICATE_MESSAGE_SIZE { return .Invalid_State }
	if state.failure != .None { return .Invalid_State }
	if state.expected < 4 { return .Invalid_State }
	if state.used != state.expected { return .Invalid_State }
	if state.used > len(state.storage) { return .Invalid_State }

	state.used, state.expected = 0, 0
	return .None
}

TLS12_GCM_EXPLICIT_NONCE_SIZE :: 8
TLS12_GCM_OVERHEAD :: TLS12_GCM_EXPLICIT_NONCE_SIZE + GCM_TAG_SIZE
TLS12_MAX_CIPHERTEXT_SIZE :: MAX_PLAINTEXT_SIZE + TLS12_GCM_OVERHEAD
// RFC9325 section4.4 recommends the TLS1.3 2^24.5 full-record ceiling also
// for TLS1.2 AESGCM. A conservative2^24 cap applies to each direction/key.
TLS12_MAX_RECORDS_PER_KEY :: u64(1 << 24)

// Separate type prevents accidentally treating TLS1.2 explicit-nonce/AAD records
// as TLS1.3 inner-content records. One owner/direction; never copy/reinitialize
// with the same key/salt or share between readers/writers. No renegotiation.
TLS12_Record_Protection :: struct {
	ctx: aes.Context_GCM,
	iv: [4]u8,
	sequence: u64,
	initialized: bool,
	failure: Error,
}

tls12_record_protection_clear :: proc(state: ^TLS12_Record_Protection) {
	if state != nil { crypto.zero_explicit(state, size_of(state^)) }
}

tls12_record_protection_init :: proc(state: ^TLS12_Record_Protection, key: [16]u8, iv: [4]u8) {
	if state == nil { return }

	tls12_record_protection_clear(state)
	secret := key
	defer crypto.zero_explicit(&secret, size_of(secret))
	aes.init_gcm(&state.ctx, secret[:])
	state.iv = iv
	state.initialized = true
}

// Complete TLS1.2 record, RFC5246 section6.2.3.3/RFC5288. The deterministic
// explicit nonce is sequence in network order (RFC9325 section4.2). Validation
// preserves all inputs/dst and consumes no sequence; body and dst cannot alias.
tls12_record_seal :: proc(
	state: ^TLS12_Record_Protection,
	dst: []u8,
	content_type: TLS_Content_Type,
	body: []u8,
) -> (written: int, error: Error) {
	if validation_error := tls12_protection_validate(state); validation_error != nil {
		return 0, validation_error
	}

	if validation_error := tls12_content_validate(content_type, len(body));
	   validation_error != nil {
		return 0, validation_error
	}

	wire_size := RECORD_HEADER_SIZE + TLS12_GCM_OVERHEAD + len(body)

	if len(dst) < wire_size { return 0, .Destination_Undersized }
	if bytes.alias(dst[:wire_size], body) { return 0, .Overlapping_Buffers }

	header := record_header_encode(
		{ content_type, LEGACY_TLS_1_2, u16(len(body) + TLS12_GCM_OVERHEAD) },
	)
	copy(dst[:RECORD_HEADER_SIZE], header[:])
	nonce: [12]u8
	copy(nonce[:4], state.iv[:])
	tls12_sequence_encode(nonce[4:], state.sequence)
	copy(dst[RECORD_HEADER_SIZE:][:8], nonce[4:])
	aad := tls12_aad(state.sequence, content_type, len(body))
	at := RECORD_HEADER_SIZE + TLS12_GCM_EXPLICIT_NONCE_SIZE
	aes.seal_gcm(
		&state.ctx,
		dst[at:][:len(body)],
		dst[at + len(body):wire_size],
		nonce[:],
		aad[:],
		body,
	)
	state.sequence += 1
	return wire_size, nil
}

// Receiver uses the peer's explicit nonce, not an assumed sequence encoding;
// its own monotonically increasing sequence authenticates AAD. Local size/alias
// errors are retryable. Malformed/authenticated-content failures erase/poison
// the direction. Tag failure returns no plaintext and zeros the affected dst.
tls12_record_open :: proc(
	state: ^TLS12_Record_Protection,
	dst: []u8,
	wire: []u8,
) -> (content_type: TLS_Content_Type, body: []u8, error: Error) {
	if validation_error := tls12_protection_validate(state); validation_error != nil {
		return {}, nil, validation_error
	}

	if len(wire) < RECORD_HEADER_SIZE {
		return {}, nil, tls12_protection_fail(state, .Header_Incomplete)
	}

	if wire[1] != 3 || wire[2] != 3 {
		return {}, nil, tls12_protection_fail(state, .Invalid_Record_Version)
	}

	content_type = TLS_Content_Type(wire[0])
	cipher_size := int(wire[3]) << 8 | int(wire[4])

	if cipher_size > TLS12_MAX_CIPHERTEXT_SIZE {
		return {}, nil, tls12_protection_fail(state, .Ciphertext_Oversized)
	}

	if len(wire) != RECORD_HEADER_SIZE + cipher_size {
		return {}, nil, tls12_protection_fail(state, .Record_Length_Mismatch)
	}

	if cipher_size < TLS12_GCM_OVERHEAD {
		return {}, nil, tls12_protection_fail(state, .Ciphertext_Too_Short)
	}

	plain_size := cipher_size - TLS12_GCM_OVERHEAD

	if validation_error := tls12_content_validate(content_type, plain_size);
	   validation_error != nil {
		return {}, nil, tls12_protection_fail(state, validation_error)
	}

	if len(dst) < plain_size {return {}, nil, .Destination_Undersized}
	if bytes.alias(dst[:plain_size], wire) {return {}, nil, .Overlapping_Buffers}
	nonce: [12]u8
	copy(nonce[:4], state.iv[:]); copy(nonce[4:], wire[RECORD_HEADER_SIZE:][:8])
	aad := tls12_aad(state.sequence, content_type, plain_size)
	at := RECORD_HEADER_SIZE + TLS12_GCM_EXPLICIT_NONCE_SIZE

	if !aes.open_gcm(
		&state.ctx,
		dst[:plain_size],
		nonce[:],
		aad[:],
		wire[at:][:plain_size],
		wire[at + plain_size:],
	) {
		crypto.zero_explicit(raw_data(dst), plain_size)
		return {}, nil, tls12_protection_fail(state, .Tag_Mismatch)
	}

	state.sequence += 1
	return content_type, dst[:plain_size], nil
}

tls12_protection_validate :: proc(state: ^TLS12_Record_Protection) -> Error {
	if state == nil { return .Invalid_State }
	if state.failure != nil { return state.failure }
	if !state.initialized { return .Invalid_State }
	if state.sequence >= TLS12_MAX_RECORDS_PER_KEY { return .Key_Usage_Limit }

	return nil
}

tls12_protection_fail :: proc(state: ^TLS12_Record_Protection, error: Error) -> Error {
	tls12_record_protection_clear(state)
	state.failure = error
	return error
}

tls12_content_validate :: proc(content_type: TLS_Content_Type, size: int) -> Error {
	if size > MAX_PLAINTEXT_SIZE { return .Ciphertext_Oversized }

	#partial switch content_type {
	case .Application_Data: return nil
	case .Handshake:
		if size == 0 { return .Empty_Inner_Handshake }

		return nil
	case .Alert:
		// TLS1.2 permits same-type messages to span/coalesce across records.
		// The driver assembles bounded two-byte alerts; records only forbid0.
		if size == 0 { return .Invalid_Inner_Alert_Length }

		return nil
	}

	return .Unexpected_Outer_Content_Type
}

tls12_sequence_encode :: proc(dst: []u8, sequence: u64) {
	for i in 0 ..< 8 { dst[i] = u8(sequence >> uint(8 * (7-i))) }
}

tls12_aad :: proc(sequence: u64, content_type: TLS_Content_Type, size: int) -> (aad: [13]u8) {
	tls12_sequence_encode(aad[:8], sequence)
	aad[8], aad[9], aad[10] = u8(content_type), 3, 3
	aad[11], aad[12] = u8(size >> 8), u8(size)
	return
}

TLS12_FINISHED_SIZE :: 12
TLS12_FINISHED_MESSAGE_SIZE :: 4 + TLS12_FINISHED_SIZE
TLS12_PRF_MAX_OUTPUT :: 4096

TLS12_Schedule_Error :: enum {
	None,
	Invalid_Secret_Length,
	Invalid_Label_Length,
	Seed_Oversized,
	Output_Oversized,
	Overlapping_Buffers,
}

// RFC5246 section5 P_SHA256, with explicit finite inputs and no allocation.
// The label excludes a trailing NUL. Validation writes no destination bytes;
// dst must not alias any input. Empty output is valid. Secret material owned
// by the caller is never modified; intermediate keyed states are erased.
tls12_prf_sha256 :: proc(secret: []u8, label: string, seed, dst: []u8) -> TLS12_Schedule_Error {
	if len(secret) < 1 || len(secret) > 512 { return .Invalid_Secret_Length }
	if len(label) < 1 || len(label) > 64 { return .Invalid_Label_Length }
	if len(seed) > 256 { return .Seed_Oversized }
	if len(dst) > TLS12_PRF_MAX_OUTPUT { return .Output_Oversized }

	label_bytes := transmute([]u8)label

	if bytes.alias(dst, secret) || bytes.alias(dst, seed) || bytes.alias(dst, label_bytes) {
		return .Overlapping_Buffers
	}

	a, next, block: [32]u8
	defer crypto.zero_explicit(&a, size_of(a))
	defer crypto.zero_explicit(&next, size_of(next))
	defer crypto.zero_explicit(&block, size_of(block))
	ctx: hmac.Context
	defer hmac.reset(&ctx)
	hmac.init(&ctx, .SHA256, secret)
	hmac.update(&ctx, label_bytes)
	hmac.update(&ctx, seed)
	hmac.final(&ctx, a[:])
	for at := 0; at < len(dst); at += len(block) {
		hmac.init(&ctx, .SHA256, secret)
		hmac.update(&ctx, a[:])
		hmac.update(&ctx, label_bytes)
		hmac.update(&ctx, seed)
		hmac.final(&ctx, block[:])
		copy(dst[at:min(at + len(block), len(dst))], block[:])
		hmac.sum(.SHA256, next[:], a[:], secret)
		a = next
	}

	return .None
}

// session_hash is SHA256(ClientHello through ClientKeyExchange), including
// handshake headers, excluding TLS record/CCS headers (RFC7627 sections3–4).
tls12_extended_master_secret :: proc(
	pre_master: []u8,
	session_hash: [32]u8,
) -> (master: [48]u8, error: TLS12_Schedule_Error) {
	hash := session_hash
	error = tls12_prf_sha256(pre_master, "extended master secret", hash[:], master[:])
	return
}

// RFC5288 AES128GCM has no separate MAC keys: two16-byte keys, two4-byte salts.
// Owns key material. Clear after installing both independent record directions.
TLS12_Key_Block :: struct {
	client_key, server_key: [16]u8,
	client_iv, server_iv: [4]u8,
}

tls12_key_block_clear :: proc(keys: ^TLS12_Key_Block) {
	if keys != nil { crypto.zero_explicit(keys, size_of(keys^)) }
}

tls12_key_block :: proc(
	master: [48]u8,
	client_random, server_random: [32]u8,
) -> (keys: TLS12_Key_Block) {
	secret := master
	defer crypto.zero_explicit(&secret, size_of(secret))
	seed: [64]u8
	for v, i in server_random { seed[i] = v }; for v, i in client_random { seed[32+i] = v }
	block: [40]u8
	defer crypto.zero_explicit(&block, size_of(block))
	error := tls12_prf_sha256(secret[:], "key expansion", seed[:], block[:])
	assert(error == .None)
	copy(keys.client_key[:], block[:16]); copy(keys.server_key[:], block[16:32])
	copy(keys.client_iv[:], block[32:36]); copy(keys.server_iv[:], block[36:])
	return
}

// RFC5246 section7.4.9. Hash excludes the Finished being computed; the server
// hash includes the client's Finished in a full client-initiated handshake.
tls12_finished_verify_data :: proc(
	master: [48]u8,
	transcript_hash: [32]u8,
	server: bool,
) -> (verify_data: [12]u8) {
	secret := master
	defer crypto.zero_explicit(&secret, size_of(secret))
	label := server ? "server finished" : "client finished"
	hash := transcript_hash
	error := tls12_prf_sha256(secret[:], label, hash[:], verify_data[:])
	assert(error == .None)
	return
}

tls12_finished_encode :: proc(
	dst: []u8,
	master: [48]u8,
	transcript_hash: [32]u8,
	server: bool,
) -> (written: int, error: Error) {
	if len(dst) < TLS12_FINISHED_MESSAGE_SIZE { return 0, .Destination_Undersized }

	data := tls12_finished_verify_data(master, transcript_hash, server)
	defer crypto.zero_explicit(&data, size_of(data))
	dst[0], dst[1], dst[2], dst[3] = u8(Handshake_Type.Finished), 0, 0, TLS12_FINISHED_SIZE
	copy(dst[4:TLS12_FINISHED_MESSAGE_SIZE], data[:])
	return TLS12_FINISHED_MESSAGE_SIZE, nil
}

tls12_finished_verify :: proc(
	message: []u8,
	master: [48]u8,
	transcript_hash: [32]u8,
	server: bool,
) -> Error {
	if len(message) != TLS12_FINISHED_MESSAGE_SIZE { return .Invalid_Finished_Length }
	if message[0] != u8(Handshake_Type.Finished) { return .Not_A_Finished }

	if message[1] != 0 || message[2] != 0 || message[3] != TLS12_FINISHED_SIZE {
		return .Invalid_Finished_Length
	}

	expected := tls12_finished_verify_data(master, transcript_hash, server)
	defer crypto.zero_explicit(&expected, size_of(expected))
	if crypto.compare_constant_time(message[4:], expected[:]) != 1 { return .Verification_Failed }

	return nil
}

TLS12_MAX_SIGNATURE_SIZE :: rsa.MODULUS_MAX_SIZE / 8
TLS12_MAX_SERVER_KEY_EXCHANGE_SIZE :: 4 + 4 + 97 + 4 + TLS12_MAX_SIGNATURE_SIZE

// The ServerKeyExchange signatures the dual hello's signature_algorithms
// lets a TLS 1.2 server choose: COMPATIBLE_HELLO_SIGNATURE_SCHEMES without
// Ed25519, which RFC 8422 ties to its own certificate type.
@(rodata)
TLS12_SIGNATURE_SCHEMES := []Signature_Scheme {
	.Ecdsa_Secp256r1_Sha256,
	.Rsa_Pss_Rsae_Sha256,
	.Rsa_Pkcs1_Sha256,
	.Ecdsa_Secp384r1_Sha384,
	.Rsa_Pss_Rsae_Sha384,
	.Rsa_Pss_Rsae_Sha512,
	.Rsa_Pkcs1_Sha384,
	.Rsa_Pkcs1_Sha512,
}

TLS12_SERVER_KEY_EXCHANGE_TYPE :: u8(12)

// Borrowed immutable views into one complete ServerKeyExchange message.
// parse alone establishes NO authentication. Never mutate any backing until
// verification/use finishes. The verifying entrypoints reparse the exact message,
// not a caller-modifiable view. No shared secret is computed or returned here.
TLS12_Server_Key_Exchange :: struct {
	group: Named_Group,
	public_key: []u8,
	parameters: []u8,
	scheme: Signature_Scheme,
	signature: []u8,
}

// RFC5246 section7.4.2: TLS1.2 has no certificate_request_context or per-entry
// extension vectors. Returned certificates borrow message DER and own parsed
// tables through allocator; destroy with server_certificates_destroy and that
// same allocator. Every failed parse destroys all admitted entries.
tls12_server_certificates_parse :: proc(
	message: []u8,
	allocator := context.allocator,
) -> (Server_Certificates, Error) {
	certs: Server_Certificates;
	success := false
	defer if !success { server_certificates_destroy(&certs, allocator) }
	if len(message) > MAX_CERTIFICATE_MESSAGE_SIZE {return {}, .Message_Oversized}
	if len(message) < 7 {return {}, .Truncated}
	if message[0] != u8(Handshake_Type.Certificate) {return {}, .Unexpected_Handshake_Type}
	if handshake_body_size(message) + 4 != len(message) { return {}, .Length_Mismatch }
	if authentication_u24(message, 4) != len(message)-7 { return {}, .Length_Mismatch }

	if len(message) == 7 {return {}, .Empty_Certificate_List}
	at := 7

	for at < len(message) {
		if certs.count == MAX_SERVER_CERTIFICATES {return {}, .Too_Many_Certificates}
		if len(message)-at < 3 {return {}, .Truncated}
		size := authentication_u24(message, at); at += 3

		if size == 0 {return {}, .Empty_Certificate}
		if size > len(message)-at {return {}, .Truncated}
		cert, parsed := x509.parse(message[at:at+size], allocator)

		if parsed != .None {return {}, parsed}
		certs.chain[certs.count] = cert; certs.count += 1; at += size
	}

	success = true
	return certs, {}
}

// RFC8422 section5.4: named X25519/P256/P384 only; the NIST curves must be
// uncompressed and on curve. X25519 decoding accepts its32-byte u-coordinate; the eventual ECDH
// operation MUST reject an all-zero shared secret (core:crypto/ecdh does so).
// Signatures are bounded to the existing native RSA4096/P256 profile. This pure
// syntax/offers decoder returns an UNAUTHENTICATED view and performs no ECDH.
tls12_server_key_exchange_parse :: proc(
	message: []u8,
	offered_groups: []Named_Group,
	offered_schemes: []Signature_Scheme,
) -> (view: TLS12_Server_Key_Exchange, error: Error) {
	if len(message) > TLS12_MAX_SERVER_KEY_EXCHANGE_SIZE {return {}, .Message_Oversized}
	if len(message) < 8 {return {}, .Truncated}
	if message[0] != TLS12_SERVER_KEY_EXCHANGE_TYPE {return {}, .Unexpected_Handshake_Type}
	if handshake_body_size(message)+4 != len(message) {return {}, .Length_Mismatch}
	if message[4] != 3 {return {}, .Unsupported_Curve}
	view.group = Named_Group(authentication_u16(message, 5))
	size := int(message[7])
	curve: ecdh.Curve
	#partial switch view.group {
	case .X25519:
		if size != 32 {return {}, .Invalid_Point}
		curve = .X25519
	case .Secp256r1:
		if size != 65 {return {}, .Invalid_Point}
		curve = .SECP256R1
	case .Secp384r1:
		if size != 97 {return {}, .Invalid_Point}
		curve = .SECP384R1
	case:
		return {}, .Unsupported_Curve
	}

	if !tls12_group_offered(offered_groups, view.group) {return {}, .Unoffered_Curve}
	if len(message)-8 < size+4 {return {}, .Truncated}
	view.public_key = message[8:8+size]
	point: ecdh.Public_Key
	defer ecdh.public_key_clear(&point)
	if !ecdh.public_key_set_bytes(&point, curve, view.public_key) {return {}, .Invalid_Point}
	at := 8+size
	view.parameters = message[4:at]
	view.scheme = Signature_Scheme(authentication_u16(message, at)); at += 2
	if !tls12_scheme_offered(TLS12_SIGNATURE_SCHEMES, view.scheme) {
		return {}, .Unsupported_Signature
	}

	if !tls12_scheme_offered(offered_schemes, view.scheme) {return {}, .Unoffered_Signature}
	signature_size := int(authentication_u16(message, at)); at += 2

	if signature_size < 1 { return {}, .Length_Mismatch }
	if signature_size > TLS12_MAX_SIGNATURE_SIZE { return {}, .Length_Mismatch }
	if signature_size != len(message)-at { return {}, .Length_Mismatch }

	view.signature = message[at:]
	return view, {}
}

// Verifies ONLY possession of the selected certificate key and its binding to
// this exact pair of randoms/parameters (RFC5246/8422). The caller must separately
// establish certificate trust/name/time/usage, e.g. through its platform policy.
// Use authenticate below for the existing native certificate policy. Only success
// returns a view; no ECDH/shared secret occurs before certificate+SKE validation.
tls12_verify_server_key_exchange :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	client_random, server_random: [32]u8,
	cipher_suite: u16,
	offered_groups: []Named_Group,
	offered_schemes: []Signature_Scheme,
) -> (TLS12_Server_Key_Exchange, Error) {
	view, parsed := tls12_server_key_exchange_parse(message, offered_groups, offered_schemes)

	if parsed != nil {return {}, parsed}
	if certs == nil || certs.count < 1 || certs.count > MAX_SERVER_CERTIFICATES {
		return {}, .Invalid_Certificates
	}

	leaf := &certs.chain[0]

	if leaf.has_key_usage && .Digital_Signature not_in leaf.key_usage {
		return {}, .Invalid_Certificate_Usage
	}

	if cipher_suite == TLS12_ECDHE_RSA_AES128_GCM_SHA256 {
		if leaf.public_key_algorithm != .RSA { return {}, .Cipher_Key_Mismatch }

		if SIGNATURE_SCHEME_TO_X509_PUBLIC_KEY[view.scheme] != .RSA {
			return {}, .Cipher_Key_Mismatch
		}

		if !authentication_rsa_modulus_allowed(leaf.rsa_n) {
			return {}, .Invalid_Public_Key
		}

	} else if cipher_suite == TLS12_ECDHE_ECDSA_AES128_GCM_SHA256 {
		// In TLS 1.2 an ECDSA scheme names the hash only (RFC 5246 section
		// 7.4.1.4.1): a P-384 key may sign with SHA-256, as Go's server does.
		key := SIGNATURE_SCHEME_TO_X509_PUBLIC_KEY[view.scheme]

		if key != .ECDSA_P256 && key != .ECDSA_P384 { return {}, .Cipher_Key_Mismatch }

		if leaf.public_key_algorithm != .ECDSA_P256 && leaf.public_key_algorithm != .ECDSA_P384 {
			return {}, .Cipher_Key_Mismatch
		}

	} else {return {}, .Cipher_Key_Mismatch}
	signed: [64 + 4 + 97]u8
	for value, i in client_random { signed[i] = value }
	for value, i in server_random { signed[32+i] = value }
	copy(signed[64:], view.parameters)
	message_to_verify := signed[:64+len(view.parameters)]
	valid: bool
	if view.scheme == .Rsa_Pkcs1_Sha256 {
		key: rsa.Public_Key
		defer rsa.public_key_clear(&key)
		if !rsa.public_key_set_bytes(&key, leaf.rsa_n, leaf.rsa_e) {
			return {}, .Invalid_Public_Key
		}

		valid = rsa.verify_pkcs1(&key, .SHA256, message_to_verify, view.signature)
	} else if leaf.public_key_algorithm == .ECDSA_P256 || leaf.public_key_algorithm == .ECDSA_P384 {
		curve := ecdsa.Curve.SECP256R1 if leaf.public_key_algorithm == .ECDSA_P256 else .SECP384R1
		key: ecdsa.Public_Key
		defer ecdsa.public_key_clear(&key)
		if !ecdsa.public_key_set_bytes(&key, curve, leaf.ec_point) {
			return {}, .Invalid_Public_Key
		}

		valid = ecdsa.verify_asn1(
			&key,
			SIGNATURE_SCHEME_HASH[view.scheme],
			message_to_verify,
			view.signature,
		)
	} else {
		verified, cause := authentication_signature_check(
			leaf,
			view.scheme,
			message_to_verify,
			view.signature,
		)

		if cause != nil {return {}, cause}
		valid = verified
	}

	if !valid {return {}, .Invalid_Signature}
	return view, {}
}

// Atomic native-policy entrypoint: first authenticate the complete leaf-first
// chain/name/time/usage (unless config.insecure_skip_verify), then bind the
// exact SKE to the selected key/cipher.
// Roots, certificates, message and offer slices must remain stable/immutable
// throughout. Caller retains certificate/message ownership on every path.
tls12_authenticate_server_key_exchange :: proc(
	certs: ^Server_Certificates,
	message: []u8,
	config: Config,
	client_random, server_random: [32]u8,
	cipher_suite: u16,
	offered_groups: []Named_Group,
	offered_schemes: []Signature_Scheme,
	now: time.Time,
	allocator := context.allocator,
) -> (TLS12_Server_Key_Exchange, Error) {
	// insecure_skip_verify skips the chain as in TLS 1.3; the
	// ServerKeyExchange signature is still checked with the leaf's key.
	if !config.insecure_skip_verify {
		if cause := engine_verify_server_certificates(
			certs,
			config.server_name,
			config.root_cas,
			now,
			allocator,
		);
		   cause != nil {
			return {}, cause
		}
	}

	return tls12_verify_server_key_exchange(
		certs,
		message,
		client_random,
		server_random,
		cipher_suite,
		offered_groups,
		offered_schemes,
	)
}

tls12_group_offered :: proc(groups: []Named_Group, group: Named_Group) -> bool {
	for offered in groups {if offered == group { return true }}
	return false
}

tls12_scheme_offered :: proc(schemes: []Signature_Scheme, scheme: Signature_Scheme) -> bool {
	for offered in schemes {if offered == scheme { return true }}
	return false
}
