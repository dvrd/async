package tls

import "base:runtime"
import "core:io"
import "core:net"
import "core:testing"

@(test)
socket_errors_map_to_upstreams :: proc(t: ^testing.T) {
	refused := net.Network_Error(net.TCP_Send_Error.Connection_Closed)
	reset := net.Network_Error(net.TCP_Recv_Error.Connection_Closed)

	Handshake_Case :: struct {
		failure:  Handshake_Error,
		expected: Error,
	}
	handshakes := [?]Handshake_Case {
		{{kind = .Client_Hello_Failed, client_hello = {kind = .Entropy_Unavailable}}, General_Error.Failed_Key_Share_Generation},
		{{kind = .Client_Hello_Failed, client_hello = {kind = .Write_Failed, transport = refused}}, net.TCP_Send_Error.Connection_Closed},
		// The peer's alert keeps its meaning before the ServerHello.
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Peer_Alert, alert_level = 2, alert_description = 40}}, Protocol_Error.Handshake_Failure},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Peer_Alert, alert_level = 2, alert_description = 120}}, Protocol_Error.No_Application_Protocol},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Too_Many_Change_Cipher_Specs}}, Protocol_Error.Unexpected_Message},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Record_Read_Failed, record = {kind = .Invalid_Header, record = .Record_Oversized}}}, Protocol_Error.Record_Overflow},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Record_Read_Failed, record = {kind = .Invalid_Header, record = .Unknown_Content_Type}}}, Protocol_Error.Unexpected_Message},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Record_Read_Failed, record = {transport = reset}}}, net.TCP_Recv_Error.Connection_Closed},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Record_Read_Failed, record = {transport = net.Connection_Error.Peer_Closed}}}, net.TCP_Recv_Error.Connection_Closed},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Invalid_Legacy_Version}}, Protocol_Error.Protocol_Version},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Unsupported_Version}}, Protocol_Error.Illegal_Parameter},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Missing_Supported_Versions}}, Protocol_Error.Illegal_Parameter},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Session_ID_Mismatch}}, Protocol_Error.Illegal_Parameter},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Hello_Retry_Unsupported}}, Protocol_Error.Unexpected_Message},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Unsupported_Extension}}, Protocol_Error.Unsupported_Extension},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Unoffered_Group}}, Protocol_Error.General_Error},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Key_Share_Size_Mismatch}}, Protocol_Error.General_Error},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Invalid_Key_Share_Length}}, Protocol_Error.Decode_Error},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Unoffered_Cipher}}, Protocol_Error.Illegal_Parameter},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Truncated}}, Protocol_Error.Decode_Error},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Missing_Key_Share}}, Protocol_Error.Missing_Extension},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Key_Share}}, Protocol_Error.General_Error},
		{{kind = .Key_Derivation_Failed}, Protocol_Error.Illegal_Parameter},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Decryption_Failed}}, Protocol_Error.Bad_Record_Mac},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Decryption_Failed, protection = .Ciphertext_Too_Short}}, Protocol_Error.Decode_Error},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Decryption_Failed, protection = .Empty_Handshake}}, Protocol_Error.Unexpected_Message},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Invalid_Header, record = .Record_Oversized}}, Protocol_Error.Record_Overflow},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Too_Many_Change_Cipher_Specs}}, Protocol_Error.Unexpected_Message},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Invalid_Change_Cipher_Spec}}, Protocol_Error.Illegal_Parameter},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Invalid_Change_Cipher_Spec, record = .Invalid_Change_Cipher_Spec_Length}}, Protocol_Error.Decode_Error},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Peer_Alert, alert_level = 2, alert_description = 80}}, Protocol_Error.Internal_Error},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Body_Read_Failed, transport = reset}}, net.TCP_Recv_Error.Connection_Closed},
		{{kind = .Unexpected_Handshake_Message}, Protocol_Error.Unexpected_Message},
		{{kind = .Malformed_Message}, Protocol_Error.Decode_Error},
		{{kind = .Unsupported_Extension}, Protocol_Error.Illegal_Parameter},
		{{kind = .Invalid_ALPN}, Protocol_Error.Illegal_Parameter},
		{{kind = .Client_Authentication_Unsupported}, Protocol_Error.Unexpected_Message},
		{{kind = .Authentication_Failed, authentication = {kind = .Certificate_Chain_Invalid, x509 = .Expired}}, Protocol_Error.Certificate_Expired},
		{{kind = .Authentication_Failed, authentication = {kind = .Certificate_Chain_Invalid, x509 = .Signature_Invalid}}, Protocol_Error.Certificate_Expired},
		{{kind = .Authentication_Failed, authentication = {kind = .Certificate_Chain_Invalid, x509 = .Unknown_Authority}}, Protocol_Error.Unknown_Ca},
		{{kind = .Authentication_Failed, authentication = {kind = .Certificate_Chain_Invalid, x509 = .Incompatible_Usage}}, Protocol_Error.Certificate_Unknown},
		{{kind = .Authentication_Failed, authentication = {kind = .Certificate_Chain_Invalid, x509 = .Hostname_Mismatch}}, Protocol_Error.Bad_Certificate},
		{{kind = .Authentication_Failed, authentication = {kind = .Invalid_Certificate}}, Protocol_Error.Bad_Certificate},
		{{kind = .Authentication_Failed, authentication = {kind = .Empty_Certificate_List}}, Protocol_Error.Illegal_Parameter},
		{{kind = .Authentication_Failed, authentication = {kind = .Unsupported_Certificate_Extension}}, Protocol_Error.Illegal_Parameter},
		{{kind = .Authentication_Failed, authentication = {kind = .Invalid_Signature}}, Protocol_Error.Decrypt_Error},
		{{kind = .Authentication_Failed, authentication = {kind = .Unsupported_Signature_Scheme}}, Protocol_Error.Decrypt_Error},
		{{kind = .Finished_Failed, finished = .Verification_Failed}, Protocol_Error.Decrypt_Error},
		{{kind = .Finished_Write_Failed, transport = refused}, net.TCP_Send_Error.Connection_Closed},
		{{kind = .Allocation_Failed, allocation = .Out_Of_Memory}, runtime.Allocator_Error.Out_Of_Memory},
	}
	for entry in handshakes {
		testing.expectf(t, socket_handshake_error(entry.failure) == entry.expected, "%v/%v: %v", entry.failure.kind, entry.expected, socket_handshake_error(entry.failure))
	}

	IO_Case :: struct {
		failure:  IO_Error,
		expected: Error,
	}
	transfers := [?]IO_Case {
		{{kind = .EOF}, Protocol_Error.Close_Notify},
		{{kind = .Closed}, io.Error.Closed},
		{{kind = .Unexpected_EOF, transport = net.Connection_Error.Peer_Closed}, net.TCP_Recv_Error.Connection_Closed},
		{{kind = .Transport_Read_Failed, transport = reset}, net.TCP_Recv_Error.Connection_Closed},
		{{kind = .Transport_Write_Failed, transport = refused}, net.TCP_Send_Error.Connection_Closed},
		{{kind = .Peer_Alert, alert_level = 2, alert_description = 20}, Protocol_Error.Bad_Record_Mac},
		{{kind = .Peer_Alert, alert_level = 2, alert_description = 80}, Protocol_Error.Internal_Error},
		{{kind = .Peer_Alert, alert_level = 9, alert_description = 80}, Protocol_Error.Decode_Error},
		{{kind = .Decryption_Failed}, Protocol_Error.Bad_Record_Mac},
		{{kind = .Invalid_Record, record = .Record_Oversized}, Protocol_Error.Record_Overflow},
		{{kind = .Invalid_Record, record = .Unknown_Content_Type}, Protocol_Error.Unexpected_Message},
		{{kind = .Record_Boundary_Violation}, Protocol_Error.Decode_Error},
		{{kind = .No_Progress}, io.Error.No_Progress},
		{{kind = .Unexpected_Content_Type}, Protocol_Error.Unexpected_Message},
		{{kind = .Invalid_Post_Handshake}, Protocol_Error.Decode_Error},
	}
	for entry in transfers {
		testing.expectf(t, socket_io_error(entry.failure) == entry.expected, "%v/%v: %v", entry.failure.kind, entry.expected, socket_io_error(entry.failure))
	}


	// The alert that goes with each failure: the error's own, except where
	// upstream sends none or another.
	Alert_Case :: struct {
		failure:   Handshake_Error,
		alert:     Alert_Description,
		plaintext: bool,
		send:      bool,
	}
	alerts := [?]Alert_Case {
		{{kind = .Client_Hello_Failed, client_hello = {kind = .Write_Failed, transport = refused}}, {}, false, false},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Record_Read_Failed, record = {transport = reset}}}, {}, false, false},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Peer_Alert, alert_level = 2, alert_description = 40}}, {}, false, false},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Server_Hello, decode = .Hello_Retry_Unsupported}}, .Unexpected_Message, false, true},
		{{kind = .Server_Hello_Failed, server_hello = {kind = .Invalid_Key_Share}}, .General_Error, false, true},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Body_Read_Failed, transport = reset}}, {}, false, false},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Peer_Alert, alert_level = 2, alert_description = 80}}, {}, false, false},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Unexpected_Content_Type, content_type = .Alert}}, {}, false, false},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Unexpected_Content_Type, content_type = .Handshake}}, .Unexpected_Message, false, true},
		{{kind = .Server_Flight_Read_Failed, record = {kind = .Decryption_Failed}}, .Bad_Record_Mac, false, true},
		{{kind = .Malformed_Message}, .Decode_Error, false, true},
		{{kind = .Malformed_Message, plaintext_alert = true}, .Decode_Error, true, true},
		{{kind = .Unsupported_Extension}, .Illegal_Parameter, false, true},
		{{kind = .Authentication_Failed, authentication = {kind = .Certificate_Chain_Invalid, x509 = .Unknown_Authority}}, .Unknown_Ca, false, true},
		{{kind = .Authentication_Failed, authentication = {kind = .Certificate_Chain_Invalid, x509 = .Expired}}, .Certificate_Expired, false, true},
		{{kind = .Authentication_Failed, authentication = {kind = .Length_Mismatch}}, .Decode_Error, false, true},
		{{kind = .Authentication_Failed, authentication = {kind = .Length_Mismatch}, message_type = u8(Handshake_Type.Certificate_Verify)}, .Decrypt_Error, false, true},
		{{kind = .Finished_Failed, finished = .Verification_Failed}, .Decrypt_Error, false, true},
		{{kind = .Finished_Write_Failed, transport = refused}, {}, false, false},
		{{kind = .Allocation_Failed, allocation = .Out_Of_Memory}, .Internal_Error, false, true},
	}
	for entry in alerts {
		alert, plaintext, send := socket_handshake_alert(entry.failure)
		testing.expectf(t, send == entry.send && plaintext == entry.plaintext && (!send || alert == entry.alert), "%v: %v %v %v", entry.failure, alert, plaintext, send)
	}
}

@(test)
socket_refuses_what_upstream_refuses :: proc(t: ^testing.T) {
	// A protocol without a name cannot be encoded; nothing is sent.
	socket: Socket
	unnamed := [?]Alpn_Protocols{.Http_2, .None}
	failure := client_handshake(&socket, net.TCP_Socket{}, "localhost", nil, unnamed[:])
	testing.expect_value(t, failure, Error(io.Error.Short_Buffer))

	Case :: struct {
		extensions: []u8,
		kind:       Handshake_Error_Kind,
		expected:   Error,
		plaintext:  bool,
	}

	// EncryptedExtensions, for the name "localhost" and an offer of h2.
	offers := [?]string{"h2"}
	encrypted := [?]Case {
		{{}, .None, nil, false},
		{{0, 0, 0, 0}, .None, nil, false},
		{{0, 16, 0, 5, 0, 3, 2, 'h', '2'}, .None, nil, false},
		{{0, 0, 0, 0, 0, 0, 0, 0}, .Unsupported_Extension, Protocol_Error.Illegal_Parameter, false},
		{{0, 0, 0, 1, 0}, .Unsupported_Extension, Protocol_Error.Illegal_Parameter, false},
		// supported_groups is legal there, and upstream refuses it.
		{{0, 10, 0, 4, 0, 2, 0, 29}, .Unsupported_Extension, Protocol_Error.Illegal_Parameter, false},
		{{0, 16, 0, 5, 0, 3, 2, 'h', '3'}, .Invalid_ALPN, Protocol_Error.Illegal_Parameter, false},
		{{0, 16, 0, 2, 0, 0}, .Malformed_Message, Protocol_Error.Decode_Error, false},
		{{0, 16, 0, 9, 0, 3, 2, 'h', '2'}, .Malformed_Message, Protocol_Error.Decode_Error, true},
		{{0, 0, 0}, .Malformed_Message, Protocol_Error.Decode_Error, false},
	}
	message: [64]u8
	for entry in encrypted {
		size := socket_test_message(message[:], .Encrypted_Extensions, nil, entry.extensions)
		got := socket_encrypted_extensions_check(message[:size], "localhost", offers[:])
		testing.expectf(t, got.kind == entry.kind && got.plaintext_alert == entry.plaintext, "%v: %v", entry.extensions, got)
		testing.expectf(t, socket_handshake_error(got) == entry.expected, "%v: %v", entry.extensions, socket_handshake_error(got))
	}

	// CertificateRequest.
	requests := [?]Case {
		{{0, 13, 0, 4, 0, 2, 8, 7}, .None, nil, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 47, 0, 0, 119, 119, 0, 0, 119, 119, 0, 0}, .None, nil, false},
		{{}, .Malformed_Message, Protocol_Error.Missing_Extension, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 13, 0, 4, 0, 2, 8, 7}, .Malformed_Message, Protocol_Error.Missing_Extension, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 5, 0, 0, 0, 5, 0, 0}, .Malformed_Message, Protocol_Error.Illegal_Parameter, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 10, 0, 0}, .Unsupported_Extension, Protocol_Error.Unsupported_Extension, false},
		{{0, 13, 0, 3, 0, 1, 8}, .Malformed_Message, Protocol_Error.Decode_Error, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0}, .Malformed_Message, Protocol_Error.Decode_Error, false},
	}
	for entry in requests {
		size := socket_test_message(message[:], .Certificate_Request, {0}, entry.extensions)
		got := socket_certificate_request_check(message[:size])
		testing.expectf(t, got.kind == entry.kind, "%v: %v", entry.extensions, got)
		testing.expectf(t, socket_handshake_error(got) == entry.expected, "%v: %v", entry.extensions, socket_handshake_error(got))
	}

	// A request context is accepted and comes back in the client's Certificate,
	// as upstream's client sends it.
	size := socket_test_message(message[:], .Certificate_Request, {3, 7, 8, 9}, {0, 13, 0, 4, 0, 2, 8, 7})
	testing.expect_value(t, socket_certificate_request_check(message[:size]).kind, Handshake_Error_Kind.None)
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	flight, flight_error := client_authentication_flight(nil, nil, &transcript, context.allocator, nil, {7, 8, 9})
	defer delete(flight)
	testing.expect_value(t, flight_error.kind, Handshake_Error_Kind.None)
	expected := [?]u8{11, 0, 0, 7, 3, 7, 8, 9, 0, 0, 0}
	testing.expectf(t, len(flight) == len(expected) && flight[4] == 3 && flight[7] == 9 && flight[3] == 7, "%v", flight)
	for b, i in expected {
		if i < len(flight) {
			testing.expect_value(t, flight[i], b)
		}
	}
}

// A handshake message of prefix and a vector of extensions.
socket_test_message :: proc(dst: []u8, type: Handshake_Type, prefix: []u8, extensions: []u8) -> int {
	at := 4
	at += copy(dst[at:], prefix)
	hello_put_u16(dst, &at, u16(len(extensions)))
	at += copy(dst[at:], extensions)
	dst[0] = u8(type)
	server_flight_put24(dst[1:4], at - 4)
	return at
}

// Upstream's receiver prods a peer that has not replaced its key in good time,
// once for each key, and never past the last key the suite allows.
@(test)
socket_asks_a_slow_peer_to_rekey_once_for_each_key :: proc(t: ^testing.T) {
	state: Socket_State
	receive: Record_Protection
	key: [16]u8
	iv: [12]u8
	record_protection_init(&receive, key, iv)
	defer record_protection_clear(&receive)

	limit := record_protection_limit(&receive)
	testing.expect_value(t, limit, AEAD_REKEY_SEQ[.AES_GCM_128])

	receive.seq = limit - 1
	testing.expect(t, !socket_peer_rekey_due(&state, &receive))
	receive.seq = limit
	testing.expect(t, socket_peer_rekey_due(&state, &receive))
	receive.seq = limit + 5
	testing.expect(t, !socket_peer_rekey_due(&state, &receive), "asked twice about one key")

	// The peer rekeyed and is slow again.
	receive.gen += 1
	receive.seq = 0
	testing.expect(t, !socket_peer_rekey_due(&state, &receive))
	receive.seq = limit
	testing.expect(t, socket_peer_rekey_due(&state, &receive))

	// AES-128-GCM has no key after its 2^48th.
	receive.gen = 1 << 48 - 1
	testing.expect(t, !socket_peer_rekey_due(&state, &receive))

	unused: Record_Protection
	testing.expect(t, !socket_peer_rekey_due(&state, &unused))
}
