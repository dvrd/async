package tls

import "base:runtime"
import "core:crypto/x509"
import "core:io"
import "core:net"
import "core:testing"
import "core:time"

@(test)
socket_errors_map_to_upstreams :: proc(t: ^testing.T) {
	refused := net.Network_Error(net.TCP_Send_Error.Connection_Closed)
	reset := net.Network_Error(net.TCP_Recv_Error.Connection_Closed)

	Case :: struct {
		failure:  Error,
		expected: Error,
	}
	handshakes := [?]Case {
		{General_Error.Failed_Key_Share_Generation, General_Error.Failed_Key_Share_Generation},
		{refused, net.TCP_Send_Error.Connection_Closed},
		{peer_alert_error(2, 40), Protocol_Error.Handshake_Failure},
		{peer_alert_error(2, 120), Protocol_Error.No_Application_Protocol},
		{peer_alert_error(2, 80), Protocol_Error.Internal_Error},
		{Record_Error.Too_Many_Change_Cipher_Specs, Protocol_Error.Unexpected_Message},
		{Record_Error.Record_Oversized, Protocol_Error.Record_Overflow},
		{Record_Error.Unknown_Content_Type, Protocol_Error.Unexpected_Message},
		{reset, net.TCP_Recv_Error.Connection_Closed},
		{net.Network_Error(net.Connection_Error.Peer_Closed), net.TCP_Recv_Error.Connection_Closed},
		{Hello_Error.Invalid_Legacy_Version, Protocol_Error.Protocol_Version},
		{Hello_Error.Unsupported_TLS_Version, Protocol_Error.Illegal_Parameter},
		{Hello_Error.Missing_Supported_Versions, Protocol_Error.Illegal_Parameter},
		{Hello_Error.Session_ID_Mismatch, Protocol_Error.Illegal_Parameter},
		{Hello_Error.Hello_Retry_Unsupported, Protocol_Error.Unexpected_Message},
		{Hello_Error.Unsolicited_Extension, Protocol_Error.Unsupported_Extension},
		{Hello_Error.Unoffered_Group, Protocol_Error.General_Error},
		{Hello_Error.Key_Share_Size_Mismatch, Protocol_Error.General_Error},
		{Hello_Error.Invalid_Key_Share_Length, Protocol_Error.Decode_Error},
		{Hello_Error.Unoffered_Cipher, Protocol_Error.Illegal_Parameter},
		{Handshake_Error.Truncated, Protocol_Error.Decode_Error},
		{Hello_Error.Missing_Key_Share, Protocol_Error.Missing_Extension},
		{Hello_Error.Invalid_Key_Share, Protocol_Error.General_Error},
		{Handshake_Error.Key_Derivation_Failed, Protocol_Error.Illegal_Parameter},
		{Record_Error.Tag_Mismatch, Protocol_Error.Bad_Record_Mac},
		{Record_Error.Ciphertext_Too_Short, Protocol_Error.Decode_Error},
		{Record_Error.Empty_Inner_Handshake, Protocol_Error.Unexpected_Message},
		{Record_Error.Too_Many_Change_Cipher_Specs, Protocol_Error.Unexpected_Message},
		{Record_Error.Invalid_Change_Cipher_Spec, Protocol_Error.Unexpected_Message},
		{Hello_Error.Invalid_Compatibility_Record, Protocol_Error.Unexpected_Message},
		{Hello_Error.Server_Hello_Unreadable, Protocol_Error.Decode_Error},
		{Record_Error.Flight_Change_Cipher_Spec_Length, Protocol_Error.Decode_Error},
		{Handshake_Error.Unexpected_Handshake_Message, Protocol_Error.Unexpected_Message},
		{Handshake_Error.Malformed_Message, Protocol_Error.Decode_Error},
		{Handshake_Error.Unexpected_Extension, Protocol_Error.Illegal_Parameter},
		{Handshake_Error.Unoffered_ALPN, Protocol_Error.Illegal_Parameter},
		{Handshake_Error.Client_Authentication_Unsupported, Protocol_Error.Unexpected_Message},
		{x509.Error.Expired, Protocol_Error.Certificate_Expired},
		{x509.Error.Signature_Invalid, Protocol_Error.Bad_Certificate},
		{x509.Error.Unsupported_Algorithm, Protocol_Error.Unsupported_Certificate},
		{x509.Error.Not_Yet_Valid, Protocol_Error.Certificate_Expired},
		{x509.Error.Unknown_Authority, Protocol_Error.Unknown_Ca},
		{x509.Error.Incompatible_Usage, Protocol_Error.Certificate_Unknown},
		{x509.Error.Hostname_Mismatch, Protocol_Error.Bad_Certificate},
		{Authentication_Error.Empty_Certificate, Protocol_Error.Bad_Certificate},
		{Authentication_Error.Empty_Certificate_List, Protocol_Error.Illegal_Parameter},
		{Authentication_Error.Unsupported_Certificate_Extension, Protocol_Error.Illegal_Parameter},
		{Authentication_Error.Invalid_Signature, Protocol_Error.Decrypt_Error},
		{Authentication_Error.Unsupported_Signature_Scheme, Protocol_Error.Decrypt_Error},
		{Handshake_Error.Verification_Failed, Protocol_Error.Decrypt_Error},
		{runtime.Allocator_Error.Out_Of_Memory, runtime.Allocator_Error.Out_Of_Memory},
	}
	for entry in handshakes {
		testing.expectf(t, socket_handshake_error(entry.failure) == entry.expected, "%v/%v: %v", entry.failure, entry.expected, socket_handshake_error(entry.failure))
	}

	transfers := [?]Case {
		{Protocol_Error.Close_Notify, Protocol_Error.Close_Notify},
		{io.Error.Closed, io.Error.Closed},
		{net.Network_Error(net.Connection_Error.Peer_Closed), net.TCP_Recv_Error.Connection_Closed},
		{reset, net.TCP_Recv_Error.Connection_Closed},
		{refused, net.TCP_Send_Error.Connection_Closed},
		{peer_alert_error(2, 20), Protocol_Error.Bad_Record_Mac},
		{peer_alert_error(2, 80), Protocol_Error.Internal_Error},
		{peer_alert_error(9, 80), Protocol_Error.Decode_Error},
		{Record_Error.Tag_Mismatch, Protocol_Error.Bad_Record_Mac},
		{Record_Error.Record_Oversized, Protocol_Error.Record_Overflow},
		{Record_Error.Unknown_Content_Type, Protocol_Error.Unexpected_Message},
		{Record_Error.Record_Boundary_Violation, Protocol_Error.Decode_Error},
		{io.Error.No_Progress, io.Error.No_Progress},
		{Record_Error.Unexpected_Content_Type, Protocol_Error.Unexpected_Message},
		{IO_Error.Invalid_Post_Handshake, Protocol_Error.Decode_Error},
	}
	for entry in transfers {
		testing.expectf(t, socket_io_error(entry.failure) == entry.expected, "%v/%v: %v", entry.failure, entry.expected, socket_io_error(entry.failure))
	}

	Alert_Case :: struct {
		failure:   Error,
		alert:     Alert_Description,
		plaintext: bool,
		send:      bool,
		received:  bool,
	}
	alerts := [?]Alert_Case {
		{refused, {}, false, false, false},
		{reset, {}, false, false, false},
		{peer_alert_error(2, 40), {}, false, false, true},
		{peer_alert_error(2, 80), {}, false, false, true},
		{Hello_Error.Hello_Retry_Unsupported, .Unexpected_Message, false, true, false},
		{Hello_Error.Invalid_Key_Share, .General_Error, false, true, false},
		{Record_Error.Unprotected_Alert, {}, false, false, false},
		{Record_Error.Unexpected_Content_Type, .Unexpected_Message, false, true, false},
		{Record_Error.Tag_Mismatch, .Bad_Record_Mac, false, true, false},
		{Handshake_Error.Malformed_Message, .Decode_Error, false, true, false},
		{Handshake_Error.Extensions_Overrun, .Decode_Error, true, true, false},
		{Handshake_Error.Unexpected_Extension, .Illegal_Parameter, false, true, false},
		{x509.Error.Unknown_Authority, .Unknown_Ca, false, true, false},
		{x509.Error.Expired, .Certificate_Expired, false, true, false},
		{x509.Error.Signature_Invalid, .Bad_Certificate, false, true, false},
		{x509.Error.Unsupported_Algorithm, .Unsupported_Certificate, false, true, false},
		{Handshake_Error.Length_Mismatch, .Decode_Error, false, true, false},
		{Authentication_Error.Certificate_Verify_Length_Mismatch, .Decrypt_Error, false, true, false},
		{Handshake_Error.Verification_Failed, .Decrypt_Error, false, true, false},
		{runtime.Allocator_Error.Out_Of_Memory, .Internal_Error, false, true, false},
	}
	for entry in alerts {
		alert, plaintext, send := socket_handshake_alert(entry.failure, entry.received)
		testing.expectf(t, send == entry.send && plaintext == entry.plaintext && (!send || alert == entry.alert), "%v: %v %v %v", entry.failure, alert, plaintext, send)
	}
	testing.expect_value(t, socket_handshake_error(.Certificate_Verify_Length_Mismatch), Error(Protocol_Error.Decode_Error))
}

@(test)
socket_refuses_what_upstream_refuses :: proc(t: ^testing.T) {
	socket: Socket
	unnamed := [?]Alpn_Protocols{.Http_2, .None}
	failure := client_handshake(&socket, net.TCP_Socket{}, "localhost", nil, unnamed[:])
	testing.expect_value(t, failure, Error(io.Error.Short_Buffer))

	Case :: struct {
		extensions: []u8,
		failure:    Error,
		expected:   Error,
		plaintext:  bool,
	}

	offers := [?]string{"h2"}
	encrypted := [?]Case {
		{{}, nil, nil, false},
		{{0, 0, 0, 0}, nil, nil, false},
		{{0, 16, 0, 5, 0, 3, 2, 'h', '2'}, nil, nil, false},
		{{0, 0, 0, 0, 0, 0, 0, 0}, .Unexpected_Extension, Protocol_Error.Illegal_Parameter, false},
		{{0, 0, 0, 1, 0}, .Unexpected_Extension, Protocol_Error.Illegal_Parameter, false},
		{{0, 10, 0, 4, 0, 2, 0, 29}, .Unexpected_Extension, Protocol_Error.Illegal_Parameter, false},
		{{0, 16, 0, 5, 0, 3, 2, 'h', '3'}, .Unoffered_ALPN, Protocol_Error.Illegal_Parameter, false},
		{{0, 16, 0, 2, 0, 0}, .Malformed_Message, Protocol_Error.Decode_Error, false},
		{{0, 16, 0, 9, 0, 3, 2, 'h', '2'}, .Extensions_Overrun, Protocol_Error.Decode_Error, true},
		{{0, 0, 0}, .Malformed_Message, Protocol_Error.Decode_Error, false},
	}
	message: [64]u8
	for entry in encrypted {
		size := socket_test_message(message[:], .Encrypted_Extensions, nil, entry.extensions)
		got := socket_encrypted_extensions_check(message[:size], "localhost", offers[:])
		_, plaintext, _ := socket_handshake_alert(got)
		testing.expectf(t, got == entry.failure && plaintext == entry.plaintext, "%v: %v", entry.extensions, got)
		testing.expectf(t, socket_handshake_error(got) == entry.expected, "%v: %v", entry.extensions, socket_handshake_error(got))
	}

	requests := [?]Case {
		{{0, 13, 0, 4, 0, 2, 8, 7}, nil, nil, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 47, 0, 0, 119, 119, 0, 0, 119, 119, 0, 0}, nil, nil, false},
		{{}, Protocol_Error.Missing_Extension, Protocol_Error.Missing_Extension, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 13, 0, 4, 0, 2, 8, 7}, Protocol_Error.Missing_Extension, Protocol_Error.Missing_Extension, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 5, 0, 0, 0, 5, 0, 0}, Protocol_Error.Illegal_Parameter, Protocol_Error.Illegal_Parameter, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0, 10, 0, 0}, Protocol_Error.Unsupported_Extension, Protocol_Error.Unsupported_Extension, false},
		{{0, 13, 0, 3, 0, 1, 8}, .Malformed_Message, Protocol_Error.Decode_Error, false},
		{{0, 13, 0, 4, 0, 2, 8, 7, 0}, .Malformed_Message, Protocol_Error.Decode_Error, false},
	}
	for entry in requests {
		size := socket_test_message(message[:], .Certificate_Request, {0}, entry.extensions)
		got := socket_certificate_request_check(message[:size])
		testing.expectf(t, got == entry.failure, "%v: %v", entry.extensions, got)
		testing.expectf(t, socket_handshake_error(got) == entry.expected, "%v: %v", entry.extensions, socket_handshake_error(got))
	}

	size := socket_test_message(message[:], .Certificate_Request, {3, 7, 8, 9}, {0, 13, 0, 4, 0, 2, 8, 7})
	testing.expect_value(t, socket_certificate_request_check(message[:size]), nil)
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	flight, flight_error := client_authentication_flight(nil, nil, &transcript, context.allocator, {7, 8, 9})
	defer delete(flight)
	testing.expect_value(t, flight_error, nil)
	expected := [?]u8{11, 0, 0, 7, 3, 7, 8, 9, 0, 0, 0}
	testing.expectf(t, len(flight) == len(expected) && flight[4] == 3 && flight[7] == 9 && flight[3] == 7, "%v", flight)
	for b, i in expected {
		if i < len(flight) {
			testing.expect_value(t, flight[i], b)
		}
	}
}

socket_test_message :: proc(dst: []u8, type: Handshake_Type, prefix: []u8, extensions: []u8) -> int {
	at := 4
	at += copy(dst[at:], prefix)
	hello_put_u16(dst, &at, u16(len(extensions)))
	at += copy(dst[at:], extensions)
	dst[0] = u8(type)
	server_flight_put24(dst[1:4], at - 4)
	return at
}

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

	receive.gen += 1
	receive.seq = 0
	testing.expect(t, !socket_peer_rekey_due(&state, &receive))
	receive.seq = limit
	testing.expect(t, socket_peer_rekey_due(&state, &receive))

	receive.gen = 1 << 48 - 1
	testing.expect(t, !socket_peer_rekey_due(&state, &receive))

	unused: Record_Protection
	testing.expect(t, !socket_peer_rekey_due(&state, &unused))
}

@(test)
client_handshake_reports_a_socket_that_cannot_be_made_blocking :: proc(t: ^testing.T) {
	socket: Socket
	err := client_handshake(&socket, net.TCP_Socket(-1), "localhost", nil)

	testing.expect(t, err != nil, "an invalid handle must not read as success")
	testing.expect_value(t, err, Error(General_Error.Nonblocking_Socket))
}

@(test)
socket_deadline_step_bounds_a_wait_by_the_nearer_of_deadline_and_caller_timeout :: proc(
	t: ^testing.T,
) {
	now := time.unix(1_800_000_000, 0)
	deadline := time.time_add(now, 2 * time.Second)

	step, timeout := socket_deadline_step({}, now, 0)
	testing.expect_value(t, step, Socket_Deadline_Step.Caller_Timeout)
	testing.expect_value(t, timeout, time.Duration(0))

	step, timeout = socket_deadline_step({}, now, 5 * time.Second)
	testing.expect_value(t, step, Socket_Deadline_Step.Caller_Timeout)

	step, timeout = socket_deadline_step(deadline, now, 0)
	testing.expect_value(t, step, Socket_Deadline_Step.Deadline_Timeout)
	testing.expect_value(t, timeout, 2 * time.Second)

	step, timeout = socket_deadline_step(deadline, now, 5 * time.Second)
	testing.expect_value(t, step, Socket_Deadline_Step.Deadline_Timeout)
	testing.expect_value(t, timeout, 2 * time.Second)

	step, timeout = socket_deadline_step(deadline, now, 2 * time.Second)
	testing.expect_value(t, step, Socket_Deadline_Step.Caller_Timeout)

	step, timeout = socket_deadline_step(deadline, now, time.Second)
	testing.expect_value(t, step, Socket_Deadline_Step.Caller_Timeout)

	almost := time.time_add(deadline, -time.Microsecond)
	step, timeout = socket_deadline_step(deadline, almost, 0)
	testing.expect_value(t, step, Socket_Deadline_Step.Deadline_Timeout)
	testing.expect_value(t, timeout, time.Millisecond)

	step, timeout = socket_deadline_step(deadline, deadline, 0)
	testing.expect_value(t, step, Socket_Deadline_Step.Deadline_Passed)

	step, timeout = socket_deadline_step(deadline, time.time_add(deadline, time.Second), time.Second)
	testing.expect_value(t, step, Socket_Deadline_Step.Deadline_Passed)
}

@(test)
client_handshake_refuses_a_negative_handshake_timeout :: proc(t: ^testing.T) {
	socket: Socket
	err := client_handshake(
		&socket,
		net.TCP_Socket(-1),
		"localhost",
		nil,
		handshake_timeout = -time.Second,
	)

	testing.expect_value(t, err, Error(General_Error.Invalid_Config))
}
