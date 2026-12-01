package tls

import "core:crypto/hkdf"
import "core:crypto/sha2"
import "core:encoding/hex"
import "core:io"
import "core:testing"

quic_test_hex :: proc(b: []u8) -> string {
	return string(hex.encode(b, context.temp_allocator))
}

// RFC 9001 appendix A.1: the Initial secrets of the sample connection ID
// through the package's HKDF-Expand-Label, and the packet keys
// quic_packet_keys_derive makes of them at either level.
@(test)
quic_packet_keys_follow_rfc9001 :: proc(t: ^testing.T) {
	salt, _ := hex.decode(transmute([]u8)string("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), context.temp_allocator)
	dcid, _ := hex.decode(transmute([]u8)string("8394c8f03e515708"), context.temp_allocator)
	initial: [32]u8
	hkdf.extract(.SHA256, salt, dcid, initial[:])

	client_secret, server_secret: [32]u8
	testing.expect_value(t, hkdf_expand_label(initial[:], "client in", nil, client_secret[:]), nil)
	testing.expect_value(t, hkdf_expand_label(initial[:], "server in", nil, server_secret[:]), nil)
	testing.expect_value(t, quic_test_hex(client_secret[:]), "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
	testing.expect_value(t, quic_test_hex(server_secret[:]), "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")

	for level in Quic_Secret_Level {
		client, client_error := quic_packet_keys_derive(client_secret, level)
		defer quic_direction_keys_clear(&client)
		testing.expect_value(t, client_error, nil)
		testing.expect_value(t, client.secret, client_secret)
		testing.expect_value(t, quic_test_hex(client.key[:]), "1f369613dd76d5467730efcbe3b1a22d")
		testing.expect_value(t, quic_test_hex(client.iv[:]), "fa044b2f42a3fd3b46fb255c")
		testing.expect_value(t, quic_test_hex(client.hp[:]), "9f50449e04a0e810283a1e9933adedd2")

		server, server_error := quic_packet_keys_derive(server_secret, level)
		defer quic_direction_keys_clear(&server)
		testing.expect_value(t, server_error, nil)
		testing.expect_value(t, quic_test_hex(server.key[:]), "cf3a5331653c364c88f0f379b6067e37")
		testing.expect_value(t, quic_test_hex(server.iv[:]), "0ac1493ca1905853b0bba03e")
		testing.expect_value(t, quic_test_hex(server.hp[:]), "c206b8d9b9f0f37644430b490eeaa314")
	}
}

// The wrapper reports the engine's refusals as an internal error and writes
// nothing.
@(test)
quic_hkdf_expand_label_refuses_invalid_input :: proc(t: ^testing.T) {
	secret: [32]u8
	dst := [4]u8{9, 9, 9, 9}
	testing.expect_value(t, hkdf_expand_label(secret[:31], "key", nil, dst[:]), Error(Protocol_Error.Internal_Error))
	testing.expect_value(t, hkdf_expand_label(secret[:], "", nil, dst[:]), Error(Protocol_Error.Internal_Error))
	testing.expect_value(t, dst, [4]u8{9, 9, 9, 9})
	testing.expect_value(t, hkdf_expand_label(secret[:], "key", nil, dst[:]), nil)
	testing.expect(t, dst != [4]u8{9, 9, 9, 9})
}

// 0-RTT keys come only with a replay-safe policy and a ClientHello that
// offered early data; otherwise the call derives nothing.
@(test)
quic_early_packet_keys_need_a_policy_and_an_offer :: proc(t: ^testing.T) {
	secret: [32]u8
	secret[0] = 1
	keys, err := quic_early_packet_keys(secret)
	testing.expect_value(t, err, Error(General_Error.Early_Data_Rejected))
	testing.expect_value(t, keys, Quic_Direction_Keys{})

	policy := Early_Data_Policy{allow = proc(method: string) -> bool {return method == "GET"}}
	keys, err = quic_early_packet_keys(secret, &policy)
	testing.expect_value(t, err, Error(General_Error.Early_Data_Rejected))

	// A ClientHello without the early_data extension.
	hello := []u8{1, 0, 0, 4, 3, 3, 0, 0}
	keys, err = quic_early_packet_keys(secret, &policy, hello)
	testing.expect_value(t, err, Error(General_Error.Early_Data_Rejected))
	testing.expect_value(t, keys, Quic_Direction_Keys{})

	empty: Early_Data_Policy
	keys, err = quic_early_packet_keys(secret, &empty, hello)
	testing.expect_value(t, err, Error(General_Error.Early_Data_Rejected))
}

@(test)
quic_secret_errors_map_to_the_package_error :: proc(t: ^testing.T) {
	Case :: struct {
		cause: Error,
		want:  Error,
	}
	cases := [?]Case {
		{nil, nil},
		{General_Error.Invalid_Input, General_Error.Invalid_Config},
		{Client_Error.Invalid_ALPN, General_Error.Invalid_Config},
		{Handshake_Error.Early_Data_Disabled, General_Error.Early_Data_Rejected},
		{Handshake_Error.Transcript_Mismatch, Protocol_Error.Illegal_Parameter},
		{Handshake_Error.Parameters_Missing, Protocol_Error.Missing_Extension},
		{Handshake_Error.Parameters_Oversized, General_Error.Limit_Exceeded},
		{Handshake_Error.Malformed_Message, Protocol_Error.Decode_Error},
		{Handshake_Error.Unsupported_By_QUIC, Protocol_Error.Handshake_Failure},
		// A ServerHello that was refused: QUIC takes no retry and no
		// extension it did not offer, and anything else is malformed.
		{Handshake_Error.Truncated, Protocol_Error.Decode_Error},
		{Hello_Error.Hello_Retry_Unsupported, Protocol_Error.Handshake_Failure},
		{Hello_Error.Unsolicited_Extension, Protocol_Error.Handshake_Failure},
		{Handshake_Error.Verification_Failed, Protocol_Error.Decrypt_Error},
		{Handshake_Error.Key_Derivation_Failed, Protocol_Error.Internal_Error},
		{Handshake_Error.Invalid_Secret_Length, Protocol_Error.Internal_Error},
	}
	for c in cases {
		got := quic_secret_error(c.cause)
		testing.expectf(t, got == c.want, "%v: %v", c.cause, got)
	}
	// An authentication failure is never nil, whatever it carries.
	testing.expect(t, quic_secret_error(.Authentication_Failed) != nil)
	testing.expect(t, quic_secret_error(.Invalid_Signature) != nil)

	testing.expect_value(t, key_schedule_error(nil), nil)
	for failure in ([]Error{.Invalid_Shared_Secret, .Invalid_Client_Hello, .Invalid_Server_Hello, .Invalid_Secret_Length, .Invalid_Label_Length, .Context_Oversized, .Output_Oversized}) {
		testing.expect_value(t, key_schedule_error(failure), Error(Protocol_Error.Internal_Error))
	}

	testing.expect_value(t, finished_error(nil), nil)
	testing.expect_value(t, finished_error(.Not_A_Finished), Error(Protocol_Error.Unexpected_Message))
	testing.expect_value(t, finished_error(.Verification_Failed), Error(Protocol_Error.Decrypt_Error))
	testing.expect_value(t, finished_error(.Destination_Undersized), Error(io.Error.Short_Buffer))
	testing.expect_value(t, finished_error(.Invalid_Finished_Length), Error(Protocol_Error.Decode_Error))

	testing.expect_value(t, client_hello_encode_error(nil), nil)
	testing.expect_value(t, client_hello_encode_error(.Invalid_Server_Name), Error(General_Error.Invalid_SNI_Hostname))
	testing.expect_value(t, client_hello_encode_error(.Destination_Undersized), Error(io.Error.Short_Buffer))
	testing.expect_value(t, client_hello_encode_error(.Invalid_ALPN), Error(General_Error.Invalid_Config))

	// The Socket's mappers take failures; these wrappers also take none.
	testing.expect_value(t, client_hello_send_error(nil), nil)
	testing.expect_value(t, authentication_error(nil), nil)
	testing.expect_value(t, record_protection_error(nil), nil)
	testing.expect(t, authentication_error(.Invalid_Signature) != nil)
}

// A QUIC ALPN extension names h3 alone; a server's answer must be exactly h3.
@(test)
quic_alpn_extension_is_exactly_h3 :: proc(t: ^testing.T) {
	testing.expect_value(t, quic_alpn_exact_h3({0, 3, 2, 'h', '3'}, false), nil)
	testing.expect_value(t, quic_alpn_exact_h3({0, 3, 2, 'h', '3'}, true), nil)
	testing.expect_value(t, quic_alpn_exact_h3({0, 3, 2, 'h', '2'}, true), .Invalid_ALPN)
	testing.expect_value(t, quic_alpn_exact_h3({0, 6, 2, 'h', '3', 2, 'h', '3'}, true), .Invalid_ALPN)
	testing.expect_value(t, quic_alpn_exact_h3({0}, true), .Malformed_Message)
	testing.expect_value(t, quic_alpn_exact_h3({0, 4, 2, 'h', '3'}, true), .Malformed_Message)
	testing.expect_value(t, quic_alpn_exact_h3({0, 3, 0, 'h', '3'}, true), .Malformed_Message)
	testing.expect_value(t, quic_alpn_exact_h3({0, 3, 5, 'h', '3'}, true), .Malformed_Message)
	testing.expect_value(t, quic_alpn_exact_h3({0, 0}, false), .Invalid_ALPN)
}

// A flight splits into exactly as many handshake messages as asked for.
@(test)
quic_split_messages_takes_whole_messages :: proc(t: ^testing.T) {
	flight := []u8{8, 0, 0, 2, 0, 0, 20, 0, 0, 1, 7}
	parts: [2][]u8
	testing.expect(t, quic_split_messages(flight, parts[:]))
	testing.expect_value(t, len(parts[0]), 6)
	testing.expect_value(t, parts[1][0], 20)
	testing.expect_value(t, len(parts[1]), 5)

	one: [1][]u8
	testing.expect(t, !quic_split_messages(flight, one[:]), "bytes left over")
	three: [3][]u8
	testing.expect(t, !quic_split_messages(flight, three[:]), "a message missing")
	testing.expect(t, !quic_split_messages(flight[:10], parts[:]), "a truncated message")
	testing.expect(t, !quic_split_messages(flight[:3], one[:]), "a truncated header")
	none: [0][]u8
	testing.expect(t, quic_split_messages(nil, none[:]))
}

@(test)
quic_hash_is_sha256_of_the_concatenation :: proc(t: ^testing.T) {
	whole: [32]u8
	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	sha2.update(&ctx, transmute([]u8)string("client hello server hello"))
	sha2.final(&ctx, whole[:])
	testing.expect_value(t, quic_hash(transmute([]u8)string("client hello "), transmute([]u8)string("server hello")), whole)
	empty := quic_hash()
	testing.expect_value(t, quic_test_hex(empty[:]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
}

@(test)
quic_keys_clear_erases_and_takes_nil :: proc(t: ^testing.T) {
	quic_direction_keys_clear(nil)
	quic_handshake_keys_clear(nil)
	quic_application_keys_clear(nil)

	direction := Quic_Direction_Keys{key = {1 = 1}, hp = {2 = 2}}
	quic_direction_keys_clear(&direction)
	testing.expect_value(t, direction, Quic_Direction_Keys{})

	handshake: Quic_Handshake_Keys
	handshake.handshake_secret[0] = 3
	handshake.server.iv[0] = 4
	quic_handshake_keys_clear(&handshake)
	testing.expect_value(t, handshake, Quic_Handshake_Keys{})

	application := Quic_Application_Keys{early_accepted = true}
	application.resumption_master[31] = 5
	quic_application_keys_clear(&application)
	testing.expect_value(t, application, Quic_Application_Keys{})
}

// A failed QUIC handshake is reported as CRYPTO_ERROR, 0x0100 plus the TLS
// alert (RFC 9001 section 4.8), whichever layer of the package reported it.
@(test)
quic_crypto_error_is_0x100_plus_the_alert :: proc(t: ^testing.T) {
	Case :: struct {
		failure: Error,
		want:    u64,
	}
	cases := [?]Case {
		{Protocol_Error.Certificate_Required, 0x174},
		{Protocol_Error.Bad_Certificate, 0x12a},
		{Protocol_Error.Unknown_Ca, 0x130},
		{Protocol_Error.No_Application_Protocol, 0x178},
		{Protocol_Error.Missing_Extension, 0x16d},
		{Protocol_Error.Unexpected_Message, 0x10a},
		{Server_Handshake_Error.No_Common_Protocol, 0x178},
		{Server_Handshake_Error.Client_Authentication_Failed, 0x12a},
		{Server_Handshake_Error.Finished_Failed, 0x133},
		{Server_Handshake_Error.Unsupported_Offer, 0x128},
		{Handshake_Error.Parameters_Missing, 0x16d},
		{Handshake_Error.Malformed_Message, 0x132},
		{Handshake_Error.Verification_Failed, 0x133},
		// No alert of its own: internal_error.
		{General_Error.Invalid_State, 0x150},
	}
	for c in cases {
		testing.expectf(t, quic_crypto_error(c.failure) == c.want, "%v: 0x%x, want 0x%x", c.failure, quic_crypto_error(c.failure), c.want)
	}
}

// A server's EncryptedExtensions that does not choose h3, or names no
// protocol, failed ALPN negotiation: no_application_protocol, which a QUIC
// client reports as 0x0178 (RFC 9001 section 8.1).
@(test)
quic_encrypted_extensions_without_h3_is_no_application_protocol :: proc(t: ^testing.T) {
	params := []u8{0x0f, 0x00}
	ee :: proc(dst: []u8, params: []u8, alpn: []u8) -> []u8 {
		at := 6
		dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0, 57, 0, u8(len(params))
		at += 4
		at += copy(dst[at:], params)
		if alpn != nil {
			dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0, 16, 0, u8(len(alpn))
			at += 4
			at += copy(dst[at:], alpn)
		}
		dst[0] = 8
		dst[1], dst[2], dst[3] = 0, 0, u8(at - 4)
		dst[4], dst[5] = 0, u8(at - 6)
		return dst[:at]
	}
	buf: [64]u8
	testing.expect_value(t, quic_encrypted_extensions_policy(ee(buf[:], params, {0, 3, 2, 'h', '3'}), params), nil)
	failure := quic_encrypted_extensions_policy(ee(buf[:], params, {0, 3, 2, 'h', '2'}), params)
	testing.expect_value(t, failure, Error(Protocol_Error.No_Application_Protocol))
	testing.expect_value(t, quic_crypto_error(quic_secret_error(failure)), u64(0x178))
	failure = quic_encrypted_extensions_policy(ee(buf[:], params, nil), params)
	testing.expect_value(t, failure, Error(Protocol_Error.No_Application_Protocol))
}
