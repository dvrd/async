package tls

import "core:bytes"
import "core:crypto"
import "core:crypto/ecdh"
import "core:crypto/hkdf"
import "core:crypto/sha2"
import "core:encoding/hex"
import "core:io"
import "core:mem"
import "core:testing"
import "core:time"

quic_test_hex :: proc(b: []u8) -> string {
	return string(hex.encode(b, context.temp_allocator))
}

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
		{Handshake_Error.Truncated, Protocol_Error.Decode_Error},
		{Hello_Error.Hello_Retry_Unsupported, Protocol_Error.Unexpected_Message},
		{Hello_Error.Repeated_Hello_Retry, Protocol_Error.Unexpected_Message},
		{Hello_Error.Missing_Retry_Cookie, Protocol_Error.Illegal_Parameter},
		{Hello_Error.Invalid_Retry_Group, Protocol_Error.Illegal_Parameter},
		{Hello_Error.Unoffered_Group, Protocol_Error.Illegal_Parameter},
		{Hello_Error.Key_Share_Size_Mismatch, Protocol_Error.Illegal_Parameter},
		{Hello_Error.Unsolicited_Extension, Protocol_Error.Handshake_Failure},
		{mem.Allocator_Error.Out_Of_Memory, mem.Allocator_Error.Out_Of_Memory},
		{Handshake_Error.Verification_Failed, Protocol_Error.Decrypt_Error},
		{Handshake_Error.Key_Derivation_Failed, Protocol_Error.Internal_Error},
		{Handshake_Error.Invalid_Shared_Secret, Protocol_Error.Illegal_Parameter},
		{Handshake_Error.Invalid_Secret_Length, Protocol_Error.Internal_Error},
	}
	for c in cases {
		got := quic_secret_error(c.cause)
		testing.expectf(t, got == c.want, "%v: %v", c.cause, got)
	}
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

	testing.expect_value(t, client_hello_send_error(nil), nil)
	testing.expect_value(t, authentication_error(nil), nil)
	testing.expect_value(t, record_protection_error(nil), nil)
	testing.expect(t, authentication_error(.Invalid_Signature) != nil)
}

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

@(test)
quic_application_secrets_mutual_keeps_the_server_hello_cause :: proc(t: ^testing.T) {
	params := []u8{1, 2, 3}
	hello_storage: [1024]u8
	hello := quic_retry_test_first(hello_storage[:])
	layout, valid := client_hello_layout_decode(hello)
	assert(valid)
	at := len(hello)
	resumption_put_u16(hello_storage[:], &at, QUIC_EXTENSION_PARAMETERS)
	resumption_put_u16(hello_storage[:], &at, u16(len(params)))
	at += copy(hello_storage[at:], params)
	retry_put_u24(hello_storage[:], 1, at - 4)
	retry_put_u16(hello_storage[:], layout.extensions_length_offset, u16(layout.extensions_size + 4 + len(params)))
	hello = hello_storage[:at]
	testing.expect_value(t, quic_client_hello_policy(hello, params), nil)

	secret: [32]u8
	for i in 0 ..< 32 {secret[i] = u8(i + 1)}
	flight := []u8{8, 0, 0, 2, 0, 0, 20, 0, 0, 1, 0}
	Row :: struct {
		server_hello: []u8,
		cause:        Error,
	}
	rows := [?]Row {
		{{2, 0, 0, 1, 0}, Handshake_Error.Truncated},
		{{2, 0, 0, 9, 0}, Handshake_Error.Length_Mismatch},
		{{8, 0, 0, 1, 0}, Hello_Error.Not_A_Server_Hello},
	}
	for row in rows {
		keys, client_flight, e := engine_quic_application_secrets_mutual(secret, hello, row.server_hello, flight, "example.com", nil, time.now(), params, params, nil, context.allocator)
		defer quic_application_keys_clear(&keys)
		testing.expectf(t, e == row.cause, "% x: %v", row.server_hello, e)
		testing.expect(t, client_flight == nil)
	}
}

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
		{General_Error.Invalid_State, 0x150},
	}
	for c in cases {
		testing.expectf(t, quic_crypto_error(c.failure) == c.want, "%v: 0x%x, want 0x%x", c.failure, quic_crypto_error(c.failure), c.want)
	}
}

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

@(test)
quic_encrypted_extensions_refuse_unrequested_extensions :: proc(t: ^testing.T) {
	params := []u8{0x0f, 0x00}
	ee :: proc(dst: []u8, params: []u8, extra: []u8) -> []u8 {
		at := 6
		dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0, 57, 0, u8(len(params))
		at += 4
		at += copy(dst[at:], params)
		alpn := []u8{0, 3, 2, 'h', '3'}
		dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0, 16, 0, u8(len(alpn))
		at += 4
		at += copy(dst[at:], alpn)
		at += copy(dst[at:], extra)
		dst[0] = 8
		dst[1], dst[2], dst[3] = 0, 0, u8(at - 4)
		dst[4], dst[5] = 0, u8(at - 6)
		return dst[:at]
	}
	buf: [96]u8
	testing.expect_value(t, quic_encrypted_extensions_policy(ee(buf[:], params, nil), params), nil)
	testing.expect_value(t, quic_encrypted_extensions_policy(ee(buf[:], params, {0, 0, 0, 0}), params), nil)
	testing.expect_value(t, quic_encrypted_extensions_policy(ee(buf[:], params, {0, 10, 0, 4, 0, 2, 0, 0x1d}), params), nil)

	failure := quic_encrypted_extensions_policy(ee(buf[:], params, {0, 43, 0, 2, 0x03, 0x04}), params)
	testing.expect_value(t, failure, Error(Hello_Error.Unsolicited_Extension))
	testing.expect_value(t, quic_crypto_error(quic_secret_error(failure)), u64(0x128))

	failure = quic_encrypted_extensions_policy(ee(buf[:], params, {0xfa, 0xfa, 0, 0}), params)
	testing.expect_value(t, failure, Error(Hello_Error.Unsolicited_Extension))
	failure = quic_encrypted_extensions_policy(ee(buf[:], params, {0, 0, 0, 1, 0}), params)
	testing.expect_value(t, failure, Error(Hello_Error.Unsolicited_Extension))
	failure = quic_encrypted_extensions_policy(ee(buf[:], params, {0, 10, 0, 3, 0, 1, 0}), params)
	testing.expect_value(t, failure, Error(Hello_Error.Unsolicited_Extension))
}

quic_retry_test_first :: proc(dst: []u8) -> []u8 {
	hello := Client_Hello {
		server_name    = "example.com",
		alpn_protocols = {"h3"},
	}
	for &value, i in hello.random {value = u8(i + 1)}
	for &value, i in hello.x25519_public_key {value = u8(0x40 + i)}
	n, e := client_hello_encode(dst, hello)
	assert(e == nil)
	return dst[:n]
}

quic_retry_test_request :: proc(dst: []u8, group: Named_Group) -> []u8 {
	g := u16(group)
	return compat_test_server_hello(
		dst,
		HELLO_RETRY_REQUEST_RANDOM[:],
		nil,
		{0, 43, 0, 2, 3, 4, 0, 51, 0, 2, u8(g >> 8), u8(g), 0, 44, 0, 5, 0, 3, 7, 8, 9},
	)
}

@(test)
quic_client_hello_retry_shares_the_group_asked_for :: proc(t: ^testing.T) {
	first_storage: [1024]u8
	first := quic_retry_test_first(first_storage[:])
	listed: [MAX_RETRY_GROUPS]Named_Group
	testing.expect(t, slice_equal(client_hello_retry_groups(first, listed[:]), []Named_Group{.Secp256r1, .Secp384r1}))

	cases := [?]struct {
		group: Named_Group,
		curve: ecdh.Curve,
	}{{.Secp256r1, .SECP256R1}, {.Secp384r1, .SECP384R1}}
	for c in cases {
		retry_storage: [128]u8
		retry := quic_retry_test_request(retry_storage[:], c.group)
		is_retry, curve, err := quic_hello_retry(first, retry)
		testing.expect_value(t, err, nil)
		testing.expect(t, is_retry)
		testing.expect_value(t, curve, c.curve)

		share: [97]u8
		for &value, i in share {value = u8(0x80 + i)}
		share_size := ecdh.PUBLIC_KEY_SIZES[c.curve]
		second_storage: [1200]u8
		transcript: [MAX_RETRY_TRANSCRIPT_SIZE]u8
		n, tn, ce := quic_client_hello_retry(second_storage[:], transcript[:], first, retry, share[:share_size])
		testing.expect_value(t, ce, nil)
		second := second_storage[:n]
		_, valid := client_hello_layout_decode(second)
		testing.expect(t, valid)

		at := resumption_extension_offset(second, u16(Extension_Type.Key_Share))
		testing.expect(t, at > 0)
		testing.expect_value(t, int(hello_u16(second, at + 2)), 2 + 4 + share_size)
		testing.expect_value(t, int(hello_u16(second, at + 4)), 4 + share_size)
		testing.expect_value(t, Named_Group(hello_u16(second, at + 6)), c.group)
		testing.expect(t, bytes.equal(second[at + 10:at + 10 + share_size], share[:share_size]))

		cookie_at := resumption_extension_offset(second, RETRY_COOKIE_EXTENSION)
		testing.expect(t, cookie_at > 0)
		testing.expect(t, bytes.equal(second[cookie_at:cookie_at + 9], []u8{0, 44, 0, 5, 0, 3, 7, 8, 9}))

		a, b: [1200]u8
		an, aok := resumption_strip_extension(a[:], first, u16(Extension_Type.Key_Share))
		bn, bok := resumption_strip_extension(b[:], second, u16(Extension_Type.Key_Share))
		c2: [1200]u8
		cn, cok := resumption_strip_extension(c2[:], b[:bn], RETRY_COOKIE_EXTENSION)
		testing.expect(t, aok && bok && cok)
		testing.expect(t, bytes.equal(a[:an], c2[:cn]))

		digest: [32]u8
		sha2_hash(first, digest[:])
		testing.expect_value(t, tn, 36 + len(retry))
		testing.expect(t, bytes.equal(transcript[:4], []u8{0xfe, 0, 0, 32}))
		testing.expect(t, bytes.equal(transcript[4:36], digest[:]))
		testing.expect(t, bytes.equal(transcript[36:tn], retry))

		sh_storage: [256]u8
		x := quic_retry_test_server_hello(sh_storage[:], .X25519, 32)
		_, xe := quic_server_hello_decode(x, false, transcript[:tn])
		testing.expect_value(t, xe, Error(Hello_Error.Unoffered_Group))
		_, public_xe := server_hello_decode(x, false, transcript[:tn])
		testing.expect_value(t, public_xe, Error(Protocol_Error.Illegal_Parameter))
		testing.expect_value(t, quic_crypto_error(xe), u64(0x12f))
		g := quic_retry_test_server_hello(sh_storage[:], c.group, share_size)
		hello, ge := quic_server_hello_decode(g, false, transcript[:tn])
		testing.expect_value(t, ge, nil)
		testing.expect_value(t, hello.group, c.group)
		_, plain := quic_server_hello_decode(g, false, nil)
		testing.expect_value(t, plain, Error(Hello_Error.Unoffered_Group))

		_, again := server_hello_decode(retry, false, transcript[:tn])
		testing.expect_value(t, again, Error(Protocol_Error.Unexpected_Message))
		_, again_cause := quic_server_hello_decode(retry, false, transcript[:tn])
		testing.expect_value(t, again_cause, Error(Hello_Error.Hello_Retry_Unsupported))
		testing.expect_value(t, quic_crypto_error(again_cause), u64(0x10a))

		_, _, wrong := quic_client_hello_retry(second_storage[:], transcript[:], first, retry, share[:32])
		testing.expect(t, wrong != nil)
	}

	retry_storage: [128]u8
	is_retry, _, err := quic_hello_retry(first, quic_retry_test_request(retry_storage[:], .X25519))
	testing.expect(t, is_retry)
	testing.expect_value(t, err, Error(Protocol_Error.Illegal_Parameter))
	is_retry, _, err = quic_hello_retry(first, compat_test_server_hello(retry_storage[:], HELLO_RETRY_REQUEST_RANDOM[:], nil, {0, 43, 0, 2, 3, 4}))
	testing.expect(t, is_retry)
	testing.expect_value(t, err, Error(Protocol_Error.Illegal_Parameter))
	sh_storage: [256]u8
	is_retry, _, err = quic_hello_retry(first, quic_retry_test_server_hello(sh_storage[:], .X25519, 32))
	testing.expect(t, !is_retry)
	testing.expect_value(t, err, nil)
}

@(test)
quic_client_hello_retry_rebinds_the_resumption_offer :: proc(t: ^testing.T) {
	first_storage: [2048]u8
	first := quic_retry_test_first(first_storage[:])
	session := resumption_test_session("example.com")
	defer session_clear(&session)
	now := time.now()
	n, offered := resumption_client_hello_offer(first_storage[:], len(first), &session, now, true)
	testing.expect(t, offered)
	first = first_storage[:n]
	testing.expect(t, resumption_extension_offset(first, EXTENSION_EARLY_DATA) > 0)

	retry_storage: [128]u8
	retry := quic_retry_test_request(retry_storage[:], .Secp256r1)
	share: [65]u8
	second_storage: [2048]u8
	transcript: [MAX_RETRY_TRANSCRIPT_SIZE]u8
	sn, tn, err := quic_client_hello_retry(second_storage[:], transcript[:], first, retry, share[:], &session, now)
	testing.expect_value(t, err, nil)
	second := second_storage[:sn]
	testing.expect(t, resumption_extension_offset(second, EXTENSION_EARLY_DATA) < 0)
	psk_at := resumption_last_extension_offset(second)
	testing.expect(t, psk_at > 0 && hello_u16(second, psk_at) == EXTENSION_PRE_SHARED_KEY)
	testing.expect(t, resumption_extension_offset(second, RETRY_COOKIE_EXTENSION) < psk_at)
	expected := resumption_test_binder(session.psk, [][]u8{transcript[:tn], second[:len(second) - RESUMPTION_BINDERS_TAIL]})
	defer crypto.zero_explicit(&expected, size_of(expected))
	testing.expect(t, bytes.equal(second[len(second) - 32:], expected[:]))

	_, _, missing := quic_client_hello_retry(second_storage[:], transcript[:], first, retry, share[:])
	testing.expect(t, missing != nil)
}

quic_retry_test_server_hello :: proc(dst: []u8, group: Named_Group, share_size: int) -> []u8 {
	extensions: [128]u8
	at := 0
	hello_put_u16(extensions[:], &at, 43)
	hello_put_u16(extensions[:], &at, 2)
	hello_put_u16(extensions[:], &at, 0x0304)
	hello_put_u16(extensions[:], &at, 51)
	hello_put_u16(extensions[:], &at, u16(4 + share_size))
	hello_put_u16(extensions[:], &at, u16(group))
	hello_put_u16(extensions[:], &at, u16(share_size))
	for i in 0 ..< share_size {extensions[at + i] = u8(i + 1)}
	at += share_size
	random: [32]u8
	for &value, i in random {value = u8(0x20 + i)}
	return compat_test_server_hello(dst, random[:], nil, extensions[:at])
}

sha2_hash :: proc(data: []u8, dst: []u8) {
	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	sha2.update(&ctx, data)
	sha2.final(&ctx, dst)
}

@(test)
quic_server_hello_decode_reports_invalid_retry :: proc(t: ^testing.T) {
	storage: [256]u8
	hello := quic_retry_test_server_hello(storage[:], .X25519, 32)
	for transcript in ([][]u8{{1, 2, 3}, {u8(Handshake_Type.Message_Hash), 0, 0, 0xff}}) {
		_, err := quic_server_hello_decode(hello, false, transcript)
		testing.expect_value(t, err, Error(Hello_Error.Invalid_Retry))
	}
}

@(test)
quic_scope_identity_takes_the_precomputed_client_identity :: proc(t: ^testing.T) {
	want: [32]u8
	for &b, i in want {b = u8(0xa0 + i)}
	scope := Quic_Session_Scope {
		server_name             = "example.com",
		port                    = 443,
		has_client_identity     = true,
		client_identity         = want,
		client_identity_present = true,
		client_identity_valid   = true,
	}
	identity, present, valid := quic_scope_identity(scope)
	testing.expect(t, identity == want && present && valid)

	master: [32]u8
	for &b in master {b = 0x5a}
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 86400, []u8{1, 2, 3, 4}, 0)
	testing.expect(t, nst != nil)
	now := time.now()
	scope.peer_not_after = time.time_add(now, time.Hour)
	session: Session
	defer session_clear(&session)
	testing.expect_value(t, engine_quic_session_remember(&session, master, nst, scope, now), nil)
	testing.expect(t, session.has_client_identity && session.client_identity == want)
	testing.expect(t, quic_session_scope_matches(&session, scope, now))

	scope.client_identity_valid = false
	testing.expect(t, !quic_session_scope_matches(&session, scope, now))
	anonymous := Quic_Session_Scope {
		server_name    = "example.com",
		port           = 443,
		peer_not_after = scope.peer_not_after,
	}
	testing.expect(t, !quic_session_scope_matches(&session, anonymous, now))
}
