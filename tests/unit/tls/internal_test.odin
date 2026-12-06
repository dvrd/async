package tls

import "core:crypto/aead"
import "core:crypto/ecdh"
import "core:crypto/hash"
import "core:encoding/hex"
import "core:io"
import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:testing"

// The Upstream ClientHello sends SIGNATURE_SCHEMES verbatim as its
// signature_algorithms: a code point listed twice went out twice.
@(test)
signature_schemes_list_each_scheme_once :: proc(t: ^testing.T) {
	for scheme, i in SIGNATURE_SCHEMES {
		for other in SIGNATURE_SCHEMES[i + 1:] {
			testing.expectf(t, scheme != other, "%v is listed twice", scheme)
		}
	}
}

// Every protocol error names the alert of the same name, and that alert
// maps back to it at either level; an unknown level is a decode error.
@(test)
alerts_and_protocol_errors_map_onto_each_other :: proc(t: ^testing.T) {
	for p in Protocol_Error {
		if p == .None {
			continue
		}
		alert := error_to_alert(p)
		testing.expectf(t, alert_to_error(.Fatal, alert) == Error(p), "%v -> %v -> %v", p, alert, alert_to_error(.Fatal, alert))
		testing.expectf(t, alert_to_error(.Warning, alert) == Error(p), "%v at warning level", p)
	}
	// Error is #shared_nil: Protocol_Error.None is no error at all.
	testing.expect_value(t, error_to_alert(Protocol_Error.None), Alert_Description.Internal_Error)

	testing.expect_value(t, alert_to_error(Alert_Level(0), .Bad_Record_Mac), Error(Protocol_Error.Decode_Error))
	testing.expect_value(t, alert_to_error(Alert_Level(3), .Close_Notify), Error(Protocol_Error.Decode_Error))

	// The TLS 1.2 alerts that TLS 1.3 retired are general errors.
	testing.expect_value(t, alert_to_error(.Fatal, .Decryption_Failed_RESERVED), Error(Protocol_Error.General_Error))
	testing.expect_value(t, alert_to_error(.Fatal, .No_Renegotiation_RESERVED), Error(Protocol_Error.General_Error))
}

// An error that is not a protocol error has no alert of its own.
@(test)
non_protocol_errors_send_internal_error :: proc(t: ^testing.T) {
	testing.expect_value(t, error_to_alert(io.Error.EOF), Alert_Description.Internal_Error)
	testing.expect_value(t, error_to_alert(General_Error.Invalid_Config), Alert_Description.Internal_Error)
	testing.expect_value(t, error_to_alert(nil), Alert_Description.Internal_Error)
}

// Only close_notify and user_canceled are warnings (RFC 8446 section 6).
@(test)
alert_level_is_warning_only_for_closure_alerts :: proc(t: ^testing.T) {
	for alert in Alert_Description {
		want := Alert_Level.Warning if alert == .Close_Notify || alert == .User_Canceled else Alert_Level.Fatal
		testing.expectf(t, alert_to_level(alert) == want, "%v: %v", alert, alert_to_level(alert))
	}
}

// A received alert is always an error: its own for a description RFC 8446
// names, a decode error for a level that is neither warning nor fatal, and an
// internal error for a description without a member, whatever its value.
@(test)
peer_alert_is_an_error_whatever_the_peer_sent :: proc(t: ^testing.T) {
	testing.expect_value(t, peer_alert_error(2, 40), Protocol_Error.Handshake_Failure)
	testing.expect_value(t, peer_alert_error(1, 0), Protocol_Error.Close_Notify)
	testing.expect_value(t, peer_alert_error(2, 120), Protocol_Error.No_Application_Protocol)
	testing.expect_value(t, peer_alert_error(9, 80), Protocol_Error.Decode_Error)
	testing.expect_value(t, peer_alert_error(0, 40), Protocol_Error.Decode_Error)
	for description in 0 ..= 255 {
		got := peer_alert_error(2, u8(description))
		testing.expectf(t, got != .None, "description %d is no error", description)
	}
	testing.expect_value(t, peer_alert_error(2, 1), Protocol_Error.Internal_Error)
	testing.expect_value(t, peer_alert_error(2, 200), Protocol_Error.Internal_Error)
	// The alert keeps its meaning as an error, and nothing answers it.
	received: Error = peer_alert_error(2, 40)
	testing.expect_value(t, handshake_error(received), Error(Protocol_Error.Handshake_Failure))
	_, _, answered := socket_handshake_alert(received, true)
	testing.expect(t, !answered)
	_, _, raised := socket_handshake_alert(received)
	testing.expect(t, raised, "the same alert raised here is sent")
}

@(test)
buffer_writes_fit_or_leave_the_buffer_unchanged :: proc(t: ^testing.T) {
	backing: [6]u8
	buf: Buffer
	buffer_init(&buf, backing[:])
	testing.expect_value(t, len(buffer_bytes(&buf)), 0)

	testing.expect_value(t, buffer_write_u8(&buf, 0xab), nil)
	testing.expect_value(t, buffer_write_u16(&buf, 0x0102), nil)
	testing.expect_value(t, buffer_write_bytes(&buf, {7, 8}), nil)
	want := [5]u8{0xab, 1, 2, 7, 8}
	testing.expect_value(t, string(buffer_bytes(&buf)), string(want[:]))

	// One byte left: a u16 or two bytes do not fit and write nothing.
	testing.expect_value(t, buffer_write_u16(&buf, 0xffff), io.Error.Short_Buffer)
	testing.expect_value(t, buffer_write_bytes(&buf, {1, 2}), io.Error.Short_Buffer)
	testing.expect_value(t, buf.off, 5)
	testing.expect_value(t, buffer_write_u8(&buf, 9), nil)
	testing.expect_value(t, buffer_write_u8(&buf, 9), io.Error.Short_Buffer)
	testing.expect_value(t, buffer_write_bytes(&buf, nil), nil)
	testing.expect_value(t, buf.off, 6)

	buffer_sanitize(&buf)
	testing.expect_value(t, buf.off, 0)
	for b in backing {
		testing.expect_value(t, b, 0)
	}

	// A pre-filled buffer holds its backing, and clearing empties it.
	filled := [3]u8{1, 2, 3}
	buffer_init(&buf, filled[:], true)
	testing.expect_value(t, len(buffer_bytes(&buf)), 3)
	testing.expect_value(t, buffer_write_u8(&buf, 4), io.Error.Short_Buffer)
	buffer_clear(&buf)
	testing.expect_value(t, len(buffer_bytes(&buf)), 0)
	testing.expect_value(t, filled, [3]u8{1, 2, 3})
}

@(test)
buffer_opaque_vectors_carry_their_length_prefix :: proc(t: ^testing.T) {
	backing: [300]u8
	buf: Buffer
	buffer_init(&buf, backing[:])
	testing.expect_value(t, buffer_write_opaque_bytes(&buf, []u8{5, 6}, 1), nil)
	testing.expect_value(t, buffer_write_opaque_bytes(&buf, []u8{7}, 2), nil)
	testing.expect_value(t, buffer_write_opaque_bytes(&buf, nil, 1), nil)
	want := [7]u8{2, 5, 6, 0, 1, 7, 0}
	testing.expect_value(t, string(buffer_bytes(&buf)), string(want[:]))

	// A vector longer than its one-byte prefix can say is refused, and so is
	// a prefix size the package never writes.
	long: [256]u8
	buffer_clear(&buf)
	testing.expect_value(t, buffer_write_opaque_bytes(&buf, long[:], 1), io.Error.Buffer_Full)
	testing.expect_value(t, buffer_write_opaque_bytes(&buf, long[:], 2), nil)
	testing.expect_value(t, buf.off, 258)
	buffer_clear(&buf)
	testing.expect_value(t, buffer_write_opaque_bytes(&buf, []u8{1}, 3), io.Error.Unsupported)

	// The prefix and the vector must both fit.
	small: [2]u8
	buffer_init(&buf, small[:])
	testing.expect_value(t, buffer_write_opaque_bytes(&buf, []u8{1, 2}, 1), io.Error.Short_Buffer)
	testing.expect_value(t, buf.off, 0)
}

@(test)
ephemeral_keys_generate_each_offered_group_once :: proc(t: ^testing.T) {
	keys: Ephemeral_Keys
	defer clear_ephemeral_keys(&keys)
	testing.expect(t, !init_ephemeral_keys(&keys, nil), "no group, no key")
	testing.expect(t, !init_ephemeral_keys(&keys, {.Unallocated_RESERVED}), "the reserved group generates nothing")
	testing.expect(t, !init_ephemeral_keys(&keys, {Named_Group(0x0100)}), "a group the package does not know")

	groups := []Named_Group{.X25519, .Secp256r1}
	testing.expect(t, init_ephemeral_keys(&keys, groups))
	testing.expect_value(t, ecdh.curve(&keys.x25519_priv), ecdh.Curve.X25519)
	testing.expect_value(t, ecdh.curve(&keys.secp256r1_priv), ecdh.Curve.SECP256R1)
	testing.expect_value(t, ecdh.curve(&keys.x448_priv), ecdh.Curve.Invalid)
	testing.expect_value(t, len(keys.supported_groups), 2)

	// A key is generated once: a second offer of the group is refused.
	testing.expect(t, !init_ephemeral_keys(&keys, {.X25519}))

	clear_ephemeral_keys(&keys)
	testing.expect_value(t, ecdh.curve(&keys.x25519_priv), ecdh.Curve.Invalid)
	testing.expect(t, init_ephemeral_keys(&keys, {.X25519MLKEM768}))
	testing.expect_value(t, ecdh.curve(&keys.pqt_x25519_priv), ecdh.Curve.X25519)
}

// Two parties that share an X25519 exchange reach one handshake secret; a
// group outside the offer or a share of the wrong size changes nothing.
@(test)
handshake_keys_agree_over_an_ephemeral_exchange :: proc(t: ^testing.T) {
	alice, bob: Ephemeral_Keys
	defer clear_ephemeral_keys(&alice)
	defer clear_ephemeral_keys(&bob)
	testing.expect(t, init_ephemeral_keys(&alice, {.X25519}))
	testing.expect(t, init_ephemeral_keys(&bob, {.X25519, .Secp256r1}))

	alice_share, bob_share: [32]u8
	ecdh.private_key_public_bytes(&alice.x25519_priv, alice_share[:])
	ecdh.private_key_public_bytes(&bob.x25519_priv, bob_share[:])

	a, b: Handshake_Keys
	defer clear_handshake_keys(&a)
	defer clear_handshake_keys(&b)
	init_handshake_keys(&a, .SHA256)
	init_handshake_keys(&b, .SHA256)
	before := a.secret

	testing.expect(t, !update_handshake_keys_ephemeral(&a, &alice, .Secp256r1, bob_share[:]), "a group alice did not offer")
	testing.expect(t, !update_handshake_keys_ephemeral(&a, &alice, .X25519, bob_share[:31]), "a short share")
	testing.expect_value(t, a.secret, before)

	testing.expect(t, update_handshake_keys_ephemeral(&a, &alice, .X25519, bob_share[:]))
	testing.expect(t, update_handshake_keys_ephemeral(&b, &bob, .X25519, alice_share[:]))
	testing.expect_value(t, a.secret, b.secret)
	testing.expect(t, a.secret != before)
}

// RFC 8448 section 3: the early secret of a handshake without a PSK, and the
// handshake secret its X25519 exchange derives.
@(test)
handshake_keys_follow_rfc8448 :: proc(t: ^testing.T) {
	keys: Handshake_Keys
	defer clear_handshake_keys(&keys)
	init_handshake_keys(&keys, .SHA256)
	testing.expect_value(t, keys.hash, hash.Algorithm.SHA256)
	early := hex.encode(keys.secret[:32], context.temp_allocator)
	testing.expect_value(t, string(early), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
	empty := hex.encode(keys.zero_hash[:32], context.temp_allocator)
	testing.expect_value(t, string(empty), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

	shared, _ := hex.decode(transmute([]u8)string("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"), context.temp_allocator)
	update_handshake_keys(&keys, shared)
	handshake := hex.encode(keys.secret[:32], context.temp_allocator)
	testing.expect_value(t, string(handshake), "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")

	clear_handshake_keys(&keys)
	testing.expect_value(t, keys.secret, [hash.MAX_DIGEST_SIZE]u8{})
}

internal_test_secrets :: proc(secrets: ^Connection_Secrets, is_client: bool, algorithm: aead.Algorithm = .AES_GCM_128) {
	keys: Handshake_Keys
	defer clear_handshake_keys(&keys)
	init_handshake_keys(&keys, .SHA256)
	transcript: hash.Context
	hash.init(&transcript, .SHA256)
	hash.update(&transcript, []u8{1, 0, 0, 0})
	init_connection_secrets(secrets, &keys, &transcript, algorithm, is_client, context.allocator, nil)
	hash.reset(&transcript)
}

// The two ends of one handshake derive the same traffic secrets, and a key
// update on one side's sending key matches the other side's receiving key.
@(test)
connection_secrets_agree_and_update_in_step :: proc(t: ^testing.T) {
	client, server: Connection_Secrets
	defer clear_connection_secrets(&client)
	defer clear_connection_secrets(&server)
	internal_test_secrets(&client, true)
	internal_test_secrets(&server, false)
	testing.expect_value(t, client.client_secret, server.client_secret)
	testing.expect_value(t, client.server_secret, server.server_secret)
	testing.expect(t, client.client_secret != client.server_secret)
	testing.expect_value(t, client.client_aead.gen, 1)
	testing.expect_value(t, client.client_aead.iv, server.client_aead.iv)

	client.client_aead.seq = 9
	before := client.client_secret
	update_connection_secret(&client, true)
	testing.expect(t, client.client_secret != before)
	testing.expect_value(t, client.client_aead.seq, 0)
	testing.expect_value(t, client.client_aead.gen, 2)
	testing.expect_value(t, client.server_aead.gen, 1)

	update_connection_secret(&server, false)
	testing.expect_value(t, server.client_secret, client.client_secret)
	testing.expect_value(t, server.client_aead.iv, client.client_aead.iv)

	clear_connection_secrets(&client)
	testing.expect_value(t, client.client_secret, [hash.MAX_DIGEST_SIZE]u8{})
	testing.expect_value(t, client.server_secret, [hash.MAX_DIGEST_SIZE]u8{})
}

// The key is due for an update past the rekey bound, and AES-128-GCM has no
// key after its 2^48th (RFC 8446 section 5.5).
@(test)
connection_secret_update_bounds :: proc(t: ^testing.T) {
	secrets: Connection_Secrets
	defer clear_connection_secrets(&secrets)
	internal_test_secrets(&secrets, true)

	secrets.client_aead.seq = AEAD_REKEY_SEQ[.AES_GCM_128] - 1
	testing.expect(t, can_update_connection_secret(&secrets, true))
	testing.expect(t, !should_update_connection_secret(&secrets, true))
	secrets.client_aead.seq = AEAD_REKEY_SEQ[.AES_GCM_128]
	testing.expect(t, should_update_connection_secret(&secrets, true))
	// The receiving key is the server's, still fresh.
	testing.expect(t, !should_update_connection_secret(&secrets, false))

	secrets.client_aead.gen = 1 << 48 - 1
	testing.expect(t, !can_update_connection_secret(&secrets, true))
	testing.expect(t, !should_update_connection_secret(&secrets, true))
	testing.expect(t, can_update_connection_secret(&secrets, false))

	chacha: Connection_Secrets
	defer clear_connection_secrets(&chacha)
	internal_test_secrets(&chacha, false, .CHACHA20POLY1305)
	chacha.server_aead.seq = AEAD_REKEY_SEQ[.AES_GCM_128]
	testing.expect(t, !should_update_connection_secret(&chacha, true), "ChaCha20-Poly1305 rekeys far later")
	chacha.server_aead.gen = 1 << 48 - 1
	testing.expect(t, can_update_connection_secret(&chacha, true))
}

// A Finished derived by one side verifies at the other, and only there.
@(test)
connection_finished_verifies_at_the_peer :: proc(t: ^testing.T) {
	secrets: Connection_Secrets
	defer clear_connection_secrets(&secrets)
	internal_test_secrets(&secrets, true)

	transcript: hash.Context
	hash.init(&transcript, .SHA256)
	defer hash.reset(&transcript)
	hash.update(&transcript, []u8{20, 0, 0, 0})

	client_finished: [32]u8
	derive_connection_finished(&secrets, &transcript, client_finished[:], true)
	testing.expect(t, verify_connection_finished(&secrets, &transcript, client_finished[:], false))
	testing.expect(t, !verify_connection_finished(&secrets, &transcript, client_finished[:], true), "the server's own key")

	client_finished[0] ~= 1
	testing.expect(t, !verify_connection_finished(&secrets, &transcript, client_finished[:], false))
}

// Go's KeyLogWriter: the key log is the caller's. Clearing a connection's
// secrets forgets it and leaves it open for the next connection.
@(test)
clear_connection_secrets_leaves_the_key_log_open :: proc(t: ^testing.T) {
	logger, create_error := os.create_temp_file("", "odin-tls-keylog-*.txt")
	if !testing.expect(t, create_error == nil) {
		return
	}
	path := strings.clone(os.name(logger))
	defer delete(path)
	defer os.remove(path)
	fd := posix.FD(os.fd(logger))

	secrets: Connection_Secrets
	secrets.unsafe_secret_logger = logger
	clear_connection_secrets(&secrets)

	testing.expect(t, secrets.unsafe_secret_logger == nil)
	open := posix.fcntl(fd, .GETFD) != -1
	testing.expect(t, open, "the key log was closed")
	if open {
		testing.expect_value(t, os.close(logger), nil)
	}
}
