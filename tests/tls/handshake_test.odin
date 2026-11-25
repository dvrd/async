package tls

import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/hash"
import "core:crypto/rsa"
import "core:crypto/sha2"
import "core:encoding/pem"
import "core:mem"
import "core:testing"
import "core:time"
import credentials "credentials"
import store "credentials/store"

mtls_store :: proc(t: ^testing.T, cert, key: []u8) -> ^store.Store {
	credential, e := credentials.create(cert, key, {}, context.allocator)
	assert(e == .None)
	owner, se := store.create({}, context.allocator)
	assert(se.kind == .None)
	assert(store.replace(owner, &credential).kind == .None)
	return owner
}

mtls_start :: proc(
	t: ^testing.T,
	owner: ^Server_Handshake,
	identity: ^store.Store,
	policy: ^Client_Auth_Config,
) -> (
	Handshake_Transcript,
	[32]u8,
) {
	config := SERVER_HANDSHAKE_DEFAULT_CONFIG
	config.client_auth = policy
	testing.expect_value(t, engine_server_handshake_init(owner, config, context.allocator), .None)
	wire: [1024]u8
	hello, _ := flight_test_hello(wire[:])
	_, _, e := engine_server_handshake_feed(owner, .Initial, hello)
	assert(e == .None)
	event, _ := engine_server_handshake_peek(owner)
	assert(event.kind == .Peer_Parameters)
	assert(engine_server_handshake_accept(owner, event.id) == .None)
	assert(engine_server_handshake_start_flight(owner, identity, time.now()) == .None)
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	transcript_update(&transcript, hello)
	secret: [32]u8
	requested := false
	for _ in 0 ..< 100 {
		event, _ = engine_server_handshake_peek(owner)
		if event.kind == .None {
			break
		}
		assert(event.kind != .Fatal)
		if event.kind == .Handshake_Bytes {
			if event.bytes[0] == 13 && len(event.bytes) == 19 {
				requested = true
			}
			transcript_update(&transcript, event.bytes)
		}
		if event.kind == .Traffic_Secret && event.level == .Handshake && event.direction == .Read {
			copy(secret[:], event.secret)
		}
		assert(engine_server_handshake_accept(owner, event.id) == .None)
	}
	testing.expect(t, requested)
	testing.expect_value(t, owner._phase, .Await_Client_Finished)
	return transcript, secret
}

mtls_certificate_wire :: proc(cert_pem: []u8) -> []u8 {
	p, _, e := pem.decode(cert_pem)
	assert(e == nil)
	defer pem.block_delete(p)
	der := pem.block_bytes(p)
	wire := make([]u8, len(der) + 13)
	wire[0] = 11
	server_flight_put24(wire[1:4], len(wire) - 4)
	server_flight_put24(wire[5:8], len(der) + 5)
	server_flight_put24(wire[8:11], len(der))
	copy(wire[11:], der)
	return wire
}

@(test)
mutual_tls_recordless_authentication_and_rejection :: proc(t: ^testing.T) {
	server := mtls_store(t, #load("../../tests/tls/testdata/mtls/server.pem"), #load("../../tests/tls/testdata/mtls/server-key.pem"))
	defer store.destroy(&server)
	client := mtls_store(t, #load("../../tests/tls/testdata/mtls/client.pem"), #load("../../tests/tls/testdata/mtls/client-key.pem"))
	defer store.destroy(&client)
	roots: Root_Pool
	assert(engine_root_pool_parse(&roots, #load("../../tests/tls/testdata/mtls/root.pem")).kind == .None)
	defer root_pool_destroy(&roots)
	for mode in 0 ..< 9 {
		policy := Client_Auth_Config {
			mode  = .Require,
			roots = roots.roots[:roots.count],
		}
		if mode == 1 {
			policy.mode = .Request
		}
		owner: Server_Handshake
		transcript, secret := mtls_start(t, &owner, server, &policy)
		selected := client
		if mode == 1 || mode == 2 {
			selected = nil
		}
		auth, e := client_authentication_flight(selected, []u16{0x0804, 0x0403}, &transcript, context.allocator)
		assert(e.kind == .None)
		if mode >= 3 && mode <= 5 {
			delete(auth)
			cert :=
				#load("../../tests/tls/testdata/mtls/wrong-eku.pem") if mode == 3 else #load("../../tests/tls/testdata/mtls/expired.pem") if mode == 4 else #load("../../tests/tls/testdata/mtls/rogue.pem")
			auth = mtls_certificate_wire(cert)
		}
		if mode == 6 {
			auth[len(auth) - 1] ~= 1
		}
		finished: [36]u8
		_, fe := finished_encode(finished[:], secret, transcript_snapshot(&transcript))
		assert(fe == .None)
		if mode == 7 {
			finished[35] ~= 1
		}
		wire := make([]u8, len(auth) + 36)
		copy(wire, auth)
		copy(wire[len(auth):], finished[:])
		delete(auth)
		at := 0
		cause: Server_Handshake_Error
		for at < len(wire) {
			n, s, e := engine_server_handshake_feed(&owner, .Handshake, wire[at:at + 1])
			at += n
			cause = e
			if e != .None || s == .Terminal {
				break
			}
			if mode == 8 && at == 12 {
				engine_server_handshake_abort(&owner)
				break
			}
		}
		if mode < 2 {
			event, _ := engine_server_handshake_peek(&owner)
			testing.expect_value(t, event.kind, .Complete)
			peer := server_handshake_peer_identity(&owner)
			testing.expect_value(t, peer.authenticated, mode == 0)
			if mode == 0 {
				testing.expect(t, !mem.check_zero(peer.certificate_sha256[:]))
			}
			testing.expect_value(t, engine_server_handshake_accept(&owner, event.id), .None)
		} else if mode == 8 {
			testing.expect_value(t, owner._phase, .Aborted)
		} else {
			testing.expect(t, cause != .None)
			testing.expect(t, !server_handshake_peer_identity(&owner).authenticated)
		}
		delete(wire)
		engine_server_handshake_destroy(&owner)
		stats, _ := engine_server_handshake_stats(&owner)
		testing.expect_value(t, stats.live_bytes, 0)
	}
}

@(test)
mutual_tls_request_validation_and_identity_usage :: proc(t: ^testing.T) {
	good: Conn
	request := [?]u8{13, 0, 0, 15, 0, 0, 12, 0, 13, 0, 8, 0, 6, 8, 4, 4, 3, 8, 7}
	testing.expect_value(t, client_auth_request_decode(&good, request[:]).kind, .None)
	testing.expect(t, good.client_auth_requested && good.client_auth_scheme_count == 3)
	for mode in 0 ..< 4 {
		bad := request
		switch mode {case 0:
			bad[4] = 1
			case 1:
			bad[12] = 5
			case 2:
			bad[8] = 14
			case 3:
			bad[6] = 11
		}
		c: Conn
		testing.expect(t, client_auth_request_decode(&c, bad[:]).kind != .None)
	}
	policy := Client_Auth_Config {
		mode = .Require,
	}
	testing.expect(t, !client_auth_config_valid(&policy))
	owner := mtls_store(t, #load("../../tests/tls/testdata/mtls/wrong-eku.pem"), #load("../../tests/tls/testdata/mtls/wrong-eku-key.pem"))
	defer store.destroy(&owner)
	tr: Handshake_Transcript
	transcript_init(&tr)
	flight, e := client_authentication_flight(owner, []u16{0x0804}, &tr, context.allocator)
	testing.expect(t, e.kind != .None && len(flight) == 0)
}

@(test)
mutual_tls_pinned_credential_generation_survives_rotation :: proc(t: ^testing.T) {
	owner := mtls_store(t, #load("../../tests/tls/testdata/mtls/client.pem"), #load("../../tests/tls/testdata/mtls/client-key.pem"))
	defer store.destroy(&owner)
	lease, e := store.acquire(owner)
	assert(e.kind == .None)
	defer _ = store.release(owner, &lease)
	expected, fe := store.fingerprint(owner, lease)
	assert(fe.kind == .None)
	next, ce := credentials.create(
		#load("../../tests/tls/testdata/mtls/wrong-eku.pem"),
		#load("../../tests/tls/testdata/mtls/wrong-eku-key.pem"),
		{},
		context.allocator,
	); assert(ce == .None)
	assert(store.replace(owner, &next).kind == .None)
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	flight, error := client_authentication_flight(owner, []u16{0x0804}, &transcript, context.allocator, &lease)
	assert(error.kind == .None)
	defer delete(flight)
	count := 4 + handshake_body_size(flight)
	certs, pe := engine_server_certificates_parse(flight[:count])
	assert(pe.kind == .None)
	defer server_certificates_destroy(&certs)
	digest: sha2.Context_256
	sha2.init_256(&digest)
	sha2.update(&digest, certs.chain[0].raw)
	actual: [32]u8
	sha2.final(&digest, actual[:])
	testing.expect_value(t, actual, expected)
	transcript_init(&transcript)
	rejected, rejection := client_authentication_flight(owner, []u16{0x0804}, &transcript, context.allocator)
	testing.expect(t, rejection.kind != .None && len(rejected) == 0)
}

@(test)
mutual_tls_rejects_cross_store_pins_and_anonymous_resumption_cache :: proc(t: ^testing.T) {
	owner := mtls_store(t, #load("../../tests/tls/testdata/mtls/client.pem"), #load("../../tests/tls/testdata/mtls/client-key.pem"))
	defer store.destroy(&owner)
	other := mtls_store(t, #load("../../tests/tls/testdata/mtls/client.pem"), #load("../../tests/tls/testdata/mtls/client-key.pem"))
	defer store.destroy(&other)
	lease, e := store.acquire(owner)
	assert(e.kind == .None)
	defer _ = store.release(owner, &lease)
	testing.expect_value(t, engine_config_validate({client_credential_lease = &lease}), .Invalid_Client_Credentials)
	testing.expect_value(
		t,
		engine_config_validate({client_credentials = other, client_credential_lease = &lease}),
		.Invalid_Client_Credentials,
	)
	session := Session {
		usable       = true,
		name_len     = 9,
		ticket_len   = 1,
		lifetime_sec = 3600,
		received     = time.now(),
	}
	copy(session.name[:], "localhost")
	session.ticket[0] = 0x44
	session.psk[0] = 0x55
	defer session_clear(&session)
	cache: Session_Cache
	defer session_cache_clear(&cache)
	assert(session_offerable(&session, "localhost", time.now()))
	assert(session_cache_put(&cache, &session))
	before := cache
	conn := Conn {
		config = {
			server_name = "localhost",
			client_credentials = owner,
			session = &session,
			session_cache = &cache,
			remember_tickets = true,
		},
		have_server_finished_transcript = true,
	}
	testing.expect(t, session_resume_candidate(&conn, time.now()) == nil)
	conn.config.session = nil
	testing.expect(t, session_resume_candidate(&conn, time.now()) == nil)
	transcript_init(&conn.server_finished_transcript)
	schedule_init(&conn.keys, .SHA256)
	conn.have_client_finished_hash = true
	resumption_capture(&conn)
	testing.expect(t, conn.have_resumption_master)
	// Ticket cache identity metadata prevents reuse by another configured client.
	session.client_identity = conn.session_identity
	session.has_client_identity = true
	conn.config.session = &session
	testing.expect(t, session_resume_candidate(&conn, time.now()) == &session)
	different := mtls_store(t, #load("../../tests/tls/testdata/mtls/client-large.pem"), #load("../../tests/tls/testdata/mtls/client-large-key.pem"))
	defer store.destroy(&different)
	conn.config.client_credentials = different
	testing.expect(t, session_resume_candidate(&conn, time.now()) == nil)
	conn.config.client_credentials = owner
	malformed := session
	malformed.alpn_len = 256
	testing.expect(t, !session_offerable(&malformed, "localhost", time.now()))
	conn.config.client_credentials = nil
	conn.client_auth_used = true
	conn.config.session_cache = nil
	conn.config.session = &session
	testing.expect(t, session_resume_candidate(&conn, time.now()) == nil)
	resumption_capture(&conn)
	testing.expect(t, conn.have_resumption_master)
	testing.expect_value(t, cache, before)
}

// CertificateVerify under every scheme of upstream's SIGNATURE_SCHEMES, over
// a SHA-256 and a SHA-384 transcript digest. The signer here is core:crypto
// itself with fresh (EC, Ed25519) or RFC 9500 test (RSA) keys; the leaf is a
// bare certificate value carrying only the public key the verifier reads.
Scheme_Test_Keys :: struct {
	rsa_key:     rsa.Private_Key,
	rsa_n:       [512]u8,
	rsa_n_size:  int,
	rsa_e:       [3]u8,
	p256:        ecdsa.Private_Key,
	p256_point:  [65]u8,
	p384:        ecdsa.Private_Key,
	p384_point:  [97]u8,
	ed:          ed25519.Private_Key,
	ed_point:    [32]u8,
}

scheme_test_keys_init :: proc(keys: ^Scheme_Test_Keys) {
	rsa_ok := rsa.private_key_set_insecure_test(&keys.rsa_key)
	assert(rsa_ok)
	keys.rsa_n_size = rsa.private_key_n(&keys.rsa_key, keys.rsa_n[:])
	exponent := rsa.private_key_e(&keys.rsa_key)
	keys.rsa_e = {u8(exponent >> 16), u8(exponent >> 8), u8(exponent)}

	p256_ok := ecdsa.private_key_generate(&keys.p256, .SECP256R1)
	p384_ok := ecdsa.private_key_generate(&keys.p384, .SECP384R1)
	ed_ok := ed25519.private_key_generate(&keys.ed)
	assert(p256_ok && p384_ok && ed_ok)

	ecdsa.private_key_public_bytes(&keys.p256, keys.p256_point[:])
	ecdsa.private_key_public_bytes(&keys.p384, keys.p384_point[:])
	ed25519.private_key_public_bytes(&keys.ed, keys.ed_point[:])
}

// Signs content under scheme and returns the CertificateVerify message and
// the leaf whose key verifies it.
scheme_test_sign :: proc(
	keys: ^Scheme_Test_Keys,
	scheme: Signature_Scheme,
	content: []u8,
	certs: ^Server_Certificates,
	message: ^[dynamic]u8,
) {
	algorithm := SIGNATURE_SCHEME_HASH[scheme]
	leaf := &certs.chain[0]
	certs.count = 1
	leaf.public_key_algorithm = SIGNATURE_SCHEME_TO_X509_PUBLIC_KEY[scheme]

	signature: [512]u8
	size := 0
	#partial switch leaf.public_key_algorithm {
	case .Ed25519:
		leaf.ec_point = keys.ed_point[:]
		size = ed25519.SIGNATURE_SIZE
		ed25519.sign(&keys.ed, content, signature[:size])
	case .ECDSA_P256, .ECDSA_P384:
		key := &keys.p256
		leaf.ec_point = keys.p256_point[:]
		if leaf.public_key_algorithm == .ECDSA_P384 {
			key = &keys.p384
			leaf.ec_point = keys.p384_point[:]
		}

		encoded, ok := ecdsa.sign_asn1(key, algorithm, content, context.allocator)
		assert(ok)
		size = copy(signature[:], encoded)
		delete(encoded)
	case .RSA:
		leaf.rsa_n = keys.rsa_n[:keys.rsa_n_size]
		leaf.rsa_e = keys.rsa_e[:]
		size = keys.rsa_n_size
		ok: bool
		if signature_scheme_is_pkcs1(scheme) {
			ok = rsa.sign_pkcs1(&keys.rsa_key, algorithm, content, signature[:size])
		} else {
			ok = rsa.sign_pss(&keys.rsa_key, algorithm, hash.DIGEST_SIZES[algorithm], content, signature[:size], mgf1_algo = algorithm)
		}
		assert(ok)
	}

	clear(message)
	append(message, u8(Handshake_Type.Certificate_Verify), 0, u8((4 + size) >> 8), u8(4 + size))
	append(message, u8(u16(scheme) >> 8), u8(u16(scheme)), u8(size >> 8), u8(size))
	append(message, ..signature[:size])
}

@(test)
certificate_verify_accepts_every_upstream_scheme :: proc(t: ^testing.T) {
	keys := new(Scheme_Test_Keys)
	defer free(keys)
	scheme_test_keys_init(keys)

	message: [dynamic]u8
	defer delete(message)

	digest: [MAX_TRANSCRIPT_HASH_SIZE]u8
	for i in 0 ..< len(digest) {
		digest[i] = u8(0xa0 + i)
	}

	for scheme in SIGNATURE_SCHEMES {
		for digest_size in ([?]int{32, 48}) {
			content_storage: [MAX_CERTIFICATE_VERIFY_INPUT_SIZE]u8
			content := certificate_verify_content(content_storage[:], digest[:digest_size], true)

			certs := new(Server_Certificates)
			defer free(certs)
			scheme_test_sign(keys, scheme, content, certs, &message)

			accepted := verify_certificate_signature(certs, message[:], digest[:digest_size], true, SIGNATURE_SCHEMES)
			testing.expectf(t, accepted.kind == .None, "%v over a %d-byte digest: %v", scheme, digest_size, accepted)

			// The client role's context string is a different signed content.
			swapped := verify_certificate_signature(certs, message[:], digest[:digest_size], false, SIGNATURE_SCHEMES)
			testing.expectf(t, swapped.kind == .Invalid_Signature, "%v role swap: %v", scheme, swapped)

			// Another transcript.
			digest[0] ~= 1
			moved := verify_certificate_signature(certs, message[:], digest[:digest_size], true, SIGNATURE_SCHEMES)
			digest[0] ~= 1
			testing.expectf(t, moved.kind == .Invalid_Signature, "%v transcript change: %v", scheme, moved)

			// A scheme outside the verifier's offer never reaches the key.
			compatible := verify_certificate_signature(certs, message[:], digest[:digest_size], true)
			expected := Authentication_Error_Kind.Unsupported_Signature_Scheme
			if signature_scheme_offered(COMPATIBLE_SIGNATURE_SCHEMES, scheme) {
				expected = .None
			}
			testing.expectf(t, compatible.kind == expected, "%v under the Compatible offer: %v", scheme, compatible)

			// The scheme must match the leaf's key type.
			certs.chain[0].public_key_algorithm = .ECDSA_P521
			mismatched := verify_certificate_signature(certs, message[:], digest[:digest_size], true, SIGNATURE_SCHEMES)
			testing.expectf(t, mismatched.kind == .Signature_Key_Mismatch, "%v key mismatch: %v", scheme, mismatched)
		}
	}
}

@(test)
certificate_verify_rejects_schemes_never_offered :: proc(t: ^testing.T) {
	certs := new(Server_Certificates)
	defer free(certs)
	certs.count = 1
	certs.chain[0].public_key_algorithm = .RSA

	digest: [32]u8
	for scheme in ([?]u16{0x0201, 0x0203, 0x0603, 0x0808, 0x0000, 0xffff}) {
		message := [?]u8{u8(Handshake_Type.Certificate_Verify), 0, 0, 5, u8(scheme >> 8), u8(scheme), 0, 1, 0}
		result := verify_certificate_signature(certs, message[:], digest[:], true, SIGNATURE_SCHEMES)
		testing.expectf(t, result.kind == .Unsupported_Signature_Scheme, "scheme %x: %v", scheme, result)
	}
}
