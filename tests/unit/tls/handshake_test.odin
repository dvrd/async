package tls

import "core:bytes"
import "core:crypto/ecdh"
import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/hkdf"
import "core:crypto/hash"
import "core:crypto/rsa"
import "core:crypto/sha2"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:log"
import "core:mem"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"

mtls_store :: proc(t: ^testing.T, cert, key: []u8) -> ^Certificate {
	credential, e := credential_create(cert, key, {}, context.allocator)
	assert(e == nil)
	owner, se := certificate_create({}, context.allocator)
	assert(se == nil)
	assert(certificate_publish(owner, &credential) == nil)
	return owner
}

mtls_start :: proc(
	t: ^testing.T,
	owner: ^Server_Handshake,
	identity: ^Certificate,
	policy: ^Client_Auth_Config,
) -> (
	Handshake_Transcript,
	[32]u8,
) {
	config := SERVER_HANDSHAKE_DEFAULT_CONFIG
	config.client_auth = policy
	testing.expect_value(t, engine_server_handshake_init(owner, config, context.allocator), nil)
	wire: [1024]u8
	hello, _ := flight_test_hello(wire[:])
	_, _, e := engine_server_handshake_feed(owner, .Initial, hello)
	assert(e == nil)
	event, _ := engine_server_handshake_peek(owner)
	assert(event.kind == .Peer_Parameters)
	assert(engine_server_handshake_accept(owner, event.id) == nil)
	assert(engine_server_handshake_start_flight(owner, identity, time.now()) == nil)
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
			request := SERVER_CERTIFICATE_REQUEST
			if bytes.equal(event.bytes, request[:]) {
				requested = true
			}
			transcript_update(&transcript, event.bytes)
		}
		if event.kind == .Traffic_Secret && event.level == .Handshake && event.direction == .Read {
			copy(secret[:], event.secret)
		}
		assert(engine_server_handshake_accept(owner, event.id) == nil)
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
	server := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(server)
	client := mtls_store(t, #load("../../tests/testdata/mtls/client.pem"), #load("../../tests/testdata/mtls/client-key.pem"))
	defer certificate_destroy(client)
	roots: Cert_Pool
	if added, roots_error := engine_cert_pool_parse(&roots, #load("../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	defer cert_pool_destroy(&roots)
	// What each failing mode fails with: the cause, which the server's alert
	// follows (server_peer_failure_alert).
	causes := [10]Error {
		2  = Authentication_Error.Empty_Certificate_List,
		3  = x509.Error.Incompatible_Usage,
		4  = x509.Error.Expired,
		5  = x509.Error.Unknown_Authority,
		6  = Authentication_Error.Invalid_Signature,
		7  = Server_Handshake_Error.Finished_Failed,
		9  = Authentication_Error.Unexpected_Handshake_Type,
	}
	for mode in 0 ..< 10 {
		policy := Client_Auth_Config {
			client_auth  = .Require_And_Verify_Client_Cert,
			client_cas = roots.roots[:roots.count],
		}
		if mode == 1 {
			policy.client_auth = .Verify_Client_Cert_If_Given
		}
		owner: Server_Handshake
		transcript, secret := mtls_start(t, &owner, server, &policy)
		selected := client
		if mode == 1 || mode == 2 {
			selected = nil
		}
		auth, e := mtls_flight(selected, []u16{0x0804, 0x0403}, &transcript)
		assert(e == nil)
		if mode >= 3 && mode <= 5 {
			delete(auth)
			cert :=
				#load("../../tests/testdata/mtls/wrong-eku.pem") if mode == 3 else #load("../../tests/testdata/mtls/expired.pem") if mode == 4 else #load("../../tests/testdata/mtls/rogue.pem")
			auth = mtls_certificate_wire(cert)
		}
		if mode == 6 {
			auth[len(auth) - 1] ~= 1
		}
		if mode == 9 {
			// A Finished where the Certificate is due.
			delete(auth)
			auth = make([]u8, 0)
		}
		finished: [36]u8
		_, fe := finished_encode(finished[:], secret, transcript_snapshot(&transcript))
		assert(fe == nil)
		if mode == 7 {
			finished[35] ~= 1
		}
		wire := make([]u8, len(auth) + 36)
		copy(wire, auth)
		copy(wire[len(auth):], finished[:])
		delete(auth)
		at := 0
		cause: Error
		for at < len(wire) {
			n, s, e := engine_server_handshake_feed(&owner, .Handshake, wire[at:at + 1])
			at += n
			cause = e
			if e != nil || s == .Terminal {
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
			testing.expect_value(t, engine_server_handshake_accept(&owner, event.id), nil)
		} else if mode == 8 {
			testing.expect_value(t, owner._phase, .Aborted)
		} else {
			testing.expectf(t, cause == causes[mode], "mode %d: %v", mode, cause)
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
	testing.expect_value(t, client_auth_request_decode(&good, request[:]), nil)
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
		testing.expect(t, client_auth_request_decode(&c, bad[:]) != nil)
	}
	policy := Client_Auth_Config {
		client_auth = .Require_And_Verify_Client_Cert,
	}
	testing.expect(t, !client_auth_config_valid(&policy))
	owner := mtls_store(t, #load("../../tests/testdata/mtls/wrong-eku.pem"), #load("../../tests/testdata/mtls/wrong-eku-key.pem"))
	defer certificate_destroy(owner)
	tr: Handshake_Transcript
	transcript_init(&tr)
	flight, e := mtls_flight(owner, []u16{0x0804}, &tr)
	testing.expect(t, e != nil && len(flight) == 0)
}

@(test)
mutual_tls_pinned_credential_generation_survives_rotation :: proc(t: ^testing.T) {
	owner := mtls_store(t, #load("../../tests/testdata/mtls/client.pem"), #load("../../tests/testdata/mtls/client-key.pem"))
	defer certificate_destroy(owner)
	// A handshake pins the generation current when the server asked.
	lease, pinned, e := certificate_pin(owner)
	assert(e == nil)
	defer _ = certificate_release(owner, &lease)
	expected, fe := credential_fingerprint(pinned)
	assert(fe == nil)
	assert(
		certificate_replace(
			owner,
			#load("../../tests/testdata/mtls/wrong-eku.pem"),
			#load("../../tests/testdata/mtls/wrong-eku-key.pem"),
		) ==
		nil,
	)
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	flight, error := client_authentication_flight(pinned, []u16{0x0804}, &transcript, context.allocator)
	assert(error == nil)
	defer delete(flight)
	count := 4 + handshake_body_size(flight)
	certs, pe := engine_server_certificates_parse(flight[:count])
	assert(pe == nil)
	defer server_certificates_destroy(&certs)
	digest: sha2.Context_256
	sha2.init_256(&digest)
	sha2.update(&digest, certs.chain[0].raw)
	actual: [32]u8
	sha2.final(&digest, actual[:])
	testing.expect_value(t, actual, expected)
	// A handshake that starts after the rotation gets the new chain, whose
	// leaf may not authenticate a client.
	transcript_init(&transcript)
	rejected, rejection := mtls_flight(owner, []u16{0x0804}, &transcript)
	testing.expect(t, rejection != nil && len(rejected) == 0)
}

// The client flight for one certificate, or for none.
mtls_flight :: proc(
	cert: ^Certificate,
	schemes: []u16,
	transcript: ^Handshake_Transcript,
	allocator := context.allocator,
) -> (
	[]u8,
	Error,
) {
	certificates := []^Certificate{cert}
	if cert == nil {
		certificates = nil
	}
	return client_certificates_flight(certificates, nil, nil, schemes, transcript, allocator)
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
certificate_verify_accepts_every_upstream_scheme_but_pkcs1 :: proc(t: ^testing.T) {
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
			// RFC 8446 section 4.4.3: an RSA CertificateVerify is PSS even
			// though the offer lists PKCS#1 v1.5 for certificates.
			#partial switch scheme {
			case .Rsa_Pkcs1_Sha256, .Rsa_Pkcs1_Sha384, .Rsa_Pkcs1_Sha512:
				testing.expectf(t, accepted == .Unsupported_Signature_Scheme, "%v in a CertificateVerify: %v", scheme, accepted)
				valid, check_error := authentication_signature_check(&certs.chain[0], scheme, content, message[8:])
				testing.expectf(t, valid && check_error == nil, "%v signature itself: %v", scheme, check_error)
				continue
			}
			testing.expectf(t, accepted == nil, "%v over a %d-byte digest: %v", scheme, digest_size, accepted)

			// The client role's context string is a different signed content.
			swapped := verify_certificate_signature(certs, message[:], digest[:digest_size], false, SIGNATURE_SCHEMES)
			testing.expectf(t, swapped == .Invalid_Signature, "%v role swap: %v", scheme, swapped)

			// Another transcript.
			digest[0] ~= 1
			moved := verify_certificate_signature(certs, message[:], digest[:digest_size], true, SIGNATURE_SCHEMES)
			digest[0] ~= 1
			testing.expectf(t, moved == .Invalid_Signature, "%v transcript change: %v", scheme, moved)

			// A scheme outside the verifier's offer never reaches the key.
			compatible := verify_certificate_signature(certs, message[:], digest[:digest_size], true)
			expected: Error = .Unsupported_Signature_Scheme
			if signature_scheme_offered(COMPATIBLE_SIGNATURE_SCHEMES, scheme) {
				expected = nil
			}
			testing.expectf(t, compatible == expected, "%v under the Compatible offer: %v", scheme, compatible)

			// The scheme must match the leaf's key type.
			certs.chain[0].public_key_algorithm = .ECDSA_P521
			mismatched := verify_certificate_signature(certs, message[:], digest[:digest_size], true, SIGNATURE_SCHEMES)
			testing.expectf(t, mismatched == .Signature_Key_Mismatch, "%v key mismatch: %v", scheme, mismatched)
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
		testing.expectf(t, result == .Unsupported_Signature_Scheme, "scheme %x: %v", scheme, result)
	}
}

// RFC 9325 section 4.5: RSA authentication needs a modulus of at least
// 2048 bits, on TLS 1.3 as on 1.2 (tls12.odin). The leaf's key is refused
// before any signature is checked.
@(test)
certificate_verify_refuses_rsa_under_2048_bits :: proc(t: ^testing.T) {
	certs := new(Server_Certificates)
	defer free(certs)
	certs.count = 1
	certs.chain[0].public_key_algorithm = .RSA
	exponent := [?]u8{1, 0, 1}
	certs.chain[0].rsa_e = exponent[:]
	digest: [32]u8
	// 0x0804 rsa_pss_rsae_sha256, with a signature as long as the modulus.
	for bits in ([?]int{1024, 2047, 2048}) {
		modulus: [256]u8
		size := (bits + 7) / 8
		for i in 0 ..< size {
			modulus[i] = 0x5a
		}
		// The top bit is set for 1024 and 2048 bits; 2047 bits leave it clear.
		modulus[0] = 0xc1 if bits % 8 == 0 else 0x7f
		// Odd, as public_key_set_bytes requires.
		modulus[size - 1] = 0x01
		certs.chain[0].rsa_n = modulus[:size]
		message: [8 + 256]u8
		message[0] = u8(Handshake_Type.Certificate_Verify)
		body := 4 + size
		message[1], message[2], message[3] = 0, u8(body >> 8), u8(body)
		message[4], message[5] = 0x08, 0x04
		message[6], message[7] = u8(size >> 8), u8(size)
		message[8] = 1
		result := verify_certificate_signature(certs, message[:8 + size], digest[:], true, SIGNATURE_SCHEMES)
		if bits < 2048 {
			testing.expectf(t, result == .Invalid_Public_Key, "%d bits: %v", bits, result)
		} else {
			testing.expectf(t, result == .Invalid_Signature, "%d bits: %v", bits, result)
		}
	}
}

Deadline_Test_Transport :: struct {
	first: time.Time,
	delay: time.Duration,
	writes: int,
}

deadline_test_set :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {
	s := cast(^Deadline_Test_Transport)data
	if deadline != (time.Time{}) && s.first == (time.Time{}) {
		s.first = deadline
		if s.delay > 0 {time.sleep(s.delay)}
	}
	return {}
}

deadline_test_close :: proc(data: rawptr) -> net.Network_Error {return {}}

deadline_test_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {return 0,net.Connection_Error.Peer_Closed}

deadline_test_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	s := cast(^Deadline_Test_Transport)data
	s.writes += 1
	return 0,net.Connection_Error.Peer_Closed
}

deadline_test_conn :: proc(state: ^Deadline_Test_Transport) -> Conn {
	return {
		phase=.Handshake_Pending,
		config={server_name="fixture.invalid"},
		transport={data=state,read=deadline_test_read,write=deadline_test_write,close=deadline_test_close,set_read_deadline=deadline_test_set,set_write_deadline=deadline_test_set},
	}
}

@(test)
handshake_absolute_deadline_is_not_rebased :: proc(t: ^testing.T) {
	state: Deadline_Test_Transport
	conn := deadline_test_conn(&state)
	deadline := time.time_add(time.now(),time.Second)
	error := engine_handshake_until(&conn,deadline)
	testing.expect(t,error != nil)
	testing.expect_value(t,state.first,deadline)
	testing.expect_value(t,state.writes,1)
}

@(test)
handshake_configured_limit_still_caps_absolute_budget :: proc(t: ^testing.T) {
	state: Deadline_Test_Transport
	conn := deadline_test_conn(&state)
	conn.config.handshake_timeout=time.Millisecond*20
	start := time.now()
	_ = engine_handshake_until(&conn,time.time_add(start,time.Second))
	testing.expect(t,time.diff(start,state.first) >= 20*time.Millisecond)
	testing.expect(t,time.diff(start,state.first) < 100*time.Millisecond)
}

// An explicit deadline past ten seconds governs alone when handshake_timeout
// is zero: the transport gets that deadline, not ten seconds from now.
@(test)
handshake_explicit_deadline_is_not_cut_at_ten_seconds :: proc(t: ^testing.T) {
	state: Deadline_Test_Transport
	conn := deadline_test_conn(&state)
	deadline := time.time_add(time.now(), time.Minute)
	_ = engine_handshake_until(&conn, deadline)
	testing.expect_value(t, state.first, deadline)
}

@(test)
handshake_cutoff_takes_the_deadline_unless_a_timeout_ends_sooner :: proc(t: ^testing.T) {
	now := time.now()
	deadline := time.time_add(now, time.Minute)
	testing.expect_value(t, handshake_cutoff(0, deadline, now), deadline)
	testing.expect_value(t, handshake_cutoff(time.Second, deadline, now), time.time_add(now, time.Second))
	testing.expect_value(t, handshake_cutoff(2 * time.Minute, deadline, now), deadline)
	testing.expect_value(t, handshake_cutoff(time.Second, {}, now), time.Time{})
}

@(test)
handshake_slow_deadline_callback_cannot_start_io_after_expiry :: proc(t: ^testing.T) {
	state := Deadline_Test_Transport{delay=20*time.Millisecond}
	conn := deadline_test_conn(&state)
	error := engine_handshake_until(&conn,time.time_add(time.now(),time.Millisecond))
	testing.expect_value(t,error,Error(net.Network_Error(net.TCP_Recv_Error.Timeout)))
	testing.expect_value(t,state.writes,0)
}

@(test)
handshake_until_requires_bounded_transport_and_preserves_old_signature :: proc(t: ^testing.T) {
	state: Deadline_Test_Transport
	conn := deadline_test_conn(&state)
	conn.transport.set_read_deadline=nil
	conn.transport.set_write_deadline=nil
	error := engine_handshake_until(&conn,time.time_add(time.now(),time.Second))
	testing.expect_value(t,error,Error(net.Network_Error(net.Connection_Error.Deadline_Unsupported)))
	testing.expect_value(t,state.writes,0)
	conn=deadline_test_conn(&state)
	conn.transport.set_read_deadline=nil
	conn.transport.set_write_deadline=nil
	error=engine_handshake_until(&conn,{})
	testing.expect(t,error != nil && state.writes == 1)
}

// An established Conn has nothing left to do: handshake_until returns nil
// whatever the deadline, does no I/O and leaves the connection as it was
// (Go's HandshakeContext). A handshake that completes after its deadline
// still fails (handshake_until_check).
@(test)
handshake_until_on_an_established_conn_is_a_no_op :: proc(t: ^testing.T) {
	state: Deadline_Test_Transport
	conn := deadline_test_conn(&state)
	conn.phase = .Established
	conn.handshake_complete = true
	for deadline in ([?]time.Time{time.time_add(time.now(), -time.Second), {}, time.time_add(time.now(), time.Second)}) {
		error := engine_handshake_until(&conn, deadline)
		testing.expect_value(t, error, nil)
		testing.expect_value(t, conn.phase, Conn_Phase.Established)
		testing.expect(t, conn.handshake_complete)
	}
	testing.expect_value(t, state.writes, 0)
	testing.expect_value(t, state.first, time.Time{})
}

Early_Alert_Transport :: struct {
	input:  [7]u8,
	at:     int,
	writes: int,
}

early_alert_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	s := cast(^Early_Alert_Transport)data
	if s.at == len(s.input) {
		return 0, net.Connection_Error.Peer_Closed
	}
	n := copy(dst, s.input[s.at:])
	s.at += n
	return n, nil
}

early_alert_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	s := cast(^Early_Alert_Transport)data
	s.writes += 1
	return len(src), nil
}

early_alert_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {return {}}

early_alert_close :: proc(data: rawptr) -> net.Network_Error {return {}}

// The peer's alert is the error, through the same mapping as an alert after
// the ServerHello, and the client sends no alert of its own in reply.
@(test)
handshake_alert_before_server_hello_keeps_its_meaning :: proc(t: ^testing.T) {
	for entry in EARLY_ALERT_CASES {
		state := Early_Alert_Transport {
			input = {21, 3, 3, 0, 2, 2, entry.description},
		}
		conn := Conn {
			phase = .Handshake_Pending,
			config = {server_name = "fixture.invalid", offer = .Upstream},
			transport = {
				data = &state,
				read = early_alert_read,
				write = early_alert_write,
				close = early_alert_close,
				set_read_deadline = early_alert_deadline,
				set_write_deadline = early_alert_deadline,
			},
		}
		failure := engine_handshake_until(&conn, time.Time{})
		testing.expect_value(t, failure, Error(peer_alert_error(2, entry.description)))
		testing.expect_value(t, socket_handshake_error(failure), entry.expected)
		// The ClientHello only.
		testing.expect_value(t, state.writes, 1)
	}
}

layout_test_retry :: proc(dst: []byte, cookie: []byte) -> []byte {
	at := 4
	hello_put_u16(dst, &at, 0x0303)
	for value, i in HELLO_RETRY_REQUEST_RANDOM {dst[at + i] = value}; at += 32
	dst[at] = 0
	at += 1
	hello_put_u16(dst, &at, 0x1301)
	dst[at] = 0
	at += 1
	hello_put_u16(dst, &at, u16(12 + len(cookie)))
	hello_put_u16(dst, &at, 43)
	hello_put_u16(dst, &at, 2)
	hello_put_u16(dst, &at, 0x0304)
	hello_put_u16(dst, &at, 44)
	hello_put_u16(dst, &at, u16(2 + len(cookie)))
	hello_put_u16(dst, &at, u16(len(cookie)))
	copy(dst[at:], cookie)
	at += len(cookie)
	dst[0] = 2
	retry_put_u24(dst, 1, at - 4)
	return dst[:at]
}

layout_test_prepare :: proc(t: ^testing.T, extended: bool) {
	conn := new(Conn)
	defer free(conn)
	size := layout_test_hello(conn, extended)
	first := conn.client_hello
	cookie := []byte{1, 2, 3, 4}
	retry_storage: [MAX_HELLO_RETRY_REQUEST_SIZE]byte
	retry := layout_test_retry(retry_storage[:], cookie)
	parsed_cookie, decode := hello_retry_request_decode(retry)
	assert(decode == nil)
	previous := context.allocator
	context.allocator = mem.panic_allocator()
	result := client_hello_retry_prepare(conn, retry, parsed_cookie)
	context.allocator = previous
	testing.expect_value(t, result, nil)
	if result != nil do return
	testing.expect_value(t, conn.client_hello, first)
	testing.expect_value(t, conn.retry_client_hello_size, size + 6 + len(cookie))
	length_at := 45
	if extended do length_at += 4
	expected := first
	retry_put_u24(expected[:], 1, size + 6 + len(cookie) - 4)
	retry_put_u16(expected[:], length_at, retry_u16(first[:], length_at) + u16(6 + len(cookie)))
	testing.expect(t, bytes.equal(conn.retry_client_hello[:size], expected[:size]))
	testing.expect(
		t,
		bytes.equal(conn.retry_client_hello[size:conn.retry_client_hello_size], []byte{0, 44, 0, 6, 0, 4, 1, 2, 3, 4}),
	)
	hash: [32]byte
	digest: sha2.Context_256
	sha2.init_256(&digest)
	sha2.update(&digest, first[:size])
	sha2.final(&digest, hash[:])
	testing.expect_value(t, conn.retry_transcript_size, 36 + len(retry))
	testing.expect(t, bytes.equal(conn.retry_transcript[:4], []byte{254, 0, 0, 32}))
	testing.expect(t, bytes.equal(conn.retry_transcript[4:36], hash[:]))
	testing.expect(t, bytes.equal(conn.retry_transcript[36:conn.retry_transcript_size], retry))
}

@(test)
client_hello_retry_preserves_existing_wire_and_transcript :: proc(t: ^testing.T) {
	layout_test_prepare(t, false)
}

@(test)
client_hello_retry_accepts_extended_cipher_vector_layout :: proc(t: ^testing.T) {
	layout_test_prepare(t, true)
}

@(test)
client_hello_retry_rejects_malformed_layout_without_writing :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	for fault in ([]struct {
			at:    int,
			value: byte,
		} {
			{0, 2},
			{4, 2},
			{38, 33},
			{39, 0xff},
			{40, 0},
			{40, 1},
			{43, 0},
			{43, 2},
			{44, 1},
			{45, 0xff},
			{46, 0},
			{49, 0xff},
		}) {
		layout_test_hello(conn, false)
		conn.client_hello[fault.at] = fault.value
		layout_test_outputs_seed(conn)
		layout_test_reject_preserves(t, conn, nil, []byte{1}, .Invalid_Retry_Client_Hello)
	}
	for invalid_size in ([3]int{-1, 0, MAX_CLIENT_HELLO_SIZE + 1}) {
		layout_test_hello(conn, false)
		conn.client_hello_size = invalid_size
		layout_test_outputs_seed(conn)
		layout_test_reject_preserves(t, conn, nil, []byte{1}, .Invalid_Retry_Client_Hello)
	}
	testing.expect_value(t, client_hello_retry_prepare(nil, nil, nil), .Invalid_Retry_Client_Hello)
}

layout_test_append_extension :: proc(conn: ^Conn, extension: []byte) {
	at := conn.client_hello_size
	copy(conn.client_hello[at:], extension)
	conn.client_hello_size += len(extension)
	retry_put_u24(conn.client_hello[:], 1, conn.client_hello_size - 4)
	retry_put_u16(conn.client_hello[:], 45, u16(conn.client_hello_size - 47))
}

@(test)
client_hello_retry_rejects_duplicate_truncated_and_existing_cookie_extensions :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	layout_test_hello(conn, false)
	// Duplicate an entire existing SNI extension at a different offset.
	first_size := 4 + int(hello_u16(conn.client_hello[:], 49))
	layout_test_append_extension(conn, conn.client_hello[47:47 + first_size])
	layout_test_outputs_seed(conn)
	layout_test_reject_preserves(t, conn, nil, []byte{1}, .Invalid_Retry_Client_Hello)
	layout_test_hello(conn, false)
	layout_test_append_extension(conn, []byte{0})
	layout_test_outputs_seed(conn)
	layout_test_reject_preserves(t, conn, nil, []byte{1}, .Invalid_Retry_Client_Hello)
	layout_test_hello(conn, false)
	layout_test_append_extension(conn, []byte{0, 44, 0, 3, 0, 1, 7})
	layout, valid := client_hello_layout_decode(conn.client_hello[:conn.client_hello_size])
	testing.expect(t, valid && layout.has_cookie)
	layout_test_outputs_seed(conn)
	layout_test_reject_preserves(t, conn, nil, []byte{1}, .Invalid_Retry_Client_Hello)
}

@(test)
client_hello_retry_cookie_limits_and_repeated_retry_preserve_outputs :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	layout_test_hello(conn, false)
	layout_test_outputs_seed(conn)
	layout_test_reject_preserves(t, conn, nil, nil, .Invalid_Retry_Cookie)
	large_cookie: [MAX_RETRY_COOKIE_SIZE + 1]byte
	layout_test_reject_preserves(t, conn, nil, large_cookie[:], .Invalid_Retry_Cookie)
	large_retry: [MAX_HELLO_RETRY_REQUEST_SIZE + 1]byte
	layout_test_reject_preserves(t, conn, large_retry[:], []byte{1}, .Retry_Cookie_Oversized)
	conn.retry_transcript_size = 1
	layout_test_reject_preserves(t, conn, nil, []byte{1}, .Repeated_Hello_Retry)
	conn.retry_transcript_size = 0
	testing.expect_value(t, client_hello_retry_prepare(conn, nil, large_cookie[:MAX_RETRY_COOKIE_SIZE]), nil)
	testing.expect_value(t, conn.retry_client_hello_size, conn.client_hello_size + 6 + MAX_RETRY_COOKIE_SIZE)
}

@(test)
client_hello_retry_rejects_input_output_aliases_and_accepts_read_only_aliases :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	for destination in 0 ..< 2 {
		for offset in ([2]int{0, 3}) {
			layout_test_hello(conn, false)
			layout_test_outputs_seed(conn)
			output := conn.retry_client_hello[:]
			if destination == 1 do output = conn.retry_transcript[:]
			layout_test_reject_preserves(t, conn, nil, output[offset:offset + 2], .Invalid_Retry_Client_Hello)
			layout_test_reject_preserves(t, conn, output[offset:offset + 2], []byte{1}, .Invalid_Retry_Client_Hello)
		}
	}
	// Existing normal alias: cookie is a sub-slice of validated HRR input.
	layout_test_prepare(t, true)
	// Both immutable inputs may borrow CH1; neither destination overlaps it.
	layout_test_hello(conn, false)
	first := conn.client_hello
	testing.expect_value(t, client_hello_retry_prepare(conn, conn.client_hello[:8], conn.client_hello[8:10]), nil)
	testing.expect_value(t, conn.client_hello, first)
}

// A cookie-only HelloRetryRequest naming suite and echoing session_id, as
// hello_retry_request_decode accepts it.
schedule_suite_retry :: proc(dst: []u8, suite: Cipher_Suite, cookie: []u8, session_id: []u8) -> []u8 {
	at := 4
	hello_put_u16(dst, &at, u16(LEGACY_TLS_1_2))
	random := HELLO_RETRY_REQUEST_RANDOM
	at += copy(dst[at:], random[:])
	dst[at] = u8(len(session_id))
	at += 1
	at += copy(dst[at:], session_id)
	hello_put_u16(dst, &at, u16(suite))
	dst[at] = 0
	at += 1
	hello_put_u16(dst, &at, u16(6 + 6 + len(cookie)))
	hello_put_extension(dst, &at, .Supported_Versions, 2)
	hello_put_u16(dst, &at, VERSION_TLS_1_3)
	hello_put_u16(dst, &at, RETRY_COOKIE_EXTENSION)
	hello_put_u16(dst, &at, u16(2 + len(cookie)))
	hello_put_u16(dst, &at, u16(len(cookie)))
	at += copy(dst[at:], cookie)

	dst[0] = u8(Handshake_Type.Server_Hello)
	server_flight_put24(dst[1:4], at - 4)
	return dst[:at]
}

@(test)
schedule_retry_binds_the_transcript_to_the_retry_suite :: proc(t: ^testing.T) {
	cookie := [?]u8{9, 8, 7}
	suites := [?]Cipher_Suite{.TLS_AES_256_GCM_SHA384}
	groups := [?]Named_Group{.X25519}

	conn := new(Conn)
	defer free(conn)
	defer handshake_keys_clear(conn)
	conn.phase = .Handshake_Pending
	conn.config = {server_name = "example.com", offer = .Upstream, _cipher_suites = suites[:], _groups = groups[:]}
	testing.expect_value(t, engine_client_hello_prepare(conn), nil)
	conn.phase = .Awaiting_Server_Hello

	// A retry for a suite outside the offer is refused before any state moves.
	storage: [128]u8
	session_id := handshake_session_id(conn)
	testing.expect_value(t, len(session_id), LEGACY_SESSION_ID_SIZE)
	unoffered := schedule_suite_retry(storage[:], .TLS_AES_128_GCM_SHA256, cookie[:], session_id)
	_, unoffered_error := hello_retry_request_decode(unoffered, config_cipher_suites(&conn.config), session_id)
	testing.expect_value(t, unoffered_error, .Unoffered_Cipher)

	// The retry has to echo the legacy session id of the ClientHello.
	other: [LEGACY_SESSION_ID_SIZE]u8
	copy(other[:], session_id)
	other[0] ~= 1
	unechoed := schedule_suite_retry(storage[:], .TLS_AES_256_GCM_SHA384, cookie[:], other[:])
	_, unechoed_error := hello_retry_request_decode(unechoed, config_cipher_suites(&conn.config), session_id)
	testing.expect_value(t, unechoed_error, .Session_ID_Mismatch)

	retry := schedule_suite_retry(storage[:], .TLS_AES_256_GCM_SHA384, cookie[:], session_id)
	testing.expect_value(t, server_hello_retry_accept(conn, retry), nil)
	testing.expect_value(t, conn.phase, Conn_Phase.Hello_Retry_Received)
	testing.expect_value(t, conn.retry_message_hash_size, 4 + 48)
	testing.expect_value(t, conn.retry_transcript_size, 4 + 48 + len(retry))
	testing.expect_value(t, conn.retry_client_hello_size, conn.client_hello_size + 6 + len(cookie))

	first: Handshake_Transcript
	transcript_init(&first, .SHA384)
	transcript_update(&first, conn.client_hello[:conn.client_hello_size])
	digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
	digest := transcript_hash(&first, digest_storage[:])
	testing.expect_value(t, conn.retry_transcript[0], u8(Handshake_Type.Message_Hash))
	testing.expect_value(t, string(conn.retry_transcript[4:52]), string(digest))
	testing.expect_value(t, string(conn.retry_transcript[52:conn.retry_transcript_size]), string(retry))
	testing.expect_value(t, client_hello_retry_hash(conn.retry_transcript[52:conn.retry_transcript_size]), hash.Algorithm.SHA384)
}

// The extension types of a ClientHello message, in order, and the size of
// its legacy session id.
socket_test_hello_shape :: proc(hello: []u8, types: ^[dynamic]u16) -> (session_size: int) {
	at := 4 + 2 + 32
	session_size = int(hello[at])
	at += 1 + session_size
	at += 2 + int(hello_u16(hello, at))
	at += 1 + int(hello[at])
	at += 2
	for at < len(hello) {
		append(types, hello_u16(hello, at))
		at += 4 + int(hello_u16(hello, at + 2))
	}
	return
}

@(test)
socket_offers_upstreams_client_hello :: proc(t: ^testing.T) {
	// More protocols than the engine's own limit, and a name it would refuse.
	protocols: [20]string
	for &protocol in protocols {
		protocol = "h2"
	}

	conn := new(Conn)
	defer free(conn)
	defer handshake_keys_clear(conn)
	conn.phase = .Handshake_Pending
	conn.upstream_client = true
	conn.config = {server_name = "under_score.example", offer = .Upstream, next_protos = protocols[:]}
	testing.expect_value(t, engine_client_hello_prepare(conn), nil)

	types: [dynamic]u16
	defer delete(types)
	hello := conn.client_hello[:conn.client_hello_size]
	testing.expect_value(t, socket_test_hello_shape(hello, &types), LEGACY_SESSION_ID_SIZE)
	testing.expect_value(t, len(handshake_session_id(conn)), LEGACY_SESSION_ID_SIZE)

	// supported_versions, server_name, signature_algorithms, supported_groups,
	// key_share, ALPN, renegotiation_info, ec_point_formats.
	expected := [?]u16{43, 0, 13, 10, 51, 16, 65281, 11}
	testing.expect_value(t, len(types), len(expected))
	for type, i in expected {
		if i < len(types) {
			testing.expect_value(t, types[i], type)
		}
	}
	testing.expect(t, strings.contains(string(hello), "under_score.example"))

	// The engine's own offer, behind every dial, is in middlebox
	// compatibility mode too (RFC 8446 appendix D.4, as Go's client): a
	// random session id and one compatibility ChangeCipherSpec.
	compatible := new(Conn)
	defer free(compatible)
	defer handshake_keys_clear(compatible)
	compatible.phase = .Handshake_Pending
	compatible.config = {server_name = "example.com"}
	testing.expect_value(t, engine_client_hello_prepare(compatible), nil)
	clear(&types)
	testing.expect_value(t, socket_test_hello_shape(compatible.client_hello[:compatible.client_hello_size], &types), LEGACY_SESSION_ID_SIZE)
	testing.expect(t, !bytes.equal(handshake_session_id(compatible), handshake_session_id(conn)))
	storage: [8]u8
	testing.expect_value(t, handshake_ccs_encode(compatible, storage[:]), len(CHANGE_CIPHER_SPEC_RECORD))
	testing.expect_value(t, handshake_ccs_encode(compatible, storage[:]), 0)
	testing.expect_value(t, handshake_ccs_encode(conn, storage[:]), len(CHANGE_CIPHER_SPEC_RECORD))
}

Recording_Transport :: struct {
	written: [4096]u8,
	size:    int,
	writes:  int,
}

recording_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	s := cast(^Recording_Transport)data
	if len(src) > len(s.written) - s.size {
		return 0, net.Connection_Error.Peer_Closed
	}
	s.size += copy(s.written[s.size:], src)
	s.writes += 1
	return len(src), nil
}

recording_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {return 0, net.Connection_Error.Peer_Closed}

recording_close :: proc(data: rawptr) -> net.Network_Error {return {}}

recording_deadline :: proc(data: rawptr, deadline: time.Time) -> net.Network_Error {return {}}

// The early traffic key of psk over client_hello, derived here from RFC 8446
// section 7.1 and not through the client's code.
end_of_early_data_test_protection :: proc(state: ^Record_Protection, psk: [32]u8, client_hello: []u8) {
	salt, ikm := [32]u8{}, psk
	early: [32]u8
	hkdf.extract(.SHA256, salt[:], ikm[:], early[:])
	hello_hash: [sha2.DIGEST_SIZE_256]u8
	h: sha2.Context_256
	sha2.init_256(&h)
	sha2.update(&h, client_hello)
	sha2.final(&h, hello_hash[:])
	traffic, key: [32]u8
	iv: [12]u8
	assert(engine_hkdf_expand_label(early[:], "c e traffic", hello_hash[:], traffic[:]) == nil)
	assert(engine_hkdf_expand_label(traffic[:], "key", nil, key[:16]) == nil)
	assert(engine_hkdf_expand_label(traffic[:], "iv", nil, iv[:]) == nil)
	key16: [16]u8
	copy(key16[:], key[:16])
	record_protection_init_key(state, key16, iv)
}

// RFC 8446 section 4.5: a server that accepted 0-RTT reads early records until
// EndOfEarlyData, so the client sends it under the early traffic key before
// its Finished, and its Finished covers it.
@(test)
handshake_accepted_early_data_ends_with_end_of_early_data :: proc(t: ^testing.T) {
	policy := Early_Data_Policy {
		allow = resumption_test_allow_get,
	}
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x61
	}
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 3600, []u8{4, 5, 6, 7}, 4096)
	session: Session
	defer session_clear(&session)
	testing.expect(t, session_remember(&session, master, nst, "example.com", time.now()))
	session.verified = true
	session.peer_not_after = resumption_test_not_after()

	for accept in ([]bool{true, false}) {
		record: Recording_Transport
		conn := resumption_test_pending("example.com", nil, &session)
		defer free(conn)
		defer handshake_keys_clear(conn)
		conn.config.early_data = &policy
		conn.transport = {data = &record, read = recording_read, write = recording_write, close = recording_close}
		testing.expect_value(t, engine_client_hello_prepare(conn), nil)
		testing.expect(t, conn.early_offered)
		flight_buf: [80]u8
		flight := resumption_test_arm_flight(conn, flight_buf[:], session.psk[:], accept)
		testing.expect(t, flight != nil)
		testing.expect_value(t, engine_handshake_server_flight_verify(conn, flight), nil)
		testing.expect_value(t, conn.early_accepted, accept)
		through_server_finished := conn.server_finished_transcript

		testing.expect_value(t, handshake_client_finished_send(conn), nil)
		// The compatibility ChangeCipherSpec goes first (RFC 8446 appendix D.4).
		ccs := CHANGE_CIPHER_SPEC_RECORD
		testing.expect(t, bytes.equal(record.written[:len(ccs)], ccs[:]))
		finished_record := RECORD_HEADER_SIZE + FINISHED_MESSAGE_SIZE + 1 + GCM_TAG_SIZE
		end_record := RECORD_HEADER_SIZE + 4 + 1 + GCM_TAG_SIZE
		expected_finished := through_server_finished
		if !accept {
			testing.expect_value(t, record.writes, 2)
			testing.expect_value(t, record.size, len(ccs) + finished_record)
		} else {
			testing.expect_value(t, record.writes, 3)
			testing.expect_value(t, record.size, len(ccs) + end_record + finished_record)
			early: Record_Protection
			defer record_protection_clear(&early)
			end_of_early_data_test_protection(&early, session.psk, conn.client_hello[:conn.client_hello_size])
			plain: [64]u8
			kind, body, open_error := engine_record_open(&early, plain[:], record.written[len(ccs):][:end_record])
			testing.expect_value(t, open_error, nil)
			testing.expect_value(t, kind, TLS_Content_Type.Handshake)
			testing.expect(t, bytes.equal(body, []u8{5, 0, 0, 0}))
			transcript_update(&expected_finished, []u8{5, 0, 0, 0})
		}

		// The Finished the client sent is the one over the transcript with
		// EndOfEarlyData, when it was owed.
		verify: [4 + 32]u8
		finished_header_encode(verify[:], 32)
		derive_connection_finished(&conn.secrets, &expected_finished, verify[4:], true)
		transcript_update(&expected_finished, verify[:])
		expected_hash := transcript_snapshot(&expected_finished)
		testing.expect(t, conn.have_client_finished_hash)
		testing.expect(t, bytes.equal(conn.client_finished_hash[:32], expected_hash[:]))
	}
}

// A verifying client without a server name would accept any valid chain:
// path validation checks no name for an empty one. The Socket takes its host
// name as given, so the engine refuses it before the ClientHello, as Go
// refuses a Config with neither ServerName nor InsecureSkipVerify.
@(test)
handshake_without_server_name_requires_insecure_skip_verify :: proc(t: ^testing.T) {
	for skip in ([]bool{false, true}) {
		record: Recording_Transport
		conn := new(Conn)
		defer free(conn)
		conn.phase = .Handshake_Pending
		conn.upstream_client = true
		conn.config = {offer = .Upstream, insecure_skip_verify = skip, no_system_roots = true}
		conn.transport = {
			data               = &record,
			read               = recording_read,
			write              = recording_write,
			close              = recording_close,
			set_read_deadline  = recording_deadline,
			set_write_deadline = recording_deadline,
		}
		err := engine_handshake(conn)
		testing.expect_value(t, conn.phase, Conn_Phase.Failed)
		if skip {
			// The handshake went on and failed on the closed transport.
			testing.expectf(t, record.writes > 0, "%v", err)
			testing.expect(t, err != Error(General_Error.Invalid_SNI_Hostname))
		} else {
			testing.expect_value(t, err, Error(General_Error.Invalid_SNI_Hostname))
			testing.expect_value(t, record.writes, 0)
			testing.expect_value(t, socket_handshake_error(err), Error(General_Error.Invalid_SNI_Hostname))
		}
	}
}

// A CertificateRequest may list more signature schemes than the client keeps
// (RFC 8446 section 4.2.3 allows 2^15-1): the client keeps the ones it signs
// with first, in the server's order, instead of refusing the request.
@(test)
certificate_request_with_many_schemes_keeps_the_supported_ones :: proc(t: ^testing.T) {
	supported := [?]u16{0x0403, 0x0804, 0x0807}
	message: [dynamic]u8
	defer delete(message)
	count := 40
	list_size := 2 * count
	body := 1 + 2 + 4 + 2 + list_size
	append(&message, 13, 0, u8(body >> 8), u8(body), 0, u8((body - 3) >> 8), u8(body - 3))
	append(&message, 0, 13, u8((list_size + 2) >> 8), u8(list_size + 2), u8(list_size >> 8), u8(list_size))
	for i in 0 ..< count {
		scheme := u16(0xfe00) + u16(i)
		if i % 13 == 12 {
			scheme = supported[i / 13]
		}
		append(&message, u8(scheme >> 8), u8(scheme))
	}
	conn: Conn
	testing.expect_value(t, client_auth_request_decode(&conn, message[:]), nil)
	testing.expect(t, conn.client_auth_requested)
	testing.expect_value(t, conn.client_auth_scheme_count, 32)
	for scheme, i in supported {
		testing.expect_value(t, conn.client_auth_schemes[i], scheme)
	}
	testing.expect_value(t, conn.client_auth_schemes[3], u16(0xfe00))
}

// A peer whose bytes come from one buffer, for the blocking handshake reads.
Bytes_Test_Transport :: struct {
	input: []u8,
	at:    int,
}

bytes_test_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	s := cast(^Bytes_Test_Transport)data
	if s.at == len(s.input) {
		return 0, net.Connection_Error.Peer_Closed
	}
	n := copy(dst, s.input[s.at:])
	s.at += n
	return n, nil
}

bytes_test_conn :: proc(conn: ^Conn, state: ^Bytes_Test_Transport) {
	conn.transport = {
		data               = state,
		read               = bytes_test_read,
		write              = early_alert_write,
		close              = early_alert_close,
		set_read_deadline  = early_alert_deadline,
		set_write_deadline = early_alert_deadline,
	}
}

// RFC 8446 §5.1: a message that precedes a key change ends its record. A
// ServerHello followed by the first bytes of EncryptedExtensions in the same
// plaintext record fails before any handshake key exists.
@(test)
server_hello_sharing_its_record_with_encrypted_extensions_is_unaligned :: proc(t: ^testing.T) {
	storage: [128]u8
	hello := sh_test_server_hello(storage[:])
	wire: [dynamic]u8
	defer delete(wire)
	header := record_header_encode({content_type = .Handshake, legacy_version = LEGACY_TLS_1_2, length = u16(len(hello) + 4)})
	append(&wire, ..header[:])
	append(&wire, ..hello)
	append(&wire, 8, 0, 0, 2) // EncryptedExtensions header.
	state := Bytes_Test_Transport {
		input = wire[:],
	}
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Awaiting_Server_Hello
	conn.config = {server_name = "fixture.invalid"}
	bytes_test_conn(conn, &state)
	testing.expect_value(t, server_hello_read(conn), Error(.Server_Hello_Unaligned))
	testing.expect_value(t, conn.phase, Conn_Phase.Failed)
	testing.expect(t, !conn.handshake_receive.initialized)
	testing.expect(t, !conn.handshake_send.initialized)
}

// Finished precedes the application keys: one byte after it in the same
// record ends the handshake, and the server Finished is never taken.
@(test)
server_finished_followed_by_a_byte_is_a_record_boundary_violation :: proc(t: ^testing.T) {
	for extra in ([]int{0, 1}) {
		conn := new(Conn)
		defer free(conn)
		conn.phase = .Handshake_Keys_Ready
		record_protection_init(&conn.handshake_receive, [16]u8{}, [12]u8{})
		peer: Record_Protection
		record_protection_init(&peer, [16]u8{}, [12]u8{})
		body: [4 + 32 + 1]u8
		body[0], body[3] = u8(Handshake_Type.Finished), 32
		wire: [RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE]u8
		size, seal_error := engine_record_seal(&peer, wire[:], .Handshake, body[:36 + extra])
		testing.expect_value(t, seal_error, nil)
		header, _ := record_header_decode([5]u8{wire[0], wire[1], wire[2], wire[3], wire[4]})
		plain: [MAX_CIPHERTEXT_SIZE]u8
		content, err := handshake_record_decrypt(conn, plain[:], wire[:size], header)
		if extra == 0 {
			testing.expect_value(t, err, nil)
			testing.expect_value(t, len(content), 36)
			testing.expect_value(t, conn.phase, Conn_Phase.Server_Finished_Received)
		} else {
			testing.expect_value(t, err, Error(.Record_Boundary_Violation))
			testing.expect_value(t, conn.phase, Conn_Phase.Failed)
			testing.expect(t, !conn.handshake_receive.initialized)
			testing.expect(t, !conn.application.receive.initialized)
		}
	}
}

// Sessions hold SHA-256 PSKs: a ServerHello that selects the PSK with a
// SHA-384 suite fails before the key schedule starts; the same answer
// without the PSK gets past that check.
@(test)
server_hello_selecting_a_psk_under_another_hash_is_unoffered :: proc(t: ^testing.T) {
	for psk_index in ([]int{0, -1}) {
		storage: [128]u8
		hello := sh_test_server_hello(storage[:], suite = 0x1302, psk_index = psk_index)
		conn := new(Conn)
		defer free(conn)
		conn.phase = .Awaiting_Server_Hello
		// The Upstream offer carries TLS_AES_256_GCM_SHA384.
		conn.config = {server_name = "fixture.invalid", offer = .Upstream}
		conn.psk_offered = true
		err := server_hello_accept(conn, hello)
		if psk_index == 0 {
			testing.expect_value(t, err, Error(.Unoffered_Cipher))
			testing.expect_value(t, conn.phase, Conn_Phase.Failed)
			testing.expect(t, !conn.handshake_receive.initialized)
		} else {
			testing.expectf(t, err != Error(.Unoffered_Cipher), "no PSK: got %v", err)
		}
	}
}

// A HelloRetryRequest for TLS_AES_128_GCM_SHA256 with the given extensions.
hrr_test_message :: proc(dst: []u8, extensions: []u8) -> []u8 {
	at := 4
	hello_put_u16(dst, &at, 0x0303)
	for value, i in HELLO_RETRY_REQUEST_RANDOM {dst[at + i] = value}; at += 32
	dst[at] = 0; at += 1
	hello_put_u16(dst, &at, 0x1301)
	dst[at] = 0; at += 1
	hello_put_u16(dst, &at, u16(len(extensions)))
	at += copy(dst[at:], extensions)
	dst[0] = 2
	retry_put_u24(dst, 1, at - 4)
	return dst[:at]
}

// RFC 8446 §4.1.4: a HelloRetryRequest carries supported_versions with
// TLS 1.3, must change the ClientHello, and carries nothing the client did
// not offer. This hello (the QUIC profile) shares X25519 and lists P-256 and
// P-384 beside it, so a key_share request may name only those two; with no
// key_share a cookie is the only change, so it is required. A refused case
// writes no second ClientHello.
@(test)
client_hello_retry_request_extension_matrix :: proc(t: ^testing.T) {
	cases := []struct {
		name:       string,
		extensions: []u8,
		want:       Error,
	} {
		{"cookie", {0, 43, 0, 2, 3, 4, 0, 44, 0, 3, 0, 1, 7}, nil},
		{"key_share for X25519, already shared", {0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 29}, .Invalid_Retry_Group},
		{"key_share for P-256, listed", {0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 23}, nil},
		{"key_share for X448, not listed", {0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 30}, .Invalid_Retry_Group},
		{"no cookie and no key_share", {0, 43, 0, 2, 3, 4}, .Missing_Retry_Cookie},
		{"no supported_versions", {0, 44, 0, 3, 0, 1, 7}, .Missing_Supported_Versions},
		{"TLS 1.2 in supported_versions", {0, 43, 0, 2, 3, 3, 0, 44, 0, 3, 0, 1, 7}, .Unsupported_TLS_Version},
		{"unknown extension", {0, 43, 0, 2, 3, 4, 0, 44, 0, 3, 0, 1, 7, 0xfa, 0xfa, 0, 0}, .Unsolicited_Extension},
		{"server_name", {0, 43, 0, 2, 3, 4, 0, 44, 0, 3, 0, 1, 7, 0, 0, 0, 0}, .Unsolicited_Extension},
		{"supported_versions twice", {0, 43, 0, 2, 3, 4, 0, 43, 0, 2, 3, 4, 0, 44, 0, 3, 0, 1, 7}, .Repeated_Extension},
		{"cookie twice", {0, 43, 0, 2, 3, 4, 0, 44, 0, 3, 0, 1, 7, 0, 44, 0, 3, 0, 1, 7}, .Repeated_Extension},
	}
	for c in cases {
		storage: [MAX_HELLO_RETRY_REQUEST_SIZE]u8
		retry := hrr_test_message(storage[:], c.extensions)
		conn := new(Conn)
		defer free(conn)
		layout_test_hello(conn, false)
		conn.phase = .Awaiting_Server_Hello
		listed: [MAX_RETRY_GROUPS]Named_Group
		groups := client_hello_retry_groups(conn.client_hello[:conn.client_hello_size], listed[:])
		_, decoded := hello_retry_request_decode(retry, COMPATIBLE_CIPHER_SUITES, nil, groups)
		testing.expectf(t, decoded == c.want, "%s: decode got %v, want %v", c.name, decoded, c.want)

		accepted := server_hello_retry_accept(conn, retry)
		testing.expectf(t, accepted == c.want, "%s: accept got %v, want %v", c.name, accepted, c.want)
		if c.want == nil {
			testing.expect_value(t, conn.phase, Conn_Phase.Hello_Retry_Received)
			testing.expect(t, conn.retry_client_hello_size > 0)
		} else {
			testing.expect_value(t, conn.phase, Conn_Phase.Failed)
			testing.expectf(t, conn.retry_client_hello_size == 0, "%s: a second ClientHello was prepared", c.name)
		}
	}
}

// RFC 8446 §4.2: EncryptedExtensions answers only what the ClientHello
// offered. An empty server_name ack is allowed only after an SNI went out
// (none goes out for an IP literal or an empty name), key_share belongs in
// the ServerHello, and early_data only answers an early_data offer.
@(test)
encrypted_extensions_rejects_unsolicited_answers :: proc(t: ^testing.T) {
	cases := []struct {
		name:        string,
		server_name: string,
		allow_early: bool,
		extensions:  []u8,
		want:        Error,
	} {
		{"server_name ack after SNI", "example.com", false, {0, 0, 0, 0}, nil},
		{"server_name ack after a trailing-dot SNI", "example.com.", false, {0, 0, 0, 0}, nil},
		{"server_name ack, IPv4 literal", "127.0.0.1", false, {0, 0, 0, 0}, .Malformed_Message},
		{"server_name ack, IPv6 literal", "::1", false, {0, 0, 0, 0}, .Malformed_Message},
		{"server_name ack, no name", "", false, {0, 0, 0, 0}, .Malformed_Message},
		{"key_share", "example.com", false, {0, 51, 0, 2, 0, 29}, .Unexpected_Extension},
		{"early_data not offered", "example.com", false, {0, 42, 0, 0}, .Early_Data_Disabled},
		{"early_data offered", "example.com", true, {0, 42, 0, 0}, nil},
	}
	for c in cases {
		message: [64]u8
		message[0] = u8(Handshake_Type.Encrypted_Extensions)
		retry_put_u24(message[:], 1, 2 + len(c.extensions))
		retry_put_u16(message[:], 4, u16(len(c.extensions)))
		copy(message[6:], c.extensions)
		_, _, got := encrypted_extensions_decode(message[:6 + len(c.extensions)], c.server_name, nil, c.allow_early)
		testing.expectf(t, got == c.want, "%s: got %v, want %v", c.name, got, c.want)
	}
}

ccs_test_record :: proc(wire: ^[dynamic]u8, kind: TLS_Content_Type, body: []u8, length := -1) {
	size := len(body) if length < 0 else length
	header := record_header_encode({content_type = kind, legacy_version = LEGACY_TLS_1_2, length = u16(size)})
	append(wire, ..header[:])
	append(wire, ..body)
}

// RFC 8446 section 5: before the ServerHello and inside the server's flight a
// change_cipher_spec of the one byte 1 is dropped, up to
// MAX_IGNORED_CHANGE_CIPHER_SPECS of them; any other change_cipher_spec, one
// inside a fragmented message, a plaintext alert or handshake record inside
// the flight and a record over its limit end the handshake, and the flight's
// failures leave no key installed.
@(test)
client_handshake_change_cipher_spec_and_plaintext_record_matrix :: proc(t: ^testing.T) {
	storage: [128]u8
	hello := sh_test_server_hello(storage[:])
	oversized := make([]u8, MAX_PLAINTEXT_SIZE + 1)
	defer delete(oversized)
	ccs := []u8{1}

	// Before the ServerHello.
	{
		Row :: struct {
			name:  string,
			build: proc(wire: ^[dynamic]u8, hello, oversized: []u8),
			error: Error,
		}
		rows := [?]Row {
			{"16 change_cipher_spec, then the ServerHello", proc(wire: ^[dynamic]u8, hello, _: []u8) {
					for _ in 0 ..< MAX_IGNORED_CHANGE_CIPHER_SPECS {ccs_test_record(wire, .Change_Cipher_Spec, []u8{1})}
					ccs_test_record(wire, .Handshake, hello)
				}, nil},
			{"a 17th change_cipher_spec", proc(wire: ^[dynamic]u8, hello, _: []u8) {
					for _ in 0 ..= MAX_IGNORED_CHANGE_CIPHER_SPECS {ccs_test_record(wire, .Change_Cipher_Spec, []u8{1})}
					ccs_test_record(wire, .Handshake, hello)
				}, Record_Error.Too_Many_Change_Cipher_Specs},
			{"change_cipher_spec of 2", proc(wire: ^[dynamic]u8, hello, _: []u8) {
					ccs_test_record(wire, .Change_Cipher_Spec, []u8{2})
					ccs_test_record(wire, .Handshake, hello)
				}, Hello_Error.Invalid_Compatibility_Record},
			{"change_cipher_spec inside the ServerHello", proc(wire: ^[dynamic]u8, hello, _: []u8) {
					ccs_test_record(wire, .Handshake, hello[:10])
					ccs_test_record(wire, .Change_Cipher_Spec, []u8{1})
					ccs_test_record(wire, .Handshake, hello[10:])
				}, Record_Error.Interleaved_Record},
			{"plaintext record over 2^14", proc(wire: ^[dynamic]u8, _, oversized: []u8) {
					ccs_test_record(wire, .Handshake, oversized)
				}, Record_Error.Record_Oversized},
			{"the server's alert", proc(wire: ^[dynamic]u8, _, _: []u8) {
					ccs_test_record(wire, .Alert, []u8{2, 40})
				}, Protocol_Error.Handshake_Failure},
		}
		for row in rows {
			wire: [dynamic]u8
			defer delete(wire)
			row.build(&wire, hello, oversized)
			state := Bytes_Test_Transport {
				input = wire[:],
			}
			conn := new(Conn)
			defer free(conn)
			conn.phase = .Awaiting_Server_Hello
			bytes_test_conn(conn, &state)
			message: [MAX_SERVER_HELLO_SIZE]u8
			n, err := server_hello_message_read(conn, message[:])
			testing.expectf(t, err == row.error, "%s: %v", row.name, err)
			if row.error == nil {
				testing.expectf(t, n == len(hello), "%s: %d bytes", row.name, n)
			}
		}
	}

	// Inside the encrypted flight.
	{
		Row :: struct {
			name:      string,
			kind:      TLS_Content_Type,
			body:      []u8,
			length:    int, // The header's length when not the body's.
			ccs:       int, // Change_cipher_spec records of 1 first.
			fragment:  bool, // A handshake message is partway.
			error:     Error,
		}
		rows := [?]Row {
			{"16 change_cipher_spec, then a record", .Application_Data, nil, -1, MAX_IGNORED_CHANGE_CIPHER_SPECS, false, nil},
			{"a 17th change_cipher_spec", .Application_Data, nil, -1, MAX_IGNORED_CHANGE_CIPHER_SPECS + 1, false, Record_Error.Too_Many_Change_Cipher_Specs},
			{"change_cipher_spec of 2", .Change_Cipher_Spec, []u8{2}, -1, 0, false, Record_Error.Invalid_Change_Cipher_Spec},
			{"change_cipher_spec of two bytes", .Change_Cipher_Spec, []u8{1, 1}, -1, 0, false, Record_Error.Flight_Change_Cipher_Spec_Length},
			{"change_cipher_spec inside a message", .Change_Cipher_Spec, []u8{1}, -1, 0, true, Record_Error.Interleaved_Record},
			{"plaintext alert", .Alert, []u8{2, 40}, -1, 0, false, Record_Error.Unprotected_Alert},
			{"plaintext handshake", .Handshake, []u8{8, 0, 0, 0}, -1, 0, false, Record_Error.Unexpected_Content_Type},
			{"protected record over 2^14 + 256", .Application_Data, nil, MAX_CIPHERTEXT_SIZE + 1, 0, false, Record_Error.Record_Oversized},
		}
		for row in rows {
			peer: Record_Protection
			record_protection_init(&peer, [16]u8{}, [12]u8{})
			wire: [dynamic]u8
			defer delete(wire)
			for _ in 0 ..< row.ccs {ccs_test_record(&wire, .Change_Cipher_Spec, ccs)}
			if row.kind == .Application_Data && row.length < 0 {
				sealed: [RECORD_HEADER_SIZE + 64]u8
				n, e := engine_record_seal(&peer, sealed[:], .Handshake, []u8{8, 0, 0, 2, 0, 0})
				assert(e == nil)
				append(&wire, ..sealed[:n])
			} else {
				ccs_test_record(&wire, row.kind, row.body, row.length)
			}
			state := Bytes_Test_Transport {
				input = wire[:],
			}
			conn := new(Conn)
			defer free(conn)
			conn.phase = .Handshake_Keys_Ready
			record_protection_init(&conn.handshake_receive, [16]u8{}, [12]u8{})
			if row.fragment {
				conn.server_handshake_remaining = 5
			}
			bytes_test_conn(conn, &state)
			plain: [MAX_CIPHERTEXT_SIZE]u8
			body, err := handshake_record_read(conn, plain[:])
			testing.expectf(t, err == row.error, "%s: %v", row.name, err)
			if row.error == nil {
				testing.expectf(t, string(body) == "\x08\x00\x00\x02\x00\x00", "%s: % x", row.name, body)
			} else {
				testing.expectf(t, conn.phase == .Failed, "%s: %v", row.name, conn.phase)
				testing.expectf(t, !conn.handshake_receive.initialized, "%s: the key stays", row.name)
			}
		}
	}
}

// The bound counts the whole handshake, not each record read: sixteen
// change_cipher_spec records before one record of the flight and one more
// before the next are seventeen, as the Async_Conn counts them.
@(test)
ignored_change_cipher_specs_are_counted_across_records :: proc(t: ^testing.T) {
	peer: Record_Protection
	record_protection_init(&peer, [16]u8{}, [12]u8{})
	ccs := []u8{1}
	wire: [dynamic]u8
	defer delete(wire)
	for _ in 0 ..< MAX_IGNORED_CHANGE_CIPHER_SPECS {ccs_test_record(&wire, .Change_Cipher_Spec, ccs)}
	for _ in 0 ..< 2 {
		sealed: [RECORD_HEADER_SIZE + 64]u8
		n, e := engine_record_seal(&peer, sealed[:], .Handshake, []u8{8, 0, 0, 2, 0, 0})
		assert(e == nil)
		append(&wire, ..sealed[:n])
		ccs_test_record(&wire, .Change_Cipher_Spec, ccs)
	}
	state := Bytes_Test_Transport {
		input = wire[:],
	}
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Handshake_Keys_Ready
	record_protection_init(&conn.handshake_receive, [16]u8{}, [12]u8{})
	bytes_test_conn(conn, &state)
	plain: [MAX_CIPHERTEXT_SIZE]u8
	body, first := handshake_record_read(conn, plain[:])
	testing.expect_value(t, first, nil)
	testing.expect_value(t, string(body), "\x08\x00\x00\x02\x00\x00")
	testing.expect_value(t, conn.ignored_ccs, MAX_IGNORED_CHANGE_CIPHER_SPECS)
	_, second := handshake_record_read(conn, plain[:])
	testing.expect_value(t, second, Error(Record_Error.Too_Many_Change_Cipher_Specs))
	testing.expect_value(t, conn.phase, Conn_Phase.Failed)
}

Alert_Test_Transport :: struct {
	input:   []u8,
	at:      int,
	written: [dynamic]u8,
	writes:  int,
}

alert_test_read :: proc(data: rawptr, dst: []u8) -> (int, net.Network_Error) {
	s := cast(^Alert_Test_Transport)data
	if s.at == len(s.input) {
		return 0, net.Connection_Error.Peer_Closed
	}
	n := copy(dst, s.input[s.at:])
	s.at += n
	return n, nil
}

alert_test_write :: proc(data: rawptr, src: []u8) -> (int, net.Network_Error) {
	s := cast(^Alert_Test_Transport)data
	s.writes += 1
	append(&s.written, ..src)
	return len(src), nil
}

// RFC 8446 section 6.2: the client SHOULD tell the server why it gave up.
// The Compatible offer of every dial does, as the Upstream one does: a
// ServerHello that selects a suite the client never offered is answered
// with a plaintext fatal alert after the ClientHello.
@(test)
handshake_compatible_offer_sends_its_fatal_alert :: proc(t: ^testing.T) {
	storage: [128]u8
	hello := sh_test_server_hello(storage[:], 0x1302)
	wire: [dynamic]u8
	defer delete(wire)
	header := record_header_encode({content_type = .Handshake, legacy_version = LEGACY_TLS_1_2, length = u16(len(hello))})
	append(&wire, ..header[:])
	append(&wire, ..hello)
	state := Alert_Test_Transport{input = wire[:]}
	defer delete(state.written)
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Handshake_Pending
	conn.tls13_only = true
	conn.config = {server_name = "fixture.invalid"}
	conn.transport = {
		data               = &state,
		read               = alert_test_read,
		write              = alert_test_write,
		close              = early_alert_close,
		set_read_deadline  = early_alert_deadline,
		set_write_deadline = early_alert_deadline,
	}
	failure := engine_handshake_until(conn, time.Time{})
	testing.expect(t, failure != nil)
	testing.expect_value(t, state.writes, 2)
	description, _, send := socket_handshake_alert(failure)
	testing.expect(t, send)
	alert := [7]u8{21, 3, 3, 0, 2, 2, u8(description)}
	testing.expect(t, len(state.written) > 7 && bytes.equal(state.written[len(state.written) - 7:], alert[:]))
}

// A ServerHello or HelloRetryRequest (random) echoing session_id, with
// TLS_AES_128_GCM_SHA256 and extensions.
compat_test_server_hello :: proc(dst: []u8, random: []u8, session_id: []u8, extensions: []u8) -> []u8 {
	at := 4
	hello_put_u16(dst, &at, 0x0303)
	at += copy(dst[at:], random)
	dst[at] = u8(len(session_id)); at += 1
	at += copy(dst[at:], session_id)
	hello_put_u16(dst, &at, 0x1301)
	dst[at] = 0; at += 1
	hello_put_u16(dst, &at, u16(len(extensions)))
	at += copy(dst[at:], extensions)
	dst[0] = 2
	retry_put_u24(dst, 1, at - 4)
	return dst[:at]
}

// RFC 8446 section 4.1.4: the ServerHello after a HelloRetryRequest names the
// suite of the retry, and a client aborts with illegal_parameter otherwise.
// A suite of the same hash (TLS_CHACHA20_POLY1305_SHA256 after a retry for
// TLS_AES_128_GCM_SHA256) keeps the transcript consistent and is still
// refused; the retry's own suite is accepted.
@(test)
retry_binds_the_server_hello_to_the_suite_of_the_retry :: proc(t: ^testing.T) {
	cookie := [?]u8{9, 8, 7}
	suites := [?]Cipher_Suite{.TLS_AES_128_GCM_SHA256, .TLS_CHACHA20_POLY1305_SHA256}
	groups := [?]Named_Group{.X25519}
	for suite in ([]Cipher_Suite{.TLS_CHACHA20_POLY1305_SHA256, .TLS_AES_128_GCM_SHA256}) {
		conn := new(Conn)
		defer free(conn)
		defer handshake_keys_clear(conn)
		conn.phase = .Handshake_Pending
		conn.config = {server_name = "example.com", offer = .Upstream, _cipher_suites = suites[:], _groups = groups[:]}
		testing.expect_value(t, engine_client_hello_prepare(conn), nil)
		conn.phase = .Awaiting_Server_Hello
		session_id := handshake_session_id(conn)
		storage: [MAX_HELLO_RETRY_REQUEST_SIZE]u8
		retry := schedule_suite_retry(storage[:], .TLS_AES_128_GCM_SHA256, cookie[:], session_id)
		testing.expect_value(t, server_hello_retry_accept(conn, retry), nil)
		testing.expect_value(t, conn.phase, Conn_Phase.Hello_Retry_Received)

		server_key: ecdh.Private_Key
		defer ecdh.private_key_clear(&server_key)
		testing.expect(t, ecdh.private_key_generate(&server_key, .X25519))
		point: [32]u8
		ecdh.private_key_public_bytes(&server_key, point[:])
		extensions: [dynamic]u8
		defer delete(extensions)
		append(&extensions, 0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32)
		append(&extensions, ..point[:])
		random: [32]u8
		for i in 0 ..< 32 {random[i] = u8(i + 1)}
		hello_storage: [256]u8
		hello := retry_suite_test_server_hello(hello_storage[:], random[:], session_id, suite, extensions[:])
		conn.phase = .Awaiting_Server_Hello
		accepted := server_hello_accept(conn, hello)
		if suite == .TLS_AES_128_GCM_SHA256 {
			testing.expect_value(t, accepted, nil)
			testing.expect_value(t, conn.server_parameters.cipher_suite, suite)
		} else {
			testing.expect_value(t, accepted, Error(.Unoffered_Cipher))
			testing.expect_value(t, conn.phase, Conn_Phase.Failed)
		}
	}
}

// A HelloRetryRequest with every field at its largest, a 32-byte session id,
// a key_share and a MAX_RETRY_COOKIE_SIZE cookie, is the size the constant
// names, decodes, is read whole by the ServerHello reader and is accepted as
// a retry: the bound counts the cookie extension's six framing bytes, not
// only the cookie, so a cookie within the documented limit is never refused
// as Retry_Cookie_Oversized.
@(test)
largest_hello_retry_request_is_accepted :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	defer handshake_keys_clear(conn)
	conn.phase = .Handshake_Pending
	conn.tls13_only = true
	conn.config = {server_name = "example.com"}
	testing.expect_value(t, engine_client_hello_prepare(conn), nil)
	conn.phase = .Awaiting_Server_Hello
	session_id := handshake_session_id(conn)
	testing.expect_value(t, len(session_id), LEGACY_SESSION_ID_SIZE)

	cookie: [MAX_RETRY_COOKIE_SIZE]u8
	for i in 0 ..< len(cookie) {cookie[i] = u8(i)}
	cookie_size := len(cookie)
	extensions: [dynamic]u8
	defer delete(extensions)
	append(&extensions, 0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 23)
	append(&extensions, 0, 44, u8((2 + cookie_size) >> 8), u8(2 + cookie_size), u8(cookie_size >> 8), u8(cookie_size))
	append(&extensions, ..cookie[:])
	storage: [2048]u8
	retry := compat_test_server_hello(storage[:], HELLO_RETRY_REQUEST_RANDOM[:], session_id, extensions[:])
	testing.expect_value(t, len(retry), MAX_HELLO_RETRY_REQUEST_SIZE)
	testing.expect_value(t, len(retry), 44 + LEGACY_SESSION_ID_SIZE + 6 + 6 + 6 + MAX_RETRY_COOKIE_SIZE)

	parsed, decode := hello_retry_request_decode(retry, COMPATIBLE_CIPHER_SUITES, session_id, {.Secp256r1})
	testing.expect_value(t, decode, nil)
	testing.expect_value(t, len(parsed), MAX_RETRY_COOKIE_SIZE)

	wire: [dynamic]u8
	defer delete(wire)
	ccs_test_record(&wire, .Handshake, retry)
	state := Bytes_Test_Transport {
		input = wire[:],
	}
	reader := new(Conn)
	defer free(reader)
	reader.phase = .Awaiting_Server_Hello
	bytes_test_conn(reader, &state)
	message: [MAX_SERVER_HELLO_MESSAGE_SIZE]u8
	n, err := server_hello_message_read(reader, message[:])
	testing.expect_value(t, err, nil)
	testing.expect_value(t, n, len(retry))

	testing.expect_value(t, server_hello_retry_accept(conn, retry), nil)
	testing.expect_value(t, conn.phase, Conn_Phase.Hello_Retry_Received)
	testing.expect_value(t, conn.retry_group, Named_Group.Secp256r1)
	testing.expect_value(t, conn.retry_transcript_size, 4 + 32 + len(retry))
}

// compat_test_server_hello with the suite given.
retry_suite_test_server_hello :: proc(dst: []u8, random: []u8, session_id: []u8, suite: Cipher_Suite, extensions: []u8) -> []u8 {
	hello := compat_test_server_hello(dst, random, session_id, extensions)
	at := 39 + len(session_id)
	hello_put_u16(hello, &at, u16(suite))
	return hello
}

// RFC 8446 section 4.1.4: a server that takes none of the client's shares
// asks for one of a group the client listed with a HelloRetryRequest, and a
// TLS 1.3 client must handle it. The Compatible hello lists P-256 and P-384
// beside its X25519 share; the second ClientHello carries a fresh share of
// the group asked for in place of the first, and the ServerHello must then
// select that group. A group the hello shared or never listed is refused.
@(test)
client_hello_retry_shares_the_group_the_server_asks_for :: proc(t: ^testing.T) {
	random: [32]u8
	for i in 0 ..< 32 {random[i] = u8(i + 1)}
	for group in ([]Named_Group{.Secp256r1, .Secp384r1}) {
		conn := new(Conn)
		defer free(conn)
		defer handshake_keys_clear(conn)
		conn.phase = .Handshake_Pending
		conn.tls13_only = true
		conn.config = {server_name = "example.com"}
		testing.expect_value(t, engine_client_hello_prepare(conn), nil)
		conn.phase = .Awaiting_Server_Hello
		first := conn.client_hello[:conn.client_hello_size]
		session_id := handshake_session_id(conn)
		testing.expect_value(t, len(session_id), LEGACY_SESSION_ID_SIZE)

		storage: [MAX_HELLO_RETRY_REQUEST_SIZE]u8
		retry := compat_test_server_hello(storage[:], HELLO_RETRY_REQUEST_RANDOM[:], session_id, {0, 43, 0, 2, 3, 4, 0, 51, 0, 2, u8(u16(group) >> 8), u8(group)})
		testing.expect_value(t, server_hello_retry_accept(conn, retry), nil)
		testing.expect_value(t, conn.phase, Conn_Phase.Hello_Retry_Received)
		testing.expect_value(t, conn.retry_group, group)

		second := conn.retry_client_hello[:conn.retry_client_hello_size]
		size := named_group_share_size(group, false)
		layout, valid := client_hello_layout_decode(second)
		testing.expect(t, valid)
		testing.expect_value(t, len(second) - len(first), size - 32)
		testing.expect(t, bytes.equal(second[39:][:layout.session_size], session_id))
		testing.expect(t, resumption_extension_offset(second, RETRY_COOKIE_EXTENSION) < 0)
		shares := resumption_extension_offset(second, u16(Extension_Type.Key_Share))
		testing.expect(t, shares > 0)
		if shares > 0 {
			testing.expect_value(t, int(hello_u16(second, shares + 4)), 4 + size)
			testing.expect_value(t, Named_Group(hello_u16(second, shares + 6)), group)
			testing.expect_value(t, int(hello_u16(second, shares + 8)), size)
		}

		// The ServerHello selects the group asked for, with a share of it.
		curve := ecdh.Curve.SECP256R1 if group == .Secp256r1 else .SECP384R1
		server_key: ecdh.Private_Key
		defer ecdh.private_key_clear(&server_key)
		testing.expect(t, ecdh.private_key_generate(&server_key, curve))
		point: [97]u8
		ecdh.private_key_public_bytes(&server_key, point[:size])
		extensions: [dynamic]u8
		defer delete(extensions)
		append(&extensions, 0, 43, 0, 2, 3, 4, 0, 51, 0, u8(4 + size), u8(u16(group) >> 8), u8(group), 0, u8(size))
		append(&extensions, ..point[:size])
		hello_storage: [256]u8
		hello := compat_test_server_hello(hello_storage[:], random[:], session_id, extensions[:])
		conn.phase = .Awaiting_Server_Hello
		testing.expect_value(t, server_hello_accept(conn, hello), nil)
		testing.expect_value(t, conn.server_parameters.group, group)
	}

	// After a retry for P-384 an X25519 ServerHello is refused.
	conn := new(Conn)
	defer free(conn)
	defer handshake_keys_clear(conn)
	conn.phase = .Handshake_Pending
	conn.tls13_only = true
	conn.config = {server_name = "example.com"}
	testing.expect_value(t, engine_client_hello_prepare(conn), nil)
	conn.phase = .Awaiting_Server_Hello
	session_id := handshake_session_id(conn)
	storage: [MAX_HELLO_RETRY_REQUEST_SIZE]u8
	testing.expect_value(t, server_hello_retry_accept(conn, compat_test_server_hello(storage[:], HELLO_RETRY_REQUEST_RANDOM[:], session_id, {0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 24})), nil)
	hello_storage: [256]u8
	x25519_hello := sh_test_server_hello(hello_storage[:])
	// sh_test_server_hello echoes no session id: rebuild it with ours.
	extensions := x25519_hello[44:]
	conn.phase = .Awaiting_Server_Hello
	other: [256]u8
	refused := server_hello_accept(conn, compat_test_server_hello(other[:], random[:], session_id, extensions))
	testing.expect(t, refused != nil)

	// A group the hello shared, or never listed, cannot be asked for.
	for group in ([]u16{29, 25}) {
		c := new(Conn)
		defer free(c)
		defer handshake_keys_clear(c)
		c.phase = .Handshake_Pending
		c.tls13_only = true
		c.config = {server_name = "example.com"}
		testing.expect_value(t, engine_client_hello_prepare(c), nil)
		c.phase = .Awaiting_Server_Hello
		retry := compat_test_server_hello(storage[:], HELLO_RETRY_REQUEST_RANDOM[:], handshake_session_id(c), {0, 43, 0, 2, 3, 4, 0, 51, 0, 2, u8(group >> 8), u8(group)})
		testing.expect_value(t, server_hello_retry_accept(c, retry), Error(.Invalid_Retry_Group))
		testing.expect_value(t, c.retry_client_hello_size, 0)
	}
}

@(test)
upstream_leaf_without_digital_signature_is_refused :: proc(t: ^testing.T) {
	certs: Server_Certificates
	certs.count = 1
	leaf := &certs.chain[0]

	leaf.has_key_usage = true
	leaf.key_usage = {.Key_Encipherment}
	testing.expect_value(t, leaf_signature_usage(&certs), Error(x509.Error.Incompatible_Usage))

	leaf.key_usage = {.Digital_Signature}
	testing.expect_value(t, leaf_signature_usage(&certs), nil)

	leaf.has_key_usage = false
	testing.expect_value(t, leaf_signature_usage(&certs), nil)

	certs.count = 0
	testing.expect_value(t, leaf_signature_usage(&certs), nil)
}

// rsa2048-valid passes the chain and fails only on the CertificateVerify
// that this flight leaves out.
@(test)
upstream_flight_refuses_a_leaf_without_digital_signature :: proc(t: ^testing.T) {
	Case :: struct {
		cert:  []u8,
		usage: bool,
	}
	cases := [?]Case {
		{#load("../../tests/testdata/credentials/rsa2048-badku.pem"), true},
		{#load("../../tests/testdata/credentials/rsa2048-valid.pem"), false},
	}
	for entry in cases {
		roots: Cert_Pool
		added, roots_error := engine_cert_pool_parse(&roots, entry.cert)
		testing.expect(t, added && roots_error == nil, "the leaf did not load as its own root")
		defer cert_pool_destroy(&roots)

		conn := new(Conn)
		defer free(conn)
		defer handshake_keys_clear(conn)
		conn.allocator = context.allocator
		conn.upstream_client = true
		conn.config = {server_name = "synthetic.invalid", root_cas = roots.roots[:roots.count]}
		flight := mtls_certificate_wire(entry.cert)
		defer delete(flight)
		at := 0
		transcript: Handshake_Transcript
		transcript_init(&transcript, .SHA256)
		failure := handshake_flight_certificates_verify(conn, flight, &at, &transcript)
		usage := failure == Error(x509.Error.Incompatible_Usage)
		testing.expectf(t, failure != nil && usage == entry.usage, "%v", failure)
	}
}

// Fixed seed, bounded rounds: EncryptedExtensions carrying server_name,
// supported_groups, ALPN and early_data in a varying subset, then mutated
// copies. The decoder must return an error, or a selected protocol that lies
// inside the input; the unmutated seed must decode.
@(test)
encrypted_extensions_decode_survives_mutated_and_random_messages :: proc(t: ^testing.T) {
	state := u64(0xe7037ed1a0b428db)
	accepted := 0
	offers := []string{"http/1.1", "h2"}
	parts := [4][]u8 {
		{0, 0, 0, 0},
		{0, 10, 0, 6, 0, 4, 0, 29, 0, 23},
		{0, 16, 0, 5, 0, 3, 2, 'h', '2'},
		{0, 42, 0, 0},
	}
	for _ in 0 ..< FUZZ_ROUNDS {
		message: [64]u8
		at := 6
		for part, i in parts {
			if fuzz_next(&state) % 2 == 0 || i == 2 {
				at += copy(message[at:], part)
			}
		}
		message[0] = u8(Handshake_Type.Encrypted_Extensions)
		retry_put_u24(message[:], 1, at - 4)
		retry_put_u16(message[:], 4, u16(at - 6))
		input, mutated := fuzz_mutate_bytes(&state, message[:at])
		selected, _, err := encrypted_extensions_decode(input, "example.com", offers, true)
		if !mutated do testing.expect_value(t, err, nil)
		if err != nil do continue
		accepted += 1
		testing.expect(t, fuzz_inside(selected, input))
	}
	log.infof("encrypted_extensions_decode: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// Fixed seed, bounded rounds: HelloRetryRequests from layout_test_retry with a
// cookie of varying length, then mutated copies. The decoder must return an
// error, or a cookie that lies inside the input and fits the cookie bound;
// the unmutated seed must decode.
@(test)
hello_retry_request_decode_survives_mutated_and_random_messages :: proc(t: ^testing.T) {
	state := u64(0x8ebc6af09c88c6e3)
	accepted := 0
	for _ in 0 ..< FUZZ_ROUNDS {
		cookie_storage: [MAX_RETRY_COOKIE_SIZE]u8
		cookie := cookie_storage[:1 + fuzz_next(&state) % 40]
		for &value in cookie do value = u8(fuzz_next(&state))
		storage: [MAX_HELLO_RETRY_REQUEST_SIZE]u8
		wire := layout_test_retry(storage[:], cookie)
		input, mutated := fuzz_mutate_bytes(&state, wire)
		parsed, err := hello_retry_request_decode(input)
		if !mutated do testing.expect_value(t, err, nil)
		if err != nil do continue
		accepted += 1
		testing.expect(t, fuzz_inside(parsed, input))
		testing.expect(t, len(parsed) <= MAX_RETRY_COOKIE_SIZE)
	}
	log.infof("hello_retry_request_decode: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

// A ServerHello is not a HelloRetryRequest: its random is not the fixed one.
@(test)
hello_retry_request_decode_reports_a_server_hello_as_invalid_retry :: proc(t: ^testing.T) {
	storage: [128]u8
	_, err := hello_retry_request_decode(sh_test_server_hello(storage[:]))
	testing.expect_value(t, err, Error(Hello_Error.Invalid_Hello_Retry_Request))
}

// The extensions length of a retry is the rest of the message, and its
// supported_versions extension is two octets.
@(test)
hello_retry_request_decode_reports_extension_length_mismatch :: proc(t: ^testing.T) {
	storage: [128]u8
	cookie := [?]u8{1, 2, 3}
	retry := schedule_suite_retry(storage[:], .TLS_AES_128_GCM_SHA256, cookie[:], nil)
	extensions_length_at :: 42
	retry_put_u16(retry, extensions_length_at, retry_u16(retry, extensions_length_at) + 1)
	_, err := hello_retry_request_decode(retry)
	testing.expect_value(t, err, Error(Hello_Error.Extension_Length_Mismatch))

	retry = schedule_suite_retry(storage[:], .TLS_AES_128_GCM_SHA256, cookie[:], nil)
	supported_versions_size_at :: 46
	retry_put_u16(retry, supported_versions_size_at, 3)
	_, err = hello_retry_request_decode(retry)
	testing.expect_value(t, err, Error(Hello_Error.Extension_Length_Mismatch))
}

// A retry whose stored ClientHello or transcript is missing or too large
// cannot be sent.
@(test)
client_hello_retry_send_reports_invalid_retry :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Hello_Retry_Received
	_, err := client_hello_retry_send(conn)
	testing.expect_value(t, err, Error(Hello_Error.Invalid_Retry))
	testing.expect_value(t, conn.phase, Conn_Phase.Failed)

	oversized := new(Conn)
	defer free(oversized)
	oversized.phase = .Hello_Retry_Received
	oversized.retry_client_hello_size = MAX_RETRY_CLIENT_HELLO_SIZE + 1
	_, err = client_hello_retry_send(oversized)
	testing.expect_value(t, err, Error(Hello_Error.Invalid_Retry))

	no_transcript := new(Conn)
	defer free(no_transcript)
	no_transcript.phase = .Hello_Retry_Received
	no_transcript.retry_client_hello_size = 47
	_, err = client_hello_retry_send(no_transcript)
	testing.expect_value(t, err, Error(Hello_Error.Invalid_Retry))
}

// A flight record that does not fit what is left of the caller's flight
// storage ends the handshake.
@(test)
handshake_server_flight_read_reports_server_flight_oversized :: proc(t: ^testing.T) {
	peer: Record_Protection
	record_protection_init(&peer, [16]u8{}, [12]u8{})
	sealed: [RECORD_HEADER_SIZE + 64]u8
	n, e := engine_record_seal(&peer, sealed[:], .Handshake, []u8{8, 0, 0, 2, 0, 0})
	assert(e == nil)
	state := Bytes_Test_Transport {
		input = sealed[:n],
	}
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Handshake_Keys_Ready
	record_protection_init(&conn.handshake_receive, [16]u8{}, [12]u8{})
	bytes_test_conn(conn, &state)
	small: [5]u8
	flight, err := handshake_server_flight_read(conn, small[:])
	testing.expect_value(t, err, Error(Handshake_Error.Server_Flight_Oversized))
	testing.expect_value(t, len(flight), 0)
	testing.expect_value(t, conn.phase, Conn_Phase.Failed)
}

// The Certificate message's request context is empty in a server's flight
// (RFC 8446 section 4.4.2): a handshake answers no request.
@(test)
authentication_certificates_parse_into_reports_invalid_certificate_context :: proc(t: ^testing.T) {
	certs: Server_Certificates
	message := []u8{u8(Handshake_Type.Certificate), 0, 0, 4, 1, 0, 0, 0}
	err := authentication_certificates_parse_into(&certs, message, context.allocator)
	testing.expect_value(t, err, Error(Authentication_Error.Invalid_Certificate_Context))
}
