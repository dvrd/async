package tls

import "core:crypto/aead"
import "core:crypto/hash"
import "core:log"
import "core:crypto/sha2"
import "core:encoding/hex"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:testing"
import "core:time"

// The engine's schedule path (upstream's generic schedule driven the way the
// client engine drives it) for the suites beyond TLS_AES_128_GCM_SHA256.
// RFC 8448 has no SHA-384 or ChaCha20-Poly1305 trace; the expected values come
// from an independent HKDF-Expand-Label implementation (Python hmac/hashlib)
// over this fixed transcript: CH = 01000004 11111111, SH = 02000004 22222222,
// EE = 080000020000, shared secret = 01..20. RFC 8448's own trace is covered
// for TLS_AES_128_GCM_SHA256 in the transcript tests below.
Schedule_Suite_Vector :: struct {
	suite:                    Cipher_Suite,
	client_handshake:         string,
	server_handshake:         string,
	server_finished:          string,
	client_finished:          string,
	client_application:       string,
	server_application:       string,
	resumption_master:        string,
	client_application_next:  string,
	client_handshake_key:     string,
	client_handshake_iv:      string,
	client_application_key:   string,
	client_application_iv:    string,
}

SCHEDULE_SUITE_VECTORS := [?]Schedule_Suite_Vector {
	{
		suite                   = .TLS_AES_256_GCM_SHA384,
		client_handshake        = "72af2a03aab185c78a6a1b230eb11e67c075b15cd37bd6b29c3c13eff0c1c7e87a51177294062567853ba2f1ca2affdb",
		server_handshake        = "a10ccdc31049ea0ae3ece76205ef251682964d9fc5d901facaa71d1cf06948182b249648c80bc13ed77dd6f0b126cbb9",
		server_finished         = "6f27ce11688da3eef528341aaabf2552a755e9eedf8b75b748f39eff6567cd83470fbe3575b5d006e4573fa04f5341c8",
		client_finished         = "941719ce1d4faedcb183ff9fc34df4874334bcd24c90aaf09313957740446d766e6d770dc136f6711c7f83b1a29fab8a",
		client_application      = "095be6ea206cd307c19ef2276d558c498b37cc44721b54dc6f893e72cda53fe75d0966aeb026d4e82882791a48151c49",
		server_application      = "9e70c3bf1554eef977eecef26377154f4eac297f452d639624ff809d993f4816188c4083612336701045da38d946a2c9",
		resumption_master       = "5d13122a38e15f68332fea5fca369befa9aede7446df8c797563cd7db945dcda00bf7a58f900a12e7156422a967b9c9f",
		client_application_next = "d7e6ca96e01dcf6a028f37d0d3df4af1fdb73b316f6466c749f2797412ed113d2227ee8fcc40f5d0f6321627b107eec2",
		client_handshake_key    = "4cb79662b1008b82942b6bf68d9cb045dea3358ef6eeae446252e4fa3ab64f59",
		client_handshake_iv     = "1cb815ea5def4011274f0eca",
		client_application_key  = "c4e55a8a28c7411cb8bf40877bc6b5ea1bf240ba8b9d36a80d02eb5e91ec15cb",
		client_application_iv   = "7b21d05def23108c73462c8a",
	},
	{
		suite                   = .TLS_CHACHA20_POLY1305_SHA256,
		client_handshake        = "4a0792ebb9779b3cb2f4ede4eadb4f88a7bb84a647a59f38a2cb0e175578d865",
		server_handshake        = "cedeb21f4f0af8cff3e4e10b1a29c686eee8df31ab808cb29ef18bb6e50a0d79",
		server_finished         = "d979655c5d3961606db1cae6e1695639c35a16fd70cc84d1516ea484a38d0e5b",
		client_finished         = "17d65a8434748369e3ef4a2d96be63cdf266061c143808b85eb9b2a35f7d7e8f",
		client_application      = "732b860de590d406e867a4ad625aabf141942cd21bdc64172794bb45ce14f87b",
		server_application      = "29a88ef521267af2d0f821099c47b647067d63d255957ee5c9d70e3968d94367",
		resumption_master       = "f3fa745cdf8a089a76a1c1c400674da9b8c87576ad6a75a7d4f95b96fa246332",
		client_application_next = "d2af0ca3b9529cb277b56bd6e3595af615e2ccb7e13e42c530024a9b8172acf6",
		client_handshake_key    = "491111cf361cdc4ab3dc33fbbb54709ec9b064a57f0fa104e5734d817187730b",
		client_handshake_iv     = "8530ac50b6911c39ef7748af",
		client_application_key  = "6356ef38ae2155b38389d2511fee48e585b0dacc7631a154363bb31cd2e787d3",
		client_application_iv   = "913ed1ebee125ecc21e34a14",
	},
}

schedule_suite_expect :: proc(t: ^testing.T, actual: []u8, expected: string, loc := #caller_location) {
	text := hex.encode(actual)
	defer delete(text)

	testing.expect_value(t, string(text), expected, loc)
}

// A protection keyed directly from an expected key and IV: the peer's view.
schedule_suite_peer :: proc(peer: ^Record_Protection, suite: Cipher_Suite, key_hex, iv_hex: string) {
	key, key_err := hex.decode(transmute([]u8)key_hex)
	defer delete(key)
	iv, iv_err := hex.decode(transmute([]u8)iv_hex)
	defer delete(iv)
	assert(key_err == nil && iv_err == nil)

	aead.init(&peer.ctx, CIPHER_SUITE_AEAD[suite], key)
	copy(peer.iv[:], iv)
	peer.initialized = true
}

schedule_suite_roundtrip :: proc(t: ^testing.T, sender, peer: ^Record_Protection, loc := #caller_location) {
	body := [?]u8{1, 2, 3, 4, 5}
	wire: [RECORD_HEADER_SIZE + 64]u8
	plain: [64]u8

	written, seal_error := engine_record_seal(sender, wire[:], .Application_Data, body[:])
	testing.expect_value(t, seal_error, nil, loc)

	kind, opened, open_error := engine_record_open(peer, plain[:], wire[:written])
	testing.expect_value(t, open_error, nil, loc)
	testing.expect_value(t, kind, TLS_Content_Type.Application_Data, loc)
	testing.expect_value(t, len(opened), len(body), loc)
}

@(test)
schedule_suites_match_independent_vectors :: proc(t: ^testing.T) {
	client_hello := [?]u8{1, 0, 0, 4, 0x11, 0x11, 0x11, 0x11}
	server_hello := [?]u8{2, 0, 0, 4, 0x22, 0x22, 0x22, 0x22}
	extensions := [?]u8{8, 0, 0, 2, 0, 0}
	shared: [32]u8
	for i in 0 ..< len(shared) {
		shared[i] = u8(i + 1)
	}

	for vector in SCHEDULE_SUITE_VECTORS {
		algorithm := CIPHER_SUITE_HASH[vector.suite]
		size := hash.DIGEST_SIZES[algorithm]

		keys: Handshake_Keys
		defer clear_handshake_keys(&keys)
		schedule_init(&keys, algorithm)
		update_handshake_keys(&keys, shared[:])

		transcript: Handshake_Transcript
		transcript_init(&transcript, algorithm)
		transcript_update(&transcript, client_hello[:])
		transcript_update(&transcript, server_hello[:])

		secrets: Connection_Secrets
		defer clear_connection_secrets(&secrets)
		init_connection_secrets(&secrets, &keys, &transcript, CIPHER_SUITE_AEAD[vector.suite], true, context.allocator, nil)
		schedule_suite_expect(t, secrets.client_secret[:size], vector.client_handshake)
		schedule_suite_expect(t, secrets.server_secret[:size], vector.server_handshake)
		schedule_suite_expect(t, secrets.client_aead.iv[:], vector.client_handshake_iv)

		send, peer: Record_Protection
		record_protection_init(&send, &secrets.client_aead)
		schedule_suite_peer(&peer, vector.suite, vector.client_handshake_key, vector.client_handshake_iv)
		schedule_suite_roundtrip(t, &send, &peer)

		// Server Finished verifies over CH..EE, then joins the transcript.
		transcript_update(&transcript, extensions[:])
		finished_storage: [MAX_FINISHED_MESSAGE_SIZE]u8
		server_finished := finished_storage[:4 + size]
		finished_header_encode(server_finished, size)
		derive_connection_finished(&secrets, &transcript, server_finished[4:], false)
		schedule_suite_expect(t, server_finished[4:], vector.server_finished)
		testing.expect(t, verify_connection_finished(&secrets, &transcript, server_finished[4:], true))
		server_finished[4] ~= 1
		testing.expect(t, !verify_connection_finished(&secrets, &transcript, server_finished[4:], true))
		server_finished[4] ~= 1
		transcript_update(&transcript, server_finished)

		client_storage: [MAX_FINISHED_MESSAGE_SIZE]u8
		client_finished := client_storage[:4 + size]
		finished_header_encode(client_finished, size)
		derive_connection_finished(&secrets, &transcript, client_finished[4:], true)
		schedule_suite_expect(t, client_finished[4:], vector.client_finished)

		through_client := transcript
		transcript_update(&through_client, client_finished)
		digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		digest := transcript_hash(&through_client, digest_storage[:])

		application := transcript
		finished_connection_secrets(&secrets, &keys, &application)
		schedule_suite_expect(t, secrets.client_secret[:size], vector.client_application)
		schedule_suite_expect(t, secrets.server_secret[:size], vector.server_application)
		schedule_suite_expect(t, secrets.client_aead.iv[:], vector.client_application_iv)

		resumption: [MAX_TRANSCRIPT_HASH_SIZE]u8
		schedule_derive_secret(&keys, "res master", digest, resumption[:size])
		schedule_suite_expect(t, resumption[:size], vector.resumption_master)

		state: Application_State
		defer application_clear(&state)
		application_init(&state, &secrets, resumption[:size])
		testing.expect(t, state.have_resumption)
		testing.expect_value(t, state.resumption_secret_size, size)

		application_peer: Record_Protection
		schedule_suite_peer(&application_peer, vector.suite, vector.client_application_key, vector.client_application_iv)
		schedule_suite_roundtrip(t, &state.send, &application_peer)
		testing.expect_value(t, record_protection_limit(&state.send), AEAD_REKEY_SEQ[CIPHER_SUITE_AEAD[vector.suite]])

		update_connection_secret(&state.secrets, true)
		schedule_suite_expect(t, state.secrets.client_secret[:size], vector.client_application_next)
		record_protection_init(&state.send, &state.secrets.client_aead)
		testing.expect_value(t, state.send.seq, u64(0))

		// By-secret installation derives the same generation.
		next: Record_Protection
		record_protection_init(&next, vector.suite, state.secrets.client_secret[:size])
		schedule_suite_roundtrip(t, &state.send, &next)
	}
}

@(test)
schedule_message_hash_follows_the_suite_hash :: proc(t: ^testing.T) {
	first := [?]u8{1, 0, 0, 1, 0x33}

	for algorithm in ([?]hash.Algorithm{.SHA256, .SHA384}) {
		size := hash.DIGEST_SIZES[algorithm]

		transcript: Handshake_Transcript
		transcript_init(&transcript, algorithm)
		transcript_update(&transcript, first[:])
		expected_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		expected := transcript_hash(&transcript, expected_storage[:])
		transcript_retry(&transcript)

		message_storage: [MAX_MESSAGE_HASH_SIZE]u8
		message := transcript_message_hash_encode(message_storage[:], expected)
		testing.expect_value(t, len(message), 4 + size)
		testing.expect_value(t, message[0], u8(Handshake_Type.Message_Hash))
		testing.expect_value(t, int(message[3]), size)

		direct: Handshake_Transcript
		transcript_init(&direct, algorithm)
		transcript_update(&direct, message)
		left_storage, right_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		left := transcript_hash(&transcript, left_storage[:])
		right := transcript_hash(&direct, right_storage[:])
		testing.expect_value(t, string(left), string(right))
	}
}

// RFC 8448 section 3, exact handshake bytes, without record headers.
// https://www.rfc-editor.org/rfc/rfc8448.html#section-3
TRANSCRIPT_TEST_CH :: "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001"

TRANSCRIPT_TEST_SH :: "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304"

TRANSCRIPT_TEST_FLIGHT :: "080000240022000a00140012001d00170018001901000101010201030104001c00024001000000000b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de100000f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718"

transcript_test_decode :: proc(s: string) -> []u8 {
	bytes, err := hex.decode(transmute([]u8)s)
	assert(err == nil)
	return bytes
}

transcript_test_hash :: proc(s: string) -> (hash: [32]u8) {
	bytes := transcript_test_decode(s)
	assert(len(bytes) == 32)
	copy(hash[:], bytes)
	delete(bytes)
	return
}

@(test)
transcript_rfc8448_and_partitions :: proc(t: ^testing.T) {
	ch := transcript_test_decode(TRANSCRIPT_TEST_CH)
	defer delete(ch)
	sh := transcript_test_decode(TRANSCRIPT_TEST_SH)
	defer delete(sh)
	flight := transcript_test_decode(TRANSCRIPT_TEST_FLIGHT)
	defer delete(flight)
	expected_hello := transcript_test_hash("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
	expected_finished := transcript_test_hash("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13")
	base: Handshake_Transcript
	transcript_init(&base)
	transcript_update(&base, ch)
	transcript_update(&base, sh)
	testing.expect_value(t, transcript_snapshot(&base), expected_hello)
	// Every two-piece partition crosses all headers, bodies and SHA blocks.
	for split in 0 ..= len(flight) {
		branch := base
		transcript_update(&branch, flight[:split])
		_ = transcript_snapshot(&branch)
		transcript_update(&branch, nil)
		transcript_update(&branch, flight[split:])
		testing.expect_value(t, transcript_snapshot(&branch), expected_finished)
		testing.expect_value(t, transcript_snapshot(&base), expected_hello)
	}
	for width in 1 ..= 67 {
		branch: Handshake_Transcript
		transcript_init(&branch)
		for message in ([2][]u8{ch, sh}) {
			for at := 0; at < len(message); at += width {
				transcript_update(&branch, message[at:min(at + width, len(message))])
			}
		}
		testing.expect_value(t, transcript_snapshot(&branch), expected_hello)
		for at := 0; at < len(flight); at += width {
			transcript_update(&branch, flight[at:min(at + width, len(flight))])
		}
		testing.expect_value(t, transcript_snapshot(&branch), expected_finished)
	}
}

@(test)
transcript_rfc8448_secrets_and_finished :: proc(t: ^testing.T) {
	shared := transcript_test_hash("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
	hello_hash := transcript_test_hash("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
	server_finished_hash := transcript_test_hash("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13")
	hs, err := handshake_secrets_derive_from_hash(shared, hello_hash)
	testing.expect_value(t, err, nil)
	testing.expect_value(
		t,
		hs.handshake_secret,
		transcript_test_hash("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"),
	)
	testing.expect_value(
		t,
		hs.client_traffic_secret,
		transcript_test_hash("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"),
	)
	testing.expect_value(
		t,
		hs.server_traffic_secret,
		transcript_test_hash("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"),
	)
	ch := transcript_test_decode(TRANSCRIPT_TEST_CH)
	defer delete(ch)
	sh := transcript_test_decode(TRANSCRIPT_TEST_SH)
	defer delete(sh)
	wrapped, wrapped_error := handshake_secrets_derive(shared, ch, sh)
	testing.expect_value(t, wrapped_error, nil)
	testing.expect_value(t, wrapped, hs)
	app := application_secrets_derive(hs.handshake_secret, server_finished_hash)
	testing.expect_value(
		t,
		app.master_secret,
		transcript_test_hash("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"),
	)
	testing.expect_value(
		t,
		app.client_traffic_secret,
		transcript_test_hash("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"),
	)
	testing.expect_value(
		t,
		app.server_traffic_secret,
		transcript_test_hash("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"),
	)
	flight := transcript_test_decode(TRANSCRIPT_TEST_FLIGHT)
	defer delete(flight)
	tr: Handshake_Transcript
	transcript_init(&tr)
	transcript_update(&tr, ch)
	transcript_update(&tr, sh)
	transcript_update(&tr, flight[:len(flight) - 36])
	testing.expect_value(
		t,
		engine_finished_verify(flight[len(flight) - 36:], hs.server_traffic_secret, transcript_snapshot(&tr)),
		nil,
	)
	testing.expect_value(
		t,
		engine_finished_verify(flight[len(flight) - 36:], hs.client_traffic_secret, transcript_snapshot(&tr)),
		.Verification_Failed,
	)
	testing.expect_value(
		t,
		finished_verify_data(hs.client_traffic_secret, server_finished_hash),
		transcript_test_hash("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61"),
	)
	testing.expect(t, application_secrets_derive(hs.handshake_secret, hello_hash) != app)
}

@(test)
transcript_retry_context_and_allocator_independence :: proc(t: ^testing.T) {
	ch := transcript_test_decode(TRANSCRIPT_TEST_CH)
	defer delete(ch)
	sh := transcript_test_decode(TRANSCRIPT_TEST_SH)
	defer delete(sh)
	hrr := transcript_test_decode(
		"020000340303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c00130100000c002b00020304003300020017",
	); defer delete(hrr)
	tr: Handshake_Transcript
	transcript_init(&tr)
	transcript_update(&tr, ch)
	first_hash := transcript_snapshot(&tr)
	message := transcript_message_hash(first_hash)
	testing.expect(t, message[0] == 254 && message[1] == 0 && message[2] == 0 && message[3] == 32)
	transcript_retry(&tr)
	// Independent SHA invocation over the explicit RFC synthetic framing.
	independent: sha2.Context_256
	sha2.init_256(&independent)
	sha2.update(&independent, message[:])
	sha2.update(&independent, hrr)
	sha2.update(&independent, ch)
	sha2.update(&independent, sh)
	expected: [32]u8
	sha2.final(&independent, expected[:])
	transcript_update(&tr, hrr)
	transcript_update(&tr, ch)
	transcript_update(&tr, sh)
	testing.expect_value(t, transcript_snapshot(&tr), expected)
	testing.expect_value(
		t,
		expected,
		transcript_test_hash("eccd5e0a0b1a57121913d6038c1ab437ad7d702c6176219807f6ab670c266a12"),
	)
	prefix: [92]u8
	copy(prefix[:36], message[:])
	copy(prefix[36:], hrr)
	wrapped, wrap_error := handshake_secrets_derive(first_hash, ch, sh, prefix[:])
	from_hash, hash_error := handshake_secrets_derive_from_hash(first_hash, expected)
	testing.expect_value(t, wrap_error, nil)
	testing.expect_value(t, hash_error, nil)
	testing.expect_value(t, wrapped, from_hash)
	server := certificate_verify_input(first_hash, true)
	client := certificate_verify_input(first_hash, false)
	for i in 0 ..< 64 do testing.expect_value(t, server[i], u8(32))
	testing.expect_value(t, string(server[64:97]), SERVER_CERTIFICATE_VERIFY_CONTEXT)
	testing.expect_value(t, server[97], u8(0))
	testing.expect_value(t, string(server[98:]), string(first_hash[:]))
	testing.expect(t, server != client)
	server_digest := certificate_verify_digest(first_hash, true)
	testing.expect_value(
		t,
		server_digest,
		transcript_test_hash("831def041e65ba4b71c1b4307f4cce819d2e774a414812cb83031fefa5b629fb"),
	)
	testing.expect(t, server_digest != certificate_verify_digest(first_hash, false))
	// These helpers cannot depend on an allocation succeeding, including HKDF.
	before := transcript_snapshot(&tr)
	{
		context.allocator = mem.panic_allocator()
		context.temp_allocator = mem.panic_allocator()
		for _ in 0 ..< 1000 {
			branch := tr
			transcript_update(&branch, nil)
			assert(transcript_snapshot(&branch) == before)
			assert(certificate_verify_digest(first_hash, true) == server_digest)
			_, err := handshake_secrets_derive_from_hash(first_hash, before)
			assert(err == nil)
		}
		transcript_init(&tr)
		transcript_update(&tr, ch)
		transcript_retry(&tr)
		transcript_update(&tr, hrr)
		transcript_update(&tr, ch)
		transcript_update(&tr, sh)
		assert(transcript_snapshot(&tr) == before)
		hs, err := handshake_secrets_derive(first_hash, ch, sh)
		assert(err == nil)
		app := application_secrets_derive(hs.handshake_secret, before)
		_ = finished_verify_data(hs.client_traffic_secret, before)
		_ = app
	}
	fmt.printf(
		"TLS transcript size=%d, handshake secrets=%d, application secrets=%d bytes\n",
		size_of(Handshake_Transcript),
		size_of(Handshake_Secrets),
		size_of(Application_Secrets),
	)
}

@(test)
transcript_public_validation_order :: proc(t: ^testing.T) {
	ch := []u8{1, 0, 0, 0}
	sh := []u8{2, 0, 0, 0}
	_, err := handshake_secrets_derive({}, nil, nil)
	testing.expect_value(t, err, .Invalid_Client_Hello)
	_, err = handshake_secrets_derive({}, ch, nil)
	testing.expect_value(t, err, .Invalid_Server_Hello)
	zero, zero_error := handshake_secrets_derive({}, ch, sh)
	testing.expect_value(t, zero_error, .Invalid_Shared_Secret)
	testing.expect_value(t, zero, Handshake_Secrets{})
}

// RFC 8446 section 5: change_cipher_spec is ignored only during the
// handshake. Under the application key every record is application_data on
// the outside, so a plaintext change_cipher_spec record fails, and the key
// is poisoned.
@(test)
record_open_refuses_change_cipher_spec_after_the_handshake :: proc(t: ^testing.T) {
	state: Record_Protection
	record_protection_init(&state, [16]u8{}, [12]u8{})
	plain: [MAX_CIPHERTEXT_SIZE]u8
	ccs := []u8{20, 3, 3, 0, 1, 1}
	_, _, err := engine_record_open(&state, plain[:], ccs)
	testing.expect_value(t, err, Error(.Unexpected_Outer_Content_Type))
	testing.expect(t, !state.initialized)
}

// engine_record_seal with any legacy_record_version in the header, which the
// AEAD authenticates with the rest of it: a peer that sets the field to
// something other than 0x0303.
record_test_seal_version :: proc(
	state: ^Record_Protection,
	dst: []u8,
	version: u16,
	kind: TLS_Content_Type,
	body: []u8,
) -> int {
	n, e := engine_record_seal(state, dst, kind, body)
	assert(e == nil)
	state.seq -= 1
	inner_size := len(body) + 1
	dst[1], dst[2] = u8(version >> 8), u8(version)
	copy(dst[RECORD_HEADER_SIZE:][:inner_size], body)
	dst[RECORD_HEADER_SIZE + inner_size - 1] = u8(kind)
	nonce := protection_nonce(state)
	aead.seal_ctx(&state.ctx, dst[RECORD_HEADER_SIZE:][:inner_size], dst[RECORD_HEADER_SIZE + inner_size:n], nonce[:], dst[:RECORD_HEADER_SIZE], dst[RECORD_HEADER_SIZE:][:inner_size])
	state.seq += 1
	return n
}

// RFC 8446 section 5.1: legacy_record_version MUST be ignored for all
// purposes. A protected record whose header carries another value opens
// as one with 0x0303, for the client and the server alike.
@(test)
record_open_ignores_the_legacy_record_version :: proc(t: ^testing.T) {
	sender, receiver: Record_Protection
	record_protection_init(&sender, [16]u8{7 = 1}, [12]u8{3 = 2})
	record_protection_init(&receiver, [16]u8{7 = 1}, [12]u8{3 = 2})
	for version in ([?]u16{0x0304, 0x0301, 0x1234, 0x0000, 0x0303}) {
		wire: [RECORD_HEADER_SIZE + 64]u8
		plain: [64]u8
		n := record_test_seal_version(&sender, wire[:], version, .Application_Data, []u8{1, 2, 3})
		kind, body, err := engine_record_open(&receiver, plain[:], wire[:n])
		testing.expect_value(t, err, nil)
		testing.expect_value(t, kind, TLS_Content_Type.Application_Data)
		testing.expect_value(t, string(body), "\x01\x02\x03")
	}
	testing.expect(t, receiver.initialized && receiver.failure == nil)
}

// Seals inner, a whole TLSInnerPlaintext (content, type, zero padding), as
// one application_data record under state, whatever it holds.
record_test_seal_inner :: proc(state: ^Record_Protection, dst: []u8, inner: []u8) -> int {
	encrypted_size := len(inner) + GCM_TAG_SIZE
	header := record_header_encode({content_type = .Application_Data, legacy_version = LEGACY_TLS_1_2, length = u16(encrypted_size)})
	copy(dst[:RECORD_HEADER_SIZE], header[:])
	copy(dst[RECORD_HEADER_SIZE:][:len(inner)], inner)
	nonce := protection_nonce(state)
	aead.seal_ctx(
		&state.ctx,
		dst[RECORD_HEADER_SIZE:][:len(inner)],
		dst[RECORD_HEADER_SIZE + len(inner):][:GCM_TAG_SIZE],
		nonce[:],
		dst[:RECORD_HEADER_SIZE],
		dst[RECORD_HEADER_SIZE:][:len(inner)],
	)
	state.seq += 1
	return RECORD_HEADER_SIZE + encrypted_size
}

// RFC 8446 sections 5.2 and 5.4: the type is the last non-zero byte of the
// TLSInnerPlaintext, which holds at most 2^14 + 1 bytes padding included, a
// ciphertext over 2^14 + 256 bytes or shorter than a tag and a type is
// refused, and so is an inner type, alert or handshake record that cannot
// occur. A refused record poisons the key: the next record fails too.
@(test)
record_open_inner_plaintext_padding_and_limits :: proc(t: ^testing.T) {
	Row :: struct {
		name:    string,
		content: int, // Bytes of content, each 'x'.
		kind:    u8,
		padding: int,
		error:   Error,
	}
	rows := [?]Row {
		{"padded data", 4, 23, 100, nil},
		{"empty data", 0, 23, 0, nil},
		{"largest content", MAX_PLAINTEXT_SIZE, 23, 0, nil},
		{"largest content with padding", MAX_PLAINTEXT_SIZE - 1, 23, 1, nil},
		{"padding past the limit", MAX_PLAINTEXT_SIZE, 23, 1, Record_Error.Inner_Plaintext_Oversized},
		{"content past the limit", MAX_PLAINTEXT_SIZE + 1, 23, 0, Record_Error.Inner_Plaintext_Oversized},
		{"all zeros", 0, 0, 10, Record_Error.Missing_Content_Type},
		{"unknown inner type", 4, 0x99, 0, Record_Error.Unexpected_Inner_Content_Type},
		{"protected change_cipher_spec", 1, 20, 0, Record_Error.Unexpected_Inner_Content_Type},
		{"three-byte alert", 3, 21, 0, Record_Error.Invalid_Inner_Alert_Length},
		{"two-byte alert", 2, 21, 5, nil},
		{"empty handshake", 0, 22, 3, Record_Error.Empty_Inner_Handshake},
	}
	inner := make([]u8, MAX_INNER_PLAINTEXT_SIZE + 16)
	defer delete(inner)
	wire := make([]u8, RECORD_HEADER_SIZE + MAX_CIPHERTEXT_SIZE + 64)
	defer delete(wire)
	plain := make([]u8, MAX_CIPHERTEXT_SIZE + 64)
	defer delete(plain)
	for row in rows {
		sender, receiver: Record_Protection
		record_protection_init(&sender, [16]u8{1 = 9}, [12]u8{5 = 4})
		record_protection_init(&receiver, [16]u8{1 = 9}, [12]u8{5 = 4})
		size := row.content + 1 + row.padding
		for i in 0 ..< row.content {inner[i] = 'x'}
		inner[row.content] = row.kind
		for i in row.content + 1 ..< size {inner[i] = 0}
		if row.kind == 0 {
			size = row.padding
			for i in 0 ..< size {inner[i] = 0}
		}
		n := record_test_seal_inner(&sender, wire, inner[:size])
		kind, body, err := engine_record_open(&receiver, plain, wire[:n])
		testing.expectf(t, err == row.error, "%s: %v", row.name, err)
		if row.error == nil {
			testing.expectf(t, u8(kind) == row.kind, "%s: %v", row.name, kind)
			testing.expectf(t, len(body) == row.content, "%s: %d bytes", row.name, len(body))
			continue
		}
		testing.expectf(t, receiver.failure != nil, "%s: the key stays usable", row.name)
		m := record_test_seal_inner(&sender, wire, []u8{'x', 23})
		_, _, again := engine_record_open(&receiver, plain, wire[:m])
		testing.expectf(t, again != nil, "%s: the next record opens", row.name)
	}

	// Header lengths: over 2^14 + 256, and too short for a tag and a type.
	for c in ([]struct {
			length: int,
			error:  Error,
		}{{MAX_CIPHERTEXT_SIZE + 1, Record_Error.Ciphertext_Oversized}, {GCM_TAG_SIZE, Record_Error.Ciphertext_Too_Short}}) {
		receiver: Record_Protection
		record_protection_init(&receiver, [16]u8{1 = 9}, [12]u8{5 = 4})
		header := record_header_encode({content_type = .Application_Data, legacy_version = LEGACY_TLS_1_2, length = u16(c.length)})
		copy(wire[:RECORD_HEADER_SIZE], header[:])
		_, _, err := engine_record_open(&receiver, plain, wire[:RECORD_HEADER_SIZE + c.length])
		testing.expectf(t, err == c.error, "%d: %v", c.length, err)
		testing.expect(t, receiver.failure != nil)
	}
}

// The first five bytes of a plaintext HTTP request are told from a record
// header: a method and its space, or a long method's first five letters.
// Anything else, and a record itself, is not.
@(test)
record_header_looks_like_http_names_request_lines :: proc(t: ^testing.T) {
	http := []string{"GET /", "HEAD ", "POST ", "PUT /", "PUT h", "OPTIO", "DELET", "PATCH", "TRACE", "CONNE"}
	for line in http {
		header: [5]u8
		copy(header[:], line)
		testing.expectf(t, record_header_looks_like_http(header), "%q", line)
	}
	other := []string{"GETX ", "get /", "HEAD/", "POSTS", "\x16\x03\x01\x00\x10", "\x17\x03\x03\x00\x20", "XXXXX", "PRI *"}
	for line in other {
		header: [5]u8
		copy(header[:], line)
		testing.expectf(t, !record_header_looks_like_http(header), "%q", line)
	}
}

activation_test_schedule :: proc(_: rawptr, _: proc(rawptr), _: rawptr) {}

activation_test_done :: proc(op: ^Async_Handshake_Operation) {
	(cast(^int)op.user_data)^ += 1
}

activation_test_submit :: proc(
	_: rawptr,
	_: ^net.Async_Operation,
	_: net.Async_Operation_Kind,
	_: []u8,
	_: time.Tick,
) -> net.Network_Error {
	return net.Connection_Error.Closed
}

// The client's Finished went out, but the application keys could not be
// installed: the handshake op must not complete as a success.
@(test)
async_finished_without_application_keys_fails_the_handshake :: proc(t: ^testing.T) {
	c := idle_test_ready()
	c.executor.schedule = activation_test_schedule
	c.transport.submit = activation_test_submit
	c.protocol.phase = .Handshake_Keys_Ready
	c.protocol.handshake_complete = false
	c.protocol.have_server_finished_transcript = false
	calls := 0
	op := Async_Handshake_Operation {
		callback  = activation_test_done,
		user_data = &calls,
		pending   = true,
	}
	c.handshake_op = &op
	c.tx_kind = .Finished
	c.tx_size = 10
	c.tx.result = {
		count = 10,
	}
	async_send_process(&c)
	testing.expect(t, c.failure != nil, "no failure recorded")
	testing.expect_value(t, c.protocol.phase, Conn_Phase.Failed)
	for _ in 0 ..< 8 {
		if calls != 0 do break
		async_pump(&c)
	}

	testing.expect_value(t, calls, 1)
	testing.expect_value(t, op.err, net.Network_Error(net.Connection_Error.Protocol_Failed))
	testing.expect_value(t, op.result, Error(General_Error.Invalid_State))
	async_pump(&c)
	testing.expect_value(t, calls, 1)
	record_protection_clear(&c.protocol.application.send)
	record_protection_clear(&c.protocol.application.receive)
}

FUZZ_ROUNDS :: 100_000

fuzz_next :: proc(state: ^u64) -> u64 {
	state^ ~= state^ << 13
	state^ ~= state^ >> 7
	state^ ~= state^ << 17
	return state^
}

// Whether inner lies inside outer's memory (an empty inner always does).
fuzz_inside :: proc(inner, outer: []u8) -> bool {
	if len(inner) == 0 do return true
	start := uintptr(raw_data(inner))
	base := uintptr(raw_data(outer))
	return start >= base && start + uintptr(len(inner)) <= base + uintptr(len(outer))
}

// Applies one of the five mutations of the pattern to input in place: it
// stays as it is, one bit flips, one byte is overwritten, it is truncated, or
// it becomes noise of a random length. Returns the mutated view and whether
// it differs from a valid encoding by construction (false for mode 0).
fuzz_mutate_bytes :: proc(state: ^u64, input: []u8) -> (out: []u8, mutated: bool) {
	out = input
	if len(input) == 0 do return
	switch fuzz_next(state) % 5 {
	case 0:
		return input, false
	case 1:
		input[fuzz_next(state) % u64(len(input))] ~= u8(1) << (fuzz_next(state) % 8)
	case 2:
		input[fuzz_next(state) % u64(len(input))] = u8(fuzz_next(state))
	case 3:
		out = input[:fuzz_next(state) % u64(len(input) + 1)]
	case:
		for i in 0 ..< len(input) {
			input[i] = u8(fuzz_next(state))
		}
		out = input[:fuzz_next(state) % u64(len(input) + 1)]
	}
	return out, true
}

// Fixed seed, bounded rounds: record headers written by record_header_encode,
// then flipped, overwritten and noise copies, and every value of byte 0 once.
// The decoder must return an error, or a header with a known content type
// whose fields are the five bytes read back; callers bound the length.
@(test)
record_header_decode_survives_mutated_and_random_headers :: proc(t: ^testing.T) {
	state := u64(0x9e3779b97f4a7c15)
	accepted := 0
	kinds := [4]TLS_Content_Type{.Change_Cipher_Spec, .Alert, .Handshake, .Application_Data}
	seed := Record_Header{.Handshake, LEGACY_TLS_1_2, 0}
	valid, seed_err := record_header_decode(record_header_encode(seed))
	testing.expect_value(t, seed_err, nil)
	testing.expect_value(t, valid, seed)

	for value in 0 ..< 256 {
		bytes := record_header_encode(seed)
		bytes[0] = u8(value)
		header, err := record_header_decode(bytes)
		expected := value >= 20 && value <= 23
		testing.expect_value(t, err == nil, expected)
		if err == nil {
			testing.expect_value(t, u8(header.content_type), u8(value))
		}
	}

	for _ in 0 ..< FUZZ_ROUNDS {
		header := Record_Header {
			content_type   = kinds[fuzz_next(&state) % 4],
			legacy_version = LEGACY_TLS_1_2,
			length         = u16(fuzz_next(&state) % (MAX_CIPHERTEXT_SIZE + 1)),
		}
		bytes := record_header_encode(header)
		switch fuzz_next(&state) % 4 {
		case 0:
		case 1:
			bytes[fuzz_next(&state) % 5] ~= u8(1) << (fuzz_next(&state) % 8)
		case 2:
			bytes[fuzz_next(&state) % 5] = u8(fuzz_next(&state))
		case:
			for i in 0 ..< 5 {
				bytes[i] = u8(fuzz_next(&state))
			}
		}
		decoded, err := record_header_decode(bytes)
		if err != nil do continue
		accepted += 1
		is_kind := false
		for kind in kinds {
			is_kind ||= decoded.content_type == kind
		}
		testing.expect(t, is_kind)
		testing.expect_value(t, decoded, Record_Header{
			content_type   = TLS_Content_Type(bytes[0]),
			legacy_version = TLS_Legacy_Record_Version(u16(bytes[1]) << 8 | u16(bytes[2])),
			length         = u16(bytes[3]) << 8 | u16(bytes[4]),
		})
	}
	log.infof("record_header_decode: %d of %d rounds accepted", accepted, FUZZ_ROUNDS)
}

@(test)
record_header_validate_plaintext_reports_the_length_of_each_type :: proc(t: ^testing.T) {
	cases := [?]struct {
		kind:   TLS_Content_Type,
		length: u16,
		error:  Error,
	} {
		{.Handshake, 0, Record_Error.Empty_Handshake},
		{.Alert, 1, Record_Error.Invalid_Alert_Length},
		{.Alert, 3, Record_Error.Invalid_Alert_Length},
		{.Change_Cipher_Spec, 0, Record_Error.Invalid_Change_Cipher_Spec_Length},
		{.Change_Cipher_Spec, 2, Record_Error.Invalid_Change_Cipher_Spec_Length},
		{.Handshake, 1, nil},
		{.Alert, 2, nil},
		{.Change_Cipher_Spec, 1, nil},
	}
	for c in cases {
		header := Record_Header{c.kind, LEGACY_TLS_1_2, c.length}
		testing.expect_value(t, record_header_validate_plaintext(header), c.error)
	}
}

// A protected record whose wire length is not its header's length plus five.
@(test)
record_open_reports_a_wire_shorter_or_longer_than_the_header :: proc(t: ^testing.T) {
	wire: [RECORD_HEADER_SIZE + 64]u8
	header := record_header_encode({content_type = .Application_Data, legacy_version = LEGACY_TLS_1_2, length = 32})
	copy(wire[:], header[:])
	for size in ([]int{RECORD_HEADER_SIZE + 31, RECORD_HEADER_SIZE + 33}) {
		receiver: Record_Protection
		record_protection_init(&receiver, [16]u8{1 = 9}, [12]u8{5 = 4})
		_, err := record_open_inner_size(&receiver, wire[:size])
		testing.expect_value(t, err, Error(Record_Error.Record_Length_Mismatch))
	}
}
