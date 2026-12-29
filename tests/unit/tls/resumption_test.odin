package tls

import "core:bytes"
import "core:crypto"
import "core:crypto/hkdf"
import "core:crypto/sha2"
import "core:crypto/x25519"
import "core:crypto/x509"
import "core:testing"
import "core:thread"
import "core:time"

resumption_test_not_after :: proc() -> time.Time {
	return time.from_nanoseconds(4102444800 * 1000000000)
}

resumption_test_session :: proc(name: string) -> Session {
	session := Session {
		usable = true,
		name_len = len(name),
		ticket_len = 4,
		psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
		age_add = 0x01020304,
		lifetime_sec = 3600,
		received = time.now(),
		saw_early_data = true,
		early_data_max = 4096,
		verified = true,
		peer_not_after = resumption_test_not_after(),
	}
	copy(session.name[:], name)
	session.ticket[0], session.ticket[1], session.ticket[2], session.ticket[3] = 9, 8, 7, 6
	return session
}

resumption_test_binder :: proc(psk: [32]u8, parts: [][]u8) -> [32]u8 {
	secret := psk
	defer crypto.zero_explicit(&secret, size_of(secret))
	early: [32]u8
	defer crypto.zero_explicit(&early, size_of(early))
	salt: [32]u8
	hkdf.extract(.SHA256, salt[:], secret[:], early[:])
	empty := transcript_empty_hash()
	key: [32]u8
	defer crypto.zero_explicit(&key, size_of(key))
	schedule_expand(.SHA256, early[:], "res binder", empty[:], key[:])
	t: Handshake_Transcript
	transcript_init(&t)
	for part in parts {
		transcript_update(&t, part)
	}
	return finished_verify_data(key, transcript_snapshot(&t))
}

resumption_test_server_hello :: proc(dst: []u8, psk: bool) -> []u8 {
	ext := 6 + 40
	if psk {
		ext += 6
	}
	body := 38 + 2 + ext
	total := 4 + body
	if len(dst) < total {
		return nil
	}
	dst[0] = 2
	dst[1] = u8(body >> 16)
	dst[2] = u8(body >> 8)
	dst[3] = u8(body)
	dst[4], dst[5] = 3, 3
	for i in 6 ..< 38 {
		dst[i] = 0x11
	}
	dst[38] = 0
	dst[39], dst[40] = 0x13, 0x01
	dst[41] = 0
	dst[42] = u8(ext >> 8)
	dst[43] = u8(ext)
	at := 44
	dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0x00, 0x2b, 0x00, 0x02
	dst[at + 4], dst[at + 5] = 0x03, 0x04
	at += 6
	dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0x00, 0x33, 0x00, 0x24
	dst[at + 4], dst[at + 5], dst[at + 6], dst[at + 7] = 0x00, 0x1d, 0x00, 0x20
	for i in 0 ..< 32 {
		dst[at + 8 + i] = 0x22
	}
	at += 40
	if psk {
		dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0x00, 0x29, 0x00, 0x02
		dst[at + 4], dst[at + 5] = 0x00, 0x00
		at += 6
	}
	return dst[:at]
}

@(test)
resumption_psk_dhe_binder_omits_early_data :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Handshake_Pending
	conn.config.server_name = "example.com"
	prepare := engine_client_hello_prepare(conn)
	testing.expect_value(t, prepare, nil)
	testing.expect(t, !conn.psk_offered)
	plain := conn.client_hello_size
	testing.expect(t, resumption_extension_offset(conn.client_hello[:plain], EXTENSION_PRE_SHARED_KEY) < 0)
	testing.expect(t, resumption_extension_offset(conn.client_hello[:plain], EXTENSION_EARLY_DATA) < 0)

	session := resumption_test_session("example.com")
	defer session_clear(&session)
	conn.config.session = &session
	conn.config.remember_tickets = true
	conn.phase = .Handshake_Pending
	prepare = engine_client_hello_prepare(conn)
	testing.expect_value(t, prepare, nil)
	testing.expect(t, conn.psk_offered)
	hello := conn.client_hello[:conn.client_hello_size]
	psk_at := resumption_extension_offset(hello, EXTENSION_PRE_SHARED_KEY)
	modes_at := resumption_extension_offset(hello, EXTENSION_PSK_MODES)
	testing.expect(t, psk_at > modes_at && modes_at > 0)
	testing.expect_value(t, resumption_last_extension_offset(hello), psk_at)
	testing.expect(t, resumption_extension_offset(hello, EXTENSION_EARLY_DATA) < 0)
	testing.expect_value(t, hello[modes_at + 5], PSK_DHE_KE)
	testing.expect_value(t, hello[len(hello) - 33], u8(RESUMPTION_BINDER_LEN))
	expected := resumption_test_binder(session.psk, [][]u8{hello[:len(hello) - RESUMPTION_BINDERS_TAIL]})
	defer crypto.zero_explicit(&expected, size_of(expected))
	testing.expect(t, bytes.equal(hello[len(hello) - 32:], expected[:]))

	early, early_err := session_early_keys(&session)
	defer quic_direction_keys_clear(&early)
	testing.expect_value(t, early_err, Error(Handshake_Error.Early_Data_Disabled))
	testing.expect(t, early.secret == [32]u8{} && early.key == [16]u8{} && early.iv == [12]u8{} && early.hp == [16]u8{})
	refused, refused_err := engine_quic_early_packet_keys(session.psk)
	defer quic_direction_keys_clear(&refused)
	testing.expect_value(t, refused_err, Error(Handshake_Error.Early_Data_Disabled))

	mismatched := session
	defer session_clear(&mismatched)
	mismatched.name_len = len("other.test")
	copy(mismatched.name[:], "other.test")
	testing.expect(t, !session_offerable(&mismatched, "example.com", time.now()))
	expired := session
	defer session_clear(&expired)
	expired.lifetime_sec = 1
	expired.received = time.time_add(time.now(), -2 * time.Second)
	testing.expect(t, !session_offerable(&expired, "example.com", time.now()))
}

@(test)
resumption_retry_rebinds_without_early_data :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Handshake_Pending
	conn.config.server_name = "example.com"
	session := resumption_test_session("example.com")
	defer session_clear(&session)
	conn.config.session = &session
	prepare := engine_client_hello_prepare(conn)
	testing.expect_value(t, prepare, nil)
	ch1 := conn.client_hello[:conn.client_hello_size]
	cookie := []u8{0xaa, 0xbb, 0xcc}
	hrr := []u8{2, 0, 0, 4, 1, 2, 3, 4}
	testing.expect_value(t, client_hello_retry_prepare(conn, hrr, cookie), nil)
	ch2 := conn.retry_client_hello[:conn.retry_client_hello_size]
	testing.expect(t, resumption_extension_offset(ch2, EXTENSION_EARLY_DATA) < 0)
	psk_at := resumption_last_extension_offset(ch2)
	testing.expect(t, psk_at > 0 && hello_u16(ch2, psk_at) == EXTENSION_PRE_SHARED_KEY)
	testing.expect(t, resumption_extension_offset(ch2, RETRY_COOKIE_EXTENSION) > 0)
	testing.expect(t, resumption_extension_offset(ch2, RETRY_COOKIE_EXTENSION) < psk_at)
	message_hash: [4 + sha2.DIGEST_SIZE_256]u8
	message_hash[0], message_hash[3] = 0xfe, sha2.DIGEST_SIZE_256
	ch1_hash: sha2.Context_256
	sha2.init_256(&ch1_hash)
	sha2.update(&ch1_hash, ch1)
	sha2.final(&ch1_hash, message_hash[4:])
	expected := resumption_test_binder(
		session.psk,
		[][]u8{message_hash[:], hrr, ch2[:len(ch2) - RESUMPTION_BINDERS_TAIL]},
	)
	defer crypto.zero_explicit(&expected, size_of(expected))
	testing.expect(t, bytes.equal(ch2[len(ch2) - 32:], expected[:]))
	raw := resumption_test_binder(session.psk, [][]u8{ch1, hrr, ch2[:len(ch2) - RESUMPTION_BINDERS_TAIL]})
	defer crypto.zero_explicit(&raw, size_of(raw))
	testing.expect(t, !bytes.equal(ch2[len(ch2) - 32:], raw[:]))
	testing.expect(t, bytes.equal(conn.retry_transcript[:conn.retry_message_hash_size], message_hash[:]))
	keys, err := session_early_keys(&session)
	defer quic_direction_keys_clear(&keys)
	testing.expect_value(t, err, Error(Handshake_Error.Early_Data_Disabled))
}

@(test)
resumption_schedule_uses_psk_and_not_early_keys :: proc(t: ^testing.T) {
	shared: [32]u8
	for i in 0 ..< 32 {
		shared[i] = 0x11
	}
	ch := []u8{1, 0, 0, 1, 0}
	sh := []u8{2, 0, 0, 1, 0}
	psk := resumption_test_session("example.com").psk
	defer crypto.zero_explicit(&psk, size_of(psk))
	with_psk, with_err := handshake_secrets_derive(shared, ch, sh, nil, psk[:])
	defer crypto.zero_explicit(&with_psk, size_of(with_psk))
	without, without_err := handshake_secrets_derive(shared, ch, sh, nil, nil)
	defer crypto.zero_explicit(&without, size_of(without))
	testing.expect_value(t, with_err, nil)
	testing.expect_value(t, without_err, nil)
	testing.expect(t, with_psk.handshake_secret != without.handshake_secret)
	testing.expect(t, with_psk.client_traffic_secret != without.client_traffic_secret)
	_, bad := handshake_secrets_derive(shared, ch, sh, nil, []u8{1, 2, 3})
	testing.expect_value(t, bad, .Invalid_Secret_Length)

	storage: [128]u8
	selected := resumption_test_server_hello(storage[:], true)
	hello, err := engine_server_hello_decode(selected)
	testing.expect_value(t, err, .Unsolicited_Extension)
	hello, err = engine_server_hello_decode(selected, true)
	testing.expect_value(t, err, nil)
	testing.expect(t, hello.psk_selected)
	plain := resumption_test_server_hello(storage[:], false)
	hello, err = engine_server_hello_decode(plain, true)
	testing.expect_value(t, err, nil)
	testing.expect(t, !hello.psk_selected)
}

@(test)
resumption_flight_keeps_certificate_checks :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	conn.phase = .Handshake_Pending
	conn.config.server_name = "example.com"
	session := resumption_test_session("example.com")
	defer session_clear(&session)
	conn.config.session = &session
	prepare := engine_client_hello_prepare(conn)
	testing.expect_value(t, prepare, nil)
	testing.expect(t, conn.psk_offered && conn.offered_session == &conn.offered)
	sh_storage: [128]u8
	sh := resumption_test_server_hello(sh_storage[:], true)
	copy(conn.server_hello[:], sh)
	conn.server_hello_size = len(sh)
	shared: [32]u8
	for i in 0 ..< 32 {
		shared[i] = 0x44
	}
	secrets, derr := handshake_secrets_derive(shared, conn.client_hello[:conn.client_hello_size], sh, nil, session.psk[:])
	defer crypto.zero_explicit(&secrets, size_of(secrets))
	testing.expect_value(t, derr, nil)
	resumption_test_install(conn, shared, session.psk[:])
	ee := []u8{8, 0, 0, 2, 0, 0}
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	transcript_update(&transcript, conn.client_hello[:conn.client_hello_size])
	transcript_update(&transcript, sh)
	transcript_update(&transcript, ee)
	hash := transcript_snapshot(&transcript)
	finished: [FINISHED_MESSAGE_SIZE]u8
	defer crypto.zero_explicit(&finished, size_of(finished))
	n, ferr := finished_encode(finished[:], secrets.server_traffic_secret, hash)
	testing.expect_value(t, ferr, nil)
	testing.expect_value(t, n, FINISHED_MESSAGE_SIZE)
	flight: [6 + FINISHED_MESSAGE_SIZE]u8
	copy(flight[:], ee)
	copy(flight[len(ee):], finished[:])

	conn.psk_selected = false
	full := engine_handshake_server_flight_verify(conn, flight[:])
	testing.expect_value(t, full, Error(Handshake_Error.Unexpected_Handshake_Message))

	conn.phase = .Handshake_Pending
	resumption_test_install(conn, shared, session.psk[:])
	conn.psk_selected = true
	conn.offered_session = &conn.offered
	early_ee := []u8{8, 0, 0, 6, 0, 4, 0x00, 0x2a, 0x00, 0x00}
	early := engine_handshake_server_flight_verify(conn, early_ee)
	testing.expect_value(t, early, Error(Handshake_Error.Early_Data_Disabled))

	conn.phase = .Handshake_Pending
	resumption_test_install(conn, shared, session.psk[:])
	conn.psk_selected = true
	conn.offered_session = &conn.offered
	cert_flight: [11]u8
	copy(cert_flight[:], ee)
	cert_flight[6] = 11
	certs := engine_handshake_server_flight_verify(conn, cert_flight[:])
	testing.expect_value(t, certs, Error(Handshake_Error.Unexpected_Handshake_Message))

	conn.phase = .Handshake_Pending
	resumption_test_install(conn, shared, session.psk[:])
	conn.psk_selected = true
	conn.offered_session = &conn.offered
	resumed := engine_handshake_server_flight_verify(conn, flight[:])
	testing.expect_value(t, resumed, nil)
	keys, kerr := session_early_keys(&session)
	defer quic_direction_keys_clear(&keys)
	testing.expect_value(t, kerr, Error(Handshake_Error.Early_Data_Disabled))
}

@(test)
resumption_refused_ticket_leaves_the_borrowed_session_alone :: proc(t: ^testing.T) {
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x55
	}
	session: Session
	defer session_clear(&session)
	stored := [?]u8{
		0, 0, 0, 100,
		0, 0, 0, 9,
		1, 7,
		0, 4, 1, 2, 3, 4,
		0, 0,
	}
	stored_message: [4 + len(stored)]u8
	stored_message[0] = NEW_SESSION_TICKET_TYPE
	stored_message[3] = u8(len(stored))
	copy(stored_message[4:], stored[:])
	testing.expect(t, session_remember(&session, master, stored_message[:], "example.com", time.now()))
	session.verified = false
	session.alpn_len = copy(session.alpn[:], "h2")
	for i in 0 ..< 32 {
		session.roots_identity[i] = 0xaa
	}
	before := session

	cache: Session_Cache
	defer session_cache_clear(&cache)
	conn := new(Conn)
	defer free(conn)
	conn.config.server_name = "example.com"
	conn.config.session = &session
	conn.config.client_session_cache = &cache
	conn.config.remember_tickets = true
	conn.peer_not_after = resumption_test_not_after()
	conn.alpn_selected_size = copy(conn.alpn_selected[:], "http/1.1")
	conn.application.have_resumption = true
	copy(conn.application.resumption_secret[:], master[:])
	conn.application.resumption_secret_size = len(master)
	refused := [?]u8{
		0, 0, 0, 0,
		0, 0, 0, 9,
		1, 8,
		0, 4, 5, 6, 7, 8,
		0, 0,
	}
	message: [4 + len(refused)]u8
	message[0] = NEW_SESSION_TICKET_TYPE
	message[3] = u8(len(refused))
	copy(message[4:], refused[:])
	testing.expect_value(t, application_post_message(conn, message[:], true), nil)
	testing.expect(t, session.usable)
	testing.expect(t, !session.verified)
	testing.expect_value(t, string(session.alpn[:session.alpn_len]), "h2")
	testing.expect(t, session.roots_identity == before.roots_identity)
	testing.expect(t, session.peer_not_after == before.peer_not_after)
	testing.expect(t, bytes.equal(session.ticket[:session.ticket_len], before.ticket[:before.ticket_len]))
	testing.expect(t, session.psk == before.psk)
	testing.expect(t, session_cache_lookup(&cache, "example.com", time.now()) == nil)

	message[4 + 3] = 100
	testing.expect_value(t, application_post_message(conn, message[:], true), nil)
	testing.expect(t, session.usable && session.verified)
	testing.expect_value(t, string(session.alpn[:session.alpn_len]), "http/1.1")
	testing.expect(t, bytes.equal(session.ticket[:session.ticket_len], []u8{5, 6, 7, 8}))
	testing.expect(t, session_cache_lookup(&cache, "example.com", time.now()) != nil)
	crypto.zero_explicit(&before, size_of(before))
}

@(test)
session_cache_put_of_the_slot_itself_keeps_the_ticket :: proc(t: ^testing.T) {
	cache: Session_Cache
	defer session_cache_clear(&cache)
	session: Session
	defer session_clear(&session)
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x66
	}
	body := [?]u8{
		0, 0, 0, 100,
		0, 0, 0, 9,
		1, 7,
		0, 4, 1, 2, 3, 4,
		0, 0,
	}
	message: [4 + len(body)]u8
	message[0] = NEW_SESSION_TICKET_TYPE
	message[3] = u8(len(body))
	copy(message[4:], body[:])
	testing.expect(t, session_remember(&session, master, message[:], "example.com", time.now()))
	testing.expect(t, session_cache_put(&cache, &session))

	found := session_cache_lookup(&cache, "example.com", time.now())
	testing.expect(t, found != nil)
	if found == nil {
		return
	}
	message[4 + 15] = 9
	testing.expect(t, session_remember(found, master, message[:], "example.com", time.now()))
	testing.expect(t, session_cache_put(&cache, found))
	again := session_cache_lookup(&cache, "example.com", time.now())
	testing.expect(t, again == found)
	testing.expect(t, again != nil && again.usable)
	testing.expect(t, again != nil && bytes.equal(again.ticket[:again.ticket_len], []u8{1, 2, 3, 9}))
	copied: Session
	defer session_clear(&copied)
	testing.expect(t, session_cache_get(&cache, "example.com", time.now(), &copied))
	testing.expect(t, bytes.equal(copied.ticket[:copied.ticket_len], []u8{1, 2, 3, 9}))
}

@(test)
resumption_ticket_remember_refuses_early_data :: proc(t: ^testing.T) {
	conn := new(Conn)
	defer free(conn)
	session: Session
	defer session_clear(&session)
	conn.config.server_name = "example.com"
	conn.config.session = &session
	conn.config.remember_tickets = true
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x55
	}
	conn.application.have_resumption = true
	copy(conn.application.resumption_secret[:], master[:])
	conn.application.resumption_secret_size = len(master)
	nonce := []u8{7}
	ticket := []u8{1, 2, 3, 4}
	body := [?]u8{
		0, 0, 0, 100,
		0, 0, 0, 9,
		1, 7,
		0, 4, 1, 2, 3, 4,
		0, 8,
		0x00, 0x2a, 0x00, 0x04, 0x00, 0x00, 0x10, 0x00,
	}
	message: [4 + len(body)]u8
	message[0] = NEW_SESSION_TICKET_TYPE
	message[3] = u8(len(body))
	copy(message[4:], body[:])
	testing.expect_value(t, application_post_message(conn, message[:], true), nil)
	testing.expect(t, session.usable)
	testing.expect(t, session.saw_early_data)
	testing.expect_value(t, session.early_data_max, u32(0x1000))
	testing.expect_value(t, session.ticket_len, 4)
	testing.expect(t, bytes.equal(session.ticket[:4], ticket))
	expect_psk := session_psk(master, nonce)
	defer crypto.zero_explicit(&expect_psk, size_of(expect_psk))
	testing.expect(t, session.psk == expect_psk)
	keys, err := session_early_keys(&session)
	defer quic_direction_keys_clear(&keys)
	testing.expect_value(t, err, Error(Handshake_Error.Early_Data_Disabled))
	testing.expect(t, keys.secret == [32]u8{})

	kept := session.psk
	huge: [4 + 9 + 2 + (SESSION_TICKET_MAX+1) + 2]u8
	huge[0] = NEW_SESSION_TICKET_TYPE
	huge_body := 4 + 4 + 1 + 2 + (SESSION_TICKET_MAX+1) + 2
	huge[1] = u8(huge_body >> 16)
	huge[2] = u8(huge_body >> 8)
	huge[3] = u8(huge_body)
	huge[7] = 100
	huge[12] = 0
	huge[13], huge[14] = u8((SESSION_TICKET_MAX+1)>>8), u8((SESSION_TICKET_MAX+1)&255)
	testing.expect(t, !session_remember(&session, master, huge[:], "example.com", time.now()))
	testing.expect(t, session.usable && session.psk == kept && session.ticket_len == 4)
	crypto.zero_explicit(&kept, size_of(kept))
}

resumption_test_allow_get :: proc(method: string) -> bool {
	return method == "GET" || method == "HEAD"
}

resumption_test_count :: proc(user: rawptr) {
	if user != nil {
		(^int)(user)^ += 1
	}
}

resumption_test_nst :: proc(dst: []u8, lifetime: u32, ticket: []u8, early_max: u32) -> []u8 {
	if len(ticket) < 1 || len(ticket) > 64 {
		return nil
	}
	ext := 0
	if early_max > 0 {
		ext = 8
	}
	body := 4 + 4 + 1 + 1 + 2 + len(ticket) + 2 + ext
	if len(dst) < 4 + body {
		return nil
	}
	dst[0] = NEW_SESSION_TICKET_TYPE
	dst[1] = u8(body >> 16)
	dst[2] = u8(body >> 8)
	dst[3] = u8(body)
	dst[4] = u8(lifetime >> 24)
	dst[5] = u8(lifetime >> 16)
	dst[6] = u8(lifetime >> 8)
	dst[7] = u8(lifetime)
	dst[8], dst[9], dst[10], dst[11] = 0, 0, 0, 3
	dst[12] = 1
	dst[13] = ticket[0]
	at := 14
	dst[at] = u8(len(ticket) >> 8)
	dst[at + 1] = u8(len(ticket))
	at += 2
	copy(dst[at:], ticket)
	at += len(ticket)
	dst[at] = u8(ext >> 8)
	dst[at + 1] = u8(ext)
	at += 2
	if ext == 8 {
		dst[at], dst[at + 1], dst[at + 2], dst[at + 3] = 0x00, 0x2a, 0x00, 0x04
		dst[at + 4] = u8(early_max >> 24)
		dst[at + 5] = u8(early_max >> 16)
		dst[at + 6] = u8(early_max >> 8)
		dst[at + 7] = u8(early_max)
		at += 8
	}
	return dst[:at]
}

resumption_test_install :: proc(conn: ^Conn, shared: [32]u8, psk: []u8) {
	local := shared
	defer crypto.zero_explicit(&local, size_of(local))

	conn.server_parameters.cipher_suite = .TLS_AES_128_GCM_SHA256
	schedule_init(&conn.keys, .SHA256, psk)
	update_handshake_keys(&conn.keys, local[:])
	client_handshake_secrets_install(conn)
}

resumption_test_arm_flight :: proc(
	conn: ^Conn,
	dst: []u8,
	psk: []u8,
	accept_early: bool,
	encrypted_extensions: []u8 = nil,
	certificate_request: []u8 = nil,
	certificate: []u8 = nil,
) -> []u8 {
	sh_storage: [128]u8
	sh := resumption_test_server_hello(sh_storage[:], true)
	if sh == nil || len(sh) > len(conn.server_hello) {
		return nil
	}
	copy(conn.server_hello[:], sh)
	conn.server_hello_size = len(sh)
	conn.psk_selected = true
	shared: [32]u8
	shared[0] = 0x44
	hello := handshake_effective_client_hello(conn)
	secrets, derr := handshake_secrets_derive(
		shared,
		hello,
		conn.server_hello[:conn.server_hello_size],
		conn.retry_transcript[:conn.retry_transcript_size],
		psk,
	)
	defer crypto.zero_explicit(&secrets, size_of(secrets))
	if derr != nil {
		return nil
	}
	resumption_test_install(conn, shared, psk)
	ee := []u8{8, 0, 0, 2, 0, 0}
	if accept_early {
		ee = []u8{8, 0, 0, 6, 0, 4, 0x00, 0x2a, 0x00, 0x00}
	}
	if encrypted_extensions != nil {
		ee = encrypted_extensions
	}
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	transcript_update(&transcript, conn.retry_transcript[:conn.retry_transcript_size])
	transcript_update(&transcript, hello)
	transcript_update(&transcript, conn.server_hello[:conn.server_hello_size])
	transcript_update(&transcript, ee)
	transcript_update(&transcript, certificate_request)
	transcript_update(&transcript, certificate)
	hash := transcript_snapshot(&transcript)
	finished: [FINISHED_MESSAGE_SIZE]u8
	defer crypto.zero_explicit(&finished, size_of(finished))
	n, ferr := finished_encode(finished[:], secrets.server_traffic_secret, hash)
	size := len(ee) + len(certificate_request) + len(certificate) + n
	if ferr != nil || n != FINISHED_MESSAGE_SIZE || len(dst) < size {
		return nil
	}
	at := copy(dst, ee)
	at += copy(dst[at:], certificate_request)
	at += copy(dst[at:], certificate)
	copy(dst[at:], finished[:])
	return dst[:size]
}

resumption_test_pending :: proc(name: string, cache: ^Session_Cache, session: ^Session) -> ^Conn {
	conn := new(Conn)
	conn.phase = .Handshake_Pending
	conn.config.server_name = name
	conn.config.client_session_cache = cache
	conn.config.session = session
	return conn
}

@(test)
resumption_cache_resumes_isolates_and_expires :: proc(t: ^testing.T) {
	cache: Session_Cache
	defer session_cache_clear(&cache)
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x31
	}
	defer crypto.zero_explicit(&master, size_of(master))
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 3600, []u8{9, 8, 7, 6}, 0x1000)
	testing.expect(t, nst != nil)

	stored := new(Conn)
	defer free(stored)
	stored.config.server_name = "example.com"
	stored.config.client_session_cache = &cache
	stored.config.remember_tickets = true
	stored.peer_not_after = resumption_test_not_after()
	stored.application.have_resumption = true
	copy(stored.application.resumption_secret[:], master[:])
	stored.application.resumption_secret_size = len(master)
	testing.expect_value(t, application_post_message(stored, nst, true), nil)
	found := session_cache_lookup(&cache, "example.com", time.now())
	testing.expect(t, found != nil && found.usable && found.saw_early_data)
	testing.expect(t, session_cache_lookup(&cache, "other.example", time.now()) == nil)

	resume := resumption_test_pending("example.com", &cache, nil)
	defer free(resume)
	defer handshake_keys_clear(resume)
	testing.expect_value(t, engine_client_hello_prepare(resume), nil)
	testing.expect(t, resume.psk_offered && resume.offered_session == &resume.offered)
	testing.expect(t, resume.offered.psk == found.psk && resume.offered.ticket == found.ticket)
	hello := resume.client_hello[:resume.client_hello_size]
	testing.expect(t, resumption_extension_offset(hello, EXTENSION_EARLY_DATA) < 0)
	testing.expect(t, resumption_last_extension_offset(hello) == resumption_extension_offset(hello, EXTENSION_PRE_SHARED_KEY))
	refused, refused_err := session_early_keys(found)
	defer quic_direction_keys_clear(&refused)
	testing.expect_value(t, refused_err, Error(Handshake_Error.Early_Data_Disabled))
	bare, bare_err := engine_quic_early_packet_keys(found.psk)
	defer quic_direction_keys_clear(&bare)
	testing.expect_value(t, bare_err, Error(Handshake_Error.Early_Data_Disabled))

	flight_buf: [80]u8
	flight := resumption_test_arm_flight(resume, flight_buf[:], found.psk[:], false)
	testing.expect(t, flight != nil)
	resumed := engine_handshake_server_flight_verify(resume, flight)
	testing.expect_value(t, resumed, nil)
	testing.expect(t, !resume.early_offered && !resume.early_accepted)
	testing.expect(t, resume.peer_not_after == found.peer_not_after)

	other := resumption_test_pending("other.example", &cache, nil)
	defer free(other)
	testing.expect_value(t, engine_client_hello_prepare(other), nil)
	testing.expect(t, !other.psk_offered && other.offered_session == nil)

	mismatch := resumption_test_pending("example.com", &cache, nil)
	defer free(mismatch)
	defer handshake_keys_clear(mismatch)
	testing.expect_value(t, engine_client_hello_prepare(mismatch), nil)
	bad_flight := resumption_test_arm_flight(mismatch, flight_buf[:], found.psk[:], false)
	testing.expect(t, bad_flight != nil)
	bad_flight[len(bad_flight) - 1] ~= 0x01
	mismatch_err := engine_handshake_server_flight_verify(mismatch, bad_flight)
	testing.expect_value(t, mismatch_err, Error(Handshake_Error.Verification_Failed))

	declined := resumption_test_pending("example.com", &cache, nil)
	defer free(declined)
	defer handshake_keys_clear(declined)
	testing.expect_value(t, engine_client_hello_prepare(declined), nil)
	testing.expect(t, declined.psk_offered)
	declined_flight := resumption_test_arm_flight(declined, flight_buf[:], found.psk[:], false)
	testing.expect(t, declined_flight != nil)
	declined.psk_selected = false
	declined_err := engine_handshake_server_flight_verify(declined, declined_flight)
	testing.expect_value(t, declined_err, Error(Handshake_Error.Unexpected_Handshake_Message))

	expired: Session
	defer session_clear(&expired)
	past := time.time_add(time.now(), -2 * 3600 * time.Second)
	testing.expect(t, session_remember(&expired, master, nst, "example.com", past))
	testing.expect(t, !session_offerable(&expired, "example.com", time.now()))
	testing.expect(t, !session_cache_put(&cache, &expired))
	exp := resumption_test_pending("example.com", nil, &expired)
	defer free(exp)
	defer handshake_keys_clear(exp)
	testing.expect_value(t, engine_client_hello_prepare(exp), nil)
	testing.expect(t, !exp.psk_offered)
	exp_flight := resumption_test_arm_flight(exp, flight_buf[:], expired.psk[:], false)
	testing.expect(t, exp_flight != nil)
	exp_err := engine_handshake_server_flight_verify(exp, exp_flight)
	testing.expect_value(t, exp_err, Error(Hello_Error.Unsolicited_Extension))

	later := time.time_add(time.now(), 2 * 3600 * time.Second)
	testing.expect(t, session_cache_lookup(&cache, "example.com", later) == nil)
	testing.expect(t, session_cache_lookup(&cache, "example.com", time.now()) == nil)

	bound: Session_Cache
	defer session_cache_clear(&bound)
	names := [?]string {
		"a0.example", "a1.example", "a2.example", "a3.example",
		"a4.example", "a5.example", "a6.example", "a7.example", "a8.example",
	}
	for i in 0 ..< SESSION_CACHE_CAP + 1 {
		ticket := [?]u8{u8(i + 1), u8(i + 3)}
		message := resumption_test_nst(nst_buf[:], 3600, ticket[:], 0)
		temp: Session
		testing.expect(t, session_remember(&temp, master, message, names[i], time.now()))
		temp.verified = true
		temp.peer_not_after = resumption_test_not_after()
		testing.expect(t, session_cache_put(&bound, &temp))
		session_clear(&temp)
		testing.expect(t, !temp.usable)
	}
	testing.expect(t, session_cache_lookup(&bound, names[0], time.now()) == nil)
	kept := session_cache_lookup(&bound, names[SESSION_CACHE_CAP], time.now())
	prior := session_cache_lookup(&bound, names[1], time.now())
	testing.expect(t, kept != nil && prior != nil && kept != prior)
	testing.expect(t, kept.ticket[0] != prior.ticket[0])
	evicted := resumption_test_pending(names[0], &bound, nil)
	defer free(evicted)
	testing.expect_value(t, engine_client_hello_prepare(evicted), nil)
	testing.expect(t, !evicted.psk_offered)
	survivor := resumption_test_pending(names[SESSION_CACHE_CAP], &bound, nil)
	defer free(survivor)
	testing.expect_value(t, engine_client_hello_prepare(survivor), nil)
	testing.expect(t, survivor.psk_offered && survivor.offered_session == &survivor.offered)
	testing.expect(t, survivor.offered.ticket == kept.ticket)
}

resumption_test_cache_remember :: proc(cache: ^Session_Cache) -> ^Session {
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x31
	}
	defer crypto.zero_explicit(&master, size_of(master))
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 3600, []u8{9, 8, 7, 6}, 0x1000)
	stored := new(Conn)
	defer free(stored)
	stored.config.server_name = "example.com"
	stored.config.client_session_cache = cache
	stored.config.remember_tickets = true
	stored.peer_not_after = resumption_test_not_after()
	stored.application.have_resumption = true
	copy(stored.application.resumption_secret[:], master[:])
	stored.application.resumption_secret_size = len(master)
	if application_post_message(stored, nst, true) != nil {
		return nil
	}
	return session_cache_lookup(cache, "example.com", time.now())
}

@(test)
resumption_flight_refuses_certificate_messages :: proc(t: ^testing.T) {
	cache: Session_Cache
	defer session_cache_clear(&cache)
	found := resumption_test_cache_remember(&cache)
	testing.expect(t, found != nil)
	if found == nil {
		return
	}

	requested := resumption_test_pending("example.com", &cache, nil)
	defer free(requested)
	defer handshake_keys_clear(requested)
	testing.expect_value(t, engine_client_hello_prepare(requested), nil)
	testing.expect(t, requested.psk_offered)
	buf: [256]u8
	cr := SERVER_CERTIFICATE_REQUEST
	flight := resumption_test_arm_flight(requested, buf[:], found.psk[:], false, certificate_request = cr[:])
	testing.expect(t, flight != nil)
	request_err := engine_handshake_server_flight_verify(requested, flight)
	testing.expect_value(t, request_err, Error(Handshake_Error.Unexpected_Handshake_Message))

	certified := resumption_test_pending("example.com", &cache, nil)
	defer free(certified)
	defer handshake_keys_clear(certified)
	testing.expect_value(t, engine_client_hello_prepare(certified), nil)
	testing.expect(t, certified.psk_offered)
	certificate := []u8{11, 0, 0, 4, 0, 0, 0, 0}
	flight = resumption_test_arm_flight(certified, buf[:], found.psk[:], false, certificate = certificate)
	testing.expect(t, flight != nil)
	certificate_err := engine_handshake_server_flight_verify(certified, flight)
	testing.expect_value(t, certificate_err, Error(Handshake_Error.Unexpected_Handshake_Message))
}

@(test)
resumption_is_decided_when_the_client_hello_offers :: proc(t: ^testing.T) {
	cache: Session_Cache
	defer session_cache_clear(&cache)
	found := resumption_test_cache_remember(&cache)
	testing.expect(t, found != nil)
	if found == nil {
		return
	}

	conn := resumption_test_pending("example.com", &cache, nil)
	defer free(conn)
	defer handshake_keys_clear(conn)
	testing.expect_value(t, engine_client_hello_prepare(conn), nil)
	testing.expect(t, conn.psk_offered)
	buf: [256]u8
	flight := resumption_test_arm_flight(conn, buf[:], found.psk[:], false)
	testing.expect(t, flight != nil)
	conn.offered.received = time.time_add(time.now(), time.Hour)
	testing.expect(t, !session_offerable(&conn.offered, "example.com", time.now()))
	testing.expect_value(t, engine_handshake_server_flight_verify(conn, flight), nil)
	testing.expect(t, conn.peer_not_after == found.peer_not_after)
}

@(test)
resumption_alpn_may_change_without_early_data :: proc(t: ^testing.T) {
	policy := Early_Data_Policy {
		allow = resumption_test_allow_get,
	}
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x61
	}
	defer crypto.zero_explicit(&master, size_of(master))
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 3600, []u8{4, 5, 6, 7}, 4096)
	session: Session
	defer session_clear(&session)
	testing.expect(t, session_remember(&session, master, nst, "example.com", time.now()))
	session.verified = true
	session.peer_not_after = resumption_test_not_after()
	session.alpn_len = copy(session.alpn[:], "h2")
	protocols := []string{"h2", "http/1.1"}
	buf: [256]u8

	plain := resumption_test_pending("example.com", nil, &session)
	defer free(plain)
	defer handshake_keys_clear(plain)
	plain.config.next_protos = protocols
	testing.expect_value(t, engine_client_hello_prepare(plain), nil)
	testing.expect(t, plain.psk_offered && !plain.early_offered)
	http1 := []u8{8, 0, 0, 17, 0, 15, 0, 16, 0, 11, 0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	flight := resumption_test_arm_flight(plain, buf[:], session.psk[:], false, encrypted_extensions = http1)
	testing.expect(t, flight != nil)
	testing.expect_value(t, engine_handshake_server_flight_verify(plain, flight), nil)
	testing.expect_value(t, string(plain.alpn_selected[:plain.alpn_selected_size]), "http/1.1")

	early := resumption_test_pending("example.com", nil, &session)
	defer free(early)
	defer handshake_keys_clear(early)
	early.config.next_protos = protocols
	early.config.early_data = &policy
	testing.expect_value(t, engine_client_hello_prepare(early), nil)
	testing.expect(t, early.psk_offered && early.early_offered)
	http1_early := []u8 {
		8, 0, 0, 21, 0, 19, 0, 16, 0, 11, 0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1', 0, 42, 0, 0,
	}
	flight = resumption_test_arm_flight(early, buf[:], session.psk[:], false, encrypted_extensions = http1_early)
	testing.expect(t, flight != nil)
	early_err := engine_handshake_server_flight_verify(early, flight)
	testing.expect_value(t, early_err, Error(Handshake_Error.Malformed_Message))
}

@(test)
resumption_rejected_early_data_does_not_apply_twice :: proc(t: ^testing.T) {
	policy := Early_Data_Policy {
		allow = resumption_test_allow_get,
	}
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x61
	}
	defer crypto.zero_explicit(&master, size_of(master))
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 3600, []u8{4, 5, 6, 7}, 4096)
	session: Session
	defer session_clear(&session)
	testing.expect(t, session_remember(&session, master, nst, "example.com", time.now()))
	testing.expect(t, session.saw_early_data && session.early_data_max == 4096)
	session.verified = true
	session.peer_not_after = resumption_test_not_after()

	plain := resumption_test_pending("example.com", nil, &session)
	defer free(plain)
	testing.expect_value(t, engine_client_hello_prepare(plain), nil)
	testing.expect(t, plain.psk_offered && !plain.early_offered)
	plain_hello := plain.client_hello[:plain.client_hello_size]
	testing.expect(t, resumption_extension_offset(plain_hello, EXTENSION_EARLY_DATA) < 0)
	disabled, disabled_err := session_early_keys(&session, nil, plain_hello)
	defer quic_direction_keys_clear(&disabled)
	testing.expect_value(t, disabled_err, Error(Handshake_Error.Early_Data_Disabled))
	packet_disabled, packet_err := engine_quic_early_packet_keys(session.psk, nil, plain_hello)
	defer quic_direction_keys_clear(&packet_disabled)
	testing.expect_value(t, packet_err, Error(Handshake_Error.Early_Data_Disabled))

	rejected := resumption_test_pending("example.com", nil, &session)
	defer free(rejected)
	defer handshake_keys_clear(rejected)
	rejected.config.early_data = &policy
	testing.expect_value(t, engine_client_hello_prepare(rejected), nil)
	testing.expect(t, rejected.early_offered)
	rejected_hello := rejected.client_hello[:rejected.client_hello_size]
	testing.expect(t, resumption_extension_offset(rejected_hello, EXTENSION_EARLY_DATA) > 0)
	testing.expect(t, resumption_last_extension_offset(rejected_hello) == resumption_extension_offset(rejected_hello, EXTENSION_PRE_SHARED_KEY))
	early_keys, early_err := session_early_keys(&session, &policy, rejected_hello)
	defer quic_direction_keys_clear(&early_keys)
	testing.expect_value(t, early_err, nil)
	testing.expect(t, crypto.is_zero_constant_time(early_keys.key[:]) == 0)
	again, again_err := session_early_keys(&session, &policy, rejected_hello)
	defer quic_direction_keys_clear(&again)
	testing.expect_value(t, again_err, nil)
	testing.expect(t, again.key == early_keys.key && again.iv == early_keys.iv)
	other_keys, other_err := session_early_keys(&session, &policy, plain_hello)
	defer quic_direction_keys_clear(&other_keys)
	testing.expect_value(t, other_err, Error(Handshake_Error.Early_Data_Disabled))

	flight_buf: [80]u8
	flight := resumption_test_arm_flight(rejected, flight_buf[:], session.psk[:], false)
	testing.expect(t, flight != nil)
	rejected_err := engine_handshake_server_flight_verify(rejected, flight)
	testing.expect_value(t, rejected_err, nil)
	testing.expect(t, rejected.early_rejected && !rejected.early_accepted)
	effects := 0
	testing.expect_value(t, connection_early_data_apply(rejected, "GET", resumption_test_count, &effects), .Deferred)
	testing.expect_value(t, effects, 0)
	testing.expect_value(t, connection_early_data_fallback(rejected, "GET", resumption_test_count, &effects), .Applied)
	testing.expect_value(t, effects, 1)
	testing.expect_value(t, connection_early_data_fallback(rejected, "GET", resumption_test_count, &effects), .None)
	testing.expect_value(t, connection_early_data_apply(rejected, "GET", resumption_test_count, &effects), .None)
	testing.expect_value(t, effects, 1)

	mutated := resumption_test_pending("example.com", nil, &session)
	defer free(mutated)
	defer handshake_keys_clear(mutated)
	mutated.config.early_data = &policy
	testing.expect_value(t, engine_client_hello_prepare(mutated), nil)
	mutated_flight := resumption_test_arm_flight(mutated, flight_buf[:], session.psk[:], false)
	testing.expect(t, mutated_flight != nil)
	mutated_err := engine_handshake_server_flight_verify(mutated, mutated_flight)
	testing.expect_value(t, mutated_err, nil)
	posts := 0
	testing.expect_value(t, connection_early_data_apply(mutated, "POST", resumption_test_count, &posts), .Deferred)
	testing.expect_value(t, posts, 0)
	testing.expect_value(t, connection_early_data_fallback(mutated, "POST", resumption_test_count, &posts), .Applied)
	testing.expect_value(t, posts, 1)
	testing.expect_value(t, connection_early_data_fallback(mutated, "POST", resumption_test_count, &posts), .None)
	testing.expect_value(t, posts, 1)

	accepted := resumption_test_pending("example.com", nil, &session)
	defer free(accepted)
	defer handshake_keys_clear(accepted)
	accepted.config.early_data = &policy
	testing.expect_value(t, engine_client_hello_prepare(accepted), nil)
	second, second_err := session_early_keys(&session, &policy, accepted.client_hello[:accepted.client_hello_size])
	defer quic_direction_keys_clear(&second)
	testing.expect_value(t, second_err, nil)
	testing.expect(t, second.key != early_keys.key)
	accepted_flight := resumption_test_arm_flight(accepted, flight_buf[:], session.psk[:], true)
	testing.expect(t, accepted_flight != nil)
	accepted_err := engine_handshake_server_flight_verify(accepted, accepted_flight)
	testing.expect_value(t, accepted_err, nil)
	testing.expect(t, accepted.early_accepted && !accepted.early_rejected)
	once := 0
	testing.expect_value(t, connection_early_data_apply(accepted, "GET", resumption_test_count, &once), .Applied)
	testing.expect_value(t, once, 1)
	testing.expect_value(t, connection_early_data_fallback(accepted, "GET", resumption_test_count, &once), .None)
	testing.expect_value(t, connection_early_data_apply(accepted, "GET", resumption_test_count, &once), .None)
	testing.expect_value(t, once, 1)

	retried := resumption_test_pending("example.com", nil, &session)
	defer free(retried)
	retried.config.early_data = &policy
	testing.expect_value(t, engine_client_hello_prepare(retried), nil)
	testing.expect(t, retried.early_offered)
	cookie := []u8{0x11, 0x22}
	hrr := []u8{2, 0, 0, 4, 9, 8, 7, 6}
	testing.expect_value(t, client_hello_retry_prepare(retried, hrr, cookie), nil)
	ch2 := retried.retry_client_hello[:retried.retry_client_hello_size]
	testing.expect(t, resumption_extension_offset(ch2, EXTENSION_EARLY_DATA) < 0)
	testing.expect(t, retried.early_rejected && !retried.early_offered)
	retry_effects := 0
	testing.expect_value(t, connection_early_data_apply(retried, "GET", resumption_test_count, &retry_effects), .Deferred)
	testing.expect_value(t, retry_effects, 0)
	testing.expect_value(t, connection_early_data_fallback(retried, "GET", resumption_test_count, &retry_effects), .Applied)
	testing.expect_value(t, retry_effects, 1)
	testing.expect_value(t, connection_early_data_fallback(retried, "GET", resumption_test_count, &retry_effects), .None)
	testing.expect_value(t, retry_effects, 1)
}

Replay_Attempt :: struct {
	owner:    ^Anti_Replay,
	identity: [32]u8,
	result:   Anti_Replay_Error,
}

@(test)
anti_replay_atomic_reservation_expiry_and_capacity :: proc(t: ^testing.T) {
	owner: Anti_Replay
	testing.expect_value(t, engine_anti_replay_init(&owner, 1), .None)
	defer anti_replay_close(&owner)
	attempts: [16]Replay_Attempt
	workers: [16]^thread.Thread
	for &attempt, i in attempts {
		attempt.owner = &owner
		attempt.identity[0] = 7
		workers[i] = thread.create_and_start_with_poly_data(
			&attempt,
			proc(a: ^Replay_Attempt) {a.result = anti_replay_reserve(a.owner, a.identity, 200, 100)},
		)
	}
	success := 0
	for worker in workers {thread.join(worker); thread.destroy(worker)}
	for attempt in attempts {
		if attempt.result == .None {
			success += 1
		}
		else {
			testing.expect_value(t, attempt.result, .Replayed)
		}
	}
	testing.expect_value(t, success, 1)
	other: [32]u8
	other[0] = 8
	testing.expect_value(t, anti_replay_reserve(&owner, other, 300, 101), .Capacity)
	testing.expect_value(t, anti_replay_reserve(&owner, other, 300, 200), .None)
	testing.expect_value(t, anti_replay_reserve(&owner, other, 301, 199), .Clock)
	anti_replay_close(&owner)
	testing.expect_value(t, anti_replay_reserve(&owner, other, 300, 200), .Closed)
}

early_test_compatible :: proc(previous, current: []u8) -> bool {return string(previous) == string(current)}

early_test_allow :: proc(method: string) -> bool {return method == "GET"}

early_test_hello :: proc(dst: []u8, session: ^Session, scope: Quic_Session_Scope, early: bool) -> []u8 {
	private: [32]u8
	private[0] = 3
	hello := Client_Hello {
		server_name    = "localhost",
		alpn_protocols = []string{"h3"},
	}
	x25519.scalarmult_basepoint(hello.x25519_public_key[:], private[:])
	crypto.zero_explicit(&private, size_of(private))
	n, e := engine_client_hello_encode(dst, hello)
	assert(e == nil)
	layout, valid := client_hello_layout_decode(dst[:n])
	assert(valid)
	dst[n], dst[n + 1], dst[n + 2], dst[n + 3], dst[n + 4] = 0, 57, 0, 1, 0
	n += 5
	retry_put_u24(dst, 1, n - 4)
	retry_put_u16(dst, layout.extensions_length_offset, u16(layout.extensions_size + 5))
	size, error := engine_quic_client_hello_offer(dst, n, session, scope, time.now(), early)
	assert(error == nil)
	return dst[:size]
}

early_test_admit :: proc(
	owner: ^Server_Handshake,
	config: Server_Handshake_Config,
	identity: ^Certificate,
	hello: []u8,
	now: time.Time,
) -> Error {
	assert(engine_server_handshake_init(owner, config, context.allocator) == nil)
	_, _, e := engine_server_handshake_feed(owner, .Initial, hello)
	if e != nil {
		return e
	}
	event, _ := engine_server_handshake_peek(owner)
	assert(event.kind == .Peer_Parameters)
	assert(
		engine_server_handshake_select_parameters(
			owner,
			event.id,
			{mode = .QUIC, next_protos = []string{"h3"}, quic_transport_parameters = []u8{0}},
		) ==
		nil,
	)
	return engine_server_handshake_start_flight(owner, identity, now)
}

early_test_ticket :: proc(
	identity: ^Certificate,
	config: Server_Handshake_Config,
	scope: Quic_Session_Scope,
) -> Session {
	owner: Server_Handshake
	defer engine_server_handshake_destroy(&owner)
	bytes: [4096]u8
	hello := early_test_hello(bytes[:], nil, scope, false)
	assert(early_test_admit(&owner, config, identity, hello, time.now()) == nil)
	for _ in 0 ..< 100 {
		event, _ := engine_server_handshake_peek(&owner)
		if event.kind == .None {
			break
		}
		assert(event.kind != .Fatal)
		assert(engine_server_handshake_accept(&owner, event.id) == nil)
	}
	master := owner._resumption.master
	defer crypto.zero_explicit(&master, size_of(master))
	finished: [36]u8
	_, e := finished_encode(finished[:], server_test_client_secret(&owner), transcript_snapshot(&owner._transcript))
	assert(e == nil)
	transcript := owner._transcript
	transcript_update(&transcript, finished[:])
	hash := transcript_snapshot(&transcript)
	secret: [32]u8
	schedule_expand(.SHA256, master[:], "res master", hash[:], secret[:])
	defer crypto.zero_explicit(&secret, size_of(secret))
	_, _, fe := engine_server_handshake_feed(&owner, .Handshake, finished[:])
	assert(fe == nil)
	event, _ := engine_server_handshake_peek(&owner)
	assert(event.kind == .Handshake_Bytes && event.level == .Application)
	session: Session
	scope := scope
	if time.to_unix_nanoseconds(scope.peer_not_after) == 0 {
		scope.peer_not_after = resumption_test_not_after()
	}
	assert(engine_quic_session_remember(&session, secret, event.bytes, scope, time.now()) == nil)
	assert(engine_server_handshake_accept(&owner, event.id) == nil)
	event, _ = engine_server_handshake_peek(&owner)
	assert(event.kind == .Complete)
	assert(engine_server_handshake_accept(&owner, event.id) == nil)
	return session
}

@(test)
quic_early_ticket_real_binder_replay_age_profile_and_capacity :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	for mode in 0 ..< 7 {
		keys: Server_Ticket_Keys
		assert(engine_server_ticket_keys_init(&keys) == .None)
		defer server_ticket_keys_close(&keys)
		replay: Anti_Replay
		assert(engine_anti_replay_init(&replay, 1) == .None)
		defer anti_replay_close(&replay)
		profile := [1]u8{1}
		early := Server_Early_Data_Config {
			replay     = &replay,
			profile    = profile[:],
			compatible = early_test_compatible,
			max_age    = time.Minute,
		}
		tickets := Server_Ticket_Config {
			keys         = &keys,
			lifetime     = time.Hour,
			policy_epoch = 1,
			early_data   = &early,
		}
		config := SERVER_HANDSHAKE_DEFAULT_CONFIG
		config.tickets = &tickets
		scope := Quic_Session_Scope {
			server_name = "localhost",
			profile     = profile[:],
		}
		session := early_test_ticket(identity, config, scope)
		defer session_clear(&session)
		testing.expect(t, session.saw_early_data && session.early_data_max == max(u32))
		if mode == 1 {
			profile[0] = 2
		}
		if mode == 3 {
			token: [32]u8
			token[0] = 9
			assert(
				anti_replay_reserve(
					&replay,
					token,
					time.to_unix_seconds(time.now()) + 600,
					time.to_unix_seconds(time.now()),
				) ==
				.None,
			)
		}
		if mode == 4 {
			tickets.early_data = nil
		}
		if mode == 5 {
			assert(engine_server_ticket_keys_rotate(&keys, time.now()) == .None)
			assert(engine_server_ticket_keys_rotate(&keys, time.now()) == .None)
		}
		bytes: [4096]u8
		hello := early_test_hello(bytes[:], &session, scope, true)
		if mode == 6 {
			hello[len(hello) - 1] ~= 1
		}
		now := time.now()
		if mode == 2 {
			now = time.time_add(now, 80 * time.Second)
		}
		owner: Server_Handshake
		error := early_test_admit(&owner, config, identity, hello, now)
		if mode == 6 {
			testing.expect_value(t, error, .Binder_Failed)
		} else {
			testing.expect_value(t, error, nil)
			testing.expect_value(t, owner._resumed, mode != 5)
			testing.expect_value(t, server_handshake_early_accepted(&owner), mode == 0)
			if mode == 0 {
				event, _ := engine_server_handshake_peek(&owner)
				testing.expect_value(t, event.kind, .Early_Traffic_Secret)
				secret, valid := session_early_secret(&session)
				assert(valid)
				policy := Early_Data_Policy {
					allow = early_test_allow,
				}
				expected, ke := engine_quic_early_packet_keys(secret, &policy, hello)
				assert(ke == nil)
				testing.expect_value(t, string(event.secret), string(expected.secret[:]))
				crypto.zero_explicit(&secret, size_of(secret))
				quic_direction_keys_clear(&expected)
				assert(engine_server_handshake_accept(&owner, event.id) == nil)
				testing.expect(t, crypto.is_zero_constant_time(owner._resumption.early_secret[:]) == 1)
			}
		}
		engine_server_handshake_abort(&owner)
		engine_server_handshake_destroy(&owner)
		testing.expect_value(t, owner._stats.live_bytes, 0)
		if mode == 0 || mode == 6 {
			if mode == 6 {
				hello[len(hello) - 1] ~= 1
			}
			next: Server_Handshake
			testing.expect_value(t, early_test_admit(&next, config, identity, hello, time.now()), nil)
			testing.expect_value(t, server_handshake_early_accepted(&next), mode == 6)
			engine_server_handshake_destroy(&next)
		}
	}
}

@(test)
mutual_tls_rejects_nil_certificates_and_anonymous_resumption_cache :: proc(t: ^testing.T) {
	owner := mtls_store(t, #load("../../tests/testdata/mtls/client.pem"), #load("../../tests/testdata/mtls/client-key.pem"))
	defer certificate_destroy(owner)
	testing.expect_value(t, engine_config_validate({certificates = {nil}}), .Invalid_Client_Certificate)
	testing.expect_value(t, engine_config_validate({certificates = {owner, nil}}), .Invalid_Client_Certificate)
	session := Session {
		usable       = true,
		name_len     = 9,
		ticket_len   = 1,
		lifetime_sec = 3600,
		received     = time.now(),
		verified       = true,
		peer_not_after = resumption_test_not_after(),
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
	owners := [1]^Certificate{owner}
	conn := Conn {
		config = {
			server_name = "localhost",
			certificates = owners[:],
			session = &session,
			client_session_cache = &cache,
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
	session.client_identity = conn.session_identity
	session.has_client_identity = true
	conn.config.session = &session
	testing.expect(t, session_resume_candidate(&conn, time.now()) == &session)
	different := mtls_store(t, #load("../../tests/testdata/mtls/client-large.pem"), #load("../../tests/testdata/mtls/client-large-key.pem"))
	defer certificate_destroy(different)
	owners[0] = different
	testing.expect(t, session_resume_candidate(&conn, time.now()) == nil)
	owners[0] = owner
	malformed := session
	malformed.alpn_len = 256
	testing.expect(t, !session_offerable(&malformed, "localhost", time.now()))
	conn.config.certificates = nil
	conn.client_auth_used = true
	conn.config.client_session_cache = nil
	conn.config.session = &session
	testing.expect(t, session_resume_candidate(&conn, time.now()) == nil)
	resumption_capture(&conn)
	testing.expect(t, conn.have_resumption_master)
	testing.expect_value(t, cache, before)
}

@(test)
resumption_offered_session_survives_cache_changes :: proc(t: ^testing.T) {
	cache: Session_Cache
	defer session_cache_clear(&cache)
	first := resumption_test_session("example.com")
	defer session_clear(&first)
	testing.expect(t, session_cache_put(&cache, &first))

	conn := resumption_test_pending("example.com", &cache, nil)
	defer free(conn)
	defer handshake_keys_clear(conn)
	testing.expect_value(t, engine_client_hello_prepare(conn), nil)
	testing.expect(t, conn.psk_offered)

	second := resumption_test_session("example.com")
	defer session_clear(&second)
	second.psk[0] = 0xee
	second.ticket[0] = 0x55
	testing.expect(t, session_cache_put(&cache, &second))
	psk := handshake_selected_psk(conn, true)
	testing.expect(t, psk != nil && bytes.equal(psk, first.psk[:]))

	session_cache_clear(&cache)
	psk = handshake_selected_psk(conn, true)
	testing.expect(t, psk != nil && bytes.equal(psk, first.psk[:]))

	handshake_keys_clear(conn)
	testing.expect(t, conn.offered_session == nil && !conn.offered.usable)
	testing.expect(t, crypto.is_zero_constant_time(conn.offered.psk[:]) == 1)
}

Cache_Worker :: struct {
	cache:  ^Session_Cache,
	writer: bool,
	torn:   int,
}

@(test)
resumption_cache_is_safe_for_concurrent_use :: proc(t: ^testing.T) {
	cache: Session_Cache
	defer session_cache_clear(&cache)
	workers: [4]Cache_Worker
	threads: [4]^thread.Thread
	for &worker, i in workers {
		worker.cache = &cache
		worker.writer = i % 2 == 0
		threads[i] = thread.create_and_start_with_poly_data(&worker, proc(w: ^Cache_Worker) {
			session := resumption_test_session("example.com")
			defer session_clear(&session)
			got: Session
			defer session_clear(&got)
			for round in 0 ..< 2000 {
				if w.writer {
					value := u8(round)
					for j in 0 ..< 32 {
						session.psk[j] = value
					}
					session.ticket[0] = value
					session_cache_put(w.cache, &session)
				} else if session_cache_get(w.cache, "example.com", time.now(), &got) {
					for j in 0 ..< 32 {
						if got.psk[j] != got.ticket[0] {
							w.torn += 1
							break
						}
					}
				}
			}
		})
	}
	for th in threads {
		thread.join(th)
		thread.destroy(th)
	}
	for worker in workers {
		testing.expect_value(t, worker.torn, 0)
	}
	missing: Session
	testing.expect(t, !session_cache_get(&cache, "other.example", time.now(), &missing))
	testing.expect(t, !missing.usable)
}

@(test)
resumption_unverified_session_is_not_resumed_by_a_verifying_client :: proc(t: ^testing.T) {
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x37
	}
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 3600, []u8{1, 2, 3, 4}, 0)
	for stored_skips in ([]bool{true, false}) {
		cache: Session_Cache
		defer session_cache_clear(&cache)
		stored := new(Conn)
		defer free(stored)
		stored.config.server_name = "example.com"
		stored.config.client_session_cache = &cache
		stored.config.remember_tickets = true
		stored.config.insecure_skip_verify = stored_skips
		stored.peer_not_after = resumption_test_not_after()
		stored.application.have_resumption = true
		copy(stored.application.resumption_secret[:], master[:])
		stored.application.resumption_secret_size = len(master)
		testing.expect_value(t, application_post_message(stored, nst, true), nil)
		found := session_cache_lookup(&cache, "example.com", time.now())
		testing.expect(t, found != nil && found.verified == !stored_skips)
		if found != nil {
			expected_not_after: time.Time
			if !stored_skips {
				expected_not_after = resumption_test_not_after()
			}
			testing.expect(t, found.peer_not_after == expected_not_after)
		}

		verifying := resumption_test_pending("example.com", &cache, nil)
		defer free(verifying)
		defer handshake_keys_clear(verifying)
		testing.expect_value(t, engine_client_hello_prepare(verifying), nil)
		testing.expect_value(t, verifying.psk_offered, !stored_skips)

		skipping := resumption_test_pending("example.com", &cache, nil)
		defer free(skipping)
		defer handshake_keys_clear(skipping)
		skipping.config.insecure_skip_verify = true
		testing.expect_value(t, engine_client_hello_prepare(skipping), nil)
		testing.expect(t, skipping.psk_offered)
	}
}

@(test)
resumption_is_not_offered_under_other_root_cas :: proc(t: ^testing.T) {
	cache: Session_Cache
	defer session_cache_clear(&cache)
	root_a := x509.Certificate {
		raw = []u8{0x30, 1, 0xaa},
	}
	root_b := x509.Certificate {
		raw = []u8{0x30, 1, 0xbb},
	}
	roots_a := []^x509.Certificate{&root_a}
	roots_b := []^x509.Certificate{&root_b}

	master: [32]u8
	for i in 0 ..< 32 {master[i] = 0x42}
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 3600, []u8{9, 8, 7, 6}, 0)
	stored := new(Conn)
	defer free(stored)
	stored.config.server_name = "example.com"
	stored.config.root_cas = roots_a
	stored.peer_not_after = resumption_test_not_after()
	stored.config.client_session_cache = &cache
	stored.config.remember_tickets = true
	testing.expect(t, session_resume_candidate(stored, time.now()) == nil)
	stored.application.have_resumption = true
	copy(stored.application.resumption_secret[:], master[:])
	stored.application.resumption_secret_size = len(master)
	testing.expect_value(t, application_post_message(stored, nst, true), nil)
	testing.expect(t, session_cache_lookup(&cache, "example.com", time.now()) != nil)

	for roots, i in ([][]^x509.Certificate{roots_a, roots_b, nil}) {
		conn := resumption_test_pending("example.com", &cache, nil)
		defer free(conn)
		defer handshake_keys_clear(conn)
		conn.config.root_cas = roots
		testing.expect_value(t, engine_client_hello_prepare(conn), nil)
		testing.expectf(t, conn.psk_offered == (i == 0), "roots %d: psk offered %v", i, conn.psk_offered)
		hello := conn.client_hello[:conn.client_hello_size]
		testing.expect_value(t, resumption_extension_offset(hello, EXTENSION_PRE_SHARED_KEY) >= 0, i == 0)
	}
}

@(test)
resumption_is_not_offered_once_the_server_certificate_expired :: proc(t: ^testing.T) {
	session := resumption_test_session("example.com")
	defer session_clear(&session)
	session.lifetime_sec = 86400
	now := time.now()

	session.peer_not_after = time.time_add(now, time.Hour)
	testing.expect(t, session_offerable(&session, "example.com", now))
	fresh := resumption_test_pending("example.com", nil, &session)
	defer free(fresh)
	defer handshake_keys_clear(fresh)
	testing.expect_value(t, engine_client_hello_prepare(fresh), nil)
	testing.expect(t, fresh.psk_offered)

	session.peer_not_after = time.time_add(now, -time.Second)
	testing.expect(t, !session_offerable(&session, "example.com", now))
	expired := resumption_test_pending("example.com", nil, &session)
	defer free(expired)
	defer handshake_keys_clear(expired)
	testing.expect_value(t, engine_client_hello_prepare(expired), nil)
	testing.expect(t, !expired.psk_offered && expired.offered_session == nil)

	session.peer_not_after = {}
	testing.expect(t, !session_offerable(&session, "example.com", now))

	session.verified = false
	testing.expect(t, session_offerable(&session, "example.com", now))
	skipping := resumption_test_pending("example.com", nil, &session)
	defer free(skipping)
	defer handshake_keys_clear(skipping)
	skipping.config.insecure_skip_verify = true
	testing.expect_value(t, engine_client_hello_prepare(skipping), nil)
	testing.expect(t, skipping.psk_offered)
	session.verified = true

	cache: Session_Cache
	defer session_cache_clear(&cache)
	testing.expect(t, !session_cache_put(&cache, &session))
	session.peer_not_after = time.time_add(time.now(), -time.Second)
	testing.expect(t, !session_cache_put(&cache, &session))
	testing.expect(t, session_cache_lookup(&cache, "example.com", time.now()) == nil)
	session.peer_not_after = time.time_add(time.now(), time.Hour)
	testing.expect(t, session_cache_put(&cache, &session))
	testing.expect(t, session_cache_lookup(&cache, "example.com", time.now()) != nil)
	later := time.time_add(time.now(), 2 * time.Hour)
	copied: Session
	defer session_clear(&copied)
	testing.expect(t, !session_cache_get(&cache, "example.com", later, &copied))
	testing.expect(t, !cache.live[0] && !cache.slots[0].usable)
}

@(test)
resumption_quic_session_is_not_offered_once_the_server_certificate_expired :: proc(t: ^testing.T) {
	master: [32]u8
	for i in 0 ..< 32 {
		master[i] = 0x5a
	}
	defer crypto.zero_explicit(&master, size_of(master))
	nst_buf: [128]u8
	nst := resumption_test_nst(nst_buf[:], 86400, []u8{1, 2, 3, 4}, 0)
	testing.expect(t, nst != nil)
	now := time.now()
	scope := Quic_Session_Scope {
		server_name = "example.com",
		port        = 443,
	}
	session: Session
	defer session_clear(&session)
	testing.expect_value(t, engine_quic_session_remember(&session, master, nst, scope, now), Error(General_Error.Invalid_Input))
	testing.expect(t, !session.usable)

	scope.peer_not_after = time.time_add(now, time.Hour)
	testing.expect_value(t, engine_quic_session_remember(&session, master, nst, scope, now), nil)
	testing.expect(t, session.peer_not_after == scope.peer_not_after)
	testing.expect(t, quic_session_scope_matches(&session, scope, now))

	later := time.time_add(now, 2 * time.Hour)
	testing.expect(t, !quic_session_scope_matches(&session, scope, later))
	hello: [MAX_CLIENT_HELLO_SIZE]u8
	_, offer_err := engine_quic_client_hello_offer(hello[:], 0, &session, scope, later)
	testing.expect_value(t, offer_err, Error(General_Error.Invalid_Input))
}

@(test)
session_remember_drops_tickets_of_zero_or_over_seven_days :: proc(t: ^testing.T) {
	master: [32]u8
	for &b, i in master {b = u8(i + 1)}
	for c in ([]struct {
			lifetime: u32,
			kept:     bool,
		}{{0, false}, {1, true}, {604800, true}, {604801, false}, {max(u32), false}}) {
		session: Session
		defer session_clear(&session)
		storage: [64]u8
		nst := resumption_test_nst(storage[:], c.lifetime, []u8{1, 2, 3, 4}, 0)
		testing.expectf(t, session_remember(&session, master, nst, "example.com", time.now()) == c.kept, "%d", c.lifetime)
		testing.expectf(t, session.usable == c.kept, "%d", c.lifetime)
	}
}

Early_Replay_Server :: struct {
	keys:    Server_Ticket_Keys,
	replay:  Anti_Replay,
	profile: [1]u8,
	early:   Server_Early_Data_Config,
	tickets: Server_Ticket_Config,
	config:  Server_Handshake_Config,
	scope:   Quic_Session_Scope,
	session: Session,
	bytes:   [4096]u8,
	hello:   []u8,
}

early_replay_server :: proc(s: ^Early_Replay_Server, identity: ^Certificate, no_anti_replay: bool) {
	assert(engine_server_ticket_keys_init(&s.keys) == .None)
	s.profile = {1}
	s.early = {
		no_anti_replay = no_anti_replay,
		profile        = s.profile[:],
		compatible     = early_test_compatible,
		max_age        = time.Minute,
	}
	if !no_anti_replay {
		assert(engine_anti_replay_init(&s.replay) == .None)
		s.early.replay = &s.replay
	}
	s.tickets = {
		keys         = &s.keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &s.early,
	}
	s.config = SERVER_HANDSHAKE_DEFAULT_CONFIG
	s.config.tickets = &s.tickets
	s.scope = {
		server_name = "localhost",
		profile     = s.profile[:],
	}
	s.session = early_test_ticket(identity, s.config, s.scope)
	s.hello = early_test_hello(s.bytes[:], &s.session, s.scope, true)
}

early_replay_server_close :: proc(s: ^Early_Replay_Server) {
	session_clear(&s.session)
	anti_replay_close(&s.replay)
	server_ticket_keys_close(&s.keys)
}

early_replay_admit :: proc(t: ^testing.T, s: ^Early_Replay_Server, identity: ^Certificate, now: time.Time) -> (resumed, early: bool) {
	owner: Server_Handshake
	defer engine_server_handshake_destroy(&owner)
	defer engine_server_handshake_abort(&owner)
	testing.expect_value(t, early_test_admit(&owner, s.config, identity, s.hello, now), nil)
	return owner._resumed, server_handshake_early_accepted(&owner)
}

@(test)
quic_early_ticket_without_anti_replay_is_accepted_again_inside_the_freshness_window :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	s := new(Early_Replay_Server)
	defer free(s)
	early_replay_server(s, identity, true)
	defer early_replay_server_close(s)
	testing.expect(t, server_ticket_config_valid(&s.tickets))
	testing.expect(t, s.early.replay == nil)
	testing.expect(t, !s.replay._initialized && s.replay._entries == nil)
	now := time.now()
	for attempt in 0 ..< 3 {
		resumed, early := early_replay_admit(t, s, identity, now)
		testing.expectf(t, resumed && early, "use %d of one ticket: resumed %v early %v", attempt, resumed, early)
	}
	resumed, early := early_replay_admit(t, s, identity, time.time_add(now, 20 * time.Second))
	testing.expectf(t, resumed && !early, "an age 20 s off: resumed %v early %v", resumed, early)
	resumed, early = early_replay_admit(t, s, identity, time.time_add(now, 80 * time.Second))
	testing.expectf(t, resumed && !early, "a ticket past max_age: resumed %v early %v", resumed, early)
}

@(test)
quic_early_ticket_with_the_default_anti_replay_table_is_accepted_once :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	s := new(Early_Replay_Server)
	defer free(s)
	early_replay_server(s, identity, false)
	defer early_replay_server_close(s)
	testing.expect(t, server_ticket_config_valid(&s.tickets))
	testing.expect_value(t, len(s.replay._entries), 1024)
	now := time.now()
	resumed, early := early_replay_admit(t, s, identity, now)
	testing.expectf(t, resumed && early, "the first use: resumed %v early %v", resumed, early)
	for attempt in 1 ..< 3 {
		resumed, early = early_replay_admit(t, s, identity, now)
		testing.expectf(t, resumed && !early, "use %d of one ticket: resumed %v early %v", attempt, resumed, early)
	}
}

@(test)
server_early_data_config_turns_the_anti_replay_table_off_only_by_name :: proc(t: ^testing.T) {
	replay: Anti_Replay
	assert(engine_anti_replay_init(&replay, 1) == .None)
	defer anti_replay_close(&replay)
	unopened: Anti_Replay
	profile := [1]u8{1}
	Row :: struct {
		replay:         ^Anti_Replay,
		no_anti_replay: bool,
		valid:          bool,
	}
	rows := [?]Row {
		{&replay, false, true},
		{nil, false, false},
		{&unopened, false, false},
		{nil, true, true},
		{&replay, true, false},
		{&unopened, true, false},
	}
	for row, index in rows {
		config := Server_Early_Data_Config {
			replay         = row.replay,
			no_anti_replay = row.no_anti_replay,
			profile        = profile[:],
			compatible     = early_test_compatible,
			max_age        = time.Minute,
		}
		testing.expectf(t, server_early_data_config_valid(&config) == row.valid, "row %d", index)
	}
	zero: Server_Early_Data_Config
	testing.expect(t, !server_early_data_config_valid(&zero))
	testing.expect(t, server_early_data_admit(&Server_Early_Data_Config{no_anti_replay = true}, profile[:], 2, 1))
	once := Server_Early_Data_Config {
		replay = &replay,
	}
	testing.expect(t, server_early_data_admit(&once, profile[:], 20, 10))
	testing.expect(t, !server_early_data_admit(&once, profile[:], 20, 10))
}
