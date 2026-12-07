package test_tls

import "core:bytes"
import "core:crypto/ed25519"
import "core:crypto/x509"
import "core:encoding/hex"
import "core:encoding/pem"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import async "shared:async"
import "shared:async/tls"

Work :: struct {
	callback: proc(_: rawptr),
	data:     rawptr,
}

Test_Stream :: struct {
	work:                    [dynamic]Work,
	at:                      int,
	input, output:           [dynamic]u8,
	input_at:                int,
	read:                    ^net.Async_Operation,
	destination:             []u8,
	closed:                  bool,
	fragment:                int,
	read_error, write_error: net.Network_Error,
	cancel_error:            net.Network_Error,
}

test_schedule :: proc(data: rawptr, cb: proc(_: rawptr), arg: rawptr) {
	s := cast(^Test_Stream)data
	append(&s.work, Work{cb, arg})
}

test_submit :: proc(
	data: rawptr,
	op: ^net.Async_Operation,
	kind: net.Async_Operation_Kind,
	buffer: []u8,
	deadline: time.Tick,
) -> net.Network_Error {
	s := cast(^Test_Stream)data
	op.kind, op.pending, op.result, op._owner = kind, true, {}, s
	if kind == .Read {
		assert(s.read == nil)
		s.read, s.destination = op, buffer
		if s.input_at < len(s.input) || s.read_error != nil do test_schedule(s, test_receive, s)
	} else {
		if kind == .Write {
			n := len(buffer)
			if s.write_error != nil do n = min(n, 1)
			append(&s.output, ..buffer[:n])
			op.result.count, op.result.err = n, s.write_error
		} else {
			s.closed = true
		}
		test_schedule(s, test_complete, op)
	}
	return {}
}

test_receive :: proc(data: rawptr) {
	s := cast(^Test_Stream)data
	if s.read == nil do return
	op := s.read
	n := min(len(s.destination), len(s.input) - s.input_at)
	if s.fragment > 0 do n = min(n, s.fragment)
	copy(s.destination, s.input[s.input_at:][:n])
	s.input_at += n
	s.read, s.destination = nil, nil
	op.result.count = n
	if s.input_at == len(s.input) do op.result.err = s.read_error
	test_complete(op)
}

test_complete :: proc(data: rawptr) {
	op := cast(^net.Async_Operation)data
	op.pending = false
	op._owner = nil
	op.callback(op)
}

test_cancel :: proc(data: rawptr, op: ^net.Async_Operation) -> net.Network_Error {
	s := cast(^Test_Stream)data
	if s.read == op {
		s.read, s.destination = nil, nil
		op.result.err = s.cancel_error
		if op.result.err == nil do op.result.err = net.Connection_Error.Cancelled
		test_schedule(s, test_complete, op)
	}
	return {}
}

test_run :: proc(s: ^Test_Stream) {
	for s.at < len(s.work) {
		assert(s.at < 10000, "event loop made no bounded progress")
		w := s.work[s.at]
		s.at += 1
		w.callback(w.data)
	}
}

test_destroy :: proc(s: ^Test_Stream) {
	delete(s.work)
	delete(s.input)
	delete(s.output)
}

test_client :: proc(t: ^testing.T, s: ^Test_Stream, pool: ^tls.Cert_Pool, conn: ^tls.Async_Conn) {
	added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/root.pem"))
	testing.expect(t, added)
	testing.expect_value(t, roots_error, nil)
	err := tls.async_client(
		conn,
		{data = s, submit = test_submit, cancel = test_cancel},
		{data = s, schedule = test_schedule},
		{server_name = "localhost", root_cas = pool.roots[:pool.count]},
	)
	testing.expect_value(t, err, nil)
}

Result :: struct {
	calls: int,
	count: int,
	error: net.Network_Error,
}

completed :: proc(op: ^net.Async_Operation) {
	r := cast(^Result)op.user_data
	r.calls += 1
	r.count = op.result.count
	r.error = op.result.err
}

@(test)
async_handshake_cancel_and_close :: proc(t: ^testing.T) {
	s: Test_Stream
	defer test_destroy(&s)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	defer free(conn)
	test_client(t, &s, pool, conn)
	calls := 0
	hs := tls.Async_Handshake_Operation {
		user_data = &calls,
		callback = proc(op: ^tls.Async_Handshake_Operation) {
			calls := cast(^int)op.user_data
			calls^ += 1
			assert(op.err == net.Connection_Error.Cancelled)
		},
	}
	testing.expect_value(t, tls.async_handshake(conn, &hs), nil)
	testing.expect_value(t, calls, 0)
	test_run(&s)
	testing.expect(t, len(s.output) > 5 && s.read != nil)
	testing.expect_value(t, tls.async_cancel_handshake(conn), nil)
	test_run(&s)
	testing.expect_value(t, calls, 1)
	result: Result
	close := net.Async_Operation {
		callback  = completed,
		user_data = &result,
	}
	testing.expect_value(t, net.async_close(tls.async_connection(conn), &close), nil)
	test_run(&s)
	testing.expect_value(t, result.calls, 1)
	testing.expect(t, s.closed)
}

// Isolate record scheduling/lifetimes from certificate fixtures. Independent
// Go interoperability tests below cover actual authentication end to end.
test_established :: proc(conn: ^tls.Async_Conn) -> tls.Record_Protection {
	secrets: tls.Application_Secrets
	tls.application_init(&conn.protocol.application, secrets)
	conn.protocol.phase = .Established
	conn.protocol.handshake_complete = true
	peer: tls.Record_Protection
	tls.record_protection_init(&peer, secrets.server_key, secrets.server_iv)
	return peer
}

@(test)
async_buffered_plaintext_is_deferred :: proc(t: ^testing.T) {
	s := Test_Stream {
		fragment = 1,
	}
	defer test_destroy(&s)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	defer free(conn)
	test_client(t, &s, pool, conn)
	peer := test_established(conn)
	wire: [256]u8
	n, err := tls.record_seal(&peer, wire[:], .Application_Data, []u8{1, 2, 3, 4})
	testing.expect_value(t, err, nil)
	append(&s.input, ..wire[:n])
	buffer: [2]u8
	r: Result
	op := net.Async_Operation {
		callback  = completed,
		user_data = &r,
	}
	stream := tls.async_connection(conn)
	testing.expect_value(t, net.async_read(stream, &op, buffer[:]), nil)
	test_run(&s)
	testing.expect_value(t, r.count, 2)
	testing.expect_value(t, buffer, [2]u8{1, 2})
	testing.expect_value(t, net.async_read(stream, &op, buffer[:]), nil)
	testing.expect_value(t, r.calls, 1) // Buffered read must still defer.
	test_run(&s)
	testing.expect_value(t, r.calls, 2)
	testing.expect_value(t, buffer, [2]u8{3, 4})
	testing.expect_value(t, net.async_close(stream, &op), nil)
	test_run(&s)
	testing.expect(t, s.closed)
}

@(test)
async_partial_record_cancel_can_resume :: proc(t: ^testing.T) {
	for cancellation_result in ([]net.Network_Error{net.Connection_Error.Cancelled, net.TCP_Recv_Error.Timeout}) {
		s := Test_Stream {
			cancel_error = cancellation_result,
		}
		defer test_destroy(&s)
		pool := new(tls.Cert_Pool)
		defer free(pool)
		defer tls.cert_pool_destroy(pool)
		conn := new(tls.Async_Conn)
		defer free(conn)
		test_client(t, &s, pool, conn)
		peer := test_established(conn)
		wire: [256]u8
		n, _ := tls.record_seal(&peer, wire[:], .Application_Data, []u8{7, 8})
		append(&s.input, ..wire[:7]) // Header and two ciphertext bytes.
		buffer: [2]u8
		r: Result
		op := net.Async_Operation {
			callback  = completed,
			user_data = &r,
		}
		stream := tls.async_connection(conn)
		testing.expect_value(t, net.async_read(stream, &op, buffer[:]), nil)
		test_run(&s)
		testing.expect_value(t, r.calls, 0)
		testing.expect_value(t, net.async_cancel(stream, &op), nil)
		test_run(&s)
		testing.expect_value(t, r.error, .Cancelled)
		append(&s.input, ..wire[7:n])
		testing.expect_value(t, net.async_read(stream, &op, buffer[:]), nil)
		test_run(&s)
		testing.expect_value(t, r.calls, 2)
		testing.expect_value(t, r.error, nil)
		testing.expect_value(t, buffer, [2]u8{7, 8})
		testing.expect_value(t, net.async_close(stream, &op), nil)
		test_run(&s)
	}
}

@(test)
async_tampered_record_never_releases_plaintext :: proc(t: ^testing.T) {
	s: Test_Stream
	defer test_destroy(&s)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	defer free(conn)
	test_client(t, &s, pool, conn)
	peer := test_established(conn)
	wire: [256]u8
	n, _ := tls.record_seal(&peer, wire[:], .Application_Data, []u8{1, 2, 3})
	wire[n - 1] ~= 1
	append(&s.input, ..wire[:n])
	r: Result
	op := net.Async_Operation {
		callback  = completed,
		user_data = &r,
	}
	buffer := [3]u8{99, 99, 99}
	stream := tls.async_connection(conn)
	net.async_read(stream, &op, buffer[:])
	test_run(&s)
	testing.expect_value(t, r.error, net.Connection_Error.Protocol_Failed)
	testing.expect_value(t, r.count, 0)
	testing.expect_value(t, buffer, [3]u8{99, 99, 99})
	testing.expect_value(t, tls.async_failure(conn), tls.Error(tls.Protocol_Error.Bad_Record_Mac))
	testing.expect(t, s.closed)
	net.async_close(stream, &op)
	test_run(&s)
}

@(test)
async_authenticated_close_and_truncation :: proc(t: ^testing.T) {
	for authenticated in ([]bool{false, true}) {
		s := Test_Stream {
			read_error = net.Connection_Error.Peer_Closed,
		}
		pool := new(tls.Cert_Pool)
		conn := new(tls.Async_Conn)
		test_client(t, &s, pool, conn)
		peer := test_established(conn)
		if authenticated {
			wire: [256]u8
			n, _ := tls.record_seal(&peer, wire[:], .Alert, []u8{1, 0})
			append(&s.input, ..wire[:n])
		}
		r: Result
		op := net.Async_Operation {
			callback  = completed,
			user_data = &r,
		}
		buffer: [1]u8
		stream := tls.async_connection(conn)
		net.async_read(stream, &op, buffer[:])
		test_run(&s)
		testing.expect_value(t, r.error, net.Connection_Error.Peer_Closed if authenticated else net.Connection_Error.Protocol_Failed)
		if !authenticated do testing.expect_value(t, tls.async_failure(conn), tls.Error(net.TCP_Recv_Error.Connection_Closed))
		net.async_close(stream, &op)
		test_run(&s)
		test_destroy(&s)
		free(conn)
		tls.cert_pool_destroy(pool)
		free(pool)
	}
}

@(test)
async_failed_record_write_is_terminal :: proc(t: ^testing.T) {
	s := Test_Stream {
		write_error = net.TCP_Send_Error.Unknown,
	}
	defer test_destroy(&s)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	defer free(conn)
	test_client(t, &s, pool, conn)
	test_established(conn)
	r: Result
	op := net.Async_Operation {
		callback  = completed,
		user_data = &r,
	}
	stream := tls.async_connection(conn)
	net.async_write(stream, &op, []u8{1, 2, 3})
	test_run(&s)
	testing.expect_value(t, r.error, net.TCP_Send_Error.Unknown)
	testing.expect_value(t, r.count, 0)
	// Terminal for the send direction only: reads go on until close.
	testing.expect(t, !s.closed && conn.protocol.application.initialized)
	testing.expect_value(t, net.async_write(stream, &op, []u8{4}), net.TCP_Send_Error.Unknown)
	testing.expect_value(t, tls.async_failure(conn), tls.Error(net.TCP_Send_Error.Unknown))
	sent := len(s.output)
	testing.expect_value(t, net.async_close(stream, &op), nil)
	test_run(&s)
	testing.expect(t, s.closed && !conn.protocol.application.initialized)
	testing.expect_value(t, len(s.output), sent) // No close_notify after a torn record.
}

@(test)
async_key_update_response_uses_old_key :: proc(t: ^testing.T) {
	s: Test_Stream
	defer test_destroy(&s)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	defer free(conn)
	test_client(t, &s, pool, conn)
	peer := test_established(conn)
	wire: [256]u8
	n, _ := tls.record_seal(&peer, wire[:], .Handshake, []u8{24, 0, 0, 1, 1})
	append(&s.input, ..wire[:n])
	updated := tls.traffic_secret_update([32]u8{})
	key, iv := tls.traffic_key_iv(updated)
	tls.record_protection_init(&peer, key, iv)
	n, _ = tls.record_seal(&peer, wire[:], .Application_Data, []u8{9})
	append(&s.input, ..wire[:n])
	r: Result
	op := net.Async_Operation {
		callback  = completed,
		user_data = &r,
	}
	buffer: [1]u8
	stream := tls.async_connection(conn)
	net.async_read(stream, &op, buffer[:])
	test_run(&s)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, buffer[0], u8(9))
	old: tls.Record_Protection
	tls.record_protection_init(&old, [16]u8{}, [12]u8{})
	plaintext: [128]u8
	kind, body, err := tls.record_open(&old, plaintext[:], s.output[:])
	testing.expect_value(t, err, nil)
	testing.expect_value(t, kind, .Handshake)
	testing.expect_value(t, len(body), 5)
	testing.expect_value(t, body[4], u8(0))
	testing.expect_value(t, conn.protocol.application.send.seq, u64(0))
	net.async_close(stream, &op)
	test_run(&s)
}

@(test)
async_partial_record_timeout_can_resume :: proc(t: ^testing.T) {
	s := Test_Stream {
		read_error = net.TCP_Recv_Error.Timeout,
	}
	defer test_destroy(&s)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	defer free(conn)
	test_client(t, &s, pool, conn)
	peer := test_established(conn)
	wire: [256]u8
	n, _ := tls.record_seal(&peer, wire[:], .Application_Data, []u8{4, 5})
	append(&s.input, ..wire[:7])
	r: Result
	op := net.Async_Operation {
		callback  = completed,
		user_data = &r,
	}
	buffer: [2]u8
	stream := tls.async_connection(conn)
	net.async_read(stream, &op, buffer[:])
	test_run(&s)
	testing.expect_value(t, r.error, net.TCP_Recv_Error.Timeout)
	testing.expect_value(t, r.count, 0)
	s.read_error = {}
	append(&s.input, ..wire[7:n])
	net.async_read(stream, &op, buffer[:])
	test_run(&s)
	testing.expect_value(t, r.error, nil)
	testing.expect_value(t, buffer, [2]u8{4, 5})
	net.async_close(stream, &op)
	test_run(&s)
}

@(test)
async_close_drains_handshake_before_releasing_storage :: proc(t: ^testing.T) {
	s: Test_Stream
	defer test_destroy(&s)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	test_client(t, &s, pool, conn)
	State :: struct {
		conn:            ^tls.Async_Conn,
		handshake_calls: int,
		close_calls:     int,
	}
	state := State {
		conn = conn,
	}
	hs := new(tls.Async_Handshake_Operation)
	hs^ = {
		user_data = &state,
		callback = proc(op: ^tls.Async_Handshake_Operation) {
			s := cast(^State)op.user_data
			s.handshake_calls += 1
			assert(op.err == net.Connection_Error.Closed)
			free(op)
		},
	}
	_ = tls.async_handshake(conn, hs)
	test_run(&s)
	close := net.Async_Operation {
		user_data = &state,
		callback = proc(op: ^net.Async_Operation) {
			s := cast(^State)op.user_data
			assert(s.handshake_calls == 1)
			s.close_calls += 1
			free(s.conn)
		},
	}
	net.async_close(tls.async_connection(conn), &close)
	test_run(&s)
	testing.expect_value(t, state.handshake_calls, 1)
	testing.expect_value(t, state.close_calls, 1)
	testing.expect(t, s.closed)
}

// Build the Certificate handshake framing independently of the TLS parser.
// Returned certificates borrow the caller's storage until destroyed.
authentication_fixture_certificates :: proc(storage: []u8) -> tls.Server_Certificates {
	block, _, decode_error := pem.decode(#load("../../testdata/credentials/leaf.pem"))
	assert(decode_error == nil && block != nil)
	defer pem.block_delete(block)
	der := pem.block_bytes(block)
	size := 13 + len(der)
	assert(len(storage) >= size)
	message := storage[:size]
	message[0] = 11 // Certificate
	authentication_put_u24(message[1:4], size - 4)
	message[4] = 0 // Empty certificate_request_context for server authentication.
	authentication_put_u24(message[5:8], len(der) + 5)
	authentication_put_u24(message[8:11], len(der))
	copy(message[11:], der)
	message[size - 2], message[size - 1] = 0, 0 // No CertificateEntry extensions.
	certificates, parse_error := tls.server_certificates_parse(message)
	assert(parse_error == nil)
	return certificates
}

authentication_put_u24 :: proc(dst: []u8, value: int) {
	dst[0], dst[1], dst[2] = u8(value >> 16), u8(value >> 8), u8(value)
}

@(test)
server_certificate_authentication_rejects_wrong_identity_trust_and_time :: proc(t: ^testing.T) {
	storage: [1024]u8
	certificates := authentication_fixture_certificates(storage[:])
	defer tls.server_certificates_destroy(&certificates)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	if added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	roots := pool.roots[:pool.count]
	now := time.unix(1893456000, 0) // 2030-01-01, inside the fixture validity period.
	valid := tls.verify_server_certificates(&certificates, "localhost", roots, now)
	testing.expect_value(t, valid, nil)

	wrong_name := tls.verify_server_certificates(&certificates, "wrong.example", roots, now)
	testing.expect_value(t, wrong_name, tls.Error(tls.Protocol_Error.Bad_Certificate))

	other_root, parse_error := x509.parse(#load("../../testdata/tls/chain_ed_root.der"))
	assert(parse_error == .None)
	defer x509.destroy(&other_root)
	wrong_roots := [?]^x509.Certificate{&other_root}
	wrong_trust := tls.verify_server_certificates(&certificates, "localhost", wrong_roots[:], now)
	testing.expect_value(t, wrong_trust, tls.Error(tls.Protocol_Error.Unknown_Ca))

	expired := tls.verify_server_certificates(&certificates, "localhost", roots, time.unix(2240611200, 0)) // 2041-01-01.
	testing.expect_value(t, expired, tls.Error(tls.Protocol_Error.Certificate_Expired))
}

@(test)
server_certificate_verify_binds_signature_and_transcript :: proc(t: ^testing.T) {
	storage: [1024]u8
	certificates := authentication_fixture_certificates(storage[:])
	defer tls.server_certificates_destroy(&certificates)
	// This is the deterministic, test-only leaf key generated by server.go.
	seed: [32]u8
	seed[0] = 1
	key: ed25519.Private_Key
	assert(ed25519.private_key_set_bytes(&key, seed[:]))
	defer ed25519.private_key_clear(&key)
	transcript: [32]u8
	for &value, i in transcript do value = u8(i)
	// RFC 8446 section 4.4.3: 64 spaces, context, zero separator, transcript.
	CONTEXT :: "TLS 1.3, server CertificateVerify"
	signed: [64 + len(CONTEXT) + 1 + 32]u8
	for i in 0 ..< 64 do signed[i] = 0x20
	context_string: string = CONTEXT
	copy(signed[64:], transmute([]u8)context_string)
	copy(signed[len(signed) - 32:], transcript[:])
	message: [8 + ed25519.SIGNATURE_SIZE]u8
	copy(message[:8], []u8{15, 0, 0, 68, 0x08, 0x07, 0, 64})
	ed25519.sign(&key, signed[:], message[8:])
	valid := tls.verify_server_certificate_signature(&certificates, message[:], transcript)
	testing.expect_value(t, valid, nil)

	message[8] ~= 1
	tampered_signature := tls.verify_server_certificate_signature(&certificates, message[:], transcript)
	testing.expect_value(t, tampered_signature, tls.Error(tls.Protocol_Error.Decrypt_Error))
	message[8] ~= 1
	transcript[0] ~= 1
	tampered_transcript := tls.verify_server_certificate_signature(&certificates, message[:], transcript)
	testing.expect_value(t, tampered_transcript, tls.Error(tls.Protocol_Error.Decrypt_Error))
}

@(test)
finished_rejects_modified_mac_transcript_and_traffic_secret :: proc(t: ^testing.T) {
	secret, transcript: [32]u8
	for &value, i in secret do value = u8(i + 1)
	for &value, i in transcript do value = u8(255 - i)
	message: [tls.FINISHED_MESSAGE_SIZE]u8
	size, encode_error := tls.finished_encode(message[:], secret, transcript)
	testing.expect_value(t, encode_error, nil)
	testing.expect_value(t, size, len(message))
	testing.expect_value(t, tls.finished_verify(message[:], secret, transcript), nil)

	message[4] ~= 1
	testing.expect_value(t, tls.finished_verify(message[:], secret, transcript), tls.Error(tls.Protocol_Error.Decrypt_Error))
	message[4] ~= 1
	transcript[0] ~= 1
	testing.expect_value(t, tls.finished_verify(message[:], secret, transcript), tls.Error(tls.Protocol_Error.Decrypt_Error))
	transcript[0] ~= 1
	secret[0] ~= 1
	testing.expect_value(t, tls.finished_verify(message[:], secret, transcript), tls.Error(tls.Protocol_Error.Decrypt_Error))
}

TLS_TEST_ENDPOINT :: #config(TLS_TEST_ENDPOINT, "")

// Optional local Go/OpenSSL server; ordinary tests need no external programs.
@(test)
async_go_interoperability :: proc(t: ^testing.T) {
	if TLS_TEST_ENDPOINT == "" do return
	testing.set_fail_timeout(t, 10 * time.Second)
	testing.expect(t, nbio.acquire_thread_event_loop() == nil)
	defer nbio.release_thread_event_loop()
	ep, parse_err := net.parse_endpoint(TLS_TEST_ENDPOINT)
	testing.expect(t, parse_err)
	// Dial runs through nbio too; the client never creates blocking I/O threads.
	socket: net.TCP_Socket
	nbio.dial_poly(ep, &socket, proc(op: ^nbio.Operation, socket: ^net.TCP_Socket) {
		assert(op.dial.err == nil)
		socket^ = op.dial.socket
	})
	testing.expect(t, nbio.run() == nil)
	tcp: nbio.TCP_Async_Connection
	testing.expect(t, nbio.tcp_async_connection_init(&tcp, socket) == nil)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	conn := new(tls.Async_Conn)
	defer free(conn)
	added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/root.pem"))
	testing.expect(t, added)
	testing.expect_value(t, roots_error, nil)
	testing.expect_value(
		t,
		tls.async_client(
			conn,
			nbio.tcp_async_connection(&tcp),
			nbio.async_executor(),
			{server_name = "localhost", root_cas = pool.roots[:pool.count]},
		),
		nil,
	)
	State :: struct {
		done:  bool,
		error: tls.Error,
	}
	hs_result: State
	hs := tls.Async_Handshake_Operation {
		user_data = &hs_result,
		callback = proc(op: ^tls.Async_Handshake_Operation) {
			s := cast(^State)op.user_data
			s.done = true
			s.error = tls.async_handshake_error(op)
		},
	}
	testing.expect_value(t, tls.async_handshake(conn, &hs), nil)
	testing.expect(t, nbio.run() == nil)
	testing.expect_value(t, hs_result.error, nil)
	if !hs_result.done || hs_result.error != nil {
		result: Result
		op := net.Async_Operation {
			callback  = completed,
			user_data = &result,
		}
		net.async_close(tls.async_connection(conn), &op)
		nbio.run()
		return
	}
	stream := tls.async_connection(conn)
	payload := make([]u8, 40000)
	defer delete(payload)
	for &b, i in payload {b = u8(i % 251)}
	destination := make([]u8, len(payload))
	defer delete(destination)
	Reader :: struct {
		stream: net.Async_Connection,
		buffer: []u8,
		used:   int,
		error:  net.Network_Error,
		calls:  int,
	}
	reader := Reader {
		stream = stream,
		buffer = destination,
	}
	read_op := net.Async_Operation {
		user_data = &reader,
		callback = proc(op: ^net.Async_Operation) {
			s := cast(^Reader)op.user_data
			s.calls += 1
			s.used += op.result.count
			s.error = op.result.err
			if s.error == nil && s.used < len(s.buffer) {
				assert(
					net.async_read(s.stream, op, s.buffer[s.used:], time.tick_add(time.tick_now(), time.Second)) ==
					nil,
				)
			}
		},
	}
	written: Result
	write_op := net.Async_Operation {
		callback  = completed,
		user_data = &written,
	}
	deadline := time.tick_add(time.tick_now(), 2 * time.Second)
	testing.expect_value(t, net.async_read(stream, &read_op, destination, deadline), nil)
	testing.expect_value(t, net.async_write(stream, &write_op, payload, deadline), nil)
	testing.expect(t, nbio.run() == nil)
	testing.expect_value(t, written.error, nil)
	testing.expect_value(t, written.count, len(payload))
	testing.expect_value(t, reader.error, nil)
	testing.expect_value(t, reader.used, len(payload))
	testing.expect(t, bytes.equal(payload, destination))
	closed: Result
	close_op := net.Async_Operation {
		callback  = completed,
		user_data = &closed,
	}
	testing.expect_value(t, net.async_close(stream, &close_op), nil)
	testing.expect(t, nbio.run() == nil)
	testing.expect_value(t, closed.calls, 1)
	testing.expect_value(t, closed.error, nil)
}

@(test)
async_go_rejects_wrong_hostname :: proc(t: ^testing.T) {
	if TLS_TEST_ENDPOINT == "" do return
	testing.set_fail_timeout(t, 10 * time.Second)
	assert(nbio.acquire_thread_event_loop() == nil)
	defer nbio.release_thread_event_loop()
	ep, ok := net.parse_endpoint(TLS_TEST_ENDPOINT)
	assert(ok)
	socket: net.TCP_Socket
	nbio.dial_poly(ep, &socket, proc(op: ^nbio.Operation, socket: ^net.TCP_Socket) {
		assert(op.dial.err == nil)
		socket^ = op.dial.socket
	})
	assert(nbio.run() == nil)
	tcp: nbio.TCP_Async_Connection
	assert(nbio.tcp_async_connection_init(&tcp, socket) == nil)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	if added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	conn := new(tls.Async_Conn)
	defer free(conn)
	assert(
		tls.async_client(
			conn,
			nbio.tcp_async_connection(&tcp),
			nbio.async_executor(),
			{server_name = "wrong.example", root_cas = pool.roots[:pool.count]},
		) ==
		nil,
	)
	State :: struct {
		calls: int,
		error: tls.Error,
	}
	state: State
	op := tls.Async_Handshake_Operation {
		user_data = &state,
		callback = proc(op: ^tls.Async_Handshake_Operation) {
			s := cast(^State)op.user_data
			s.calls += 1
			s.error = tls.async_handshake_error(op)
		},
	}
	_ = tls.async_handshake(conn, &op)
	assert(nbio.run() == nil)
	testing.expect_value(t, state.calls, 1)
	testing.expect(t, state.error != nil)
	r: Result
	close_op := net.Async_Operation {
		user_data = &r,
		callback  = completed,
	}
	net.async_close(tls.async_connection(conn), &close_op)
	assert(nbio.run() == nil)
	testing.expect_value(t, r.calls, 1)
}

@(test)
blocking_go_interoperability :: proc(t: ^testing.T) {
	if TLS_TEST_ENDPOINT == "" do return
	testing.set_fail_timeout(t, 10 * time.Second)
	ep, ok := net.parse_endpoint(TLS_TEST_ENDPOINT)
	assert(ok)
	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	if added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	conn := new(tls.Conn)
	defer free(conn)
	result := tls.dial(
		conn,
		"127.0.0.1",
		ep.port,
		{server_name = "localhost", root_cas = pool.roots[:pool.count], handshake_timeout = time.Second},
	)
	testing.expect_value(t, result, nil)
	if result != nil do return
	defer tls.abort(conn)
	testing.expect_value(t, tls.set_deadline(conn, time.time_add(time.now(), time.Second)), nil)
	n, write_error := tls.write(conn, []u8{1, 2, 3})
	testing.expect_value(t, write_error, nil)
	testing.expect_value(t, n, 3)
	buffer: [3]u8
	read, read_error := tls.read(conn, buffer[:])
	testing.expect_value(t, read_error, nil)
	testing.expect_value(t, read, 3)
	testing.expect_value(t, buffer, [3]u8{1, 2, 3})
	testing.expect_value(t, tls.conn_close(conn), nil)
}

// RFC 8448 section 4: independent HKDF and AES-GCM wire vector. These bytes
// exercise the record machinery only; this client does not implement 0-RTT.
// https://www.rfc-editor.org/rfc/rfc8448#section-4
@(test)
rfc8448_record_vector :: proc(t: ^testing.T) {
	secret, ok := hex.decode(transmute([]u8)string("3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62"))
	assert(ok == nil)
	defer delete(secret)
	expected, valid := hex.decode(transmute([]u8)string("1703030017ab1df420e75c457a7cc5d2844f76d5aee4b4edbf049be0"))
	assert(valid == nil)
	defer delete(expected)
	traffic: [32]u8
	copy(traffic[:], secret)
	key, iv := tls.traffic_key_iv(traffic)
	writer, reader: tls.Record_Protection
	tls.record_protection_init(&writer, key, iv)
	tls.record_protection_init(&reader, key, iv)
	wire: [28]u8
	n, err := tls.record_seal(&writer, wire[:], .Application_Data, transmute([]u8)string("ABCDEF"))
	testing.expect_value(t, err, nil)
	testing.expect(t, bytes.equal(wire[:n], expected))
	plaintext: [32]u8
	kind, body, open_error := tls.record_open(&reader, plaintext[:], expected)
	testing.expect_value(t, open_error, nil)
	testing.expect_value(t, kind, .Application_Data)
	testing.expect_value(t, string(body), "ABCDEF")
	tls.record_protection_clear(&reader)
	tls.record_protection_clear(&writer)
}

// One TLS server session on the library's runtime, through the bridge executor
// and transport as accept_tls_begin drives it: accept, handshake, close. Serves
// dial_until's success test with the synthetic.invalid chain the connection
// suite uses (this suite's Ed25519 leaf is for Go peers).
//
// It ran on the fork's core:nbio loop before. On Linux that loop (io_uring)
// hung the test: its __tick blocks in io_uring_enter for a completion while a
// next_tick queued from another next_tick callback, as an nbio.async_executor
// schedule from inside a callback is, waits in its completed queue (the kqueue
// loop on macOS polls instead). That is the fork's to fix; this suite tests
// our TLS server, on the loop production runs it on.
Dial_Server :: struct {
	listener:                     net.TCP_Socket,
	store:                        ^tls.Certificate,
	certificates:                 [1]^tls.Certificate,
	r:                            async.Runtime,
	task:                         async.Task,
	socket:                       async.Socket,
	loop:                         async.Connection_Executor,
	transport:                    async.Connection_Transport,
	server:                       tls.Server_Async_Conn,
	handshake:                    tls.Server_Async_Handshake_Operation,
	close:                        net.Async_Operation,
	result:                       net.Network_Error,
	initialized, handshook:       bool,
	closing, closed:              bool,
	finished:                     sync.Sema,
	// The server_name the client sent, if any, copied at the handshake.
	sni:                          [256]u8,
	sni_size:                     int,
}

// Accepts on its own thread, as dial_until blocks the test's, and hands the
// socket to the runtime.
dial_server_accept :: proc(s: ^Dial_Server) {
	socket, _, accept_error := net.accept_tcp(s.listener)
	assert(accept_error == nil)
	assert(async.register(&s.r, &s.task) == nil)
	adopted: async.Runtime_Error
	s.socket, adopted = async.adopt(&s.r, &s.task, socket)
	assert(adopted == nil)
	assert(async.wake(&s.r, &s.task))
}

dial_server_resume :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Dial_Server)p
	if !s.initialized {
		s.initialized = true
		assert(async.connection_init_executor(&s.loop, &s.r, &s.task) == nil)
		assert(async.connection_init_transport(&s.transport, &s.loop, s.socket) == nil)
		s.certificates[0] = s.store
		config := tls.Server_Async_Config {
			certificates      = s.certificates[:],
			handshake_timeout = 5 * time.Second,
		}
		assert(
			tls.server_async_server(&s.server, async.connection_stream(&s.transport), async.connection_executor(&s.loop), config, context.allocator) ==
			nil,
		)
		s.close = {
			user_data = s,
			callback = proc(op: ^net.Async_Operation) {(cast(^Dial_Server)op.user_data).closed = true},
		}
		s.handshake = {
			user_data = s,
			callback = proc(op: ^tls.Server_Async_Handshake_Operation) {
				s := cast(^Dial_Server)op.user_data
				s.result, s.handshook, s.closing = op.err, true, true
				s.sni_size = copy(s.sni[:], tls.server_async_connection_state(&s.server).server_name)
				assert(net.async_close(tls.server_async_connection(&s.server), &s.close) == nil)
			},
		}
		assert(tls.server_async_handshake(&s.server, &s.handshake) == nil)
	}
	result := async.connection_drive(&s.loop)
	if s.closed {
		assert(async.connection_quiescent(&s.loop))
		return .Done
	}
	return result
}

dial_server_cancel :: proc(p: rawptr) -> async.Resume_Result {
	s := cast(^Dial_Server)p
	if !s.initialized || s.closed {
		return .Done
	}
	if !s.closing {
		s.closing = true
		assert(net.async_close(tls.server_async_connection(&s.server), &s.close) == nil)
	}
	async.connection_abort(&s.loop)
	result := async.connection_drive(&s.loop)
	return .Done if s.closed else result
}

dial_store :: proc() -> ^tls.Certificate {
	result, error := tls.certificate_from_pem(
		#load("../../testdata/credentials/pss-ec-chain.pem"),
		#load("../../testdata/credentials/p256.pem"),
	)
	assert(error == nil)
	return result
}

dial_listener :: proc() -> (net.TCP_Socket, int) {
	listener, listen_error := net.listen_tcp({net.IP4_Loopback, 0})
	assert(listen_error == nil)
	endpoint, endpoint_error := net.bound_endpoint(listener)
	assert(endpoint_error == nil)
	return listener, endpoint.port
}

@(test)
dial_until_connects_within_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	credentials_store := dial_store()
	defer tls.certificate_destroy(credentials_store)
	listener, port := dial_listener()
	defer net.close(listener)
	server := new(Dial_Server)
	defer free(server)
	server.listener, server.store = listener, credentials_store
	server.task = {
		data = server,
		resume = dial_server_resume,
		on_cancel = dial_server_cancel,
		on_done = proc(p: rawptr) {sync.post(&(cast(^Dial_Server)p).finished)},
	}
	assert(async.init(&server.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	assert(async.start(&server.r) == nil)
	worker := thread.create_and_start_with_poly_data(server, dial_server_accept)

	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	if added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/pss-root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	conn := new(tls.Conn)
	defer free(conn)
	Policy_Calls :: struct {
		calls: int,
		seen:  net.Endpoint,
	}
	calls: Policy_Calls
	allow :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
		calls := cast(^Policy_Calls)user
		calls.calls += 1
		calls.seen = addresses[0]
		return host == "127.0.0.1" && len(addresses) == 1
	}
	result := tls.dial_until(
		conn,
		"127.0.0.1",
		port,
		{server_name = "synthetic.invalid", root_cas = pool.roots[:pool.count]},
		time.time_add(time.now(), 5 * time.Second),
		allow,
		&calls,
	)
	testing.expect_value(t, result, nil)
	testing.expect_value(t, calls.calls, 1)
	testing.expect_value(t, calls.seen, net.Endpoint{net.IP4_Loopback, port})
	if result == nil {
		testing.expect(t, tls.connection_state(conn).handshake_complete)
		_ = tls.conn_close(conn)
	}

	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expect(t, server.handshook && server.closed)
	testing.expect_value(t, server.result, nil)
	assert(async.wait_idle(&server.r) == nil)
	async.shutdown(&server.r)
	testing.expect_value(t, async.join(&server.r), nil)
	testing.expect_value(t, async.destroy(&server.r), nil)
	testing.expect_value(t, tls.certificate_close(credentials_store), tls.Certificate_Error.None)
}

// The server serves a chain shaped like Let's Encrypt's ECDSA ones (P-384
// issuers signing with ecdsa-with-SHA384) and the client verifies it to its
// P-384 root.
@(test)
dial_until_verifies_a_chain_signed_with_ecdsa_sha384 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	credentials_store, store_error := tls.certificate_from_pem(
		#load("../../testdata/credentials/p384-chain.pem"),
		#load("../../testdata/credentials/p256.pem"),
	)
	testing.expect_value(t, store_error, nil)
	defer tls.certificate_destroy(credentials_store)
	listener, port := dial_listener()
	defer net.close(listener)
	server := new(Dial_Server)
	defer free(server)
	server.listener, server.store = listener, credentials_store
	server.task = {
		data = server,
		resume = dial_server_resume,
		on_cancel = dial_server_cancel,
		on_done = proc(p: rawptr) {sync.post(&(cast(^Dial_Server)p).finished)},
	}
	assert(async.init(&server.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	assert(async.start(&server.r) == nil)
	worker := thread.create_and_start_with_poly_data(server, dial_server_accept)

	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/p384-chain-root.pem"))
	testing.expect(t, added && roots_error == nil)
	conn := new(tls.Conn)
	defer free(conn)
	allow :: proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {return true}
	result := tls.dial_until(
		conn,
		"127.0.0.1",
		port,
		{server_name = "localhost", root_cas = pool.roots[:pool.count]},
		time.time_add(time.now(), 5 * time.Second),
		allow,
		nil,
	)
	testing.expect_value(t, result, nil)
	if result == nil {
		testing.expect(t, tls.connection_state(conn).handshake_complete)
		_ = tls.conn_close(conn)
	}

	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expect(t, server.handshook && server.closed)
	testing.expect_value(t, server.result, nil)
	assert(async.wait_idle(&server.r) == nil)
	async.shutdown(&server.r)
	testing.expect_value(t, async.join(&server.r), nil)
	testing.expect_value(t, async.destroy(&server.r), nil)
	testing.expect_value(t, tls.certificate_close(credentials_store), tls.Certificate_Error.None)
}

// The policy sees the resolved set before any connect: the listener never
// receives a connection.
@(test)
dial_until_policy_refuses_before_connecting :: proc(t: ^testing.T) {
	listener, port := dial_listener()
	defer net.close(listener)
	conn := new(tls.Conn)
	defer free(conn)
	refuse :: proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {return false}
	result := tls.dial_until(
		conn,
		"127.0.0.1",
		port,
		{server_name = "localhost", insecure_skip_verify = true},
		time.time_add(time.now(), 5 * time.Second),
		refuse,
		nil,
	)
	testing.expect_value(t, result, tls.Error(tls.General_Error.Address_Refused))

	assert(net.set_blocking(listener, false) == nil)
	accepted, _, accept_error := net.accept_tcp(listener)
	testing.expect_value(t, accept_error, net.Accept_Error.Would_Block)
	if accept_error == nil {
		net.close(accepted)
	}
}

// The peer accepts and never answers: the handshake ends at the deadline, not
// after its handshake timeout (an hour here, ten seconds by default).
@(test)
dial_until_stops_at_its_deadline :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	listener, port := dial_listener()
	defer net.close(listener)
	conn := new(tls.Conn)
	defer free(conn)
	start := time.tick_now()
	result := tls.dial_until(
		conn,
		"127.0.0.1",
		port,
		{server_name = "localhost", insecure_skip_verify = true, handshake_timeout = time.Hour},
		time.time_add(time.now(), 300 * time.Millisecond),
		nil,
		nil,
	)
	elapsed := time.tick_since(start)
	testing.expect_value(t, result, tls.Error(net.TCP_Recv_Error.Timeout))
	testing.expectf(t, elapsed >= 250 * time.Millisecond && elapsed < 30 * time.Second, "failed after %v", elapsed)

	// An expired deadline stops before resolution or connect.
	expired := new(tls.Conn)
	defer free(expired)
	result = tls.dial_until(
		expired,
		"127.0.0.1",
		port,
		{server_name = "localhost", insecure_skip_verify = true},
		time.time_add(time.now(), -time.Second),
		nil,
		nil,
	)
	testing.expect_value(t, result, tls.Error(net.Dial_Error.Timeout))
}

// Serves p256-ip-valid.pem (iPAddress SAN 127.0.0.1, no dNSName) on IPv4
// loopback and dials it with server_name, trusting the leaf itself. Returns
// the dial's result and the SNI the server received.
dial_ip_san :: proc(t: ^testing.T, server_name: string) -> (result: tls.Error, sni: string) {
	credentials_store, store_error := tls.certificate_from_pem(
		#load("../../testdata/credentials/p256-ip-valid.pem"),
		#load("../../testdata/credentials/p256.pem"),
	)
	testing.expect_value(t, store_error, nil)
	defer tls.certificate_destroy(credentials_store)
	listener, port := dial_listener()
	defer net.close(listener)
	server := new(Dial_Server)
	defer free(server)
	server.listener, server.store = listener, credentials_store
	server.task = {
		data = server,
		resume = dial_server_resume,
		on_cancel = dial_server_cancel,
		on_done = proc(p: rawptr) {sync.post(&(cast(^Dial_Server)p).finished)},
	}
	assert(async.init(&server.r, {workers = 1, task_capacity = 1, io_capacity = 1}) == nil)
	assert(async.start(&server.r) == nil)
	worker := thread.create_and_start_with_poly_data(server, dial_server_accept)

	pool := new(tls.Cert_Pool)
	defer free(pool)
	defer tls.cert_pool_destroy(pool)
	added, roots_error := tls.cert_pool_parse(pool, #load("../../testdata/credentials/p256-ip-valid.pem"))
	testing.expect(t, added && roots_error == nil)
	conn := new(tls.Conn)
	defer free(conn)
	allow :: proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {return true}
	result = tls.dial_until(
		conn,
		"127.0.0.1",
		port,
		{server_name = server_name, root_cas = pool.roots[:pool.count]},
		time.time_add(time.now(), 5 * time.Second),
		allow,
		nil,
	)
	if result == nil {
		testing.expect(t, tls.connection_state(conn).handshake_complete)
		_ = tls.conn_close(conn)
	}

	thread.join(worker)
	thread.destroy(worker)
	testing.expect(t, sync.sema_wait_with_timeout(&server.finished, 10 * time.Second))
	testing.expect(t, server.handshook && server.closed)
	assert(async.wait_idle(&server.r) == nil)
	async.shutdown(&server.r)
	testing.expect_value(t, async.join(&server.r), nil)
	testing.expect_value(t, async.destroy(&server.r), nil)
	testing.expect_value(t, tls.certificate_close(credentials_store), tls.Certificate_Error.None)
	return result, strings.clone(string(server.sni[:server.sni_size]), context.temp_allocator)
}

// RFC 6066 section 3: a literal IP address is not sent as a server name. The
// client verifies an IP host against the leaf's iPAddress SANs instead
// (RFC 6125 section 6.2.1): 127.0.0.1 matches, ::1 does not. dial_until
// reports a chain the hostname does not match (x509 Hostname_Mismatch) as
// bad_certificate, as Go's Dial does.
@(test)
dial_ip_literal_verifies_an_ip_address_san_without_sni :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	result, sni := dial_ip_san(t, "127.0.0.1")
	testing.expect_value(t, result, nil)
	testing.expect_value(t, sni, "")
	result, sni = dial_ip_san(t, "::1")
	testing.expect_value(t, result, tls.Error(tls.Protocol_Error.Bad_Certificate))
	testing.expect_value(t, sni, "")
}
